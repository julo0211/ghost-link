//! Datagrammes du tunnel (voix, son d'écran) : `[compteur u64 BE][XChaCha20-Poly1305]`, clé par
//! sens, compteur en nonce, fenêtre anti-rejeu de 4096 (un datagramme QUIC peut se perdre ou
//! arriver dans le désordre, jamais être accepté deux fois).

#![forbid(unsafe_code)]

use crate::crypto::{aead::Boite, Secret};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub(crate) const SURCOUT: usize = 8 + crate::crypto::aead::TAILLE_TAG;
const FENETRE: u64 = 4096;

fn nonce(compteur: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&compteur.to_le_bytes());
    n
}

pub(crate) struct Emetteur {
    boite: Boite,
    compteur: AtomicU64,
}

impl Emetteur {
    pub(crate) fn new(cle: &Secret<32>) -> Self {
        Self { boite: Boite::new(cle), compteur: AtomicU64::new(0) }
    }

    /// `None` seulement si le compteur est épuisé (2^64 datagrammes).
    pub(crate) fn sceller(&self, clair: &[u8]) -> Option<Vec<u8>> {
        let c = self.compteur.fetch_add(1, Ordering::Relaxed);
        if c == u64::MAX {
            return None;
        }
        let mut v = Vec::with_capacity(SURCOUT + clair.len());
        v.extend_from_slice(&c.to_be_bytes());
        v.extend_from_slice(&self.boite.sceller_avec(&nonce(c), &[], clair));
        Some(v)
    }
}

/// Bits indexés par `compteur % FENETRE` ; valides pour `[haut - FENETRE, haut)`.
struct Fenetre {
    haut: u64,
    bits: [u64; (FENETRE / 64) as usize],
}

impl Fenetre {
    fn vu(&self, c: u64) -> bool {
        let i = (c % FENETRE) as usize;
        self.bits[i / 64] & (1 << (i % 64)) != 0
    }

    fn marquer(&mut self, c: u64) {
        if c >= self.haut {
            // Les cases des compteurs [haut, c] servaient à des compteurs plus vieux de FENETRE.
            let debut = self.haut.max(c.saturating_sub(FENETRE - 1));
            for x in debut..=c {
                let i = (x % FENETRE) as usize;
                self.bits[i / 64] &= !(1 << (i % 64));
            }
            self.haut = c + 1;
        }
        let i = (c % FENETRE) as usize;
        self.bits[i / 64] |= 1 << (i % 64);
    }

    /// `u64::MAX` n'est jamais émis (`sceller`). L'accepter ferait déborder `haut`, qui repartirait de zéro :
    /// tous les datagrammes déjà reçus passeraient de nouveau.
    fn acceptable(&self, c: u64) -> bool {
        c != u64::MAX && (c >= self.haut || (self.haut - c <= FENETRE && !self.vu(c)))
    }
}

pub(crate) struct Recepteur {
    boite: Boite,
    fenetre: Mutex<Fenetre>,
}

impl Recepteur {
    pub(crate) fn new(cle: &Secret<32>) -> Self {
        Self { boite: Boite::new(cle), fenetre: Mutex::new(Fenetre { haut: 0, bits: [0; (FENETRE / 64) as usize] }) }
    }

    /// `None` : trop court, altéré, rejoué, ou trop ancien.
    pub(crate) fn ouvrir(&self, paquet: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let c = u64::from_be_bytes(paquet.get(..8)?.try_into().ok()?);
        // Vérification avant ET après le déchiffrement : un rejeu ne coûte pas de déchiffrement,
        // et deux arrivées simultanées du même datagramme n'en acceptent qu'une.
        if !self.fenetre.lock().unwrap_or_else(|e| e.into_inner()).acceptable(c) {
            return None;
        }
        let clair = self.boite.ouvrir_avec(&nonce(c), &[], &paquet[8..])?;
        let mut f = self.fenetre.lock().unwrap_or_else(|e| e.into_inner());
        if !f.acceptable(c) {
            return None;
        }
        f.marquer(c);
        Some(clair)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p5_datagrammes_aller_retour_desordre_et_rejeu() {
        let k = Secret::aleatoire();
        let (e, r) = (Emetteur::new(&k), Recepteur::new(&k));
        let d: Vec<Vec<u8>> = (0..10u8).map(|i| e.sceller(&[i; 80]).unwrap()).collect();
        assert_eq!(d[0].len(), 80 + SURCOUT);
        for i in [3, 0, 9, 1, 2, 8, 4, 7, 5, 6] {
            assert_eq!(&r.ouvrir(&d[i]).unwrap()[..], &[i as u8; 80], "désordre accepté une fois");
        }
        for (i, x) in d.iter().enumerate() {
            assert!(r.ouvrir(x).is_none(), "rejeu du datagramme {i} accepté");
        }
    }

    #[test]
    fn p5_datagramme_trop_ancien_altere_ou_d_une_autre_cle_refuse() {
        let k = Secret::aleatoire();
        let (e, r) = (Emetteur::new(&k), Recepteur::new(&k));
        let vieux = e.sceller(b"vieux").unwrap();
        let mut dernier = Vec::new();
        for _ in 0..(FENETRE + 10) {
            dernier = e.sceller(b"x").unwrap();
        }
        assert!(r.ouvrir(&dernier).is_some());
        assert!(r.ouvrir(&vieux).is_none(), "hors fenêtre");
        let mut abime = e.sceller(b"y").unwrap();
        abime[10] ^= 1;
        assert!(r.ouvrir(&abime).is_none(), "altéré");
        let mut compteur_change = e.sceller(b"z").unwrap();
        compteur_change[7] ^= 1;
        assert!(r.ouvrir(&compteur_change).is_none(), "compteur changé : le nonce ne correspond plus");
        assert!(Recepteur::new(&Secret::aleatoire()).ouvrir(&e.sceller(b"w").unwrap()).is_none(), "autre clé");
        assert!(r.ouvrir(&[1, 2, 3]).is_none(), "trop court");
    }

    /// La vérification APRÈS déchiffrement : deux fils qui reçoivent le même datagramme au même
    /// instant passent tous deux la vérification d'avant ; un seul doit l'accepter. Les autres tests,
    /// à un seul fil, passent encore sans cette vérification.
    #[test]
    fn p5_deux_arrivees_simultanees_du_meme_datagramme_n_en_acceptent_qu_une() {
        use std::sync::{mpsc, Arc, Barrier};
        let k = Secret::aleatoire();
        let e = Emetteur::new(&k);
        let r = Arc::new(Recepteur::new(&k));
        let depart = Arc::new(Barrier::new(3));
        let (envois, resultats): (Vec<_>, Vec<_>) = (0..2)
            .map(|_| {
                let (tx_d, rx_d) = mpsc::channel::<Option<Arc<Vec<u8>>>>();
                let (tx_r, rx_r) = mpsc::channel::<bool>();
                let (r, depart) = (r.clone(), depart.clone());
                std::thread::spawn(move || {
                    while let Ok(Some(d)) = rx_d.recv() {
                        depart.wait();
                        let _ = tx_r.send(r.ouvrir(&d).is_some());
                    }
                });
                (tx_d, rx_r)
            })
            .unzip();
        let mut doubles = 0;
        for _ in 0..3000 {
            let d = Arc::new(e.sceller(&[7u8; 1200]).unwrap());
            for tx in &envois {
                tx.send(Some(d.clone())).unwrap();
            }
            depart.wait();
            let acceptes = resultats.iter().filter(|rx| rx.recv().unwrap()).count();
            assert!(acceptes >= 1, "un datagramme authentique doit passer");
            doubles += usize::from(acceptes > 1);
        }
        for tx in &envois {
            tx.send(None).unwrap();
        }
        assert_eq!(doubles, 0, "datagrammes acceptés deux fois");
    }

    /// Datagrammes hostiles : bruts d'abord (sans la clé, rien ne passe), puis scellés par un pair qui a la clé
    /// et choisit ses compteurs, aux bords de la fenêtre et au bout de la numérotation.
    #[test]
    fn c9_fuzz_datagrammes_du_tunnel() {
        let forges = |l: &[(u64, &[u8])]| l.iter().flat_map(|(c, clair)| [&c.to_be_bytes()[..], &[clair.len() as u8], clair].concat()).collect::<Vec<u8>>();
        let graines = [
            Emetteur::new(&Secret::aleatoire()).sceller(&[7; 80]).unwrap(),
            forges(&[(0, b"a"), (1, b"bc"), (2, b"")]),
            forges(&[(FENETRE, b"a"), (0, b"b"), (1, b"c"), (3 * FENETRE, b"d"), (2 * FENETRE + 1, b"e")]),
            forges(&[(u64::MAX - 1, b"a"), (u64::MAX - FENETRE, b"b"), (3, b"c")]),
        ];
        crate::lecteurs::campagne("datagramme", 0x72_65_73_02, &graines, 100_000, &[FENETRE - 1, FENETRE, FENETRE + 1, u64::MAX - FENETRE, u64::MAX - 1, u64::MAX]);
    }

    #[test]
    fn p5_la_fenetre_suit_un_grand_saut_sans_reaccepter_d_anciens_compteurs() {
        let k = Secret::aleatoire();
        let (e, r) = (Emetteur::new(&k), Recepteur::new(&k));
        let premiers: Vec<_> = (0..5).map(|_| e.sceller(b"a").unwrap()).collect();
        for p in &premiers {
            assert!(r.ouvrir(p).is_some());
        }
        e.compteur.store(10 * FENETRE, Ordering::Relaxed);
        assert!(r.ouvrir(&e.sceller(b"b").unwrap()).is_some(), "saut en avant");
        for p in &premiers {
            assert!(r.ouvrir(p).is_none(), "anciens compteurs : hors fenêtre");
        }
    }
}
