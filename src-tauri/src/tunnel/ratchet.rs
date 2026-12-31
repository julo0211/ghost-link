//! Ratchet de session (couche 3). Conception : `docs/securite/tunnel-v1.md`, « Ratchet de session ».
//!
//! Pendant une session, l'initiateur fait avancer la racine par des échanges éphémères frais
//! (X25519 + ML-KEM-1024 + FrodoKEM-1344) : `R(e+1) = combiner(Re, secrets du pas)`. Deux époques
//! au plus en mémoire ; l'ancienne est effacée après une grâce. Ce module contient les calculs,
//! l'état des époques et la tâche qui mène les pas sur le flux de contrôle (générique : les tests
//! la font tourner sur des tuyaux en mémoire) ; `lien.rs` la lance sur la connexion.

#![forbid(unsafe_code)]

use super::datagramme::{Emetteur, Recepteur};
use super::poignee::Role;
use crate::crypto::aead::{Boite, TAILLE_NONCE};
use crate::crypto::codec::{Ecrivain, Lecteur};
use crate::crypto::{kdf, kem, Secret};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Un pas toutes les `RYTHME` s'il y a eu du trafic depuis le précédent.
pub(crate) const RYTHME: Duration = Duration::from_secs(60);
/// Profil jetable (e2e) : assez court pour voir plusieurs pas dans un scénario.
pub(crate) const RYTHME_JETABLE: Duration = Duration::from_secs(5);
/// Durée de vie de l'époque précédente après la bascule.
pub(crate) const GRACE: Duration = Duration::from_secs(120);
/// Attente maximale de l'accusé d'un pas : PLUS que l'inactivité QUIC. Pendant une coupure réseau,
/// la connexion meurt d'inactivité (déconnexion ordinaire) avant ce délai ; il ne joue donc que
/// contre un pair joignable qui ne répond pas, le seul cas qui mérite l'alarme du ratchet.
pub(crate) const DELAI_CONTROLE: Duration = Duration::from_secs(crate::net::INACTIVITE_MAX_QUIC.as_secs() + 30);
/// Motif d'un accusé qui n'est pas venu dans `DELAI_CONTROLE` (le seul motif lié au temps).
pub(crate) const SANS_REPONSE: &str = "controle-sans-reponse";
/// Taille maximale d'une trame de contrôle chiffrée (la plus grosse, ACCUSE, fait ≈ 23,4 Kio).
pub(crate) const TRAME_MAX: usize = 64 * 1024;

const T_AVANCE: u8 = 1;
const T_ACCUSE: u8 = 2;
const T_BASCULE: u8 = 3;
const AD_CONTROLE: &[u8] = b"tunnel/v1/controle";

/// Clés d'une époque, un jeu par sens, dérivées de sa racine.
pub(crate) struct ClesEpoque {
    pub(crate) numero: u32,
    pub(crate) flux_envoi: Secret<32>,
    pub(crate) flux_reception: Secret<32>,
    pub(crate) dgram_envoi: Emetteur,
    pub(crate) dgram_reception: Recepteur,
}

impl ClesEpoque {
    pub(crate) fn deriver(role: Role, racine: &Secret<64>, id_session: &[u8; 32], numero: u32) -> Self {
        let mut sel = [0u8; 36];
        sel[..32].copy_from_slice(id_session);
        sel[32..].copy_from_slice(&numero.to_be_bytes());
        let d32 = |etiquette: &str| {
            let mut s = Secret::<32>::zero();
            kdf::deriver(etiquette, &sel, &[&racine.octets()[..]], s.octets_mut());
            s
        };
        let (fir, fri) = (d32("tunnel/v1/epoque/flux-ir"), d32("tunnel/v1/epoque/flux-ri"));
        let (dir, dri) = (d32("tunnel/v1/epoque/datagramme-ir"), d32("tunnel/v1/epoque/datagramme-ri"));
        let (flux_envoi, flux_reception, de, dr) = match role {
            Role::Initiateur => (fir, fri, dir, dri),
            Role::Repondeur => (fri, fir, dri, dir),
        };
        Self { numero, flux_envoi, flux_reception, dgram_envoi: Emetteur::new(&de), dgram_reception: Recepteur::new(&dr) }
    }
}

/// Époques en mémoire (deux au plus) et époque d'émission.
pub(crate) struct Epoques {
    emission: u32,
    /// Triée par numéro croissant ; `Some(t)` : à effacer à `t`.
    liste: Vec<(Arc<ClesEpoque>, Option<Instant>)>,
}

impl Epoques {
    pub(crate) fn new(e0: ClesEpoque) -> Self {
        Self { emission: e0.numero, liste: vec![(Arc::new(e0), None)] }
    }

    /// Clés des nouveaux flux et datagrammes.
    pub(crate) fn emission(&self) -> Arc<ClesEpoque> {
        self.cles(self.emission).expect("l'époque d'émission n'est jamais effacée")
    }

    /// Ajoute l'époque suivante (déchiffrable dès maintenant) ; deux au plus restent en mémoire.
    pub(crate) fn installer(&mut self, c: ClesEpoque) {
        self.liste.push((Arc::new(c), None));
        self.liste.sort_by_key(|(c, _)| c.numero);
        while self.liste.len() > 2 {
            let i = self.liste.iter().position(|(c, _)| c.numero != self.emission).expect("au moins deux époques");
            self.liste.remove(i);
        }
    }

    /// Émet désormais en `e` ; les époques plus anciennes s'effacent à `maintenant + grace`.
    pub(crate) fn basculer(&mut self, e: u32, maintenant: Instant, grace: Duration) {
        debug_assert!(self.cles(e).is_some(), "bascule vers une époque absente");
        self.emission = e;
        for (c, fin) in &mut self.liste {
            if c.numero < e && fin.is_none() {
                *fin = Some(maintenant + grace);
            }
        }
    }

    /// Efface les époques échues.
    pub(crate) fn purger(&mut self, maintenant: Instant) {
        let em = self.emission;
        self.liste.retain(|(c, fin)| c.numero == em || fin.is_none_or(|t| maintenant < t));
    }

    /// Prochain effacement prévu.
    pub(crate) fn prochaine_echeance(&self) -> Option<Instant> {
        self.liste.iter().filter_map(|(_, fin)| *fin).min()
    }

    pub(crate) fn cles(&self, e: u32) -> Option<Arc<ClesEpoque>> {
        self.liste.iter().find(|(c, _)| c.numero == e).map(|(c, _)| Arc::clone(c))
    }

    /// Datagrammes : l'octet de poids faible suffit, deux époques consécutives au plus.
    pub(crate) fn par_octet(&self, b: u8) -> Option<Arc<ClesEpoque>> {
        self.liste.iter().find(|(c, _)| c.numero as u8 == b).map(|(c, _)| Arc::clone(c))
    }

    #[cfg(test)]
    pub(crate) fn numeros(&self) -> Vec<u32> {
        self.liste.iter().map(|(c, _)| c.numero).collect()
    }
}

/// Messages du canal de contrôle (le flux de la poignée de main, gardé ouvert).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Controle {
    /// I → R : clés publiques éphémères du pas vers l'époque `epoque`.
    Avance { epoque: u32, x25519: [u8; 32], mlkem: Vec<u8>, frodo: Vec<u8> },
    /// R → I : sa clé publique X25519, les chiffrés, et la preuve qu'il a la nouvelle racine.
    Accuse { epoque: u32, x25519: [u8; 32], mlkem: Vec<u8>, frodo: Vec<u8>, confirmation: [u8; 32] },
    /// I → R : I émet désormais dans `epoque`, et prouve qu'il a la même racine.
    Bascule { epoque: u32, confirmation: [u8; 32] },
}

impl Controle {
    pub(crate) fn encoder(&self) -> Vec<u8> {
        let mut e = Ecrivain::new();
        match self {
            Self::Avance { epoque, x25519, mlkem, frodo } => {
                e.u8(T_AVANCE).u32(*epoque).octets(x25519).octets(mlkem).octets(frodo);
            }
            Self::Accuse { epoque, x25519, mlkem, frodo, confirmation } => {
                e.u8(T_ACCUSE).u32(*epoque).octets(x25519).octets(mlkem).octets(frodo).octets(confirmation);
            }
            Self::Bascule { epoque, confirmation } => {
                e.u8(T_BASCULE).u32(*epoque).octets(confirmation);
            }
        }
        e.fin().to_vec()
    }

    /// Tailles exactes, aucun octet de trop.
    pub(crate) fn decoder(b: &[u8]) -> Result<Self, &'static str> {
        let mut l = Lecteur::new(b);
        let m = (|| {
            let t = l.u8()?;
            let epoque = l.u32()?;
            Some(match t {
                T_AVANCE => Self::Avance { epoque, x25519: l.tableau()?, mlkem: l.octets(kem::mlkem::TAILLE_PUBLIQUE)?.to_vec(), frodo: l.octets(kem::frodo::TAILLE_PUBLIQUE)?.to_vec() },
                T_ACCUSE => Self::Accuse {
                    epoque,
                    x25519: l.tableau()?,
                    mlkem: l.octets(kem::mlkem::TAILLE_CHIFFRE)?.to_vec(),
                    frodo: l.octets(kem::frodo::TAILLE_CHIFFRE)?.to_vec(),
                    confirmation: l.tableau()?,
                },
                T_BASCULE => Self::Bascule { epoque, confirmation: l.tableau()? },
                _ => return None,
            })
        })();
        match m {
            Some(m) if l.fini() => Ok(m),
            _ => Err("controle-illisible"),
        }
    }
}

/// Éphémères de l'initiateur pour un pas en cours.
pub(crate) struct Avance {
    epoque: u32,
    x: kem::x25519::Ephemere,
    m: kem::mlkem::Dechiffreur,
    f: kem::frodo::Dechiffreur,
    x_pub: [u8; 32],
    m_pub: Vec<u8>,
    f_pub: Vec<u8>,
}

/// Initiateur : nouvelles clés éphémères pour aller vers l'époque `epoque`.
pub(crate) fn preparer(epoque: u32) -> (Avance, Controle) {
    let (x, x_pub) = kem::x25519::Ephemere::generer();
    let (m, m_pub) = kem::mlkem::generer();
    let (f, f_pub) = kem::frodo::generer();
    let message = Controle::Avance { epoque, x25519: x_pub, mlkem: m_pub.clone(), frodo: f_pub.clone() };
    (Avance { epoque, x, m, f, x_pub, m_pub, f_pub }, message)
}

/// Répondeur : répond à `AVANCE(attendue)` ; rend l'accusé et la nouvelle racine.
pub(crate) fn repondre(racine: &Secret<64>, id_session: &[u8; 32], attendue: u32, m: &Controle) -> Result<(Controle, Secret<64>), &'static str> {
    let Controle::Avance { epoque, x25519: x_i, mlkem: m_i, frodo: f_i } = m else {
        return Err("controle-inattendu");
    };
    if *epoque != attendue {
        return Err("hors-sequence");
    }
    let (x, x_r) = kem::x25519::Ephemere::generer();
    let ss_x = x.partager(x_i).ok_or("x25519")?;
    let (m_r, ss_m) = kem::mlkem::encapsuler(m_i).ok_or("ml-kem")?;
    let (f_r, ss_f) = kem::frodo::encapsuler(f_i).ok_or("frodokem")?;
    let p = Publiques { x_i, m_i, f_i, x_r: &x_r, m_r: &m_r, f_r: &f_r };
    let nouvelle = nouvelle_racine(racine, id_session, attendue, &p, [&ss_x, &ss_m, &ss_f]);
    let confirmation = *confirmer(&nouvelle, "tunnel/v1/ratchet/accuse", attendue).octets();
    Ok((Controle::Accuse { epoque: attendue, x25519: x_r, mlkem: m_r, frodo: f_r, confirmation }, nouvelle))
}

/// Initiateur : nouvelle racine depuis l'accusé (confirmation vérifiée), et la bascule à envoyer.
pub(crate) fn conclure(racine: &Secret<64>, id_session: &[u8; 32], a: Avance, m: &Controle) -> Result<(Secret<64>, Controle), &'static str> {
    let Controle::Accuse { epoque, x25519: x_r, mlkem: m_r, frodo: f_r, confirmation } = m else {
        return Err("controle-inattendu");
    };
    if *epoque != a.epoque {
        return Err("hors-sequence");
    }
    let ss_x = a.x.partager(x_r).ok_or("x25519")?;
    let ss_m = a.m.decapsuler(m_r).ok_or("ml-kem")?;
    let ss_f = a.f.decapsuler(f_r).ok_or("frodokem")?;
    let p = Publiques { x_i: &a.x_pub, m_i: &a.m_pub, f_i: &a.f_pub, x_r, m_r, f_r };
    let nouvelle = nouvelle_racine(racine, id_session, a.epoque, &p, [&ss_x, &ss_m, &ss_f]);
    if !confirmer(&nouvelle, "tunnel/v1/ratchet/accuse", a.epoque).egal(&Secret::depuis(confirmation).expect("32 octets")) {
        return Err("confirmation");
    }
    let bascule = Controle::Bascule { epoque: a.epoque, confirmation: *confirmer(&nouvelle, "tunnel/v1/ratchet/bascule", a.epoque).octets() };
    Ok((nouvelle, bascule))
}

/// Répondeur : la bascule annoncée est-elle celle de la racine qu'il a calculée ?
pub(crate) fn verifier_bascule(racine: &Secret<64>, attendue: u32, m: &Controle) -> Result<(), &'static str> {
    let Controle::Bascule { epoque, confirmation } = m else {
        return Err("controle-inattendu");
    };
    if *epoque != attendue {
        return Err("hors-sequence");
    }
    if !confirmer(racine, "tunnel/v1/ratchet/bascule", attendue).egal(&Secret::depuis(confirmation).expect("32 octets")) {
        return Err("confirmation");
    }
    Ok(())
}

fn confirmer(racine: &Secret<64>, etiquette: &str, epoque: u32) -> Secret<32> {
    let mut c = Secret::<32>::zero();
    kdf::deriver(etiquette, &epoque.to_be_bytes(), &[&racine.octets()[..]], c.octets_mut());
    c
}

/// Données publiques d'un pas, dans l'ordre du contrat.
struct Publiques<'a> {
    x_i: &'a [u8; 32],
    m_i: &'a [u8],
    f_i: &'a [u8],
    x_r: &'a [u8; 32],
    m_r: &'a [u8],
    f_r: &'a [u8],
}

fn nouvelle_racine(racine: &Secret<64>, id_session: &[u8; 32], epoque: u32, p: &Publiques<'_>, secrets: [&Secret<32>; 3]) -> Secret<64> {
    let e = epoque.to_be_bytes();
    let liaison: [&[u8]; 8] = [id_session, &e, p.x_i, p.m_i, p.f_i, p.x_r, p.m_r, p.f_r];
    let [sx, sm, sf] = secrets;
    kem::combiner("tunnel/v1/ratchet", &liaison, &[&racine.octets()[..], sx.octets(), sm.octets(), sf.octets()])
}

/// Canal de contrôle : une clé par sens (fixe pour la session : il ne porte que du public), un
/// compteur par sens en nonce. Trame : `[longueur u32 BE][chiffré]`.
pub(crate) struct Canal {
    envoi: Boite,
    reception: Boite,
    n_envoi: u64,
    n_reception: u64,
}

fn nonce(n: u64) -> [u8; TAILLE_NONCE] {
    let mut b = [0u8; TAILLE_NONCE];
    b[..8].copy_from_slice(&n.to_le_bytes());
    b
}

impl Canal {
    pub(crate) fn new(role: Role, racine0: &Secret<64>, id_session: &[u8; 32]) -> Self {
        let d = |etiquette: &str| {
            let mut s = Secret::<32>::zero();
            kdf::deriver(etiquette, id_session, &[&racine0.octets()[..]], s.octets_mut());
            s
        };
        let (ir, ri) = (d("tunnel/v1/controle/ir"), d("tunnel/v1/controle/ri"));
        let (envoi, reception) = match role {
            Role::Initiateur => (ir, ri),
            Role::Repondeur => (ri, ir),
        };
        Self { envoi: Boite::new(&envoi), reception: Boite::new(&reception), n_envoi: 0, n_reception: 0 }
    }

    /// Trame complète, préfixe de longueur compris.
    pub(crate) fn sceller(&mut self, m: &Controle) -> Vec<u8> {
        let chiffre = self.envoi.sceller_avec(&nonce(self.n_envoi), AD_CONTROLE, &m.encoder());
        // 2^64 trames : hors d'atteinte ; jamais deux fois le même nonce.
        self.n_envoi = self.n_envoi.checked_add(1).expect("compteur de contrôle épuisé");
        let mut t = Vec::with_capacity(4 + chiffre.len());
        t.extend_from_slice(&u32::try_from(chiffre.len()).expect("< 4 Gio").to_be_bytes());
        t.extend_from_slice(&chiffre);
        t
    }

    /// `chiffre` : la trame SANS son préfixe de longueur.
    pub(crate) fn ouvrir(&mut self, chiffre: &[u8]) -> Result<Controle, &'static str> {
        let clair = self.reception.ouvrir_avec(&nonce(self.n_reception), AD_CONTROLE, chiffre).ok_or("controle-altere")?;
        self.n_reception = self.n_reception.checked_add(1).ok_or("controle-epuise")?;
        Controle::decoder(&clair)
    }
}

/// Réglages du ratchet d'une session (les tests les raccourcissent).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reglages {
    pub(crate) rythme: Duration,
    pub(crate) grace: Duration,
    pub(crate) delai_controle: Duration,
}

impl Reglages {
    pub(crate) fn par_defaut() -> Self {
        let rythme = if crate::profil::profil_jetable() { RYTHME_JETABLE } else { RYTHME };
        Self { rythme, grace: GRACE, delai_controle: DELAI_CONTROLE }
    }
}

/// État partagé entre la session (`Lien`) et la tâche du ratchet.
pub(crate) struct EtatRatchet {
    pub(crate) epoques: Mutex<Epoques>,
    /// Du trafic depuis le dernier pas (sinon, pas de pas : rien à protéger).
    pub(crate) trafic: AtomicBool,
    /// Demande un pas tout de suite. Outil de test : sinon, un pas part toutes les `RYTHME` de trafic.
    pub(crate) declencheur: tokio::sync::Notify,
    /// Motif de la panne qui a fermé la session, s'il y en a une.
    pub(crate) echec: OnceLock<&'static str>,
    #[cfg(test)]
    pub(crate) sabotage: std::sync::atomic::AtomicU8,
}

/// Sabotages de test (`EtatRatchet::sabotage`), consommés au pas suivant ; sans effet hors tests.
pub(crate) mod sabotage {
    /// L'initiateur altère un octet de sa trame AVANCE.
    pub(crate) const AVANCE_ALTEREE: u8 = 1;
    /// L'initiateur envoie une BASCULE dont la confirmation est fausse.
    pub(crate) const BASCULE_FAUSSE: u8 = 2;
    /// Le répondeur ne répond pas à l'AVANCE.
    pub(crate) const MUET: u8 = 3;
    /// L'initiateur annonce une trame plus longue que `TRAME_MAX`.
    pub(crate) const TRAME_GEANTE: u8 = 4;
}

impl EtatRatchet {
    pub(crate) fn new(e0: ClesEpoque) -> Self {
        Self {
            epoques: Mutex::new(Epoques::new(e0)),
            trafic: AtomicBool::new(false),
            declencheur: tokio::sync::Notify::new(),
            echec: OnceLock::new(),
            #[cfg(test)]
            sabotage: std::sync::atomic::AtomicU8::new(0),
        }
    }

    pub(crate) fn epoques(&self) -> std::sync::MutexGuard<'_, Epoques> {
        // Aucune section critique ne peut paniquer à moitié : l'état reste cohérent.
        self.epoques.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn noter_trafic(&self) {
        self.trafic.store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn saboter(&self, quoi: u8) -> bool {
        self.sabotage.compare_exchange(quoi, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok()
    }
    #[cfg(not(test))]
    fn saboter(&self, _quoi: u8) -> bool {
        false
    }
}

/// Lit une trame ; `Ok(None)` : le flux est fini, même au milieu d'une trame, ou la connexion perdue
/// (voir `controle_fini`).
pub(crate) async fn lire_trame<R: AsyncRead + Unpin>(mut r: R) -> (R, Result<Option<Vec<u8>>, &'static str>) {
    let mut n = [0u8; 4];
    if r.read_exact(&mut n).await.is_err() {
        return (r, Ok(None));
    }
    let n = u32::from_be_bytes(n) as usize;
    if n > TRAME_MAX {
        return (r, Err("controle-trop-long"));
    }
    let mut v = vec![0u8; n];
    let res = match r.read_exact(&mut v).await {
        Ok(_) => Ok(Some(v)),
        Err(_) => Ok(None),
    };
    (r, res)
}

/// Écrit une trame ; `false` si le flux ne prend plus rien (voir `controle_fini`).
async fn ecrire_trame<W: AsyncWrite + Unpin>(w: &mut W, t: &[u8]) -> bool {
    w.write_all(t).await.is_ok() && w.flush().await.is_ok()
}

/// Profil jetable (e2e) seulement : une ligne par pas terminé, que les scénarios comptent. Jamais
/// en production (`profil_jetable` y est toujours faux).
fn journal_de_test(role: Role, epoque: u32) {
    if crate::profil::profil_jetable() {
        eprintln!("ghost link [profil jetable] : ratchet : époque {epoque} ({role:?})");
    }
}

fn copie(s: &Secret<64>) -> Secret<64> {
    Secret::depuis(s.octets()).expect("64 octets")
}

async fn calcul<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, &'static str> {
    // FrodoKEM coûte des millisecondes (davantage en développement) : hors des fils d'entrée-sortie.
    tokio::task::spawn_blocking(f).await.map_err(|_| "calcul-interrompu")
}

/// Le flux de contrôle ne sert plus (fini, ou plus rien ne s'y écrit). C'est la fin normale de la
/// session si la connexion se ferme aussi : `fermee` le dit, après un court répit. Sinon c'est une
/// panne : les clés ne seraient plus jamais renouvelées, et personne ne le saurait.
async fn controle_fini(arret: &mut tokio::sync::oneshot::Receiver<()>, fermee: impl std::future::Future<Output = bool>) -> Result<(), &'static str> {
    tokio::select! {
        _ = arret => Ok(()),
        oui = fermee => if oui { Ok(()) } else { Err("controle-fini") },
    }
}

/// Mène les pas du ratchet sur le flux de contrôle jusqu'à la fin de la session (`arret` lâché
/// avec le dernier `Lien`, ou flux et connexion fermés : voir `controle_fini`). `Err(motif)` : trame
/// illisible, inattendue ou hors bornes, confirmation fausse, accusé qui n'arrive pas, ou flux fini
/// sur une connexion vivante : la session doit être fermée.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn mener<W, R, F>(role: Role, racine0: Secret<64>, id_session: [u8; 32], etat: Arc<EtatRatchet>, mut w: W, r: R, reglages: Reglages, mut arret: tokio::sync::oneshot::Receiver<()>, fermee: F) -> Result<(), &'static str>
where
    F: std::future::Future<Output = bool> + Send,
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut canal = Canal::new(role, &racine0, &id_session);
    let mut racine = racine0;
    // Dernière époque connue des deux côtés.
    let mut e: u32 = 0;
    let mut prochain = Instant::now() + reglages.rythme;
    // Initiateur : pas en cours et son échéance. Répondeur : une BASCULE est attendue.
    let mut en_cours: Option<(Avance, Instant)> = None;
    let mut bascule_attendue = false;
    let mut lecture = Box::pin(lire_trame(r));
    loop {
        let purge = etat.epoques().prochaine_echeance();
        let mut reveil = purge.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        if role == Role::Initiateur {
            reveil = reveil.min(en_cours.as_ref().map_or(prochain, |(_, t)| *t));
        }
        tokio::select! {
            _ = &mut arret => return Ok(()),
            _ = tokio::time::sleep_until(reveil.into()) => {}
            _ = etat.declencheur.notified(), if role == Role::Initiateur && en_cours.is_none() => {
                prochain = Instant::now();
                etat.noter_trafic();
            }
            (r, lu) = &mut lecture => {
                lecture = Box::pin(lire_trame(r));
                let Some(trame) = lu? else { return controle_fini(&mut arret, fermee).await };
                let m = canal.ouvrir(&trame)?;
                match role {
                    Role::Initiateur => {
                        let Some((a, _)) = en_cours.take() else { return Err("controle-inattendu") };
                        let (r0, id) = (copie(&racine), id_session);
                        let (nouvelle, bascule) = calcul(move || conclure(&r0, &id, a, &m)).await??;
                        racine = nouvelle;
                        e += 1;
                        {
                            let mut ep = etat.epoques();
                            ep.installer(ClesEpoque::deriver(role, &racine, &id_session, e));
                            ep.basculer(e, Instant::now(), reglages.grace);
                        }
                        let bascule = if etat.saboter(sabotage::BASCULE_FAUSSE) { Controle::Bascule { epoque: e, confirmation: [0; 32] } } else { bascule };
                        if !ecrire_trame(&mut w, &canal.sceller(&bascule)).await {
                            return controle_fini(&mut arret, fermee).await;
                        }
                        journal_de_test(role, e);
                        prochain = Instant::now() + reglages.rythme;
                    }
                    Role::Repondeur if !bascule_attendue => {
                        if etat.saboter(sabotage::MUET) {
                            continue;
                        }
                        let (r0, id, suivante) = (copie(&racine), id_session, e + 1);
                        let (accuse, nouvelle) = calcul(move || repondre(&r0, &id, suivante, &m)).await??;
                        racine = nouvelle;
                        etat.epoques().installer(ClesEpoque::deriver(role, &racine, &id_session, suivante));
                        bascule_attendue = true;
                        if !ecrire_trame(&mut w, &canal.sceller(&accuse)).await {
                            return controle_fini(&mut arret, fermee).await;
                        }
                    }
                    Role::Repondeur => {
                        verifier_bascule(&racine, e + 1, &m)?;
                        e += 1;
                        etat.epoques().basculer(e, Instant::now(), reglages.grace);
                        bascule_attendue = false;
                        journal_de_test(role, e);
                    }
                }
            }
        }
        let maintenant = Instant::now();
        etat.epoques().purger(maintenant);
        if role != Role::Initiateur {
            continue;
        }
        if let Some((_, echeance)) = &en_cours {
            if maintenant >= *echeance {
                return Err(SANS_REPONSE);
            }
            continue;
        }
        if maintenant < prochain {
            continue;
        }
        prochain = maintenant + reglages.rythme;
        if !etat.trafic.swap(false, Ordering::Relaxed) {
            continue;
        }
        let suivante = e + 1;
        let (a, avance) = calcul(move || preparer(suivante)).await?;
        let mut trame = canal.sceller(&avance);
        if etat.saboter(sabotage::AVANCE_ALTEREE) {
            trame[40] ^= 1;
        }
        if etat.saboter(sabotage::TRAME_GEANTE) {
            trame[..4].copy_from_slice(&(TRAME_MAX as u32 + 1).to_be_bytes());
        }
        if !ecrire_trame(&mut w, &trame).await {
            return controle_fini(&mut arret, fermee).await;
        }
        en_cours = Some((a, Instant::now() + reglages.delai_controle));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn racine() -> Secret<64> {
        Secret::<64>::aleatoire()
    }

    fn pas_complet(r0: &Secret<64>, id: &[u8; 32], e: u32) -> (Secret<64>, Secret<64>) {
        let (a, avance) = preparer(e);
        let (accuse, r_r) = repondre(r0, id, e, &avance).expect("réponse");
        let (r_i, bascule) = conclure(r0, id, a, &accuse).expect("conclusion");
        verifier_bascule(&r_r, e, &bascule).expect("bascule");
        (r_i, r_r)
    }

    /// Flux de contrôle d'un pair hostile. Courts, les messages restent illisibles et le lecteur doit le dire ;
    /// entiers, ils vont jusqu'aux clés et aux chiffrés qu'il choisit (lent, donc peu d'entrées).
    #[test]
    fn c9_fuzz_canal_de_controle() {
        let (r0, id) = (racine(), [4; 32]);
        let (a, avance) = preparer(1);
        let (accuse, _) = repondre(&r0, &id, 1, &avance).unwrap();
        let (_, bascule) = conclure(&r0, &id, a, &accuse).unwrap();
        let trame = |m: &Controle| {
            let c = m.encoder();
            [&(c.len() as u32).to_be_bytes()[..], &c].concat()
        };
        let (avance, accuse, bascule) = (trame(&avance), trame(&accuse), trame(&bascule));
        let bornes = [TRAME_MAX as u64, TRAME_MAX as u64 + 1, avance.len() as u64 - 4, accuse.len() as u64 - 4, 37];
        let courtes = [bascule.repeat(3), [&bascule[..], &avance[..200]].concat(), accuse[..100].to_vec()];
        crate::lecteurs::campagne("controle", 0x72_65_73_06, &courtes, 100_000, &bornes);
        let entieres = [avance.clone(), accuse.clone(), [&avance[..], &bascule].concat()];
        crate::lecteurs::campagne("controle", 0x72_65_73_07, &entieres, 100, &bornes);
    }

    #[test]
    fn p6_le_delai_de_l_accuse_depasse_l_inactivite_quic() {
        // Une coupure réseau plus courte que l'inactivité QUIC ne coupe pas la connexion : elle ne
        // doit pas couper la session au nom du ratchet, ni être annoncée comme une perturbation.
        // Pendant une vraie coupure, la connexion doit mourir d'inactivité AVANT l'échéance de
        // l'accusé (marge de 30 s : l'accusé arrive normalement en moins d'une seconde).
        assert!(
            DELAI_CONTROLE >= crate::net::INACTIVITE_MAX_QUIC + Duration::from_secs(30),
            "délai de l'accusé {DELAI_CONTROLE:?} trop court face à l'inactivité QUIC {:?}",
            crate::net::INACTIVITE_MAX_QUIC
        );
        assert_eq!(Reglages::par_defaut().delai_controle, DELAI_CONTROLE);
    }

    #[test]
    fn p6_tailles_frodo_et_ml_kem_conformes_aux_constantes() {
        let (_, f_pub) = kem::frodo::generer();
        assert_eq!(f_pub.len(), kem::frodo::TAILLE_PUBLIQUE);
        let (f_ct, _) = kem::frodo::encapsuler(&f_pub).unwrap();
        assert_eq!(f_ct.len(), kem::frodo::TAILLE_CHIFFRE);
        let (_, m_pub) = kem::mlkem::generer();
        assert_eq!(m_pub.len(), kem::mlkem::TAILLE_PUBLIQUE);
        let (m_ct, _) = kem::mlkem::encapsuler(&m_pub).unwrap();
        assert_eq!(m_ct.len(), kem::mlkem::TAILLE_CHIFFRE);
    }

    #[test]
    fn p6_un_pas_donne_la_meme_racine_des_deux_cotes_et_une_racine_neuve() {
        let (r0, id) = (racine(), [7u8; 32]);
        let (r_i, r_r) = pas_complet(&r0, &id, 1);
        assert!(r_i.egal(&r_r));
        assert!(!r_i.egal(&r0));
        // Deux pas depuis la même racine : éphémères frais, racines différentes.
        let (r_i2, _) = pas_complet(&r0, &id, 1);
        assert!(!r_i.egal(&r_i2));
        // Et la chaîne continue.
        let (r2_i, r2_r) = pas_complet(&r_i, &id, 2);
        assert!(r2_i.egal(&r2_r) && !r2_i.egal(&r_i));
    }

    #[test]
    fn p6_chaque_secret_et_chaque_donnee_publique_comptent() {
        let (r0, id) = (racine(), [3u8; 32]);
        let (x_i, x_r) = ([1u8; 32], [2u8; 32]);
        let (m_i, m_r, f_i, f_r) = (vec![3u8; 1568], vec![4u8; 1568], vec![5u8; 21_520], vec![6u8; 21_696]);
        let s: Vec<Secret<32>> = (0..3).map(|i| Secret::depuis(&[10 + i as u8; 32]).unwrap()).collect();
        let p = Publiques { x_i: &x_i, m_i: &m_i, f_i: &f_i, x_r: &x_r, m_r: &m_r, f_r: &f_r };
        let base = nouvelle_racine(&r0, &id, 1, &p, [&s[0], &s[1], &s[2]]);
        // Chaque secret.
        for i in 0..3 {
            let mut t: Vec<Secret<32>> = s.iter().map(|x| Secret::depuis(x.octets()).unwrap()).collect();
            t[i].octets_mut()[0] ^= 1;
            assert!(!base.egal(&nouvelle_racine(&r0, &id, 1, &p, [&t[0], &t[1], &t[2]])), "secret {i}");
        }
        // L'ancienne racine.
        let mut r0b = Secret::<64>::depuis(r0.octets()).unwrap();
        r0b.octets_mut()[63] ^= 1;
        assert!(!base.egal(&nouvelle_racine(&r0b, &id, 1, &p, [&s[0], &s[1], &s[2]])));
        // Le numéro d'époque et l'identifiant de session.
        assert!(!base.egal(&nouvelle_racine(&r0, &id, 2, &p, [&s[0], &s[1], &s[2]])));
        assert!(!base.egal(&nouvelle_racine(&r0, &[4u8; 32], 1, &p, [&s[0], &s[1], &s[2]])));
        // Chaque donnée publique.
        let (x2, m2, f2) = ([9u8; 32], vec![9u8; 1568], vec![9u8; 21_520]);
        let variantes = [
            Publiques { x_i: &x2, ..p_clone(&p) },
            Publiques { m_i: &m2, ..p_clone(&p) },
            Publiques { f_i: &f2, ..p_clone(&p) },
            Publiques { x_r: &x2, ..p_clone(&p) },
            Publiques { m_r: &m2, ..p_clone(&p) },
            Publiques { f_r: &f2, ..p_clone(&p) },
        ];
        for (i, v) in variantes.iter().enumerate() {
            assert!(!base.egal(&nouvelle_racine(&r0, &id, 1, v, [&s[0], &s[1], &s[2]])), "donnée publique {i}");
        }
    }

    fn p_clone<'a>(p: &Publiques<'a>) -> Publiques<'a> {
        Publiques { x_i: p.x_i, m_i: p.m_i, f_i: p.f_i, x_r: p.x_r, m_r: p.m_r, f_r: p.f_r }
    }

    #[test]
    fn p6_un_accuse_altere_ou_hors_sequence_est_refuse() {
        let (r0, id) = (racine(), [5u8; 32]);
        // Chiffré ML-KEM altéré : la décapsulation « réussit » (rejet implicite) mais la racine
        // diffère ; seule la confirmation le révèle.
        let (a, avance) = preparer(1);
        let (accuse, _) = repondre(&r0, &id, 1, &avance).unwrap();
        let Controle::Accuse { epoque, x25519, mut mlkem, frodo, confirmation } = accuse else { panic!() };
        mlkem[0] ^= 1;
        let altere = Controle::Accuse { epoque, x25519, mlkem, frodo, confirmation };
        assert_eq!(conclure(&r0, &id, a, &altere).err(), Some("confirmation"));
        // FrodoKEM altéré.
        let (a, avance) = preparer(1);
        let (accuse, _) = repondre(&r0, &id, 1, &avance).unwrap();
        let Controle::Accuse { epoque, x25519, mlkem, mut frodo, confirmation } = accuse else { panic!() };
        frodo[100] ^= 1;
        assert_eq!(conclure(&r0, &id, a, &Controle::Accuse { epoque, x25519, mlkem, frodo, confirmation }).err(), Some("confirmation"));
        // Accusé d'une autre époque, ou autre message.
        let (a, avance) = preparer(1);
        let (accuse, _) = repondre(&r0, &id, 1, &avance).unwrap();
        let Controle::Accuse { x25519, mlkem, frodo, confirmation, .. } = accuse else { panic!() };
        assert!(conclure(&r0, &id, a, &Controle::Accuse { epoque: 2, x25519, mlkem, frodo, confirmation }).is_err());
        let (a, _) = preparer(1);
        assert!(conclure(&r0, &id, a, &Controle::Bascule { epoque: 1, confirmation: [0; 32] }).is_err());
        // Le répondeur refuse une avance hors séquence, et une bascule fausse.
        let (_, avance) = preparer(3);
        assert!(repondre(&r0, &id, 1, &avance).is_err());
        let (a, avance) = preparer(1);
        let (accuse, r_r) = repondre(&r0, &id, 1, &avance).unwrap();
        let (_, bascule) = conclure(&r0, &id, a, &accuse).unwrap();
        let Controle::Bascule { mut confirmation, .. } = bascule else { panic!() };
        assert!(verifier_bascule(&r_r, 2, &Controle::Bascule { epoque: 2, confirmation }).is_err());
        confirmation[0] ^= 1;
        assert!(verifier_bascule(&r_r, 1, &Controle::Bascule { epoque: 1, confirmation }).is_err());
    }

    #[test]
    fn p6_les_cles_d_epoque_sont_croisees_et_distinctes() {
        let (r, id) = (racine(), [1u8; 32]);
        let i = ClesEpoque::deriver(Role::Initiateur, &r, &id, 4);
        let rr = ClesEpoque::deriver(Role::Repondeur, &r, &id, 4);
        assert!(i.flux_envoi.egal(&rr.flux_reception) && i.flux_reception.egal(&rr.flux_envoi));
        assert!(!i.flux_envoi.egal(&i.flux_reception), "un sens = une clé");
        let d = i.dgram_envoi.sceller(b"voix").unwrap();
        assert_eq!(rr.dgram_reception.ouvrir(&d).as_deref().map(|v| v.as_slice()), Some(&b"voix"[..]));
        assert!(i.dgram_reception.ouvrir(&i.dgram_envoi.sceller(b"x").unwrap()).is_none(), "datagrammes : un sens = une clé");
        // Autre époque, autre session : autres clés.
        assert!(!ClesEpoque::deriver(Role::Initiateur, &r, &id, 5).flux_envoi.egal(&i.flux_envoi));
        assert!(!ClesEpoque::deriver(Role::Initiateur, &r, &[2u8; 32], 4).flux_envoi.egal(&i.flux_envoi));
        assert_eq!(i.numero, 4);
    }

    #[test]
    fn p6_deux_epoques_au_plus_et_effacement_apres_la_grace() {
        let (r, id) = (racine(), [1u8; 32]);
        let k = |n| ClesEpoque::deriver(Role::Initiateur, &r, &id, n);
        let mut e = Epoques::new(k(0));
        assert_eq!(e.emission().numero, 0);
        e.installer(k(1));
        assert!(e.cles(0).is_some() && e.cles(1).is_some());
        assert_eq!(e.emission().numero, 0, "installer ne bascule pas");
        let t = Instant::now();
        let grace = Duration::from_secs(120);
        e.basculer(1, t, grace);
        assert_eq!(e.emission().numero, 1);
        e.purger(t + grace - Duration::from_millis(1));
        assert!(e.cles(0).is_some(), "l'ancienne époque reste pendant la grâce");
        e.purger(t + grace);
        assert!(e.cles(0).is_none(), "puis elle est effacée");
        assert!(e.cles(1).is_some());
        // Une troisième époque chasse la plus ancienne, même en pleine grâce.
        e.installer(k(2));
        e.basculer(2, t, grace);
        e.installer(k(3));
        assert!(e.cles(1).is_none() && e.cles(2).is_some() && e.cles(3).is_some());
        assert_eq!(e.emission().numero, 2, "l'époque d'émission n'est jamais chassée");
        // Datagrammes : par l'octet de poids faible.
        assert_eq!(e.par_octet(3).map(|c| c.numero), Some(3));
        assert_eq!(e.par_octet(2).map(|c| c.numero), Some(2));
        assert!(e.par_octet(1).is_none());
        let mut grande = Epoques::new(k(255));
        grande.installer(k(256));
        assert_eq!(grande.par_octet(0).map(|c| c.numero), Some(256));
        assert_eq!(grande.par_octet(255).map(|c| c.numero), Some(255));
    }

    #[test]
    fn p6_messages_de_controle_aller_retour_et_bornes() {
        let (_, avance) = preparer(9);
        assert_eq!(Controle::decoder(&avance.encoder()).unwrap(), avance);
        let (accuse, _) = repondre(&racine(), &[0; 32], 9, &avance).unwrap();
        assert_eq!(Controle::decoder(&accuse.encoder()).unwrap(), accuse);
        let bascule = Controle::Bascule { epoque: 9, confirmation: [8; 32] };
        assert_eq!(Controle::decoder(&bascule.encoder()).unwrap(), bascule);
        // Hostiles : vide, type inconnu, tronqué à chaque longueur, octet de trop, tailles fausses.
        assert!(Controle::decoder(&[]).is_err());
        assert!(Controle::decoder(&[0, 0, 0, 0, 1]).is_err());
        assert!(Controle::decoder(&[42]).is_err());
        for m in [&avance, &accuse, &bascule] {
            let b = m.encoder();
            for n in 0..b.len() {
                assert!(Controle::decoder(&b[..n]).is_err(), "tronqué à {n}");
            }
            let mut plus = b.clone();
            plus.push(0);
            assert!(Controle::decoder(&plus).is_err(), "octet de trop");
        }
        let fausse = Controle::Avance { epoque: 1, x25519: [0; 32], mlkem: vec![0; 1567], frodo: vec![0; 21_520] };
        assert!(Controle::decoder(&fausse.encoder()).is_err(), "clé ML-KEM de mauvaise taille");
        let fausse = Controle::Accuse { epoque: 1, x25519: [0; 32], mlkem: vec![0; 1568], frodo: vec![0; 21_520], confirmation: [0; 32] };
        assert!(Controle::decoder(&fausse.encoder()).is_err(), "chiffré FrodoKEM de mauvaise taille");
    }

    #[test]
    fn p6_canal_de_controle_authentifie_ordonne_et_sans_rejeu() {
        let (r0, id) = (racine(), [6u8; 32]);
        let (mut ci, mut cr) = (Canal::new(Role::Initiateur, &r0, &id), Canal::new(Role::Repondeur, &r0, &id));
        let m1 = Controle::Bascule { epoque: 1, confirmation: [1; 32] };
        let m2 = Controle::Bascule { epoque: 2, confirmation: [2; 32] };
        let t1 = ci.sceller(&m1);
        let t2 = ci.sceller(&m2);
        assert_eq!(u32::from_be_bytes(t1[..4].try_into().unwrap()) as usize, t1.len() - 4);
        // Dans le désordre : refusé (le compteur attendu est celui de t1).
        assert!(Canal::new(Role::Repondeur, &r0, &id).ouvrir(&t2[4..]).is_err());
        assert_eq!(cr.ouvrir(&t1[4..]).unwrap(), m1);
        // Rejeu : refusé.
        assert!(cr.ouvrir(&t1[4..]).is_err());
        let mut cr2 = Canal::new(Role::Repondeur, &r0, &id);
        let _ = cr2.ouvrir(&t1[4..]).unwrap();
        assert_eq!(cr2.ouvrir(&t2[4..]).unwrap(), m2);
        // Altéré, ou scellé dans l'autre sens : refusé.
        let mut t3 = ci.sceller(&m1);
        t3[10] ^= 1;
        assert!(Canal::new(Role::Repondeur, &r0, &id).ouvrir(&t3[4..]).is_err());
        let propre = Canal::new(Role::Repondeur, &r0, &id).sceller(&m1);
        assert!(Canal::new(Role::Repondeur, &r0, &id).ouvrir(&propre[4..]).is_err(), "sa propre trame ne s'ouvre pas");
        // Autre session : refusé.
        assert!(Canal::new(Role::Repondeur, &racine(), &id).ouvrir(&Canal::new(Role::Initiateur, &r0, &id).sceller(&m1)[4..]).is_err());
    }

    // ---- Tâche du ratchet, sur des tuyaux en mémoire ----

    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    type Tache = JoinHandle<Result<(), &'static str>>;

    struct Banc {
        i: Arc<EtatRatchet>,
        r: Arc<EtatRatchet>,
        arret_i: Option<oneshot::Sender<()>>,
        arret_r: Option<oneshot::Sender<()>>,
        tache_i: Tache,
        tache_r: Tache,
    }

    fn reglages(rythme_ms: u64, grace_ms: u64, delai_ms: u64) -> Reglages {
        Reglages { rythme: Duration::from_millis(rythme_ms), grace: Duration::from_millis(grace_ms), delai_controle: Duration::from_millis(delai_ms) }
    }

    fn etat(role: Role, racine: &Secret<64>, id: &[u8; 32]) -> Arc<EtatRatchet> {
        Arc::new(EtatRatchet::new(ClesEpoque::deriver(role, racine, id, 0)))
    }

    fn banc(reg: Reglages) -> Banc {
        let (racine, id) = (racine(), [9u8; 32]);
        let (a, b) = tokio::io::duplex(1 << 20);
        let ((ra, wa), (rb, wb)) = (tokio::io::split(a), tokio::io::split(b));
        let (i, r) = (etat(Role::Initiateur, &racine, &id), etat(Role::Repondeur, &racine, &id));
        let ((ti, ai), (tr, ar)) = (oneshot::channel(), oneshot::channel());
        let tache_i = tokio::spawn(mener(Role::Initiateur, copie(&racine), id, i.clone(), wa, ra, reg, ai, async { true }));
        let tache_r = tokio::spawn(mener(Role::Repondeur, racine, id, r.clone(), wb, rb, reg, ar, async { true }));
        Banc { i, r, arret_i: Some(ti), arret_r: Some(tr), tache_i, tache_r }
    }

    fn emission(e: &EtatRatchet) -> u32 {
        e.epoques().emission().numero
    }

    async fn jusqua(quoi: &str, mut f: impl FnMut() -> bool) {
        let limite = Instant::now() + Duration::from_secs(30);
        while !f() {
            assert!(Instant::now() < limite, "jamais arrivé : {quoi}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn fin(t: Tache) -> Result<(), &'static str> {
        tokio::time::timeout(Duration::from_secs(30), t).await.expect("la tâche ne s'arrête pas").expect("tâche paniquée")
    }

    fn croisees(i: &ClesEpoque, r: &ClesEpoque) -> bool {
        i.flux_envoi.egal(&r.flux_reception) && i.flux_reception.egal(&r.flux_envoi)
    }

    #[tokio::test]
    async fn p6_un_pas_bascule_les_deux_cotes_et_efface_l_ancienne_epoque() {
        let b = banc(reglages(3_600_000, 300, 30_000));
        let (e0_i, e0_r) = (b.i.epoques().emission(), b.r.epoques().emission());
        assert!(croisees(&e0_i, &e0_r));
        b.i.declencheur.notify_one();
        jusqua("les deux côtés émettent en 1", || emission(&b.i) == 1 && emission(&b.r) == 1).await;
        let (e1_i, e1_r) = (b.i.epoques().emission(), b.r.epoques().emission());
        assert!(croisees(&e1_i, &e1_r), "même racine des deux côtés");
        assert!(!e1_i.flux_envoi.egal(&e0_i.flux_envoi), "nouvelles clés");
        // Grâce : l'époque 0 reste lisible un moment, puis elle est effacée des deux côtés.
        assert_eq!(b.i.epoques().numeros(), vec![0, 1]);
        jusqua("époque 0 effacée", || b.i.epoques().numeros() == vec![1] && b.r.epoques().numeros() == vec![1]).await;
        // Second pas : la chaîne continue.
        b.i.declencheur.notify_one();
        jusqua("époque 2", || emission(&b.i) == 2 && emission(&b.r) == 2).await;
        assert!(croisees(&b.i.epoques().emission(), &b.r.epoques().emission()));
        assert!(!b.i.epoques().emission().flux_envoi.egal(&e1_i.flux_envoi));
        drop((b.arret_i, b.arret_r));
        assert_eq!(fin(b.tache_i).await, Ok(()));
        assert_eq!(fin(b.tache_r).await, Ok(()));
    }

    #[tokio::test]
    async fn p6_pas_de_pas_sans_trafic() {
        let b = banc(reglages(100, 50, 30_000));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!((emission(&b.i), emission(&b.r)), (0, 0), "session muette : aucun pas");
        // Du trafic côté répondeur ne fait pas avancer : seul l'initiateur mène.
        b.r.noter_trafic();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(emission(&b.i), 0);
        b.i.noter_trafic();
        jusqua("un pas après du trafic", || emission(&b.i) == 1 && emission(&b.r) == 1).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(emission(&b.i), 1, "plus de trafic : plus de pas");
    }

    async fn sabote(qui_i: bool, quoi: u8, reg: Reglages) -> (Result<(), &'static str>, Result<(), &'static str>) {
        let b = banc(reg);
        if qui_i {
            b.i.sabotage.store(quoi, Ordering::SeqCst);
        } else {
            b.r.sabotage.store(quoi, Ordering::SeqCst);
        }
        b.i.declencheur.notify_one();
        let (ri, rr) = (fin(b.tache_i).await, fin(b.tache_r).await);
        drop((b.arret_i, b.arret_r));
        (ri, rr)
    }

    #[tokio::test]
    async fn p6_une_trame_alteree_ou_geante_ou_une_bascule_fausse_ferment_la_session() {
        let reg = reglages(3_600_000, 300, 30_000);
        // Le répondeur détecte, échoue ; l'initiateur voit le flux se fermer (fin normale).
        assert_eq!(sabote(true, sabotage::AVANCE_ALTEREE, reg).await, (Ok(()), Err("controle-altere")));
        assert_eq!(sabote(true, sabotage::TRAME_GEANTE, reg).await, (Ok(()), Err("controle-trop-long")));
        assert_eq!(sabote(true, sabotage::BASCULE_FAUSSE, reg).await, (Ok(()), Err("confirmation")));
    }

    #[tokio::test]
    async fn p6_un_repondeur_muet_ferme_la_session_apres_le_delai() {
        let b = banc(reglages(3_600_000, 300, 400));
        b.r.sabotage.store(sabotage::MUET, Ordering::SeqCst);
        b.i.declencheur.notify_one();
        assert_eq!(fin(b.tache_i).await, Err("controle-sans-reponse"));
        assert_eq!(emission(&b.i), 0, "pas de bascule sans accusé");
        drop((b.arret_i, b.arret_r));
        assert_eq!(fin(b.tache_r).await, Ok(()));
    }

    /// Répondeur réel, initiateur joué à la main : trames hors séquence, rejeu, initiative inversée.
    async fn repondeur_seul(trames: impl FnOnce(&mut Canal, &[u8; 32], &Secret<64>) -> Vec<Vec<u8>>) -> Result<(), &'static str> {
        let (racine, id) = (racine(), [4u8; 32]);
        let (a, b) = tokio::io::duplex(1 << 20);
        let ((_ra, mut wa), (rb, wb)) = (tokio::io::split(a), tokio::io::split(b));
        let r = etat(Role::Repondeur, &racine, &id);
        let (_t, ar) = oneshot::channel();
        let mut canal = Canal::new(Role::Initiateur, &racine, &id);
        let a_envoyer = trames(&mut canal, &id, &racine);
        let tache = tokio::spawn(mener(Role::Repondeur, racine, id, r, wb, rb, reglages(3_600_000, 300, 30_000), ar, async { true }));
        for t in a_envoyer {
            let _ = wa.write_all(&t).await;
        }
        fin(tache).await
    }

    #[tokio::test]
    async fn p6_le_repondeur_refuse_les_trames_hors_sequence_et_rejouees() {
        // Une bascule sans pas en cours.
        let r = repondeur_seul(|c, _, _| vec![c.sceller(&Controle::Bascule { epoque: 1, confirmation: [0; 32] })]).await;
        assert_eq!(r, Err("controle-inattendu"));
        // Une avance qui saute une époque.
        let r = repondeur_seul(|c, _, _| vec![c.sceller(&preparer(2).1)]).await;
        assert_eq!(r, Err("hors-sequence"));
        // Une avance rejouée telle quelle (même trame chiffrée) : le compteur du canal la refuse.
        let r = repondeur_seul(|c, _, _| {
            let t = c.sceller(&preparer(1).1);
            vec![t.clone(), t]
        })
        .await;
        assert_eq!(r, Err("controle-altere"));
        // Une seconde avance au lieu de la bascule attendue.
        let r = repondeur_seul(|c, _, _| vec![c.sceller(&preparer(1).1), c.sceller(&preparer(2).1)]).await;
        assert_eq!(r, Err("controle-inattendu"));
        // Une trame scellée pour une autre session.
        let r = repondeur_seul(|_, id, _| vec![Canal::new(Role::Initiateur, &racine(), id).sceller(&preparer(1).1)]).await;
        assert_eq!(r, Err("controle-altere"));
    }

    /// L'initiateur émet en `e+1` dès l'accusé reçu : le répondeur doit savoir déchiffrer cette
    /// époque AVANT d'accuser, mais n'y émettre qu'après la bascule.
    #[tokio::test]
    async fn p6_le_repondeur_peut_dechiffrer_la_nouvelle_epoque_avant_d_accuser() {
        let (racine, id) = (racine(), [6u8; 32]);
        let (a, b) = tokio::io::duplex(1 << 20);
        let ((mut ra, mut wa), (rb, wb)) = (tokio::io::split(a), tokio::io::split(b));
        let r = etat(Role::Repondeur, &racine, &id);
        let (arret, ar) = oneshot::channel();
        let mut canal = Canal::new(Role::Initiateur, &racine, &id);
        let tache = tokio::spawn(mener(Role::Repondeur, copie(&racine), id, r.clone(), wb, rb, reglages(3_600_000, 300, 30_000), ar, async { true }));
        let (av, avance) = preparer(1);
        wa.write_all(&canal.sceller(&avance)).await.unwrap();
        let (_, lu) = lire_trame(&mut ra).await;
        let accuse = canal.ouvrir(&lu.unwrap().expect("accusé")).unwrap();
        assert!(r.epoques().cles(1).is_some(), "époque 1 installée avant l'accusé");
        assert_eq!(emission(&r), 0, "pas d'émission dans l'époque 1 avant la bascule");
        let (r1, bascule) = conclure(&racine, &id, av, &accuse).unwrap();
        assert!(croisees(&ClesEpoque::deriver(Role::Initiateur, &r1, &id, 1), &r.epoques().cles(1).unwrap()));
        wa.write_all(&canal.sceller(&bascule)).await.unwrap();
        jusqua("bascule du répondeur", || emission(&r) == 1).await;
        drop(arret);
        assert_eq!(fin(tache).await, Ok(()));
    }

    #[tokio::test]
    async fn p6_l_initiateur_refuse_une_trame_qu_il_n_attend_pas() {
        let (racine, id) = (racine(), [5u8; 32]);
        let (a, b) = tokio::io::duplex(1 << 20);
        let ((ra, wa), (_rb, mut wb)) = (tokio::io::split(a), tokio::io::split(b));
        let i = etat(Role::Initiateur, &racine, &id);
        let (_t, ai) = oneshot::channel();
        let mut canal = Canal::new(Role::Repondeur, &racine, &id);
        let (accuse, _) = repondre(&racine, &id, 1, &preparer(1).1).unwrap();
        let tache = tokio::spawn(mener(Role::Initiateur, copie(&racine), id, i, wa, ra, reglages(3_600_000, 300, 30_000), ai, async { true }));
        wb.write_all(&canal.sceller(&accuse)).await.unwrap();
        assert_eq!(fin(tache).await, Err("controle-inattendu"));
    }

    #[tokio::test]
    async fn p6_la_tache_s_arrete_avec_le_dernier_lien_ou_la_fin_du_flux() {
        let b = banc(reglages(3_600_000, 300, 30_000));
        drop(b.arret_i);
        assert_eq!(fin(b.tache_i).await, Ok(()));
        // L'initiateur parti, son flux se ferme : le répondeur s'arrête sans erreur.
        assert_eq!(fin(b.tache_r).await, Ok(()));
        drop(b.arret_r);
    }
}
