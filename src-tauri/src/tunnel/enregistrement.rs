//! Couche d'enregistrements du tunnel (couche 4 : XChaCha20-Poly1305 À L'INTÉRIEUR de QUIC).
//!
//! Chaque sens d'un flux a sa clé, `deriver("tunnel/v1/flux", identifiant QUIC du flux, [clé de
//! sens])`, et un compteur qui sert de nonce : un flux recopié dans un autre (même si QUIC tombait)
//! ne se déchiffre pas, et les deux sens d'un même flux ont des clés distinctes. Un
//! enregistrement : `[en-tête u32 BE : bit 31 = fin, bits 0-30 = longueur du chiffré][chiffré]`,
//! l'octet de drapeaux en données associées. Le dernier enregistrement porte « fin » et un clair
//! vide : une fin de flux sans lui est une troncature, refusée.
//!
//! Couche 6 : le clair scellé est `données ‖ 0x80 ‖ 0x00…`, porté à 256 octets au moins puis à un
//! palier de Padmé (12 % de plus au pire). Ni le réseau ni le relais ne lisent la taille exacte d'une
//! trame. Un message écrit en plusieurs fois fait plusieurs enregistrements, dont le NOMBRE se voit :
//! une trame de contrôle s'écrit en une seule fois.
//!
//! `Ecriture` et `Lecture` implémentent `AsyncWrite` / `AsyncRead` : les lecteurs de trames
//! existants (génériques) s'en servent sans changement. Comme un flux QUIC nu, une écriture n'est
//! rapportée qu'une fois remise au flux intérieur : écrire puis attendre la réponse du pair ne peut
//! pas laisser la requête en mémoire (pas de `flush` à ne pas oublier).

#![forbid(unsafe_code)]

use crate::crypto::{aead::Boite, kdf, Secret};
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

/// Clair maximal d'un enregistrement, bourrage compris.
pub(crate) const CLAIR_MAX: usize = 64 * 1024;
/// Données au plus par enregistrement : la marque prend au moins un octet.
const DONNEES_MAX: usize = CLAIR_MAX - 1;
/// Plus petit clair bourré : toutes les petites trames ont la même taille.
const PALIER: usize = 256;
/// Premier octet du bourrage (ISO/CEI 7816-4) ; des zéros suivent.
const MARQUE: u8 = 0x80;
const TAG: usize = crate::crypto::aead::TAILLE_TAG;
const BIT_FIN: u32 = 1 << 31;

pub(crate) fn cle_de_flux(cle_sens: &Secret<32>, id_flux: u64) -> Secret<32> {
    let mut k = Secret::<32>::zero();
    kdf::deriver("tunnel/v1/flux", &id_flux.to_be_bytes(), &[cle_sens.octets()], k.octets_mut());
    k
}

/// Taille du clair bourré qui porte `n` octets de données : Padmé (Nikitin et al., PETS 2019) sur
/// les données et leur marque. Une longueur L garde, après son bit de tête, ses ⌊log2 ⌊log2 L⌋⌋ + 1
/// bits suivants ; le reste est arrondi au-dessus (257 donne 272 : 16 paliers par octave à ce niveau).
fn taille_bourree(n: usize) -> usize {
    let l = (n + 1).max(PALIER);
    let e = l.ilog2();
    let reste = (1usize << (e - (e.ilog2() + 1))) - 1;
    (l + reste) & !reste
}

fn bourrer(donnees: &[u8]) -> Zeroizing<Vec<u8>> {
    let taille = taille_bourree(donnees.len());
    let mut v = Zeroizing::new(Vec::with_capacity(taille));
    v.extend_from_slice(donnees);
    v.push(MARQUE);
    v.resize(taille, 0);
    v
}

/// Longueur des données d'un clair bourré ; `None` si le bourrage n'est pas celui de `bourrer`.
fn debourrer(clair: &[u8]) -> Option<usize> {
    let n = clair.iter().rposition(|&o| o != 0)?;
    (clair[n] == MARQUE && clair.len() == taille_bourree(n)).then_some(n)
}

fn nonce(compteur: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&compteur.to_le_bytes());
    n
}

fn invalide(m: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

/// Sens écriture d'un flux chiffré.
pub(crate) struct Ecriture<W> {
    interieur: W,
    boite: Boite,
    compteur: u64,
    /// Octets chiffrés pas encore passés au flux intérieur.
    en_attente: Vec<u8>,
    ecrit: usize,
    /// Clair déjà scellé dans `en_attente` mais pas encore rapporté à l'appelant : il le sera
    /// quand `en_attente` sera passé au flux intérieur. L'appelant qui a reçu `Pending` rappelle
    /// avec les mêmes octets (contrat d'`AsyncWrite`, respecté par `write_all`).
    a_rapporter: usize,
    fin: bool,
}

impl<W: AsyncWrite + Unpin> Ecriture<W> {
    pub(crate) fn new(interieur: W, cle: &Secret<32>) -> Self {
        Self { interieur, boite: Boite::new(cle), compteur: 0, en_attente: Vec::new(), ecrit: 0, a_rapporter: 0, fin: false }
    }

    /// Comme `new`, mais `entete` part en clair avant le premier enregistrement (époque du
    /// ratchet, posée par celui qui ouvre le flux).
    pub(crate) fn avec_entete(interieur: W, cle: &Secret<32>, entete: &[u8]) -> Self {
        let mut e = Self::new(interieur, cle);
        e.en_attente.extend_from_slice(entete);
        e
    }

    pub(crate) fn interieur_mut(&mut self) -> &mut W {
        &mut self.interieur
    }

    fn sceller(&mut self, clair: &[u8], fin: bool) -> io::Result<()> {
        let drapeaux = u8::from(fin);
        // La fin est toujours vide, donc de taille constante : pas de bourrage.
        let bourre = if fin { Zeroizing::new(Vec::new()) } else { bourrer(clair) };
        let chiffre = self.boite.sceller_avec(&nonce(self.compteur), &[drapeaux], &bourre);
        self.compteur = self.compteur.checked_add(1).ok_or_else(|| invalide("compteur d'enregistrements épuisé"))?;
        let entete = u32::try_from(chiffre.len()).expect("≤ 64 Kio + 16") | if fin { BIT_FIN } else { 0 };
        self.en_attente.extend_from_slice(&entete.to_be_bytes());
        self.en_attente.extend_from_slice(&chiffre);
        Ok(())
    }

    fn vider(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.ecrit < self.en_attente.len() {
            let n = ready!(Pin::new(&mut self.interieur).poll_write(cx, &self.en_attente[self.ecrit..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.ecrit += n;
        }
        self.en_attente.clear();
        self.ecrit = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Ecriture<W> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.fin {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "flux chiffré déjà fermé")));
        }
        if this.a_rapporter == 0 {
            ready!(this.vider(cx))?;
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(DONNEES_MAX);
            this.sceller(&buf[..n], false)?;
            this.a_rapporter = n;
        }
        ready!(this.vider(cx))?;
        let n = std::mem::take(&mut this.a_rapporter);
        Poll::Ready(Ok(n.min(buf.len())))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.vider(cx))?;
        Pin::new(&mut this.interieur).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin {
            ready!(this.vider(cx))?;
            this.sceller(&[], true)?;
            this.fin = true;
        }
        ready!(this.vider(cx))?;
        Pin::new(&mut this.interieur).poll_shutdown(cx)
    }
}

enum Etat {
    Entete { lu: usize, octets: [u8; 4] },
    Corps { fin: bool, lu: usize, octets: Vec<u8> },
}

/// Sens lecture d'un flux chiffré.
pub(crate) struct Lecture<R> {
    interieur: R,
    boite: Boite,
    compteur: u64,
    etat: Etat,
    clair: Zeroizing<Vec<u8>>,
    pos: usize,
    fin_vue: bool,
}

impl<R: AsyncRead + Unpin> Lecture<R> {
    pub(crate) fn interieur_mut(&mut self) -> &mut R {
        &mut self.interieur
    }

    pub(crate) fn new(interieur: R, cle: &Secret<32>) -> Self {
        Self { interieur, boite: Boite::new(cle), compteur: 0, etat: Etat::Entete { lu: 0, octets: [0; 4] }, clair: Zeroizing::new(Vec::new()), pos: 0, fin_vue: false }
    }

    /// Lit un enregistrement complet et le déchiffre (ou constate la fin).
    fn suivant(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.etat {
                Etat::Entete { lu, octets } => {
                    let mut rb = ReadBuf::new(&mut octets[*lu..]);
                    ready!(Pin::new(&mut self.interieur).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "flux chiffré tronqué (pas d'enregistrement de fin)")));
                    }
                    *lu += n;
                    if *lu == 4 {
                        let e = u32::from_be_bytes(*octets);
                        let (fin, len) = (e & BIT_FIN != 0, (e & !BIT_FIN) as usize);
                        if !(TAG..=CLAIR_MAX + TAG).contains(&len) {
                            return Poll::Ready(Err(invalide("longueur d'enregistrement hors bornes")));
                        }
                        self.etat = Etat::Corps { fin, lu: 0, octets: vec![0; len] };
                    }
                }
                Etat::Corps { fin, lu, octets } => {
                    let mut rb = ReadBuf::new(&mut octets[*lu..]);
                    ready!(Pin::new(&mut self.interieur).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "enregistrement tronqué")));
                    }
                    *lu += n;
                    if *lu < octets.len() {
                        continue;
                    }
                    let fin = *fin;
                    let mut clair = self.boite.ouvrir_avec(&nonce(self.compteur), &[u8::from(fin)], octets).ok_or_else(|| invalide("enregistrement altéré ou hors séquence"))?;
                    self.compteur = self.compteur.checked_add(1).ok_or_else(|| invalide("compteur d'enregistrements épuisé"))?;
                    self.etat = Etat::Entete { lu: 0, octets: [0; 4] };
                    if fin {
                        if !clair.is_empty() {
                            return Poll::Ready(Err(invalide("enregistrement de fin non vide")));
                        }
                        self.fin_vue = true;
                    } else {
                        let n = debourrer(&clair).ok_or_else(|| invalide("bourrage d'enregistrement invalide"))?;
                        clair.truncate(n);
                    }
                    self.clair = clair;
                    self.pos = 0;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Lecture<R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if this.pos < this.clair.len() {
                let n = out.remaining().min(this.clair.len() - this.pos);
                out.put_slice(&this.clair[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.fin_vue {
                return Poll::Ready(Ok(())); // fin authentifiée
            }
            ready!(this.suivant(cx))?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Un tube de 7 octets force les écritures et lectures partielles à chaque pas.
    #[tokio::test]
    async fn p5_enregistrements_aller_retour_par_petits_morceaux() {
        let kf = cle_de_flux(&Secret::aleatoire(), 4);
        let kl = Secret::<32>::depuis(kf.octets()).unwrap();
        let (a, b) = tokio::io::duplex(7);
        let donnees: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let attendu = donnees.clone();
        let ecrivain = tokio::spawn(async move {
            let mut e = Ecriture::new(a, &kf);
            for morceau in donnees.chunks(10_007) {
                e.write_all(morceau).await.unwrap();
            }
            e.shutdown().await.unwrap();
        });
        let mut l = Lecture::new(b, &kl);
        let mut recu = Vec::new();
        l.read_to_end(&mut recu).await.unwrap();
        ecrivain.await.unwrap();
        assert_eq!(recu, attendu);
    }

    /// Couche 6 : 1 ou 255 octets, le réseau voit la même chose ; au-delà, seulement un palier.
    #[tokio::test]
    async fn p8_la_taille_d_un_enregistrement_ne_dit_que_son_palier() {
        let k = Secret::aleatoire();
        let fin = 4 + TAG;
        for n in [1usize, 2, 100, 254, 255] {
            assert_eq!(flux_chiffre(&vec![7u8; n], &k).await.len(), 4 + 256 + TAG + fin, "{n} octets");
        }
        assert_eq!(flux_chiffre(&[7u8; 256], &k).await.len(), 4 + 272 + TAG + fin);
        for n in [1usize, 255, 256, 1000, DONNEES_MAX, DONNEES_MAX + 1, 3 * CLAIR_MAX] {
            let donnees: Vec<u8> = (0..n).map(|i| if i % 3 == 0 { 0x80 } else { 0 }).collect();
            assert_eq!(relire(&flux_chiffre(&donnees, &k).await, &k).await.unwrap(), donnees, "{n} octets qui ressemblent à du bourrage");
        }
    }

    /// Padmé : jamais plus de 12 % de surcoût, et peu de tailles distinctes.
    #[test]
    fn p8_paliers_de_padme() {
        // Valeurs de la définition (E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, E - S bits de poids faible à zéro).
        for (n, taille) in [(0, 256), (255, 256), (256, 272), (511, 512), (512, 544), (1000, 1024), (1024, 1088), (9000, 9216), (DONNEES_MAX, CLAIR_MAX)] {
            assert_eq!(taille_bourree(n), taille, "{n}");
        }
        let mut tailles = std::collections::BTreeSet::new();
        for n in 0..=DONNEES_MAX {
            let t = taille_bourree(n);
            assert!(t > n && t <= CLAIR_MAX, "{n} -> {t}");
            assert!(n < PALIER || (t - n) * 100 <= 12 * n, "{n} -> {t} : plus de 12 %");
            tailles.insert(t);
        }
        // De 2^8 à 2^16 : 8 octaves de 16 paliers, et 2^16.
        assert_eq!(tailles.len(), 8 * 16 + 1);
    }

    /// Un pair ne peut pas marquer ses enregistrements par un bourrage à lui (canal caché, écart entre
    /// versions) : une seule forme est acceptée.
    #[tokio::test]
    async fn p8_un_bourrage_non_canonique_est_refuse() {
        let k = Secret::<32>::aleatoire();
        let forger = |clair: &[u8]| {
            let c = Boite::new(&k).sceller_avec(&nonce(0), &[0], clair);
            let mut v = (c.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(&c);
            let fin = Boite::new(&k).sceller_avec(&nonce(1), &[1], &[]);
            v.extend_from_slice(&(fin.len() as u32 | BIT_FIN).to_be_bytes());
            v.extend_from_slice(&fin);
            v
        };
        let bourre = |donnees: &[u8], taille: usize| {
            let mut v = donnees.to_vec();
            v.push(MARQUE);
            v.resize(taille, 0);
            v
        };
        assert_eq!(relire(&forger(&bourre(b"abc", 256)), &k).await.unwrap(), b"abc", "témoin");
        for (clair, quoi) in [
            (vec![0u8; 256], "sans marque"),
            (Vec::new(), "vide"),
            (bourre(b"abc", 4), "pas bourré"),
            (bourre(b"abc", 272), "un palier de trop"),
            (bourre(&[1; 300], 301), "entre deux paliers"),
            ([bourre(b"abc", 255), vec![1]].concat(), "octet non nul après la marque"),
        ] {
            let e = relire(&forger(&clair), &k).await.expect_err(quoi);
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{quoi}");
        }
    }

    /// L'enregistrement de fin est vide, donc de taille constante : un pair qui y glisse des octets
    /// (canal caché, fin dont la taille dirait quelque chose) est refusé, même sous un chiffré valide.
    #[tokio::test]
    async fn p8_une_fin_non_vide_est_refusee() {
        let k = Secret::<32>::aleatoire();
        let forger = |clair_fin: &[u8]| {
            let fin = Boite::new(&k).sceller_avec(&nonce(0), &[1], clair_fin);
            let mut v = (fin.len() as u32 | BIT_FIN).to_be_bytes().to_vec();
            v.extend_from_slice(&fin);
            v
        };
        assert_eq!(relire(&forger(&[]), &k).await.unwrap(), b"", "témoin : fin vide");
        let e = relire(&forger(b"x"), &k).await.expect_err("fin non vide");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    /// L'en-tête (époque du ratchet) part en clair AVANT le premier enregistrement, même sur un
    /// flux fermé sans données ; le lecteur le consomme puis déchiffre normalement.
    #[tokio::test]
    async fn p6_l_en_tete_precede_les_enregistrements() {
        for donnees in [&b"bonjour"[..], &b""[..]] {
            let k = Secret::<32>::aleatoire();
            let kl = Secret::<32>::depuis(k.octets()).unwrap();
            let (a, mut b) = tokio::io::duplex(1 << 16);
            let mut e = Ecriture::avec_entete(a, &k, &7u32.to_be_bytes());
            e.write_all(donnees).await.unwrap();
            e.shutdown().await.unwrap();
            let mut entete = [0u8; 4];
            b.read_exact(&mut entete).await.unwrap();
            assert_eq!(u32::from_be_bytes(entete), 7);
            let mut recu = Vec::new();
            Lecture::new(b, &kl).read_to_end(&mut recu).await.unwrap();
            assert_eq!(recu, donnees);
        }
    }

    /// Une écriture n'est rapportée qu'une fois remise au flux intérieur : sinon « écrire la
    /// requête puis attendre la réponse » pouvait garder la requête en mémoire pour toujours.
    #[tokio::test]
    async fn p5_une_ecriture_n_est_rapportee_qu_une_fois_remise_au_flux() {
        let k = Secret::aleatoire();
        let (a, mut b) = tokio::io::duplex(64);
        let mut e = Ecriture::new(a, &k);
        let requete = vec![42u8; 1000];
        let bloquee = tokio::time::timeout(std::time::Duration::from_millis(200), e.write_all(&requete)).await;
        assert!(bloquee.is_err(), "write_all a rendu la main avant que le tube n'accepte l'enregistrement");
        // Le pair lit : l'écriture se termine, et l'enregistrement arrive en entier, intact.
        let lecteur = tokio::spawn(async move {
            let mut v = vec![0u8; 4 + taille_bourree(1000) + TAG];
            b.read_exact(&mut v).await.unwrap();
            v
        });
        e.write_all(&requete).await.unwrap();
        let brut = lecteur.await.unwrap();
        let mut l = Lecture::new(&brut[..], &k);
        let mut clair = vec![0u8; 1000];
        l.read_exact(&mut clair).await.unwrap();
        assert_eq!(clair, requete);
    }

    #[tokio::test]
    async fn p5_un_flux_recopie_dans_un_autre_ne_se_dechiffre_pas() {
        let k = Secret::aleatoire();
        let flux = flux_chiffre(b"offre de fichier", &cle_de_flux(&k, 4)).await;
        assert_eq!(relire(&flux, &cle_de_flux(&k, 4)).await.unwrap(), b"offre de fichier");
        assert!(relire(&flux, &cle_de_flux(&k, 8)).await.is_err(), "rejoué sur un autre identifiant de flux");
        assert!(relire(&flux, &cle_de_flux(&Secret::aleatoire(), 4)).await.is_err(), "autre clé de sens");
    }

    async fn flux_chiffre(donnees: &[u8], k: &Secret<32>) -> Vec<u8> {
        let mut sortie = Vec::new();
        let mut e = Ecriture::new(&mut sortie, k);
        e.write_all(donnees).await.unwrap();
        e.shutdown().await.unwrap();
        sortie
    }

    async fn relire(octets: &[u8], k: &Secret<32>) -> io::Result<Vec<u8>> {
        let mut l = Lecture::new(octets, k);
        let mut v = Vec::new();
        l.read_to_end(&mut v).await?;
        Ok(v)
    }

    /// Flux chiffrés hostiles : octets bruts (en-têtes, longueurs et chiffrés abîmés), puis enregistrements
    /// scellés par un pair qui a la clé et choisit le clair, son bourrage et la fin.
    #[tokio::test]
    async fn c9_fuzz_enregistrements() {
        let k = crate::lecteurs::cle();
        let mut trois = Vec::new();
        let mut e = Ecriture::new(&mut trois, &k);
        for m in [&b"un"[..], b"deux", &[3; 300]] {
            e.write_all(m).await.unwrap();
        }
        e.shutdown().await.unwrap();
        assert_eq!(relire(&trois, &k).await.unwrap().len(), 306, "graine valide");
        let bornes = [TAG as u64 - 1, TAG as u64, PALIER as u64, (CLAIR_MAX + TAG) as u64, (CLAIR_MAX + TAG + 1) as u64, u64::from(BIT_FIN) | TAG as u64];
        let graines = [flux_chiffre(b"", &k).await, flux_chiffre(b"bonjour", &k).await, trois];
        crate::lecteurs::campagne("enregistrements", 0x72_65_73_03, &graines, 200_000, &bornes);
        let forge = |fin: u8, clair: &[u8]| [&[fin][..], &(clair.len() as u16).to_be_bytes(), clair].concat();
        let graines = [
            [forge(0, &bourrer(b"bonjour")), forge(1, b"")].concat(),
            [forge(0, &bourrer(&[0x80; 255])), forge(0, &bourrer(&[0; 256])), forge(1, b"")].concat(),
            [forge(0, &[0; 256]), forge(1, b"x")].concat(),
        ];
        crate::lecteurs::campagne("enregistrements-forges", 0x72_65_73_04, &graines, 100_000, &bornes);
    }

    #[tokio::test]
    async fn p5_toute_alteration_d_un_enregistrement_est_refusee() {
        let k = Secret::aleatoire();
        let flux = flux_chiffre(&[9u8; 1000], &k).await;
        assert_eq!(relire(&flux, &k).await.unwrap(), vec![9u8; 1000]);
        for i in [0, 3, 4, 100, flux.len() - 1] {
            let mut v = flux.clone();
            v[i] ^= 1;
            assert!(relire(&v, &k).await.is_err(), "octet {i} altéré accepté");
        }
        assert!(relire(&flux, &Secret::aleatoire()).await.is_err(), "autre clé");
    }

    #[tokio::test]
    async fn p5_une_troncature_est_refusee_meme_a_une_frontiere() {
        let k = Secret::aleatoire();
        let flux = flux_chiffre(&[1u8; 70_000], &k).await; // deux enregistrements + fin
        let premier = 4 + CLAIR_MAX + TAG;
        let e = relire(&flux[..premier], &k).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "coupé pile après un enregistrement");
        assert!(relire(&flux[..flux.len() - 1], &k).await.is_err(), "fin tronquée");
        assert!(relire(&[], &k).await.is_err(), "flux vide sans fin");
    }

    #[tokio::test]
    async fn p5_enregistrements_permutes_ou_rejoues_refuses() {
        let k = Secret::aleatoire();
        let flux = flux_chiffre(&[5u8; 2 * CLAIR_MAX], &k).await;
        let r = 4 + CLAIR_MAX + TAG;
        let mut permute = flux[r..2 * r].to_vec();
        permute.extend_from_slice(&flux[..r]);
        permute.extend_from_slice(&flux[2 * r..]);
        assert!(relire(&permute, &k).await.is_err(), "ordre inversé");
        let mut rejoue = flux[..r].to_vec();
        rejoue.extend_from_slice(&flux);
        assert!(relire(&rejoue, &k).await.is_err(), "premier enregistrement rejoué");
        let mut sans_fin_drapeau = flux.clone();
        let n = sans_fin_drapeau.len();
        sans_fin_drapeau[n - TAG - 4] ^= 0x80; // retire le bit « fin » de l'en-tête final
        assert!(relire(&sans_fin_drapeau, &k).await.is_err(), "drapeau de fin retiré");
    }

    #[tokio::test]
    async fn p5_un_en_tete_hors_bornes_est_refuse_sans_allocation() {
        let k = Secret::aleatoire();
        let enorme = (0x7fff_ffffu32).to_be_bytes();
        assert_eq!(relire(&enorme, &k).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let trop_court = 5u32.to_be_bytes();
        assert_eq!(relire(&trop_court, &k).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn p5_ecrire_apres_la_fin_est_une_erreur() {
        let k = Secret::aleatoire();
        let mut sortie = Vec::new();
        let mut e = Ecriture::new(&mut sortie, &k);
        e.shutdown().await.unwrap();
        assert!(e.write_all(b"x").await.is_err());
        assert_eq!(relire(&sortie, &k).await.unwrap(), Vec::<u8>::new());
    }
}
