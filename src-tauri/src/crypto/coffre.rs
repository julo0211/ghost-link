//! Coffre (couche 7) : les secrets de l'identité post-quantique, l'état d'appairage et le carnet,
//! chiffrés au repos.
//!
//! Il faut TOUS les facteurs : le compte Windows (DPAPI, couche externe), la phrase de passe
//! (Argon2id) et, si le PC en a une, la puce TPM : 32 octets tirés au hasard, scellés par la puce,
//! qui ne se descellent que sur CE PC et contre une autorisation tirée de la phrase. Clé =
//! KDF(Argon2id(phrase), secret de la puce). Un disque copié ne suffit donc plus pour attaquer la
//! phrase hors ligne, et sur le PC la puce compte les essais. Elle protège son blob en AES-128 (clé
//! racine de stockage de Windows) : symétrique, donc hors de portée de Shor.
//!
//! Format interne : `GLCOFFRE | 2 | m (Kio) | t | p | sel (32) | facteur (0 sans puce, 1 puce)
//! | [public lp32 | privé lp32] | nonce (24) | chiffré`, l'en-tête en données associées, le contenu
//! bourré (`codec::bourrer`) : la taille du fichier ne suit pas le nombre d'amis. Un coffre sans puce
//! prend la puce dès qu'elle devient utilisable. Un coffre que l'on ne sait pas lire n'est JAMAIS
//! remplacé (leçon 12) : l'appelant le met de côté et le dit.

use super::tpm::{self, ErreurTpm, Scelle};
use super::{aead::Boite, codec::{self, Ecrivain, Lecteur}, dpapi, kdf, Secret};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIE: &[u8; 8] = b"GLCOFFRE";
/// La version 1 (clé = Argon2id seul) n'a existé que pendant le développement.
const VERSION: u8 = 2;
const ENTROPIE_DPAPI: &[u8] = b"ghost-link/coffre/v1";
/// Un coffre fait quelques Mio (la clé publique McEliece en fait 1) ; au-delà de cette borne, refus
/// de lire plutôt qu'une allocation pilotée par le fichier. Le plus gros contenu possible tient
/// dessous (`trousseau::MAX_PAIRS`), et `enregistrer` refuse d'écrire ce qu'`ouvrir` refuserait.
pub(crate) const TAILLE_MAX: u64 = 128 * 1024 * 1024 + MARGE_ENVELOPPE;
/// Ce que le fichier ajoute au contenu bourré : en-tête (blobs de la puce compris), nonce, sceau, DPAPI.
const MARGE_ENVELOPPE: u64 = 64 * 1024;
/// Borne de chaque moitié du blob scellé (quelques centaines d'octets en pratique).
const MAX_BLOB_TPM: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParamsArgon {
    pub(crate) m_kio: u32,
    pub(crate) t: u32,
    pub(crate) p: u32,
}

impl ParamsArgon {
    /// ≈ 1 s en --release sur la machine de dev (`p5_mesure_argon2` : 1 Gio, t = 1 → 520 ms).
    pub(crate) const DEFAUT: Self = Self { m_kio: 1024 * 1024, t: 2, p: 1 };
    /// Builds de développement avec un profil jetable seulement (tests de bout en bout) : le
    /// paramètre est écrit dans le coffre, une build de production n'en crée jamais.
    pub(crate) const LEGER: Self = Self { m_kio: 64 * 1024, t: 1, p: 1 };
    /// Fichier de transfert d'un masque : son code fait déjà 130 bits, Argon2id ne fait que renchérir.
    pub(crate) const TRANSFERT: Self = Self { m_kio: 64 * 1024, t: 3, p: 1 };

    pub(crate) fn pour_ce_build() -> Self {
        if crate::profil::profil_jetable() {
            Self::LEGER
        } else {
            Self::DEFAUT
        }
    }

    /// Bornes acceptées à la lecture : un fichier forgé ne peut pas exiger 1 Tio de mémoire.
    pub(crate) fn valides(&self) -> bool {
        (8 * 1024..=4 * 1024 * 1024).contains(&self.m_kio) && (1..=16).contains(&self.t) && (1..=16).contains(&self.p)
    }
}

/// Ce que le coffre attend d'une puce TPM (simulée dans les tests).
pub(crate) trait Puce: Send + Sync {
    /// `Err` : pas de puce utilisable ; le coffre se crée alors sans elle, et le dit.
    fn disponible(&self) -> Result<(), ErreurTpm>;
    /// `acces` : ce que la puce exigera pour rendre `secret`.
    fn sceller(&self, secret: &Secret<32>, acces: &Secret<32>) -> Result<Scelle, ErreurTpm>;
    fn desceller(&self, s: &Scelle, acces: &Secret<32>) -> Result<Secret<32>, ErreurTpm>;
}

/// La puce TPM 2.0 de ce PC, par TBS (`tpm.rs`).
pub(crate) struct PuceSysteme;

impl Puce for PuceSysteme {
    fn disponible(&self) -> Result<(), ErreurTpm> {
        tpm::disponible()
    }
    fn sceller(&self, secret: &Secret<32>, acces: &Secret<32>) -> Result<Scelle, ErreurTpm> {
        tpm::sceller(secret, acces)
    }
    fn desceller(&self, s: &Scelle, acces: &Secret<32>) -> Result<Secret<32>, ErreurTpm> {
        tpm::desceller(s, acces)
    }
}

/// Aucune puce : profil jetable avec `GHOSTLINK_SANS_TPM=1` (tests de bout en bout du cas « sans
/// puce »), et les tests.
pub(crate) struct SansPuce;

impl Puce for SansPuce {
    fn disponible(&self) -> Result<(), ErreurTpm> {
        Err(ErreurTpm::Absent)
    }
    fn sceller(&self, _: &Secret<32>, _: &Secret<32>) -> Result<Scelle, ErreurTpm> {
        Err(ErreurTpm::Absent)
    }
    fn desceller(&self, _: &Scelle, _: &Secret<32>) -> Result<Secret<32>, ErreurTpm> {
        Err(ErreurTpm::Absent)
    }
}

#[derive(Debug)]
pub(crate) enum ErreurCoffre {
    /// Aucun coffre : premier lancement.
    Absent,
    /// Le fichier existe mais il est abîmé : réessayer ne servira à rien.
    Illisible(&'static str),
    /// Écrit par une version plus récente de ghost link : intact, à lire après une mise à jour.
    PlusRecent,
    /// Windows ne déchiffre pas le fichier, sans le dire abîmé : autre compte, mot de passe Windows
    /// réinitialisé, ou panne passagère. On peut réessayer.
    Windows(std::io::Error),
    /// La puce qui protège ce coffre ne l'ouvre pas (absente, occupée, réinitialisée, autre PC) : le
    /// fichier est intact.
    Tpm(ErreurTpm),
    /// La puce refuse l'autorisation tirée de la phrase, ou (sans puce) le contenu ne se déchiffre pas.
    PhraseIncorrecte,
    /// Lecture ou écriture impossible (verrou, droits, déjà présent) : rien n'a été touché.
    Io(std::io::Error),
}

impl std::fmt::Display for ErreurCoffre {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => write!(f, "aucun coffre"),
            Self::Illisible(r) => write!(f, "coffre illisible ({r})"),
            Self::PlusRecent => write!(f, "ce coffre vient d'une version plus récente de ghost link : celle-ci ne sait pas le lire. Il est intact, mets ghost link à jour puis ouvre-le"),
            Self::Windows(e) => write!(
                f,
                "Windows ne déchiffre pas ce coffre ({e}). Redémarre le PC puis réessaie. Si ça continue, il vient d'un autre compte Windows, ou le mot de passe Windows a été réinitialisé : restaure ta sauvegarde de secours"
            ),
            Self::Tpm(ErreurTpm::Absent) => write!(
                f,
                "la puce TPM qui protège ce coffre est introuvable (désactivée dans le BIOS, ou coffre copié depuis un autre PC). Réactive-la, ou restaure ta sauvegarde de secours"
            ),
            Self::Tpm(e @ ErreurTpm::Service) => write!(f, "{e} : la puce qui protège ton coffre ne répond pas. Redémarre le PC, ou réactive ce service, puis réessaie. Ton coffre est intact"),
            Self::Tpm(e @ ErreurTpm::Occupee(..)) => write!(f, "la puce TPM est occupée ({e}) : réessaie dans un instant. Ton coffre est intact"),
            Self::Tpm(ErreurTpm::Pause(attente)) => write!(
                f,
                "trop de phrases fausses : la puce TPM de ce PC impose une pause{}. Ton coffre est intact",
                attente.map_or(". Réessaie dans quelques heures".to_string(), |s| format!(" de {}", tpm::duree(s)))
            ),
            Self::Tpm(e @ ErreurTpm::Etranger(..)) => write!(
                f,
                "la puce TPM de ce PC n'ouvre plus ce coffre ({e}) : puce réinitialisée (mise à jour du BIOS, effacement) ou coffre venu d'un autre PC. Si tu viens de toucher au BIOS, redémarre d'abord le PC ; sinon, restaure ta sauvegarde de secours"
            ),
            Self::Tpm(e) => write!(f, "la puce TPM n'a pas pu ouvrir ce coffre ({e}) : redémarre le PC puis réessaie. Si ça continue, restaure ta sauvegarde de secours"),
            Self::PhraseIncorrecte => write!(f, "phrase de passe incorrecte"),
            Self::Io(e) => write!(f, "coffre inaccessible : {e}"),
        }
    }
}

pub(crate) struct Coffre {
    chemin: PathBuf,
    cle: Secret<32>,
    params: ParamsArgon,
    sel: [u8; 32],
    scelle: Option<Scelle>,
    /// Pourquoi la puce n'a pas été prise (dernière tentative), pour le dire à l'utilisateur.
    sans_tpm: Option<String>,
}

/// Windows dit que rien ne porte ce nom. Toute autre erreur (accès refusé, partage, secteur illisible…) laisse
/// supposer un fichier.
fn introuvable<T>(attributs: &std::io::Result<T>) -> bool {
    matches!(attributs, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Rien à ce chemin ? Vrai au premier lancement, dossiers encore à créer compris. Un disque débranché, un partage
/// pas encore remonté ou un dossier en lien rompu donnent la même erreur qu'un fichier absent : le premier dossier
/// présent au-dessus doit donc se lire. Dans le doute, l'accès reste fermé et rien n'est créé à la place (leçon n° 12).
pub(crate) fn rien_ici(chemin: &Path) -> bool {
    introuvable(&std::fs::symlink_metadata(chemin))
        && chemin
            .ancestors()
            .skip(1)
            // Au-dessus d'un nom seul : le dossier courant.
            .map(|d| if d.as_os_str().is_empty() { Path::new(".") } else { d })
            .find(|d| !introuvable(&std::fs::symlink_metadata(d)))
            .is_some_and(Path::is_dir)
}

/// Un coffre ouvert et son contenu.
pub(crate) struct Ouverture {
    pub(crate) coffre: Coffre,
    pub(crate) contenu: Zeroizing<Vec<u8>>,
    /// La puce vient d'être ajoutée à un coffre qui n'en avait pas : il a été réécrit.
    pub(crate) tpm_ajoute: bool,
}

impl Coffre {
    /// Crée le coffre ; refuse s'il existe déjà (jamais d'écrasement, voir `enregistrer_neuf`).
    pub(crate) fn creer(chemin: &Path, phrase: &[u8], params: ParamsArgon, contenu: &[u8], puce: &dyn Puce) -> Result<Self, ErreurCoffre> {
        if !rien_ici(chemin) {
            let deja = |_| std::io::Error::new(std::io::ErrorKind::AlreadyExists, "un coffre existe déjà");
            return Err(ErreurCoffre::Io(std::fs::symlink_metadata(chemin).map_or_else(|e| e, deja)));
        }
        if let Some(parent) = chemin.parent() {
            std::fs::create_dir_all(parent).map_err(ErreurCoffre::Io)?;
        }
        let mut sel = [0u8; 32];
        super::alea::remplir(&mut sel);
        let argon = argon2id(phrase, &sel, params)?;
        let (scelle, t, sans_tpm) = match sceller_si_possible(puce, &acces_puce(&argon, &sel)) {
            Ok((s, t)) => (Some(s), Some(t), None),
            Err(e) => (None, None, Some(e.to_string())),
        };
        let coffre = Self { chemin: chemin.to_path_buf(), cle: combiner(&argon, &sel, t.as_ref()), params, sel, scelle, sans_tpm };
        coffre.enregistrer_neuf(contenu).map_err(ErreurCoffre::Io)?;
        Ok(coffre)
    }

    /// Ouvre : DPAPI, Argon2id, puis la puce, qui exige l'autorisation tirée de la phrase. Un coffre
    /// sans puce alors qu'une puce est utilisable est réécrit avec elle, sous le même sel et le même
    /// Argon2id ; si cette réécriture échoue (disque plein…), il s'ouvre quand même, sans la puce.
    pub(crate) fn ouvrir(chemin: &Path, phrase: &[u8], puce: &dyn Puce) -> Result<Ouverture, ErreurCoffre> {
        let interne = lire_fichier(chemin)?;
        let e = lire_interne(&interne)?;
        let argon = argon2id(phrase, &e.sel, e.params)?;
        let t = demander_a_la_puce(puce, e.scelle.as_ref(), &argon, &e.sel)?;
        let cle = combiner(&argon, &e.sel, t.as_ref());
        let clair = Boite::new(&cle).ouvrir(&interne[..e.longueur], &interne[e.longueur..]).ok_or(match t {
            // La puce vient d'accepter la phrase : c'est le fichier qui ne va pas.
            Some(_) => ErreurCoffre::Illisible("fichier altéré"),
            None => ErreurCoffre::PhraseIncorrecte,
        })?;
        let contenu = Zeroizing::new(codec::debourrer(&clair).ok_or(ErreurCoffre::Illisible("contenu"))?.to_vec());
        let mut coffre = Self { chemin: chemin.to_path_buf(), cle, params: e.params, sel: e.sel, scelle: e.scelle, sans_tpm: None };
        let mut tpm_ajoute = false;
        if coffre.scelle.is_none() {
            match coffre.avec_puce(&argon, puce, &contenu) {
                Ok(avec) => {
                    coffre = avec;
                    tpm_ajoute = true;
                }
                Err(raison) => coffre.sans_tpm = Some(raison),
            }
        }
        Ok(Ouverture { coffre, contenu, tpm_ajoute })
    }

    /// Ce coffre sans puce, réécrit avec elle ; l'erreur dit pourquoi il reste sans.
    fn avec_puce(&self, argon: &Secret<32>, puce: &dyn Puce, contenu: &[u8]) -> Result<Self, String> {
        let (s, t) = sceller_si_possible(puce, &acces_puce(argon, &self.sel)).map_err(|e| e.to_string())?;
        let avec = Self { chemin: self.chemin.clone(), cle: combiner(argon, &self.sel, Some(&t)), params: self.params, sel: self.sel, scelle: Some(s), sans_tpm: None };
        avec.enregistrer(contenu).map_err(|e| format!("écriture du coffre impossible : {e}"))?;
        Ok(avec)
    }

    /// Fichier du coffre : le carnet de secours (`tunnel::etat`) vit à côté.
    pub(crate) fn chemin(&self) -> &Path {
        &self.chemin
    }

    /// Réécrit le contenu sous la même clé (nonce neuf), atomiquement.
    pub(crate) fn enregistrer(&self, contenu: &[u8]) -> std::io::Result<()> {
        crate::net::ecrire_atomiquement(&self.chemin, &self.sceller(contenu)?)
    }

    /// Première écriture : atomique aussi, mais ne remplace JAMAIS rien, même un fichier apparu
    /// depuis le contrôle de `creer`.
    fn enregistrer_neuf(&self, contenu: &[u8]) -> std::io::Result<()> {
        let neuf = self.chemin.with_extension("neuf");
        crate::net::ecrire_atomiquement(&neuf, &self.sceller(contenu)?)?;
        let r = renommer_sans_remplacer(&neuf, &self.chemin);
        if r.is_err() {
            let _ = std::fs::remove_file(&neuf);
        }
        r
    }

    /// Les octets du fichier.
    fn sceller(&self, contenu: &[u8]) -> std::io::Result<Vec<u8>> {
        if codec::taille_bourree(contenu.len()) as u64 + MARGE_ENVELOPPE > TAILLE_MAX {
            return Err(std::io::Error::other("contenu trop grand : le coffre ne se relirait plus"));
        }
        let mut e = Ecrivain::new();
        e.octets(MAGIE).u8(VERSION).u32(self.params.m_kio).u32(self.params.t).u32(self.params.p).octets(&self.sel);
        match &self.scelle {
            None => {
                e.u8(0);
            }
            Some(s) => {
                e.u8(1).lp32(&s.public).lp32(&s.prive);
            }
        }
        let entete = e.fin();
        let mut interne = Zeroizing::new(entete.to_vec());
        interne.extend_from_slice(&Boite::new(&self.cle).sceller(&entete, &codec::bourrer(contenu)));
        dpapi::proteger(&interne, ENTROPIE_DPAPI)
    }

    pub(crate) fn protege_par_tpm(&self) -> bool {
        self.scelle.is_some()
    }

    pub(crate) fn pourquoi_sans_tpm(&self) -> Option<&str> {
        self.sans_tpm.as_deref()
    }

    /// La phrase donnée est-elle celle du coffre ? Argon2id complet (≈ 1 s) et la puce : sert à
    /// confirmer une action sensible (sauvegarde de secours) sur un coffre déjà ouvert.
    pub(crate) fn verifier_phrase(&self, phrase: &[u8], puce: &dyn Puce) -> Result<bool, ErreurCoffre> {
        let argon = argon2id(phrase, &self.sel, self.params)?;
        match demander_a_la_puce(puce, self.scelle.as_ref(), &argon, &self.sel) {
            Ok(t) => Ok(combiner(&argon, &self.sel, t.as_ref()).egal(&self.cle)),
            Err(ErreurCoffre::PhraseIncorrecte) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Le coffre interne : le fichier, une fois retirée la couche du compte Windows (DPAPI). Sans la phrase.
fn lire_fichier(chemin: &Path) -> Result<Zeroizing<Vec<u8>>, ErreurCoffre> {
    let blob = match std::fs::metadata(chemin) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ErreurCoffre::Absent),
        Err(e) => return Err(ErreurCoffre::Io(e)),
        Ok(m) if m.len() > TAILLE_MAX => return Err(ErreurCoffre::Illisible("taille")),
        Ok(_) => std::fs::read(chemin).map_err(ErreurCoffre::Io)?,
    };
    dpapi::deproteger(&blob, ENTROPIE_DPAPI).map_err(erreur_dpapi)
}

/// Ce fichier est-il au format d'une version plus récente ? Se lit sans la phrase ni la puce. Un coffre qui ne se
/// lit pas (tenu, abîmé, autre compte) n'est pas « plus récent » : `ouvrir` dira pourquoi.
pub(crate) fn plus_recent(chemin: &Path) -> bool {
    lire_fichier(chemin).is_ok_and(|interne| matches!(lire_interne(&interne), Err(ErreurCoffre::PlusRecent)))
}

/// `std::fs::rename` remplace la cible ; ici, si quelque chose porte déjà ce nom, c'est une erreur.
#[cfg(windows)]
pub(crate) fn renommer_sans_remplacer(de: &Path, vers: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let large = |p: &Path| {
        // Sous la forme `\\?\` : au-delà de 260 caractères, Windows refuse les autres, que `std::fs` convertit lui-même.
        let entier = p.parent().and_then(|d| d.canonicalize().ok()).zip(p.file_name()).map(|(d, nom)| d.join(nom));
        entier.as_deref().unwrap_or(p).as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>()
    };
    let (de, vers) = (large(de), large(vers));
    // SAFETY : deux chemins terminés par un zéro, vivants pendant l'appel.
    match unsafe { windows_sys::Win32::Storage::FileSystem::MoveFileExW(de.as_ptr(), vers.as_ptr(), 0) } {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}

#[cfg(not(windows))]
pub(crate) fn renommer_sans_remplacer(de: &Path, vers: &Path) -> std::io::Result<()> {
    std::fs::hard_link(de, vers)?;
    std::fs::remove_file(de)
}

/// Seul un blob mal formé est définitif. Un autre refus peut être passager : le coffre reste
/// « verrouillé », on peut réessayer.
fn erreur_dpapi(e: std::io::Error) -> ErreurCoffre {
    if dpapi::blob_abime(&e) {
        ErreurCoffre::Illisible("fichier abîmé")
    } else {
        ErreurCoffre::Windows(e)
    }
}

/// Scelle un secret neuf et vérifie AUSSITÔT que la puce le rend : un coffre qu'elle ne saurait pas
/// rouvrir serait perdu.
fn sceller_si_possible(puce: &dyn Puce, acces: &Secret<32>) -> Result<(Scelle, Secret<32>), ErreurTpm> {
    puce.disponible()?;
    let t = Secret::<32>::aleatoire();
    let s = puce.sceller(&t, acces)?;
    if !puce.desceller(&s, acces)?.egal(&t) {
        return Err(ErreurTpm::Reponse("le secret descellé diffère du secret scellé"));
    }
    Ok((s, t))
}

/// Le secret que la puce garde pour ce coffre, `None` s'il n'en a pas. Refuser l'autorisation, pour
/// la puce, c'est refuser la phrase.
fn demander_a_la_puce(puce: &dyn Puce, scelle: Option<&Scelle>, argon: &Secret<32>, sel: &[u8; 32]) -> Result<Option<Secret<32>>, ErreurCoffre> {
    let Some(s) = scelle else { return Ok(None) };
    match puce.desceller(s, &acces_puce(argon, sel)) {
        Ok(t) => Ok(Some(t)),
        Err(ErreurTpm::Autorisation) => Err(ErreurCoffre::PhraseIncorrecte),
        Err(e) => Err(ErreurCoffre::Tpm(e)),
    }
}

/// Autorisation que la puce exige pour rendre son secret : tirée de la phrase, indépendante de la
/// clé du coffre (la voir passer sur le bus du TPM ne donne pas la clé sans le secret).
fn acces_puce(argon: &Secret<32>, sel: &[u8; 32]) -> Secret<32> {
    let mut acces = Secret::<32>::zero();
    kdf::deriver("coffre/v2/puce-acces", sel, &[&argon.octets()[..]], acces.octets_mut());
    acces
}

/// Clé du coffre : KDF(Argon2id(phrase), secret de la puce ou rien), salé par le sel du coffre.
fn combiner(argon: &Secret<32>, sel: &[u8; 32], puce: Option<&Secret<32>>) -> Secret<32> {
    let mut cle = Secret::<32>::zero();
    let t: &[u8] = puce.map_or(&[], |t| &t.octets()[..]);
    kdf::deriver("coffre/v2/cle", sel, &[&argon.octets()[..], t], cle.octets_mut());
    cle
}

/// Puce TPM simulée : scelle sous une clé interne et compte les mauvaises autorisations ; peut être
/// « réinitialisée » (ce qu'elle a scellé ne s'ouvre plus, comme après une mise à jour du BIOS),
/// retirée, ou menteuse.
#[cfg(test)]
pub(crate) struct PuceSimulee {
    cle: std::sync::Mutex<Secret<32>>,
    presente: std::sync::atomic::AtomicBool,
    pub(crate) menteuse: std::sync::atomic::AtomicBool,
    pub(crate) echecs: std::sync::atomic::AtomicU32,
}

#[cfg(test)]
impl PuceSimulee {
    pub(crate) fn new() -> Self {
        use std::sync::atomic::{AtomicBool, AtomicU32};
        Self { cle: std::sync::Mutex::new(Secret::aleatoire()), presente: AtomicBool::new(true), menteuse: AtomicBool::new(false), echecs: AtomicU32::new(0) }
    }
    pub(crate) fn reinitialiser(&self) {
        *self.cle.lock().unwrap() = Secret::aleatoire();
    }
    pub(crate) fn retirer(&self) {
        self.presente.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
impl Puce for PuceSimulee {
    fn disponible(&self) -> Result<(), ErreurTpm> {
        if self.presente.load(std::sync::atomic::Ordering::SeqCst) { Ok(()) } else { Err(ErreurTpm::Absent) }
    }
    fn sceller(&self, secret: &Secret<32>, acces: &Secret<32>) -> Result<Scelle, ErreurTpm> {
        self.disponible()?;
        let mut public = vec![0u8; 16];
        crate::crypto::alea::remplir(&mut public);
        let prive = Boite::new(&self.cle.lock().unwrap()).sceller(&public, &[&secret.octets()[..], &acces.octets()[..]].concat());
        Ok(Scelle { public, prive })
    }
    fn desceller(&self, s: &Scelle, acces: &Secret<32>) -> Result<Secret<32>, ErreurTpm> {
        use std::sync::atomic::Ordering::SeqCst;
        self.disponible()?;
        let clair = Boite::new(&self.cle.lock().unwrap()).ouvrir(&s.public, &s.prive).ok_or(ErreurTpm::Etranger("chargement", 0x1DF))?;
        if self.echecs.load(SeqCst) >= 3 {
            return Err(ErreurTpm::Pause(Some(7200)));
        }
        if clair[32..] != acces.octets()[..] {
            self.echecs.fetch_add(1, SeqCst);
            return Err(ErreurTpm::Autorisation);
        }
        let mut t = Secret::depuis(&clair[..32]).ok_or(ErreurTpm::Reponse("taille"))?;
        if self.menteuse.load(std::sync::atomic::Ordering::SeqCst) {
            t.octets_mut()[0] ^= 1;
        }
        Ok(t)
    }
}

/// Copie octet pour octet vers `<nom>.illisible-<horodatage>` puis retire l'original.
pub(crate) fn mettre_de_cote(chemin: &Path) -> std::io::Result<PathBuf> {
    crate::net::mettre_de_cote(chemin)
}

/// Tests : change l'octet de version d'un coffre, le reste intact.
#[cfg(test)]
pub(crate) fn poser_version(chemin: &Path, version: u8) {
    let mut interne = dpapi::deproteger(&std::fs::read(chemin).unwrap(), ENTROPIE_DPAPI).unwrap();
    interne[MAGIE.len()] = version;
    std::fs::write(chemin, dpapi::proteger(&interne, ENTROPIE_DPAPI).unwrap()).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    const RAPIDE: ParamsArgon = ParamsArgon { m_kio: 8 * 1024, t: 1, p: 1 };

    fn dossier(nom: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ghostlink-test-coffre-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Indicateur du facteur TPM dans le fichier (après DPAPI).
    fn facteur(f: &Path) -> u8 {
        let interne = dpapi::deproteger(&std::fs::read(f).unwrap(), ENTROPIE_DPAPI).unwrap();
        assert_eq!(interne[8], VERSION);
        interne[8 + 1 + 12 + 32]
    }

    #[test]
    fn p5_coffre_aller_retour_et_reecriture() {
        let d = dossier("aller-retour");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        assert!(matches!(Coffre::ouvrir(&f, b"x", &puce), Err(ErreurCoffre::Absent)));
        let c = Coffre::creer(&f, "phrase de passe très longue".as_bytes(), RAPIDE, b"contenu secret", &puce).unwrap();
        let brut = std::fs::read(&f).unwrap();
        assert!(!brut.windows(14).any(|w| w == b"contenu secret"), "le contenu n'apparaît pas en clair");
        let o = Coffre::ouvrir(&f, "phrase de passe très longue".as_bytes(), &puce).unwrap();
        assert_eq!(&o.contenu[..], b"contenu secret");
        c.enregistrer(b"nouveau contenu").unwrap();
        let o2 = Coffre::ouvrir(&f, "phrase de passe très longue".as_bytes(), &puce).unwrap();
        assert_eq!(&o2.contenu[..], b"nouveau contenu");
        drop(o);
        assert!(matches!(Coffre::creer(&f, b"autre", RAPIDE, b"x", &puce), Err(ErreurCoffre::Io(_))), "jamais d'écrasement");
        let o3 = Coffre::ouvrir(&f, "phrase de passe très longue".as_bytes(), &puce).unwrap();
        assert_eq!(&o3.contenu[..], b"nouveau contenu", "le coffre existant est intact");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Leçon n° 12 : seul « rien ne porte ce nom » vaut « absent ». Accès refusé, partage, secteur
    /// illisible, lien rompu… laissent croire qu'il y a un coffre, jamais le contraire.
    #[test]
    fn un_coffre_n_est_absent_que_si_rien_ne_porte_son_nom() {
        use std::io::{Error, ErrorKind};
        assert!(!introuvable(&Ok(())));
        assert!(introuvable::<()>(&Err(Error::from(ErrorKind::NotFound))));
        #[cfg(windows)]
        {
            for code in [2, 3] {
                assert!(introuvable::<()>(&Err(Error::from_raw_os_error(code))), "{code}");
            }
            // Accès refusé, lecteur pas prêt, partage, nom invalide, erreur d'E/S, accès impossible.
            for code in [5, 21, 32, 123, 1117, 1920] {
                assert!(!introuvable::<()>(&Err(Error::from_raw_os_error(code))), "{code}");
            }
        }
        assert!(!introuvable::<()>(&Err(Error::from(ErrorKind::PermissionDenied))));
        assert!(!introuvable::<()>(&Err(Error::other("x"))));
    }

    /// Un disque débranché, ou un dossier en lien rompu, rend la même erreur qu'un fichier absent : sans son
    /// dossier, on ne sait pas s'il y a un coffre.
    #[cfg(windows)]
    #[test]
    fn un_disque_injoignable_n_est_pas_une_absence() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-injoignable");
        assert!(rien_ici(&d.0.join("a").join("b").join("coffre.bin")), "premier lancement : les dossiers sont à créer");
        assert!(rien_ici(Path::new("dossier-jamais-cree").join("coffre.bin").as_path()), "chemin relatif");
        assert!(!rien_ici(&d.0), "un dossier est là");
        let (lien, lecteur) = (d.0.join("lien"), crate::dossier_de_test::lecteur_absent());
        crate::dossier_de_test::lien_rompu(&lien);
        for p in [lien.join("coffre.bin"), lien.join("a").join("coffre.bin"), lecteur.join("coffre.bin"), lecteur.join("a").join("coffre.bin")] {
            assert!(introuvable(&std::fs::symlink_metadata(&p)), "{p:?} : le cas n'est plus celui qu'on croit");
            assert!(!rien_ici(&p), "{p:?}");
        }
    }

    /// Un coffre apparaît entre le contrôle et l'écriture (autre fenêtre, fichier recopié, attributs
    /// illisibles un instant) : la création échoue, il reste octet pour octet.
    #[test]
    fn creer_un_coffre_ne_remplace_jamais_un_fichier() {
        struct Entretemps(PathBuf);
        impl Puce for Entretemps {
            fn disponible(&self) -> Result<(), ErreurTpm> {
                std::fs::write(&self.0, b"le coffre d'avant").unwrap();
                Err(ErreurTpm::Absent)
            }
            fn sceller(&self, _: &Secret<32>, _: &Secret<32>) -> Result<Scelle, ErreurTpm> {
                Err(ErreurTpm::Absent)
            }
            fn desceller(&self, _: &Scelle, _: &Secret<32>) -> Result<Secret<32>, ErreurTpm> {
                Err(ErreurTpm::Absent)
            }
        }
        let d = dossier("entretemps");
        let f = d.join("coffre.bin");
        let e = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &Entretemps(f.clone())).err().expect("refus");
        assert!(matches!(&e, ErreurCoffre::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists), "{e}");
        assert_eq!(std::fs::read(&f).unwrap(), b"le coffre d'avant");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "aucun temporaire laissé");
        std::fs::remove_file(&f).unwrap();
        Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &SansPuce).unwrap();
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "ni après une création réussie");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Écrire un coffre que `ouvrir` refuserait de lire le perdrait : refusé, fichier intact.
    #[test]
    fn p7_le_coffre_refuse_d_ecrire_ce_qu_il_ne_relirait_pas() {
        let d = dossier("trop-grand");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        let avant = std::fs::read(&f).unwrap();
        // Le bourrage ajoute une longueur de 4 octets.
        let limite = (TAILLE_MAX - MARGE_ENVELOPPE) as usize - 4;
        assert!(c.enregistrer(&vec![0u8; limite + 1]).is_err());
        assert_eq!(std::fs::read(&f).unwrap(), avant);
        // Juste sous la borne : écrit, et relu.
        let plein = vec![7u8; limite];
        c.enregistrer(&plein).unwrap();
        assert!(std::fs::metadata(&f).unwrap().len() <= TAILLE_MAX, "l'enveloppe tient dans la marge");
        assert_eq!(Coffre::ouvrir(&f, b"phrase", &puce).unwrap().contenu[..], plein[..]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// La taille du fichier ne suit pas le nombre d'amis : elle avance par paliers.
    #[test]
    fn p7_la_taille_du_coffre_ne_dit_pas_combien_d_amis() {
        let d = dossier("paliers");
        let f = d.join("coffre.bin");
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"", &SansPuce).unwrap();
        let taille = |n: usize| {
            c.enregistrer(&vec![b'a'; n]).unwrap();
            assert_eq!(Coffre::ouvrir(&f, b"phrase", &SansPuce).unwrap().contenu.len(), n);
            std::fs::metadata(&f).unwrap().len()
        };
        assert_eq!(taille(0), taille(1));
        assert_eq!(taille(1), taille(codec::PALIER_MIN - 4));
        assert!(taille(codec::PALIER_MIN - 3) > taille(codec::PALIER_MIN - 4));
        assert_eq!(taille(5_000), taille(8_000));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Seul un blob abîmé est définitif ; tout autre refus de Windows se réessaie.
    #[test]
    fn p7_un_refus_passager_de_windows_ne_condamne_pas_le_coffre() {
        let e = |code: u32| erreur_dpapi(std::io::Error::from_raw_os_error(code as i32));
        for code in [13, 87, 0xD000_000D] {
            assert!(matches!(e(code), ErreurCoffre::Illisible(_)), "{code:#x}");
        }
        // NTE_BAD_KEY_STATE (autre compte, ou mot de passe réinitialisé), RPC_S_SERVER_UNAVAILABLE, accès refusé.
        for code in [0x8009_000B, 1722, 5] {
            let err = e(code);
            assert!(matches!(err, ErreurCoffre::Windows(_)), "{code:#x}");
            assert!(err.to_string().contains("réessaie") && err.to_string().contains("sauvegarde de secours"), "{err}");
        }
        assert!(matches!(erreur_dpapi(std::io::Error::other("x")), ErreurCoffre::Windows(_)));
    }

    #[test]
    fn p5_coffre_refuse_une_mauvaise_phrase_sans_toucher_au_fichier() {
        let d = dossier("phrase");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        Coffre::creer(&f, b"bonne phrase", RAPIDE, b"c", &puce).unwrap();
        let avant = std::fs::read(&f).unwrap();
        assert!(matches!(Coffre::ouvrir(&f, b"mauvaise phrase", &puce), Err(ErreurCoffre::PhraseIncorrecte)));
        assert_eq!(std::fs::read(&f).unwrap(), avant, "fichier intact");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p5_coffre_altere_ou_tronque_est_illisible() {
        let d = dossier("altere");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        let bon = std::fs::read(&f).unwrap();
        for i in [0, bon.len() / 2, bon.len() - 1] {
            let mut v = bon.clone();
            v[i] ^= 0x40;
            std::fs::write(&f, &v).unwrap();
            assert!(matches!(Coffre::ouvrir(&f, b"phrase", &puce), Err(ErreurCoffre::Illisible(_) | ErreurCoffre::PhraseIncorrecte)), "octet {i}");
        }
        std::fs::write(&f, &bon[..bon.len() / 2]).unwrap();
        assert!(matches!(Coffre::ouvrir(&f, b"phrase", &puce), Err(ErreurCoffre::Illisible(_))));
        std::fs::write(&f, b"").unwrap();
        assert!(matches!(Coffre::ouvrir(&f, b"phrase", &puce), Err(ErreurCoffre::Illisible(_))));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le coffre interne seul (sans DPAPI) : un en-tête forgé qui exige une mémoire hors bornes, ou
    /// un blob TPM géant, est refusé AVANT Argon2id ou la puce.
    #[test]
    fn p5_coffre_refuse_des_parametres_argon2_hors_bornes() {
        let mut e = Ecrivain::new();
        e.octets(MAGIE).u8(VERSION).u32(u32::MAX).u32(1).u32(1).octets(&[0; 32]).u8(0).octets(&[0; 40]);
        assert!(matches!(lire_interne(&e.fin()), Err(ErreurCoffre::Illisible(_))));
        assert!(!ParamsArgon { m_kio: 1024, t: 1, p: 1 }.valides());
        assert!(ParamsArgon::DEFAUT.valides());
        let mut e = Ecrivain::new();
        e.octets(MAGIE).u8(VERSION).u32(RAPIDE.m_kio).u32(1).u32(1).octets(&[0; 32]).u8(1).lp32(&vec![0; MAX_BLOB_TPM + 1]).lp32(&[0; 8]).octets(&[0; 40]);
        assert!(matches!(lire_interne(&e.fin()), Err(ErreurCoffre::Illisible(_))), "blob TPM géant");
        let mut e = Ecrivain::new();
        e.octets(MAGIE).u8(VERSION).u32(RAPIDE.m_kio).u32(1).u32(1).octets(&[0; 32]).u8(7).octets(&[0; 40]);
        assert!(matches!(lire_interne(&e.fin()), Err(ErreurCoffre::Illisible(_))), "facteur inconnu");
        for (version, lisible) in [(1, false), (2, true), (3, false)] {
            let mut e = Ecrivain::new();
            e.octets(MAGIE).u8(version).u32(RAPIDE.m_kio).u32(1).u32(1).octets(&[0; 32]).u8(0).octets(&[0; 40]);
            assert_eq!(lire_interne(&e.fin()).is_ok(), lisible, "version {version}");
        }
    }

    /// Un coffre écrit par une version plus récente n'est pas abîmé : l'erreur demande une mise à
    /// jour, sans parler de le mettre de côté. Une version plus ancienne, elle, n'a jamais été publiée.
    #[test]
    fn un_coffre_d_une_version_plus_recente_n_est_pas_illisible() {
        let d = dossier("plus-recent");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        for version in [VERSION + 1, u8::MAX] {
            poser_version(&f, version);
            let avant = std::fs::read(&f).unwrap();
            // Avant la phrase et la puce : une mauvaise phrase n'y change rien et n'est pas comptée.
            let e = Coffre::ouvrir(&f, b"mauvaise", &puce).err().expect("refus");
            assert!(matches!(e, ErreurCoffre::PlusRecent), "version {version} : {e}");
            assert!(e.to_string().contains("mets ghost link à jour") && !e.to_string().contains("de côté"), "{e}");
            assert_eq!(puce.echecs.load(Ordering::SeqCst), 0);
            assert_eq!(std::fs::read(&f).unwrap(), avant);
        }
        for version in [0, VERSION - 1] {
            poser_version(&f, version);
            assert!(matches!(Coffre::ouvrir(&f, b"phrase", &puce), Err(ErreurCoffre::Illisible("format"))), "version {version}");
        }
        poser_version(&f, VERSION);
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &puce).unwrap().contenu[..], b"contenu");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p7_coffre_a_trois_facteurs() {
        let d = dossier("trois");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        assert!(c.protege_par_tpm() && c.pourquoi_sans_tpm().is_none());
        assert_eq!(facteur(&f), 1);
        let o = Coffre::ouvrir(&f, b"phrase", &puce).unwrap();
        assert!(o.coffre.protege_par_tpm() && !o.tpm_ajoute);
        assert!(c.verifier_phrase(b"phrase", &puce).unwrap());
        assert!(!c.verifier_phrase(b"phrasE", &puce).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Une mauvaise phrase est comptée par la PUCE, qui finit par imposer une pause : même la bonne
    /// phrase attend, et le coffre n'est jamais touché.
    #[test]
    fn p7_la_puce_compte_les_mauvaises_phrases() {
        let d = dossier("martelage");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        let avant = std::fs::read(&f).unwrap();
        assert!(matches!(Coffre::ouvrir(&f, b"mauvaise", &puce), Err(ErreurCoffre::PhraseIncorrecte)));
        assert!(!c.verifier_phrase(b"mauvaise", &puce).unwrap());
        assert_eq!(puce.echecs.load(Ordering::SeqCst), 2, "la phrase est vérifiée par la puce, pas après elle");
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &puce).unwrap().contenu[..], b"contenu");
        assert!(matches!(Coffre::ouvrir(&f, b"mauvaise", &puce), Err(ErreurCoffre::PhraseIncorrecte)));
        let e = Coffre::ouvrir(&f, b"phrase", &puce).err().expect("pause");
        assert!(matches!(e, ErreurCoffre::Tpm(ErreurTpm::Pause(Some(7200)))));
        assert!(e.to_string().contains("pause de 2 h") && e.to_string().contains("intact"), "{e}");
        assert!(matches!(c.verifier_phrase(b"phrase", &puce), Err(ErreurCoffre::Tpm(ErreurTpm::Pause(_)))));
        puce.echecs.store(0, Ordering::SeqCst);
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &puce).unwrap().contenu[..], b"contenu");
        assert_eq!(std::fs::read(&f).unwrap(), avant);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p7_puce_reinitialisee_ou_absente_le_coffre_reste_intact() {
        let d = dossier("puce-perdue");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        let avant = std::fs::read(&f).unwrap();
        puce.reinitialiser();
        for phrase in [&b"phrase"[..], b"mauvaise"] {
            let e = Coffre::ouvrir(&f, phrase, &puce).err().expect("refus");
            assert!(matches!(e, ErreurCoffre::Tpm(ErreurTpm::Etranger(..))), "{e}");
            assert!(e.to_string().contains("réinitialisée") && e.to_string().contains("sauvegarde de secours"), "{e}");
        }
        puce.retirer();
        assert!(matches!(Coffre::ouvrir(&f, b"phrase", &puce), Err(ErreurCoffre::Tpm(ErreurTpm::Absent))));
        assert!(matches!(Coffre::ouvrir(&f, b"phrase", &SansPuce), Err(ErreurCoffre::Tpm(ErreurTpm::Absent))));
        assert_eq!(std::fs::read(&f).unwrap(), avant, "jamais réécrit");
        assert!(ErreurCoffre::Tpm(ErreurTpm::Absent).to_string().contains("sauvegarde de secours"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p7_coffre_sans_puce_puis_puce_ajoutee() {
        let d = dossier("sans-puce");
        let f = d.join("coffre.bin");
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &SansPuce).unwrap();
        assert!(!c.protege_par_tpm());
        assert!(c.pourquoi_sans_tpm().is_some_and(|r| r.contains("TPM")));
        assert_eq!(facteur(&f), 0);
        let o = Coffre::ouvrir(&f, b"phrase", &SansPuce).unwrap();
        assert!(!o.tpm_ajoute && !o.coffre.protege_par_tpm());
        // Une puce apparaît (activée dans le BIOS) : le coffre la prend à l'ouverture suivante.
        let puce = PuceSimulee::new();
        let o = Coffre::ouvrir(&f, b"phrase", &puce).unwrap();
        assert!(o.tpm_ajoute && o.coffre.protege_par_tpm());
        assert_eq!(&o.contenu[..], b"contenu");
        assert_eq!(facteur(&f), 1);
        assert!(matches!(Coffre::ouvrir(&f, b"phrase", &SansPuce), Err(ErreurCoffre::Tpm(_))), "désormais lié à la puce");
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &puce).unwrap().contenu[..], b"contenu");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Ajouter la puce est un plus : un disque plein ou un fichier que l'on ne peut pas remplacer
    /// n'empêche pas d'ouvrir le coffre, qui reste alors sans elle et utilisable.
    #[cfg(windows)]
    #[test]
    fn p7_l_ajout_de_la_puce_n_empeche_jamais_d_ouvrir() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = dossier("ajout-impossible");
        let f = d.join("coffre.bin");
        Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &SansPuce).unwrap();
        let avant = std::fs::read(&f).unwrap();
        // Un autre programme tient le fichier en lecture partagée : lisible, pas remplaçable.
        let tenu = std::fs::OpenOptions::new().read(true).share_mode(1).open(&f).unwrap();
        let o = Coffre::ouvrir(&f, b"phrase", &PuceSimulee::new()).expect("ouvert sans la puce");
        assert!(!o.tpm_ajoute && !o.coffre.protege_par_tpm());
        assert!(o.coffre.pourquoi_sans_tpm().is_some_and(|r| r.contains("écriture")), "{:?}", o.coffre.pourquoi_sans_tpm());
        assert_eq!(&o.contenu[..], b"contenu");
        assert_eq!(std::fs::read(&f).unwrap(), avant);
        drop(tenu);
        // Le coffre rendu écrit toujours sous sa clé d'origine.
        o.coffre.enregistrer(b"nouveau").unwrap();
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &SansPuce).unwrap().contenu[..], b"nouveau");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p7_une_puce_qui_rend_autre_chose_n_est_pas_utilisee() {
        let d = dossier("menteuse");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        puce.menteuse.store(true, Ordering::SeqCst);
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        assert!(!c.protege_par_tpm(), "un coffre que la puce ne saurait pas rouvrir serait perdu");
        assert!(c.pourquoi_sans_tpm().is_some());
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &SansPuce).unwrap().contenu[..], b"contenu");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Clé et autorisation de la puce, calculées par une référence Python indépendante, hors dépôt.
    #[test]
    fn p7_derivations_du_coffre_croisees_avec_la_reference() {
        let argon = Secret::depuis(&[0x11; 32]).unwrap();
        let t = Secret::depuis(&[0x22; 32]).unwrap();
        let sel: [u8; 32] = std::array::from_fn(|i| i as u8);
        let hex = |s: Secret<32>| s.octets().iter().map(|o| format!("{o:02x}")).collect::<String>();
        assert_eq!(hex(acces_puce(&argon, &sel)), "97a055b71f1ef647ca24b6792d3439ebfa2b4b754ed7836550ffe7edc021c3e3");
        assert_eq!(hex(combiner(&argon, &sel, Some(&t))), "274d275064327d59ad134f6d63f71318c565d323a07b0ddae5f0dd2daa6b65b4");
        assert_eq!(hex(combiner(&argon, &sel, None)), "51ad01c99b16cadaa5024a2c001e2b7c66c8feb2980eb7188b247a91960ebad2");
    }

    /// La clé dépend VRAIMENT du secret de la puce : avec la bonne phrase et le bon compte Windows,
    /// un secret descellé différent n'ouvre rien (sinon le facteur TPM ne serait qu'une étiquette).
    #[test]
    fn p7_la_cle_depend_du_secret_de_la_puce() {
        let d = dossier("cle-puce");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        let avant = std::fs::read(&f).unwrap();
        puce.menteuse.store(true, Ordering::SeqCst);
        assert!(matches!(Coffre::ouvrir(&f, b"phrase", &puce), Err(ErreurCoffre::Illisible(_))), "phrase acceptée par la puce : ce n'est pas elle");
        assert!(!c.verifier_phrase(b"phrase", &puce).unwrap());
        assert_eq!(std::fs::read(&f).unwrap(), avant, "jamais réécrit");
        puce.menteuse.store(false, Ordering::SeqCst);
        assert_eq!(&Coffre::ouvrir(&f, b"phrase", &puce).unwrap().contenu[..], b"contenu");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p7_en_tete_altere_jamais_accepte() {
        let d = dossier("entete");
        let f = d.join("coffre.bin");
        let puce = PuceSimulee::new();
        Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &puce).unwrap();
        let interne = dpapi::deproteger(&std::fs::read(&f).unwrap(), ENTROPIE_DPAPI).unwrap();
        let facteur = 8 + 1 + 12 + 32;
        for i in [facteur, facteur + 3, facteur + 10, facteur + 40, interne.len() - 30] {
            let mut v = interne.to_vec();
            v[i] ^= 0x01;
            std::fs::write(&f, dpapi::proteger(&v, ENTROPIE_DPAPI).unwrap()).unwrap();
            assert!(Coffre::ouvrir(&f, b"phrase", &puce).is_err(), "octet {i} altéré accepté");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// La vraie puce de ce PC (sautée sans TPM) : création, ouverture, phrase vérifiée.
    #[test]
    fn p7_coffre_sur_la_vraie_puce() {
        if let Err(e) = PuceSysteme.disponible() {
            eprintln!("TPM indisponible ici ({e}) : coffre sur la vraie puce non testé");
            return;
        }
        let d = dossier("vraie-puce");
        let f = d.join("coffre.bin");
        let debut = std::time::Instant::now();
        let c = Coffre::creer(&f, b"phrase", RAPIDE, b"contenu", &PuceSysteme).unwrap();
        let creation = debut.elapsed();
        assert!(c.protege_par_tpm(), "{:?}", c.pourquoi_sans_tpm());
        let debut = std::time::Instant::now();
        let o = Coffre::ouvrir(&f, b"phrase", &PuceSysteme).unwrap();
        eprintln!("vraie puce : création {creation:?}, ouverture {:?}", debut.elapsed());
        assert_eq!(&o.contenu[..], b"contenu");
        assert!(c.verifier_phrase(b"phrase", &PuceSysteme).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Mesure du coût d'Argon2id (--release, --ignored) pour fixer `ParamsArgon::DEFAUT`.
    #[test]
    #[ignore]
    fn p5_mesure_argon2() {
        for p in [ParamsArgon { m_kio: 64 * 1024, t: 3, p: 1 }, ParamsArgon { m_kio: 256 * 1024, t: 3, p: 1 }, ParamsArgon { m_kio: 512 * 1024, t: 2, p: 1 }, ParamsArgon { m_kio: 1024 * 1024, t: 1, p: 1 }] {
            let debut = std::time::Instant::now();
            let _ = argon2id(b"phrase de mesure", &[7; 32], p).unwrap();
            eprintln!("Argon2id m={} Mio t={} p={} : {:?}", p.m_kio / 1024, p.t, p.p, debut.elapsed());
        }
    }
}

/// En-tête du coffre interne, validé.
struct Entete {
    params: ParamsArgon,
    sel: [u8; 32],
    scelle: Option<Scelle>,
    /// Longueur de l'en-tête : données associées du chiffrement.
    longueur: usize,
}

/// Lit le coffre interne (après DPAPI) : en-tête validé, sans dériver de clé ni toucher la puce.
fn lire_interne(interne: &[u8]) -> Result<Entete, ErreurCoffre> {
    let mut l = Lecteur::new(interne);
    let format = || ErreurCoffre::Illisible("format");
    if l.octets(MAGIE.len()) != Some(&MAGIE[..]) {
        return Err(format());
    }
    match l.u8() {
        Some(VERSION) => {}
        Some(v) if v > VERSION => return Err(ErreurCoffre::PlusRecent),
        _ => return Err(format()),
    }
    let (Some(m_kio), Some(t), Some(p), Some(sel)) = (l.u32(), l.u32(), l.u32(), l.tableau::<32>()) else {
        return Err(format());
    };
    let params = ParamsArgon { m_kio, t, p };
    if !params.valides() {
        return Err(ErreurCoffre::Illisible("paramètres Argon2id"));
    }
    let scelle = match l.u8() {
        Some(0) => None,
        Some(1) => {
            let public = l.lp32(MAX_BLOB_TPM).ok_or(ErreurCoffre::Illisible("blob TPM"))?.to_vec();
            let prive = l.lp32(MAX_BLOB_TPM).ok_or(ErreurCoffre::Illisible("blob TPM"))?.to_vec();
            Some(Scelle { public, prive })
        }
        _ => return Err(format()),
    };
    let longueur = interne.len() - l.reste();
    if l.reste() < super::aead::TAILLE_NONCE + super::aead::TAILLE_TAG {
        return Err(format());
    }
    Ok(Entete { params, sel, scelle, longueur })
}

/// Argon2id (RFC 9106, version 0x13) → 32 octets. Seule erreur possible avec des paramètres
/// validés : la mémoire (jusqu'à 4 Gio) refusée par le système.
pub(crate) fn argon2id(secret: &[u8], sel: &[u8; 32], p: ParamsArgon) -> Result<Secret<32>, ErreurCoffre> {
    let memoire = || ErreurCoffre::Io(std::io::Error::new(std::io::ErrorKind::OutOfMemory, format!("mémoire insuffisante pour Argon2id ({} Mio)", p.m_kio / 1024)));
    let params = argon2::Params::new(p.m_kio, p.t, p.p, Some(32)).map_err(|_| ErreurCoffre::Illisible("paramètres Argon2id"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut cle = Secret::<32>::zero();
    a.hash_password_into(secret, sel, cle.octets_mut()).map_err(|e| match e {
        argon2::Error::OutOfMemory => memoire(),
        _ => ErreurCoffre::Illisible("Argon2id"),
    })?;
    Ok(cle)
}
