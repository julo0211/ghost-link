//! Fichier de transfert d'une moitié de masque (`.glmasque`), son code, et la clé USB qui le porte.
//!
//! La moitié ne voyage que sur un support amovible, scellée sous un code de 130 bits que l'ami lit à
//! l'écran de l'autre : jamais par le réseau, jamais copiée ailleurs sur le disque. Ce sceau ne tient
//! que par le calcul (Argon2id, XChaCha20-Poly1305) : ce qui protège vraiment la moitié, c'est de ne
//! pas quitter la clé des yeux, puis de la détruire ou de la mettre sous clé.

use super::format::{zone_etat, MOITIES};
use crate::crypto::aead::{Boite, TAILLE_TAG};
use crate::crypto::codec::{Ecrivain, Lecteur};
use crate::crypto::coffre::{self, ErreurCoffre, ParamsArgon};
use crate::crypto::secours::ALPHABET;
use crate::crypto::{alea, kdf, Secret};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIE: &[u8; 8] = b"GLMASQUE";
const VERSION: u8 = 1;
/// En clair, et lié au sceau : magie, version, paramètres d'Argon2id, sel, nonce.
const L_ENTETE: usize = 8 + 1 + 3 * 4 + 32 + 24;
/// En tête du clair : id, émetteur, destinataire, sens, qualité, taille, zone.
const L_TETE: usize = 16 + 32 + 32 + 1 + 1 + 8 + 8;
/// Ce qu'un fichier pèse de plus que sa moitié.
pub(crate) const SURCOUT_FICHIER: u64 = (L_ENTETE + L_TETE + TAILLE_TAG) as u64;
/// Mémoire d'Argon2id acceptée à la lecture (256 Mio) : un fichier forgé n'en demande pas plus.
pub(crate) const M_KIO_MAX: u32 = 262_144;

const REFUS: &str = "fichier refusé : ce n'est pas un fichier de masque ghost link";
const CODE_FAUX: &str = "code faux ou fichier abîmé";
const PAS_UNE_CLE: &str = "seule une clé USB (support amovible) est acceptée";

/// Ce qu'un fichier de transfert contient. Pas de `Debug` : la moitié est un secret.
pub(crate) struct Contenu {
    pub(crate) id: [u8; 16],
    /// Identifiant iroh PERMANENT de celui qui a tiré cette moitié, jamais son code éphémère.
    pub(crate) emetteur: [u8; 32],
    /// Identifiant iroh PERMANENT de celui qui doit l'importer.
    pub(crate) destinataire: [u8; 32],
    pub(crate) sens: u8,
    /// `tirage::Qualite` de celui qui a tiré ; 3 et 4 sont réservés à une source externe.
    pub(crate) qualite: u8,
    pub(crate) moitie: Zeroizing<Vec<u8>>,
}

pub(crate) struct Entete {
    pub(crate) params: ParamsArgon,
    pub(crate) sel: [u8; 32],
    pub(crate) nonce: [u8; 24],
}

/// Un volume où écrire une moitié. `serie` reconnaît la clé : une autre peut prendre la même lettre.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SupportAmovible {
    pub(crate) racine: PathBuf,
    pub(crate) nom: String,
    pub(crate) libre: u64,
    pub(crate) serie: u32,
}

// ---- Code de transfert ----

/// Ce qui entre dans Argon2id : 26 caractères, 130 bits.
const L_CANONIQUE: usize = 26;
/// Ce que l'utilisateur lit et tape : le canonique et deux caractères de contrôle.
const L_CODE: usize = L_CANONIQUE + 2;

/// Un code neuf : tel qu'on l'affiche (7 groupes de 4), et tel qu'il entre dans Argon2id. ghost link
/// ne le garde nulle part : la fenêtre fermée, il est perdu, et le fichier avec lui.
pub(crate) fn nouveau_code() -> (Zeroizing<String>, Zeroizing<String>) {
    let mut hasard = Zeroizing::new([0u8; L_CANONIQUE]);
    alea::remplir(&mut hasard[..]);
    let mut canonique = Zeroizing::new(String::with_capacity(L_CANONIQUE));
    // 256 est un multiple de 32 : garder 5 bits de chaque octet reste uniforme.
    hasard.iter().for_each(|o| canonique.push(char::from(ALPHABET[usize::from(o & 0x1F)])));
    (afficher(&canonique), canonique)
}

/// Les 10 premiers bits d'un MAC du code. Il attrape une faute de frappe avant Argon2id, 1 023 fois sur
/// 1 024 ; il ne protège rien, puisqu'il se calcule à partir du code.
fn controle(canonique: &str) -> [u8; 2] {
    let m = Zeroizing::new(kdf::mac("masque/v1/code", b"", &[canonique.as_bytes()]));
    [ALPHABET[usize::from(m[0] >> 3)], ALPHABET[usize::from(((m[0] & 0x07) << 2) | (m[1] >> 6))]]
}

fn afficher(canonique: &str) -> Zeroizing<String> {
    let mut affiche = Zeroizing::new(String::with_capacity(L_CODE + L_CODE / 4 - 1));
    for (i, o) in canonique.bytes().chain(controle(canonique)).enumerate() {
        if i > 0 && i % 4 == 0 {
            affiche.push('-');
        }
        affiche.push(char::from(o));
    }
    affiche
}

/// Le code tel qu'il a été tapé → ses 26 caractères canoniques. Blancs et tirets ignorés, casse
/// ignorée, `O` lu `0`, `I` et `L` lus `1` : l'alphabet n'a aucune de ces trois lettres.
pub(crate) fn lire_code(saisie: &str) -> Result<Zeroizing<String>, String> {
    const INCOMPLET: &str = "code de transfert incomplet (28 caractères attendus)";
    // Capacité finale d'emblée : aucune copie du code ne reste derrière un agrandissement.
    let mut lu = Zeroizing::new(String::with_capacity(L_CODE));
    for c in saisie.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            autre => autre,
        };
        if lu.len() == L_CODE || !u8::try_from(c).is_ok_and(|o| ALPHABET.contains(&o)) {
            return Err(INCOMPLET.into());
        }
        lu.push(c);
    }
    if lu.len() != L_CODE {
        return Err(INCOMPLET.into());
    }
    if controle(&lu[..L_CANONIQUE]) != lu.as_bytes()[L_CANONIQUE..] {
        return Err("faute de frappe dans le code (contrôle faux)".into());
    }
    lu.truncate(L_CANONIQUE);
    Ok(lu)
}

// ---- Fichier ----

#[cfg(test)]
thread_local! {
    /// Nombre d'Argon2id lancés par ce fil : les tests y voient qu'un fichier refusé n'en a pas coûté.
    static DERIVATIONS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Octets lus sur un fichier par ce fil : un fichier refusé sur sa taille n'en a coûté aucun.
    static LUS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn params_admis(p: ParamsArgon) -> bool {
    p.valides() && p.m_kio <= M_KIO_MAX
}

/// La clé du fichier. Les paramètres doivent déjà être admis : c'est ici que la mémoire se réserve.
fn cle_de(code_canonique: &str, sel: &[u8; 32], params: ParamsArgon) -> Result<Secret<32>, String> {
    #[cfg(test)]
    DERIVATIONS.with(|d| d.set(d.get() + 1));
    // Un manque de mémoire est une erreur à dire, pas un arrêt ; sans le « coffre inaccessible » du coffre.
    let argon = coffre::argon2id(code_canonique.as_bytes(), sel, params).map_err(|e| match e {
        ErreurCoffre::Io(e) => e.to_string(),
        _ => "Argon2id a échoué".to_owned(),
    })?;
    let mut cle = Secret::<32>::zero();
    kdf::deriver("masque/v1/transfert", sel, &[argon.octets()], cle.octets_mut());
    Ok(cle)
}

fn entete_octets(params: ParamsArgon, sel: &[u8; 32], nonce: &[u8; 24]) -> [u8; L_ENTETE] {
    let mut e = Ecrivain::new();
    e.octets(MAGIE).u8(VERSION).u32(params.m_kio).u32(params.t).u32(params.p).octets(sel).octets(nonce);
    e.fin()[..].try_into().expect("en-tête de 77 octets")
}

/// L'en-tête d'un fichier. Rien de ce qu'il contient ne fait réserver de la mémoire avant ce contrôle :
/// un fichier hostile ne peut demander ni plus de 256 Mio, ni des passes sans fin. Les paramètres sont
/// ceux DU FICHIER : une version future pourra les durcir sans changer le format.
pub(crate) fn lire_entete(b: &[u8]) -> Result<Entete, String> {
    entete_brut(b).filter(|e| params_admis(e.params)).ok_or_else(|| REFUS.to_owned())
}

fn entete_brut(b: &[u8]) -> Option<Entete> {
    let mut l = Lecteur::new(b);
    let (magie, version) = (l.tableau::<8>()?, l.u8()?);
    let params = ParamsArgon { m_kio: l.u32()?, t: l.u32()?, p: l.u32()? };
    let (sel, nonce) = (l.tableau()?, l.tableau()?);
    (l.fini() && magie == *MAGIE && version == VERSION).then_some(Entete { params, sel, nonce })
}

/// Le clair, à sa taille finale d'emblée : il n'est jamais agrandi, donc jamais recopié.
fn clair_de(c: &Contenu) -> Zeroizing<Vec<u8>> {
    let taille = c.moitie.len() as u64;
    let mut clair = Zeroizing::new(Vec::with_capacity(L_TETE + c.moitie.len()));
    clair.extend_from_slice(&c.id);
    clair.extend_from_slice(&c.emetteur);
    clair.extend_from_slice(&c.destinataire);
    clair.extend_from_slice(&[c.sens, c.qualite]);
    clair.extend_from_slice(&taille.to_be_bytes());
    clair.extend_from_slice(&zone_etat(taille).to_be_bytes());
    clair.extend_from_slice(&c.moitie);
    clair
}

/// `clair` fait `L_TETE + taille` octets : `ouvrir` l'a établi sur la longueur du fichier. Le sceau
/// était juste ; ce qui est contrôlé ici vient donc de quelqu'un qui avait le code.
fn contenu_de(mut clair: Zeroizing<Vec<u8>>, taille: u64) -> Option<Contenu> {
    let mut l = Lecteur::new(&clair[..L_TETE]);
    let (id, emetteur, destinataire) = (l.tableau()?, l.tableau()?, l.tableau()?);
    let (sens, qualite) = (l.u8()?, l.u8()?);
    if sens > 1 || !(1..=4).contains(&qualite) || l.u64()? != taille || l.u64()? != zone_etat(taille) {
        return None;
    }
    // La tête est retirée sur place : pas de seconde copie de la moitié. `Zeroizing` efface toute la
    // capacité, octets décalés compris.
    clair.drain(..L_TETE);
    Some(Contenu { id, emetteur, destinataire, sens, qualite, moitie: clair })
}

/// Scelle une moitié sous le code. Sel et nonce neufs à chaque fichier.
pub(crate) fn sceller(c: &Contenu, code_canonique: &str, params: ParamsArgon) -> Result<Vec<u8>, String> {
    let (mut sel, mut nonce) = ([0u8; 32], [0u8; 24]);
    alea::remplir(&mut sel);
    alea::remplir(&mut nonce);
    sceller_avec(c, code_canonique, params, &sel, &nonce)
}

fn sceller_avec(c: &Contenu, code_canonique: &str, params: ParamsArgon, sel: &[u8; 32], nonce: &[u8; 24]) -> Result<Vec<u8>, String> {
    // Rien de ce que la lecture refuserait n'est écrit : le fichier ne s'ouvrirait plus jamais.
    if !MOITIES.contains(&(c.moitie.len() as u64)) || c.sens > 1 || !(1..=4).contains(&c.qualite) || !params_admis(params) {
        return Err("moitié de masque incohérente (taille, sens, qualité ou paramètres)".into());
    }
    let entete = entete_octets(params, sel, nonce);
    // Argon2id d'abord : sa mémoire est rendue avant que le clair et le chiffré ne soient réservés.
    let boite = Boite::new(&cle_de(code_canonique, sel, params)?);
    let clair = clair_de(c);
    let chiffre = boite.sceller_avec(nonce, &entete, &clair);
    drop(clair);
    let mut sortie = Vec::with_capacity(L_ENTETE + chiffre.len());
    sortie.extend_from_slice(&entete);
    sortie.extend_from_slice(&chiffre);
    Ok(sortie)
}

/// Ouvre un fichier déjà en mémoire. Aucun refus ne dit lequel du code ou du fichier est en cause : le
/// sceau ne permet pas de le savoir.
pub(crate) fn ouvrir(octets: &[u8], code_canonique: &str) -> Result<Contenu, String> {
    let taille = MOITIES.into_iter().find(|t| octets.len() as u64 == SURCOUT_FICHIER + t).ok_or(REFUS)?;
    let (tete, chiffre) = octets.split_at(L_ENTETE);
    let entete = lire_entete(tete)?;
    let cle = cle_de(code_canonique, &entete.sel, entete.params)?;
    let clair = Boite::new(&cle).ouvrir_avec(&entete.nonce, tete, chiffre).ok_or(CODE_FAUX)?;
    contenu_de(clair, taille).ok_or_else(|| REFUS.to_owned())
}

/// Lit puis ouvre un fichier. UNE ouverture : la taille est contrôlée, puis les octets sont lus, par la
/// même poignée (le fichier pourrait être remplacé entre deux ouvertures).
pub(crate) fn lire_fichier(chemin: &Path, code_canonique: &str) -> Result<Contenu, String> {
    let mut f = File::open(chemin).map_err(illisible)?;
    let taille = f.metadata().map_err(illisible)?.len();
    if !MOITIES.iter().any(|t| taille == SURCOUT_FICHIER + t) {
        return Err(REFUS.into());
    }
    ouvrir(&lire_borne(&mut f, taille)?, code_canonique)
}

fn illisible(e: io::Error) -> String {
    format!("lecture du fichier impossible : {e}")
}

/// Exactement `annonce` octets, sinon un refus. Tampon ordinaire : il ne contient que du chiffré.
fn lire_borne(f: &mut impl Read, annonce: u64) -> Result<Vec<u8>, String> {
    let mut octets = Vec::with_capacity(annonce as usize);
    lire_dans(f, annonce, &mut octets).map(|()| octets)
}

/// `octets` est réservé à `annonce` par l'appelant et ne grandit jamais : la lecture s'arrête à
/// l'annoncé, et un fichier qui a grossi depuis la mesure se voit à un octet de plus, lu à part.
fn lire_dans(f: &mut impl Read, annonce: u64, octets: &mut Vec<u8>) -> Result<(), String> {
    let lu = f.by_ref().take(annonce).read_to_end(octets).map_err(illisible)?;
    let mut de_trop = [0u8; 1];
    let suite = f.read(&mut de_trop).map_err(illisible)?;
    #[cfg(test)]
    LUS.with(|l| l.set(l.get() + (lu + suite) as u64));
    if lu as u64 != annonce || suite != 0 {
        return Err(REFUS.into());
    }
    Ok(())
}

/// Vrai pour un fichier de transfert, même renommé : `send_file` et `send_gfile` le refusent, une
/// moitié de masque ne passe JAMAIS par le réseau. Un fichier illisible n'est jugé que sur son nom.
pub(crate) fn est_fichier_de_masque(chemin: &Path) -> bool {
    let mut magie = [0u8; 8];
    chemin.extension().is_some_and(|e| e.eq_ignore_ascii_case("glmasque"))
        || (File::open(chemin).and_then(|mut f| f.read_exact(&mut magie)).is_ok() && magie == *MAGIE)
}

// ---- Clé USB ----

/// `GetDriveTypeW` : support amovible.
const DRIVE_REMOVABLE: u32 = 2;
/// Drapeau de `GetVolumeInformationW` : volume en lecture seule.
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
#[cfg(windows)]
const SEM_FAILCRITICALERRORS: u32 = 1;
/// Noms tirés avant de renoncer : 32 bits de hasard, une collision est déjà un accident.
const ESSAIS_DE_NOM: u32 = 8;
const TRANCHE_D_EFFACEMENT: u64 = 1 << 20;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    /// Dans une feature de `windows-sys` que l'application n'active pas.
    fn SetThreadErrorMode(nouveau: u32, ancien: *mut u32) -> i32;
}

/// Les crochets de développement n'existent que dans une build de développement lancée avec un profil
/// jetable : dans une version publiée, toujours faux.
pub(crate) fn crochets_dev(debug: bool, jetable: bool) -> bool {
    debug && jetable
}

/// `GHOSTLINK_MASQUE_SUPPORT_DEV` : jamais lue par une version publiée, ni par un test (elle
/// changerait le comportement des tests qui tournent en même temps).
fn variable_dev() -> Option<OsString> {
    if cfg!(test) || !cfg!(debug_assertions) {
        return None;
    }
    std::env::var_os("GHOSTLINK_MASQUE_SUPPORT_DEV")
}

/// Le dossier qui tient lieu de clé USB aux essais de bout en bout, sous sa forme canonique.
fn dossier_dev(crochets: bool, valeur: Option<OsString>) -> Option<PathBuf> {
    let valeur = valeur.filter(|v| crochets && !v.is_empty())?;
    std::fs::canonicalize(valeur).ok().filter(|d| d.is_dir())
}

fn racine_dev() -> Option<&'static Path> {
    static DOSSIER: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    DOSSIER.get_or_init(|| dossier_dev(crochets_dev(cfg!(debug_assertions), crate::profil::profil_jetable()), variable_dev())).as_deref()
}

/// Les dossiers admis à la place d'une clé : celui de développement, et ceux des tests.
fn dossiers_admis() -> Vec<SupportAmovible> {
    let dev = racine_dev().and_then(support_dev);
    #[cfg(test)]
    return dev.into_iter().chain(tests::supports_d_essai()).collect();
    #[cfg(not(test))]
    dev.into_iter().collect()
}

fn support_dev(dossier: &Path) -> Option<SupportAmovible> {
    Some(SupportAmovible { racine: dossier.to_owned(), nom: "(dev)".into(), libre: fs2::available_space(dossier).ok()?, serie: 0 })
}

/// Les clés USB branchées à cet instant. Un disque USB que Windows déclare fixe n'en fait pas partie.
pub(crate) fn supports_amovibles() -> Vec<SupportAmovible> {
    let mut liste = volumes_amovibles();
    liste.extend(dossiers_admis());
    liste
}

#[cfg(windows)]
fn volumes_amovibles() -> Vec<SupportAmovible> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    let mut ancien = 0u32;
    // Sans ce mode, un lecteur de cartes vide peut ouvrir une boîte « insérez un disque ».
    // SAFETY : `ancien` est un u32 à nous, valide pendant l'appel.
    let pose = unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut ancien) } != 0;
    // SAFETY : aucun argument.
    let liste = racines(unsafe { GetLogicalDrives() }).iter().filter_map(|r| volume(r)).collect();
    if pose {
        // SAFETY : le pointeur nul est admis, l'ancien mode n'est pas redemandé.
        unsafe { SetThreadErrorMode(ancien, std::ptr::null_mut()) };
    }
    liste
}

#[cfg(not(windows))]
fn volumes_amovibles() -> Vec<SupportAmovible> {
    Vec::new()
}

/// Les racines `A:\\` à `Z:\\` que désigne le masque de `GetLogicalDrives` (bit 0 : A).
fn racines(masque: u32) -> Vec<PathBuf> {
    (0..26u8).filter(|i| masque & (1 << i) != 0).map(|i| PathBuf::from(format!("{}:\\", char::from(b'A' + i)))).collect()
}

#[cfg(windows)]
fn volume(racine: &Path) -> Option<SupportAmovible> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let chemin = super::stockage::large(racine);
    // Le type d'abord : il se lit sans toucher au support, et les autres volumes (réseau compris) ne
    // sont pas interrogés.
    // SAFETY : `chemin` est une chaîne UTF-16 terminée par zéro, vivante pendant l'appel.
    if unsafe { GetDriveTypeW(chemin.as_ptr()) } != DRIVE_REMOVABLE {
        return None;
    }
    proposer(racine, infos_du_volume(racine), fs2::available_space(racine).ok())
}

/// Étiquette, numéro de série et drapeaux d'un volume ; `None` s'il ne répond pas (lecteur vide).
#[cfg(windows)]
fn infos_du_volume(racine: &Path) -> Option<(String, u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
    let chemin = super::stockage::large(racine);
    let (mut etiquette, mut serie, mut drapeaux) = ([0u16; 262], 0u32, 0u32);
    // SAFETY : chaîne terminée par zéro en entrée ; tampon de la longueur annoncée et deux u32 à nous en
    // sortie ; les pointeurs nuls sont admis pour ce qui n'est pas demandé.
    let lu = unsafe { GetVolumeInformationW(chemin.as_ptr(), etiquette.as_mut_ptr(), etiquette.len() as u32, &mut serie, std::ptr::null_mut(), &mut drapeaux, std::ptr::null_mut(), 0) } != 0;
    lu.then(|| (nom_du_volume(&etiquette), serie, drapeaux))
}

/// Un volume amovible n'est proposé que s'il répond, s'il accepte l'écriture et si sa place se mesure.
fn proposer(racine: &Path, infos: Option<(String, u32, u32)>, libre: Option<u64>) -> Option<SupportAmovible> {
    let (nom, serie, drapeaux) = infos?;
    if protege(drapeaux) {
        return None;
    }
    Some(SupportAmovible { racine: racine.to_owned(), nom, libre: libre?, serie })
}

fn protege(drapeaux: u32) -> bool {
    drapeaux & FILE_READ_ONLY_VOLUME != 0
}

fn nom_du_volume(etiquette: &[u16]) -> String {
    let fin = etiquette.iter().position(|c| *c == 0).unwrap_or(etiquette.len());
    let nom = String::from_utf16_lossy(&etiquette[..fin]);
    if nom.trim().is_empty() {
        "clé USB".into()
    } else {
        nom
    }
}

/// Le type du volume qui porte `chemin`. La racine vient de Windows, jamais d'un découpage du chemin :
/// un volume peut être monté dans un dossier.
#[cfg(windows)]
fn type_de_volume(chemin: &Path) -> Option<u32> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};
    let chemin = super::stockage::large(chemin);
    let mut racine = vec![0u16; chemin.len().max(262)];
    // SAFETY : chaîne terminée par zéro en entrée ; tampon de sortie valide, de la longueur annoncée.
    if unsafe { GetVolumePathNameW(chemin.as_ptr(), racine.as_mut_ptr(), racine.len() as u32) } == 0 {
        return None;
    }
    // SAFETY : `GetVolumePathNameW` a réussi, `racine` est donc terminée par un zéro.
    Some(unsafe { GetDriveTypeW(racine.as_ptr()) })
}

#[cfg(not(windows))]
fn type_de_volume(_: &Path) -> Option<u32> {
    None
}

/// Une clé USB : un volume amovible, jamais un partage réseau (qui n'est pas interrogé).
fn admise(unc: bool, type_de_volume: impl FnOnce() -> Option<u32>) -> bool {
    !unc && type_de_volume() == Some(DRIVE_REMOVABLE)
}

fn est_unc(chemin: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(chemin.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..)))
}

/// Le choix dans la liste : la clé y est, c'est bien la même, et elle a la place.
fn choisir(liste: &[SupportAmovible], racine: &Path, serie: u32, besoin: u64) -> Result<(), String> {
    let support = liste.iter().find(|s| s.racine == racine).ok_or(PAS_UNE_CLE)?;
    if support.serie != serie {
        return Err("la clé a changé depuis la liste : actualise (↻)".into());
    }
    if support.libre < besoin {
        return Err(format!("pas assez de place sur la clé (il faut {} Kio libres)", besoin.div_ceil(1024)));
    }
    Ok(())
}

/// Avant de tirer une moitié : la clé est là, et elle accepte l'écriture. Rien n'y reste.
pub(crate) fn verifier_support(racine: &Path, serie: u32, taille: u64) -> Result<(), String> {
    choisir(&supports_amovibles(), racine, serie, SURCOUT_FICHIER + taille)?;
    let essai = racine.join(".ghost-link-essai");
    // Le reste d'un essai interrompu ne doit pas faire dire « protégée » à une clé qui ne l'est pas.
    let _ = std::fs::remove_file(&essai);
    crate::net::creer_exclusif(&essai).and_then(|f| {
        drop(f);
        std::fs::remove_file(&essai)
    })
    .map_err(|_| "la clé refuse l'écriture (protégée ou verrouillée)".to_owned())
}

/// Écrit le fichier scellé à la racine de la clé, sous un nom qui ne dit rien du masque. La clé est
/// revérifiée : elle a pu être changée pendant le tirage.
pub(crate) fn ecrire_sur_support(racine: &Path, serie: u32, octets: &[u8]) -> Result<PathBuf, String> {
    choisir(&supports_amovibles(), racine, serie, octets.len() as u64)?;
    ecrire_sous(racine, octets, &mut || {
        let mut hasard = [0u8; 4];
        alea::remplir(&mut hasard);
        format!("ghost-link-masque-{:08x}.glmasque", u32::from_be_bytes(hasard))
    })
}

fn ecrire_sous(racine: &Path, octets: &[u8], nom: &mut impl FnMut() -> String) -> Result<PathBuf, String> {
    ecrire_par(racine, nom, &mut |f| f.write_all(octets).and_then(|()| f.sync_all()))
}

/// `ecrire` reçoit le fichier tout juste créé sous un nom libre ; s'il échoue, rien ne reste sur la clé.
fn ecrire_par(racine: &Path, nom: &mut impl FnMut() -> String, ecrire: &mut impl FnMut(&mut File) -> io::Result<()>) -> Result<PathBuf, String> {
    for _ in 0..ESSAIS_DE_NOM {
        let chemin = racine.join(nom());
        // Création exclusive : jamais un fichier de l'utilisateur écrasé, jamais un lien suivi.
        let mut f = match crate::net::creer_exclusif(&chemin) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        };
        let ecrit = ecrire(&mut f);
        drop(f);
        return ecrit.map(|()| chemin.clone()).map_err(|e| {
            // Un fichier partiel ne s'ouvrirait jamais : il ne reste pas sur la clé.
            let _ = std::fs::remove_file(&chemin);
            e.to_string()
        });
    }
    Err("aucun nom libre sur la clé".into())
}

/// La forme canonique de `chemin`, s'il est sur une clé USB (ou dans un dossier admis à sa place).
fn source(chemin: &Path) -> Result<PathBuf, String> {
    let canonique = std::fs::canonicalize(chemin).map_err(illisible)?;
    let admis = dossiers_admis().iter().any(|d| canonique.starts_with(&d.racine)) || admise(est_unc(&canonique), || type_de_volume(&canonique));
    if admis {
        Ok(canonique)
    } else {
        Err(PAS_UNE_CLE.into())
    }
}

/// Avant un import : le fichier est sur une clé USB, pas sur un disque ni sur un partage.
pub(crate) fn verifier_source(chemin: &Path) -> Result<(), String> {
    source(chemin).map(|_| ())
}

/// Après un import : le fichier est écrasé par de l'aléa, puis supprimé. Au mieux : le contrôleur
/// d'une mémoire flash écrit ailleurs et garde les anciens octets ; seul le code les protège ensuite.
/// Un écrasement raté ne supprime PAS : le fichier reste visible, à l'utilisateur de s'en charger.
pub(crate) fn effacer_source(chemin: &Path) -> Result<(), String> {
    let chemin = source(chemin)?;
    // UNE ouverture, sans création ni troncature : ce qui est contrôlé est ce qui sera écrasé.
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&chemin).map_err(|e| e.to_string())?;
    let taille = f.metadata().map_err(|e| e.to_string())?.len();
    let mut magie = [0u8; 8];
    if !MOITIES.iter().any(|t| taille == SURCOUT_FICHIER + t) || f.read_exact(&mut magie).is_err() || magie != *MAGIE {
        return Err("ce n'est plus le même fichier".into());
    }
    ecraser(&mut f, taille).map_err(|e| e.to_string())?;
    drop(f);
    std::fs::remove_file(&chemin).map_err(|e| e.to_string())
}

fn ecraser(f: &mut File, taille: u64) -> io::Result<()> {
    f.seek(SeekFrom::Start(0))?;
    let mut tranche = vec![0u8; TRANCHE_D_EFFACEMENT.min(taille) as usize];
    let mut reste = taille;
    while reste > 0 {
        let n = reste.min(tranche.len() as u64) as usize;
        alea::remplir(&mut tranche[..n]);
        f.write_all(&tranche[..n])?;
        reste -= n as u64;
    }
    f.sync_all()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::sync::{Mutex, PoisonError};

    /// Dossiers présentés comme des clés pendant les tests : jamais de variable d'environnement, elle
    /// changerait le profil des tests qui tournent en même temps.
    static SUPPORTS: Mutex<Vec<SupportAmovible>> = Mutex::new(Vec::new());

    pub(super) fn supports_d_essai() -> Vec<SupportAmovible> {
        SUPPORTS.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Une fausse clé : un dossier temporaire à soi, inscrit le temps du test.
    pub(crate) struct Cle {
        pub(crate) racine: PathBuf,
    }

    impl Cle {
        pub(crate) fn neuve(nom: &str, libre: u64, serie: u32) -> Self {
            let d = std::env::temp_dir().join(format!("gl-p9-cle-{nom}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Self::inscrire(std::fs::canonicalize(&d).unwrap(), libre, serie)
        }

        /// Une clé listée dont la racine n'existe pas : toute écriture y échoue.
        fn fantome(nom: &str) -> Self {
            Self::inscrire(std::env::temp_dir().join(format!("gl-p9-fantome-{nom}-{}", std::process::id())), u64::MAX, 0)
        }

        fn inscrire(racine: PathBuf, libre: u64, serie: u32) -> Self {
            let s = SupportAmovible { racine: racine.clone(), nom: "(dev)".into(), libre, serie };
            SUPPORTS.lock().unwrap_or_else(PoisonError::into_inner).push(s);
            Self { racine }
        }

        fn contenu(&self) -> Vec<String> {
            let mut noms: Vec<String> = std::fs::read_dir(&self.racine).unwrap().map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).collect();
            noms.sort();
            noms
        }
    }

    impl Drop for Cle {
        fn drop(&mut self) {
            SUPPORTS.lock().unwrap_or_else(PoisonError::into_inner).retain(|s| s.racine != self.racine);
            let _ = std::fs::remove_dir_all(&self.racine);
        }
    }

    const CODE: &str = "0123456789ABCDEFGHJKMNPQRS";
    const AFFICHE: &str = "0123-4567-89AB-CDEF-GHJK-MNPQ-RSHW";
    const LEGER: ParamsArgon = ParamsArgon { m_kio: 8_192, t: 1, p: 1 };
    const T: u64 = MOITIES[0];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|o| format!("{o:02x}")).collect()
    }

    fn refus(r: Result<Contenu, String>) -> String {
        r.err().expect("devait être refusé")
    }

    /// La moitié du vecteur de référence.
    fn moitie_de_reference() -> Zeroizing<Vec<u8>> {
        use shake::digest::{ExtendableOutput, Update, XofReader};
        let mut h = shake::Shake256::default();
        h.update(b"moitie de test");
        let mut v = Zeroizing::new(vec![0u8; T as usize]);
        h.finalize_xof().read(&mut v);
        v
    }

    fn contenu(moitie: Zeroizing<Vec<u8>>) -> Contenu {
        Contenu { id: std::array::from_fn(|i| 0x10 + i as u8), emetteur: [0x33; 32], destinataire: [0x44; 32], sens: 1, qualite: 3, moitie }
    }

    fn simple(taille: u64) -> Contenu {
        contenu(Zeroizing::new((0..taille as usize).map(|i| (i * 31 % 251) as u8).collect()))
    }

    const SEL: [u8; 32] = {
        let mut s = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            s[i] = i as u8;
            i += 1;
        }
        s
    };

    /// Octets reproductibles pour les tests de robustesse.
    fn flux(graine: &[u8]) -> impl FnMut(&mut [u8]) {
        use shake::digest::{ExtendableOutput, Update, XofReader};
        let mut h = shake::Shake256::default();
        h.update(graine);
        let mut x = h.finalize_xof();
        move |b: &mut [u8]| x.read(b)
    }

    fn de_reference() -> Vec<u8> {
        sceller_avec(&contenu(moitie_de_reference()), CODE, LEGER, &SEL, &std::array::from_fn(|i| 0x40 + i as u8)).unwrap()
    }

    // ---- Code ----

    #[test]
    fn p9_code_de_transfert_forme_et_controle() {
        let (affiche, canonique) = nouveau_code();
        assert_eq!((affiche.len(), canonique.len()), (34, 26));
        let groupes: Vec<&str> = affiche.split('-').collect();
        assert_eq!(groupes.len(), 7);
        assert!(groupes.iter().all(|g| g.len() == 4 && g.bytes().all(|o| ALPHABET.contains(&o))), "{groupes:?}");
        assert_eq!(affiche.replace('-', "")[..26], canonique[..]);
        assert_eq!(lire_code(&affiche).unwrap()[..], canonique[..]);
        assert_ne!(nouveau_code().1[..], canonique[..], "130 bits neufs à chaque fois");
        // Aucune chaîne du code n'est agrandie : un agrandissement en laisserait une copie derrière lui.
        assert_eq!((affiche.capacity(), canonique.capacity(), lire_code(&affiche).unwrap().capacity()), (34, 26, 28));
        // Tout l'alphabet sort, à peu près également : 26 000 caractères, 812 attendus par symbole.
        let mut compte = [0u32; 256];
        for _ in 0..1_000 {
            nouveau_code().1.bytes().for_each(|o| compte[usize::from(o)] += 1);
        }
        assert!(ALPHABET.iter().all(|a| (650..=980).contains(&compte[usize::from(*a)])), "{:?}", ALPHABET.map(|a| compte[usize::from(a)]));
        assert_eq!(compte.iter().sum::<u32>(), 26_000);
        // Vecteurs de l'implémentation de référence, écrite à part en Python.
        assert_eq!(afficher(CODE)[..], *AFFICHE);
        assert_eq!(lire_code(AFFICHE).unwrap()[..], *CODE);
        for (canonique, attendu) in [("ZZZZZZZZZZZZZZZZZZZZZZZZZZ", *b"TR"), ("00000000000000000000000000", *b"KQ"), ("7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q", *b"SA"), ("ABCDEFGHJKMNPQRSTVWXYZ0123", *b"GJ")] {
            assert_eq!(controle(canonique), attendu, "{canonique}");
        }
    }

    #[test]
    fn p9_code_saisie_tolerante_et_fautes() {
        const FAUTE: &str = "faute de frappe dans le code (contrôle faux)";
        const INCOMPLET: &str = "code de transfert incomplet (28 caractères attendus)";
        // Minuscules, blancs, tirets en trop ou absents ; O lu 0, I et L lus 1.
        for saisie in [
            "0123456789ABCDEFGHJKMNPQRSHW",
            " 0123-4567 89ab\tcdef-ghjk--mnpq-rshw\r\n",
            "oi23-4567-89AB-CDEF-GHJK-MNPQ-RSHW",
            "OL23-4567-89AB-CDEF-GHJK-MNPQ-RSHW",
            "0l23\u{a0}4567\u{2003}89ABCDEFGHJKMNPQRSHW",
        ] {
            assert_eq!(lire_code(saisie).unwrap()[..], *CODE, "{saisie:?}");
        }
        // Le contrôle : deux caractères, tout changement y est vu.
        for position in [26, 27] {
            for a in ALPHABET {
                let mut s = b"0123456789ABCDEFGHJKMNPQRSHW".to_vec();
                if s[position] != *a {
                    s[position] = *a;
                    assert_eq!(lire_code(std::str::from_utf8(&s).unwrap()).unwrap_err(), FAUTE);
                }
            }
        }
        // Dans le code lui-même : une faute, deux caractères échangés.
        for saisie in ["1123456789ABCDEFGHJKMNPQRSHW", "0123456789ABCDEFGHJKMNPQRTHW", "1023456789ABCDEFGHJKMNPQRSHW", "0123456789ABCDEFGHJKMNPQSRHW"] {
            assert_eq!(lire_code(saisie).unwrap_err(), FAUTE, "{saisie}");
        }
        // Trop court, trop long, ou un caractère qu'aucun code ne contient (U, ponctuation, accent).
        for saisie in [
            "",
            " - ",
            "0123456789ABCDEFGHJKMNPQRSH",
            "0123456789ABCDEFGHJKMNPQRSHWH",
            "0123456789ABCDEFGHJKMNPQRS",
            "U123456789ABCDEFGHJKMNPQRSHW",
            "0123456789ABCDEFGHJKMNPQRSH!",
            "é123456789ABCDEFGHJKMNPQRSHW",
            "0123456789ABCDEFGHJKMNPQRSH\u{17f}",
            "0123456789ABCDEFGHJKMNPQRSHW0123456789ABCDEFGHJKMNPQRSHW",
        ] {
            assert_eq!(lire_code(saisie).unwrap_err(), INCOMPLET, "{saisie:?}");
        }
    }

    // ---- Fichier ----

    /// Octet pour octet le fichier de l'implémentation de référence, écrite à part en Python.
    #[test]
    fn p9_fichier_de_transfert_vecteur_de_reference() {
        assert_eq!(hex(cle_de(CODE, &SEL, LEGER).unwrap().octets()), "13ace7b862d497b45ab8dc21794832a6e140e3524febce29b8432ea4b5fd0149");
        let f = de_reference();
        assert_eq!(f.len(), 524_479);
        assert_eq!(hex(&Sha256::digest(&f)), "b61c00131c5166e15064addc7131ffe255cd00b90b1a229a4e65bdd2b7a03491");
        assert_eq!(hex(&f[f.len() - 16..]), "6a2ac20acc1836057430aea2d1e9ee78");
        assert_eq!(f[..21], *b"GLMASQUE\x01\x00\x00\x20\x00\x00\x00\x00\x01\x00\x00\x00\x01");
        let c = ouvrir(&f, CODE).unwrap();
        assert_eq!((c.id, c.emetteur, c.destinataire, c.sens, c.qualite), (std::array::from_fn(|i| 0x10 + i as u8), [0x33; 32], [0x44; 32], 1, 3));
        assert!(c.moitie[..] == moitie_de_reference()[..]);
    }

    #[test]
    fn p9_fichier_de_transfert_aller_retour() {
        let c = simple(T);
        let (a, b) = (sceller(&c, CODE, LEGER).unwrap(), sceller(&c, CODE, LEGER).unwrap());
        assert!(a[21..53] != b[21..53] && a[53..77] != b[53..77], "sel et nonce neufs à chaque fichier");
        assert!(a[21..77].iter().any(|o| *o != 0) && a[77..] != b[77..]);
        for t in MOITIES {
            let c = simple(t);
            let f = sceller(&c, CODE, LEGER).unwrap();
            assert_eq!(f.len() as u64, SURCOUT_FICHIER + t);
            assert_eq!(lire_entete(&f[..77]).unwrap().params, LEGER);
            let o = ouvrir(&f, CODE).unwrap();
            assert_eq!((o.id, o.emetteur, o.destinataire, o.sens, o.qualite, o.moitie.len() as u64), (c.id, c.emetteur, c.destinataire, 1, 3, t));
            assert!(o.moitie[..] == c.moitie[..]);
            assert_eq!(o.moitie.capacity() as u64, 98 + t + 16, "la moitié rendue est le tampon déchiffré, pas une copie");
        }
        // Rien du contenu en clair dans le fichier : ni la moitié, ni l'id, ni les deux amis.
        assert!(!a.windows(32).any(|w| w == &c.moitie[4_096..4_128] || w == c.emetteur || w == c.destinataire) && !a.windows(16).any(|w| w == c.id));
        assert_eq!((SURCOUT_FICHIER, M_KIO_MAX), (191, 262_144));
    }

    /// Les vrais paramètres : 64 Mio, 3 passes, écrits dans le fichier.
    #[test]
    fn p9_parametres_de_transfert_reels() {
        assert_eq!(ParamsArgon::TRANSFERT, ParamsArgon { m_kio: 65_536, t: 3, p: 1 });
        let debut = std::time::Instant::now();
        let f = sceller(&simple(T), CODE, ParamsArgon::TRANSFERT).unwrap();
        assert_eq!(f[9..21], [0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1]);
        assert!(ouvrir(&f, CODE).is_ok());
        println!("Argon2id du transfert, deux fois : {} ms", debut.elapsed().as_millis());
    }

    #[test]
    fn p9_fichier_altere_ou_mauvais_code_refuse() {
        let f = de_reference();
        let n = f.len();
        for p in (0..21).chain([21, 52, 53, 76, 77, 78, 174, 175, 300_000, n - 17, n - 16, n - 1]) {
            let mut g = f.clone();
            g[p] ^= 1;
            let attendu = if lire_entete(&g[..77]).is_err() { REFUS } else { CODE_FAUX };
            assert!(p >= 9 || attendu == REFUS, "magie et version : {p}");
            assert!(p < 21 || attendu == CODE_FAUX, "le reste n'est jugé que par le sceau : {p}");
            assert_eq!(refus(ouvrir(&g, CODE)), attendu, "octet {p}");
        }
        assert_eq!(refus(ouvrir(&f, "1123456789ABCDEFGHJKMNPQRS")), CODE_FAUX);
        // Une autre taille que 191 + t : refusé avant tout calcul.
        DERIVATIONS.with(|d| d.set(0));
        let allonge = [&f[..], &[0]].concat();
        for g in [&f[..n - 1], &allonge[..], &f[..190], &f[..77], &[][..]] {
            assert_eq!(refus(ouvrir(g, CODE)), REFUS, "{} octets", g.len());
        }
        assert_eq!(DERIVATIONS.with(std::cell::Cell::get), 0);
        assert!(ouvrir(&f, CODE).is_ok());
        assert_eq!(DERIVATIONS.with(std::cell::Cell::get), 1);
    }

    /// Le sceau est juste, le contenu ne peut pas exister : refusé quand même.
    #[test]
    fn p9_contenu_scelle_mais_impossible_refuse() {
        let nonce = [9u8; 24];
        let boite = Boite::new(&cle_de(CODE, &SEL, LEGER).unwrap());
        let entete = entete_octets(LEGER, &SEL, &nonce);
        let fichier = |clair: &[u8]| [&entete[..], &boite.sceller_avec(&nonce, &entete, clair)].concat();
        let juste = clair_de(&simple(T));
        assert_eq!(juste.len() as u64, 98 + T);
        assert!(ouvrir(&fichier(&juste), CODE).is_ok(), "jeu d'essai");
        let autre = MOITIES[1];
        let cas: [(&str, &dyn Fn(&mut Vec<u8>)); 7] = [
            ("sens 2", &|c| c[80] = 2),
            ("qualité 0", &|c| c[81] = 0),
            ("qualité 5", &|c| c[81] = 5),
            ("taille + 1", &|c| c[89] ^= 1),
            ("zone + 1", &|c| c[97] ^= 1),
            ("taille d'un autre masque", &|c| c[82..90].copy_from_slice(&autre.to_be_bytes())),
            ("taille et zone d'un autre masque", &|c| {
                c[82..90].copy_from_slice(&autre.to_be_bytes());
                c[90..98].copy_from_slice(&zone_etat(autre).to_be_bytes());
            }),
        ];
        for (quoi, abimer) in cas {
            let mut c = juste.to_vec();
            abimer(&mut c);
            assert_eq!(refus(ouvrir(&fichier(&c), CODE)), REFUS, "{quoi}");
        }
        for (position, valeur) in [(80, 0u8), (81, 1), (81, 4)] {
            let mut c = juste.to_vec();
            c[position] = valeur;
            assert!(ouvrir(&fichier(&c), CODE).is_ok(), "octet {position} = {valeur}");
        }
    }

    #[test]
    fn p9_sceller_refuse_un_contenu_impossible() {
        DERIVATIONS.with(|d| d.set(0));
        let cas: [(&str, &dyn Fn(&mut Contenu)); 6] = [
            ("sens 2", &|c| c.sens = 2),
            ("qualité 0", &|c| c.qualite = 0),
            ("qualité 5", &|c| c.qualite = 5),
            ("un octet de moins", &|c| c.moitie.truncate(T as usize - 1)),
            ("un octet de plus", &|c| c.moitie.push(0)),
            ("vide", &|c| c.moitie.clear()),
        ];
        for (quoi, abimer) in cas {
            let mut c = simple(T);
            abimer(&mut c);
            assert!(sceller(&c, CODE, LEGER).is_err(), "{quoi}");
        }
        // Des paramètres que la lecture refuserait : le fichier ne pourrait plus jamais être ouvert.
        for params in [ParamsArgon { m_kio: M_KIO_MAX + 1, ..LEGER }, ParamsArgon { m_kio: 8_191, ..LEGER }, ParamsArgon { t: 0, ..LEGER }, ParamsArgon { p: 17, ..LEGER }] {
            assert!(sceller(&simple(T), CODE, params).is_err(), "{params:?}");
        }
        assert_eq!(DERIVATIONS.with(std::cell::Cell::get), 0, "refusés avant tout calcul");
        let mut c = simple(T);
        for (sens, qualite) in [(0, 4), (1, 1)] {
            (c.sens, c.qualite) = (sens, qualite);
            assert!(sceller(&c, CODE, LEGER).is_ok(), "sens {sens}, qualité {qualite}");
        }
    }

    /// Un fichier hostile ne fait ni réserver plus de 256 Mio, ni tourner Argon2id sans fin.
    #[test]
    fn p9_en_tete_bornes() {
        let entete = |m_kio: u32, t: u32, p: u32| entete_octets(ParamsArgon { m_kio, t, p }, &SEL, &[1; 24]);
        let lu = lire_entete(&entete(M_KIO_MAX, 16, 16)).unwrap();
        assert_eq!((lu.params, lu.sel, lu.nonce), (ParamsArgon { m_kio: M_KIO_MAX, t: 16, p: 16 }, SEL, [1; 24]));
        assert!(lire_entete(&entete(8_192, 1, 1)).is_ok());
        for (m, t, p) in [(M_KIO_MAX + 1, 1, 1), (8_191, 1, 1), (u32::MAX, 1, 1), (8_192, 0, 1), (8_192, 17, 1), (8_192, 1, 0), (8_192, 1, 17)] {
            assert_eq!(lire_entete(&entete(m, t, p)).err().as_deref(), Some(REFUS), "{m} {t} {p}");
        }
        let bon = entete(8_192, 1, 1);
        assert_eq!(bon.len(), 77);
        for version in [0, 2, 255] {
            let mut e = bon;
            e[8] = version;
            assert_eq!(lire_entete(&e).err().as_deref(), Some(REFUS));
        }
        assert_eq!(lire_entete(&bon[..76]).err().as_deref(), Some(REFUS));
        assert_eq!(lire_entete(&[&bon[..], &[0]].concat()).err().as_deref(), Some(REFUS));
    }

    #[test]
    fn p9_lire_entete_ne_panique_jamais() {
        let mut alea = flux(b"en-tetes");
        DERIVATIONS.with(|d| d.set(0));
        let (mut admis, mut refuses) = (0, 0);
        for i in 0..20_000u32 {
            let mut b = [0u8; 77];
            alea(&mut b);
            // Une fois sur deux, magie et version justes : ce sont alors les paramètres qui sont jugés.
            if i % 2 == 0 {
                b[..9].copy_from_slice(b"GLMASQUE\x01");
            }
            // Une fois sur quatre, des paramètres dans les bornes : la lecture doit aussi savoir dire oui.
            if i % 4 == 0 {
                let params = [0, 0, 0x20 + (b[9] & 0x0F), b[10], 0, 0, 0, 1 + (b[11] & 0x0F), 0, 0, 0, 1 + (b[12] & 0x0F)];
                b[9..21].copy_from_slice(&params);
            }
            let longueur = if i % 5 == 0 { b[76] as usize % 78 } else { 77 };
            match lire_entete(&b[..longueur]) {
                Ok(e) => {
                    admis += 1;
                    assert!(longueur == 77 && params_admis(e.params) && entete_octets(e.params, &e.sel, &e.nonce) == b, "{}", hex(&b));
                }
                Err(e) => {
                    refuses += 1;
                    assert_eq!(e, REFUS);
                }
            }
        }
        assert!(admis > 1_000 && refuses > 10_000, "{admis} admis, {refuses} refusés");
        assert_eq!(DERIVATIONS.with(std::cell::Cell::get), 0, "aucun Argon2id pour juger un en-tête");
    }

    #[test]
    fn p9_corps_de_transfert_ne_panique_jamais() {
        let mut alea = flux(b"corps");
        let nonce = [9u8; 24];
        let entete = entete_octets(LEGER, &SEL, &nonce);
        let boite = Boite::new(&cle_de(CODE, &SEL, LEGER).unwrap());
        let queue = vec![0x5Au8; T as usize];
        let (mut admis, mut refuses) = (0, 0);
        for i in 0..2_000u32 {
            let mut tete = [0u8; L_TETE];
            alea(&mut tete);
            // De plus en plus de champs justes : chaque contrôle est atteint par des contenus qui passent les précédents.
            if i % 2 == 0 {
                tete[80] &= 1;
                tete[81] = 1 + (tete[81] & 3);
            }
            if i % 4 == 0 {
                tete[82..90].copy_from_slice(&T.to_be_bytes());
            }
            if i % 8 == 0 {
                tete[90..98].copy_from_slice(&zone_etat(T).to_be_bytes());
            }
            let mut clair = Zeroizing::new(Vec::with_capacity(L_TETE + queue.len()));
            clair.extend_from_slice(&tete);
            clair.extend_from_slice(&queue);
            // Pour quelques-uns, le fichier entier, scellé sous le vrai code : même jugement que le contenu seul.
            let fichier = (i % 61 == 0).then(|| [&entete[..], &boite.sceller_avec(&nonce, &entete, &clair)[..]].concat());
            let direct = contenu_de(clair, T);
            if let Some(f) = fichier {
                assert_eq!(f.len() as u64, SURCOUT_FICHIER + T);
                match (ouvrir(&f, CODE), &direct) {
                    (Ok(o), Some(d)) => assert!(o.id == d.id && o.moitie[..] == d.moitie[..]),
                    (Err(e), None) => assert_eq!(e, REFUS),
                    (o, d) => panic!("fichier et contenu jugés différemment : {:?}, {}", o.err(), d.is_some()),
                }
            }
            match direct {
                Some(c) => {
                    admis += 1;
                    assert!(c.sens <= 1 && (1..=4).contains(&c.qualite) && c.moitie[..] == queue[..]);
                    assert!(c.id[..] == tete[..16] && c.emetteur[..] == tete[16..48] && c.destinataire[..] == tete[48..80]);
                }
                None => refuses += 1,
            }
        }
        assert!(admis >= 200 && refuses >= 1_500, "{admis} admis, {refuses} refusés");
    }

    #[test]
    fn p9_tampons_du_transfert_a_capacite_exacte() {
        for t in MOITIES {
            let f = sceller(&simple(t), CODE, LEGER).unwrap();
            assert_eq!((f.len() as u64, f.capacity() as u64), (SURCOUT_FICHIER + t, SURCOUT_FICHIER + t), "fichier scellé");
            let lu = lire_borne(&mut &f[..], f.len() as u64).unwrap();
            assert_eq!(lu.capacity(), f.len(), "lu sans agrandissement");
            // Le clair déchiffré garde la place du sceau (16 octets) ; la moitié rendue est ce tampon, pas une copie.
            assert_eq!(ouvrir(&f, CODE).unwrap().moitie.capacity() as u64, L_TETE as u64 + t + 16);
        }
        // Un fichier qui a grossi depuis la mesure : refusé, et le tampon n'a pas grandi d'un octet.
        let grossi = vec![7u8; 4_097];
        let mut tampon = Vec::with_capacity(4_096);
        assert_eq!(lire_dans(&mut &grossi[..], 4_096, &mut tampon), Err(REFUS.to_owned()));
        assert_eq!((tampon.len(), tampon.capacity()), (4_096, 4_096));
    }

    #[test]
    fn p9_lire_fichier_taille_avant_lecture() {
        let cle = Cle::neuve("lire", u64::MAX, 0);
        let (f, chemin) = (de_reference(), cle.racine.join("a.glmasque"));
        std::fs::write(&chemin, &f).unwrap();
        assert!(lire_fichier(&chemin, CODE).unwrap().moitie[..] == moitie_de_reference()[..]);
        assert_eq!(refus(lire_fichier(&chemin, "1123456789ABCDEFGHJKMNPQRS")), CODE_FAUX);
        assert_eq!(LUS.with(std::cell::Cell::get), 2 * f.len() as u64);
        DERIVATIONS.with(|d| d.set(0));
        LUS.with(|l| l.set(0));
        let allonge = [&f[..], &[0]].concat();
        for octets in [&f[..f.len() - 1], &allonge[..], &[][..], b"GLMASQUE"] {
            std::fs::write(&chemin, octets).unwrap();
            assert_eq!(refus(lire_fichier(&chemin, CODE)), REFUS, "{} octets", octets.len());
        }
        assert_eq!((DERIVATIONS.with(std::cell::Cell::get), LUS.with(std::cell::Cell::get)), (0, 0), "refusés sur la taille seule, avant toute lecture");
        // Un dossier ne s'ouvre pas comme un fichier sous Windows.
        for illisible in [Some(cle.racine.join("absent.glmasque")), cfg!(windows).then(|| cle.racine.clone())].into_iter().flatten() {
            let e = refus(lire_fichier(&illisible, CODE));
            assert!(e.starts_with("lecture du fichier impossible : "), "{e}");
        }
        // Le fichier change de taille entre la mesure et la lecture : jamais plus que l'annoncé en mémoire.
        for (reel, annonce, attendu) in [(11usize, 10u64, Err(REFUS.to_owned())), (9, 10, Err(REFUS.to_owned())), (10, 10, Ok(vec![5u8; 10]))] {
            assert_eq!(lire_borne(&mut &vec![5u8; reel][..], annonce), attendu, "{reel} octets pour {annonce} annoncés");
        }
    }

    #[test]
    fn p9_fichier_de_masque_reconnu_par_son_nom_ou_sa_magie() {
        let cle = Cle::neuve("magie", u64::MAX, 0);
        let poser = |nom: &str, octets: &[u8]| {
            let p = cle.racine.join(nom);
            std::fs::write(&p, octets).unwrap();
            p
        };
        // Le nom suffit, même sur un fichier vide ou absent ; la casse ne compte pas.
        assert!(est_fichier_de_masque(&poser("a.glmasque", b"")));
        assert!(est_fichier_de_masque(&poser("b.GLMASQUE", b"x")));
        assert!(est_fichier_de_masque(&cle.racine.join("absent.GlMasque")));
        // Renommé : les 8 premiers octets le trahissent.
        assert!(est_fichier_de_masque(&poser("photo.jpg", &de_reference()[..100])));
        assert!(est_fichier_de_masque(&poser("sans-extension", b"GLMASQUE")));
        for (nom, octets) in [("notes.txt", &b"GLMASQU"[..]), ("vide.bin", b""), ("autre.png", b"\x89PNG\r\n\x1a\n...."), ("glmasque", b"x"), ("c.glmasque.txt", b"GLMASQUf")] {
            assert!(!est_fichier_de_masque(&poser(nom, octets)), "{nom}");
        }
        assert!(!est_fichier_de_masque(&cle.racine.join("absent.txt")) && !est_fichier_de_masque(&cle.racine));
    }

    // ---- Clé USB ----

    #[test]
    fn p9_crochets_de_developpement_jamais_en_production() {
        assert_eq!([crochets_dev(false, false), crochets_dev(false, true), crochets_dev(true, false), crochets_dev(true, true)], [false, false, false, true]);
        let cle = Cle::neuve("dev", 0, 0);
        let dossier = Some(cle.racine.clone().into_os_string());
        assert_eq!(dossier_dev(true, dossier.clone()), Some(cle.racine.clone()));
        let ordinaire = cle.racine.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
        assert_eq!(dossier_dev(true, Some(ordinaire.into())), Some(cle.racine.clone()), "forme canonique");
        let fichier = cle.racine.join("fichier");
        std::fs::write(&fichier, b"x").unwrap();
        assert_eq!(dossier_dev(true, Some(fichier.into_os_string())), None, "un dossier, pas un fichier");
        assert_eq!(dossier_dev(false, dossier), None, "sans les crochets, la variable n'est rien");
        assert_eq!(dossier_dev(true, None), None);
        assert_eq!(dossier_dev(true, Some("".into())), None);
        assert_eq!(dossier_dev(true, Some(cle.racine.join("absent").into_os_string())), None);
        // Un binaire de test ne lit jamais la variable (un binaire publié non plus : voir `variable_dev`).
        assert_eq!(variable_dev(), None);
    }

    #[test]
    fn p9_choix_de_la_cle() {
        let s = |racine: &str, libre, serie| SupportAmovible { racine: racine.into(), nom: "clé".into(), libre, serie };
        let liste = [s("E:\\", 600_000, 7), s("F:\\", 524_479, 8)];
        assert_eq!(choisir(&liste, Path::new("F:\\"), 8, 524_479), Ok(()));
        assert_eq!(choisir(&liste, Path::new("E:\\"), 7, 524_479), Ok(()));
        assert_eq!(choisir(&liste, Path::new("G:\\"), 7, 1).unwrap_err(), "seule une clé USB (support amovible) est acceptée");
        assert_eq!(choisir(&[], Path::new("E:\\"), 7, 1).unwrap_err(), "seule une clé USB (support amovible) est acceptée");
        // Une autre clé a pris la lettre : dit avant la place.
        assert_eq!(choisir(&liste, Path::new("E:\\"), 8, u64::MAX).unwrap_err(), "la clé a changé depuis la liste : actualise (↻)");
        assert_eq!(choisir(&liste, Path::new("F:\\"), 8, 524_480).unwrap_err(), "pas assez de place sur la clé (il faut 513 Kio libres)");
        assert_eq!(choisir(&liste, Path::new("E:\\"), 7, 4_194_495).unwrap_err(), "pas assez de place sur la clé (il faut 4097 Kio libres)");
    }

    #[test]
    fn p9_cle_verifiee_puis_ecrite() {
        let cle = Cle::neuve("ecrire", SURCOUT_FICHIER + T, 42);
        assert!(supports_amovibles().iter().any(|s| *s == SupportAmovible { racine: cle.racine.clone(), nom: "(dev)".into(), libre: SURCOUT_FICHIER + T, serie: 42 }));
        std::fs::write(cle.racine.join(".ghost-link-essai"), b"reste d'un essai").unwrap();
        assert_eq!(verifier_support(&cle.racine, 42, T), Ok(()));
        assert_eq!(cle.contenu(), Vec::<String>::new(), "ni essai, ni reste");
        assert_eq!(verifier_support(&cle.racine, 43, T).unwrap_err(), "la clé a changé depuis la liste : actualise (↻)");
        assert_eq!(verifier_support(&cle.racine, 42, MOITIES[1]).unwrap_err(), "pas assez de place sur la clé (il faut 4097 Kio libres)");
        assert_eq!(verifier_support(&cle.racine.join("sous-dossier"), 42, T).unwrap_err(), PAS_UNE_CLE);
        assert_eq!(cle.contenu(), Vec::<String>::new(), "un refus n'écrit rien");

        let f = de_reference();
        let (a, b) = (ecrire_sur_support(&cle.racine, 42, &f).unwrap(), ecrire_sur_support(&cle.racine, 42, &f).unwrap());
        assert_ne!(a, b, "un nom tiré au hasard à chaque fois");
        for chemin in [&a, &b] {
            let nom = chemin.file_name().unwrap().to_str().unwrap();
            let hasard = nom.strip_prefix("ghost-link-masque-").and_then(|n| n.strip_suffix(".glmasque")).expect(nom);
            assert!(hasard.len() == 8 && hasard.bytes().all(|o| o.is_ascii_digit() || (b'a'..=b'f').contains(&o)), "{nom}");
            assert_eq!(chemin.parent(), Some(&*cle.racine), "à la racine");
            assert_eq!(std::fs::read(chemin).unwrap(), f);
            assert!(est_fichier_de_masque(chemin));
            assert_eq!(verifier_source(chemin), Ok(()));
        }
        assert_eq!(ecrire_sur_support(&cle.racine, 43, &f).unwrap_err(), "la clé a changé depuis la liste : actualise (↻)");
        assert_eq!(ecrire_sur_support(&cle.racine, 42, &[&f[..], &[0]].concat()).unwrap_err(), "pas assez de place sur la clé (il faut 513 Kio libres)");
        assert_eq!(cle.contenu().len(), 2, "un refus n'écrit rien");
    }

    /// Un nom déjà pris n'est jamais écrasé : on en tire un autre, huit fois au plus.
    #[test]
    fn p9_nom_deja_pris_jamais_ecrase() {
        let cle = Cle::neuve("noms", u64::MAX, 0);
        std::fs::write(cle.racine.join("pris"), b"le fichier d'un autre").unwrap();
        let mut tires = 0;
        let mut au_bout_de = |n: u32| {
            tires = 0;
            ecrire_sous(&cle.racine, b"neuf", &mut || {
                tires += 1;
                if tires < n { "pris".to_owned() } else { format!("libre-{n}") }
            })
        };
        assert_eq!(au_bout_de(8).unwrap(), cle.racine.join("libre-8"));
        let e = au_bout_de(9).unwrap_err();
        assert!(!e.is_empty() && !cle.racine.join("libre-9").exists(), "{e}");
        assert_eq!(std::fs::read(cle.racine.join("pris")).unwrap(), b"le fichier d'un autre");
        assert_eq!(std::fs::read(cle.racine.join("libre-8")).unwrap(), b"neuf");
        assert_eq!(cle.contenu(), ["libre-8", "pris"]);
    }

    #[test]
    fn p9_cle_qui_refuse_l_ecriture() {
        let cle = Cle::fantome("refuse");
        assert_eq!(verifier_support(&cle.racine, 0, T).unwrap_err(), "la clé refuse l'écriture (protégée ou verrouillée)");
        assert!(!ecrire_sur_support(&cle.racine, 0, b"x").unwrap_err().is_empty());
        assert!(!cle.racine.exists());
    }

    #[test]
    fn p9_effacer_la_source_ecrase_puis_supprime() {
        let cle = Cle::neuve("effacer", u64::MAX, 0);
        let f = de_reference();
        let chemin = ecrire_sur_support(&cle.racine, 0, &f).unwrap();
        // Un second nom pour les mêmes octets sur le disque : il montre ce qui reste après l'effacement.
        let temoin = cle.racine.join("temoin");
        std::fs::hard_link(&chemin, &temoin).unwrap();
        assert_eq!(effacer_source(&chemin), Ok(()));
        assert!(!chemin.exists());
        let reste = std::fs::read(&temoin).unwrap();
        let intacts = reste.iter().zip(&f).filter(|(a, b)| a == b).count();
        assert!(reste.len() == f.len() && intacts < f.len() / 100, "{} octets, dont {intacts} intacts", reste.len());
        assert!(reste.chunks(4_096).all(|b| b.iter().any(|o| *o != 0)), "de l'aléa partout, pas des zéros");
        // 4 Mio : cinq tranches, la dernière incomplète.
        let mut gros = vec![0u8; (SURCOUT_FICHIER + MOITIES[1]) as usize];
        gros[..8].copy_from_slice(b"GLMASQUE");
        std::fs::write(&chemin, &gros).unwrap();
        std::fs::remove_file(&temoin).unwrap();
        std::fs::hard_link(&chemin, &temoin).unwrap();
        assert_eq!(effacer_source(&chemin), Ok(()));
        let reste = std::fs::read(&temoin).unwrap();
        assert!(!chemin.exists() && reste.len() == gros.len() && reste.chunks(4_096).all(|b| b.iter().any(|o| *o != 0)), "{} octets", reste.len());
        assert_eq!(cle.contenu(), ["temoin"]);
        // Un autre fichier a pris la place : jamais écrasé.
        for (octets, quoi) in [(vec![7u8; f.len()], "sans la magie"), (f[..f.len() - 1].to_vec(), "autre taille"), (Vec::new(), "vide")] {
            std::fs::write(&chemin, &octets).unwrap();
            assert_eq!(effacer_source(&chemin).unwrap_err(), "ce n'est plus le même fichier", "{quoi}");
            assert_eq!(std::fs::read(&chemin).unwrap(), octets, "{quoi}");
        }
        // Tenu par un autre programme : pas écrasé, donc pas supprimé non plus.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::write(&chemin, &f).unwrap();
            let tenu = std::fs::OpenOptions::new().read(true).share_mode(1).open(&chemin).unwrap();
            assert!(!effacer_source(&chemin).unwrap_err().is_empty());
            drop(tenu);
            assert_eq!(std::fs::read(&chemin).unwrap(), f);
        }
        // Hors d'une clé : ni lu, ni effacé.
        let ailleurs = std::env::temp_dir().join(format!("gl-p9-ailleurs-{}.glmasque", std::process::id()));
        std::fs::write(&ailleurs, &f).unwrap();
        assert_eq!(verifier_source(&ailleurs).unwrap_err(), PAS_UNE_CLE);
        assert_eq!(effacer_source(&ailleurs).unwrap_err(), PAS_UNE_CLE);
        assert_eq!(std::fs::read(&ailleurs).unwrap(), f);
        std::fs::remove_file(&ailleurs).unwrap();
        assert!(effacer_source(&ailleurs).unwrap_err().starts_with("lecture du fichier impossible : "));
    }

    #[test]
    fn p9_ecraser_va_jusqu_au_dernier_octet() {
        assert_eq!(TRANCHE_D_EFFACEMENT, 1 << 20, "1 Mio de mémoire au plus, quelle que soit la taille du fichier");
        let cle = Cle::neuve("dernier-octet", 0, 0);
        let chemin = cle.racine.join("f");
        // Une tranche pleine, puis un seul octet : celui qu'une boucle arrêtée trop tôt laisserait intact.
        let taille = TRANCHE_D_EFFACEMENT + 1;
        let mut derniers = Vec::new();
        for _ in 0..4 {
            std::fs::write(&chemin, vec![0u8; taille as usize]).unwrap();
            let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&chemin).unwrap();
            ecraser(&mut f, taille).unwrap();
            drop(f);
            let apres = std::fs::read(&chemin).unwrap();
            assert_eq!(apres.len() as u64, taille, "ni tronqué ni allongé");
            derniers.push(apres[apres.len() - 1]);
        }
        // Quatre octets d'aléa tous nuls : une chance sur quatre milliards.
        assert_ne!(derniers, [0; 4]);
    }

    #[test]
    fn p9_ecriture_ratee_ne_laisse_rien_sur_la_cle() {
        let cle = Cle::neuve("ecriture-ratee", u64::MAX, 0);
        let mut nom = || "a.glmasque".to_owned();
        let rate = ecrire_par(&cle.racine, &mut nom, &mut |f| {
            f.write_all(b"une moitie de fichier")?;
            Err(io::Error::new(io::ErrorKind::StorageFull, "plus de place"))
        });
        assert_eq!(rate.unwrap_err(), "plus de place");
        assert!(cle.contenu().is_empty(), "le fichier partiel est supprimé : {:?}", cle.contenu());
        // Le nom est de nouveau libre : la création exclusive réussit.
        assert_eq!(ecrire_sous(&cle.racine, b"x", &mut nom), Ok(cle.racine.join("a.glmasque")));
    }

    #[test]
    fn p9_variable_de_developpement_jamais_lue_sous_test() {
        let cle = Cle::neuve("variable-dev", 0, 0);
        std::env::set_var("GHOSTLINK_MASQUE_SUPPORT_DEV", &cle.racine);
        let lue = variable_dev();
        std::env::remove_var("GHOSTLINK_MASQUE_SUPPORT_DEV");
        // Lue, elle ferait de ce dossier une « clé » pour tous les tests du processus.
        assert_eq!(lue, None);
    }

    #[test]
    fn p9_volumes_proposes() {
        assert_eq!(racines(0), Vec::<PathBuf>::new());
        assert_eq!(racines(0b101), [PathBuf::from("A:\\"), PathBuf::from("C:\\")]);
        assert_eq!(racines(1 << 25), [PathBuf::from("Z:\\")]);
        assert_eq!(racines(u32::MAX).len(), 26);
        let e = Path::new("E:\\");
        let infos = |drapeaux| Some(("KINGSTON".to_owned(), 7u32, drapeaux));
        assert_eq!(proposer(e, infos(0), Some(9)), Some(SupportAmovible { racine: e.into(), nom: "KINGSTON".into(), libre: 9, serie: 7 }));
        assert_eq!(proposer(e, infos(0x0008_0000), Some(9)), None, "protégée en écriture");
        assert_eq!(proposer(e, None, Some(9)), None, "lecteur vide");
        assert_eq!(proposer(e, infos(0), None), None, "place illisible");
        assert!(admise(false, || Some(2)));
        assert!(!admise(false, || Some(3)) && !admise(false, || None));
        assert!(!admise(true, || panic!("un partage réseau n'est pas interrogé")));
        // Le dossier de développement, présenté comme une clé.
        let cle = Cle::neuve("support-dev", 0, 9);
        let s = support_dev(&cle.racine).unwrap();
        assert!(s.libre > 0 && (s.racine, s.nom, s.serie) == (cle.racine.clone(), "(dev)".to_owned(), 0));
        let reel = fs2::available_space(std::env::temp_dir()).unwrap();
        println!("place libre : {} Mio par le dossier, {} Mio par le dossier temporaire", s.libre >> 20, reel >> 20);
        assert!(s.libre.abs_diff(reel) < 1 << 30, "la place libre est celle du volume du dossier");
    }

    /// Les fonctions de Windows, sur le disque de cette machine : aucune clé USB n'est demandée.
    #[cfg(windows)]
    #[test]
    fn p9_volumes_lus_pour_de_vrai() {
        let ici = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let fixe = PathBuf::from(format!("{}\\", &ici.to_str().unwrap()[4..6]));
        let (_, _, drapeaux) = infos_du_volume(&fixe).expect("le disque du dossier temporaire répond");
        assert!(!protege(drapeaux));
        assert_eq!(volume(&fixe), None, "un disque fixe n'est jamais proposé");
        // SAFETY : aucun argument.
        let masque = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
        assert!(racines(masque).contains(&fixe));
        if let Some(absente) = racines(!masque).first() {
            assert_eq!((infos_du_volume(absente), volume(absente)), (None, None), "{}", absente.display());
        }
        assert_eq!(type_de_volume(Path::new("")), None);
        // Le mode d'erreur du fil est rétabli après la liste.
        let (mut avant, mut apres) = (0u32, 0u32);
        // SAFETY : deux u32 à nous, valides pendant les appels.
        unsafe { SetThreadErrorMode(0, &mut avant) };
        let _ = volumes_amovibles();
        // SAFETY : idem.
        unsafe { SetThreadErrorMode(avant, &mut apres) };
        assert_eq!((apres, SEM_FAILCRITICALERRORS), (0, 1));
    }

    #[test]
    fn p9_volume_protege_et_etiquette() {
        // Les valeurs de Windows (winbase.h, winnt.h), recopiées ici : `windows-sys` les range dans des
        // modules que l'application n'active pas.
        assert_eq!((DRIVE_REMOVABLE, FILE_READ_ONLY_VOLUME), (2, 0x0008_0000));
        assert!(protege(0x0008_0000) && protege(0x0008_0003) && protege(u32::MAX));
        assert!(!protege(0) && !protege(!0x0008_0000) && !protege(0x0004_0000) && !protege(0x0010_0000));
        let utf16 = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(nom_du_volume(&utf16("KINGSTON\0reste")), "KINGSTON");
        assert_eq!(nom_du_volume(&utf16("Clé d'été")), "Clé d'été");
        for vide in ["", "\0", "\0KINGSTON", "  \0"] {
            assert_eq!(nom_du_volume(&utf16(vide)), "clé USB", "{vide:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn p9_un_disque_fixe_n_est_pas_une_cle() {
        let ici = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        assert_eq!(type_de_volume(&ici), Some(3), "disque fixe, lu sur la forme canonique {}", ici.display());
        let fixe = PathBuf::from(format!("{}\\", &ici.to_str().unwrap()[4..6]));
        assert!(supports_amovibles().iter().all(|s| s.racine != fixe), "{}", fixe.display());
        assert_eq!(verifier_support(&fixe, 0, T).unwrap_err(), PAS_UNE_CLE);
        // Un fichier du même disque : ni lu, ni effacé, et rien n'est écrit à côté de lui.
        let garde = crate::dossier_de_test::DossierDeTest::neuf("gl-p9-disque-fixe");
        let f = garde.0.join("moitie.glmasque");
        std::fs::write(&f, MAGIE).unwrap();
        assert_eq!(verifier_source(&f).unwrap_err(), PAS_UNE_CLE);
        assert_eq!(effacer_source(&f).unwrap_err(), PAS_UNE_CLE);
        assert_eq!(ecrire_sur_support(&garde.0, 0, MAGIE).unwrap_err(), PAS_UNE_CLE);
        assert_eq!(std::fs::read(&f).unwrap(), MAGIE);
        assert_eq!(std::fs::read_dir(&garde.0).unwrap().count(), 1);
        assert!(est_unc(Path::new(r"\\?\UNC\serveur\partage\a.glmasque")) && est_unc(Path::new(r"\\serveur\partage\a.glmasque")));
        assert!(!est_unc(&ici) && !est_unc(Path::new(r"E:\a.glmasque")));
    }
}
