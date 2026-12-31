//! Fichiers du masque, dans `%LOCALAPPDATA%\ghost-link\masques\` (jamais le dossier itinérant, que
//! OneDrive ou un domaine synchronisent : deux copies du même masque se trahissent l'une l'autre).
//!
//! Par ami : `<nom>.e` et `<nom>.r`, les deux moitiés en blocs chiffrés séparément (un bloc consommé
//! est écrasé sur place) ; `<nom>.0` et `<nom>.1`, deux copies de l'état. Un état ne compte comme
//! écrit que si les DEUX copies le sont. À la lecture, une copie qui manque ou qui est abîmée laisse
//! parler l'autre ; une copie qu'on n'arrive pas à LIRE, non : elle est peut-être la plus récente, et
//! croire l'ancienne ferait réemployer du masque.

use super::format::{BLOC, ETIQUETTE, MOITIES};
use super::regles::{Etat, EMISSION, EXPORT, RECEPTION};
use crate::crypto::aead::{Boite, TAILLE_NONCE, TAILLE_TAG};
use crate::crypto::codec::Lecteur;
use crate::crypto::{alea, dpapi, kdf, Secret};
use std::any::Any;
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

const MAGIE_MOITIE: &[u8; 8] = b"GLMOITIE";
const VERSION: u8 = 1;
/// En tête de `.e` et `.r`, en clair : magie, version, sens, taille.
const ENTETE_MOITIE: usize = 8 + 1 + 1 + 8;
/// Un bloc sur le disque : nonce, 64 Kio chiffrés, sceau.
const BLOC_CHIFFRE: usize = TAILLE_NONCE + BLOC as usize + TAILLE_TAG;
const BLOB_ETAT_MAX: u64 = 4_096;
const IMPORTES: &str = "importes";
const IMPORTES_AD: &[u8] = b"masque/v1/importes";
const IMPORTES_MAX: usize = 4_096;
const IMPORTES_OCTETS_MAX: u64 = 128 * 1024;
/// Essais avant de dire un fichier inaccessible : antivirus, sauvegarde et indexation tiennent parfois
/// un fichier un instant.
const ESSAIS_LECTURE: u32 = 5;
const PAUSE_LECTURE: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 200 });

const OCCUPE: &str = "une autre fenêtre de ghost link utilise tes masques";
const AVIS_IMPORTES: &str = "La liste des masques déjà importés était illisible : elle a été mise de côté. Un ancien fichier de transfert pourrait être réimporté : détruis les clés USB encore en circulation.";

/// Le dossier des masques : de vrais fichiers, ou un disque simulé dans les tests. Les noms viennent
/// tous d'ici (`Cles::nom`), jamais du réseau ni de l'interface.
pub(crate) trait Support: Send + Sync {
    fn existe(&self, nom: &str) -> io::Result<bool>;
    fn taille(&self, nom: &str) -> io::Result<u64>;
    /// Au plus `max` octets.
    fn lire(&self, nom: &str, max: u64) -> io::Result<Vec<u8>>;
    /// Exactement `n` octets, ou une erreur.
    fn lire_plage(&self, nom: &str, debut: u64, n: usize) -> io::Result<Vec<u8>>;
    /// Remplace ou crée : après un arrêt brutal, l'ancien contenu ou le nouveau, jamais un mélange.
    fn ecrire_durable(&self, nom: &str, octets: &[u8]) -> io::Result<()>;
    /// Comme `ecrire_durable`, mais échoue si le fichier (ou son temporaire) existe déjà.
    fn creer_durable(&self, nom: &str, octets: &[u8]) -> io::Result<()>;
    /// Écrase une plage d'un fichier existant, sans jamais l'agrandir.
    fn ecrire_en_place(&self, nom: &str, debut: u64, octets: &[u8]) -> io::Result<()>;
    /// Déjà absent : `Ok`.
    fn supprimer(&self, nom: &str) -> io::Result<()>;
    /// Garde une copie sous un autre nom, puis retire l'original.
    fn mettre_de_cote(&self, nom: &str) -> io::Result<()>;
    /// Crée le dossier et le réserve à ce processus, tant que la valeur rendue vit.
    fn verrouiller(&self) -> io::Result<Box<dyn Any + Send + Sync>>;
}

/// Clés des fichiers, tirées de l'identité post-quantique : sans le coffre ouvert, même les NOMS de
/// fichiers ne disent pas avec qui on partage un masque.
pub(crate) struct Cles {
    noms: Secret<32>,
    contenu: Boite,
    etat: Boite,
}

impl Cles {
    pub(crate) fn depuis(cle_masques: &Secret<32>) -> Self {
        let cle = |usage: &str| {
            let mut c = Secret::<32>::zero();
            kdf::deriver(usage, b"", &[cle_masques.octets()], c.octets_mut());
            c
        };
        Self { noms: cle("masques/noms"), contenu: Boite::new(&cle("masques/contenu")), etat: Boite::new(&cle("masques/etat")) }
    }

    /// Base des noms de fichier d'un ami : 32 caractères hexadécimaux.
    pub(crate) fn nom(&self, pair: &[u8; 32]) -> String {
        let h = kdf::mac("masques/nom", self.noms.octets(), &[pair]);
        h[..16].iter().map(|o| format!("{o:02x}")).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Moitie {
    Emission,
    Reception,
}

impl Moitie {
    pub(crate) fn suffixe(self) -> &'static str {
        match self {
            Self::Emission => "e",
            Self::Reception => "r",
        }
    }
}

#[cfg_attr(test, derive(Debug))]
pub(crate) enum Lecture {
    /// Aucun fichier de cet ami : on part de zéro.
    Absent,
    /// Le disque ou Windows ne répond pas : à relire plus tard, jamais à croire perdu.
    Inaccessible(String),
    /// Abîmé pour de bon : seule sortie, supprimer le masque.
    Illisible(String),
    /// `copie_abimee` : une seule des deux copies a parlé. `orpheline` : une moitié que l'état ne
    /// déclare pas traînait, elle a été effacée. Ces deux drapeaux ne sont lus que par les tests : le
    /// gestionnaire n'en a pas besoin.
    Lu {
        etat: Etat,
        #[cfg_attr(not(test), allow(dead_code))]
        copie_abimee: bool,
        #[cfg_attr(not(test), allow(dead_code))]
        orpheline: bool,
    },
}

/// Les `(id, sens)` des moitiés déjà importées ou supprimées : un fichier de transfert retrouvé ne
/// doit jamais revenir.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Importes {
    Liste(Vec<([u8; 16], u8)>),
    Inaccessible(String),
    // Raison gardée pour le diagnostic (affichage `Debug` des tests) ; aucun code ne la lit aujourd'hui.
    Illisible(#[allow(dead_code)] String),
}

fn est_absent<T>(r: &io::Result<T>) -> bool {
    r.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn impossible(e: &io::Error) -> String {
    format!("lecture impossible : {e}")
}

// ---- Moitiés ----

/// Taille exacte du fichier d'une moitié.
fn taille_fichier(taille: u64) -> u64 {
    ENTETE_MOITIE as u64 + taille / BLOC * BLOC_CHIFFRE as u64
}

fn debut_bloc(i: u64) -> u64 {
    ENTETE_MOITIE as u64 + i * BLOC_CHIFFRE as u64
}

fn entete_moitie(sens: u8, taille: u64) -> [u8; ENTETE_MOITIE] {
    let mut e = [0u8; ENTETE_MOITIE];
    e[..8].copy_from_slice(MAGIE_MOITIE);
    (e[8], e[9]) = (VERSION, sens);
    e[10..].copy_from_slice(&taille.to_be_bytes());
    e
}

/// Un bloc est lié à l'ami, au masque, au sens, à la taille et à son rang : déplacé, échangé ou venu
/// d'ailleurs, il ne s'ouvre pas.
fn ad_bloc(pair: &[u8; 32], id: &[u8; 16], entete: &[u8], i: u64) -> Vec<u8> {
    [b"masque/v1/bloc", &pair[..], id, entete, &i.to_be_bytes()].concat()
}

/// Écrit une moitié neuve ; refuse si le fichier existe déjà.
pub(crate) fn ecrire_moitie(
    s: &dyn Support,
    c: &Cles,
    pair: &[u8; 32],
    quelle: Moitie,
    id: &[u8; 16],
    sens: u8,
    octets: &[u8],
) -> io::Result<()> {
    let taille = octets.len() as u64;
    if !MOITIES.contains(&taille) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let entete = entete_moitie(sens, taille);
    let mut f = Vec::with_capacity(taille_fichier(taille) as usize);
    f.extend_from_slice(&entete);
    for (i, bloc) in (0u64..).zip(octets.chunks(BLOC as usize)) {
        f.extend_from_slice(&c.contenu.sceller(&ad_bloc(pair, id, &entete, i), bloc));
    }
    s.creer_durable(&format!("{}.{}", c.nom(pair), quelle.suffixe()), &f)
}

/// `n` octets d'une moitié à partir de `debut`. `Err` : hors de la moitié, bloc effacé ou altéré,
/// fichier absent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lire_morceau(
    s: &dyn Support,
    c: &Cles,
    pair: &[u8; 32],
    quelle: Moitie,
    id: &[u8; 16],
    sens: u8,
    taille: u64,
    debut: u64,
    n: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let fin = debut.checked_add(n as u64).filter(|f| n > 0 && *f <= taille).ok_or("plage hors du masque")?;
    let (nom, entete) = (format!("{}.{}", c.nom(pair), quelle.suffixe()), entete_moitie(sens, taille));
    if s.lire_plage(&nom, 0, ENTETE_MOITIE).map_err(|e| impossible(&e))? != entete {
        return Err("en-tête de moitié inattendu".into());
    }
    let blocs = debut / BLOC..fin.div_ceil(BLOC);
    let octets = (blocs.end - blocs.start) as usize * BLOC_CHIFFRE;
    let chiffres = s.lire_plage(&nom, debut_bloc(blocs.start), octets).map_err(|e| impossible(&e))?;
    let mut lu = Zeroizing::new(Vec::with_capacity(n));
    for (i, chiffre) in blocs.zip(chiffres.chunks_exact(BLOC_CHIFFRE)) {
        let (de, a) = (debut.max(i * BLOC) - i * BLOC, fin.min((i + 1) * BLOC) - i * BLOC);
        let clair = c.contenu.ouvrir(&ad_bloc(pair, id, &entete, i), chiffre);
        let morceau = clair.as_ref().and_then(|b| b.get(de as usize..a as usize));
        lu.extend_from_slice(morceau.ok_or_else(|| format!("bloc {i} effacé ou abîmé"))?);
    }
    Ok(lu)
}

/// Écrase un bloc consommé par de l'aléa. Au mieux : un SSD ou une sauvegarde peuvent garder l'ancien.
pub(crate) fn effacer_bloc(s: &dyn Support, nom: &str, i: u64) -> io::Result<()> {
    s.ecrire_en_place(nom, debut_bloc(i), &aleatoires(BLOC_CHIFFRE))
}

fn aleatoires(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    alea::remplir(&mut v);
    v
}

enum Echec {
    PasEcrase(io::Error),
    Reste(io::Error),
}

/// Écrase tout le fichier d'aléa, puis le supprime, même si l'écrasement a échoué : sa clé se redérive
/// de l'identité, donc d'une sauvegarde de secours. Absent : rien à faire.
fn ecraser_et_supprimer(s: &dyn Support, nom: &str) -> Result<(), Echec> {
    let taille = s.taille(nom);
    if est_absent(&taille) {
        return Ok(());
    }
    let plafond = taille_fichier(MOITIES[MOITIES.len() - 1]);
    let ecrase = taille.and_then(|t| s.ecrire_en_place(nom, 0, &aleatoires(t.min(plafond) as usize)));
    s.supprimer(nom).map_err(Echec::Reste)?;
    ecrase.map_err(Echec::PasEcrase)
}

/// Efface une moitié et son temporaire éventuel ; les deux sont toujours tentés.
pub(crate) fn supprimer_moitie(s: &dyn Support, c: &Cles, pair: &[u8; 32], quelle: Moitie) -> io::Result<()> {
    let nom = format!("{}.{}", c.nom(pair), quelle.suffixe());
    let (moitie, temporaire) = (ecraser_et_supprimer(s, &nom), ecraser_et_supprimer(s, &format!("{nom}.tmp")));
    moitie.and(temporaire).map_err(|e| match e {
        Echec::PasEcrase(e) | Echec::Reste(e) => e,
    })
}

/// Efface tout ce qui concerne un ami, moitiés d'abord. Un échec n'arrête pas la suite : il devient une
/// phrase à montrer.
pub(crate) fn supprimer_tout(s: &dyn Support, pair_nom: &str) -> Vec<String> {
    const ETAT: &str = "L'état du masque";
    const TEMPORAIRE: &str = "Un fichier temporaire du masque";
    let mut phrases = Vec::new();
    for (suffixe, quoi) in [
        ("e", "Ta moitié"),
        ("r", "La moitié de {nom}"),
        ("0", ETAT),
        ("1", ETAT),
        ("e.tmp", TEMPORAIRE),
        ("r.tmp", TEMPORAIRE),
        ("0.tmp", TEMPORAIRE),
        ("1.tmp", TEMPORAIRE),
    ] {
        match ecraser_et_supprimer(s, &format!("{pair_nom}.{suffixe}")) {
            Ok(()) => {}
            Err(Echec::PasEcrase(e)) => phrases.push(format!("{quoi} : fichier supprimé sans avoir pu être écrasé ({e}).")),
            Err(Echec::Reste(e)) => {
                phrases.push(format!("{quoi} : fichier resté sur le disque ({e}). Relance ghost link et supprime encore ce masque."));
            }
        }
    }
    phrases
}

// ---- Petits fichiers scellés : état et liste des imports ----

/// DPAPI par-dessus le chiffrement du coffre : le dossier copié vers un autre compte ou un autre PC
/// ne se relit pas, donc le masque n'y resservira pas.
fn envelopper(boite: &Boite, ad: &[u8], clair: &[u8]) -> io::Result<Vec<u8>> {
    dpapi::proteger(&boite.sceller(ad, clair), ETIQUETTE)
}

/// `Ok(None)` : abîmé pour de bon. `Err` : c'est Windows qui ne répond pas, à réessayer.
fn juger_dpapi(r: io::Result<Zeroizing<Vec<u8>>>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match r {
        Ok(b) => Ok(Some(b)),
        Err(e) if dpapi::blob_abime(&e) => Ok(None),
        Err(e) => Err(format!("Windows refuse le déchiffrement : {e}")),
    }
}

enum Petit {
    Clair(Zeroizing<Vec<u8>>),
    Absent,
    Abime,
    Inaccessible(String),
}

fn lire_petit(s: &dyn Support, boite: &Boite, nom: &str, ad: &[u8], max: u64) -> Petit {
    let essai = || -> Result<Petit, String> {
        let taille = s.taille(nom);
        if est_absent(&taille) {
            return Ok(Petit::Absent);
        }
        if taille.map_err(|e| impossible(&e))? > max {
            return Ok(Petit::Abime);
        }
        let blob = s.lire(nom, max).map_err(|e| impossible(&e))?;
        let clair = juger_dpapi(dpapi::deproteger(&blob, ETIQUETTE))?.and_then(|b| boite.ouvrir(ad, &b));
        Ok(clair.map_or(Petit::Abime, Petit::Clair))
    };
    let mut raison = String::new();
    for n in 0..ESSAIS_LECTURE {
        if n > 0 {
            std::thread::sleep(PAUSE_LECTURE);
        }
        match essai() {
            Ok(p) => return p,
            Err(e) => raison = e,
        }
    }
    Petit::Inaccessible(raison)
}

// ---- État ----

/// Chaque copie est liée à son numéro : échangées, elles ne s'ouvrent plus.
fn ad_etat(pair: &[u8; 32], copie: u8) -> Vec<u8> {
    [b"masque/v1/etat", &pair[..], &[copie]].concat()
}

fn lire_copie(s: &dyn Support, c: &Cles, pair: &[u8; 32], copie: u8) -> Petit {
    lire_petit(s, &c.etat, &format!("{}.{copie}", c.nom(pair)), &ad_etat(pair, copie), BLOB_ETAT_MAX)
}

/// Écrit les deux copies. `compteur` avance AVANT l'essai et n'est jamais rendu : deux états différents
/// n'ont jamais le même. `Err` : rien ne doit partir sur la foi de cet état.
pub(crate) fn ecrire_etat(s: &dyn Support, c: &Cles, pair: &[u8; 32], e: &mut Etat) -> io::Result<()> {
    let neuf = e.compteur == 0;
    e.compteur = e.compteur.checked_add(1).ok_or_else(|| io::Error::other("compteur d'état épuisé"))?;
    let (nom, clair) = (c.nom(pair), e.encoder());
    let sceller = |copie: u8| envelopper(&c.etat, &ad_etat(pair, copie), &clair);
    for (copie, blob) in [sceller(0)?, sceller(1)?].iter().enumerate() {
        let nom = format!("{nom}.{copie}");
        if neuf {
            s.creer_durable(&nom, blob)?;
        } else {
            s.ecrire_durable(&nom, blob)?;
        }
    }
    Ok(())
}

pub(crate) fn lire_etat(s: &dyn Support, c: &Cles, pair: &[u8; 32]) -> Lecture {
    let nom = c.nom(pair);
    let mut present = Vec::with_capacity(8);
    for suffixe in ["e", "r", "0", "1", "e.tmp", "r.tmp", "0.tmp", "1.tmp"] {
        match s.existe(&format!("{nom}.{suffixe}")) {
            Ok(b) => present.push(b),
            Err(e) => return Lecture::Inaccessible(impossible(&e)),
        }
    }
    if present.iter().all(|p| !p) {
        return Lecture::Absent;
    }
    let (mut copies, mut abimee) = ([None, None], false);
    for (place, copie) in copies.iter_mut().zip([0u8, 1]) {
        *place = match lire_copie(s, c, pair, copie) {
            Petit::Clair(clair) => Etat::decoder(&clair),
            Petit::Absent => continue,
            Petit::Abime => None,
            Petit::Inaccessible(raison) => return Lecture::Inaccessible(raison),
        };
        abimee |= place.is_none();
    }
    let (etat, copie_abimee) = match copies {
        [Some(a), Some(b)] if a == b => (a, false),
        [Some(a), Some(b)] if a.compteur != b.compteur => (if a.compteur > b.compteur { a } else { b }, false),
        [Some(_), Some(_)] => return Lecture::Illisible("deux états contradictoires".into()),
        [Some(e), None] | [None, Some(e)] => (e, true),
        [None, None] if abimee => return Lecture::Illisible("état abîmé".into()),
        [None, None] => return Lecture::Illisible("état absent alors qu'un fichier du masque existe".into()),
    };
    let mut orpheline = false;
    for (quelle, la, temporaire, bit, taille) in [
        (Moitie::Emission, present[0], present[4], EMISSION, etat.taille_e),
        (Moitie::Reception, present[1], present[5], RECEPTION, etat.taille_r),
    ] {
        // Un temporaire ne vit que pendant une création, sous le même verrou : ici, c'est un orphelin, et
        // il ferait échouer toutes les suivantes. Retraits au mieux : la prochaine lecture réessaiera.
        let declaree = etat.presentes & bit != 0;
        if !declaree && (la || temporaire) {
            orpheline = true;
            let _ = supprimer_moitie(s, c, pair, quelle);
        } else if temporaire {
            orpheline = true;
            let _ = ecraser_et_supprimer(s, &format!("{nom}.{}.tmp", quelle.suffixe()));
        }
        if !declaree || (quelle == Moitie::Emission && etat.presentes & EXPORT != 0) {
            continue; // une émission jamais remise va être retirée : la juger condamnerait la moitié de l'ami
        }
        match s.taille(&format!("{nom}.{}", quelle.suffixe())) {
            Ok(t) if t == taille_fichier(taille) => {}
            Ok(_) => return Lecture::Illisible("une moitié n'a pas la bonne taille".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Lecture::Illisible("une moitié a disparu du disque".into()),
            Err(e) => return Lecture::Inaccessible(impossible(&e)),
        }
    }
    Lecture::Lu { etat, copie_abimee, orpheline }
}

/// Les moitiés que les états encore déchiffrables d'un masque illisible disent connaître : à ne plus
/// jamais réimporter.
pub(crate) fn ids_lisibles(s: &dyn Support, c: &Cles, pair: &[u8; 32]) -> Vec<([u8; 16], u8)> {
    let mut ids = Vec::new();
    for copie in [0u8, 1] {
        let Petit::Clair(clair) = lire_copie(s, c, pair, copie) else { continue };
        for id in Etat::decoder(&clair).iter().flat_map(Etat::a_inscrire) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    ids
}

// ---- Liste des imports ----

pub(crate) fn lire_importes(s: &dyn Support, c: &Cles) -> Importes {
    let decoder = |clair: &[u8]| -> Option<Vec<([u8; 16], u8)>> {
        let mut l = Lecteur::new(clair);
        if l.u8()? != VERSION {
            return None;
        }
        let n = l.u32()? as usize;
        if n > IMPORTES_MAX || l.reste() != 17 * n {
            return None;
        }
        (0..n).map(|_| Some((l.tableau()?, l.u8().filter(|s| *s <= 1)?))).collect()
    };
    let illisible = || Importes::Illisible("liste des masques importés abîmée".into());
    match lire_petit(s, &c.etat, IMPORTES, IMPORTES_AD, IMPORTES_OCTETS_MAX) {
        Petit::Clair(clair) => decoder(&clair).map_or_else(illisible, Importes::Liste),
        Petit::Absent => Importes::Liste(Vec::new()),
        Petit::Abime => illisible(),
        Petit::Inaccessible(raison) => Importes::Inaccessible(raison),
    }
}

/// Ajoute à la liste. `Ok(Some(avis))` : l'ancienne était illisible, elle a été mise de côté.
pub(crate) fn ajouter_importes(s: &dyn Support, c: &Cles, entrees: &[([u8; 16], u8)]) -> Result<Option<String>, String> {
    // La liste est commune à tous les amis, les verrous sont par ami : deux suppressions simultanées
    // perdraient une inscription. Rien d'autre ne se prend en tenant celui-ci.
    static UNE_A_LA_FOIS: Mutex<()> = Mutex::new(());
    let _seule = UNE_A_LA_FOIS.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut liste, avis) = match lire_importes(s, c) {
        Importes::Liste(l) => (l, None),
        Importes::Inaccessible(raison) => return Err(raison),
        Importes::Illisible(_) => {
            s.mettre_de_cote(IMPORTES).map_err(|e| e.to_string())?;
            (Vec::new(), Some(AVIS_IMPORTES.to_owned()))
        }
    };
    for e in entrees {
        if !liste.contains(e) {
            liste.push(*e);
        }
    }
    if liste.len() > IMPORTES_MAX {
        return Err(format!("liste pleine ({IMPORTES_MAX} entrées)"));
    }
    let n = u32::try_from(liste.len()).expect("4 096 entrées au plus");
    let mut clair = vec![VERSION];
    clair.extend_from_slice(&n.to_be_bytes());
    for (id, sens) in &liste {
        clair.extend_from_slice(id);
        clair.push(*sens);
    }
    envelopper(&c.etat, IMPORTES_AD, &clair).and_then(|b| s.ecrire_durable(IMPORTES, &b)).map_err(|e| e.to_string())?;
    Ok(avis)
}

// ---- Vrais fichiers ----

pub(crate) struct Fichiers {
    pub(crate) dossier: PathBuf,
}

impl Fichiers {
    fn chemin(&self, nom: &str) -> PathBuf {
        self.dossier.join(nom)
    }

    /// Remplit et synchronise `<nom>.tmp` ; `reprendre` : un temporaire orphelin est d'abord retiré.
    fn temporaire(&self, nom: &str, reprendre: bool, remplir: impl FnOnce(&mut std::fs::File) -> io::Result<()>) -> io::Result<PathBuf> {
        let tmp = self.chemin(&format!("{nom}.tmp"));
        let mut f = match crate::net::creer_exclusif(&tmp) {
            Err(e) if reprendre && e.kind() == io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&tmp)?;
                crate::net::creer_exclusif(&tmp)?
            }
            r => r?,
        };
        if let Err(e) = remplir(&mut f).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(tmp)
    }

    fn installer(&self, nom: &str, octets: &[u8], remplacer: bool) -> io::Result<()> {
        let tmp = self.temporaire(nom, remplacer, |f| io::Write::write_all(f, octets))?;
        let r = deplacer(&tmp, &self.chemin(nom), remplacer);
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }
}

/// Renommage durable : rend la main une fois écrit sur le disque, pas seulement en cache.
#[cfg(windows)]
fn deplacer(de: &std::path::Path, vers: &std::path::Path, remplacer: bool) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let (de, vers) = (large(de), large(vers));
    let drapeaux = MOVEFILE_WRITE_THROUGH | if remplacer { MOVEFILE_REPLACE_EXISTING } else { 0 };
    // SAFETY : deux chaînes UTF-16 terminées par zéro, vivantes pendant l'appel.
    if unsafe { MoveFileExW(de.as_ptr(), vers.as_ptr(), drapeaux) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn large(p: &std::path::Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain([0]).collect()
}

#[cfg(not(windows))]
fn deplacer(de: &std::path::Path, vers: &std::path::Path, remplacer: bool) -> io::Result<()> {
    if remplacer {
        std::fs::rename(de, vers)?;
    } else {
        std::fs::hard_link(de, vers)?;
        std::fs::remove_file(de)?;
    }
    vers.parent().map_or(Ok(()), |d| std::fs::File::open(d)?.sync_all())
}

/// Hors de l'index de recherche de Windows, qui recopierait le contenu ailleurs. Au mieux.
#[cfg(windows)]
fn ne_pas_indexer(dossier: &std::path::Path) {
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, INVALID_FILE_ATTRIBUTES};
    let d = large(dossier);
    // SAFETY : chaîne UTF-16 terminée par zéro, vivante pendant les deux appels.
    let fait = unsafe {
        let a = GetFileAttributesW(d.as_ptr());
        a != INVALID_FILE_ATTRIBUTES && SetFileAttributesW(d.as_ptr(), a | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != 0
    };
    if !fait {
        eprintln!("dossier des masques laissé indexable : {}", io::Error::last_os_error());
    }
}

impl Support for Fichiers {
    fn existe(&self, nom: &str) -> io::Result<bool> {
        self.chemin(nom).try_exists()
    }
    fn taille(&self, nom: &str) -> io::Result<u64> {
        let m = std::fs::metadata(self.chemin(nom))?;
        if m.is_file() {
            Ok(m.len())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }
    fn lire(&self, nom: &str, max: u64) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let mut v = Vec::new();
        std::fs::File::open(self.chemin(nom))?.take(max).read_to_end(&mut v)?;
        Ok(v)
    }
    fn lire_plage(&self, nom: &str, debut: u64, n: usize) -> io::Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(self.chemin(nom))?;
        f.seek(SeekFrom::Start(debut))?;
        let mut v = vec![0u8; n];
        f.read_exact(&mut v)?;
        Ok(v)
    }
    fn ecrire_durable(&self, nom: &str, octets: &[u8]) -> io::Result<()> {
        self.installer(nom, octets, true)
    }
    fn creer_durable(&self, nom: &str, octets: &[u8]) -> io::Result<()> {
        self.installer(nom, octets, false)
    }
    fn ecrire_en_place(&self, nom: &str, debut: u64, octets: &[u8]) -> io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(self.chemin(nom))?;
        let taille = f.metadata()?.len();
        if debut.checked_add(octets.len() as u64).is_none_or(|fin| fin > taille) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        f.seek(SeekFrom::Start(debut))?;
        f.write_all(octets)?;
        f.sync_data()
    }
    fn supprimer(&self, nom: &str) -> io::Result<()> {
        let r = std::fs::remove_file(self.chemin(nom));
        if est_absent(&r) {
            return Ok(());
        }
        r
    }
    fn mettre_de_cote(&self, nom: &str) -> io::Result<()> {
        crate::net::mettre_de_cote(&self.chemin(nom)).map(drop)
    }
    fn verrouiller(&self) -> io::Result<Box<dyn Any + Send + Sync>> {
        use fs2::FileExt;
        let dire = |quoi: &str, e: &io::Error| io::Error::new(e.kind(), format!("{quoi} : {e}"));
        std::fs::create_dir_all(&self.dossier).map_err(|e| dire("dossier des masques impossible à créer", &e))?;
        #[cfg(windows)]
        ne_pas_indexer(&self.dossier);
        let verrou = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(self.chemin("verrou"));
        let pris = verrou.and_then(|f| FileExt::try_lock_exclusive(&f).map(|()| f));
        match pris {
            Ok(f) => Ok(Box::new(f)),
            Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => Err(io::Error::new(io::ErrorKind::WouldBlock, OCCUPE)),
            Err(e) => Err(dire("verrou des masques impossible à prendre", &e)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Weak};

    // ---- Disque simulé ----

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Geste {
        Existe,
        Taille,
        Lire,
        LirePlage,
        Ecrire,
        Creer,
        EnPlace,
        Supprimer,
        DeCote,
        Verrouiller,
    }

    impl Geste {
        fn ecrit(self) -> bool {
            matches!(self, Self::Ecrire | Self::Creer | Self::EnPlace | Self::Supprimer | Self::DeCote)
        }
    }

    #[derive(Clone, Copy)]
    pub(crate) struct Panne {
        pub(crate) geste: Geste,
        /// Fin du nom (`.e`, `.0`, `importes`) ; vide = tous.
        pub(crate) suffixe: &'static str,
        /// Appels laissés passer d'abord.
        pub(crate) sauter: usize,
        /// Appels touchés ; `usize::MAX` = toujours.
        pub(crate) fois: usize,
        /// Panne ambiguë : le geste est FAIT, puis l'erreur est rendue.
        pub(crate) apres: bool,
        /// Erreur Windows : 5 accès refusé, 32 partage, 112 disque plein.
        pub(crate) code: i32,
    }

    impl Panne {
        pub(crate) fn toujours(geste: Geste, suffixe: &'static str) -> Self {
            Self { geste, suffixe, sauter: 0, fois: usize::MAX, apres: false, code: 5 }
        }
    }

    type Arret = Arc<dyn Fn() + Send + Sync>;

    #[derive(Default)]
    struct DansMemoire {
        fichiers: BTreeMap<String, Vec<u8>>,
        pannes: Vec<Panne>,
        coupure: Option<usize>,
        arrets: Vec<(Geste, &'static str, Arret)>,
        appels: Vec<(Geste, String)>,
        ecritures: Vec<(Geste, String)>,
        verrou: Weak<()>,
    }

    /// Disque en mémoire, à pannes injectées ; un clone est LE MÊME disque.
    #[derive(Clone, Default)]
    pub(crate) struct Memoire {
        dedans: Arc<Mutex<DansMemoire>>,
    }

    impl Memoire {
        fn dedans(&self) -> std::sync::MutexGuard<'_, DansMemoire> {
            self.dedans.lock().unwrap_or_else(|e| e.into_inner())
        }

        fn faire<T>(&self, geste: Geste, nom: &str, f: impl FnOnce(&mut BTreeMap<String, Vec<u8>>) -> io::Result<T>) -> io::Result<T> {
            let arret = {
                let mut d = self.dedans();
                let i = d.arrets.iter().position(|(g, s, _)| *g == geste && nom.ends_with(s));
                i.map(|i| d.arrets.remove(i).2)
            };
            if let Some(arret) = arret {
                arret(); // verrou interne rendu : elle peut lire le disque ou attendre un autre fil
            }
            let mut d = self.dedans();
            d.appels.push((geste, nom.to_owned()));
            if d.coupure == Some(0) {
                return Err(io::Error::other("courant coupé"));
            }
            let panne = d.pannes.iter_mut().filter(|p| p.geste == geste && nom.ends_with(p.suffixe)).find_map(|p| {
                if p.sauter > 0 {
                    p.sauter -= 1;
                    return None;
                }
                let touche = p.fois > 0;
                p.fois = if p.fois == usize::MAX { p.fois } else { p.fois.saturating_sub(1) };
                touche.then_some(*p)
            });
            let erreur = panne.map(|p| (p.apres, io::Error::from_raw_os_error(p.code)));
            if let Some((false, e)) = erreur {
                return Err(e);
            }
            let r = f(&mut d.fichiers);
            if geste.ecrit() && r.is_ok() {
                d.ecritures.push((geste, nom.to_owned()));
                d.coupure = d.coupure.map(|n| n - 1);
            }
            match erreur {
                Some((_, e)) => Err(e),
                None => r,
            }
        }

        pub(crate) fn panne(&self, p: Panne) {
            self.dedans().pannes.push(p);
        }
        /// Les `ecritures` prochaines écritures aboutissent ; ensuite tout échoue, lectures comprises.
        pub(crate) fn couper_apres(&self, ecritures: usize) {
            self.dedans().coupure = Some(ecritures);
        }
        /// Plus de panne ni de coupure ; les fichiers restent.
        pub(crate) fn reparer(&self) {
            let mut d = self.dedans();
            (d.pannes, d.coupure, d.arrets) = (Vec::new(), None, Vec::new());
        }
        /// `f` est appelée une fois, juste avant le prochain `geste` sur ce fichier.
        pub(crate) fn avant(&self, geste: Geste, suffixe: &'static str, f: Arret) {
            self.dedans().arrets.push((geste, suffixe, f));
        }
        /// Écritures abouties depuis le dernier appel, dans l'ordre.
        pub(crate) fn journal(&self) -> Vec<(Geste, String)> {
            std::mem::take(&mut self.dedans().ecritures)
        }
        /// Tous les appels depuis le dernier appel, lectures et échecs compris.
        pub(crate) fn appels(&self) -> Vec<(Geste, String)> {
            std::mem::take(&mut self.dedans().appels)
        }
        /// « Sauvegarde du profil ».
        pub(crate) fn instantane(&self) -> BTreeMap<String, Vec<u8>> {
            self.dedans().fichiers.clone()
        }
        /// « Profil restauré ».
        pub(crate) fn restaurer(&self, f: BTreeMap<String, Vec<u8>>) {
            self.dedans().fichiers = f;
        }
        /// Fichier d'un tiers, ou temporaire orphelin.
        pub(crate) fn poser(&self, nom: &str, octets: &[u8]) {
            self.dedans().fichiers.insert(nom.to_owned(), octets.to_vec());
        }
        pub(crate) fn oter(&self, nom: &str) {
            self.dedans().fichiers.remove(nom).unwrap_or_else(|| panic!("{nom} n'est pas là"));
        }
        pub(crate) fn abimer(&self, nom: &str, position: usize) {
            self.dedans().fichiers.get_mut(nom).unwrap_or_else(|| panic!("{nom} n'est pas là"))[position] ^= 1;
        }
        pub(crate) fn noms(&self) -> Vec<String> {
            self.dedans().fichiers.keys().cloned().collect()
        }
    }

    fn erreur(genre: io::ErrorKind) -> io::Error {
        genre.into()
    }

    impl Support for Memoire {
        fn existe(&self, nom: &str) -> io::Result<bool> {
            self.faire(Geste::Existe, nom, |f| Ok(f.contains_key(nom)))
        }
        fn taille(&self, nom: &str) -> io::Result<u64> {
            self.faire(Geste::Taille, nom, |f| f.get(nom).map(|o| o.len() as u64).ok_or_else(|| erreur(io::ErrorKind::NotFound)))
        }
        fn lire(&self, nom: &str, max: u64) -> io::Result<Vec<u8>> {
            self.faire(Geste::Lire, nom, |f| {
                let o = f.get(nom).ok_or_else(|| erreur(io::ErrorKind::NotFound))?;
                Ok(o[..o.len().min(max as usize)].to_vec())
            })
        }
        fn lire_plage(&self, nom: &str, debut: u64, n: usize) -> io::Result<Vec<u8>> {
            self.faire(Geste::LirePlage, nom, |f| {
                let o = f.get(nom).ok_or_else(|| erreur(io::ErrorKind::NotFound))?;
                o.get(debut as usize..debut as usize + n).map(<[u8]>::to_vec).ok_or_else(|| erreur(io::ErrorKind::UnexpectedEof))
            })
        }
        fn ecrire_durable(&self, nom: &str, octets: &[u8]) -> io::Result<()> {
            self.faire(Geste::Ecrire, nom, |f| {
                f.remove(&format!("{nom}.tmp"));
                f.insert(nom.to_owned(), octets.to_vec());
                Ok(())
            })
        }
        fn creer_durable(&self, nom: &str, octets: &[u8]) -> io::Result<()> {
            self.faire(Geste::Creer, nom, |f| {
                if f.contains_key(nom) || f.contains_key(&format!("{nom}.tmp")) {
                    return Err(erreur(io::ErrorKind::AlreadyExists));
                }
                f.insert(nom.to_owned(), octets.to_vec());
                Ok(())
            })
        }
        fn ecrire_en_place(&self, nom: &str, debut: u64, octets: &[u8]) -> io::Result<()> {
            self.faire(Geste::EnPlace, nom, |f| {
                let o = f.get_mut(nom).ok_or_else(|| erreur(io::ErrorKind::NotFound))?;
                let place = o.get_mut(debut as usize..debut as usize + octets.len()).ok_or_else(|| erreur(io::ErrorKind::InvalidInput))?;
                place.copy_from_slice(octets);
                Ok(())
            })
        }
        fn supprimer(&self, nom: &str) -> io::Result<()> {
            self.faire(Geste::Supprimer, nom, |f| {
                f.remove(nom);
                Ok(())
            })
        }
        fn mettre_de_cote(&self, nom: &str) -> io::Result<()> {
            self.faire(Geste::DeCote, nom, |f| {
                let o = f.remove(nom).ok_or_else(|| erreur(io::ErrorKind::NotFound))?;
                f.insert(format!("{nom}.illisible-1"), o);
                Ok(())
            })
        }
        fn verrouiller(&self) -> io::Result<Box<dyn Any + Send + Sync>> {
            self.faire(Geste::Verrouiller, "verrou", |_| Ok(()))?;
            let mut d = self.dedans();
            if d.verrou.strong_count() > 0 {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, OCCUPE));
            }
            let garde = Arc::new(());
            d.verrou = Arc::downgrade(&garde);
            Ok(Box::new(garde))
        }
    }

    // ---- Outils ----

    const PAIR: [u8; 32] = [3; 32];
    const ID: [u8; 16] = [7; 16];
    const T: u64 = MOITIES[0];

    fn cles() -> Cles {
        Cles::depuis(&Secret::depuis(&[5; 32]).unwrap())
    }

    pub(crate) fn moitie(taille: u64) -> Vec<u8> {
        (0..taille).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
    }

    fn cle(usage: &str) -> Secret<32> {
        let mut c = Secret::zero();
        kdf::deriver(usage, b"", &[&[5; 32]], c.octets_mut());
        c
    }

    /// Un ami au complet : les deux moitiés et l'état, écrits.
    fn ami_complet(m: &Memoire, c: &Cles) -> Etat {
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        e.export_fini();
        e.ajouter_reception(T);
        ecrire_moitie(m, c, &PAIR, Moitie::Emission, &ID, 0, &moitie(T)).unwrap();
        ecrire_moitie(m, c, &PAIR, Moitie::Reception, &ID, 1, &moitie(T)).unwrap();
        ecrire_etat(m, c, &PAIR, &mut e).unwrap();
        m.journal();
        e
    }

    fn lu(l: Lecture) -> (Etat, bool, bool) {
        match l {
            Lecture::Lu { etat, copie_abimee, orpheline } => (etat, copie_abimee, orpheline),
            l => panic!("{l:?}"),
        }
    }

    fn illisible(l: Lecture) -> String {
        match l {
            Lecture::Illisible(raison) => raison,
            l => panic!("{l:?}"),
        }
    }

    fn fichier(suffixe: &str) -> String {
        format!("{}.{suffixe}", cles().nom(&PAIR))
    }

    // ---- Moitiés ----

    #[test]
    fn p9_moitie_relue_par_morceaux() {
        let (m, c, clair) = (Memoire::default(), cles(), moitie(T));
        ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &clair).unwrap();
        let lire = |debut: u64, n: usize| lire_morceau(&m, &c, &PAIR, Moitie::Emission, &ID, 0, T, debut, n);
        for (debut, n) in [
            (0, 1),
            (0, 288),
            (BLOC - 1, 2),
            (BLOC - 1, 1),
            (BLOC, 1),
            (BLOC, BLOC as usize),
            (BLOC / 2, 2 * BLOC as usize),
            (100_000, 262_432), // le plus long texte : 5 blocs
            (T - 96, 96),
            (0, T as usize),
        ] {
            m.appels();
            let lu = lire(debut, n).unwrap();
            assert_eq!(lu[..], clair[debut as usize..debut as usize + n], "{debut} + {n}");
            assert_eq!(lu.capacity(), n, "alloué d'un coup : agrandir laisserait du masque en clair derrière");
            assert_eq!(m.appels().len(), 2, "l'en-tête, puis les blocs d'un seul tenant");
        }
        for (debut, n) in [(0, 0), (T, 0), (T, 1), (T - 1, 2), (u64::MAX, 1), (u64::MAX - 1, 5), (0, T as usize + 1)] {
            assert_eq!(lire(debut, n).unwrap_err(), "plage hors du masque", "{debut} + {n}");
        }
        m.panne(Panne::toujours(Geste::LirePlage, ".e"));
        assert!(lire(0, 1).unwrap_err().starts_with("lecture impossible : "));
    }

    #[test]
    fn p9_fichier_de_moitie_octet_par_octet() {
        let (m, c) = (Memoire::default(), cles());
        for (taille, attendu) in [(MOITIES[0], 524_626u64), (MOITIES[1], 4_196_882)] {
            let clair = moitie(taille);
            ecrire_moitie(&m, &c, &PAIR, Moitie::Reception, &ID, 1, &clair).unwrap();
            let f = m.instantane().remove(&fichier("r")).unwrap();
            assert_eq!((f.len() as u64, taille_fichier(taille)), (attendu, attendu));
            assert_eq!((&f[..8], f[8], f[9], &f[10..18]), (&b"GLMOITIE"[..], 1, 1, &taille.to_be_bytes()[..]));
            // Bloc 1, déchiffré à la main avec les données associées de la spécification.
            let bloc = &f[18 + 65_576..18 + 2 * 65_576];
            let ad = [&b"masque/v1/bloc"[..], &PAIR, &ID, &f[..18], &1u64.to_be_bytes()].concat();
            assert_eq!(ad.len(), 88);
            let ouvert = Boite::new(&cle("masques/contenu")).ouvrir(&ad, bloc).unwrap();
            assert_eq!(ouvert[..], clair[65_536..131_072]);
            assert_ne!(f[18..42], f[18 + 65_576..42 + 65_576], "un nonce par bloc");
            let deux = ecrire_moitie(&m, &c, &PAIR, Moitie::Reception, &ID, 1, &clair);
            assert_eq!(deux.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(m.instantane()[&fichier("r")], f, "jamais remplacée");
            m.restaurer(BTreeMap::new());
        }
        assert_eq!(taille_fichier(MOITIES[2]), 33_574_930);
        for n in [0, 1, T - 1, T + 1, BLOC] {
            let r = ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &moitie(n));
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidInput, "{n} octets");
        }
        assert!(m.noms().is_empty());
    }

    /// Un bloc altéré, déplacé, ou venu d'une autre moitié ne s'ouvre pas ; les autres blocs, si.
    #[test]
    fn p9_bloc_altere_deplace_ou_etranger_refuse() {
        let (m, c, clair) = (Memoire::default(), cles(), moitie(T));
        ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &clair).unwrap();
        ecrire_moitie(&m, &c, &PAIR, Moitie::Reception, &ID, 1, &clair).unwrap();
        let (bon, e) = (m.instantane(), fichier("e"));
        let bloc = |i: u64| lire_morceau(&m, &c, &PAIR, Moitie::Emission, &ID, 0, T, i * BLOC, 10);
        let debut = |i: usize| 18 + 65_576 * i;
        for position in [debut(3), debut(3) + 30, debut(4) - 1] {
            m.abimer(&e, position);
            assert_eq!(bloc(3).unwrap_err(), "bloc 3 effacé ou abîmé", "octet {position}");
            assert!(bloc(2).is_ok() && bloc(4).is_ok(), "octet {position}");
            assert!(lire_morceau(&m, &c, &PAIR, Moitie::Emission, &ID, 0, T, 3 * BLOC - 1, 2).is_err(), "à cheval");
            m.restaurer(bon.clone());
        }
        for position in 0..18 {
            m.abimer(&e, position);
            assert_eq!(bloc(0).unwrap_err(), "en-tête de moitié inattendu", "octet {position}");
            m.restaurer(bon.clone());
        }
        let mut melange = bon[&e].clone();
        let (a, b) = melange.split_at_mut(debut(2));
        a[debut(1)..].swap_with_slice(&mut b[..65_576]);
        melange[debut(3)..debut(4)].copy_from_slice(&bon[&fichier("r")][debut(3)..debut(4)]);
        m.poser(&e, &melange);
        assert!(bloc(1).is_err() && bloc(2).is_err(), "deux blocs échangés");
        assert!(bloc(3).is_err(), "bloc de l'autre moitié");
        assert!(bloc(4).is_ok());
        m.restaurer(bon);
        let lire = |pair: &[u8; 32], id: &[u8; 16], sens, taille| lire_morceau(&m, &c, pair, Moitie::Emission, id, sens, taille, 0, 10);
        assert!(lire(&PAIR, &ID, 0, T).is_ok());
        assert!(lire(&PAIR, &[8; 16], 0, T).is_err(), "autre masque");
        assert!(lire(&PAIR, &ID, 1, T).is_err(), "autre sens");
        assert!(lire(&PAIR, &ID, 0, MOITIES[1]).is_err(), "autre taille");
        assert!(lire(&[4; 32], &ID, 0, T).is_err(), "autre ami : fichier absent");
        let copie = m.instantane()[&e].clone();
        m.poser(&format!("{}.e", c.nom(&[4; 32])), &copie);
        assert!(lire(&[4; 32], &ID, 0, T).is_err(), "fichier renommé pour un autre ami");
    }

    #[test]
    fn p9_un_bloc_efface_ne_s_ouvre_plus_et_lui_seul() {
        let (m, c, clair) = (Memoire::default(), cles(), moitie(T));
        ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &clair).unwrap();
        let avant = m.instantane()[&fichier("e")].clone();
        effacer_bloc(&m, &fichier("e"), 2).unwrap();
        let apres = m.instantane()[&fichier("e")].clone();
        let zone = 18 + 2 * 65_576..18 + 3 * 65_576;
        assert_eq!((&apres[..zone.start], &apres[zone.end..]), (&avant[..zone.start], &avant[zone.end..]));
        let differents = apres[zone.clone()].iter().zip(&avant[zone.clone()]).filter(|(a, b)| a != b).count();
        let nuls = apres[zone].iter().filter(|o| **o == 0).count();
        assert!(differents > 65_000 && nuls < 1_000, "{differents} octets changés, {nuls} nuls : de l'aléa");
        for i in 0..8 {
            let r = lire_morceau(&m, &c, &PAIR, Moitie::Emission, &ID, 0, T, i * BLOC, 1);
            assert_eq!(r.is_ok(), i != 2, "bloc {i}");
        }
        assert!(effacer_bloc(&m, &fichier("e"), 8).is_err(), "au-delà de la fin : le fichier ne grandit jamais");
        assert_eq!(m.instantane()[&fichier("e")].len(), avant.len());
    }

    // ---- État ----

    #[test]
    fn p9_fichier_d_etat_octet_par_octet() {
        let (m, c) = (Memoire::default(), cles());
        let mut e = Etat::nouveau_destinataire(ID, 0, T, 9);
        ecrire_etat(&m, &c, &PAIR, &mut e).unwrap();
        assert_eq!(e.compteur, 1);
        for copie in [0u8, 1] {
            let blob = m.instantane().remove(&fichier(&copie.to_string())).unwrap();
            let boite = dpapi::deproteger(&blob, b"ghost-link/masque/v1").unwrap();
            assert_eq!(boite.len(), 24 + 118 + 16);
            let ad = [&b"masque/v1/etat"[..], &PAIR, &[copie]].concat();
            assert_eq!(ad.len(), 47);
            assert_eq!(Boite::new(&cle("masques/etat")).ouvrir(&ad, &boite).unwrap()[..], e.encoder()[..]);
        }
        let h = kdf::mac("masques/nom", cle("masques/noms").octets(), &[&PAIR]);
        assert_eq!(c.nom(&PAIR), h[..16].iter().map(|o| format!("{o:02x}")).collect::<String>());
        assert_ne!(c.nom(&PAIR), c.nom(&[4; 32]));
    }

    /// Première écriture : création exclusive. Ensuite : remplacement. Toujours `.0` puis `.1`, au même
    /// compteur ; un échec garde le compteur avancé.
    #[test]
    fn p9_etat_ecrit_en_deux_copies() {
        let (m, c) = (Memoire::default(), cles());
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        ecrire_etat(&m, &c, &PAIR, &mut e).unwrap();
        ecrire_etat(&m, &c, &PAIR, &mut e).unwrap();
        let (zero, un) = (fichier("0"), fichier("1"));
        let j = [(Geste::Creer, zero.clone()), (Geste::Creer, un.clone()), (Geste::Ecrire, zero.clone()), (Geste::Ecrire, un.clone())];
        assert_eq!(m.journal(), j);
        assert_eq!(e.compteur, 2);
        m.panne(Panne::toujours(Geste::Ecrire, ".1"));
        e.reserve_texte = 288;
        assert!(ecrire_etat(&m, &c, &PAIR, &mut e).is_err());
        assert_eq!(e.compteur, 3, "tenté, donc jamais réutilisé");
        m.reparer();
        m.panne(Panne::toujours(Geste::Ecrire, ".0"));
        m.appels();
        assert!(ecrire_etat(&m, &c, &PAIR, &mut e).is_err());
        assert_eq!(m.appels(), [(Geste::Ecrire, zero)], "la seconde copie n'est pas touchée si la première échoue");
        assert_eq!(e.compteur, 4);
        m.reparer();
        let mut attendu = e.clone();
        attendu.compteur = 3;
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)).0, attendu, "la copie .0, plus avancée, l'emporte");
        e.compteur = u64::MAX;
        assert!(ecrire_etat(&m, &c, &PAIR, &mut e).is_err(), "jamais de retour à zéro");
        // Un état déjà là n'est jamais remplacé par un état neuf.
        let avant = m.instantane();
        assert!(ecrire_etat(&m, &c, &PAIR, &mut Etat::nouveau_createur(ID, T, 1, 9)).is_err());
        assert!(m.instantane() == avant);
    }

    #[test]
    fn p9_etat_absent_seulement_sans_aucun_fichier() {
        let (m, c) = (Memoire::default(), cles());
        assert!(matches!(lire_etat(&m, &c, &PAIR), Lecture::Absent));
        for suffixe in ["e", "r", "0", "1", "e.tmp", "r.tmp", "0.tmp", "1.tmp"] {
            m.restaurer(BTreeMap::from([(fichier(suffixe), vec![0; 10])]));
            let raison = illisible(lire_etat(&m, &c, &PAIR));
            let attendu = if ["0", "1"].contains(&suffixe) { "état abîmé" } else { "état absent alors qu'un fichier du masque existe" };
            assert_eq!(raison, attendu, "{suffixe} seul");
            assert_eq!(m.noms(), [fichier(suffixe)], "rien n'est touché");
        }
        m.restaurer(BTreeMap::from([(format!("{}.0", c.nom(&[4; 32])), vec![0; 10])]));
        assert!(matches!(lire_etat(&m, &c, &PAIR), Lecture::Absent), "un autre ami");
        for suffixe in [".e", ".1.tmp"] {
            m.reparer();
            m.panne(Panne::toujours(Geste::Existe, suffixe));
            assert!(matches!(lire_etat(&m, &c, &PAIR), Lecture::Inaccessible(_)), "existence inconnue : surtout pas « absent »");
        }
    }

    /// Le tableau du choix entre les deux copies.
    #[test]
    fn p9_choix_entre_les_deux_copies() {
        let (m, c) = (Memoire::default(), cles());
        let ancien = ami_complet(&m, &c);
        let photo_ancienne = m.instantane();
        let mut recent = ancien.clone();
        recent.marque_r = 288;
        ecrire_etat(&m, &c, &PAIR, &mut recent).unwrap();
        let bon = m.instantane();
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (recent.clone(), false, false));
        for (vieille, autre) in [("0", "1"), ("1", "0")] {
            let (vieille, autre) = (fichier(vieille), fichier(autre));
            m.poser(&vieille, &photo_ancienne[&vieille]);
            assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (recent.clone(), false, false), "plus grand compteur");
            m.oter(&vieille);
            assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (recent.clone(), true, false), "une copie manque");
            for abime in [vec![], vec![0; 4_096], vec![0; 4_097], bon[&autre].clone()] {
                m.poser(&vieille, &abime);
                assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (recent.clone(), true, false), "{} octets étrangers", abime.len());
            }
            m.oter(&autre);
            assert_eq!(illisible(lire_etat(&m, &c, &PAIR)), "état abîmé");
            m.oter(&vieille);
            assert_eq!(illisible(lire_etat(&m, &c, &PAIR)), "état absent alors qu'un fichier du masque existe");
            m.restaurer(bon.clone());
            m.abimer(&vieille, bon[&vieille].len() - 1);
            assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (recent.clone(), true, false), "un octet changé");
            m.restaurer(bon.clone());
        }
        // Même compteur, contenus différents : personne ne sait lequel croire.
        let mut jumeau = recent.clone();
        (jumeau.compteur, jumeau.num_recu) = (recent.compteur - 1, 5);
        ecrire_etat(&m, &c, &PAIR, &mut jumeau).unwrap();
        m.poser(&fichier("0"), &bon[&fichier("0")]);
        assert_eq!(illisible(lire_etat(&m, &c, &PAIR)), "deux états contradictoires");
        // Les deux copies échangées : chacune est liée à son numéro.
        m.restaurer(bon.clone());
        m.poser(&fichier("0"), &bon[&fichier("1")]);
        m.poser(&fichier("1"), &bon[&fichier("0")]);
        assert_eq!(illisible(lire_etat(&m, &c, &PAIR)), "état abîmé");
        // L'état d'un ami recopié sous le nom d'un autre : lié à l'identité.
        for (n, o) in &bon {
            m.poser(&n.replace(&c.nom(&PAIR), &c.nom(&[4; 32])), o);
        }
        assert_eq!(illisible(lire_etat(&m, &c, &[4; 32])), "état abîmé");
        // Autre coffre : rien ne s'ouvre, et les noms ne correspondent même pas.
        m.restaurer(bon);
        let autres = Cles::depuis(&Secret::depuis(&[6; 32]).unwrap());
        assert!(matches!(lire_etat(&m, &autres, &PAIR), Lecture::Absent));
    }

    /// Une copie qu'on n'arrive pas à LIRE peut être la plus récente : cinq essais, puis « inaccessible »,
    /// même si l'autre est parfaitement valide.
    #[test]
    fn p9_copie_inaccessible_jamais_ignoree() {
        let (m, c) = (Memoire::default(), cles());
        let e = ami_complet(&m, &c);
        for (suffixe, geste) in [(".0", Geste::Lire), (".1", Geste::Lire), (".0", Geste::Taille), (".1", Geste::Taille)] {
            m.panne(Panne::toujours(geste, suffixe));
            m.appels();
            match lire_etat(&m, &c, &PAIR) {
                Lecture::Inaccessible(raison) => assert!(raison.starts_with("lecture impossible : "), "{raison}"),
                l => panic!("{geste:?} {suffixe} : {l:?}"),
            }
            let essais = m.appels().iter().filter(|(g, n)| *g == geste && n.ends_with(suffixe)).count();
            assert_eq!(essais, 5);
            m.reparer();
            m.panne(Panne { fois: 4, code: 32, ..Panne::toujours(geste, suffixe) });
            assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (e.clone(), false, false), "au cinquième essai, elle se lit");
            m.reparer();
        }
        // Trop grand : jamais lu.
        for (n, lectures) in [(BLOB_ETAT_MAX as usize, 1), (BLOB_ETAT_MAX as usize + 1, 0)] {
            m.poser(&fichier("0"), &vec![0; n]);
            m.appels();
            assert!(lu(lire_etat(&m, &c, &PAIR)).1, "{n} octets");
            assert_eq!(m.appels().iter().filter(|a| **a == (Geste::Lire, fichier("0"))).count(), lectures, "{n} octets");
        }
        assert_eq!((BLOB_ETAT_MAX, IMPORTES_MAX, IMPORTES_OCTETS_MAX), (4_096, 4_096, 131_072));
        // DPAPI : abîmé pour de bon, ou Windows qui ne répond pas ?
        for (code, abime) in [(13, true), (0x8009_000Bu32 as i32, false), (5, false), (1168, false)] {
            let r = juger_dpapi(Err(io::Error::from_raw_os_error(code)));
            assert_eq!(matches!(r, Ok(None)), abime, "{code:#x} : {r:?}");
            assert!(abime || r.unwrap_err().to_string().starts_with("Windows refuse le déchiffrement : "));
        }
    }

    /// Ce que l'état déclare doit être là, à la bonne taille ; ce qu'il ne déclare pas s'efface.
    #[test]
    fn p9_moities_declarees_et_orphelines() {
        let (m, c) = (Memoire::default(), cles());
        ami_complet(&m, &c);
        let bon = m.instantane();
        for suffixe in ["e", "r"] {
            m.oter(&fichier(suffixe));
            assert_eq!(illisible(lire_etat(&m, &c, &PAIR)), "une moitié a disparu du disque");
            for n in [524_625, 524_627, 0] {
                m.poser(&fichier(suffixe), &vec![0; n]);
                assert_eq!(illisible(lire_etat(&m, &c, &PAIR)), "une moitié n'a pas la bonne taille", "{suffixe} : {n} octets");
            }
            m.restaurer(bon.clone());
            m.panne(Panne::toujours(Geste::Taille, if suffixe == "e" { ".e" } else { ".r" }));
            assert!(matches!(lire_etat(&m, &c, &PAIR), Lecture::Inaccessible(_)), "{suffixe} : disque en erreur");
            m.reparer();
        }
        // Temporaire d'une moitié : toujours un orphelin, sinon plus aucune création ne passerait.
        for suffixe in ["e.tmp", "r.tmp"] {
            m.poser(&fichier(suffixe), &[1; 100]);
            m.journal();
            assert!(lu(lire_etat(&m, &c, &PAIR)).2, "{suffixe}");
            assert_eq!(m.journal(), [(Geste::EnPlace, fichier(suffixe)), (Geste::Supprimer, fichier(suffixe))]);
            assert!(m.instantane() == bon);
        }
        // Arrêt entre l'écriture de la moitié de l'ami et celle de l'état : `.r` n'est pas déclarée.
        m.restaurer(BTreeMap::new());
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        e.export_fini();
        ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &moitie(T)).unwrap();
        ecrire_etat(&m, &c, &PAIR, &mut e).unwrap();
        ecrire_moitie(&m, &c, &PAIR, Moitie::Reception, &ID, 1, &moitie(T)).unwrap();
        m.journal();
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (e.clone(), false, true));
        assert_eq!(m.journal(), [(Geste::EnPlace, fichier("r")), (Geste::Supprimer, fichier("r"))], "écrasée, puis supprimée");
        assert_eq!(m.noms(), [fichier("0"), fichier("1"), fichier("e")]);
        // Et dans l'autre sens : réception seule, `.e` jamais déclarée.
        let mut seule = Etat::nouveau_destinataire(ID, 1, T, 9);
        m.restaurer(BTreeMap::new());
        ecrire_moitie(&m, &c, &PAIR, Moitie::Reception, &ID, 1, &moitie(T)).unwrap();
        ecrire_etat(&m, &c, &PAIR, &mut seule).unwrap();
        ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &moitie(T)).unwrap();
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (seule.clone(), false, true));
        assert_eq!(m.noms(), [fichier("0"), fichier("1"), fichier("r")]);
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (seule, false, false), "une fois pour toutes");
        // Orpheline indestructible : l'état reste lisible, on réessaiera.
        m.restaurer(BTreeMap::new());
        e.compteur = 0;
        ecrire_moitie(&m, &c, &PAIR, Moitie::Emission, &ID, 0, &moitie(T)).unwrap();
        ecrire_etat(&m, &c, &PAIR, &mut e).unwrap();
        ecrire_moitie(&m, &c, &PAIR, Moitie::Reception, &ID, 1, &moitie(T)).unwrap();
        m.panne(Panne::toujours(Geste::Supprimer, ""));
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (e.clone(), false, true));
        m.reparer();
        // Export interrompu : la moitié d'émission, jamais remise, sera retirée ; son absence n'est pas une panne.
        m.restaurer(BTreeMap::new());
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        ecrire_etat(&m, &c, &PAIR, &mut e).unwrap();
        assert_eq!(lu(lire_etat(&m, &c, &PAIR)), (e, false, false));
    }

    // ---- Suppression ----

    #[test]
    fn p9_suppression_ecrase_puis_retire_tout() {
        let (m, c) = (Memoire::default(), cles());
        ami_complet(&m, &c);
        let (nom, autre) = (c.nom(&PAIR), format!("{}.0", c.nom(&[4; 32])));
        let tous = ["e", "r", "0", "1", "e.tmp", "r.tmp", "0.tmp", "1.tmp"];
        for s in &tous[4..] {
            m.poser(&format!("{nom}.{s}"), &[1; 100]);
        }
        m.poser("importes", &[2]);
        m.poser(&autre, &[3]);
        assert_eq!(supprimer_tout(&m, &nom), Vec::<String>::new());
        let mut restent = ["importes", &autre];
        restent.sort_unstable();
        assert_eq!(m.noms(), restent, "rien d'autre que cet ami");
        let attendu: Vec<_> = tous.iter().flat_map(|s| [(Geste::EnPlace, format!("{nom}.{s}")), (Geste::Supprimer, format!("{nom}.{s}"))]).collect();
        assert_eq!(m.journal(), attendu, "écrasé puis supprimé, les moitiés avant l'état");
        assert_eq!(supprimer_tout(&m, &nom), Vec::<String>::new(), "recliquer ne fait pas d'erreur");
        assert!(m.journal().is_empty());

        // Un échec n'arrête pas la suite, et se dit.
        ami_complet(&m, &c);
        m.panne(Panne::toujours(Geste::EnPlace, ".e"));
        m.panne(Panne::toujours(Geste::Supprimer, ".r"));
        m.panne(Panne::toujours(Geste::Supprimer, ".0"));
        let phrases = supprimer_tout(&m, &nom);
        assert_eq!(phrases.len(), 3, "{phrases:?}");
        assert!(phrases[0].starts_with("Ta moitié : fichier supprimé sans avoir pu être écrasé ("), "{}", phrases[0]);
        assert!(phrases[1].starts_with("La moitié de {nom} : fichier resté sur le disque ("), "{}", phrases[1]);
        assert!(phrases[2].starts_with("L'état du masque : fichier resté sur le disque ("), "{}", phrases[2]);
        assert!(phrases[2].ends_with("). Relance ghost link et supprime encore ce masque."), "{}", phrases[2]);
        assert_eq!(m.noms().iter().filter(|n| n.starts_with(&nom)).collect::<Vec<_>>(), [&fichier("0"), &fichier("r")]);
        m.reparer();
        m.panne(Panne::toujours(Geste::Taille, ".r"));
        assert!(supprimer_tout(&m, &nom)[0].contains("sans avoir pu être écrasé"), "taille inconnue : supprimée quand même");
        assert!(!m.noms().contains(&fichier("r")));
    }

    #[test]
    fn p9_suppression_d_une_moitie_et_de_son_temporaire() {
        let (m, c) = (Memoire::default(), cles());
        ami_complet(&m, &c);
        m.poser(&fichier("e.tmp"), &[1; 10]);
        supprimer_moitie(&m, &c, &PAIR, Moitie::Emission).unwrap();
        assert_eq!(m.noms(), [fichier("0"), fichier("1"), fichier("r")]);
        supprimer_moitie(&m, &c, &PAIR, Moitie::Emission).expect("déjà partie");
        m.poser(&fichier("e"), &[1; 10]);
        m.poser(&fichier("e.tmp"), &[1; 10]);
        m.panne(Panne { code: 32, ..Panne::toujours(Geste::Supprimer, ".e") });
        m.panne(Panne { code: 112, ..Panne::toujours(Geste::EnPlace, ".e.tmp") });
        let e = supprimer_moitie(&m, &c, &PAIR, Moitie::Emission).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(32), "la première erreur");
        assert!(!m.noms().contains(&fichier("e.tmp")), "le temporaire part quand même");
        // La plus grosse moitié est écrasée jusqu'au bout : on la regarde en empêchant la suppression.
        let grosse = taille_fichier(MOITIES[2]) as usize;
        m.poser(&fichier("e"), &vec![0; grosse]);
        assert!(supprimer_moitie(&m, &c, &PAIR, Moitie::Emission).is_err());
        let reste = m.instantane().remove(&fichier("e")).unwrap();
        assert_eq!(reste.len(), grosse);
        assert!(reste.chunks(4_096).all(|b| b.iter().any(|o| *o != 0)), "des pages sont restées intactes");
    }

    /// Ce qu'un masque illisible révèle encore : les moitiés à ne plus jamais réimporter.
    #[test]
    fn p9_ids_encore_lisibles_d_un_masque_illisible() {
        let (m, c) = (Memoire::default(), cles());
        assert!(ids_lisibles(&m, &c, &PAIR).is_empty());
        ami_complet(&m, &c);
        m.oter(&fichier("e"));
        illisible(lire_etat(&m, &c, &PAIR));
        assert_eq!(ids_lisibles(&m, &c, &PAIR), [(ID, 0), (ID, 1)], "sans doublon");
        m.abimer(&fichier("0"), 20);
        assert_eq!(ids_lisibles(&m, &c, &PAIR), [(ID, 0), (ID, 1)], "une copie suffit");
        // Deux masques différents dans les deux copies : les deux sont inscrits.
        let ancienne = m.instantane()[&fichier("1")].clone();
        m.restaurer(BTreeMap::new());
        ecrire_etat(&m, &c, &PAIR, &mut Etat::nouveau_createur([8; 16], T, 1, 9)).unwrap();
        m.poser(&fichier("1"), &ancienne);
        assert_eq!(ids_lisibles(&m, &c, &PAIR), [([8; 16], 0), ([8; 16], 1), (ID, 0), (ID, 1)]);
        m.restaurer(BTreeMap::from([(fichier("0"), vec![1]), (fichier("e"), vec![1])]));
        assert!(ids_lisibles(&m, &c, &PAIR).is_empty());
    }

    // ---- Liste des masques déjà importés ----

    #[test]
    fn p9_importes_ajout_sans_doublon_et_format() {
        let (m, c) = (Memoire::default(), cles());
        assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l.is_empty()), "absente : vide");
        let (a, b) = (([1; 16], 0), ([1; 16], 1));
        assert_eq!(ajouter_importes(&m, &c, &[a, b, a]), Ok(None));
        assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l == [a, b]));
        assert_eq!(ajouter_importes(&m, &c, &[b, ([2; 16], 0)]), Ok(None));
        assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l == [a, b, ([2; 16], 0)]), "rien ne sort, rien en double");
        let boite = dpapi::deproteger(&m.instantane()["importes"], b"ghost-link/masque/v1").unwrap();
        let clair = c.etat.ouvrir(b"masque/v1/importes", &boite).unwrap();
        let attendu = [&[1u8, 0, 0, 0, 3][..], &[1; 16], &[0], &[1; 16], &[1], &[2; 16], &[0]].concat();
        assert_eq!(clair[..], attendu);
    }

    #[test]
    fn p9_importes_pleine_refuse_sans_rien_oublier() {
        let (m, c) = (Memoire::default(), cles());
        let entree = |i: usize| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            (id, (i % 2) as u8)
        };
        let toutes: Vec<_> = (0..IMPORTES_MAX).map(entree).collect();
        assert_eq!(ajouter_importes(&m, &c, &toutes), Ok(None));
        assert!(m.instantane()["importes"].len() as u64 <= IMPORTES_OCTETS_MAX, "se relit");
        let avant = m.instantane();
        assert_eq!(ajouter_importes(&m, &c, &[entree(IMPORTES_MAX)]), Err("liste pleine (4096 entrées)".into()));
        assert!(m.instantane() == avant);
        assert_eq!(ajouter_importes(&m, &c, &[entree(5)]), Ok(None), "déjà là : rien à ajouter");
        assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l == toutes));
    }

    /// Illisible : mise de côté, jamais écrasée. Inaccessible : rien n'est écrit, et on le dit.
    #[test]
    fn p9_importes_illisible_ou_inaccessible() {
        let (m, c) = (Memoire::default(), cles());
        ajouter_importes(&m, &c, &[([1; 16], 0)]).unwrap();
        let bon = m.instantane()["importes"].clone();
        let mut abime = bon.clone();
        *abime.last_mut().unwrap() ^= 1;
        // Un clair authentique mais faux : version, compte, octet de trop, sens impossible.
        let scelle = |ad: &[u8], clair: &[u8]| dpapi::proteger(&c.etat.sceller(ad, clair), b"ghost-link/masque/v1").unwrap();
        let un = |v: u8, n: u32, sens: u8, trop: &[u8]| scelle(b"masque/v1/importes", &[&[v][..], &n.to_be_bytes(), &[1; 16], &[sens], trop].concat());
        m.poser("importes", &un(1, 1, 0, &[]));
        assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l == [([1; 16], 0)]), "le témoin est bien formé");
        for (quoi, f) in [
            ("vide", vec![]),
            ("altérée", abime),
            ("trop grande", vec![0; IMPORTES_OCTETS_MAX as usize + 1]),
            ("version", un(2, 1, 0, &[])),
            ("compte trop grand", un(1, 2, 0, &[])),
            ("compte trop petit", un(1, 0, 0, &[])),
            ("compte absurde", un(1, u32::MAX, 0, &[])),
            ("octet en trop", un(1, 1, 0, &[0])),
            ("sens", un(1, 1, 2, &[])),
            ("tronquée", scelle(b"masque/v1/importes", &[1, 0, 0])),
            ("autre usage", scelle(b"masque/v1/etat", &[1, 0, 0, 0, 0])),
        ] {
            m.restaurer(BTreeMap::from([("importes".into(), f.clone())]));
            assert!(matches!(lire_importes(&m, &c), Importes::Illisible(_)), "{quoi}");
            let avis = ajouter_importes(&m, &c, &[([9; 16], 1)]).unwrap_or_else(|e| panic!("{quoi} : {e}"));
            assert!(avis.is_some_and(|a| a.contains("mise de côté")), "{quoi}");
            assert_eq!(m.instantane()["importes.illisible-1"], f, "{quoi} : gardée telle quelle");
            assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l == [([9; 16], 1)]), "{quoi}");
        }
        let vide = BTreeMap::from([("importes".to_owned(), vec![])]);
        m.restaurer(vide.clone());
        m.panne(Panne::toujours(Geste::DeCote, "importes"));
        assert!(ajouter_importes(&m, &c, &[([9; 16], 1)]).is_err(), "impossible à mettre de côté : pas touchée");
        assert_eq!(m.instantane(), vide);
        for geste in [Geste::Taille, Geste::Lire] {
            m.reparer();
            m.restaurer(BTreeMap::from([("importes".into(), bon.clone())]));
            m.panne(Panne::toujours(geste, "importes"));
            m.appels();
            assert!(matches!(lire_importes(&m, &c), Importes::Inaccessible(_)), "{geste:?}");
            assert_eq!(m.appels().iter().filter(|(g, _)| *g == geste).count(), 5, "{geste:?} : cinq essais");
            assert!(ajouter_importes(&m, &c, &[([9; 16], 1)]).is_err());
            assert_eq!(m.instantane()["importes"], bon, "rien n'est écrit");
        }
        m.reparer();
        m.restaurer(BTreeMap::new());
        m.panne(Panne::toujours(Geste::Ecrire, "importes"));
        assert!(ajouter_importes(&m, &c, &[([9; 16], 1)]).is_err());
    }

    /// Deux amis supprimés en même temps : aucune des deux inscriptions ne se perd.
    #[test]
    fn p9_importes_deux_ajouts_simultanes() {
        let (m, c) = (Memoire::default(), Arc::new(cles()));
        let autre = Arc::new(Mutex::new(None));
        let arret = {
            let (m, c, autre) = (m.clone(), c.clone(), autre.clone());
            Arc::new(move || {
                let (m, c) = (m.clone(), c.clone());
                *autre.lock().unwrap() = Some(std::thread::spawn(move || ajouter_importes(&m, &c, &[([2; 16], 1)])));
                std::thread::sleep(Duration::from_millis(100));
            })
        };
        m.avant(Geste::Ecrire, "importes", arret);
        ajouter_importes(&m, &c, &[([1; 16], 0)]).unwrap();
        let fil = autre.lock().unwrap().take().expect("le second ajout est parti pendant le premier");
        fil.join().unwrap().unwrap();
        assert!(matches!(lire_importes(&m, &c), Importes::Liste(l) if l == [([1; 16], 0), ([2; 16], 1)]));
    }

    // ---- Vrai disque ----

    struct Dossier(std::path::PathBuf);
    impl Dossier {
        fn neuf(nom: &str) -> Self {
            let mut n = [0u8; 8];
            alea::remplir(&mut n);
            Self(std::env::temp_dir().join(format!("gl-masque-{nom}-{}", u64::from_le_bytes(n))))
        }
    }
    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Le disque simulé se comporte comme le vrai : même suite de gestes, mêmes issues, mêmes fichiers.
    #[test]
    fn p9_disque_simule_conforme_au_vrai() {
        let d = Dossier::neuf("conforme");
        let (vrai, faux) = (Fichiers { dossier: d.0.clone() }, Memoire::default());
        let jouer = |s: &dyn Support| -> Vec<String> {
            let mut j = Vec::new();
            let mut note = |quoi: &str, r: io::Result<String>| j.push(format!("{quoi} : {:?}", r.map_err(|e| e.kind())));
            let oui = |r: io::Result<()>| r.map(|()| "fait".to_owned());
            let verrou = s.verrouiller().unwrap();
            note("second verrou", s.verrouiller().map(|_| "pris".to_owned()));
            drop(verrou);
            note("verrou rendu", s.verrouiller().map(|_| "pris".to_owned()));
            note("taille d'un absent", s.taille("a").map(|n| n.to_string()));
            note("lecture d'un absent", s.lire("a", 10).map(|o| format!("{o:?}")));
            note("plage d'un absent", s.lire_plage("a", 0, 1).map(|o| format!("{o:?}")));
            note("existence d'un absent", s.existe("a").map(|b| b.to_string()));
            note("retrait d'un absent", oui(s.supprimer("a")));
            note("écriture en place d'un absent", oui(s.ecrire_en_place("a", 0, b"x")));
            note("création", oui(s.creer_durable("a", b"0123456789")));
            note("création sur un existant", oui(s.creer_durable("a", b"autre")));
            note("contenu", s.lire("a", 100).map(|o| format!("{o:?}")));
            note("lecture bornée", s.lire("a", 4).map(|o| format!("{o:?}")));
            note("plage", s.lire_plage("a", 3, 4).map(|o| format!("{o:?}")));
            note("plage vide", s.lire_plage("a", 10, 0).map(|o| format!("{o:?}")));
            note("plage au-delà", s.lire_plage("a", 8, 4).map(|o| format!("{o:?}")));
            note("en place", oui(s.ecrire_en_place("a", 3, b"XYZ")));
            note("en place jusqu'à la fin", oui(s.ecrire_en_place("a", 7, b"UVW")));
            note("en place au-delà", oui(s.ecrire_en_place("a", 8, b"XYZ")));
            note("contenu", s.lire("a", 100).map(|o| format!("{o:?}")));
            note("remplacement", oui(s.ecrire_durable("a", b"neuf")));
            note("contenu", s.lire("a", 100).map(|o| format!("{o:?}")));
            note("écriture d'un absent", oui(s.ecrire_durable("b", b"b")));
            note("taille", s.taille("b").map(|n| n.to_string()));
            note("existence", s.existe("b").map(|b| b.to_string()));
            note("retrait", oui(s.supprimer("b")));
            note("existence après retrait", s.existe("b").map(|b| b.to_string()));
            note("mise de côté", oui(s.mettre_de_cote("a")));
            note("existence après mise de côté", s.existe("a").map(|b| b.to_string()));
            note("mise de côté d'un absent", oui(s.mettre_de_cote("a")));
            // Temporaire orphelin d'un arrêt brutal : repris par une écriture, jamais par une création.
            s.ecrire_durable("c.tmp", b"orphelin").unwrap();
            note("création avec un temporaire présent", oui(s.creer_durable("c", b"c")));
            note("le temporaire reste", s.lire("c.tmp", 100).map(|o| format!("{o:?}")));
            note("écriture avec un temporaire présent", oui(s.ecrire_durable("c", b"c")));
            note("le temporaire a servi", s.existe("c.tmp").map(|b| b.to_string()));
            j
        };
        let (a, b) = (jouer(&vrai), jouer(&faux));
        assert_eq!(a, b);
        assert!(a.len() > 30 && a[0].contains("WouldBlock"), "{a:?}");
        let mut sur_disque: Vec<_> = std::fs::read_dir(&d.0).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        sur_disque.sort();
        assert_eq!(sur_disque.len(), 3, "{sur_disque:?} : c, la copie mise de côté, verrou ; aucun temporaire oublié");
        assert!(sur_disque[0].starts_with("a.illisible-") && sur_disque[1] == "c" && sur_disque[2] == "verrou", "{sur_disque:?}");
    }

    /// Tout le parcours d'un ami sur de vrais fichiers, et un seul processus à la fois dans le dossier.
    #[test]
    fn p9_vrais_fichiers_et_verrou_exclusif() {
        let d = Dossier::neuf("vrai");
        let s = Fichiers { dossier: d.0.join("ghost-link").join("masques") };
        let c = cles();
        // Un dossier neuf hérite l'attribut de son parent, et le dossier temporaire peut l'avoir : retiré d'abord.
        #[cfg(windows)]
        let attributs = || std::os::windows::fs::MetadataExt::file_attributes(&std::fs::metadata(&s.dossier).unwrap()) & 0x2000;
        #[cfg(windows)]
        {
            std::fs::create_dir_all(&s.dossier).unwrap();
            // SAFETY : chaîne UTF-16 terminée par zéro, vivante pendant l'appel.
            unsafe { windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(large(&s.dossier).as_ptr(), 0x10) };
            assert_eq!(attributs(), 0, "jeu d'essai");
        }
        let verrou = s.verrouiller().unwrap();
        #[cfg(windows)]
        assert_ne!(attributs(), 0, "dossier non indexé par la recherche Windows");
        assert_eq!(s.verrouiller().err().expect("déjà tenu").to_string(), "une autre fenêtre de ghost link utilise tes masques");
        drop(verrou);
        let _verrou = s.verrouiller().expect("rendu avec celui qui le tenait");
        let clair = moitie(T);
        ecrire_moitie(&s, &c, &PAIR, Moitie::Emission, &ID, 0, &clair).unwrap();
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        e.export_fini();
        for _ in 0..3 {
            ecrire_etat(&s, &c, &PAIR, &mut e).unwrap();
        }
        assert_eq!(lu(lire_etat(&s, &c, &PAIR)), (e.clone(), false, false));
        let b = BLOC as usize;
        assert_eq!(lire_morceau(&s, &c, &PAIR, Moitie::Emission, &ID, 0, T, BLOC - 5, 10).unwrap()[..], clair[b - 5..b + 5]);
        effacer_bloc(&s, &fichier("e"), 0).unwrap();
        assert!(lire_morceau(&s, &c, &PAIR, Moitie::Emission, &ID, 0, T, 0, 10).is_err());
        assert!(lire_morceau(&s, &c, &PAIR, Moitie::Emission, &ID, 0, T, BLOC, 10).is_ok());
        ajouter_importes(&s, &c, &[(ID, 0)]).unwrap();
        assert!(matches!(lire_importes(&s, &c), Importes::Liste(l) if l == [(ID, 0)]));
        // Aucun octet de masque, aucun identifiant en clair sur le disque.
        for f in std::fs::read_dir(&s.dossier).unwrap().map(|f| f.unwrap().path()) {
            if f.file_name().is_some_and(|n| n != "verrou") {
                let o = std::fs::read(&f).unwrap();
                assert!(!o.windows(64).any(|w| w == &clair[200_000..200_064]), "{} porte du masque en clair", f.display());
                assert!(!o.windows(16).any(|w| w == ID) && !o.windows(32).any(|w| w == PAIR), "{} porte une identité", f.display());
            }
        }
        // Un dossier à la place d'un fichier : une erreur, jamais « absent ».
        std::fs::create_dir(s.dossier.join("d")).unwrap();
        assert_eq!(s.taille("d").unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(supprimer_tout(&s, &c.nom(&PAIR)), Vec::<String>::new());
        assert!(matches!(lire_etat(&s, &c, &PAIR), Lecture::Absent));
        // Dossier impossible à créer : c'est dit.
        std::fs::write(d.0.join("fichier"), b"x").unwrap();
        let e = Fichiers { dossier: d.0.join("fichier").join("masques") }.verrouiller().err().expect("pas un dossier");
        assert!(e.to_string().starts_with("dossier des masques impossible à créer : "), "{e}");
    }

    /// Disque plein au milieu du temporaire : une erreur, jamais un fichier tronqué installé.
    #[test]
    fn p9_temporaire_rate_ne_laisse_rien() {
        use std::io::Write;
        let d = Dossier::neuf("plein");
        let s = Fichiers { dossier: d.0.clone() };
        let _v = s.verrouiller().unwrap();
        for reprendre in [true, false] {
            let r = s.temporaire("x", reprendre, |f| {
                f.write_all(b"moit")?;
                Err(io::Error::from_raw_os_error(112))
            });
            assert_eq!(r.unwrap_err().raw_os_error(), Some(112));
            assert!(!s.existe("x.tmp").unwrap(), "le bout de fichier est retiré");
        }
    }

    /// Un fichier ouvert par un autre programme ne fait perdre ni l'ancien contenu ni un temporaire.
    #[cfg(windows)]
    #[test]
    fn p9_remplacement_refuse_par_windows_garde_l_ancien() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = Dossier::neuf("occupe");
        let s = Fichiers { dossier: d.0.clone() };
        let _v = s.verrouiller().unwrap();
        s.creer_durable("x", b"ancien").unwrap();
        let tenu = std::fs::OpenOptions::new().read(true).share_mode(1).open(d.0.join("x")).unwrap(); // lecture partagée, pas la suppression
        assert!(s.ecrire_durable("x", b"neuf").is_err());
        assert!(!s.existe("x.tmp").unwrap(), "temporaire retiré");
        drop(tenu);
        assert_eq!(s.lire("x", 100).unwrap(), b"ancien");
        s.ecrire_durable("x", b"neuf").unwrap();
        assert_eq!(s.lire("x", 100).unwrap(), b"neuf");
    }
}
