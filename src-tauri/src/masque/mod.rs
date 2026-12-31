//! Couche 5 : masque jetable (optionnel, coupé par défaut) pour le TEXTE du chat à deux, entre amis
//! appairés en personne. Tout tient sur un fichier d'octets tirés au hasard, échangé sur une clé
//! USB : chaque octet ne sert qu'une fois, dans un seul sens, puis il est effacé.
//!
//! Ce fichier est le gestionnaire : qui peut envoyer, recevoir, et ce que les deux applis se disent.
//! Trois principes le guident. Rien ne se perd en silence : tout texte refusé est dit à son
//! expéditeur, tout changement de l'état de mon masque est dit à l'ami. Tout se répare seul : sans
//! attaquant, deux amis qui ont le bon masque arrivent à « envoi permis » sans se reconnecter. Un
//! recul prouvé tue la moitié : une moitié d'envoi dont l'état a reculé n'émet plus rien.
//!
//! Les trames 14 (défi) et 15 (statut) ne sont pas scellées : un attaquant qui a cassé le tunnel peut
//! en forger. Aucune d'elles ne fait donc jamais reculer une position, brûler une moitié, ni accepter
//! un texte.
//!
//! Verrous : `envoi` (tokio, l'ordre des messages de l'utilisateur) puis `dedans` (std, LE verrou de
//! l'ami). Tout ce qui touche à l'état se fait sous `dedans`, dans un `spawn_blocking`, sans aucun
//! `.await` : écrire l'état coûte jusqu'à plusieurs centaines de millisecondes.

// `forbid` vaudrait aussi pour les sous-modules : ceux qui ont droit à l'`unsafe` sont autorisés un par un.
// Liste et raisons : `garde_unsafe`.
#![deny(unsafe_code)]

pub(crate) mod format;
pub(crate) mod regles;
#[allow(unsafe_code)]
pub(crate) mod stockage;
#[allow(unsafe_code)]
pub(crate) mod tirage;
#[allow(unsafe_code)]
pub(crate) mod transfert;

use crate::crypto::coffre::ParamsArgon;
use crate::crypto::{alea, Secret};
use crate::tunnel::etat::Signaler;
use crate::tunnel::lien::Lien;
use format::{
    chiffrer, clair_annonce, clair_texte, dechiffrer, lire_clair, lire_defi, lire_statut, lire_trame, longueur_texte, trame_defi,
    trame_statut, Clair, Refus, TrameMasque, ANNONCE, CLE, KIND_MASQUE, KIND_MASQUE_DEFI, KIND_MASQUE_STATUT, L_ETAT, R_ANNONCES_EPUISEES,
    R_AUTRE_MASQUE, R_CHAT_REFUSE, R_ETAT_NON_ECRIT, R_INCOMPLET, R_INUTILISABLE, R_RESTAURE, R_SANS_MASQUE, R_TEXTE_REFUSE, SCEAU,
};
use regles::{Etat, IssueAnnonce, Zone, EMISSION, EXPORT, RECEPTION};
use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use stockage::{Cles, Importes, Lecture, Moitie, Support};
use tirage::{Materiel, Qualite};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// Sceaux faux par lien : le 3e ferme le lien.
const ECHECS_MAX: u32 = 3;
/// Textes refusés par lien : le 65e ferme le lien.
const REFUS_MAX: u32 = 64;
/// Trames 15 gardées par lien : une de plus ferme le lien.
const REDIRE_MAX: usize = 64;
/// Derniers textes déposés retenus par lien, pour reconnaître un statut 8.
const ENVOYES_MAX: usize = 64;
/// Positions d'annonce prises par échange.
const ANNONCES_MAX: u32 = 4;
/// Défis de l'ami déjà répondus par ce processus ; le plus ancien sort.
const REPONDUS_MAX: usize = 1_024;
/// Capacité du seau d'annonces, par ami, tous liens confondus ; plein au départ.
const JETONS: u32 = 3;
/// Un jeton rendu à chaque période.
const JETON: Duration = Duration::from_secs(30);
/// Report quand une trame est gardée devant, ou que le seau est vide.
const PATIENCE: Duration = Duration::from_secs(1);
/// Report après un échec d'écriture ou un dépôt refusé.
const REPRISE: Duration = Duration::from_secs(5);
/// Période de la tâche de reprise (lancée par `net.rs`).
pub(crate) const TIC: Duration = Duration::from_secs(1);
/// Relecture d'un état inaccessible par la tâche de reprise, au plus.
const RELECTURE: Duration = Duration::from_secs(10);
/// Lignes de Journal par lien, avant une ligne de fin.
const JOURNAL_MAX: u32 = 32;

/// Paramètres d'Argon2id du fichier de transfert. Les tests prennent les plus légers que la lecture
/// admet : le format les porte, l'import les relit tels quels.
#[cfg(not(test))]
const PARAMS_TRANSFERT: ParamsArgon = ParamsArgon::TRANSFERT;
#[cfg(test)]
const PARAMS_TRANSFERT: ParamsArgon = ParamsArgon { m_kio: 8_192, t: 1, p: 1 };

const EN_COURS: &str = "une création ou un import est déjà en cours pour cet ami";
const PAS_OUVERTS: &str = "tes masques ne sont pas encore ouverts";
const FIN_DU_JOURNAL: &str = "les suivantes ne sont plus notées";
const DEJA_IMPORTE: &str = "ce masque a déjà été importé ou supprimé : demandez-en un nouveau";
const DETRUIS_LA_CLE: &str = "Le fichier de transfert de {nom} ne doit plus jamais être importé : détruis la clé USB qui le porte.";

fn texte_inutilisable(raison: &str) -> String {
    format!("Masque inutilisable : {raison}. Supprime-le puis refaites-en un ensemble.")
}

fn texte_momentane(raison: &str) -> String {
    format!("Masque momentanément illisible ({raison}) : ferme ghost link et relance-le. Ne le supprime pas.")
}

// ---- Contrat ----

/// Pourquoi un texte ne part pas. `Display` est reçu tel quel par l'interface, qui aiguille sur le préfixe.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum ErreurMasque {
    Attente,
    Epuise,
    Brule,
    /// Octets qui restent.
    TropLong(u64),
    Inutilisable(String),
    AbsentChezLAmi(u8),
    Ecriture(String),
    Envoi(String),
    CoffreFerme,
    Autre(String),
}

impl std::fmt::Display for ErreurMasque {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Attente => f.write_str("MASQUE_ATTENTE:"),
            Self::Epuise => f.write_str("MASQUE_EPUISE:"),
            Self::Brule => f.write_str("MASQUE_BRULE:"),
            Self::TropLong(octets) => write!(f, "MASQUE_TROP_LONG:{}", octets / 1024),
            Self::Inutilisable(raison) => write!(f, "MASQUE_INUTILISABLE:{raison}"),
            Self::AbsentChezLAmi(r) => write!(f, "MASQUE_ABSENT_CHEZ_L_AMI:{r}"),
            Self::Ecriture(raison) => write!(f, "MASQUE_ECRITURE:{raison}"),
            Self::CoffreFerme => f.write_str("MASQUE_COFFRE: ouvre ton coffre : c'est lui qui garde la clé de tes masques."),
            Self::Envoi(m) | Self::Autre(m) => f.write_str(m),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum CauseCoupure {
    SceauxFaux,
    TextesRefuses,
    StatutsEnAttente,
}

/// Ce que l'interface doit apprendre ; signalé une fois le verrou rendu, dans l'ordre.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Avis {
    Attente { rang: u64 },
    Pret { rang: u64, reste: u64, messages: u64 },
    Absent { raison: u8 },
    Inutilisable { raison: String },
    Restauration,
    AmiRestaure,
    NonRecus { n: u64 },
    Manquants { n: u64 },
    ManquantArrive,
    RefusMasque { motif: Refus },
    RefusChat,
    RefusAnonyme,
    RefuseParLAmi,
    TexteRefuse { numero: u64 },
    ResteBas { reste: u64, messages: u64 },
    EtatBas { annonces: u64 },
    ZoneReemployee,
    EtatNonEcrit { raison: String },
    AnnonceNonEcrite { raison: String },
    ExportInterrompu,
    Coupure { cause: CauseCoupure },
    Texte { texte: String, numero: u64, envoye_le: u64, manquants: u64, marque_ecrite: bool },
    Journal(String),
}

/// La file d'un lien, vue du masque : dépose une trame, synchrone, sans jamais bloquer.
pub(crate) trait FileSortie: Send + Sync {
    fn deposer(&self, trame: &[u8], conversation: bool) -> Result<oneshot::Receiver<()>, &'static str>;
    /// Ferme le lien avec le motif `tunnel:masque`.
    fn fermer(&self);
}

impl FileSortie for Lien {
    fn deposer(&self, trame: &[u8], conversation: bool) -> Result<oneshot::Receiver<()>, &'static str> {
        self.deposer_trame(trame, conversation)
    }

    fn fermer(&self) {
        self.close(0u32.into(), b"tunnel:masque");
    }
}

/// Création réussie : le code affiché (une seule fois), le nom du fichier sur la clé, la source.
pub(crate) struct Cree {
    pub(crate) code: Zeroizing<String>,
    pub(crate) fichier: String,
    pub(crate) qualite: Qualite,
}

#[cfg_attr(test, derive(Debug))]
pub(crate) struct Importe {
    pub(crate) effacement: Effacement,
    pub(crate) avis: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Effacement {
    Fait,
    NonDemande,
    Impossible(String),
}

/// Ce que montre la modale. `tpm` est posé par la commande, pas ici.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct EtatUi {
    pub(crate) statut: &'static str,
    pub(crate) raison: Option<String>,
    pub(crate) exiger: bool,
    pub(crate) reste_envoi: u64,
    pub(crate) messages: u64,
    pub(crate) annonces: u64,
    pub(crate) qualite: u8,
    pub(crate) role: Option<&'static str>,
    pub(crate) tpm: Option<bool>,
}

#[cfg_attr(test, derive(Debug))]
pub(crate) enum IssueEnvoi {
    SousMasque {
        numero: u64,
        /// Se résout quand la trame est remise à QUIC.
        depart: oneshot::Receiver<()>,
    },
    SansMasque,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum SortChat {
    Afficher { tunnel_seul: bool },
    Refuser,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Protection {
    Masque,
    Tunnel,
}

// ---- État ----

pub struct Masques {
    /// Ne sert qu'à cloner l'`Arc` d'un ami ; jamais pris en tenant `dedans`.
    pairs: StdMutex<HashMap<[u8; 32], Arc<PairMasque>>>,
    /// Posée une fois, à l'ouverture du coffre ; jamais remplacée.
    racine: OnceLock<Racine>,
    disque: Box<dyn Support>,
    horloge: Box<dyn Fn() -> Instant + Send + Sync>,
    /// Millisecondes Unix.
    mur: Box<dyn Fn() -> u64 + Send + Sync>,
    /// Numéro des avis « attente » et « pret » : l'interface ignore un avis plus ancien que le dernier appliqué.
    rang: AtomicU64,
    /// Tâches de fond (écrasement après brûlure). Elles tiennent le gestionnaire jusqu'à leur fin ; les
    /// garder permet de les attendre. Les finies sont retirées à chaque ajout.
    taches: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

struct Racine {
    cles: Cles,
    moi: [u8; 32],
    /// `Err` : verrou refusé ou dossier non créé ; les amis qui ont un fichier deviennent « inaccessibles ».
    verrou: Result<Box<dyn Any + Send + Sync>, String>,
}

pub(crate) struct PairMasque {
    /// Ordre des messages de l'utilisateur (équitable).
    envoi: tokio::sync::Mutex<()>,
    /// LE verrou de l'ami.
    dedans: StdMutex<Dedans>,
    /// Avis que personne n'a pu recevoir (appelant abandonné, tâche de fond) : rendus par l'opération
    /// suivante sur cet ami, que son appelant signale. Petit verrou à part, tenu le temps d'un ajout ou
    /// d'un retrait, jamais en attendant `dedans` : on peut le prendre depuis un fil tokio.
    differes: StdMutex<Vec<Avis>>,
}

impl PairMasque {
    fn verrou(&self) -> MutexGuard<'_, Dedans> {
        self.dedans.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn differer(&self, avis: Vec<Avis>) {
        if avis.is_empty() {
            return;
        }
        let mut d = self.differes.lock().unwrap_or_else(|e| e.into_inner());
        d.extend(avis);
        let trop = d.len().saturating_sub(DIFFERES_MAX);
        d.drain(..trop);
    }

    fn reprendre_differes(&self) -> Vec<Avis> {
        std::mem::take(&mut *self.differes.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

struct Dedans {
    charge: EtatCharge,
    /// Création ou import en cours : un second appel est refusé, la suppression aussi.
    en_cours: bool,
    /// Annonces de CE processus vers cet ami, tous liens confondus.
    seau: Seau,
    repondus: DefisRepondus,
    /// Clé : identifiant stable du lien.
    sessions: HashMap<usize, Session>,
}

/// Avis différés gardés au plus, par ami : au-delà, les plus anciens sortent.
const DIFFERES_MAX: usize = 64;

enum EtatCharge {
    /// Pas encore lu ; coffre pas encore ouvert : vaut « inaccessible ».
    NonLu,
    Absent,
    Inaccessible { raison: String, lu_le: Instant },
    Illisible(String),
    Lu(Etat),
    /// Vaut « absent » pour la session ; le disque est relu à la création et à l'import.
    Supprime,
}

struct Seau {
    jetons: u32,
    /// `None` jusqu'au premier passage : le seau part plein, et l'heure n'est lue que sous le verrou de l'ami,
    /// par l'opération qui le consulte.
    depuis: Option<Instant>,
}

impl Seau {
    /// Rend d'abord les jetons mûrs, puis dit s'il en reste un.
    fn disponible(&mut self, maintenant: Instant) -> bool {
        let mut depuis = self.depuis.unwrap_or(maintenant);
        while self.jetons < JETONS && maintenant.saturating_duration_since(depuis) >= JETON {
            self.jetons += 1;
            depuis += JETON;
        }
        if self.jetons >= JETONS {
            depuis = maintenant;
        }
        self.depuis = Some(depuis);
        self.jetons > 0
    }
}

#[derive(Default)]
struct DefisRepondus {
    ordre: VecDeque<[u8; 16]>,
    connus: HashSet<[u8; 16]>,
}

impl DefisRepondus {
    fn inscrire(&mut self, defi: [u8; 16]) {
        if self.connus.insert(defi) {
            self.ordre.push_back(defi);
            if self.ordre.len() > REPONDUS_MAX {
                if let Some(ancien) = self.ordre.pop_front() {
                    self.connus.remove(&ancien);
                }
            }
        }
    }
}

/// Vit aussi longtemps que le LIEN.
struct Session {
    file: Arc<dyn FileSortie>,
    /// Dernier défi reçu de l'ami, quel que soit mon état : de quoi lui dire tout changement.
    recu: Option<[u8; 16]>,
    /// Trames 15 refusées par la file, dans l'ordre.
    a_redire: VecDeque<[u8; format::L_STATUT]>,
    /// (position, début du sceau, numéro) des derniers textes déposés.
    envoyes: VecDeque<(u64, [u8; 8], u64)>,
    sceaux_faux: u32,
    refus: u32,
    avis: AvisUneFois,
    /// `None` tant que mon masque n'est pas complet.
    echange: Option<Echange>,
}

#[derive(Default)]
struct AvisUneFois {
    dits: HashSet<&'static str>,
    permission: Option<bool>,
    journal: u32,
}

impl AvisUneFois {
    fn premiere(&mut self, nom: &'static str) -> bool {
        self.dits.insert(nom)
    }
}

/// Vit aussi longtemps que CE masque sur ce lien.
struct Echange {
    id_masque: [u8; 16],
    /// `Some` = déposé.
    mon_defi: Option<[u8; 16]>,
    /// Mon défi a reçu un statut 1, 2, 3 ou 5 : l'ami n'y répondra plus.
    refuse: bool,
    /// Une annonce de l'ami a été appliquée pour `mon_defi`.
    prete: bool,
    /// Position minimale d'un texte de l'ami ; survit à un défi neuf.
    plancher_texte: Option<u64>,
    /// Plus haut `num_envoi` de l'ami déjà annoncé comme manquant.
    signales: u64,
    /// Dernier statut connu de l'ami, pour l'affichage.
    ami: Option<u8>,
    /// Le plus récent seulement.
    defi_ami: Option<([u8; 16], Reponse)>,
    /// Défi de l'ami dont mon annonce est DÉPOSÉE.
    repondu: Option<[u8; 16]>,
    /// Positions d'annonce prises dans cet échange.
    annonces: u32,
}

#[derive(Clone)]
enum Reponse {
    EnAttente { pas_avant: Instant, panne: Option<String> },
    Deposee,
    Abandonnee,
}

impl Echange {
    fn neuf(id: [u8; 16]) -> Self {
        Self {
            id_masque: id,
            mon_defi: None,
            refuse: false,
            prete: false,
            plancher_texte: None,
            signales: 0,
            ami: None,
            defi_ami: None,
            repondu: None,
            annonces: 0,
        }
    }

    /// Mon annonce pour le DERNIER défi de l'ami est partie, et la sienne pour le mien est appliquée.
    /// Rien d'autre ne permet d'envoyer.
    fn envoi_permis(&self) -> bool {
        self.prete && self.repondu.is_some() && self.repondu == self.defi_ami.as_ref().map(|(d, _)| *d)
    }
}

/// Ce que reçoivent les fonctions internes, verrou tenu. Les deux horloges sont lues une fois.
struct Ctx<'a> {
    racine: Option<&'a Racine>,
    disque: &'a dyn Support,
    pair: [u8; 32],
    maintenant: Instant,
    maintenant_ms: u64,
    rang: &'a AtomicU64,
    avis: Vec<Avis>,
}

impl<'a> Ctx<'a> {
    fn rang(&self) -> u64 {
        self.rang.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Durée de vie de la racine, pas du contexte : les clés restent en main pendant qu'on écrit les avis.
    fn cles(&self) -> Option<&'a Cles> {
        self.racine.map(|r| &r.cles)
    }

    fn journal(&mut self, texte: impl Into<String>) {
        self.avis.push(Avis::Journal(texte.into()));
    }
}

/// Quand relire un état inaccessible : jamais, par la tâche de reprise (au plus toutes les 10 s), ou à
/// chaque envoi.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Relire {
    Non,
    ParTic,
    Envoi,
}

/// Retire la session de la table à sa destruction, quel que soit le chemin.
pub(crate) struct GardeSession {
    pair: Arc<PairMasque>,
    id_lien: usize,
    /// Tenue jusqu'au retrait compris : le numéro d'un lien que plus personne ne tient peut resservir, et un retrait
    /// en retard emporterait la session d'un autre lien.
    file: Arc<dyn FileSortie>,
    /// Posé à la destruction, relu par l'ouverture sous le verrou de l'ami : un appelant interrompu avant qu'elle
    /// ait son tour a déjà fait passer le retrait, et plus personne ne retirerait la session.
    partie: Arc<AtomicBool>,
}

impl Drop for GardeSession {
    fn drop(&mut self) {
        // Posé avant de lancer le retrait : une ouverture qui ne le voit pas tient déjà le verrou, le retrait passera
        // après elle.
        self.partie.store(true, Ordering::SeqCst);
        let (pair, id, file) = (self.pair.clone(), self.id_lien, self.file.clone());
        let retirer = move || {
            let mut d = pair.verrou();
            d.sessions.remove(&id);
            // Lâchée en dernier : à partir d'ici, le numéro du lien peut resservir.
            drop(file);
        };
        // Jamais de verrou std pris sur un fil tokio : écrire l'état peut le tenir longtemps.
        match tokio::runtime::Handle::try_current() {
            Ok(h) => drop(h.spawn_blocking(retirer)),
            Err(_) => retirer(),
        }
    }
}

/// Une section critique a paniqué : rien n'a été rendu.
#[derive(Debug)]
struct Interrompue;

/// Le résultat d'une opération, déposé par la section critique. Ce petit verrou n'est jamais pris avant
/// `dedans` : la section critique le prend en tenant `dedans`, l'appelant le prend seul.
struct Remise<T> {
    /// L'appelant est parti, ou a déjà pris le résultat : la section critique garde ses avis pour la suite.
    abandonnee: bool,
    resultat: Option<(T, Vec<Avis>)>,
}

/// Côté appelant d'une opération. Détruite sans avoir pris le résultat (tâche abandonnée pendant l'attente),
/// elle renvoie les avis déjà déposés vers l'ami, pour l'opération suivante ; si la section critique n'a pas
/// encore fini, elle les y mettra elle-même. Un garde `Drop`, parce qu'un abandon ne passe pas par la suite
/// du code.
struct GardeRemise<T: Send + 'static> {
    remise: Arc<StdMutex<Remise<T>>>,
    pair: Arc<PairMasque>,
}

impl<T: Send + 'static> GardeRemise<T> {
    fn prendre(&self) -> Option<(T, Vec<Avis>)> {
        self.remise.lock().unwrap_or_else(|e| e.into_inner()).resultat.take()
    }
}

impl<T: Send + 'static> Drop for GardeRemise<T> {
    fn drop(&mut self) {
        let reste = {
            let mut rm = self.remise.lock().unwrap_or_else(|e| e.into_inner());
            rm.abandonnee = true;
            rm.resultat.take()
        };
        if let Some((_, avis)) = reste {
            self.pair.differer(avis);
        }
    }
}

/// Rend `en_cours` quand la création ou l'import se termine, panique comprise. Prend `dedans` : ne
/// doit jamais être détruite pendant que `dedans` est tenu.
struct GardeEnCours(Arc<PairMasque>);

impl Drop for GardeEnCours {
    fn drop(&mut self) {
        self.0.verrou().en_cours = false;
    }
}

/// Ce qu'était `charge` au départ d'une création ou d'un import : rien ne s'installe sur un autre état.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Depart {
    Rien,
    Lu([u8; 16]),
}

// ---- Masques : les opérations ----

impl Masques {
    /// Ne lit rien, ne crée rien, ne verrouille rien : tout commence à l'activation.
    pub fn new(dossier: PathBuf) -> Masques {
        Self::construire(
            Box::new(stockage::Fichiers { dossier }),
            Box::new(Instant::now),
            Box::new(|| ms_unix(std::time::SystemTime::now())),
        )
    }

    fn construire(disque: Box<dyn Support>, horloge: Box<dyn Fn() -> Instant + Send + Sync>, mur: Box<dyn Fn() -> u64 + Send + Sync>) -> Masques {
        Masques { pairs: StdMutex::new(HashMap::new()), racine: OnceLock::new(), disque, horloge, mur, rang: AtomicU64::new(0), taches: StdMutex::new(Vec::new()) }
    }

    #[cfg(test)]
    pub(crate) fn en_memoire(
        disque: stockage::tests::Memoire,
        horloge: Box<dyn Fn() -> Instant + Send + Sync>,
        mur: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Masques> {
        Arc::new(Self::construire(Box::new(disque), horloge, mur))
    }

    /// Attend la fin réelle des tâches de fond lancées jusqu'ici.
    #[cfg(test)]
    pub(crate) async fn finir_taches(&self) {
        let taches = std::mem::take(&mut *self.taches.lock().unwrap_or_else(|e| e.into_inner()));
        for t in taches {
            if let Err(e) = t.await {
                if e.is_panic() {
                    std::panic::resume_unwind(e.into_panic());
                }
            }
        }
    }

    /// Avant l'activation, tout est refusé : un masque existe peut-être, on ne le sait pas encore.
    pub(crate) fn actif(&self) -> Result<(), String> {
        self.racine.get().map(|_| ()).ok_or_else(|| ErreurMasque::CoffreFerme.to_string())
    }

    /// L'ami, créé au premier usage. Le verrou de la table n'est tenu que le temps de cloner l'`Arc`.
    fn pair(&self, pair: &[u8; 32]) -> Arc<PairMasque> {
        let mut pairs = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        pairs
            .entry(*pair)
            .or_insert_with(|| {
                Arc::new(PairMasque {
                    envoi: tokio::sync::Mutex::new(()),
                    dedans: StdMutex::new(Dedans {
                        charge: EtatCharge::NonLu,
                        en_cours: false,
                        seau: Seau { jetons: JETONS, depuis: None },
                        repondus: DefisRepondus::default(),
                        sessions: HashMap::new(),
                    }),
                    differes: StdMutex::new(Vec::new()),
                })
            })
            .clone()
    }

    /// À appeler verrou de l'ami PRIS : les horloges se lisent une fois, sous le verrou.
    fn ctx(&self, pair: [u8; 32]) -> Ctx<'_> {
        Ctx {
            racine: self.racine.get(),
            disque: &*self.disque,
            pair,
            maintenant: (self.horloge)(),
            maintenant_ms: (self.mur)(),
            rang: &self.rang,
            avis: Vec::new(),
        }
    }

    /// Une opération : verrou pris, état chargé, échange remis d'aplomb, corps, conclusion, verrou rendu.
    /// Les avis sont rendus à l'appelant, qui les signale une fois le verrou relâché.
    async fn operation<T: Send + 'static>(
        self: &Arc<Self>,
        pair: [u8; 32],
        relire: Relire,
        id_lien: Option<usize>,
        corps: impl FnOnce(&mut Dedans, &mut Ctx<'_>) -> T + Send + 'static,
    ) -> Result<(T, Vec<Avis>), Interrompue> {
        let (m, p) = (self.clone(), self.pair(&pair));
        let remise = Arc::new(StdMutex::new(Remise { abandonnee: false, resultat: None }));
        let garde = GardeRemise { remise: remise.clone(), pair: p.clone() };
        let (fait, attente) = oneshot::channel::<()>();
        // La section critique va au bout même si l'appelant est abandonné en route (lien fermé) : ce qu'elle
        // a écrit est écrit. Ses avis, que personne n'attend plus, sont alors gardés pour la suite.
        drop(tokio::task::spawn_blocking(move || {
            let mut d = p.verrou();
            let mut c = m.ctx(pair);
            c.avis.extend(p.reprendre_differes());
            d.charger(&mut c, relire);
            if let Some(id) = id_lien {
                d.filet(id);
            }
            let r = corps(&mut d, &mut c);
            if let Some(id) = id_lien {
                d.conclure(&mut c, id);
            }
            let avis = c.avis;
            // Le gestionnaire est rendu AVANT que l'appelant reprenne la main : qui le lâche ensuite est
            // sûr d'en être le dernier détenteur (et de rendre le verrou du dossier).
            drop(m);
            let mut rm = remise.lock().unwrap_or_else(|e| e.into_inner());
            if rm.abandonnee {
                p.differer(avis);
            } else {
                rm.resultat = Some((r, avis));
            }
            drop(rm);
            let _ = fait.send(()); // l'appelant est peut-être parti : sa garde a déjà tout repris
        }));
        // Erreur : la section critique a paniqué ; rien n'a été déposé.
        attente.await.map_err(|_| Interrompue)?;
        garde.prendre().ok_or(Interrompue)
    }

    /// Juste après l'ouverture ou la création du coffre. Un appel simultané attend le premier.
    pub(crate) async fn activer(self: &Arc<Self>, cle_masques: Secret<32>, moi: [u8; 32]) -> (Result<(), String>, Vec<([u8; 32], Vec<Avis>)>) {
        let m = self.clone();
        let pose = tokio::task::spawn_blocking(move || {
            let mut ici = false;
            let r = m.racine.get_or_init(|| {
                ici = true;
                Racine { cles: Cles::depuis(&cle_masques), moi, verrou: m.disque.verrouiller().map_err(|e| e.to_string()) }
            });
            // Les amis déjà en session étaient refusés faute de masques ouverts : eux seuls sont lus
            // maintenant. Un ami seulement consulté sera lu à sa prochaine opération, pas avant. Une session
            // ouverte après ce relevé voit déjà la racine posée et lit l'état elle-même.
            let mut en_session = Vec::new();
            if ici {
                let tous: Vec<([u8; 32], Arc<PairMasque>)> = m.pairs.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, p)| (*k, p.clone())).collect();
                for (pair, p) in tous {
                    let a_une_session = !p.verrou().sessions.is_empty();
                    if a_une_session {
                        en_session.push(pair);
                    }
                }
            }
            (ici, r.moi == moi, r.verrou.as_ref().err().cloned(), en_session)
        })
        .await;
        let (ici, meme, refus, pairs) = match pose {
            Ok(p) => p,
            Err(_) => return (Err("activation des masques interrompue".into()), Vec::new()),
        };
        if !meme {
            return (Err("identité changée : redémarre ghost link".into()), Vec::new());
        }
        if !ici {
            // Déjà faite pour ce même `moi` (double clic, appel simultané) : rien n'est touché. Un refus du
            // verrou a déjà été rendu au premier appel, et chaque ami concerné reste « inaccessible ».
            return (Ok(()), Vec::new());
        }
        let resultat = refus.map_or(Ok(()), Err);
        let mut avis = Vec::new();
        for pair in pairs {
            let a = match self.operation(pair, Relire::Non, None, |_, _| ()).await {
                Ok(((), a)) => a,
                Err(_) => vec![Avis::Journal("lecture du masque interrompue".into())],
            };
            avis.push((pair, a));
        }
        (resultat, avis)
    }

    pub(crate) async fn etat_ui(self: &Arc<Self>, pair: [u8; 32]) -> (EtatUi, Vec<Avis>) {
        match self.operation(pair, Relire::Non, None, |d, _| d.etat_ui()).await {
            Ok(r) => r,
            Err(_) => (EtatUi::inaccessible("lecture de l'état interrompue".into()), vec![Avis::Journal("lecture de l'état interrompue".into())]),
        }
    }

    /// « Exiger » est un choix local : l'ami n'en sait rien.
    pub(crate) async fn regler_exiger(self: &Arc<Self>, pair: [u8; 32], actif: bool) -> (Result<(), String>, Vec<Avis>) {
        let r = self.operation(pair, Relire::Non, None, move |d, c| d.regler_exiger(c, actif)).await;
        r.unwrap_or_else(|_| (Err("opération interrompue".into()), Vec::new()))
    }

    /// `Ok` : phrases à montrer (échecs partiels, avis), vide si tout est effacé.
    pub(crate) async fn supprimer(self: &Arc<Self>, pair: [u8; 32]) -> (Result<Vec<String>, String>, Vec<Avis>) {
        let r = self.operation(pair, Relire::Non, None, |d, c| d.supprimer(c)).await;
        r.unwrap_or_else(|_| (Err("opération interrompue".into()), Vec::new()))
    }

    /// Une session pour TOUT lien identifié, masque ou non. Le défi part avant le premier flux accepté.
    pub(crate) async fn ouvrir_session(self: &Arc<Self>, pair: [u8; 32], id_lien: usize, file: Arc<dyn FileSortie>) -> (GardeSession, Vec<Avis>) {
        let partie = Arc::new(AtomicBool::new(false));
        let garde = GardeSession { pair: self.pair(&pair), id_lien, file: file.clone(), partie: partie.clone() };
        let r = self
            .operation(pair, Relire::Non, None, move |d, c| {
                if partie.load(Ordering::SeqCst) {
                    return; // l'appelant est déjà parti : ni session, ni défi
                }
                d.sessions.insert(id_lien, Session::neuve(file));
                d.filet(id_lien);
                d.ouvrir(c, id_lien);
                d.conclure(c, id_lien);
            })
            .await;
        let avis = r.map_or_else(|_| vec![Avis::Journal("ouverture de la session du masque interrompue".into())], |((), a)| a);
        (garde, avis)
    }

    /// Chaque seconde, par la tâche de reprise : trames gardées, réponse due, défi à retirer.
    pub(crate) async fn tic(self: &Arc<Self>, pair: [u8; 32], id_lien: usize) -> Vec<Avis> {
        let r = self.operation(pair, Relire::ParTic, Some(id_lien), move |d, c| d.tic(c, id_lien)).await;
        r.map_or_else(|_| vec![Avis::Journal("reprise du masque interrompue".into())], |((), a)| a)
    }

    /// Trames 13, 14 et 15 d'une session identifiée.
    pub(crate) async fn recevoir(self: &Arc<Self>, pair: [u8; 32], id_lien: usize, trame: &[u8]) -> Vec<Avis> {
        let trame = Zeroizing::new(trame.to_vec());
        let (m, p) = (self.clone(), self.pair(&pair));
        let r = self
            .operation(pair, Relire::Non, Some(id_lien), move |d, c| {
                let avant = c.avis.len();
                d.recevoir(c, id_lien, &trame);
                // Décidé ici, dans la section critique qui vient de brûler : l'écrasement part même si la
                // tâche de réception est abandonnée pendant qu'elle attend.
                if c.avis[avant..].contains(&Avis::Restauration) && !m.effacer_apres_brulure(p, pair, d.id_lu()) {
                    c.journal("masque brûlé : écrasement des blocs non lancé (appli en cours d'arrêt)");
                }
            })
            .await;
        r.map_or_else(|_| vec![Avis::Journal("réception sous masque interrompue".into())], |((), a)| a)
    }

    /// Moitié brûlée : ses blocs consommés sont écrasés au mieux, sous la garde d'envoi, par une tâche à part
    /// (la garde peut être tenue par un envoi). Ses échecs sont gardés pour l'opération suivante sur cet ami,
    /// dont l'appelant les signale. `false` : aucun runtime pour la lancer.
    fn effacer_apres_brulure(self: &Arc<Self>, p: Arc<PairMasque>, pair: [u8; 32], id: Option<[u8; 16]>) -> bool {
        let Ok(h) = tokio::runtime::Handle::try_current() else { return false };
        let m = self.clone();
        let tache = h.spawn(async move {
            let _envoi = p.envoi.lock().await;
            let r = m
                .operation(pair, Relire::Non, None, move |d, c| {
                    d.effacer(c, Moitie::Emission, id);
                })
                .await;
            let avis = r.map_or_else(|_| vec![Avis::Journal("effacement du masque interrompu".into())], |((), a)| a);
            p.differer(avis);
        });
        let mut taches = self.taches.lock().unwrap_or_else(|e| e.into_inner());
        taches.retain(|t| !t.is_finished());
        taches.push(tache);
        true
    }

    /// Après l'affichage d'un texte reçu : blocs de la moitié de l'ami entièrement consommés, écrasés.
    pub(crate) async fn effacer_reception(self: &Arc<Self>, pair: [u8; 32]) -> Vec<Avis> {
        self.effacer(pair, Moitie::Reception, None).await
    }

    /// `id` : le masque pour lequel l'effacement a été décidé ; un autre masque installé entre-temps n'est pas touché.
    async fn effacer(self: &Arc<Self>, pair: [u8; 32], quelle: Moitie, id: Option<[u8; 16]>) -> Vec<Avis> {
        let r = self.operation(pair, Relire::Non, None, move |d, c| d.effacer(c, quelle, id)).await;
        r.map_or_else(|_| vec![Avis::Journal("effacement du masque interrompu".into())], |((), a)| a)
    }

    /// Message non protégé reçu sur une session identifiée.
    pub(crate) async fn recevoir_chat(self: &Arc<Self>, pair: [u8; 32], id_lien: usize) -> (SortChat, Vec<Avis>) {
        let r = self.operation(pair, Relire::Non, Some(id_lien), move |d, c| d.recevoir_chat(c, id_lien)).await;
        r.unwrap_or_else(|_| (SortChat::Refuser, vec![Avis::Journal("message non protégé : décision interrompue".into())]))
    }

    /// Un texte de l'utilisateur. Rien ne part sans masque si l'état du masque ne le permet pas, sauf les
    /// cas écrits (pas de masque complet ; masque épuisé et « exiger » coupé).
    pub(crate) async fn envoyer_texte(self: &Arc<Self>, pair: [u8; 32], id_lien: usize, texte: &str) -> (Result<IssueEnvoi, ErreurMasque>, Vec<Avis>) {
        let p = self.pair(&pair);
        let _envoi = p.envoi.lock().await;
        let texte = Zeroizing::new(texte.to_owned());
        let r = self
            .operation(pair, Relire::Envoi, Some(id_lien), move |d, c| {
                let issue = d.envoyer_texte(c, id_lien, &texte);
                (issue, d.id_lu())
            })
            .await;
        let ((issue, id), mut avis) = match r {
            Ok(r) => r,
            Err(_) => return (Err(ErreurMasque::Autre("erreur interne pendant l'envoi sous masque".into())), vec![Avis::Journal("envoi sous masque interrompu".into())]),
        };
        if matches!(issue, Ok(IssueEnvoi::SousMasque { .. })) {
            // Verrou rendu, garde d'envoi tenue : le morceau de cet envoi est déjà lu.
            avis.extend(self.effacer(pair, Moitie::Emission, id).await);
        }
        (issue, avis)
    }

    /// Création de ma moitié, sur une clé USB. Bloquant d'un bout à l'autre, mais le verrou de l'ami
    /// n'est pris que pour vérifier et installer : le tirage et Argon2id se font hors verrou.
    pub(crate) async fn creer_moitie(
        self: &Arc<Self>,
        pair: [u8; 32],
        taille: u64,
        support: &Path,
        serie: u32,
        systeme_seul: bool,
        materiel: Box<dyn Materiel>,
    ) -> (Result<Cree, String>, Vec<Avis>) {
        let (m, p, support) = (self.clone(), self.pair(&pair), support.to_owned());
        let r = tokio::task::spawn_blocking(move || m.creer_bloquant(&p, pair, taille, &support, serie, systeme_seul, materiel)).await;
        r.unwrap_or_else(|_| (Err("création interrompue".into()), Vec::new()))
    }

    /// Import de la moitié de l'ami, depuis le fichier déposé sur la fenêtre.
    pub(crate) async fn importer(
        self: &Arc<Self>,
        pair: [u8; 32],
        chemin: &Path,
        code_canonique: Zeroizing<String>,
        effacer_source: bool,
    ) -> (Result<Importe, String>, Vec<Avis>) {
        let (m, p, chemin) = (self.clone(), self.pair(&pair), chemin.to_owned());
        let r = tokio::task::spawn_blocking(move || m.importer_bloquant(&p, pair, &chemin, &code_canonique, effacer_source)).await;
        r.unwrap_or_else(|_| (Err("import interrompu".into()), Vec::new()))
    }

    #[allow(clippy::too_many_arguments)]
    fn creer_bloquant(
        &self,
        p: &Arc<PairMasque>,
        pair: [u8; 32],
        taille: u64,
        support: &Path,
        serie: u32,
        systeme_seul: bool,
        mut materiel: Box<dyn Materiel>,
    ) -> (Result<Cree, String>, Vec<Avis>) {
        let mut avis = Vec::new();
        let depart = {
            let mut d = p.verrou();
            let mut c = self.ctx(pair);
            let r = d.depart_creation(&mut c);
            avis.append(&mut c.avis);
            r
        };
        let _en_cours = depart.is_ok().then(|| GardeEnCours(p.clone()));
        let (depart, id, sens) = match depart {
            Ok(x) => x,
            Err(e) => return (Err(e), avis),
        };
        let moi = match self.racine.get() {
            Some(r) => r.moi,
            None => return (Err(ErreurMasque::CoffreFerme.to_string()), avis),
        };
        if let Err(e) = transfert::verifier_support(support, serie, taille) {
            return (Err(e), avis);
        }
        let (moitie, qualite) = match tirage::tirer(taille, &mut *materiel, &mut |b| alea::remplir(b), systeme_seul) {
            Ok(x) => x,
            Err(e) => {
                let texte = format!(
                    "Le générateur du processeur est absent ou a échoué à ses tests ({e}). Seul le générateur du système est disponible : le masque serait CALCULATOIRE, pas inconditionnel."
                );
                return (Err(texte), avis);
            }
        };
        let (affiche, canonique) = transfert::nouveau_code();
        let contenu = transfert::Contenu { id, emetteur: moi, destinataire: pair, sens, qualite: qualite as u8, moitie };
        let fichier = match transfert::sceller(&contenu, &canonique, PARAMS_TRANSFERT) {
            Ok(f) => f,
            Err(e) => return (Err(e), avis),
        };
        // Section 2 : la moitié et l'état au bit 2, sous le verrou.
        let installe = {
            let mut d = p.verrou();
            let mut c = self.ctx(pair);
            let r = d.installer_emission(&mut c, depart, id, sens, &contenu.moitie, qualite as u8);
            avis.append(&mut c.avis);
            r
        };
        drop(contenu); // la moitié en clair est effacée (`Zeroizing`)
        if let Err(e) = installe {
            return (Err(e), avis);
        }
        // Hors verrou : la clé peut être lente.
        let chemin = match transfert::ecrire_sur_support(support, serie, &fichier) {
            Ok(c) => c,
            Err(e) => {
                let mut d = p.verrou();
                let mut c = self.ctx(pair);
                d.defaire_emission_installee(&mut c, id);
                avis.append(&mut c.avis);
                return (Err(format!("fichier non écrit sur la clé : {e} ; rien n'a été gardé")), avis);
            }
        };
        // Section 3 : le bit 2 retiré ; le code n'est rendu qu'après.
        let fin = {
            let mut d = p.verrou();
            let mut c = self.ctx(pair);
            let r = d.finir_creation(&mut c, id, &chemin);
            avis.append(&mut c.avis);
            r
        };
        let fichier = chemin.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        (fin.map(|()| Cree { code: affiche, fichier, qualite }), avis)
    }

    fn importer_bloquant(&self, p: &Arc<PairMasque>, pair: [u8; 32], chemin: &Path, code: &str, effacer: bool) -> (Result<Importe, String>, Vec<Avis>) {
        let mut avis = Vec::new();
        let depart = {
            let mut d = p.verrou();
            let mut c = self.ctx(pair);
            let r = d.depart_import(&mut c);
            avis.append(&mut c.avis);
            r
        };
        let _en_cours = depart.is_ok().then(|| GardeEnCours(p.clone()));
        let depart = match depart {
            Ok(x) => x,
            Err(e) => return (Err(e), avis),
        };
        let moi = match self.racine.get() {
            Some(r) => r.moi,
            None => return (Err(ErreurMasque::CoffreFerme.to_string()), avis),
        };
        if let Err(e) = transfert::verifier_source(chemin) {
            return (Err(e), avis);
        }
        let contenu = match transfert::lire_fichier(chemin, code) {
            Ok(c) => c,
            Err(e) => return (Err(e), avis),
        };
        if contenu.destinataire != moi {
            return (Err("ce masque n'est pas pour toi".into()), avis);
        }
        if contenu.emetteur != pair {
            return (Err("ce masque vient d'un autre ami que {nom}".into()), avis);
        }
        let installe = {
            let mut d = p.verrou();
            let mut c = self.ctx(pair);
            let r = d.installer_reception(&mut c, depart, &contenu);
            avis.append(&mut c.avis);
            r
        };
        drop(contenu);
        let note = match installe {
            Ok(note) => note,
            Err(e) => return (Err(e), avis),
        };
        let effacement = if !effacer {
            Effacement::NonDemande
        } else {
            match transfert::effacer_source(chemin) {
                Ok(()) => Effacement::Fait,
                Err(e) => Effacement::Impossible(e),
            }
        };
        (Ok(Importe { effacement, avis: note }), avis)
    }
}

impl EtatUi {
    fn vide(statut: &'static str) -> Self {
        EtatUi { statut, raison: None, exiger: false, reste_envoi: 0, messages: 0, annonces: 0, qualite: 0, role: None, tpm: None }
    }

    fn inaccessible(raison: String) -> Self {
        EtatUi { raison: Some(raison), exiger: true, ..Self::vide("inaccessible") }
    }
}

fn role(e: &Etat) -> Option<&'static str> {
    Some(if e.sens_emission == 0 { "createur" } else { "destinataire" })
}

/// Millisecondes Unix ; 0 si l'horloge du PC marque une date d'avant 1970.
fn ms_unix(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Restaure l'état d'avant une écriture ratée, SAUF le compteur : deux états différents n'ont jamais le même.
fn restaurer(etat: &mut Etat, avant: Etat) {
    let compteur = etat.compteur;
    *etat = avant;
    etat.compteur = compteur;
}

/// Raison du statut à dire quand je n'ai pas de masque complet avec cet ami.
fn raison_sans_echange(charge: &EtatCharge) -> u8 {
    match charge {
        EtatCharge::Absent | EtatCharge::Supprime => R_SANS_MASQUE,
        EtatCharge::Lu(_) => R_INCOMPLET,
        EtatCharge::Illisible(_) | EtatCharge::Inaccessible { .. } | EtatCharge::NonLu => R_INUTILISABLE,
    }
}

/// Raison à montrer quand l'état ne se lit pas ; `None` sinon.
fn raison_inutilisable(charge: &EtatCharge) -> Option<String> {
    match charge {
        EtatCharge::Illisible(r) | EtatCharge::Inaccessible { raison: r, .. } => Some(r.clone()),
        EtatCharge::NonLu => Some(PAS_OUVERTS.into()),
        _ => None,
    }
}

fn nom_absent(raison: u8) -> &'static str {
    const NOMS: [&str; 10] = ["absent-0", "absent-1", "absent-2", "absent-3", "absent-4", "absent-5", "absent-6", "absent-7", "absent-8", "absent-9"];
    NOMS[usize::from(raison.min(9))]
}

// ---- Session : les gestes qui ne touchent que le lien ----

impl Session {
    fn neuve(file: Arc<dyn FileSortie>) -> Self {
        Session {
            file,
            recu: None,
            a_redire: VecDeque::new(),
            envoyes: VecDeque::new(),
            sceaux_faux: 0,
            refus: 0,
            avis: AvisUneFois::default(),
            echange: None,
        }
    }

    /// Journal borné par lien : un pair bavard ne remplit pas le Journal de l'utilisateur.
    fn journal(&mut self, c: &mut Ctx<'_>, texte: impl Into<String>) {
        if self.avis.journal < JOURNAL_MAX {
            c.journal(texte);
        } else if self.avis.journal == JOURNAL_MAX {
            c.journal(FIN_DU_JOURNAL);
        }
        self.avis.journal = self.avis.journal.saturating_add(1);
    }

    fn une_fois(&mut self, c: &mut Ctx<'_>, nom: &'static str, avis: Avis) {
        if self.avis.premiere(nom) {
            c.avis.push(avis);
        } else {
            self.journal(c, format!("masque : avis « {nom} » répété sur ce lien"));
        }
    }

    /// Dépose une trame 15. Refusée, ou une autre attend devant elle : gardée, dans l'ordre.
    fn dire(&mut self, c: &mut Ctx<'_>, raison: u8, champ: [u8; 16]) {
        let trame = trame_statut(raison, &champ);
        if self.a_redire.is_empty() && self.file.deposer(&trame, false).is_ok() {
            return;
        }
        if self.a_redire.len() >= REDIRE_MAX {
            self.couper(c, CauseCoupure::StatutsEnAttente);
        } else {
            self.a_redire.push_back(trame);
        }
    }

    fn couper(&mut self, c: &mut Ctx<'_>, cause: CauseCoupure) {
        self.file.fermer();
        self.une_fois(c, "coupure", Avis::Coupure { cause });
    }

    /// Redépose les trames gardées, dans l'ordre, jusqu'au premier refus.
    fn redire(&mut self) {
        while let Some(trame) = self.a_redire.front() {
            if self.file.deposer(trame, false).is_err() {
                return;
            }
            self.a_redire.pop_front();
        }
    }

    /// Le travail sur l'échange, sorti le temps du geste : les autres gestes du lien restent permis.
    fn avec_echange<R>(&mut self, f: impl FnOnce(&mut Session, &mut Echange) -> R) -> Option<R> {
        let mut e = self.echange.take()?;
        let r = f(self, &mut e);
        self.echange = Some(e);
        Some(r)
    }

    /// Texte sous masque refusé ici : toujours dit à l'expéditeur.
    fn refuser_texte(&mut self, c: &mut Ctx<'_>, position: u64, sceau: &[u8], motif: Refus) {
        self.refus = self.refus.saturating_add(1);
        let mut champ = [0u8; 16];
        champ[..8].copy_from_slice(&position.to_be_bytes());
        champ[8..].copy_from_slice(&sceau[..8]);
        self.dire(c, R_TEXTE_REFUSE, champ);
        self.une_fois(c, "refus-masque", Avis::RefusMasque { motif });
        if motif == Refus::Sceau {
            self.compter_sceau_faux(c);
        }
        if self.refus == REFUS_MAX + 1 {
            self.couper(c, CauseCoupure::TextesRefuses);
        }
    }

    fn compter_sceau_faux(&mut self, c: &mut Ctx<'_>) {
        self.sceaux_faux = self.sceaux_faux.saturating_add(1);
        if self.sceaux_faux == ECHECS_MAX {
            self.couper(c, CauseCoupure::SceauxFaux);
        }
    }
}

/// Dernier statut connu de l'ami ; l'avis « absent » ne se dit qu'une fois par raison et par lien.
fn poser_ami(s: &mut Session, e: &mut Echange, c: &mut Ctx<'_>, raison: u8) {
    if e.ami == Some(raison) {
        return;
    }
    e.ami = Some(raison);
    s.une_fois(c, nom_absent(raison), Avis::Absent { raison });
}

/// Un défi neuf ; jamais déposé devant une trame gardée. Pas déposé : la tâche de reprise en tirera un autre.
fn tirer_defi(s: &mut Session, e: &mut Echange, etat: &Etat) {
    let mut defi = [0u8; 16];
    alea::remplir(&mut defi);
    (e.mon_defi, e.refuse, e.prete, e.ami) = (Some(defi), false, false, None);
    let trame = trame_defi(&defi, etat.plancher_etat_r, etat.marque_r, &e.id_masque);
    if !s.a_redire.is_empty() || s.file.deposer(&trame, false).is_err() {
        e.mon_defi = None;
    }
}

fn poser_reponse(e: &mut Echange, defi: [u8; 16], r: Reponse) {
    e.defi_ami = Some((defi, r));
}

// ---- Dedans : les gestes sous le verrou de l'ami ----

impl Dedans {
    /// Lit l'état s'il ne l'est pas encore. Un état inaccessible n'est relu que par la tâche de reprise
    /// (au plus toutes les 10 s) et à chaque envoi ; jamais par une autre opération.
    fn charger(&mut self, c: &mut Ctx<'_>, relire: Relire) {
        let Some(racine) = c.racine else { return };
        let a_lire = match &self.charge {
            EtatCharge::NonLu => true,
            EtatCharge::Inaccessible { lu_le, .. } => match relire {
                Relire::Non => false,
                Relire::Envoi => true,
                Relire::ParTic => c.maintenant.saturating_duration_since(*lu_le) >= RELECTURE,
            },
            _ => false,
        };
        if !a_lire {
            return;
        }
        let avant = std::mem::discriminant(&self.charge);
        self.charge = match &racine.verrou {
            // Dossier non réservé : un ami qui a un fichier reste inaccessible, les autres passent par le tunnel seul.
            Err(raison) => {
                if self.un_fichier_existe(c, &racine.cles) {
                    EtatCharge::Inaccessible { raison: raison.clone(), lu_le: c.maintenant }
                } else {
                    EtatCharge::Absent
                }
            }
            Ok(_) => match stockage::lire_etat(c.disque, &racine.cles, &c.pair) {
                Lecture::Absent => EtatCharge::Absent,
                Lecture::Inaccessible(raison) => EtatCharge::Inaccessible { raison, lu_le: c.maintenant },
                Lecture::Illisible(raison) => EtatCharge::Illisible(raison),
                Lecture::Lu { etat, .. } => EtatCharge::Lu(etat),
            },
        };
        if matches!(&self.charge, EtatCharge::Lu(e) if e.presentes & EXPORT != 0) && !self.en_cours {
            self.export_interrompu(c);
        }
        if std::mem::discriminant(&self.charge) != avant && !self.sessions.is_empty() {
            self.apres_changement(c);
        }
    }

    /// Un des huit fichiers de l'ami existe, ou cette existence ne se lit pas.
    fn un_fichier_existe(&self, c: &Ctx<'_>, cles: &Cles) -> bool {
        let nom = cles.nom(&c.pair);
        ["e", "r", "0", "1", "e.tmp", "r.tmp", "0.tmp", "1.tmp"].iter().any(|s| c.disque.existe(&format!("{nom}.{s}")).unwrap_or(true))
    }

    /// Un état au bit 2 vient d'un arrêt pendant l'écriture sur la clé : ma moitié n'a jamais été remise.
    /// Elle est retirée ; s'il ne reste rien, l'état part aussi.
    fn export_interrompu(&mut self, c: &mut Ctx<'_>) {
        let EtatCharge::Lu(etat) = &self.charge else { return };
        let Some(cles) = c.cles() else { return };
        let (mut e, nom) = (etat.clone(), cles.nom(&c.pair));
        let garder = e.retirer_emission();
        let mut journal = Vec::new();
        if let Err(err) = stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Emission) {
            journal.push(format!("moitié d'envoi interrompue non effacée : {err}"));
        }
        if garder {
            if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, &mut e) {
                journal.push(format!("état du masque non réécrit après un export interrompu : {err}"));
            }
            self.charge = EtatCharge::Lu(e);
        } else {
            for suffixe in ["0", "1"] {
                if let Err(err) = c.disque.supprimer(&format!("{nom}.{suffixe}")) {
                    journal.push(format!("état du masque non supprimé après un export interrompu : {err}"));
                }
            }
            self.charge = EtatCharge::Absent;
        }
        for j in journal {
            c.journal(j);
        }
        c.avis.push(Avis::ExportInterrompu);
    }

    fn id_lu(&self) -> Option<[u8; 16]> {
        match &self.charge {
            EtatCharge::Lu(e) => Some(e.id),
            _ => None,
        }
    }

    /// L'échange suit le masque : un autre masque (ou plus de masque complet), un échange neuf (ou aucun).
    fn filet(&mut self, id_lien: usize) {
        let id = match &self.charge {
            EtatCharge::Lu(e) if e.complet() => Some(e.id),
            _ => None,
        };
        if let Some(s) = self.sessions.get_mut(&id_lien) {
            if s.echange.as_ref().map(|e| e.id_masque) != id {
                s.echange = id.map(Echange::neuf);
            }
        }
    }

    /// Dernière étape de toute opération qui touche un lien : la permission d'envoyer, et les alertes.
    fn conclure(&mut self, c: &mut Ctx<'_>, id_lien: usize) {
        let Dedans { charge, sessions, .. } = self;
        let Some(s) = sessions.get_mut(&id_lien) else { return };
        let etat = match charge {
            EtatCharge::Lu(e) => Some(&*e),
            _ => None,
        };
        let permission = s.echange.as_ref().map(Echange::envoi_permis);
        if permission != s.avis.permission {
            s.avis.permission = permission;
            match (permission, etat) {
                (Some(false), _) => c.avis.push(Avis::Attente { rang: c.rang() }),
                (Some(true), Some(e)) if !e.brule => {
                    c.avis.push(Avis::Pret { rang: c.rang(), reste: e.reste_envoi(), messages: e.messages_restants() });
                }
                // Plus d'échange, ou moitié brûlée : l'avis qui l'a causé l'a dit.
                _ => {}
            }
        }
        if let Some(e) = etat.filter(|e| e.complet()) {
            // Répétées à chaque opération, ces alertes noieraient le Journal : une fois par lien, sans plus.
            if e.reste_bas() && s.avis.premiere("reste-bas") {
                c.avis.push(Avis::ResteBas { reste: e.reste_envoi(), messages: e.messages_restants() });
            }
            if e.etat_bas() && s.avis.premiere("etat-bas") {
                c.avis.push(Avis::EtatBas { annonces: e.annonces_restantes() });
            }
        }
    }

    /// Tout changement de l'état de mon masque est dit à chaque session de cet ami.
    fn apres_changement(&mut self, c: &mut Ctx<'_>) {
        let ids: Vec<usize> = self.sessions.keys().copied().collect();
        for id in ids {
            self.filet(id);
            let Dedans { charge, sessions, .. } = &mut *self;
            let Some(s) = sessions.get_mut(&id) else { continue };
            match &*charge {
                EtatCharge::Lu(etat) if etat.complet() => {
                    s.avec_echange(|s, e| {
                        if e.mon_defi.is_none() {
                            tirer_defi(s, e, etat);
                        }
                    });
                }
                autre => {
                    if let Some(defi) = s.recu {
                        s.dire(c, raison_sans_echange(autre), defi);
                    }
                }
            }
            if let Some(raison) = raison_inutilisable(charge) {
                s.une_fois(c, "inutilisable", Avis::Inutilisable { raison });
            }
            self.conclure(c, id);
        }
    }

    /// Session neuve : défi si l'échange existe, avis si l'état ne se lit pas.
    fn ouvrir(&mut self, c: &mut Ctx<'_>, id_lien: usize) {
        let Dedans { charge, sessions, .. } = self;
        let Some(s) = sessions.get_mut(&id_lien) else { return };
        if let EtatCharge::Lu(etat) = &*charge {
            s.avec_echange(|s, e| tirer_defi(s, e, etat));
        }
        if let Some(raison) = raison_inutilisable(charge) {
            s.une_fois(c, "inutilisable", Avis::Inutilisable { raison });
        }
    }

    fn tic(&mut self, c: &mut Ctx<'_>, id_lien: usize) {
        let Some(s) = self.sessions.get_mut(&id_lien) else { return };
        s.redire();
        let due = s.echange.as_ref().is_some_and(|e| matches!(&e.defi_ami, Some((_, Reponse::EnAttente { pas_avant, .. })) if c.maintenant >= *pas_avant));
        if due {
            self.repondre(c, id_lien);
        }
        let Dedans { charge, sessions, .. } = self;
        let (Some(s), EtatCharge::Lu(etat)) = (sessions.get_mut(&id_lien), &*charge) else { return };
        s.avec_echange(|s, e| {
            if e.mon_defi.is_none() {
                tirer_defi(s, e, etat);
            }
        });
    }

    fn recevoir(&mut self, c: &mut Ctx<'_>, id_lien: usize, trame: &[u8]) {
        if !self.sessions.contains_key(&id_lien) {
            // Session retirée : plus de file, rien à dire. Un texte perdu ici sera compté manquant.
            c.journal("masque : trame reçue sur un lien sans session, ignorée");
            return;
        }
        match trame.first().copied() {
            Some(KIND_MASQUE) => match lire_trame(trame) {
                Ok(t) if t.chiffre.len() == L_ETAT => self.recevoir_annonce(c, id_lien, &t),
                Ok(t) => self.recevoir_texte(c, id_lien, &t),
                Err(_) => self.refuser_trame_mal_formee(c, id_lien, trame),
            },
            Some(KIND_MASQUE_DEFI) => self.recevoir_defi(c, id_lien, trame),
            Some(KIND_MASQUE_STATUT) => self.recevoir_statut(c, id_lien, trame),
            _ => {
                if let Some(s) = self.sessions.get_mut(&id_lien) {
                    s.journal(c, "masque : trame d'un type inconnu, ignorée");
                }
            }
        }
    }

    fn recevoir_defi(&mut self, c: &mut Ctx<'_>, id_lien: usize, trame: &[u8]) {
        let Dedans { charge, sessions, repondus, .. } = &mut *self;
        let Some(s) = sessions.get_mut(&id_lien) else { return };
        let defi = match lire_defi(trame) {
            Ok(d) => d,
            Err(_) => return s.journal(c, "masque : défi mal formé, ignoré"),
        };
        s.recu = Some(defi.valeur);
        let etat = match &*charge {
            EtatCharge::Lu(e) if e.complet() && s.echange.is_some() => e,
            autre => return s.dire(c, raison_sans_echange(autre), defi.valeur),
        };
        enum Suite {
            Fin,
            Repondre,
            Abandon,
        }
        let suite = s.avec_echange(|s, e| {
            if !defi.indice_juste(&etat.id) {
                s.dire(c, R_AUTRE_MASQUE, defi.valeur);
                if !e.prete {
                    poser_ami(s, e, c, R_AUTRE_MASQUE);
                }
                return Suite::Fin;
            }
            if !etat.defi_dans_les_bornes(defi.plancher, defi.marque) {
                s.journal(c, "masque : défi hors bornes, ignoré");
                return Suite::Fin;
            }
            if repondus.connus.contains(&defi.valeur) {
                s.journal(c, "masque : défi déjà répondu, ignoré");
                return Suite::Fin;
            }
            if etat.brule || etat.recul_annonce(defi.plancher, defi.marque) {
                // Un défi n'est pas scellé : il ne brûle rien, il n'obtient simplement aucune annonce.
                s.dire(c, R_RESTAURE, defi.valeur);
                poser_reponse(e, defi.valeur, Reponse::Abandonnee);
                return Suite::Abandon;
            }
            poser_reponse(e, defi.valeur, Reponse::EnAttente { pas_avant: c.maintenant, panne: None });
            Suite::Repondre
        });
        match suite {
            None | Some(Suite::Fin) => return,
            Some(Suite::Repondre) => self.repondre(c, id_lien),
            Some(Suite::Abandon) => {}
        }
        let Dedans { charge, sessions, .. } = self;
        let (Some(s), EtatCharge::Lu(etat)) = (sessions.get_mut(&id_lien), &*charge) else { return };
        s.avec_echange(|s, e| {
            if e.mon_defi.is_none() || (e.refuse && !e.prete) {
                tirer_defi(s, e, etat);
            } else if e.ami == Some(R_AUTRE_MASQUE) && !e.refuse {
                e.ami = None; // l'ami vient de prouver qu'il a le bon masque
            }
        });
    }

    fn recevoir_statut(&mut self, c: &mut Ctx<'_>, id_lien: usize, trame: &[u8]) {
        let Dedans { charge, sessions, .. } = self;
        let Some(s) = sessions.get_mut(&id_lien) else { return };
        let (raison, champ) = match lire_statut(trame) {
            Ok(x) => x,
            Err(_) => return s.journal(c, "masque : statut mal formé, ignoré"),
        };
        let etat = match &*charge {
            EtatCharge::Lu(e) => Some(e),
            _ => None,
        };
        if raison == R_CHAT_REFUSE {
            return s.une_fois(c, "refuse-par-l-ami", Avis::RefuseParLAmi);
        }
        if raison == R_TEXTE_REFUSE {
            let position = u64::from_be_bytes(champ[..8].try_into().unwrap_or([0; 8]));
            let debut: [u8; 8] = champ[8..].try_into().unwrap_or([0; 8]);
            let Some(i) = s.envoyes.iter().position(|(p, d, _)| *p == position && *d == debut) else {
                return s.journal(c, "masque : statut 8 pour un texte inconnu, ignoré");
            };
            let numero = s.envoyes.remove(i).map_or(0, |(_, _, n)| n);
            c.avis.push(Avis::TexteRefuse { numero });
            if let Some(etat) = etat {
                s.avec_echange(|s, e| {
                    if e.prete {
                        tirer_defi(s, e, etat);
                    }
                });
            }
            return;
        }
        let pour_mon_defi = s.echange.as_ref().is_some_and(|e| e.mon_defi == Some(champ));
        let (true, Some(etat)) = (pour_mon_defi, etat) else {
            return s.journal(c, "masque : statut pour un autre défi que le mien, ignoré");
        };
        s.avec_echange(|s, e| {
            if e.prete {
                if matches!(raison, 1..=5 | R_RESTAURE) {
                    tirer_defi(s, e, etat);
                }
                return;
            }
            poser_ami(s, e, c, raison);
            e.refuse = matches!(raison, R_SANS_MASQUE | R_AUTRE_MASQUE | R_INUTILISABLE | R_INCOMPLET);
        });
    }

    /// Ma réponse au défi de l'ami : une annonce scellée, à une position neuve de ma zone d'état.
    fn repondre(&mut self, c: &mut Ctx<'_>, id_lien: usize) {
        let Dedans { charge, sessions, seau, repondus, .. } = self;
        let (Some(s), EtatCharge::Lu(etat)) = (sessions.get_mut(&id_lien), charge) else { return };
        let Some(cles) = c.cles() else { return };
        s.avec_echange(|s, e| {
            let Some((defi, Reponse::EnAttente { panne, .. })) = e.defi_ami.clone() else { return };
            if etat.brule {
                s.dire(c, R_RESTAURE, defi);
                return poser_reponse(e, defi, Reponse::Abandonnee);
            }
            if e.annonces >= ANNONCES_MAX {
                s.journal(c, "masque : plafond d'annonces atteint sur ce lien");
                return poser_reponse(e, defi, Reponse::Abandonnee);
            }
            if etat.annonces_restantes() == 0 {
                s.dire(c, R_ANNONCES_EPUISEES, defi);
                return poser_reponse(e, defi, Reponse::Abandonnee);
            }
            if !s.a_redire.is_empty() || !seau.disponible(c.maintenant) {
                return poser_reponse(e, defi, Reponse::EnAttente { pas_avant: c.maintenant + PATIENCE, panne });
            }
            let avant = etat.clone();
            let Ok(position) = etat.allouer_annonce() else {
                s.dire(c, R_ANNONCES_EPUISEES, defi);
                return poser_reponse(e, defi, Reponse::Abandonnee);
            };
            if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, etat) {
                // Rien n'est parti : la position n'a pas servi, aucun jeton n'est pris.
                restaurer(etat, avant);
                if panne.is_none() {
                    s.dire(c, R_ETAT_NON_ECRIT, defi);
                }
                let raison = err.to_string();
                s.une_fois(c, "annonce-non-ecrite", Avis::AnnonceNonEcrite { raison: raison.clone() });
                return poser_reponse(e, defi, Reponse::EnAttente { pas_avant: c.maintenant + REPRISE, panne: Some(raison) });
            }
            e.annonces += 1;
            seau.jetons = seau.jetons.saturating_sub(1);
            repondus.inscrire(defi);
            let morceau = stockage::lire_morceau(c.disque, cles, &c.pair, Moitie::Emission, &etat.id, etat.sens_emission, etat.taille_e, position, ANNONCE as usize);
            let morceau = match morceau {
                Ok(m) => m,
                Err(raison) => return poser_reponse(e, defi, Reponse::EnAttente { pas_avant: c.maintenant + REPRISE, panne: Some(raison) }),
            };
            let trame = chiffrer(&morceau, etat.sens_emission, position, &etat.id, &clair_annonce(&etat.annonce(defi)));
            if s.file.deposer(&trame, false).is_ok() {
                e.repondu = Some(defi);
                poser_reponse(e, defi, Reponse::Deposee);
            } else {
                // Position perdue : la prochaine annonce en prendra une neuve.
                poser_reponse(e, defi, Reponse::EnAttente { pas_avant: c.maintenant + REPRISE, panne });
            }
        });
    }

    fn recevoir_annonce(&mut self, c: &mut Ctx<'_>, id_lien: usize, t: &TrameMasque<'_>) {
        let Dedans { charge, sessions, .. } = self;
        let Some(s) = sessions.get_mut(&id_lien) else { return };
        let Some(cles) = c.cles() else { return };
        let etat = match charge {
            EtatCharge::Lu(e) if e.complet() && s.echange.is_some() => e,
            _ => return s.journal(c, "masque : annonce reçue sans masque complet, ignorée"),
        };
        s.avec_echange(|s, e| {
            let zone = match etat.controler_reception(t.position, t.chiffre.len(), e.plancher_texte) {
                Ok(z) => z,
                Err(_) => return s.journal(c, "masque : annonce hors de la zone d'état, ignorée"),
            };
            let sens_r = 1 - etat.sens_emission;
            let morceau = stockage::lire_morceau(c.disque, cles, &c.pair, Moitie::Reception, &etat.id, sens_r, etat.taille_r, t.position, CLE + t.chiffre.len());
            let Ok(morceau) = morceau else {
                return s.journal(c, "masque : annonce reçue, masque illisible à cet endroit");
            };
            let clair = match dechiffrer(&morceau, sens_r, &etat.id, t) {
                Ok(clair) => clair,
                Err(Refus::Sceau) => return s.compter_sceau_faux(c),
                Err(_) => return s.journal(c, "masque : annonce illisible, ignorée"),
            };
            let Ok(Clair::Annonce(a)) = lire_clair(&clair) else {
                return s.journal(c, "masque : annonce mal formée, ignorée");
            };
            if e.mon_defi != Some(a.defi) || e.prete {
                return s.journal(c, "masque : annonce pour un autre défi, ou échange déjà prêt : ignorée");
            }
            let (manquants, non_recus, ami_restaure, brule) = match etat.appliquer_annonce(t.position, zone, &a, e.signales) {
                Ok(IssueAnnonce::Normale { manquants, non_recus, ami_restaure }) => (manquants, non_recus, ami_restaure, false),
                Ok(IssueAnnonce::Brule { manquants, non_recus, ami_restaure }) => (manquants, non_recus, ami_restaure, true),
                Ok(IssueAnnonce::ZoneReemployee) => return s.une_fois(c, "zone-reemployee", Avis::ZoneReemployee),
                Err(_) => return s.journal(c, "masque : annonce hors bornes, ignorée"),
            };
            if brule {
                c.avis.push(Avis::Restauration);
                if let Some((defi, Reponse::EnAttente { .. })) = e.defi_ami.clone() {
                    s.dire(c, R_RESTAURE, defi);
                    poser_reponse(e, defi, Reponse::Abandonnee);
                }
            }
            if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, etat) {
                // Valeurs gardées en mémoire : les défaire rouvrirait un rejeu ou annulerait une brûlure.
                s.une_fois(c, "etat-non-ecrit", Avis::EtatNonEcrit { raison: err.to_string() });
            }
            (e.prete, e.refuse, e.ami) = (true, false, None);
            e.plancher_texte = Some(etat.marque_r.max(a.reserve_texte));
            e.signales = e.signales.max(a.num_envoi);
            if manquants > 0 {
                c.avis.push(Avis::Manquants { n: manquants });
            }
            if non_recus > 0 {
                c.avis.push(Avis::NonRecus { n: non_recus });
            }
            if ami_restaure {
                s.une_fois(c, "pair-restaure", Avis::AmiRestaure);
            }
        });
    }

    fn recevoir_texte(&mut self, c: &mut Ctx<'_>, id_lien: usize, t: &TrameMasque<'_>) {
        let Dedans { charge, sessions, .. } = self;
        let Some(s) = sessions.get_mut(&id_lien) else { return };
        let verdict = (|| -> Result<(u64, u64, u64, Zeroizing<String>), Refus> {
            let (EtatCharge::Lu(etat), Some(e)) = (&*charge, s.echange.as_ref()) else { return Err(Refus::HorsZone) };
            let cles = c.cles().ok_or(Refus::HorsZone)?;
            if etat.controler_reception(t.position, t.chiffre.len(), e.plancher_texte)? != Zone::Texte {
                return Err(Refus::HorsZone);
            }
            let sens_r = 1 - etat.sens_emission;
            let morceau = stockage::lire_morceau(c.disque, cles, &c.pair, Moitie::Reception, &etat.id, sens_r, etat.taille_r, t.position, CLE + t.chiffre.len())
                .map_err(|_| Refus::MasqueIllisible)?;
            let clair = dechiffrer(&morceau, sens_r, &etat.id, t)?;
            let Clair::Texte { numero, horodatage_ms, texte } = lire_clair(&clair)? else { return Err(Refus::ClairMalForme) };
            if numero <= etat.num_recu {
                return Err(Refus::Desordre);
            }
            let fin = t.position + (CLE + t.chiffre.len()) as u64; // vérifié par `controler_reception`
            Ok((fin, numero, horodatage_ms, texte))
        })();
        let (fin, numero, envoye_le, texte) = match verdict {
            Ok(v) => v,
            Err(motif) => return s.refuser_texte(c, t.position, &t.sceau, motif),
        };
        let (EtatCharge::Lu(etat), Some(cles)) = (charge, c.cles()) else { return };
        let signales = s.echange.as_ref().map_or(0, |e| e.signales);
        let manquants = etat.accepter_texte(fin, numero, signales);
        // L'état est écrit AVANT l'affichage : mieux vaut perdre un affichage que d'en faire deux.
        let marque_ecrite = stockage::ecrire_etat(c.disque, cles, &c.pair, etat).is_ok();
        c.avis.push(Avis::Texte { texte: texte.as_str().to_owned(), numero, envoye_le, manquants, marque_ecrite });
        if numero <= signales {
            c.avis.push(Avis::ManquantArrive);
        }
    }

    /// Trame 13 mal formée : refusée et dite si elle porte de quoi la citer.
    fn refuser_trame_mal_formee(&mut self, c: &mut Ctx<'_>, id_lien: usize, trame: &[u8]) {
        let Some(s) = self.sessions.get_mut(&id_lien) else { return };
        if trame.len() >= format::SURCOUT_TRAME {
            let position = u64::from_be_bytes(trame[1..9].try_into().unwrap_or([0; 8]));
            return s.refuser_texte(c, position, &trame[trame.len() - SCEAU..], Refus::Format);
        }
        s.refus = s.refus.saturating_add(1);
        s.journal(c, "masque : trame 13 trop courte, refusée");
        if s.refus == REFUS_MAX + 1 {
            s.couper(c, CauseCoupure::TextesRefuses);
        }
    }

    fn recevoir_chat(&mut self, c: &mut Ctx<'_>, id_lien: usize) -> SortChat {
        let sort = match &self.charge {
            EtatCharge::Lu(e) if e.complet() => {
                if e.exiger {
                    SortChat::Refuser
                } else {
                    SortChat::Afficher { tunnel_seul: true }
                }
            }
            EtatCharge::Illisible(_) | EtatCharge::Inaccessible { .. } | EtatCharge::NonLu => SortChat::Refuser,
            EtatCharge::Absent | EtatCharge::Supprime | EtatCharge::Lu(_) => SortChat::Afficher { tunnel_seul: false },
        };
        if sort == SortChat::Refuser {
            if let Some(s) = self.sessions.get_mut(&id_lien) {
                if s.avis.premiere("refus-chat") {
                    s.dire(c, R_CHAT_REFUSE, [0; 16]);
                    c.avis.push(Avis::RefusChat);
                } else {
                    s.journal(c, "masque : message non protégé refusé de nouveau");
                }
            }
        }
        sort
    }

    fn envoyer_texte(&mut self, c: &mut Ctx<'_>, id_lien: usize, texte: &str) -> Result<IssueEnvoi, ErreurMasque> {
        let l = longueur_texte(texte.len());
        let Dedans { charge, sessions, .. } = self;
        let etat = match charge {
            EtatCharge::Lu(e) if e.brule => return Err(ErreurMasque::Brule),
            EtatCharge::Absent | EtatCharge::Supprime => return Ok(IssueEnvoi::SansMasque),
            EtatCharge::Lu(e) if !e.complet() => return Ok(IssueEnvoi::SansMasque),
            EtatCharge::Lu(e) => e,
            autre => return Err(ErreurMasque::Inutilisable(raison_inutilisable(autre).unwrap_or_default())),
        };
        let Some(s) = sessions.get_mut(&id_lien) else { return Err(ErreurMasque::Envoi("la session vient de se terminer".into())) };
        let Some(e) = s.echange.as_ref() else { return Err(ErreurMasque::Attente) };
        if !e.envoi_permis() {
            if let Some((_, Reponse::EnAttente { panne: Some(r), .. })) = &e.defi_ami {
                return Err(ErreurMasque::Ecriture(r.clone()));
            }
            if let Some(r) = e.ami {
                return Err(ErreurMasque::AbsentChezLAmi(r));
            }
            return Err(ErreurMasque::Attente);
        }
        let Some(cles) = c.cles() else { return Err(ErreurMasque::CoffreFerme) };
        let avant = etat.clone();
        let (position, numero) = match etat.allouer_texte(l) {
            Ok(x) => x,
            Err(Refus::TropLong) => return Err(ErreurMasque::TropLong(etat.reste_envoi().saturating_sub(CLE as u64))),
            Err(Refus::Epuise) if !etat.exiger => return Ok(IssueEnvoi::SansMasque),
            Err(Refus::Epuise) => return Err(ErreurMasque::Epuise),
            Err(_) => return Err(ErreurMasque::Brule),
        };
        if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, etat) {
            restaurer(etat, avant);
            return Err(ErreurMasque::Ecriture(err.to_string()));
        }
        // Désormais la position est consommée, quoi qu'il arrive.
        let morceau = stockage::lire_morceau(c.disque, cles, &c.pair, Moitie::Emission, &etat.id, etat.sens_emission, etat.taille_e, position, CLE + l)
            .map_err(ErreurMasque::Inutilisable)?;
        let trame = chiffrer(&morceau, etat.sens_emission, position, &etat.id, &clair_texte(numero, c.maintenant_ms, texte));
        let depart = s.file.deposer(&trame, true).map_err(|m| ErreurMasque::Envoi(m.into()))?;
        let mut debut = [0u8; 8];
        debut.copy_from_slice(&trame[trame.len() - SCEAU..trame.len() - SCEAU + 8]);
        s.envoyes.push_back((position, debut, numero));
        if s.envoyes.len() > ENVOYES_MAX {
            s.envoyes.pop_front();
        }
        Ok(IssueEnvoi::SousMasque { numero, depart })
    }

    /// Écrase au mieux les blocs entièrement consommés d'une moitié, et avance `efface_*` en mémoire
    /// (écrit à l'écriture suivante). Un échec s'arrête au bloc raté : repris la fois suivante.
    fn effacer(&mut self, c: &mut Ctx<'_>, quelle: Moitie, id: Option<[u8; 16]>) {
        let (EtatCharge::Lu(etat), Some(cles)) = (&mut self.charge, c.cles()) else { return };
        if id.is_some_and(|id| id != etat.id) {
            return;
        }
        let nom = format!("{}.{}", cles.nom(&c.pair), quelle.suffixe());
        let blocs = match quelle {
            Moitie::Emission => etat.blocs_e_a_effacer(),
            Moitie::Reception => etat.blocs_r_a_effacer(),
        };
        for i in blocs {
            if let Err(err) = stockage::effacer_bloc(c.disque, &nom, i) {
                c.journal(format!("masque : bloc {i} non effacé ({err}), repris plus tard"));
                return;
            }
            match quelle {
                Moitie::Emission => etat.efface_e = i + 1,
                Moitie::Reception => etat.efface_r = i + 1,
            }
        }
    }

    fn etat_ui(&self) -> EtatUi {
        match &self.charge {
            EtatCharge::Absent | EtatCharge::Supprime => EtatUi::vide("aucun"),
            EtatCharge::Illisible(r) => EtatUi { raison: Some(r.clone()), exiger: true, ..EtatUi::vide("inutilisable") },
            EtatCharge::Inaccessible { raison, .. } => EtatUi::inaccessible(raison.clone()),
            EtatCharge::NonLu => EtatUi::inaccessible(PAS_OUVERTS.into()),
            EtatCharge::Lu(e) => {
                let base = EtatUi { exiger: e.exiger, role: role(e), ..EtatUi::vide("aucun") };
                if e.brule {
                    EtatUi { qualite: e.qualite, ..EtatUi { statut: "brule", ..base } }
                } else if e.complet() || e.presentes == EMISSION {
                    let statut = if e.complet() { "complet" } else { "emission-seule" };
                    EtatUi { reste_envoi: e.reste_envoi(), messages: e.messages_restants(), annonces: e.annonces_restantes(), qualite: e.qualite, statut, ..base }
                } else if e.presentes & RECEPTION != 0 {
                    EtatUi { statut: "reception-seule", ..base }
                } else {
                    // Première moitié encore en export : elle n'a pas été remise.
                    EtatUi::vide("aucun")
                }
            }
        }
    }

    fn regler_exiger(&mut self, c: &mut Ctx<'_>, actif: bool) -> Result<(), String> {
        let cles = c.cles().ok_or_else(|| ErreurMasque::CoffreFerme.to_string())?;
        match &mut self.charge {
            EtatCharge::Lu(e) => {
                if e.exiger == actif {
                    return Ok(());
                }
                let avant = e.clone();
                e.exiger = actif;
                stockage::ecrire_etat(c.disque, cles, &c.pair, e).map_err(|err| {
                    restaurer(e, avant);
                    format!("réglage non enregistré ({err}) : rien n'a changé")
                })
            }
            EtatCharge::Absent | EtatCharge::Supprime => Err("aucun masque avec cet ami".into()),
            EtatCharge::Illisible(r) => Err(texte_inutilisable(r)),
            EtatCharge::Inaccessible { raison, .. } => Err(texte_momentane(raison)),
            EtatCharge::NonLu => Err(texte_momentane(PAS_OUVERTS)),
        }
    }

    /// Suppression, d'un bout à l'autre sous le verrou. Les deux sens sont inscrits dans `importes` :
    /// ni le fichier resté sur ma clé ni celui de l'ami ne pourra revenir.
    fn supprimer(&mut self, c: &mut Ctx<'_>) -> Result<Vec<String>, String> {
        if self.en_cours {
            return Err(EN_COURS.into());
        }
        let mut phrases = Vec::new();
        let a_inscrire = match &self.charge {
            EtatCharge::Lu(e) => e.a_inscrire().to_vec(),
            EtatCharge::Illisible(_) => {
                let Some(cles) = c.cles() else { return Err(texte_momentane(PAS_OUVERTS)) };
                let ids = stockage::ids_lisibles(c.disque, cles, &c.pair);
                if ids.is_empty() {
                    phrases.push(DETRUIS_LA_CLE.to_owned());
                }
                ids
            }
            EtatCharge::Absent | EtatCharge::Supprime => return Ok(Vec::new()),
            EtatCharge::Inaccessible { raison, .. } => return Err(texte_momentane(raison)),
            EtatCharge::NonLu => return Err(texte_momentane(PAS_OUVERTS)),
        };
        let Some(cles) = c.cles() else { return Err(texte_momentane(PAS_OUVERTS)) };
        self.charge = EtatCharge::Supprime;
        if !a_inscrire.is_empty() {
            match stockage::ajouter_importes(c.disque, cles, &a_inscrire) {
                Ok(None) => {}
                Ok(Some(avis)) => phrases.insert(0, avis),
                Err(raison) => phrases.insert(
                    0,
                    format!("Ce masque n'a pas pu être noté comme supprimé ({raison}). Le fichier de transfert de {{nom}} ne doit plus jamais être importé : détruis la clé USB qui le porte."),
                ),
            }
        }
        phrases.extend(stockage::supprimer_tout(c.disque, &cles.nom(&c.pair)));
        self.apres_changement(c);
        Ok(phrases)
    }

    /// Création et import, section de départ : coffre ouvert, dossier réservé, rien en cours, état relu.
    fn depart_commun(&mut self, c: &mut Ctx<'_>) -> Result<Depart, String> {
        let Some(racine) = c.racine else { return Err(ErreurMasque::CoffreFerme.to_string()) };
        if let Err(raison) = &racine.verrou {
            return Err(raison.clone());
        }
        if self.en_cours {
            return Err(EN_COURS.into());
        }
        if matches!(self.charge, EtatCharge::Absent | EtatCharge::Supprime) {
            self.charge = EtatCharge::NonLu; // le disque est relu
        }
        self.charger(c, Relire::Non);
        if matches!(&self.charge, EtatCharge::Lu(e) if e.presentes & EXPORT != 0) {
            // Création précédente tuée par une panique : son export n'a jamais fini.
            self.export_interrompu(c);
        }
        match &self.charge {
            EtatCharge::Absent | EtatCharge::Supprime => Ok(Depart::Rien),
            EtatCharge::Lu(e) => Ok(Depart::Lu(e.id)),
            EtatCharge::Illisible(r) => Err(texte_inutilisable(r)),
            EtatCharge::Inaccessible { raison, .. } => Err(texte_momentane(raison)),
            EtatCharge::NonLu => Err(texte_momentane(PAS_OUVERTS)),
        }
    }

    /// `(départ, id, sens)` de la moitié à créer ; `en_cours` posé.
    fn depart_creation(&mut self, c: &mut Ctx<'_>) -> Result<(Depart, [u8; 16], u8), String> {
        let depart = self.depart_commun(c)?;
        let (id, sens) = match &self.charge {
            EtatCharge::Lu(e) if e.presentes == RECEPTION && !e.brule => {
                let cles = c.cles().ok_or_else(|| ErreurMasque::CoffreFerme.to_string())?;
                // Une moitié d'envoi orpheline que la lecture n'aurait pas pu retirer.
                stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Emission).map_err(|e| format!("masque non enregistré ({e}) : rien n'a été gardé"))?;
                (e.id, e.sens_emission)
            }
            EtatCharge::Lu(_) => return Err("ta moitié existe déjà : supprime d'abord ce masque pour en refaire un".into()),
            _ => {
                let mut id = [0u8; 16];
                alea::remplir(&mut id);
                (id, 0)
            }
        };
        self.en_cours = true;
        Ok((depart, id, sens))
    }

    fn depart_import(&mut self, c: &mut Ctx<'_>) -> Result<Depart, String> {
        let depart = self.depart_commun(c)?;
        if let EtatCharge::Lu(e) = &self.charge {
            if e.presentes & RECEPTION == 0 {
                let cles = c.cles().ok_or_else(|| ErreurMasque::CoffreFerme.to_string())?;
                stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Reception).map_err(|e| format!("masque non enregistré ({e}) : rien n'a été importé"))?;
            }
        }
        self.en_cours = true;
        Ok(depart)
    }

    fn meme_depart(&self, depart: Depart) -> bool {
        match (&self.charge, depart) {
            (EtatCharge::Absent | EtatCharge::Supprime, Depart::Rien) => true,
            (EtatCharge::Lu(e), Depart::Lu(id)) => e.id == id,
            _ => false,
        }
    }

    /// Création, section 2 : `.e`, puis l'état au bit 2 (« export en cours »).
    fn installer_emission(&mut self, c: &mut Ctx<'_>, depart: Depart, id: [u8; 16], sens: u8, moitie: &[u8], qualite: u8) -> Result<(), String> {
        if !self.meme_depart(depart) {
            return Err("le masque de cet ami a changé entre-temps : rien n'a été créé".into());
        }
        let cles = c.cles().ok_or_else(|| ErreurMasque::CoffreFerme.to_string())?;
        let taille = moitie.len() as u64;
        let mut neuf = match &self.charge {
            EtatCharge::Lu(e) if e.presentes == RECEPTION && !e.brule => {
                let mut n = e.clone();
                n.ajouter_emission(taille, qualite);
                n
            }
            EtatCharge::Lu(_) => return Err("le masque de cet ami a changé entre-temps : rien n'a été créé".into()),
            _ => Etat::nouveau_createur(id, taille, qualite, c.maintenant_ms / 1000),
        };
        if let Err(err) = stockage::ecrire_moitie(c.disque, cles, &c.pair, Moitie::Emission, &id, sens, moitie) {
            // Un fichier apparu depuis le départ n'est pas à nous : il reste intact.
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                if let Err(e) = stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Emission) {
                    c.journal(format!("moitié d'envoi non retirée : {e}"));
                }
            }
            return Err(format!("masque non enregistré ({err}) : rien n'a été gardé"));
        }
        if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, &mut neuf) {
            self.defaire_emission(c, neuf, false);
            return Err(format!("masque non enregistré ({err}) : rien n'a été gardé"));
        }
        self.charge = EtatCharge::Lu(neuf);
        Ok(())
    }

    /// Défait une création : l'état d'abord (sans la moitié d'envoi, ou supprimé s'il ne reste rien),
    /// puis `.e`, même si l'état n'a pas pu s'écrire. En mémoire, l'état sans moitié d'envoi.
    fn defaire_emission(&mut self, c: &mut Ctx<'_>, mut etat: Etat, installe: bool) {
        let Some(cles) = c.cles() else { return };
        let nom = cles.nom(&c.pair);
        if etat.retirer_emission() {
            if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, &mut etat) {
                c.journal(format!("état du masque non réécrit en défaisant la création : {err}"));
            }
            self.charge = EtatCharge::Lu(etat);
        } else {
            for suffixe in ["0", "1"] {
                if let Err(err) = c.disque.supprimer(&format!("{nom}.{suffixe}")) {
                    c.journal(format!("état du masque non supprimé en défaisant la création : {err}"));
                }
            }
            self.charge = EtatCharge::Supprime;
        }
        if let Err(err) = stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Emission) {
            c.journal(format!("moitié d'envoi non retirée en défaisant la création : {err}"));
        }
        if installe {
            self.apres_changement(c);
        }
    }

    /// Après l'échec de l'écriture sur la clé : défaire ce que la section 2 a installé, s'il est encore là.
    fn defaire_emission_installee(&mut self, c: &mut Ctx<'_>, id: [u8; 16]) {
        if let EtatCharge::Lu(e) = &self.charge {
            if e.id == id && e.presentes & EXPORT != 0 {
                let e = e.clone();
                self.defaire_emission(c, e, true);
            }
        }
    }

    /// Création, section 3 : le fichier est sur la clé ; le bit 2 est retiré, puis la session est prévenue.
    fn finir_creation(&mut self, c: &mut Ctx<'_>, id: [u8; 16], chemin: &Path) -> Result<(), String> {
        let encore = match &self.charge {
            EtatCharge::Lu(e) if e.id == id && e.presentes & EXPORT != 0 => Some(e.clone()),
            _ => None,
        };
        let Some(mut fini) = encore else {
            // Défensif : la suppression est refusée pendant une création, et un export interrompu n'est pas
            // traité tant qu'elle dure. Si on arrive ici quand même, un fichier resté sur la clé se dit.
            let mut texte = String::from("masque supprimé pendant sa création : rien n'a été gardé");
            if transfert::effacer_source(chemin).is_err() {
                texte.push_str(". Le fichier resté sur la clé est inutilisable sans code : efface-le.");
            }
            return Err(texte);
        };
        let cles = c.cles().ok_or_else(|| ErreurMasque::CoffreFerme.to_string())?;
        fini.export_fini();
        if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, &mut fini) {
            self.defaire_emission(c, fini, true);
            let mut texte = format!("Ta moitié du masque avec {{nom}} n'a pas pu être enregistrée jusqu'au bout ({err}) : elle a été retirée. Recrée-la.");
            if transfert::effacer_source(chemin).is_err() {
                texte.push_str(" Le fichier resté sur la clé est inutilisable sans code : efface-le.");
            }
            return Err(texte);
        }
        self.charge = EtatCharge::Lu(fini);
        self.apres_changement(c);
        Ok(())
    }

    /// Import, section 2 : compatibilité, `.r`, état, liste des imports. Rend l'avis éventuel.
    fn installer_reception(&mut self, c: &mut Ctx<'_>, depart: Depart, contenu: &transfert::Contenu) -> Result<Option<String>, String> {
        if !self.meme_depart(depart) {
            return Err("le masque de cet ami a changé entre-temps : rien n'a été importé".into());
        }
        let cles = c.cles().ok_or_else(|| ErreurMasque::CoffreFerme.to_string())?;
        let entree = (contenu.id, contenu.sens);
        match stockage::lire_importes(c.disque, cles) {
            Importes::Inaccessible(r) => return Err(format!("la liste des masques déjà importés ne se lit pas ({r}) : réessaie, rien n'a été importé")),
            Importes::Liste(l) if l.contains(&entree) => return Err(DEJA_IMPORTE.into()),
            _ => {}
        }
        let taille = contenu.moitie.len() as u64;
        let (ancien, mut neuf) = match &self.charge {
            EtatCharge::Lu(e) if e.presentes == EMISSION && e.id == contenu.id && contenu.sens == 1 - e.sens_emission && !e.brule => {
                let mut n = e.clone();
                n.ajouter_reception(taille);
                (Some(e.clone()), n)
            }
            EtatCharge::Lu(e) if e.presentes & RECEPTION != 0 && e.id == contenu.id => return Err(DEJA_IMPORTE.into()),
            EtatCharge::Lu(_) => return Err("vous avez chacun commencé un masque différent : supprimez le vôtre, puis importez le sien".into()),
            _ => (None, Etat::nouveau_destinataire(contenu.id, contenu.sens, taille, c.maintenant_ms / 1000)),
        };
        if let Err(err) = stockage::ecrire_moitie(c.disque, cles, &c.pair, Moitie::Reception, &contenu.id, contenu.sens, &contenu.moitie) {
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                if let Err(e) = stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Reception) {
                    c.journal(format!("moitié reçue non retirée : {e}"));
                }
            }
            return Err(format!("masque non enregistré ({err}) : rien n'a été importé"));
        }
        if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, &mut neuf) {
            self.defaire_reception(c, ancien, neuf.compteur);
            return Err(format!("masque non enregistré ({err}) : rien n'a été importé"));
        }
        self.charge = EtatCharge::Lu(neuf);
        let note = match stockage::ajouter_importes(c.disque, cles, &[entree]) {
            Ok(avis) => avis,
            Err(r) => Some(format!(
                "La liste des masques déjà importés n'a pas pu être enregistrée ({r}). Ce masque refuse quand même un second import ; l'inscription sera refaite à sa suppression."
            )),
        };
        self.apres_changement(c);
        Ok(note)
    }

    /// Défait un import : l'état d'avant (ou plus d'état), puis `.r`.
    fn defaire_reception(&mut self, c: &mut Ctx<'_>, ancien: Option<Etat>, compteur: u64) {
        let Some(cles) = c.cles() else { return };
        let nom = cles.nom(&c.pair);
        match ancien {
            Some(mut e) => {
                e.compteur = e.compteur.max(compteur);
                if let Err(err) = stockage::ecrire_etat(c.disque, cles, &c.pair, &mut e) {
                    c.journal(format!("état du masque non réécrit en défaisant l'import : {err}"));
                }
                self.charge = EtatCharge::Lu(e);
            }
            None => {
                for suffixe in ["0", "1"] {
                    if let Err(err) = c.disque.supprimer(&format!("{nom}.{suffixe}")) {
                        c.journal(format!("état du masque non supprimé en défaisant l'import : {err}"));
                    }
                }
                self.charge = EtatCharge::Supprime;
            }
        }
        if let Err(err) = stockage::supprimer_moitie(c.disque, cles, &c.pair, Moitie::Reception) {
            c.journal(format!("moitié reçue non retirée en défaisant l'import : {err}"));
        }
    }
}

// ---- Vers l'interface ----

/// Un événement par avis, dans l'ordre. `peer` est l'identité authentifiée du lien, ou l'ami de la commande.
pub(crate) fn signaler(s: &dyn Signaler, pair: &[u8; 32], avis: Vec<Avis>) {
    let peer = crate::tunnel::etat::code_de(pair);
    for a in avis {
        match a {
            Avis::Texte { texte, numero, envoye_le, manquants, marque_ecrite } => s.signaler(
                "ghost-chat-masque",
                serde_json::json!({
                    "peer": peer, "text": texte, "num": numero, "envoyeLe": envoye_le, "manquants": manquants, "marqueEcrite": marque_ecrite,
                }),
            ),
            a => s.signaler("ghost-masque", a.charge(&peer)),
        }
    }
}

fn motif_lisible(motif: Refus) -> &'static str {
    match motif {
        Refus::Sceau => "sceau faux (message altéré, ou masques différents)",
        Refus::SousLaMarque | Refus::Desordre => "déjà reçu, ou arrivé dans le désordre",
        Refus::HorsZone => "il ne correspond à aucun masque en service ici avec cet ami",
        Refus::MasqueIllisible => "ta copie du masque est illisible à cet endroit",
        _ => "message mal formé",
    }
}

const TEXTE_RESTAURATION: &str = "⚠️ Ton profil a été restauré ou copié : ta moitié d'envoi pour {nom} ne peut plus servir sans risque de réemploi. Elle est désactivée. Ce masque ne peut plus servir : supprimez-le tous les deux et refaites-en un ensemble. Ce blocage peut aussi être provoqué par {nom} lui-même ou par quiconque détient le masque.";

impl Avis {
    /// `quoi` de l'événement `ghost-masque`.
    fn quoi(&self) -> &'static str {
        match self {
            Avis::Attente { .. } => "attente",
            Avis::Pret { .. } => "pret",
            Avis::Absent { .. } => "absent",
            Avis::Inutilisable { .. } => "inutilisable",
            Avis::Restauration => "restauration",
            Avis::AmiRestaure => "pair-restaure",
            Avis::NonRecus { .. } => "non-recus",
            Avis::Manquants { .. } => "manquants",
            Avis::ManquantArrive => "non-recus-corrige",
            Avis::RefusMasque { .. } | Avis::RefusChat | Avis::RefusAnonyme => "refus",
            Avis::RefuseParLAmi => "refuse-par-l-ami",
            Avis::TexteRefuse { .. } => "texte-refuse",
            Avis::ResteBas { .. } => "reste-bas",
            Avis::EtatBas { .. } => "etat-bas",
            Avis::ZoneReemployee => "zone-reemployee",
            Avis::EtatNonEcrit { .. } => "etat-non-ecrit",
            Avis::AnnonceNonEcrite { .. } => "annonce-non-ecrite",
            Avis::ExportInterrompu => "export-interrompu",
            Avis::Coupure { .. } => "coupure",
            Avis::Texte { .. } => "texte",
            Avis::Journal(_) => "journal",
        }
    }

    /// La phrase, rédigée ici ; `{nom}` est laissé à l'interface, les autres marqueurs sont remplis.
    fn texte(&self) -> String {
        match self {
            Avis::Attente { .. } => "Masque avec {nom} : échange d'état en cours.".into(),
            Avis::Pret { .. } => "Masque avec {nom} : échange d'état terminé.".into(),
            Avis::Absent { .. } | Avis::Texte { .. } => String::new(),
            Avis::Inutilisable { raison } => format!(
                "⚠️ Masque avec {{nom}} illisible ({raison}) : aucun texte ne part vers {{nom}}, et les siens sont refusés. Ouvre 🎭 à côté de son nom pour savoir quoi faire."
            ),
            Avis::Restauration => TEXTE_RESTAURATION.into(),
            Avis::AmiRestaure => "⚠️ {nom} semble avoir restauré son profil : sa moitié du masque est désactivée chez lui. Ce masque ne peut plus servir : supprimez-le tous les deux et refaites-en un ensemble. (Cet avis peut aussi venir d'un attaquant qui détient un morceau du masque.)".into(),
            Avis::NonRecus { n: 1 } => "⚠️ 1 de tes messages sous masque n'est pas arrivé chez {nom} (perdu, supprimé en route, ou interrompu par un arrêt de l'appli).".into(),
            Avis::NonRecus { n } => format!("⚠️ {n} de tes messages sous masque ne sont pas arrivés chez {{nom}} (perdus, supprimés en route, ou interrompus par un arrêt de l'appli)."),
            Avis::Manquants { n: 1 } => "⚠️ 1 message de {nom} ne t'est jamais parvenu (perdu ou supprimé en route).".into(),
            Avis::Manquants { n } => format!("⚠️ {n} messages de {{nom}} ne te sont jamais parvenus (perdus ou supprimés en route)."),
            Avis::ManquantArrive => "Finalement, un message de {nom} signalé comme perdu est arrivé.".into(),
            Avis::RefusMasque { motif } => format!(
                "⚠️ Un message sous masque, au nom de {{nom}}, a été refusé et n'est pas affiché : {}. Si ça se répète, vérifiez en personne que vous avez le même masque.",
                motif_lisible(*motif)
            ),
            Avis::RefusChat => "⚠️ Un message NON protégé par le masque, au nom de {nom}, a été refusé et n'est pas affiché : tu as un masque avec cet ami. Ça peut être un attaquant ; si {nom} a perdu son masque, refaites-en un.".into(),
            Avis::RefusAnonyme => "⚠️ Un message sous masque, au nom de {nom}, n'est pas affiché : cette session a été ouverte coffre fermé. Ouvre ton coffre, puis reconnectez-vous.".into(),
            Avis::RefuseParLAmi => "Selon son appli, {nom} a refusé ton dernier message NON protégé par le masque : il ne l'a pas lu. (Avis non authentifié.)".into(),
            Avis::TexteRefuse { numero } => format!("Selon son appli, {{nom}} a refusé ton message sous masque n° {numero} : il ne l'a pas lu. (Avis non authentifié.)"),
            Avis::ResteBas { messages, .. } => format!("🎭 Il reste moins de 10 % de ta moitié du masque avec {{nom}} (environ {messages} messages). Refaites un masque bientôt."),
            Avis::EtatBas { annonces } => format!("🎭 Il reste moins de 10 % de la zone d'état de ton masque avec {{nom}} (environ {annonces} ouvertures de session). Refaites un masque bientôt."),
            Avis::ZoneReemployee => "⚠️ Une annonce de masque au nom de {nom} a été refusée : elle réemploie une zone du masque déjà utilisée. {nom} a peut-être restauré un ancien profil, ou quelqu'un détient un morceau du masque. Si ça se répète, supprimez ce masque et refaites-en un.".into(),
            Avis::EtatNonEcrit { raison } => format!("⚠️ L'état du masque avec {{nom}} n'a pas pu être enregistré ({raison}). Rien n'est perdu pour l'instant ; après un redémarrage, ghost link revérifiera tout auprès de {{nom}}."),
            Avis::AnnonceNonEcrite { raison } => format!("⚠️ L'état du masque avec {{nom}} n'a pas pu être enregistré ({raison}) : ta réponse à {{nom}} n'est pas partie. ghost link réessaie ; en attendant, ni toi ni {{nom}} ne pouvez écrire sous masque."),
            Avis::ExportInterrompu => "⚠️ Ta moitié du masque avec {nom} n'a pas été écrite jusqu'au bout sur la clé (arrêt pendant l'écriture) : recrée-la. Le fichier éventuellement resté sur la clé est inutilisable sans code : efface-le.".into(),
            Avis::Coupure { cause: CauseCoupure::SceauxFaux } => "⚠️ Session avec {nom} coupée : 3 messages au sceau faux. Quelqu'un perturbe peut-être la connexion, ou vos masques ne correspondent plus.".into(),
            Avis::Coupure { cause: CauseCoupure::TextesRefuses } => "⚠️ Session avec {nom} coupée : trop de messages sous masque refusés (déjà reçus, mal formés ou hors du masque). Quelqu'un perturbe peut-être la connexion, ou vos masques ne correspondent plus.".into(),
            Avis::Coupure { cause: CauseCoupure::StatutsEnAttente } => "⚠️ Session avec {nom} coupée : trop de réponses de ton appli attendaient leur départ. Reconnectez-vous.".into(),
            Avis::Journal(t) => t.clone(),
        }
    }

    /// Charge de `ghost-masque` : `peer`, `quoi`, `texte`, et les champs propres à l'avis.
    fn charge(&self, peer: &str) -> serde_json::Value {
        let mut v = serde_json::json!({ "peer": peer, "quoi": self.quoi(), "texte": self.texte() });
        let plus = match self {
            Avis::Attente { rang } => serde_json::json!({ "rang": rang }),
            Avis::Pret { rang, reste, messages } => serde_json::json!({ "rang": rang, "reste": reste, "messages": messages }),
            Avis::Absent { raison } => serde_json::json!({ "raison": raison }),
            Avis::NonRecus { n } | Avis::Manquants { n } => serde_json::json!({ "n": n }),
            Avis::TexteRefuse { numero } => serde_json::json!({ "numero": numero }),
            Avis::ResteBas { reste, messages } => serde_json::json!({ "reste": reste, "messages": messages }),
            Avis::EtatBas { annonces } => serde_json::json!({ "annonces": annonces }),
            _ => serde_json::json!({}),
        };
        if let (Some(v), serde_json::Value::Object(plus)) = (v.as_object_mut(), plus) {
            v.extend(plus);
        }
        v
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::masque::format::{Annonce, MOITIES, SURCOUT_TRAME, TEXTE_MIN};
    use crate::masque::stockage::tests::{moitie, Geste, Memoire, Panne};
    use crate::masque::transfert::tests::Cle;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    /// Celui qui coupe pour le masque le sait déjà (avis `coupure`) ; celui qui subit lit le motif
    /// sur la fermeture, sur une vraie connexion QUIC locale.
    #[tokio::test]
    async fn p9_motif_masque_chez_celui_qui_subit() {
        const ALPN: &[u8] = b"ghost-link/test-masque/1";
        let point = || async {
            crate::net::regler_tls(iroh::Endpoint::builder(iroh::endpoint::presets::Minimal))
                .relay_mode(iroh::RelayMode::Disabled)
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .unwrap()
        };
        let (a, b) = (point().await, point().await);
        let (la, lb) = crate::tunnel::lien::relier_identifie(&a, &b, ALPN).await;
        FileSortie::fermer(&la);
        tokio::time::timeout(Duration::from_secs(10), lb.closed()).await.expect("le lien de B ne s'est pas fermé");
        assert_eq!(lb.motif_de_coupure(), Some("masque"), "B subit la coupure : il doit en lire le motif");
        assert_eq!(la.motif_de_coupure(), None, "A a coupé lui-même : c'est son avis qui parle");
        a.close().await;
        b.close().await;
    }

    // ---- Banc : deux `Masques` en mémoire, une horloge commune, des files en mémoire ----

    const A: [u8; 32] = [0xA1; 32];
    const B: [u8; 32] = [0xB2; 32];
    const ID: [u8; 16] = [7; 16];
    const T: u64 = MOITIES[0];
    const OCCUPE: &str = "une autre fenêtre de ghost link utilise tes masques";
    const PAS_UNE_CLE: &str = "seule une clé USB (support amovible) est acceptée";

    /// Millisecondes écoulées, lues par les DEUX fermetures : avancer le banc avance les deux horloges.
    #[derive(Clone)]
    pub(crate) struct Horloge {
        ms: Arc<AtomicU64>,
        base: Instant,
    }

    impl Horloge {
        pub(crate) fn neuve() -> Self {
            Horloge { ms: Arc::new(AtomicU64::new(0)), base: Instant::now() }
        }
        pub(crate) fn avancer(&self, d: Duration) {
            self.ms.fetch_add(d.as_millis() as u64, Ordering::SeqCst);
        }
        #[allow(clippy::type_complexity)]
        fn fermetures(&self) -> (Box<dyn Fn() -> Instant + Send + Sync>, Box<dyn Fn() -> u64 + Send + Sync>) {
            let (a, b, base) = (self.ms.clone(), self.ms.clone(), self.base);
            (
                Box::new(move || base + Duration::from_millis(a.load(Ordering::SeqCst))),
                Box::new(move || 1_700_000_000_000 + b.load(Ordering::SeqCst)),
            )
        }
    }

    /// La file d'un lien : trames dans l'ordre, refus injectable, fermeture notée.
    #[derive(Default)]
    struct FileMemoire {
        trames: Mutex<VecDeque<(Vec<u8>, bool)>>,
        refus: AtomicUsize,
        fermee: AtomicUsize,
    }

    impl FileMemoire {
        fn refuser_prochains(&self, n: usize) {
            self.refus.store(n, Ordering::SeqCst);
        }
        fn prendre(&self) -> Option<Vec<u8>> {
            self.trames.lock().unwrap().pop_front().map(|(t, _)| t)
        }
        fn vider(&self) -> Vec<Vec<u8>> {
            self.trames.lock().unwrap().drain(..).map(|(t, _)| t).collect()
        }
        fn types(&self) -> Vec<u8> {
            self.trames.lock().unwrap().iter().map(|(t, _)| t[0]).collect()
        }
        fn fermetures(&self) -> usize {
            self.fermee.load(Ordering::SeqCst)
        }
    }

    impl FileSortie for FileMemoire {
        fn deposer(&self, trame: &[u8], conversation: bool) -> Result<oneshot::Receiver<()>, &'static str> {
            let refus = self.refus.load(Ordering::SeqCst);
            if refus > 0 {
                self.refus.store(refus - 1, Ordering::SeqCst);
                return Err("file pleine");
            }
            self.trames.lock().unwrap().push_back((trame.to_vec(), conversation));
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(());
            Ok(rx)
        }
        fn fermer(&self) {
            self.fermee.fetch_add(1, Ordering::SeqCst);
        }
    }

    static LIENS: AtomicUsize = AtomicUsize::new(1);

    /// Un pair : son gestionnaire, son disque, son ami, la file de son lien vers l'ami.
    struct Cote {
        m: Arc<Masques>,
        disque: Memoire,
        moi: [u8; 32],
        ami: [u8; 32],
        secret: u8,
        h: Horloge,
        file: Arc<FileMemoire>,
        lien: usize,
        garde: Option<GardeSession>,
    }

    fn secret(octet: u8) -> Secret<32> {
        Secret::depuis(&[octet; 32]).unwrap()
    }

    fn non_active(h: &Horloge, disque: &Memoire) -> Arc<Masques> {
        let (horloge, mur) = h.fermetures();
        Masques::en_memoire(disque.clone(), horloge, mur)
    }

    /// Lâche un gestionnaire pour en recréer un sur le même disque : ses tâches de fond (effacement après
    /// brûlure) vont d'abord au bout, sans délai ni attente à l'aveugle. Il doit alors être le dernier à
    /// tenir le gestionnaire : sinon le verrou du dossier resterait pris, et le suivant serait refusé.
    async fn lacher(m: Arc<Masques>) {
        m.finir_taches().await;
        assert!(Arc::try_unwrap(m).is_ok(), "quelqu'un tient encore l'ancien gestionnaire (et son verrou)");
    }

    async fn cote(moi: [u8; 32], ami: [u8; 32], octet: u8, h: &Horloge) -> Cote {
        let disque = Memoire::default();
        let m = non_active(h, &disque);
        m.activer(secret(octet), moi).await.0.unwrap();
        disque.appels();
        Cote { m, disque, moi, ami, secret: octet, h: h.clone(), file: Arc::new(FileMemoire::default()), lien: 0, garde: None }
    }

    async fn banc() -> (Cote, Cote) {
        let h = Horloge::neuve();
        (cote(A, B, 1, &h).await, cote(B, A, 2, &h).await)
    }

    impl Cote {
        fn cles(&self) -> &Cles {
            &self.m.racine.get().unwrap().cles
        }
        fn nom(&self, ami: &[u8; 32]) -> String {
            self.cles().nom(ami)
        }
        /// Écrit les moitiés présentes et l'état, par les fonctions de `stockage`.
        fn installer(&self, ami: [u8; 32], etat: &mut Etat, e: Option<&[u8]>, r: Option<&[u8]>) {
            let (d, c) = (&self.disque, self.cles());
            if let Some(e) = e {
                stockage::ecrire_moitie(d, c, &ami, Moitie::Emission, &etat.id, etat.sens_emission, e).unwrap();
            }
            if let Some(r) = r {
                stockage::ecrire_moitie(d, c, &ami, Moitie::Reception, &etat.id, 1 - etat.sens_emission, r).unwrap();
            }
            stockage::ecrire_etat(d, c, &ami, etat).unwrap();
            self.disque.journal();
            self.disque.appels();
        }
        /// Redémarrage : le gestionnaire est lâché puis recréé et réactivé sur le même disque.
        async fn redemarrer(&mut self) {
            self.garde = None;
            let ancien = std::mem::replace(&mut self.m, non_active(&self.h, &self.disque));
            lacher(ancien).await;
            self.m.activer(secret(self.secret), self.moi).await.0.unwrap();
        }
        async fn ouvrir(&mut self) -> Vec<Avis> {
            self.file = Arc::new(FileMemoire::default());
            self.lien = LIENS.fetch_add(1, Ordering::SeqCst);
            let (garde, avis) = self.m.ouvrir_session(self.ami, self.lien, self.file.clone()).await;
            self.garde = Some(garde);
            avis
        }
        async fn recevoir(&self, trame: &[u8]) -> Vec<Avis> {
            self.m.recevoir(self.ami, self.lien, trame).await
        }
        async fn envoyer(&self, texte: &str) -> (Result<IssueEnvoi, ErreurMasque>, Vec<Avis>) {
            self.m.envoyer_texte(self.ami, self.lien, texte).await
        }
        async fn tic(&self) -> Vec<Avis> {
            self.m.tic(self.ami, self.lien).await
        }
        fn avec<R>(&self, f: impl FnOnce(&mut Dedans) -> R) -> R {
            f(&mut self.m.pair(&self.ami).verrou())
        }
        fn echange<R>(&self, f: impl FnOnce(&mut Echange) -> R) -> R {
            let lien = self.lien;
            self.avec(|d| f(d.sessions.get_mut(&lien).unwrap().echange.as_mut().unwrap()))
        }
        fn session<R>(&self, f: impl FnOnce(&mut Session) -> R) -> R {
            let lien = self.lien;
            self.avec(|d| f(d.sessions.get_mut(&lien).unwrap()))
        }
        fn etat(&self) -> Etat {
            self.avec(|d| match &d.charge {
                EtatCharge::Lu(e) => e.clone(),
                _ => panic!("état non lu"),
            })
        }
        fn etat_disque(&self, ami: [u8; 32]) -> Etat {
            match stockage::lire_etat(&self.disque, self.cles(), &ami) {
                Lecture::Lu { etat, .. } => etat,
                l => panic!("{l:?}"),
            }
        }
        fn permis(&self) -> bool {
            self.echange(|e| e.envoi_permis())
        }
        async fn statut(&self) -> &'static str {
            self.m.etat_ui(self.ami).await.0.statut
        }
    }

    fn autre_moitie(taille: u64) -> Vec<u8> {
        moitie(taille).iter().map(|o| o ^ 0x5a).collect()
    }

    /// Les deux moitiés et l'état complet des deux côtés : A a créé (sens 0), B est le destinataire.
    fn masque_de_test(a: &Cote, b: &Cote, taille: u64) {
        masque_de_test_id(a, b, taille, ID);
    }

    fn masque_de_test_id(a: &Cote, b: &Cote, taille: u64, id: [u8; 16]) {
        let (ma, mb) = (moitie(taille), autre_moitie(taille));
        let mut ea = Etat::nouveau_createur(id, taille, 1, 1_700_000_000);
        ea.export_fini();
        ea.ajouter_reception(taille);
        a.installer(b.moi, &mut ea, Some(&ma), Some(&mb));
        let mut eb = Etat::nouveau_destinataire(id, 0, taille, 1_700_000_000);
        eb.ajouter_emission(taille, 1);
        eb.export_fini();
        b.installer(a.moi, &mut eb, Some(&mb), Some(&ma));
    }

    /// Passe la première trame de la file de `de` à `vers`.
    async fn livrer(de: &Cote, vers: &Cote) -> Option<Vec<Avis>> {
        let t = de.file.prendre()?;
        Some(vers.recevoir(&t).await)
    }

    /// Livre dans les deux sens jusqu'à ce que les files soient vides (plafonné).
    async fn pomper(a: &Cote, b: &Cote) -> Vec<Avis> {
        let mut avis = Vec::new();
        for _ in 0..200 {
            let (x, y) = (livrer(a, b).await, livrer(b, a).await);
            if x.is_none() && y.is_none() {
                return avis;
            }
            avis.extend(x.into_iter().flatten().chain(y.into_iter().flatten()));
        }
        panic!("les files ne se vident pas");
    }

    /// Une moitié complète et son état d'un seul côté (`createur` : sens 0), corrigé par `f` avant l'écriture.
    fn installer_un_cote(c: &Cote, createur: bool, taille: u64, f: impl FnOnce(&mut Etat)) {
        let (ma, mb) = (moitie(taille), autre_moitie(taille));
        if createur {
            let mut e = Etat::nouveau_createur(ID, taille, 1, 1_700_000_000);
            e.export_fini();
            e.ajouter_reception(taille);
            f(&mut e);
            c.installer(c.ami, &mut e, Some(&ma), Some(&mb));
        } else {
            let mut e = Etat::nouveau_destinataire(ID, 0, taille, 1_700_000_000);
            e.ajouter_emission(taille, 1);
            e.export_fini();
            f(&mut e);
            c.installer(c.ami, &mut e, Some(&mb), Some(&ma));
        }
    }

    /// Pour les tests de `net.rs` : un gestionnaire activé en mémoire, face à un ami, sur une horloge donnée.
    pub(crate) struct CoteNet(Cote);

    pub(crate) async fn cote_net(moi: [u8; 32], ami: [u8; 32], octet: u8, h: &Horloge) -> CoteNet {
        CoteNet(cote(moi, ami, octet, h).await)
    }

    impl CoteNet {
        pub(crate) fn m(&self) -> Arc<Masques> {
            self.0.m.clone()
        }
        /// Masque complet entre les deux, `self` créateur ; « exiger » vrai des deux côtés.
        pub(crate) fn masque_avec(&self, ami: &CoteNet) {
            masque_de_test(&self.0, &ami.0, T);
        }
        /// Masque complet de ce seul côté, état corrigé par `f`.
        pub(crate) fn masque_seul(&self, createur: bool, f: impl FnOnce(&mut Etat)) {
            installer_un_cote(&self.0, createur, T, f);
        }
        /// Sessions de masque ouvertes avec l'ami.
        pub(crate) fn sessions(&self) -> usize {
            self.0.avec(|d| d.sessions.len())
        }
        /// Un avis gardé pour la prochaine opération sur l'ami : la voir passer prouve qu'une opération a eu lieu.
        pub(crate) fn differer(&self, avis: Avis) {
            self.0.m.pair(&self.0.ami).differer(vec![avis]);
        }
    }

    async fn prets() -> (Cote, Cote) {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        pomper(&a, &b).await;
        assert!(a.permis() && b.permis(), "les deux échanges finissent");
        (a, b)
    }

    /// Générateur simulé : splitmix64, qui passe les tests de santé ; compte ses appels.
    struct FauxMateriel {
        appels: Arc<AtomicUsize>,
        i: u64,
    }

    impl FauxMateriel {
        fn neuf() -> (Box<dyn Materiel>, Arc<AtomicUsize>) {
            let appels = Arc::new(AtomicUsize::new(0));
            (Box::new(FauxMateriel { appels: appels.clone(), i: 0 }), appels)
        }
    }

    impl Materiel for FauxMateriel {
        fn disponible(&self) -> bool {
            self.appels.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn mot(&mut self) -> Option<u64> {
            self.appels.fetch_add(1, Ordering::SeqCst);
            self.i += 1;
            let mut z = 0x1234_5678_u64.wrapping_add(self.i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            Some(z ^ (z >> 31))
        }
    }

    fn panne(geste: Geste, suffixe: &'static str, fois: usize, code: i32) -> Panne {
        Panne { geste, suffixe, sauter: 0, fois, apres: false, code }
    }

    fn statuts(file: &FileMemoire) -> Vec<(u8, [u8; 16])> {
        file.vider().iter().filter(|t| t[0] == KIND_MASQUE_STATUT).map(|t| lire_statut(t).unwrap()).collect()
    }

    fn est_inutilisable(avis: &[Avis], debut: &str) -> bool {
        avis.iter().any(|x| matches!(x, Avis::Inutilisable { raison } if raison.starts_with(debut)))
    }

    // ---- Contrat ----

    #[test]
    fn p9_erreurs_du_masque_au_contrat() {
        let cas = [
            (ErreurMasque::Attente, "MASQUE_ATTENTE:"),
            (ErreurMasque::Epuise, "MASQUE_EPUISE:"),
            (ErreurMasque::Brule, "MASQUE_BRULE:"),
            (ErreurMasque::TropLong(1_535), "MASQUE_TROP_LONG:1"),
            (ErreurMasque::TropLong(1_024), "MASQUE_TROP_LONG:1"),
            (ErreurMasque::TropLong(1_023), "MASQUE_TROP_LONG:0"),
            (ErreurMasque::Inutilisable("état abîmé".into()), "MASQUE_INUTILISABLE:état abîmé"),
            (ErreurMasque::AbsentChezLAmi(2), "MASQUE_ABSENT_CHEZ_L_AMI:2"),
            (ErreurMasque::Ecriture("disque plein".into()), "MASQUE_ECRITURE:disque plein"),
            (ErreurMasque::Envoi("file pleine".into()), "file pleine"),
            (ErreurMasque::Autre("erreur interne pendant l'envoi sous masque".into()), "erreur interne pendant l'envoi sous masque"),
            (ErreurMasque::CoffreFerme, "MASQUE_COFFRE: ouvre ton coffre : c'est lui qui garde la clé de tes masques."),
        ];
        for (e, attendu) in cas {
            assert_eq!(e.to_string(), attendu);
        }
    }

    #[derive(Default)]
    struct Collecteur(Mutex<Vec<(String, serde_json::Value)>>);

    impl Signaler for Collecteur {
        fn signaler(&self, nom: &str, valeur: serde_json::Value) {
            self.0.lock().unwrap().push((nom.to_owned(), valeur));
        }
    }

    #[test]
    fn p9_avis_au_contrat() {
        let tous = vec![
            Avis::Attente { rang: 4 },
            Avis::Pret { rang: 5, reste: 491_520, messages: 1_706 },
            Avis::Absent { raison: 2 },
            Avis::Inutilisable { raison: "état abîmé".into() },
            Avis::Restauration,
            Avis::AmiRestaure,
            Avis::NonRecus { n: 1 },
            Avis::NonRecus { n: 3 },
            Avis::Manquants { n: 1 },
            Avis::Manquants { n: 2 },
            Avis::ManquantArrive,
            Avis::RefusMasque { motif: Refus::Sceau },
            Avis::RefusChat,
            Avis::RefusAnonyme,
            Avis::RefuseParLAmi,
            Avis::TexteRefuse { numero: 12 },
            Avis::ResteBas { reste: 40_000, messages: 138 },
            Avis::EtatBas { annonces: 30 },
            Avis::ZoneReemployee,
            Avis::EtatNonEcrit { raison: "disque plein".into() },
            Avis::AnnonceNonEcrite { raison: "disque plein".into() },
            Avis::ExportInterrompu,
            Avis::Coupure { cause: CauseCoupure::SceauxFaux },
            Avis::Coupure { cause: CauseCoupure::TextesRefuses },
            Avis::Coupure { cause: CauseCoupure::StatutsEnAttente },
            Avis::Journal("trame ignorée".into()),
            Avis::Texte { texte: "salut {nom}".into(), numero: 3, envoye_le: 1_700_000_000_123, manquants: 1, marque_ecrite: false },
        ];
        let s = Collecteur::default();
        signaler(&s, &A, tous);
        let ev = s.0.into_inner().unwrap();
        let peer = crate::tunnel::etat::code_de(&A);
        let quoi: Vec<&str> = ev.iter().map(|(_, v)| v["quoi"].as_str().unwrap_or("")).collect();
        assert_eq!(
            quoi,
            [
                "attente", "pret", "absent", "inutilisable", "restauration", "pair-restaure", "non-recus", "non-recus", "manquants", "manquants",
                "non-recus-corrige", "refus", "refus", "refus", "refuse-par-l-ami", "texte-refuse", "reste-bas", "etat-bas", "zone-reemployee",
                "etat-non-ecrit", "annonce-non-ecrite", "export-interrompu", "coupure", "coupure", "coupure", "journal", ""
            ]
        );
        for (nom, v) in &ev[..ev.len() - 1] {
            assert_eq!(nom, "ghost-masque");
            assert_eq!(v["peer"], peer.as_str());
            let attendues: &[&str] = match v["quoi"].as_str().unwrap() {
                "attente" => &["peer", "quoi", "rang", "texte"],
                "pret" => &["messages", "peer", "quoi", "rang", "reste", "texte"],
                "absent" => &["peer", "quoi", "raison", "texte"],
                "non-recus" | "manquants" => &["n", "peer", "quoi", "texte"],
                "texte-refuse" => &["numero", "peer", "quoi", "texte"],
                "reste-bas" => &["messages", "peer", "quoi", "reste", "texte"],
                "etat-bas" => &["annonces", "peer", "quoi", "texte"],
                _ => &["peer", "quoi", "texte"],
            };
            let mut cles: Vec<&str> = v.as_object().unwrap().keys().map(|c| c.as_str()).collect();
            cles.sort_unstable();
            assert_eq!(cles, attendues, "{v}");
            let texte = v["texte"].as_str().unwrap();
            if v["quoi"] == "absent" {
                assert_eq!(texte, "", "l'interface compose la phrase d'après la raison");
            } else {
                assert!(!texte.is_empty(), "{v}");
            }
        }
        assert_eq!((ev[1].1["rang"].as_u64(), ev[1].1["reste"].as_u64(), ev[1].1["messages"].as_u64()), (Some(5), Some(491_520), Some(1_706)));
        assert_eq!(ev[2].1["raison"].as_u64(), Some(2));
        assert_eq!(ev[0].1["texte"], "Masque avec {nom} : échange d'état en cours.");
        assert_eq!(
            ev[3].1["texte"],
            "⚠️ Masque avec {nom} illisible (état abîmé) : aucun texte ne part vers {nom}, et les siens sont refusés. Ouvre 🎭 à côté de son nom pour savoir quoi faire."
        );
        assert_eq!(ev[4].1["texte"], TEXTE_RESTAURATION);
        assert_eq!(ev[6].1["texte"], "⚠️ 1 de tes messages sous masque n'est pas arrivé chez {nom} (perdu, supprimé en route, ou interrompu par un arrêt de l'appli).");
        assert_eq!(ev[7].1["texte"], "⚠️ 3 de tes messages sous masque ne sont pas arrivés chez {nom} (perdus, supprimés en route, ou interrompus par un arrêt de l'appli).");
        assert_eq!(ev[9].1["texte"], "⚠️ 2 messages de {nom} ne te sont jamais parvenus (perdus ou supprimés en route).");
        assert_eq!(
            ev[11].1["texte"],
            "⚠️ Un message sous masque, au nom de {nom}, a été refusé et n'est pas affiché : sceau faux (message altéré, ou masques différents). Si ça se répète, vérifiez en personne que vous avez le même masque."
        );
        assert_eq!(ev[15].1["texte"], "Selon son appli, {nom} a refusé ton message sous masque n° 12 : il ne l'a pas lu. (Avis non authentifié.)");
        assert_eq!(ev[16].1["texte"], "🎭 Il reste moins de 10 % de ta moitié du masque avec {nom} (environ 138 messages). Refaites un masque bientôt.");
        assert_eq!(ev[24].1["texte"], "⚠️ Session avec {nom} coupée : trop de réponses de ton appli attendaient leur départ. Reconnectez-vous.");
        assert_eq!(ev[25].1["texte"], "trame ignorée");
        // Les autres variantes, mot pour mot.
        let restants: [(usize, &str); 14] = [
            (1, "Masque avec {nom} : échange d'état terminé."),
            (5, "⚠️ {nom} semble avoir restauré son profil : sa moitié du masque est désactivée chez lui. Ce masque ne peut plus servir : supprimez-le tous les deux et refaites-en un ensemble. (Cet avis peut aussi venir d'un attaquant qui détient un morceau du masque.)"),
            (8, "⚠️ 1 message de {nom} ne t'est jamais parvenu (perdu ou supprimé en route)."),
            (10, "Finalement, un message de {nom} signalé comme perdu est arrivé."),
            (12, "⚠️ Un message NON protégé par le masque, au nom de {nom}, a été refusé et n'est pas affiché : tu as un masque avec cet ami. Ça peut être un attaquant ; si {nom} a perdu son masque, refaites-en un."),
            (13, "⚠️ Un message sous masque, au nom de {nom}, n'est pas affiché : cette session a été ouverte coffre fermé. Ouvre ton coffre, puis reconnectez-vous."),
            (14, "Selon son appli, {nom} a refusé ton dernier message NON protégé par le masque : il ne l'a pas lu. (Avis non authentifié.)"),
            (17, "🎭 Il reste moins de 10 % de la zone d'état de ton masque avec {nom} (environ 30 ouvertures de session). Refaites un masque bientôt."),
            (18, "⚠️ Une annonce de masque au nom de {nom} a été refusée : elle réemploie une zone du masque déjà utilisée. {nom} a peut-être restauré un ancien profil, ou quelqu'un détient un morceau du masque. Si ça se répète, supprimez ce masque et refaites-en un."),
            (19, "⚠️ L'état du masque avec {nom} n'a pas pu être enregistré (disque plein). Rien n'est perdu pour l'instant ; après un redémarrage, ghost link revérifiera tout auprès de {nom}."),
            (20, "⚠️ L'état du masque avec {nom} n'a pas pu être enregistré (disque plein) : ta réponse à {nom} n'est pas partie. ghost link réessaie ; en attendant, ni toi ni {nom} ne pouvez écrire sous masque."),
            (21, "⚠️ Ta moitié du masque avec {nom} n'a pas été écrite jusqu'au bout sur la clé (arrêt pendant l'écriture) : recrée-la. Le fichier éventuellement resté sur la clé est inutilisable sans code : efface-le."),
            (22, "⚠️ Session avec {nom} coupée : 3 messages au sceau faux. Quelqu'un perturbe peut-être la connexion, ou vos masques ne correspondent plus."),
            (23, "⚠️ Session avec {nom} coupée : trop de messages sous masque refusés (déjà reçus, mal formés ou hors du masque). Quelqu'un perturbe peut-être la connexion, ou vos masques ne correspondent plus."),
        ];
        for (i, attendu) in restants {
            assert_eq!(ev[i].1["texte"], attendu, "variante {i}");
        }
        let (nom, v) = &ev[ev.len() - 1];
        assert_eq!(nom, "ghost-chat-masque");
        assert_eq!(
            v,
            &serde_json::json!({ "peer": peer, "text": "salut {nom}", "num": 3, "envoyeLe": 1_700_000_000_123u64, "manquants": 1, "marqueEcrite": false })
        );
        for motif in [Refus::SousLaMarque, Refus::Desordre, Refus::HorsZone, Refus::MasqueIllisible, Refus::Format, Refus::ClairMalForme] {
            let t = Avis::RefusMasque { motif }.texte();
            let attendu = match motif {
                Refus::SousLaMarque | Refus::Desordre => "déjà reçu, ou arrivé dans le désordre",
                Refus::HorsZone => "il ne correspond à aucun masque en service ici avec cet ami",
                Refus::MasqueIllisible => "ta copie du masque est illisible à cet endroit",
                _ => "message mal formé",
            };
            assert!(t.contains(&format!(": {attendu}. ")), "{t}");
        }
    }

    // ---- Ouverture, activation, création, import, suppression ----

    #[tokio::test]
    async fn p9_politique_fail_closed_avant_activation() {
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let m = non_active(&h, &disque);
        assert!(m.actif().unwrap_err().starts_with("MASQUE_COFFRE:"));
        let file = Arc::new(FileMemoire::default());
        let (_garde, avis) = m.ouvrir_session(B, 1, file.clone()).await;
        assert!(avis.contains(&Avis::Inutilisable { raison: PAS_OUVERTS.into() }), "{avis:?}");
        assert_eq!(m.envoyer_texte(B, 1, "salut").await.0.unwrap_err(), ErreurMasque::Inutilisable(PAS_OUVERTS.into()));
        assert_eq!(m.recevoir_chat(B, 1).await.0, SortChat::Refuser);
        m.recevoir(B, 1, &trame_defi(&[9; 16], T, 0, &ID)).await;
        assert_eq!(statuts(&file), [(R_CHAT_REFUSE, [0; 16]), (R_INUTILISABLE, [9; 16])]);
        assert!(disque.noms().is_empty(), "rien n'est écrit avant l'activation");
    }

    /// L'horloge du PC en millisecondes depuis 1970 ; réglée avant 1970, elle compte pour zéro.
    #[test]
    fn p9_heure_du_pc_en_millisecondes() {
        let origine = std::time::UNIX_EPOCH;
        assert_eq!(ms_unix(origine - Duration::from_secs(1)), 0);
        assert_eq!(ms_unix(origine), 0);
        assert_eq!(ms_unix(origine + Duration::from_millis(1_700_000_000_123)), 1_700_000_000_123);
    }

    #[tokio::test]
    async fn p9_activer_idempotent_et_identite_changee() {
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let m = non_active(&h, &disque);
        let (un, deux) = tokio::join!(m.activer(secret(1), A), m.activer(secret(1), A));
        assert_eq!((un.0, deux.0), (Ok(()), Ok(())));
        assert_eq!(disque.appels().iter().filter(|(g, _)| *g == Geste::Verrouiller).count(), 1, "un seul verrou pris");
        assert!(m.actif().is_ok());
        assert_eq!(m.activer(secret(1), B).await.0.unwrap_err(), "identité changée : redémarre ghost link");
        assert_eq!(m.activer(secret(1), A).await.0, Ok(()));
        assert!(disque.appels().is_empty(), "rien n'est touché aux appels suivants");
    }

    /// Verrou refusé : seul le premier appel le dit ; un second appel (double clic, ou appel simultané qui
    /// attend le premier) rend `Ok(())` sans rien toucher.
    #[tokio::test]
    async fn p9_activer_idempotent_apres_verrou_refuse() {
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let _autre_fenetre = disque.verrouiller().unwrap();
        let m = non_active(&h, &disque);
        let (un, deux) = tokio::join!(m.activer(secret(1), A), m.activer(secret(1), A));
        let mut issues = [un.0, deux.0];
        issues.sort();
        assert_eq!(issues, [Ok(()), Err(OCCUPE.to_string())], "un seul des deux appels dit le refus");
        disque.appels();
        assert_eq!(m.activer(secret(1), A).await.0, Ok(()));
        assert!(disque.appels().is_empty(), "rien n'est touché");
        assert_eq!(m.activer(secret(1), B).await.0.unwrap_err(), "identité changée : redémarre ghost link");
        // Ce `Ok(())` n'ouvre rien : un ami qui a un fichier reste « inaccessible », et rien ne part.
        let avec = [0x31; 32];
        disque.poser(&format!("{}.0", Cles::depuis(&secret(1)).nom(&avec)), b"x");
        let (ui, _) = m.etat_ui(avec).await;
        assert_eq!((ui.statut, ui.raison.as_deref()), ("inaccessible", Some(OCCUPE)));
        let file = Arc::new(FileMemoire::default());
        let _g = m.ouvrir_session(avec, 4, file.clone()).await;
        assert!(matches!(m.envoyer_texte(avec, 4, "x").await.0, Err(ErreurMasque::Inutilisable(r)) if r == OCCUPE));
        let (materiel, appels) = FauxMateriel::neuf();
        assert_eq!(m.creer_moitie([0x32; 32], T, Path::new("E:\\"), 1, false, materiel).await.0.err().unwrap(), OCCUPE);
        assert_eq!(appels.load(Ordering::SeqCst), 0, "rien n'a été tiré");
        assert!(file.types().iter().all(|t| *t != KIND_MASQUE), "aucun texte sous masque");
    }

    /// L'activation ne lit que les amis qui ont déjà une session : un ami seulement consulté avant (sans
    /// session) n'est pas lu, et son export interrompu n'est pas traité avant qu'on le lui demande.
    #[tokio::test]
    async fn p9_activation_ne_lit_que_les_amis_en_session() {
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let cles = Cles::depuis(&secret(1));
        let (consulte, en_session) = ([0x41; 32], [0x42; 32]);
        for ami in [consulte, en_session] {
            let mut e = Etat::nouveau_createur(ID, T, 1, 1_700_000_000);
            assert_ne!(e.presentes & EXPORT, 0, "export en cours");
            stockage::ecrire_moitie(&disque, &cles, &ami, Moitie::Emission, &e.id, e.sens_emission, &moitie(T)).unwrap();
            stockage::ecrire_etat(&disque, &cles, &ami, &mut e).unwrap();
        }
        let m = non_active(&h, &disque);
        m.etat_ui(consulte).await;
        let file = Arc::new(FileMemoire::default());
        let _g = m.ouvrir_session(en_session, 3, file).await;
        (disque.journal(), disque.appels());
        let (r, avis) = m.activer(secret(1), A).await;
        assert_eq!(r, Ok(()));
        let (nom_c, nom_s) = (cles.nom(&consulte), cles.nom(&en_session));
        let appels = disque.appels();
        assert!(!appels.iter().any(|(_, n)| n.starts_with(&nom_c)), "l'ami sans session n'est pas lu : {appels:?}");
        assert!(appels.iter().any(|(_, n)| n.starts_with(&nom_s)), "l'ami en session est lu");
        let journal = disque.journal();
        assert!(!journal.iter().any(|(_, n)| n.starts_with(&nom_c)), "rien n'est écrit pour lui : {journal:?}");
        assert!(journal.iter().any(|(_, n)| n.starts_with(&nom_s)), "export interrompu traité pour l'ami en session");
        assert_eq!(avis.iter().map(|(p, _)| *p).collect::<Vec<_>>(), [en_session]);
        assert!(disque.noms().iter().any(|n| n.starts_with(&format!("{nom_c}."))), "ses fichiers sont intacts");
    }

    /// Les horloges ne se lisent que sous le verrou de l'ami, une fois par opération : pas en créant l'ami
    /// dans la table.
    #[tokio::test]
    async fn p9_horloges_lues_seulement_par_les_operations() {
        let lectures = Arc::new(AtomicUsize::new(0));
        let (l1, l2, base) = (lectures.clone(), lectures.clone(), Instant::now());
        let m = Masques::en_memoire(
            Memoire::default(),
            Box::new(move || {
                l1.fetch_add(1, Ordering::SeqCst);
                base
            }),
            Box::new(move || {
                l2.fetch_add(1, Ordering::SeqCst);
                1_700_000_000_000
            }),
        );
        let _ = m.pair(&B);
        assert_eq!(lectures.load(Ordering::SeqCst), 0, "créer l'ami ne lit aucune horloge");
        m.etat_ui(B).await;
        assert_eq!(lectures.load(Ordering::SeqCst), 2, "une opération : chaque horloge lue une fois");
    }

    #[tokio::test]
    async fn p9_verrou_refuse_ne_bloque_que_les_amis_qui_ont_un_fichier() {
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let _autre_fenetre = disque.verrouiller().unwrap();
        let m = non_active(&h, &disque);
        assert_eq!(m.activer(secret(1), A).await.0.unwrap_err(), OCCUPE);
        let (avec, sans) = ([0x31; 32], [0x32; 32]);
        disque.poser(&format!("{}.0", Cles::depuis(&secret(1)).nom(&avec)), b"x");
        let (ui, _) = m.etat_ui(avec).await;
        assert_eq!((ui.statut, ui.raison.as_deref()), ("inaccessible", Some(OCCUPE)));
        assert_eq!(m.etat_ui(sans).await.0.statut, "aucun");
        let file = Arc::new(FileMemoire::default());
        let _g = m.ouvrir_session(sans, 9, file.clone()).await;
        assert!(matches!(m.envoyer_texte(sans, 9, "x").await.0, Ok(IssueEnvoi::SansMasque)), "tunnel seul");
        assert!(matches!(m.envoyer_texte(avec, 9, "x").await.0, Err(ErreurMasque::Inutilisable(r)) if r == OCCUPE));
        let (materiel, appels) = FauxMateriel::neuf();
        let (r, _) = m.creer_moitie(sans, T, Path::new("E:\\"), 1, false, materiel).await;
        assert_eq!(r.err().unwrap(), OCCUPE);
        assert_eq!(appels.load(Ordering::SeqCst), 0, "rien n'a été tiré");
        assert!(file.vider().is_empty());
    }

    /// Dossier pris par une autre fenêtre, et un ami dont on n'arrive pas à savoir s'il a un fichier : il compte
    /// comme en ayant un. Le croire sans masque laisserait partir ses textes par le tunnel seul.
    #[tokio::test]
    async fn p9_verrou_refuse_et_existence_illisible_valent_inaccessible() {
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let _autre_fenetre = disque.verrouiller().unwrap();
        let m = non_active(&h, &disque);
        assert_eq!(m.activer(secret(1), A).await.0.unwrap_err(), OCCUPE);
        disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        let (ui, _) = m.etat_ui(B).await;
        assert_eq!((ui.statut, ui.raison.as_deref()), ("inaccessible", Some(OCCUPE)));
    }

    /// Ce que montre la modale, état par état. Une moitié encore en export n'a pas été remise : elle ne compte pas.
    #[tokio::test]
    async fn p9_etat_montre_selon_le_masque() {
        let (a, _b) = banc().await;
        let rien = EtatUi { statut: "aucun", raison: None, exiger: false, reste_envoi: 0, messages: 0, annonces: 0, qualite: 0, role: None, tpm: None };
        let createur = |export: bool| {
            let mut e = Etat::nouveau_createur(ID, T, 2, 9);
            if !export {
                e.export_fini();
            }
            e
        };
        let destinataire = || Etat::nouveau_destinataire(ID, 0, T, 9);
        let mut cas = Vec::new();
        // Mon masque complet, neuf ; je l'ai commencé.
        let mut e = createur(false);
        e.ajouter_reception(T);
        cas.push((e.clone(), EtatUi { statut: "complet", exiger: true, reste_envoi: 491_520, messages: 1_706, annonces: 341, qualite: 2, role: Some("createur"), ..rien.clone() }));
        // Le même, brûlé : il ne reste rien à envoyer.
        e.brule = true;
        cas.push((e, EtatUi { statut: "brule", exiger: true, qualite: 2, role: Some("createur"), ..rien.clone() }));
        // Complet, commencé par l'ami, entamé (deux messages, une annonce), « exiger » coupé.
        let mut e = destinataire();
        e.ajouter_emission(T, 1);
        e.export_fini();
        (e.reserve_texte, e.reserve_etat, e.exiger) = (2 * 288, T - 96, false);
        cas.push((e, EtatUi { statut: "complet", reste_envoi: 490_944, messages: 1_704, annonces: 340, qualite: 1, role: Some("destinataire"), ..rien.clone() }));
        // Une seule moitié : la mienne, ou celle de l'ami.
        cas.push((createur(false), EtatUi { statut: "emission-seule", exiger: true, reste_envoi: 491_520, messages: 1_706, annonces: 341, qualite: 2, role: Some("createur"), ..rien.clone() }));
        let reception = EtatUi { statut: "reception-seule", exiger: true, role: Some("destinataire"), ..rien.clone() };
        cas.push((destinataire(), reception.clone()));
        // Ma moitié encore en export : comme si elle n'était pas là.
        cas.push((createur(true), rien.clone()));
        let mut e = destinataire();
        e.ajouter_emission(T, 1);
        cas.push((e, reception));
        for (i, (mut e, attendu)) in cas.into_iter().enumerate() {
            let (ami, presentes) = ([0x80 + i as u8; 32], e.presentes);
            let (emission, reception) = (moitie(T), autre_moitie(T));
            a.installer(ami, &mut e, (presentes & EMISSION != 0).then_some(&emission[..]), (presentes & RECEPTION != 0).then_some(&reception[..]));
            // Une création en cours laisse l'export tranquille ; sinon il serait défait à la lecture.
            a.m.pair(&ami).verrou().en_cours = presentes & EXPORT != 0;
            assert_eq!(a.m.etat_ui(ami).await.0, attendu, "cas {i}");
        }
        // Rien, ou plus rien.
        assert_eq!(a.m.etat_ui([0x90; 32]).await.0, rien);
        let supprime = [0x80; 32];
        a.m.supprimer(supprime).await.0.unwrap();
        assert_eq!(a.m.etat_ui(supprime).await.0, rien);
        // Illisible ou inaccessible : la raison, et « exiger » présumé.
        let abime = [0x91; 32];
        a.disque.poser(&format!("{}.0", a.nom(&abime)), b"abime");
        assert_eq!(a.m.etat_ui(abime).await.0, EtatUi { statut: "inutilisable", raison: Some("état abîmé".into()), exiger: true, ..rien.clone() });
        a.disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        let raison = format!("lecture impossible : {}", std::io::Error::from_raw_os_error(32));
        assert_eq!(a.m.etat_ui([0x92; 32]).await.0, EtatUi { statut: "inaccessible", raison: Some(raison), exiger: true, ..rien });
    }

    /// Relu, et toujours inaccessible : rien n'a changé, ni l'ami ni l'utilisateur n'ont quoi que ce soit à entendre.
    #[tokio::test]
    async fn p9_relecture_sans_changement_ne_dit_rien() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        a.ouvrir().await;
        a.recevoir(&trame_defi(&[4; 16], T, 0, &ID)).await;
        assert_eq!(statuts(&a.file), [(R_INUTILISABLE, [4; 16])]);
        a.disque.appels();
        a.h.avancer(Duration::from_secs(10));
        let avis = a.tic().await;
        assert!(!a.disque.appels().is_empty(), "relu");
        assert!(avis.is_empty(), "{avis:?}");
        assert!(a.file.vider().is_empty());
    }

    #[tokio::test]
    async fn p9_inaccessible_relu_au_plus_toutes_les_dix_secondes() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        let lectures = |d: &Memoire| d.appels().iter().filter(|(g, n)| *g == Geste::Existe && n.ends_with(".e")).count();
        let avis = a.ouvrir().await;
        assert!(est_inutilisable(&avis, "lecture impossible"), "{avis:?}");
        assert_eq!(lectures(&a.disque), 1);
        let mut par_tic = Vec::new();
        for _ in 0..25 {
            a.h.avancer(Duration::from_secs(1));
            a.tic().await;
            par_tic.push(lectures(&a.disque));
        }
        let quand: Vec<usize> = par_tic.iter().enumerate().filter(|(_, n)| **n > 0).map(|(i, _)| i + 1).collect();
        assert_eq!(quand, [10, 20], "une relecture par 10 s d'horloge au plus");
        assert_eq!(par_tic.iter().sum::<usize>(), 2);
        for _ in 0..3 {
            assert!(matches!(a.envoyer("x").await.0, Err(ErreurMasque::Inutilisable(_))));
            assert_eq!(lectures(&a.disque), 1, "chaque envoi relit");
        }
        for _ in 0..3 {
            a.recevoir(&trame_defi(&[4; 16], T, 0, &ID)).await;
            assert_eq!(lectures(&a.disque), 0, "une trame reçue ne relit jamais");
        }
        a.file.vider();
        a.disque.reparer();
        assert!(matches!(a.envoyer("x").await.0, Err(ErreurMasque::Attente)));
        assert_eq!(a.statut().await, "complet");
        assert_eq!(a.file.types(), [KIND_MASQUE_DEFI], "état de nouveau lisible : dit à l'ami (défi)");
    }

    #[tokio::test]
    async fn p9_export_interrompu_au_chargement() {
        let (a, _b) = banc().await;
        // Créateur arrêté pendant l'écriture sur la clé : il ne reste rien.
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        a.installer(B, &mut e, Some(&moitie(T)), None);
        let (ui, avis) = a.m.etat_ui(B).await;
        assert_eq!(ui.statut, "aucun");
        assert!(avis.contains(&Avis::ExportInterrompu));
        let nom = a.nom(&B);
        assert!(a.disque.noms().iter().all(|n| !n.starts_with(&nom)), "{:?}", a.disque.noms());
        // Destinataire qui créait sa moitié : il garde la réception seule.
        let c = [0x44; 32];
        let mut e = Etat::nouveau_destinataire(ID, 0, T, 9);
        e.ajouter_emission(T, 1);
        a.installer(c, &mut e, Some(&moitie(T)), Some(&moitie(T)));
        let (ui, avis) = a.m.etat_ui(c).await;
        assert_eq!(ui.statut, "reception-seule");
        assert!(avis.contains(&Avis::ExportInterrompu));
        let nom = a.nom(&c);
        assert!(!a.disque.noms().contains(&format!("{nom}.e")));
        match stockage::lire_etat(&a.disque, a.cles(), &c) {
            Lecture::Lu { etat, .. } => assert_eq!(etat.presentes, RECEPTION),
            l => panic!("{l:?}"),
        }
    }

    async fn attendre_retrait(a: &Cote, id: usize) -> bool {
        for _ in 0..200 {
            if !a.avec(|d| d.sessions.contains_key(&id)) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    }

    #[tokio::test]
    async fn p9_garde_de_session_retire_la_session() {
        let (mut a, _b) = banc().await;
        a.ouvrir().await;
        let (premier, garde) = (a.lien, a.garde.take().unwrap());
        a.ouvrir().await;
        drop(garde);
        assert!(attendre_retrait(&a, premier).await, "retirée dans un runtime");
        assert!(a.avec(|d| d.sessions.contains_key(&a.lien)), "un second lien du même ami intact");
        drop(a.m.ouvrir_session(B, 777, Arc::new(FileMemoire::default())).await);
        assert!(attendre_retrait(&a, 777).await, "résultat d'ouvrir_session lâché");
        // Hors de tout runtime : retirée tout de suite.
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let m = a.m.clone();
        let (garde, _) = std::thread::spawn(move || rt.block_on(m.ouvrir_session(B, 5, Arc::new(FileMemoire::default())))).join().unwrap();
        assert!(a.avec(|d| d.sessions.contains_key(&5)));
        std::thread::spawn(move || drop(garde)).join().unwrap();
        assert!(!a.avec(|d| d.sessions.contains_key(&5)));
        assert!(a.avec(|d| d.sessions.contains_key(&a.lien)));
    }

    /// Un seul tour de la tâche, à la main : l'opération est lancée, et son appelant reste en suspens.
    fn sonder<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        f.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }

    /// L'appelant d'`ouvrir_session` est interrompu pendant que l'ouverture attend son tour : sa garde retire la
    /// session AVANT qu'elle n'existe. L'ouverture ne doit alors rien inscrire ni rien déposer : plus personne ne
    /// retirerait cette session, qui garderait la file de son lien pour toujours.
    #[test]
    fn p9_ouverture_abandonnee_avant_son_tour_n_inscrit_rien() {
        let un_fil = || tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
        // La garde détruite hors de tout exécuteur retire sur place ; dans un exécuteur, par une tâche bloquante
        // (ici celle d'un autre, dont le fil est libre).
        for dans_un_executeur in [false, true] {
            let (rt, autre) = (un_fil(), un_fil());
            let (a, b) = rt.block_on(banc());
            masque_de_test(&a, &b, T);
            // L'unique fil bloquant est occupé : l'ouverture qui suit attend derrière.
            let (liberer, attendre) = std::sync::mpsc::channel::<()>();
            let occupe = rt.spawn_blocking(move || attendre.recv_timeout(Duration::from_secs(30)));
            let file = Arc::new(FileMemoire::default());
            let mut ouverture = Box::pin(a.m.ouvrir_session(B, 31, file.clone()));
            {
                let _dans = rt.enter();
                assert!(sonder(ouverture.as_mut()).is_pending());
            }
            if dans_un_executeur {
                let _dans = autre.enter();
                drop(ouverture);
            } else {
                drop(ouverture);
            }
            // Un seul fil bloquant chacun, et des tâches dans l'ordre : le retrait est fini après celle-ci…
            autre.block_on(async { tokio::task::spawn_blocking(|| ()).await.unwrap() });
            liberer.send(()).unwrap();
            // … et l'ouverture après cette opération.
            rt.block_on(async {
                occupe.await.unwrap().unwrap();
                assert_eq!(a.statut().await, "complet");
            });
            assert!(!a.avec(|d| d.sessions.contains_key(&31)), "session inscrite après le départ de son appelant (dans un exécuteur : {dans_un_executeur})");
            assert!(file.types().is_empty(), "aucun défi déposé");
            assert_eq!(Arc::strong_count(&file), 1, "la file du lien n'est plus tenue");
        }
    }

    /// L'autre ordre : l'ouverture dépose déjà son défi quand son appelant part. Le retrait attend le verrou de
    /// l'ami, passe donc après elle, et la session s'en va.
    #[tokio::test]
    async fn p9_ouverture_abandonnee_en_route_est_retiree() {
        /// Une file dont le dépôt s'arrête en route, le temps que le test agisse.
        struct FileLente {
            entre: std::sync::mpsc::Sender<()>,
            reprendre: Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl FileSortie for FileLente {
            fn deposer(&self, _trame: &[u8], _conversation: bool) -> Result<oneshot::Receiver<()>, &'static str> {
                let _ = self.entre.send(());
                let _ = self.reprendre.lock().unwrap().recv_timeout(Duration::from_secs(30));
                Err("file pleine")
            }
            fn fermer(&self) {}
        }
        let (a, b) = banc().await;
        masque_de_test(&a, &b, T);
        let (entre, au_milieu) = std::sync::mpsc::channel::<()>();
        let (liberer, reprendre) = std::sync::mpsc::channel::<()>();
        let file = Arc::new(FileLente { entre, reprendre: Mutex::new(reprendre) });
        let mut ouverture = Box::pin(a.m.ouvrir_session(B, 32, file.clone()));
        assert!(sonder(ouverture.as_mut()).is_pending());
        au_milieu.recv_timeout(Duration::from_secs(30)).expect("la session est inscrite, son défi part");
        drop(ouverture);
        liberer.send(()).unwrap();
        assert!(attendre_retrait(&a, 32).await, "session restée après le départ de son appelant");
        assert_eq!(Arc::strong_count(&file), 1, "la file du lien n'est plus tenue");
    }

    /// Ce qui relie les deux ordres : le départ se voit AVANT que le retrait n'ait le verrou de l'ami. Une ouverture
    /// qui passe après le retrait sait donc toujours que son appelant est parti.
    #[tokio::test]
    async fn p9_depart_de_l_appelant_visible_avant_le_retrait() {
        let (a, _b) = banc().await;
        let (garde, _) = a.m.ouvrir_session(B, 33, Arc::new(FileMemoire::default())).await;
        let partie = garde.partie.clone();
        assert!(!partie.load(Ordering::SeqCst), "l'appelant est toujours là");
        let p = a.m.pair(&B);
        let occupe = p.verrou();
        // Hors de tout exécuteur, le retrait se fait sur ce fil : il y attend le verrou tenu ici.
        let depart = std::thread::spawn(move || drop(garde));
        for _ in 0..1_000 {
            if partie.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(partie.load(Ordering::SeqCst), "retrait lancé avant que le départ soit visible");
        assert!(occupe.sessions.contains_key(&33), "le retrait attend toujours");
        drop(occupe);
        depart.join().unwrap();
        assert!(!a.avec(|d| d.sessions.contains_key(&33)));
    }

    /// L'ouverture abandonnée est passée la première, sans rien inscrire, et le retrait attend encore quand un lien
    /// neuf du même ami s'ouvre. Le retrait ne connaît qu'un numéro de lien, et ce numéro peut resservir dès que plus
    /// personne ne tient l'ancien lien : il ne doit pas emporter la session du lien neuf.
    #[test]
    fn p9_retrait_en_retard_n_emporte_pas_la_session_d_un_lien_neuf() {
        /// La file d'un lien qui, comme une vraie connexion, rend son numéro quand plus personne ne la tient.
        struct FileNumerotee {
            numero: usize,
            libres: Arc<Mutex<Vec<usize>>>,
        }
        impl FileSortie for FileNumerotee {
            fn deposer(&self, _trame: &[u8], _conversation: bool) -> Result<oneshot::Receiver<()>, &'static str> {
                Err("file pleine")
            }
            fn fermer(&self) {}
        }
        impl Drop for FileNumerotee {
            fn drop(&mut self) {
                self.libres.lock().unwrap().push(self.numero);
            }
        }
        let libres = Arc::new(Mutex::new(Vec::new()));
        let file = |numero| Arc::new(FileNumerotee { numero, libres: libres.clone() });
        // Un seul fil bloquant chacun, occupé : l'ouverture attend son tour chez l'un, le retrait attendra chez l'autre.
        let un_fil = || tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
        let occuper = |r: &tokio::runtime::Runtime| {
            let (liberer, attendre) = std::sync::mpsc::channel::<()>();
            (liberer, r.spawn_blocking(move || attendre.recv_timeout(Duration::from_secs(30))))
        };
        let (rt, autre) = (un_fil(), un_fil());
        let (a, _b) = rt.block_on(banc());
        let ((liberer, occupe), (liberer_autre, occupe_autre)) = (occuper(&rt), occuper(&autre));
        let mut ouverture = Box::pin(a.m.ouvrir_session(B, 34, file(34)));
        {
            let _dans = rt.enter();
            assert!(sonder(ouverture.as_mut()).is_pending());
        }
        {
            let _dans = autre.enter();
            drop(ouverture);
        }
        // L'ouverture a son tour, et n'inscrit rien.
        liberer.send(()).unwrap();
        rt.block_on(async {
            occupe.await.unwrap().unwrap();
            a.statut().await;
        });
        assert!(!a.avec(|d| d.sessions.contains_key(&34)));
        // Le lien neuf prend le premier numéro libre.
        let neuf = libres.lock().unwrap().pop().unwrap_or(35);
        let (_garde, _) = rt.block_on(a.m.ouvrir_session(B, neuf, file(neuf)));
        // Le retrait a son tour.
        liberer_autre.send(()).unwrap();
        autre.block_on(async {
            occupe_autre.await.unwrap().unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
        });
        assert!(a.avec(|d| d.sessions.contains_key(&neuf)), "le retrait a emporté la session d'un lien neuf");
        assert_eq!(*libres.lock().unwrap(), [34], "l'ancien lien n'est plus tenu");
    }

    #[tokio::test]
    async fn p9_creation_refusee_selon_l_etat() {
        let (a, b) = banc().await;
        let essayer = |ami: [u8; 32]| {
            let m = a.m.clone();
            async move {
                let (materiel, appels) = FauxMateriel::neuf();
                let r = m.creer_moitie(ami, T, Path::new("E:\\"), 1, false, materiel).await.0.err().unwrap();
                assert_eq!(appels.load(Ordering::SeqCst), 0, "rien n'a été tiré : {r}");
                r
            }
        };
        let existe = "ta moitié existe déjà : supprime d'abord ce masque pour en refaire un";
        masque_de_test(&a, &b, T);
        assert_eq!(essayer(B).await, existe);
        let emission = [0x50; 32];
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        e.export_fini();
        a.installer(emission, &mut e, Some(&moitie(T)), None);
        assert_eq!(essayer(emission).await, existe);
        let brule = [0x51; 32];
        let mut e = Etat::nouveau_destinataire(ID, 0, T, 9);
        e.brule = true;
        a.installer(brule, &mut e, None, Some(&moitie(T)));
        assert_eq!(essayer(brule).await, existe);
        let illisible = [0x52; 32];
        a.disque.poser(&format!("{}.0", a.nom(&illisible)), b"abime");
        assert_eq!(essayer(illisible).await, "Masque inutilisable : état abîmé. Supprime-le puis refaites-en un ensemble.");
        let inaccessible = [0x53; 32];
        a.disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        let r = essayer(inaccessible).await;
        assert!(r.starts_with("Masque momentanément illisible (lecture impossible : ") && r.ends_with(") : ferme ghost link et relance-le. Ne le supprime pas."), "{r}");
        a.disque.reparer();
        let occupe = [0x54; 32];
        a.m.pair(&occupe).verrou().en_cours = true;
        assert_eq!(essayer(occupe).await, EN_COURS);
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let ferme = non_active(&h, &disque);
        let (materiel, appels) = FauxMateriel::neuf();
        let r = ferme.creer_moitie(B, T, Path::new("E:\\"), 1, false, materiel).await.0.err().unwrap();
        assert!(r.starts_with("MASQUE_COFFRE:"));
        assert_eq!(appels.load(Ordering::SeqCst), 0);
    }

    /// Dossier temporaire propre au test, qui n'est PAS présenté comme une clé.
    struct Dossier(PathBuf);

    impl Dossier {
        fn neuf(nom: &str) -> Self {
            let d = std::env::temp_dir().join(format!("gl-p9-e6-{nom}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dossier(d)
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn p9_creation_sur_un_disque_fixe_ne_tire_rien() {
        let (a, _b) = banc().await;
        let d = Dossier::neuf("fixe");
        let (materiel, appels) = FauxMateriel::neuf();
        let r = a.m.creer_moitie(B, T, &d.0, 0, false, materiel).await.0;
        assert_eq!(r.err().unwrap(), PAS_UNE_CLE);
        assert_eq!(appels.load(Ordering::SeqCst), 0);
        assert!(!a.m.pair(&B).verrou().en_cours, "en_cours retombé");
        assert!(a.disque.noms().is_empty());
        assert!(std::fs::read_dir(&d.0).unwrap().next().is_none(), "rien d'écrit dans le dossier");
    }

    #[tokio::test]
    async fn p9_import_refuse_selon_l_etat() {
        let (a, _b) = banc().await;
        let code = || Zeroizing::new("0123456789ABCDEFGHJKMNPQRS".to_owned());
        let nulle_part = Path::new("Z:\\nulle-part\\x.glmasque");
        let illisible = [0x52; 32];
        a.disque.poser(&format!("{}.0", a.nom(&illisible)), b"abime");
        let r = a.m.importer(illisible, nulle_part, code(), true).await.0.err().unwrap();
        assert_eq!(r, "Masque inutilisable : état abîmé. Supprime-le puis refaites-en un ensemble.");
        let inaccessible = [0x53; 32];
        a.disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        let r = a.m.importer(inaccessible, nulle_part, code(), true).await.0.err().unwrap();
        let attendu = format!(
            "Masque momentanément illisible (lecture impossible : {}) : ferme ghost link et relance-le. Ne le supprime pas.",
            std::io::Error::from_raw_os_error(32)
        );
        assert_eq!(r, attendu);
        a.disque.reparer();
        let occupe = [0x54; 32];
        a.m.pair(&occupe).verrou().en_cours = true;
        assert_eq!(a.m.importer(occupe, nulle_part, code(), true).await.0.err().unwrap(), EN_COURS);
        let d = Dossier::neuf("source-fixe");
        let f = d.0.join("x.glmasque");
        std::fs::write(&f, b"GLMASQUE").unwrap();
        // Émission seule, avec un `.r` orphelin que rien ne retire : refus, rien n'est lu.
        let orphelin = [0x55; 32];
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        e.export_fini();
        a.installer(orphelin, &mut e, Some(&moitie(T)), None);
        a.disque.poser(&format!("{}.r", a.nom(&orphelin)), &moitie(T));
        a.disque.panne(panne(Geste::Supprimer, ".r", usize::MAX, 5));
        let r = a.m.importer(orphelin, &f, code(), true).await.0.err().unwrap();
        assert_eq!(r, format!("masque non enregistré ({}) : rien n'a été importé", std::io::Error::from_raw_os_error(5)));
        assert!(!a.m.pair(&orphelin).verrou().en_cours, "en_cours retombé");
        assert_eq!(std::fs::read(&f).unwrap(), b"GLMASQUE", "fichier intact");
        assert!(a.disque.noms().contains(&format!("{}.r", a.nom(&orphelin))), "le `.r` reste, rien d'autre n'a bougé");
        a.disque.reparer();
        let r = a.m.importer(B, &f, code(), true).await.0.err().unwrap();
        assert_eq!(r, PAS_UNE_CLE);
        assert_eq!(std::fs::read(&f).unwrap(), b"GLMASQUE", "fichier intact");
        assert!(!a.m.pair(&B).verrou().en_cours);
        let (h, disque) = (Horloge::neuve(), Memoire::default());
        let ferme = non_active(&h, &disque);
        assert!(ferme.importer(B, nulle_part, code(), true).await.0.err().unwrap().starts_with("MASQUE_COFFRE:"));
        let _autre = disque.verrouiller().unwrap();
        let refuse = non_active(&h, &disque);
        let _ = refuse.activer(secret(1), A).await;
        assert_eq!(refuse.importer(B, nulle_part, code(), true).await.0.err().unwrap(), OCCUPE);
    }

    fn liste_importes(a: &Cote) -> Vec<([u8; 16], u8)> {
        match stockage::lire_importes(&a.disque, a.cles()) {
            Importes::Liste(l) => l,
            i => panic!("{i:?}"),
        }
    }

    #[tokio::test]
    async fn p9_suppression_selon_l_etat() {
        let (a, b) = banc().await;
        // Lu : les deux sens inscrits, tout est effacé.
        masque_de_test(&a, &b, T);
        assert_eq!(a.m.supprimer(B).await.0, Ok(Vec::new()));
        let l = liste_importes(&a);
        assert!(l.contains(&(ID, 0)) && l.contains(&(ID, 1)), "{l:?}");
        let nom = a.nom(&B);
        assert!(a.disque.noms().iter().all(|n| !n.starts_with(&nom)));
        assert_eq!(a.statut().await, "aucun");
        // Illisible, avec une copie lisible : son id est inscrit.
        let c = [0x61; 32];
        let mut e = Etat::nouveau_destinataire([8; 16], 1, T, 9);
        a.installer(c, &mut e, None, Some(&moitie(T)));
        a.disque.oter(&format!("{}.r", a.nom(&c)));
        assert_eq!(a.m.etat_ui(c).await.0.statut, "inutilisable");
        assert_eq!(a.m.supprimer(c).await.0, Ok(Vec::new()));
        let l = liste_importes(&a);
        assert!(l.contains(&([8; 16], 0)) && l.contains(&([8; 16], 1)), "{l:?}");
        assert!(a.disque.noms().iter().all(|n| !n.starts_with(&a.nom(&c))));
        // Illisible, aucune copie lisible : la phrase le dit, rien n'est inscrit.
        let d = [0x62; 32];
        a.disque.poser(&format!("{}.0", a.nom(&d)), b"abime");
        let avant = liste_importes(&a);
        assert_eq!(a.m.supprimer(d).await.0, Ok(vec![DETRUIS_LA_CLE.to_owned()]));
        assert_eq!(liste_importes(&a), avant);
        assert!(a.disque.noms().iter().all(|n| !n.starts_with(&a.nom(&d))));
        // Absent : rien n'est touché.
        a.disque.journal();
        assert_eq!(a.m.supprimer([0x63; 32]).await.0, Ok(Vec::new()));
        assert!(a.disque.journal().is_empty());
        // Inaccessible : refus, rien n'est touché.
        let f = [0x64; 32];
        a.disque.poser(&format!("{}.0", a.nom(&f)), b"x");
        a.disque.journal();
        a.disque.panne(panne(Geste::Existe, ".e", usize::MAX, 32));
        let r = a.m.supprimer(f).await.0.unwrap_err();
        assert!(r.starts_with("Masque momentanément illisible (") && r.ends_with("Ne le supprime pas."), "{r}");
        assert!(a.disque.journal().is_empty());
        a.disque.reparer();
        // En cours : refus.
        a.m.pair(&f).verrou().en_cours = true;
        assert_eq!(a.m.supprimer(f).await.0.unwrap_err(), EN_COURS);
    }

    /// La liste des imports est illisible : elle est mise de côté, c'est dit, et la suppression s'inscrit dans une
    /// liste neuve.
    #[tokio::test]
    async fn p9_suppression_avec_une_liste_d_imports_illisible() {
        let (a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.disque.poser("importes", b"abime");
        let phrases = a.m.supprimer(B).await.0.unwrap();
        assert!(matches!(&phrases[..], [p] if p.starts_with("La liste des masques déjà importés était illisible : elle a été mise de côté. ")), "{phrases:?}");
        let l = liste_importes(&a);
        assert!(l.contains(&(ID, 0)) && l.contains(&(ID, 1)), "{l:?}");
        assert_eq!(a.statut().await, "aucun");
    }

    /// « Exiger » : déjà à cette valeur, rien n'est écrit ; si le disque refuse, rien ne change ; sinon le réglage
    /// tient, même après un redémarrage.
    #[tokio::test]
    async fn p9_exiger_se_regle_et_se_garde() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        assert!(a.m.etat_ui(B).await.0.exiger);
        assert_eq!(a.m.regler_exiger(B, true).await.0, Ok(()));
        assert_eq!(a.disque.journal(), []);
        let avant = a.disque.instantane();
        a.disque.panne(panne(Geste::Ecrire, ".0", 1, 112));
        let refus = format!("réglage non enregistré ({}) : rien n'a changé", std::io::Error::from_raw_os_error(112));
        assert_eq!(a.m.regler_exiger(B, false).await.0, Err(refus));
        assert!(a.m.etat_ui(B).await.0.exiger);
        assert!(a.disque.instantane() == avant);
        assert_eq!(a.m.regler_exiger(B, false).await.0, Ok(()));
        assert!(!a.m.etat_ui(B).await.0.exiger);
        a.redemarrer().await;
        assert!(!a.m.etat_ui(B).await.0.exiger, "gardé sur le disque");
    }

    // ---- Création et import par une clé d'essai ----

    async fn creer(c: &Cote, cle: &Cle, serie: u32) -> (Result<Cree, String>, Vec<Avis>) {
        c.m.creer_moitie(c.ami, T, &cle.racine, serie, false, FauxMateriel::neuf().0).await
    }

    fn contenu_cle(cle: &Cle) -> Vec<String> {
        std::fs::read_dir(&cle.racine).unwrap().map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).collect()
    }

    fn sans_fichier(c: &Cote) -> bool {
        let nom = c.nom(&c.ami);
        c.disque.noms().iter().all(|n| !n.starts_with(&nom))
    }

    async fn texte_passe(de: &Cote, vers: &Cote, texte: &str) {
        let (r, _) = de.envoyer(texte).await;
        assert!(matches!(r, Ok(IssueEnvoi::SousMasque { .. })), "{r:?}");
        let avis = livrer(de, vers).await.unwrap();
        assert!(avis.iter().any(|x| matches!(x, Avis::Texte { texte: t, .. } if t == texte)), "{avis:?}");
    }

    #[tokio::test]
    async fn p9_creation_puis_import_par_une_cle_d_essai() {
        let (mut a, mut b) = banc().await;
        let cle = Cle::neuve("e6-aller", 1 << 40, 11);
        let cree = creer(&a, &cle, 11).await.0.unwrap();
        assert_eq!(cree.qualite, Qualite::DeuxSources);
        assert_eq!(contenu_cle(&cle), [cree.fichier.clone()]);
        let ea = a.etat();
        assert_eq!((ea.presentes, ea.sens_emission), (EMISSION, 0), "bit 2 retiré avant de rendre le code");
        assert_eq!(a.statut().await, "emission-seule");
        assert!(!a.m.pair(&B).verrou().en_cours);
        let chemin = cle.racine.join(&cree.fichier);
        let code = transfert::lire_code(&cree.code).unwrap();
        let importe = b.m.importer(A, &chemin, code, true).await.0.unwrap();
        assert_eq!((importe.effacement, importe.avis), (Effacement::Fait, None));
        assert!(!chemin.exists(), "fichier de la clé effacé");
        assert_eq!(b.statut().await, "reception-seule");
        assert_eq!(liste_importes(&b), [(ea.id, 0)]);
        // Puis l'inverse : B crée sa moitié, A l'importe.
        let cle2 = Cle::neuve("e6-retour", 1 << 40, 12);
        let cree2 = creer(&b, &cle2, 12).await.0.unwrap();
        let eb = b.etat();
        assert_eq!((eb.id, eb.sens_emission, eb.presentes), (ea.id, 1, EMISSION | RECEPTION));
        let chemin2 = cle2.racine.join(&cree2.fichier);
        let copie = std::fs::read(&chemin2).unwrap();
        let code2 = transfert::lire_code(&cree2.code).unwrap();
        let importe = a.m.importer(B, &chemin2, code2.clone(), true).await.0.unwrap();
        assert_eq!(importe.effacement, Effacement::Fait);
        assert_eq!((a.statut().await, b.statut().await), ("complet", "complet"));
        assert_eq!(liste_importes(&a), [(ea.id, 1)]);
        // Le même fichier, remis sur la clé : refusé.
        std::fs::write(&chemin2, &copie).unwrap();
        assert_eq!(a.m.importer(B, &chemin2, code2, false).await.0.unwrap_err(), DEJA_IMPORTE);
        assert!(chemin2.exists(), "rien d'effacé sur un refus");
        // Un texte accepté dans chaque sens.
        a.ouvrir().await;
        b.ouvrir().await;
        pomper(&a, &b).await;
        texte_passe(&a, &b, "bonjour").await;
        texte_passe(&b, &a, "salut").await;
    }

    #[tokio::test]
    async fn p9_creation_interrompue_retire_la_moitie() {
        let (mut a, _b) = banc().await;
        let cle = Cle::neuve("e6-interrompue", 1 << 40, 13);
        // Juste avant la seconde copie de l'état de la section 2 : la clé disparaît, et l'on photographie
        // le disque (un arrêt à cet instant).
        let photo = Arc::new(Mutex::new(None));
        let (d, p, racine) = (a.disque.clone(), photo.clone(), cle.racine.clone());
        a.disque.avant(
            Geste::Creer,
            ".1",
            Arc::new(move || {
                *p.lock().unwrap() = Some(d.instantane());
                let _ = std::fs::remove_dir_all(&racine);
            }),
        );
        let (r, _) = creer(&a, &cle, 13).await;
        let r = r.err().unwrap();
        assert!(r.starts_with("fichier non écrit sur la clé : ") && r.ends_with(" ; rien n'a été gardé"), "{r}");
        assert!(sans_fichier(&a), "{:?}", a.disque.noms());
        assert_eq!(a.statut().await, "aucun");
        assert!(!a.m.pair(&B).verrou().en_cours);
        // Arrêt au même instant puis relance : l'export interrompu est retiré et dit.
        let photo = photo.lock().unwrap().take().unwrap();
        a.disque.restaurer(photo);
        assert!(!sans_fichier(&a));
        a.redemarrer().await;
        let (ui, avis) = a.m.etat_ui(B).await;
        assert_eq!(ui.statut, "aucun");
        assert!(avis.contains(&Avis::ExportInterrompu), "{avis:?}");
        assert!(sans_fichier(&a), "{:?}", a.disque.noms());
    }

    #[tokio::test]
    async fn p9_derniere_ecriture_de_creation_echouee_retire_la_moitie() {
        let (mut a, b) = banc().await;
        let debut = "Ta moitié du masque avec {nom} n'a pas pu être enregistrée jusqu'au bout (";
        // Depuis rien : la section 2 crée l'état (`creer_durable`), la section 3 le réécrit.
        let cle = Cle::neuve("e6-etape10", 1 << 40, 14);
        a.disque.panne(panne(Geste::Ecrire, ".1", 1, 112));
        let (r, _) = creer(&a, &cle, 14).await;
        let r = r.err().unwrap();
        assert!(r.starts_with(debut) && r.ends_with(") : elle a été retirée. Recrée-la."), "{r}");
        assert!(contenu_cle(&cle).is_empty(), "fichier de la clé effacé");
        assert!(sans_fichier(&a), "{:?}", a.disque.noms());
        a.redemarrer().await;
        assert_eq!(a.statut().await, "aucun");
        // Réception seule : la section 2 réécrit déjà l'état ; c'est la seconde réécriture qui échoue.
        let mut e = Etat::nouveau_destinataire(ID, 0, T, 9);
        b.installer(A, &mut e, None, Some(&moitie(T)));
        let cle = Cle::neuve("e6-etape10-r", 1 << 40, 15);
        b.disque.panne(Panne { sauter: 1, ..panne(Geste::Ecrire, ".1", 1, 112) });
        let (r, _) = creer(&b, &cle, 15).await;
        assert!(r.err().unwrap().starts_with(debut));
        assert!(contenu_cle(&cle).is_empty());
        assert!(!b.disque.noms().contains(&format!("{}.e", b.nom(&A))));
        assert_eq!(b.statut().await, "reception-seule");
        let mut b = b;
        b.redemarrer().await;
        assert_eq!(b.statut().await, "reception-seule", "jamais complet");
    }

    /// A crée sa moitié sur une clé ; rend le chemin du fichier et son code canonique.
    async fn fichier_de_a(a: &Cote, cle: &Cle, serie: u32) -> (PathBuf, Zeroizing<String>) {
        let cree = creer(a, cle, serie).await.0.unwrap();
        (cle.racine.join(&cree.fichier), transfert::lire_code(&cree.code).unwrap())
    }

    /// Le fichier dit, sous son sceau, qui l'a fait et pour qui. Un tiers qui a le fichier ET son code ne
    /// l'importe pas ; et son vrai destinataire ne le range pas sous un autre ami.
    #[tokio::test]
    async fn p9_import_refuse_un_masque_fait_pour_un_autre() {
        let (a, b) = banc().await;
        let c = cote([0xC3; 32], A, 3, &a.h).await;
        let cle = Cle::neuve("e6-autrui", 1 << 40, 18);
        let (chemin, code) = fichier_de_a(&a, &cle, 18).await;
        let copie = std::fs::read(&chemin).unwrap();
        for (qui, sous, attendu) in [(&c, A, "ce masque n'est pas pour toi"), (&b, c.moi, "ce masque vient d'un autre ami que {nom}")] {
            assert_eq!(qui.m.importer(sous, &chemin, code.clone(), true).await.0.unwrap_err(), attendu);
            assert_eq!(qui.disque.noms(), Vec::<String>::new(), "rien n'est gardé, ni moitié ni inscription");
            assert_eq!(qui.m.etat_ui(sous).await.0.statut, "aucun");
            assert!(std::fs::read(&chemin).unwrap() == copie, "fichier intact sur la clé");
        }
        // A lui-même, sous le nom de B : sa moitié d'envoi ne devient pas une moitié reçue.
        assert_eq!(a.m.importer(B, &chemin, code.clone(), true).await.0.unwrap_err(), "ce masque n'est pas pour toi");
        assert_eq!(a.statut().await, "emission-seule");
        // Ces refus n'ont rien consommé : le bon import passe.
        assert_eq!(b.m.importer(A, &chemin, code, true).await.0.unwrap().effacement, Effacement::Fait);
        assert_eq!(b.statut().await, "reception-seule");
    }

    #[tokio::test]
    async fn p9_import_echoue_apres_le_r_ne_bloque_pas_le_reimport() {
        let (a, b) = banc().await;
        let cle = Cle::neuve("e6-reimport", 1 << 40, 16);
        let (chemin, code) = fichier_de_a(&a, &cle, 16).await;
        b.disque.panne(panne(Geste::Creer, ".1", 1, 112));
        let r = b.m.importer(A, &chemin, code.clone(), true).await.0.unwrap_err();
        assert!(r.starts_with("masque non enregistré (") && r.ends_with(") : rien n'a été importé"), "{r}");
        assert!(sans_fichier(&b), "{:?}", b.disque.noms());
        assert_eq!(liste_importes(&b), []);
        assert!(chemin.exists());
        b.disque.reparer();
        let importe = b.m.importer(A, &chemin, code, true).await.0.unwrap();
        assert_eq!(importe.effacement, Effacement::Fait);
        assert_eq!(b.statut().await, "reception-seule");
    }

    #[tokio::test]
    async fn p9_import_echoue_sur_importes_garde_la_reception() {
        let (a, b) = banc().await;
        let cle = Cle::neuve("e6-importes", 1 << 40, 17);
        let (chemin, code) = fichier_de_a(&a, &cle, 17).await;
        let copie = std::fs::read(&chemin).unwrap();
        b.disque.panne(panne(Geste::Ecrire, "importes", 1, 112));
        let importe = b.m.importer(A, &chemin, code.clone(), false).await.0.unwrap();
        let avis = importe.avis.unwrap();
        assert!(
            avis.starts_with("La liste des masques déjà importés n'a pas pu être enregistrée (")
                && avis.ends_with("). Ce masque refuse quand même un second import ; l'inscription sera refaite à sa suppression."),
            "{avis}"
        );
        assert_eq!(importe.effacement, Effacement::NonDemande);
        assert_eq!(b.statut().await, "reception-seule");
        assert!(b.disque.noms().contains(&format!("{}.r", b.nom(&A))));
        assert_eq!(std::fs::read(&chemin).unwrap(), copie);
        assert_eq!(b.m.importer(A, &chemin, code, false).await.0.unwrap_err(), DEJA_IMPORTE, "refusé par l'état");
    }

    /// Ma moitié encore en export, comme après un arrêt pendant l'écriture sur la clé.
    fn export_en_route(c: &Cote, avec_reception: bool) {
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        if avec_reception {
            e = Etat::nouveau_destinataire(ID, 0, T, 9);
            e.ajouter_emission(T, 1);
        }
        c.installer(c.ami, &mut e, Some(&moitie(T)), avec_reception.then_some(&autre_moitie(T)[..]));
    }

    fn exports_interrompus(avis: &[Avis]) -> usize {
        nb(avis, |x| *x == Avis::ExportInterrompu)
    }

    /// Un arrêt pendant l'écriture sur la clé se dit une fois, à la première opération qui lit l'état ; ma moitié se
    /// refait aussitôt, sans rien supprimer.
    #[tokio::test]
    async fn p9_export_interrompu_dit_une_fois_puis_refait() {
        for (i, (avec_reception, consulte_avant)) in [(false, false), (false, true), (true, false), (true, true)].into_iter().enumerate() {
            let (a, _b) = banc().await;
            export_en_route(&a, avec_reception);
            let mut avis = Vec::new();
            if consulte_avant {
                avis.extend(a.m.etat_ui(B).await.1);
            }
            let cle = Cle::neuve(&format!("e6-apres-arret-{i}"), 1 << 40, 41);
            let (r, suite) = creer(&a, &cle, 41).await;
            avis.extend(suite);
            assert_eq!(r.err(), None, "cas {i}");
            assert_eq!(exports_interrompus(&avis), 1, "cas {i} : {avis:?}");
            assert_eq!(a.statut().await, if avec_reception { "complet" } else { "emission-seule" }, "cas {i}");
        }
    }

    /// Un import, même refusé, dit l'export interrompu qu'il a découvert, et la moitié qui n'a pas pu être effacée.
    #[tokio::test]
    async fn p9_export_interrompu_decouvert_par_un_import() {
        let (a, _b) = banc().await;
        export_en_route(&a, false);
        a.disque.panne(panne(Geste::Supprimer, ".e", 1, 5));
        let code = Zeroizing::new("0123456789ABCDEFGHJKMNPQRS".to_owned());
        let (r, avis) = a.m.importer(B, Path::new("Z:\\nulle-part\\x.glmasque"), code, true).await;
        assert!(r.is_err());
        assert_eq!(exports_interrompus(&avis), 1, "{avis:?}");
        let non_effacee = format!("moitié d'envoi interrompue non effacée : {}", std::io::Error::from_raw_os_error(5));
        assert!(avis.contains(&Avis::Journal(non_effacee)), "{avis:?}");
    }

    /// Une création tuée en route par une panique ne bloque pas la suivante, qui repart d'un identifiant neuf.
    #[tokio::test]
    async fn p9_creation_tuee_en_route_ne_bloque_pas_la_suivante() {
        let (a, _b) = banc().await;
        let cle = Cle::neuve("e6-tuee", 1 << 40, 42);
        // Le fichier est sur la clé, l'état encore « en export » : la tâche meurt juste avant de le finir.
        a.disque.avant(Geste::Ecrire, ".0", Arc::new(|| panic!("panique voulue par le test")));
        assert_eq!(creer(&a, &cle, 42).await.0.err().unwrap(), "création interrompue");
        assert!(!a.m.pair(&B).verrou().en_cours);
        let premier = a.etat().id;
        let (r, avis) = creer(&a, &cle, 42).await;
        assert_eq!(r.err(), None);
        assert_eq!(exports_interrompus(&avis), 1, "{avis:?}");
        assert_eq!(a.statut().await, "emission-seule");
        let second = a.etat().id;
        assert!(premier != [0; 16] && second != [0; 16] && premier != second, "tirés au hasard : {premier:?}, {second:?}");
    }

    /// Le masque se complète alors que les deux amis sont en ligne : chacun l'apprend aussitôt, envoie son défi, et
    /// les textes passent sous le masque sans reconnexion.
    #[tokio::test]
    async fn p9_masque_complete_en_ligne_se_met_en_route() {
        let attentes = |avis: &[Avis]| nb(avis, |x| matches!(x, Avis::Attente { .. }));
        let (mut a, mut b) = banc().await;
        a.ouvrir().await;
        b.ouvrir().await;
        let cle = Cle::neuve("e6-en-ligne-a", 1 << 40, 43);
        let (chemin, code) = fichier_de_a(&a, &cle, 43).await;
        b.m.importer(A, &chemin, code, true).await.0.unwrap();
        // Datés à la seconde par l'horloge du PC, qui marque ici 1 700 000 000 000 ms.
        assert_eq!((a.etat().cree_le, b.etat().cree_le), (1_700_000_000, 1_700_000_000));
        assert!(a.file.vider().is_empty() && b.file.vider().is_empty(), "un sens seul : rien à échanger");
        let cle = Cle::neuve("e6-en-ligne-b", 1 << 40, 44);
        let (r, avis) = creer(&b, &cle, 44).await;
        let cree = r.unwrap();
        assert_eq!((attentes(&avis), b.file.types()), (1, vec![KIND_MASQUE_DEFI]), "{avis:?}");
        let (r, avis) = a.m.importer(B, &cle.racine.join(&cree.fichier), transfert::lire_code(&cree.code).unwrap(), true).await;
        assert_eq!(r.unwrap().effacement, Effacement::Fait);
        assert_eq!((attentes(&avis), a.file.types()), (1, vec![KIND_MASQUE_DEFI]), "{avis:?}");
        pomper(&a, &b).await;
        texte_passe(&a, &b, "bonjour").await;
        texte_passe(&b, &a, "salut").await;
    }

    /// Le disque refuse au milieu d'une création : rien n'est gardé, ni ici ni sur la clé, et l'ami n'entend rien. Ce
    /// qui n'a pas pu être retiré se dit. Un fichier apparu entre-temps n'est pas à nous : il reste intact.
    #[tokio::test]
    async fn p9_creation_non_enregistree_ne_laisse_rien() {
        let refus = |e: std::io::Error| format!("masque non enregistré ({e}) : rien n'a été gardé");
        let plein = || std::io::Error::from_raw_os_error(112);
        let cle = Cle::neuve("e6-non-enregistree", 1 << 40, 45);
        let (a, _b) = banc().await;
        // La moitié est écrite, mais le disque rend quand même une erreur.
        a.disque.panne(Panne { apres: true, ..panne(Geste::Creer, ".e", 1, 112) });
        let (r, avis) = creer(&a, &cle, 45).await;
        assert_eq!((r.err(), avis), (Some(refus(plein())), vec![]));
        assert!(sans_fichier(&a), "{:?}", a.disque.noms());
        assert!(contenu_cle(&cle).is_empty(), "rien n'est allé sur la clé");
        // Pareil, et en plus la moitié ne s'efface pas.
        a.disque.panne(Panne { apres: true, ..panne(Geste::Creer, ".e", 1, 112) });
        a.disque.panne(panne(Geste::Supprimer, ".e", 1, 5));
        let (r, avis) = creer(&a, &cle, 45).await;
        let restee = Avis::Journal(format!("moitié d'envoi non retirée : {}", std::io::Error::from_raw_os_error(5)));
        assert_eq!((r.err(), avis), (Some(refus(plein())), vec![restee]));
        // Un fichier du même nom, apparu pendant le tirage.
        let (a, _b) = banc().await;
        let (disque, nom) = (a.disque.clone(), format!("{}.e", a.nom(&B)));
        a.disque.avant(Geste::Creer, ".e", { let nom = nom.clone(); Arc::new(move || disque.poser(&nom, b"autre")) });
        let r = creer(&a, &cle, 45).await.0;
        assert_eq!(r.err(), Some(refus(std::io::ErrorKind::AlreadyExists.into())));
        assert_eq!(a.disque.instantane().get(&nom).map(Vec::as_slice), Some(&b"autre"[..]), "intact");
        // La moitié de l'ami est déjà là et il est en ligne : ma création ratée ne lui apprend rien.
        let (mut a, _b) = banc().await;
        a.installer(B, &mut Etat::nouveau_destinataire(ID, 0, T, 9), None, Some(&autre_moitie(T)));
        a.ouvrir().await;
        a.recevoir(&trame_defi(&[4; 16], T, 0, &ID)).await;
        assert_eq!(statuts(&a.file), [(R_INCOMPLET, [4; 16])]);
        a.disque.panne(panne(Geste::Ecrire, ".0", 1, 112));
        assert_eq!(creer(&a, &cle, 45).await.0.err(), Some(refus(plein())));
        assert!(a.file.vider().is_empty(), "rien n'a changé pour l'ami");
        assert!(!a.disque.noms().contains(&format!("{}.e", a.nom(&B))));
        assert_eq!(a.statut().await, "reception-seule");
        assert!(contenu_cle(&cle).is_empty(), "rien n'est allé sur la clé");
    }

    /// La même chose à l'import : le disque refuse, rien n'est gardé ; un fichier qui n'est pas à nous reste intact.
    #[tokio::test]
    async fn p9_import_non_enregistre_ne_laisse_rien() {
        let refus = |e: std::io::Error| format!("masque non enregistré ({e}) : rien n'a été importé");
        let (a, b) = banc().await;
        let cle = Cle::neuve("e6-import-refuse", 1 << 40, 46);
        let (chemin, code) = fichier_de_a(&a, &cle, 46).await;
        // La moitié est écrite, mais le disque rend quand même une erreur.
        b.disque.panne(Panne { apres: true, ..panne(Geste::Creer, ".r", 1, 112) });
        let r = b.m.importer(A, &chemin, code.clone(), true).await.0;
        assert_eq!(r.unwrap_err(), refus(std::io::Error::from_raw_os_error(112)));
        assert!(sans_fichier(&b), "{:?}", b.disque.noms());
        // Un fichier du même nom, apparu pendant la lecture de la clé.
        let (disque, nom) = (b.disque.clone(), format!("{}.r", b.nom(&A)));
        b.disque.avant(Geste::Creer, ".r", { let nom = nom.clone(); Arc::new(move || disque.poser(&nom, b"autre")) });
        let r = b.m.importer(A, &chemin, code, true).await.0;
        assert_eq!(r.unwrap_err(), refus(std::io::ErrorKind::AlreadyExists.into()));
        assert_eq!(b.disque.instantane().get(&nom).map(Vec::as_slice), Some(&b"autre"[..]), "intact");
        assert!(chemin.exists(), "le fichier de la clé pourra resservir");
    }

    /// Création défaite alors que l'ami est en ligne, parce que la clé a disparu ou que le disque a refusé la dernière
    /// écriture : l'ami apprend où j'en suis, et ma moitié se refait sans qu'il soit question d'export interrompu.
    #[tokio::test]
    async fn p9_creation_defaite_se_dit_a_l_ami_et_se_refait() {
        for (i, (avec_reception, cle_disparue)) in [(false, false), (false, true), (true, false), (true, true)].into_iter().enumerate() {
            let (mut a, _b) = banc().await;
            if avec_reception {
                a.installer(B, &mut Etat::nouveau_destinataire(ID, 0, T, 9), None, Some(&autre_moitie(T)));
            }
            a.ouvrir().await;
            a.recevoir(&trame_defi(&[4; 16], T, 0, &ID)).await;
            let statut = [(if avec_reception { R_INCOMPLET } else { R_SANS_MASQUE }, [4; 16])];
            assert_eq!(statuts(&a.file), statut, "cas {i}");
            let cle = Cle::neuve(&format!("e6-defaite-{i}"), 1 << 40, 47);
            // Seul compte ce que l'ami entend une fois l'installation commencée.
            let file = a.file.clone();
            a.disque.avant(Geste::Creer, ".e", Arc::new(move || drop(file.vider())));
            if cle_disparue {
                let racine = cle.racine.clone();
                let geste = if avec_reception { Geste::Ecrire } else { Geste::Creer };
                a.disque.avant(geste, ".1", Arc::new(move || std::fs::remove_dir_all(&racine).unwrap()));
            } else {
                a.disque.panne(Panne { sauter: usize::from(avec_reception), ..panne(Geste::Ecrire, ".1", 1, 112) });
            }
            assert!(creer(&a, &cle, 47).await.0.is_err(), "cas {i}");
            assert_eq!(statuts(&a.file), statut, "cas {i} : l'ami apprend que j'en suis au même point");
            drop(cle);
            let cle = Cle::neuve(&format!("e6-refaite-{i}"), 1 << 40, 48);
            let (r, avis) = creer(&a, &cle, 48).await;
            assert_eq!(r.err(), None, "cas {i}");
            assert_eq!(exports_interrompus(&avis), 0, "cas {i} : {avis:?}");
        }
    }

    /// Création défaite, mais pas jusqu'au bout : ce qui reste, ici ou sur la clé, se dit.
    #[tokio::test]
    async fn p9_creation_defaite_dit_ce_qui_reste() {
        // La clé disparaît avant l'écriture du fichier, et ma moitié ne s'efface pas du disque.
        let (a, _b) = banc().await;
        let cle = Cle::neuve("e6-reste-ici", 1 << 40, 49);
        let racine = cle.racine.clone();
        a.disque.avant(Geste::Creer, ".1", Arc::new(move || std::fs::remove_dir_all(&racine).unwrap()));
        a.disque.panne(panne(Geste::Supprimer, ".e", 1, 5));
        let (r, avis) = creer(&a, &cle, 49).await;
        assert!(r.err().unwrap().starts_with("fichier non écrit sur la clé : "));
        let restee = format!("moitié d'envoi non retirée en défaisant la création : {}", std::io::Error::from_raw_os_error(5));
        assert_eq!(avis, [Avis::Journal(restee)]);
        // Le fichier est sur la clé, qui disparaît ; puis la dernière écriture échoue : il ne peut plus être effacé.
        let (a, _b) = banc().await;
        let cle = Cle::neuve("e6-reste-sur-la-cle", 1 << 40, 50);
        let racine = cle.racine.clone();
        a.disque.avant(Geste::Ecrire, ".0", Arc::new(move || std::fs::remove_dir_all(&racine).unwrap()));
        a.disque.panne(panne(Geste::Ecrire, ".1", 1, 112));
        let attendu = format!(
            "Ta moitié du masque avec {{nom}} n'a pas pu être enregistrée jusqu'au bout ({}) : elle a été retirée. Recrée-la. Le fichier resté sur la clé est inutilisable sans code : efface-le.",
            std::io::Error::from_raw_os_error(112)
        );
        assert_eq!(creer(&a, &cle, 50).await.0.err(), Some(attendu));
    }

    /// Un geste fait sous le verrou de l'ami, comme le gestionnaire les fait ; rend aussi ses avis.
    fn sous_verrou<R>(c: &Cote, f: impl FnOnce(&mut Dedans, &mut Ctx<'_>) -> R) -> (R, Vec<Avis>) {
        let p = c.m.pair(&c.ami);
        let mut d = p.verrou();
        let mut x = c.m.ctx(c.ami);
        let r = f(&mut d, &mut x);
        (r, x.avis)
    }

    /// Générateur simulé qui fait un geste avant de donner son premier mot : ce qui peut arriver d'autre pendant
    /// qu'une création tire sa moitié, hors du verrou de l'ami.
    struct PendantLeTirage<F> {
        vrai: Box<dyn Materiel>,
        geste: Option<F>,
    }

    impl<F: FnOnce() + Send> Materiel for PendantLeTirage<F> {
        fn disponible(&self) -> bool {
            self.vrai.disponible()
        }
        fn mot(&mut self) -> Option<u64> {
            if let Some(geste) = self.geste.take() {
                geste();
            }
            self.vrai.mot()
        }
    }

    async fn creer_pendant(c: &Cote, cle: &Cle, serie: u32, geste: impl FnOnce() + Send + 'static) -> Result<Cree, String> {
        let materiel = Box::new(PendantLeTirage { vrai: FauxMateriel::neuf().0, geste: Some(geste) });
        c.m.creer_moitie(c.ami, T, &cle.racine, serie, false, materiel).await.0
    }

    /// Ce que répondent, pour cet ami, une création, un import et une suppression.
    async fn autres_gestes(m: Arc<Masques>, ami: [u8; 32], racine: PathBuf, serie: u32) -> [Option<String>; 3] {
        let code = Zeroizing::new("0123456789ABCDEFGHJKMNPQRS".to_owned());
        [
            m.creer_moitie(ami, T, &racine, serie, false, FauxMateriel::neuf().0).await.0.err(),
            m.importer(ami, &racine.join("x.glmasque"), code, true).await.0.err(),
            m.supprimer(ami).await.0.err(),
        ]
    }

    /// Tant qu'une création ou un import est en route, rien d'autre ne touche au masque de cet ami.
    #[tokio::test]
    async fn p9_creation_ou_import_en_route_refuse_les_autres_gestes() {
        let (a, _b) = banc().await;
        let cle = Cle::neuve("e6-seul", 1 << 40, 51);
        let refus = [EN_COURS, EN_COURS, EN_COURS].map(|r| Some(r.to_owned()));
        // Une création en train de tirer sa moitié : elle va au bout.
        let (rt, autres) = (tokio::runtime::Handle::current(), autres_gestes(a.m.clone(), B, cle.racine.clone(), 51));
        let (dire, reponses) = std::sync::mpsc::channel();
        let cree = creer_pendant(&a, &cle, 51, move || dire.send(rt.block_on(autres)).unwrap()).await;
        assert_eq!(cree.err(), None);
        assert_eq!(reponses.try_recv(), Ok(refus.clone()));
        assert_eq!(a.statut().await, "emission-seule");
        // Un import en train de lire la clé : seul son début est passé sous le verrou.
        let (a, _b) = banc().await;
        assert!(matches!(sous_verrou(&a, |d, c| d.depart_import(c)).0, Ok(Depart::Rien)));
        assert_eq!(autres_gestes(a.m.clone(), B, cle.racine.clone(), 51).await, refus);
        assert!(a.disque.noms().is_empty());
    }

    /// Le masque de l'ami a changé pendant le tirage : la création ne s'installe pas dessus, et rien ne va sur la clé.
    #[tokio::test]
    async fn p9_creation_refusee_si_le_masque_a_change_entre_temps() {
        let recu = || Etat::nouveau_destinataire(ID, 0, T, 9);
        let (mut brule, mut complet) = (recu(), recu());
        brule.brule = true;
        complet.ajouter_emission(T, 1);
        complet.export_fini();
        let cas = [
            ("rien, puis la moitié de l'ami", None, EtatCharge::Lu(recu())),
            ("la moitié de l'ami, puis rien", Some(recu()), EtatCharge::Supprime),
            ("la moitié de l'ami, puis brûlée", Some(recu()), EtatCharge::Lu(brule)),
            ("la moitié de l'ami, puis les deux", Some(recu()), EtatCharge::Lu(complet)),
        ];
        let cle = Cle::neuve("e6-change", 1 << 40, 52);
        for (quoi, avant, pendant) in cas {
            let (a, _b) = banc().await;
            if let Some(mut e) = avant {
                a.installer(B, &mut e, None, Some(&autre_moitie(T)));
            }
            let p = a.m.pair(&B);
            let cree = creer_pendant(&a, &cle, 52, move || p.verrou().charge = pendant).await;
            assert_eq!(cree.err().as_deref(), Some("le masque de cet ami a changé entre-temps : rien n'a été créé"), "{quoi}");
            assert_eq!(a.disque.journal(), [], "{quoi}");
            assert!(contenu_cle(&cle).is_empty(), "{quoi}");
        }
    }

    /// Pareil à l'import : le masque a changé pendant la lecture de la clé, rien ne s'installe.
    #[tokio::test]
    async fn p9_import_refuse_si_le_masque_a_change_entre_temps() {
        let mut emission = Etat::nouveau_createur(ID, T, 1, 9);
        emission.export_fini();
        let cas = [
            ("rien, puis ma moitié", None, EtatCharge::Lu(emission.clone())),
            ("ma moitié, puis rien", Some(emission), EtatCharge::Supprime),
        ];
        for (quoi, avant, pendant) in cas {
            let (a, _b) = banc().await;
            if let Some(mut e) = avant {
                a.installer(B, &mut e, Some(&moitie(T)), None);
            }
            let depart = sous_verrou(&a, |d, c| d.depart_import(c)).0.unwrap();
            a.avec(|d| d.charge = pendant);
            let contenu = transfert::Contenu { id: ID, emetteur: B, destinataire: A, sens: 1, qualite: 1, moitie: Zeroizing::new(autre_moitie(T)) };
            let (r, _) = sous_verrou(&a, |d, c| d.installer_reception(c, depart, &contenu));
            assert_eq!(r, Err("le masque de cet ami a changé entre-temps : rien n'a été importé".into()), "{quoi}");
            assert_eq!(a.disque.journal(), [], "{quoi}");
        }
    }

    /// Une création ne finit, et ne défait, que ce qu'elle a installé. Le masque a changé pendant l'écriture sur la
    /// clé : il reste tel quel, et le fichier de la clé est effacé ; s'il ne peut pas l'être, c'est dit.
    #[tokio::test]
    async fn p9_creation_ne_touche_que_ce_qu_elle_a_installe() {
        let (_a, b) = banc().await;
        let cle = Cle::neuve("e6-remplacee", 1 << 40, 53);
        let (chemin, _) = fichier_de_a(&b, &cle, 53).await;
        let fichier = std::fs::read(&chemin).unwrap();
        let mut remis = Etat::nouveau_createur(ID, T, 1, 9);
        remis.export_fini();
        let autre_en_export = Etat::nouveau_createur([8; 16], T, 1, 9);
        for mut e in [remis, autre_en_export] {
            let (a, _b) = banc().await;
            a.installer(B, &mut e, Some(&moitie(T)), None);
            a.avec(|d| d.charge = EtatCharge::Lu(e.clone()));
            std::fs::write(&chemin, &fichier).unwrap();
            let finir = |d: &mut Dedans, c: &mut Ctx<'_>| {
                d.defaire_emission_installee(c, ID);
                d.finir_creation(c, ID, &chemin)
            };
            let supprime = "masque supprimé pendant sa création : rien n'a été gardé";
            assert_eq!(sous_verrou(&a, finir).0, Err(supprime.into()));
            assert!(!chemin.exists(), "fichier de la clé effacé");
            let reste = format!("{supprime}. Le fichier resté sur la clé est inutilisable sans code : efface-le.");
            assert_eq!(sous_verrou(&a, finir).0, Err(reste), "le fichier n'est plus là : rien ne dit qu'il est effacé");
            assert_eq!(a.disque.journal(), [], "rien d'écrit");
            assert_eq!(a.etat(), e, "masque intact");
        }
    }

    /// Un fichier qui n'est pas la seconde moitié de mon masque : l'import dit que nous avons commencé chacun le nôtre,
    /// et non que ce masque a déjà servi.
    #[tokio::test]
    async fn p9_import_d_un_autre_masque_que_le_mien() {
        let different = "vous avez chacun commencé un masque différent : supprimez le vôtre, puis importez le sien";
        let (a, b) = banc().await;
        // B a la moitié d'un premier masque, que A a supprimé puis refait.
        let cle = Cle::neuve("e6-different", 1 << 40, 54);
        let (chemin, code) = fichier_de_a(&a, &cle, 54).await;
        b.m.importer(A, &chemin, code, true).await.0.unwrap();
        a.m.supprimer(B).await.0.unwrap();
        let (chemin, code) = fichier_de_a(&a, &cle, 54).await;
        b.disque.journal();
        assert_eq!(b.m.importer(A, &chemin, code, true).await.0.unwrap_err(), different);
        assert_eq!(b.disque.journal(), []);
        assert!(chemin.exists(), "le fichier pourra resservir");
        // Un fichier de l'ami pour le MÊME masque, mais du même sens que ma moitié : pas la seconde.
        let (_, code) = transfert::nouveau_code();
        let contenu = transfert::Contenu { id: a.etat().id, emetteur: B, destinataire: A, sens: 0, qualite: 1, moitie: Zeroizing::new(autre_moitie(T)) };
        let chemin = cle.racine.join("du-meme-sens.glmasque");
        std::fs::write(&chemin, transfert::sceller(&contenu, &code, PARAMS_TRANSFERT).unwrap()).unwrap();
        a.disque.journal();
        assert_eq!(a.m.importer(B, &chemin, code, true).await.0.unwrap_err(), different);
        assert_eq!(a.disque.journal(), []);
        assert_eq!(a.statut().await, "emission-seule");
    }

    /// L'import qui devait compléter mon masque échoue à l'écriture de l'état : ma moitié reste seule, comme avant.
    /// Même un arrêt au milieu du retour en arrière laisse un état lisible, et le compteur de l'état ne recule jamais.
    #[tokio::test]
    async fn p9_import_du_second_sens_echoue_sans_abimer_l_etat() {
        let (a, b) = banc().await;
        let cle = Cle::neuve("e6-second-sens", 1 << 40, 55);
        let (chemin, code) = fichier_de_a(&a, &cle, 55).await;
        b.m.importer(A, &chemin, code, true).await.0.unwrap();
        let (chemin, code) = fichier_de_a(&b, &cle, 55).await;
        // Les deux copies sont écrites, mais le disque rend quand même une erreur.
        let presque = Panne { apres: true, ..panne(Geste::Ecrire, ".1", 1, 112) };
        let refus = format!("masque non enregistré ({}) : rien n'a été importé", std::io::Error::from_raw_os_error(112));
        a.disque.panne(presque);
        // … et le courant est coupé après la première copie de l'état remis.
        a.disque.couper_apres(4);
        assert_eq!(a.m.importer(B, &chemin, code.clone(), true).await.0.unwrap_err(), refus);
        let (a, statut) = relancer(a).await;
        assert_eq!(statut, "emission-seule");
        // Sans coupure : le même retour en arrière, puis un second essai qui réussit.
        a.disque.panne(presque);
        assert_eq!(a.m.importer(B, &chemin, code.clone(), true).await.0.unwrap_err(), refus);
        assert_eq!(a.statut().await, "emission-seule");
        assert!(!a.disque.noms().contains(&format!("{}.r", a.nom(&B))));
        let compteur = a.etat_disque(B).compteur;
        a.m.importer(B, &chemin, code, true).await.0.unwrap();
        assert_eq!(a.statut().await, "complet");
        assert!(a.etat_disque(B).compteur > compteur, "l'état écrit en dernier a le plus haut compteur");
    }

    // ---- Session ----

    fn position(trame: &[u8]) -> u64 {
        u64::from_be_bytes(trame[1..9].try_into().unwrap())
    }

    fn champ_8(trame: &[u8]) -> [u8; 16] {
        let mut champ = [0u8; 16];
        champ[..8].copy_from_slice(&trame[1..9]);
        champ[8..].copy_from_slice(&trame[trame.len() - SCEAU..trame.len() - SCEAU + 8]);
        champ
    }

    fn defi_de(trame: &[u8]) -> [u8; 16] {
        lire_defi(trame).unwrap().valeur
    }

    fn nb(avis: &[Avis], f: impl Fn(&Avis) -> bool) -> usize {
        avis.iter().filter(|a| f(a)).count()
    }

    fn journaux(avis: &[Avis]) -> usize {
        nb(avis, |a| matches!(a, Avis::Journal(_)))
    }

    /// Un texte de `de`, déposé ; rend sa trame (retirée de la file).
    async fn texte(de: &Cote, t: &str) -> Vec<u8> {
        let (r, _) = de.envoyer(t).await;
        assert!(matches!(r, Ok(IssueEnvoi::SousMasque { .. })), "{r:?}");
        let trames = de.file.vider();
        trames.into_iter().find(|x| x[0] == KIND_MASQUE).unwrap()
    }

    /// B tire un défi neuf (comme après un statut 8), par la tâche de reprise.
    async fn defi_neuf(c: &Cote) -> Vec<u8> {
        c.echange(|e| e.mon_defi = None);
        c.tic().await;
        c.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE_DEFI).expect("défi neuf déposé")
    }

    #[tokio::test]
    async fn p9_envoi_permis_seulement_si_le_dernier_defi_est_repondu() {
        let (a, b) = prets().await;
        let d2 = defi_neuf(&b).await;
        a.file.refuser_prochains(1);
        a.recevoir(&d2).await;
        assert!(!a.permis());
        assert_eq!(a.envoyer("x").await.0.unwrap_err(), ErreurMasque::Attente);
        assert!(a.file.vider().is_empty());
        a.h.avancer(REPRISE);
        a.tic().await;
        assert_eq!(a.file.types(), [KIND_MASQUE], "annonce pour le nouveau défi");
        assert_eq!(a.echange(|e| e.repondu), Some(defi_de(&d2)));
        assert!(matches!(a.envoyer("x").await.0, Ok(IssueEnvoi::SousMasque { numero: 1, .. })));
    }

    #[tokio::test]
    async fn p9_annonce_deposee_pour_un_ancien_defi_ne_permet_rien() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        livrer(&b, &a).await; // d1 : A y répond
        assert_eq!(a.file.types(), [KIND_MASQUE_DEFI, KIND_MASQUE]);
        let d2 = defi_neuf(&b).await;
        livrer(&a, &b).await; // le défi de A : B y répond
        let annonce_de_b = b.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        // L'annonce pour d1 arrive quand B attend une réponse à d2 : elle ne vaut plus rien.
        let pour_d1 = a.file.prendre().unwrap();
        let avant = b.etat();
        let avis = b.recevoir(&pour_d1).await;
        assert_eq!((avis.len(), journaux(&avis)), (1, 1), "{avis:?}");
        assert!(!b.echange(|e| e.prete));
        assert_eq!(b.etat(), avant, "rien n'en est appliqué");
        a.file.refuser_prochains(1);
        a.recevoir(&d2).await; // réponse à d2 non déposée
        a.recevoir(&annonce_de_b).await;
        assert!(a.echange(|e| e.prete));
        assert_ne!(a.echange(|e| e.repondu), Some(defi_de(&d2)));
        assert!(!a.permis());
        assert_eq!(a.envoyer("x").await.0.unwrap_err(), ErreurMasque::Attente);
    }

    #[tokio::test]
    async fn p9_statut_8_apres_pret_relance_le_defi() {
        let (a, _b) = prets().await;
        let t = texte(&a, "bonjour").await;
        let avis = a.recevoir(&trame_statut(R_TEXTE_REFUSE, &champ_8(&t))).await;
        assert!(avis.contains(&Avis::TexteRefuse { numero: 1 }), "{avis:?}");
        assert_eq!(a.file.types(), [KIND_MASQUE_DEFI]);
        assert!(!a.echange(|e| e.prete));
        // Le même statut une seconde fois : le texte n'est plus retenu.
        let avis = a.recevoir(&trame_statut(R_TEXTE_REFUSE, &champ_8(&t))).await;
        assert_eq!(nb(&avis, |x| matches!(x, Avis::TexteRefuse { .. })), 0);
    }

    #[tokio::test]
    async fn p9_texte_refuse_est_dit_avec_sa_position_et_son_sceau() {
        let (a, b) = prets().await;
        let t = texte(&a, "bonjour").await;
        b.recevoir(&t).await;
        let avis = b.recevoir(&t).await;
        assert!(avis.contains(&Avis::RefusMasque { motif: Refus::SousLaMarque }) || avis.contains(&Avis::RefusMasque { motif: Refus::Desordre }), "{avis:?}");
        assert_eq!(statuts(&b.file), [(R_TEXTE_REFUSE, champ_8(&t))]);
        let court = &t[..29];
        b.recevoir(court).await;
        assert_eq!(statuts(&b.file), [(R_TEXTE_REFUSE, champ_8(court))]);
        let avant = b.session(|s| s.refus);
        let avis = b.recevoir(&t[..20]).await;
        assert_eq!(b.session(|s| s.refus), avant + 1);
        assert_eq!(journaux(&avis), 1);
        assert!(b.file.vider().is_empty(), "aucun statut");
    }

    /// Les textes partis appartiennent au lien, pas au masque : leur refus se dit encore à un expéditeur qui a
    /// supprimé le sien entre-temps.
    #[tokio::test]
    async fn p9_refus_apres_suppression_de_mon_propre_masque() {
        for l_expediteur_aussi in [false, true] {
            let (a, b) = prets().await;
            let _ = a.m.supprimer(B).await;
            let t = texte(&b, "bonjour").await;
            a.recevoir(&t).await;
            let st = statuts(&a.file);
            assert!(st.contains(&(R_TEXTE_REFUSE, champ_8(&t))), "{st:?}");
            if l_expediteur_aussi {
                let _ = b.m.supprimer(A).await;
            }
            let avis = b.recevoir(&trame_statut(R_TEXTE_REFUSE, &champ_8(&t))).await;
            assert!(avis.contains(&Avis::TexteRefuse { numero: 1 }), "`envoyes` le retrouve ({l_expediteur_aussi}) : {avis:?}");
        }
    }

    #[tokio::test]
    async fn p9_statut_refuse_par_la_file_est_redepose_dans_l_ordre() {
        let (mut a, _b) = banc().await;
        a.ouvrir().await;
        a.file.refuser_prochains(3);
        for i in 1..=3u8 {
            a.recevoir(&trame_defi(&[i; 16], T, 0, &ID)).await;
        }
        assert!(a.file.vider().is_empty());
        for _ in 0..3 {
            a.tic().await;
        }
        assert_eq!(statuts(&a.file), [(R_SANS_MASQUE, [1; 16]), (R_SANS_MASQUE, [2; 16]), (R_SANS_MASQUE, [3; 16])]);
        a.file.refuser_prochains(usize::MAX);
        let mut avis = Vec::new();
        for i in 0..64u8 {
            avis.extend(a.recevoir(&trame_defi(&[i; 16], T, 0, &ID)).await);
        }
        assert_eq!(a.file.fermetures(), 0);
        avis.extend(a.recevoir(&trame_defi(&[0xEE; 16], T, 0, &ID)).await);
        assert_eq!(a.file.fermetures(), 1);
        assert_eq!(nb(&avis, |x| *x == Avis::Coupure { cause: CauseCoupure::StatutsEnAttente }), 1);
    }

    #[tokio::test]
    async fn p9_defi_ne_double_pas_un_statut_garde() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        a.file.vider();
        a.file.refuser_prochains(1);
        a.recevoir(&trame_defi(&[9; 16], T, 0, &[9; 16])).await; // statut 2 gardé
        a.echange(|e| e.mon_defi = None); // défi à tirer
        livrer(&b, &a).await; // annonce due
        assert!(a.file.vider().is_empty(), "rien devant le statut gardé");
        assert!(matches!(a.echange(|e| e.defi_ami.clone()), Some((_, Reponse::EnAttente { .. }))));
        a.tic().await;
        assert_eq!(a.file.types(), [KIND_MASQUE_STATUT, KIND_MASQUE_DEFI], "le statut d'abord");
        a.h.avancer(Duration::from_secs(1));
        a.tic().await;
        assert_eq!(a.file.types(), [KIND_MASQUE_STATUT, KIND_MASQUE_DEFI, KIND_MASQUE]);
    }

    /// Pour le lien, seuls les textes sont de la conversation : ni les défis, ni les annonces, ni les statuts, même
    /// redéposés.
    #[tokio::test]
    async fn p9_seuls_les_textes_sont_de_la_conversation() {
        let depots = |c: &Cote| -> Vec<(u8, bool)> { c.file.trames.lock().unwrap().iter().map(|(t, conversation)| (t[0], *conversation)).collect() };
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        livrer(&b, &a).await; // le défi de B : A y répond
        a.recevoir(&trame_defi(&[8; 16], T, 0, &[9; 16])).await;
        a.file.refuser_prochains(1);
        a.recevoir(&trame_defi(&[9; 16], T, 0, &[9; 16])).await; // statut gardé…
        a.tic().await; // … puis redéposé
        assert_eq!(depots(&a), [(KIND_MASQUE_DEFI, false), (KIND_MASQUE, false), (KIND_MASQUE_STATUT, false), (KIND_MASQUE_STATUT, false)]);
        pomper(&a, &b).await;
        assert!(matches!(a.envoyer("bonjour").await.0, Ok(IssueEnvoi::SousMasque { .. })));
        assert_eq!(depots(&a), [(KIND_MASQUE, true)]);
    }

    /// Une trame arrivée sur un lien qui n'a pas, ou plus, de session est ignorée ; le Journal le dit.
    #[tokio::test]
    async fn p9_trame_sans_session_va_au_journal() {
        let (a, _b) = prets().await;
        let avis = a.m.recevoir(B, 4_242, &trame_defi(&[1; 16], T, 0, &ID)).await;
        assert_eq!((journaux(&avis), avis.len()), (1, 1), "{avis:?}");
        assert!(a.file.vider().is_empty());
    }

    /// Masque bientôt fini : dit une fois par lien, chiffres compris. Un masque neuf ne dit rien.
    #[tokio::test]
    async fn p9_alertes_de_fin_de_masque_une_fois_par_lien() {
        let alertes = |avis: Vec<Avis>| -> Vec<Avis> { avis.into_iter().filter(|x| matches!(x, Avis::ResteBas { .. } | Avis::EtatBas { .. })).collect() };
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        assert!(alertes(a.ouvrir().await).is_empty());
        assert!(alertes(a.tic().await).is_empty());
        // Il reste 40 000 octets de texte et 30 annonces : moins de 10 % des deux zones.
        modifier(&a, |e| (e.reserve_texte, e.reserve_etat) = (491_520 - 40_000, 491_520 + 30 * 96));
        let attendues = [Avis::ResteBas { reste: 40_000, messages: 138 }, Avis::EtatBas { annonces: 30 }];
        assert_eq!(alertes(a.tic().await), attendues);
        assert!(alertes(a.tic().await).is_empty(), "une fois par lien");
        assert_eq!(alertes(a.ouvrir().await), attendues, "redites sur un autre lien");
    }

    #[tokio::test]
    async fn p9_masque_refait_pendant_la_session_repart_de_zero() {
        let (a, b) = prets().await;
        texte_passe(&b, &a, "avant").await;
        a.echange(|e| e.plancher_texte = Some(T / 2));
        let ancien = a.echange(|e| e.id_masque);
        let _ = a.m.supprimer(B).await;
        let _ = b.m.supprimer(A).await;
        a.file.vider();
        b.file.vider();
        let cle = Cle::neuve("e6-refait-a", 1 << 40, 21);
        let (chemin, code) = fichier_de_a(&a, &cle, 21).await;
        b.m.importer(A, &chemin, code, true).await.0.unwrap();
        let cle2 = Cle::neuve("e6-refait-b", 1 << 40, 22);
        let cree = creer(&b, &cle2, 22).await.0.unwrap();
        let code = transfert::lire_code(&cree.code).unwrap();
        a.m.importer(B, &cle2.racine.join(&cree.fichier), code, true).await.0.unwrap();
        assert_ne!(a.echange(|e| e.id_masque), ancien, "échange neuf");
        assert!(a.file.types().contains(&KIND_MASQUE_DEFI), "défi neuf");
        pomper(&a, &b).await;
        assert!(a.permis() && b.permis());
        let t = texte(&b, "après").await;
        assert_eq!(position(&t), 0);
        let avis = a.recevoir(&t).await;
        assert!(avis.iter().any(|x| matches!(x, Avis::Texte { numero: 1, .. })), "{avis:?}");
    }

    /// Une panique pendant l'annonce de l'ami emporte l'échange : l'opération suivante en ouvre un neuf, la tâche de
    /// reprise le relance, et les textes de l'ami passent sans reconnexion.
    #[tokio::test]
    async fn p9_panique_en_pleine_annonce_repart_d_un_echange_neuf() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        livrer(&a, &b).await; // le défi de A
        livrer(&b, &a).await; // celui de B
        livrer(&a, &b).await; // l'annonce de A : B peut envoyer
        assert!(b.permis());
        a.disque.avant(Geste::Ecrire, ".0", Arc::new(|| panic!("panique voulue par le test")));
        let avis = livrer(&b, &a).await.unwrap(); // l'annonce de B
        assert_eq!(avis, [Avis::Journal("réception sous masque interrompue".into())]);
        // Échange neuf : un défi pour un autre masque s'y dit, comme à l'ouverture d'un lien.
        let avis = a.recevoir(&trame_defi(&[9; 16], T, 0, &[9; 16])).await;
        assert_eq!(avis, [Avis::Absent { raison: R_AUTRE_MASQUE }]);
        assert_eq!(statuts(&a.file), [(R_AUTRE_MASQUE, [9; 16])]);
        a.tic().await;
        pomper(&a, &b).await;
        texte_passe(&b, &a, "salut").await;
    }

    #[tokio::test]
    async fn p9_suppression_pendant_une_session_prete_se_voit() {
        let (a, b) = prets().await;
        texte(&b, "parti").await;
        let mut faux = texte(&a, "abîmé").await;
        let n = faux.len();
        faux[n - 1] ^= 1;
        b.recevoir(&faux).await;
        b.file.vider();
        let garde = b.session(|s| (s.envoyes.len(), s.refus, s.sceaux_faux));
        assert_eq!(garde, (1, 1, 1));
        let _ = b.m.supprimer(A).await;
        assert_eq!(b.session(|s| (s.envoyes.len(), s.refus, s.sceaux_faux)), garde, "gardés");
        let mut avis = pomper(&a, &b).await;
        avis.extend(a.tic().await);
        avis.extend(pomper(&a, &b).await);
        assert_eq!(a.echange(|e| (e.ami, e.refuse)), (Some(R_SANS_MASQUE), true));
        assert!(!a.permis());
        assert_eq!(a.envoyer("x").await.0.unwrap_err(), ErreurMasque::AbsentChezLAmi(R_SANS_MASQUE));
    }

    #[tokio::test]
    async fn p9_recul_annonce_rend_le_statut_9_sans_rien_emettre() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        a.file.vider();
        let avant = a.etat();
        a.disque.journal();
        // Le recul se voit au plancher de mes annonces, ou à la marque de mes textes : l'un des deux suffit.
        for (defi, plancher, marque) in [([5; 16], T - 2 * ANNONCE, 0), ([6; 16], T, 288)] {
            a.recevoir(&trame_defi(&defi, plancher, marque, &ID)).await;
            assert_eq!(a.file.types(), [KIND_MASQUE_STATUT], "un statut, aucune annonce");
            assert_eq!(statuts(&a.file), [(R_RESTAURE, defi)]);
            assert!(matches!(a.echange(|e| e.defi_ami.clone()), Some((d, Reponse::Abandonnee)) if d == defi));
            assert_eq!(a.etat(), avant, "aucune position prise, rien brûlé");
            assert!(a.disque.journal().is_empty());
        }
    }

    #[tokio::test]
    async fn p9_recul_prouve_n_emet_plus_rien() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        let photo = a.disque.instantane();
        a.ouvrir().await;
        b.ouvrir().await;
        pomper(&a, &b).await;
        // A restauré : il a déjà pris la position T − 96, il l'a oubliée.
        a.disque.restaurer(photo);
        a.redemarrer().await;
        a.ouvrir().await;
        b.ouvrir().await;
        b.file.prendre(); // le défi de B est perdu
        livrer(&a, &b).await; // B répond au défi de A
        let annonce = b.file.prendre().unwrap();
        a.file.refuser_prochains(1);
        a.recevoir(&trame_defi(&[9; 16], T, 0, &[9; 16])).await; // un statut gardé
        a.recevoir(&trame_defi(&[6; 16], T, 0, &ID)).await; // une réponse en attente
        assert!(matches!(a.echange(|e| e.defi_ami.clone()), Some((_, Reponse::EnAttente { .. }))));
        let avis = a.recevoir(&annonce).await;
        assert!(avis.contains(&Avis::Restauration), "{avis:?}");
        assert!(a.etat().brule);
        assert_eq!(a.envoyer("x").await.0.unwrap_err(), ErreurMasque::Brule);
        a.tic().await;
        assert_eq!(statuts(&a.file), [(R_AUTRE_MASQUE, [9; 16]), (R_RESTAURE, [6; 16])]);
        a.recevoir(&trame_defi(&[7; 16], T, 0, &ID)).await;
        assert_eq!(a.file.vider().iter().map(|t| (t[0], lire_statut(t).map(|s| s.0).ok())).collect::<Vec<_>>(), [(KIND_MASQUE_STATUT, Some(R_RESTAURE))]);
    }

    /// La dernière place de la zone d'état sert encore ; ensuite, un défi reçoit un statut 4, un seul.
    #[tokio::test]
    async fn p9_derniere_annonce_part_puis_statut_4() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        a.file.vider();
        modifier(&a, |e| e.reserve_etat = 491_520 + 96);
        a.recevoir(&trame_defi(&[1; 16], T, 0, &ID)).await;
        let trames = a.file.vider();
        assert_eq!(trames.iter().map(|t| (t[0], position(t))).collect::<Vec<_>>(), [(KIND_MASQUE, 491_520)]);
        a.recevoir(&trame_defi(&[2; 16], T, 0, &ID)).await;
        a.tic().await;
        assert_eq!(statuts(&a.file), [(R_ANNONCES_EPUISEES, [2; 16])]);
    }

    /// A restauré après l'échange ; rend l'annonce de B qui le prouve, pas encore livrée.
    async fn annonce_qui_brule() -> (Cote, Cote, Vec<u8>) {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        let photo = a.disque.instantane();
        a.ouvrir().await;
        b.ouvrir().await;
        pomper(&a, &b).await;
        a.disque.restaurer(photo);
        a.redemarrer().await;
        a.ouvrir().await;
        b.ouvrir().await;
        b.file.prendre(); // le défi de B est perdu
        livrer(&a, &b).await; // B répond au défi de A
        let annonce = b.file.prendre().unwrap();
        (a, b, annonce)
    }

    fn journal_signale(ami: &[u8; 32], avis: Vec<Avis>, contient: &str) -> bool {
        let s = Collecteur::default();
        signaler(&s, ami, avis);
        let ev = s.0.into_inner().unwrap();
        ev.iter().any(|(nom, v)| nom == "ghost-masque" && v["quoi"] == "journal" && v["texte"].as_str().is_some_and(|t| t.contains(contient)))
    }

    /// Moitié brûlée : l'écrasement de ses blocs, fait par une tâche à part, dit ses échecs ; ils arrivent avec
    /// l'opération suivante sur cet ami, jusqu'au `Signaler`.
    #[tokio::test]
    async fn p9_effacement_apres_brulure_dit_ses_echecs() {
        let (a, _b, annonce) = annonce_qui_brule().await;
        a.disque.panne(panne(Geste::EnPlace, ".e", 1, 5));
        let avis = a.recevoir(&annonce).await;
        assert!(avis.contains(&Avis::Restauration), "{avis:?}");
        a.m.finir_taches().await;
        assert_eq!(Arc::strong_count(&a.m), 1, "la tâche d'effacement a lâché le gestionnaire");
        let avis = a.tic().await;
        assert!(journal_signale(&a.ami, avis, "non effacé"), "l'échec d'écrasement est dit");
        assert!(!journal_signale(&a.ami, a.tic().await, "non effacé"), "une seule fois");
    }

    /// La tâche de réception est abandonnée pendant que la brûlure s'écrit : l'écrasement part quand même, et
    /// l'avis « restauration », que personne n'attendait plus, arrive avec l'opération suivante.
    #[tokio::test]
    async fn p9_brulure_abandonnee_en_route_efface_et_le_dit_quand_meme() {
        let (a, _b, annonce) = annonce_qui_brule().await;
        let (tx, rx) = std::sync::mpsc::channel::<tokio::task::AbortHandle>();
        let rx = Mutex::new(rx);
        // Juste avant d'écrire l'état brûlé, sur le fil bloquant : la tâche qui attendait est abandonnée. L'écriture
        // ne reprend qu'une fois l'abandon effectif : la tâche, encore en route, pourrait sinon finir quand même.
        let abandonner = move || {
            let tache = rx.lock().unwrap().recv().unwrap();
            tache.abort();
            for _ in 0..30_000 {
                if tache.is_finished() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        a.disque.avant(Geste::Ecrire, ".1", Arc::new(abandonner));
        a.disque.journal();
        let (m, ami, lien) = (a.m.clone(), a.ami, a.lien);
        let tache = tokio::spawn(async move { m.recevoir(ami, lien, &annonce).await });
        tx.send(tache.abort_handle()).unwrap();
        assert!(tache.await.unwrap_err().is_cancelled());
        // La section critique abandonnée court encore peut-être : prendre le verrou de l'ami attend sa fin,
        // et donc le lancement de l'écrasement, décidé sous ce verrou.
        assert!(a.etat().brule);
        a.m.finir_taches().await;
        assert!(a.disque.journal().iter().any(|(g, n)| *g == Geste::EnPlace && n.ends_with(".e")), "blocs écrasés");
        let avis = a.tic().await;
        assert_eq!(avis.iter().filter(|x| **x == Avis::Restauration).count(), 1, "{avis:?}");
        assert!(!a.tic().await.contains(&Avis::Restauration), "une seule fois");
    }

    /// L'écrasement après brûlure attend la fin de l'envoi en cours (il lit peut-être ces blocs), puis passe. Rien ne
    /// dit alors qu'il n'a pas été lancé.
    #[test]
    fn p9_effacement_apres_brulure_attend_l_envoi_en_cours() {
        // Un seul fil bloquant : les opérations passent dans l'ordre où elles sont lancées.
        let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
        rt.block_on(async {
            let (a, _b, annonce) = annonce_qui_brule().await;
            let ecrases = || a.disque.journal().iter().filter(|(g, n)| *g == Geste::EnPlace && n.ends_with(".e")).count();
            let p = a.m.pair(&B);
            let envoi = p.envoi.lock().await;
            ecrases();
            let avis = a.recevoir(&annonce).await;
            assert!(avis.contains(&Avis::Restauration), "{avis:?}");
            assert_eq!(nb(&avis, |x| matches!(x, Avis::Journal(j) if j.contains("non lancé"))), 0, "{avis:?}");
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            a.tic().await;
            assert_eq!(ecrases(), 0, "l'envoi en cours n'a pas fini");
            drop(envoi);
            a.m.finir_taches().await;
            assert!(ecrases() > 0, "blocs écrasés ensuite");
        });
    }

    /// Les tâches d'effacement restent attendues tant qu'elles courent ; les finies ne s'accumulent pas.
    #[tokio::test]
    async fn p9_taches_d_effacement_gardees_jusqu_a_leur_fin() {
        let (a, _b) = banc().await;
        let p = a.m.pair(&B);
        let nombre = || a.m.taches.lock().unwrap().len();
        let envoi = p.envoi.lock().await;
        for attendu in [1, 2] {
            assert!(a.m.effacer_apres_brulure(p.clone(), B, None));
            assert_eq!(nombre(), attendu, "aucune ne peut finir");
        }
        drop(envoi);
        for _ in 0..1_000 {
            if a.m.taches.lock().unwrap().iter().all(|t| t.is_finished()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(a.m.effacer_apres_brulure(p.clone(), B, None));
        assert_eq!(nombre(), 1, "les deux premières ont fini");
        a.m.finir_taches().await;
    }

    /// Les avis que personne n'attendait sont gardés pour l'opération suivante : les 64 derniers, dans l'ordre, et
    /// rendus une seule fois.
    #[tokio::test]
    async fn p9_avis_gardes_pour_la_suite_les_64_derniers() {
        let (a, _b) = banc().await;
        let p = a.m.pair(&B);
        for i in 0..70 {
            p.differer(vec![Avis::Journal(i.to_string())]);
        }
        let attendus: Vec<Avis> = (6..70).map(|i| Avis::Journal(i.to_string())).collect();
        assert_eq!(a.m.etat_ui(B).await.1, attendus);
        assert!(a.m.etat_ui(B).await.1.is_empty(), "une seule fois");
    }

    /// L'appelant part pendant que le texte de l'ami est en train d'être accepté : ce texte n'est pas perdu, il
    /// arrive avec l'opération suivante, une seule fois.
    #[tokio::test]
    async fn p9_texte_accepte_sans_son_appelant_arrive_avec_la_suite() {
        let (a, b) = prets().await;
        let t = texte(&b, "gardé").await;
        let (entre, au_milieu) = std::sync::mpsc::channel::<()>();
        let (liberer, attendre) = std::sync::mpsc::channel::<()>();
        let attendre = Mutex::new(attendre);
        let arret = move || {
            let _ = entre.send(());
            let _ = attendre.lock().unwrap().recv_timeout(Duration::from_secs(30));
        };
        a.disque.avant(Geste::Ecrire, ".0", Arc::new(arret));
        let mut reception = Box::pin(a.recevoir(&t));
        assert!(sonder(reception.as_mut()).is_pending());
        au_milieu.recv_timeout(Duration::from_secs(30)).expect("l'état du texte accepté s'écrit");
        drop(reception);
        liberer.send(()).unwrap();
        let arrives = |avis: &[Avis]| nb(avis, |x| matches!(x, Avis::Texte { texte, .. } if texte == "gardé"));
        assert_eq!(arrives(&a.tic().await), 1);
        assert_eq!(arrives(&a.tic().await), 0, "une seule fois");
    }

    /// Une opération rend le gestionnaire AVANT de réveiller son appelant : celui qui le lâche aussitôt est bien le
    /// dernier à le tenir, et rend le verrou du dossier.
    #[tokio::test]
    async fn p9_gestionnaire_rendu_avant_le_reveil_de_l_appelant() {
        use std::future::Future;
        /// Réveillé par la fin de l'opération, il compte ceux qui tiennent encore le gestionnaire.
        struct Reveil {
            m: std::sync::Weak<Masques>,
            compte: std::sync::mpsc::Sender<usize>,
        }
        impl std::task::Wake for Reveil {
            fn wake(self: Arc<Self>) {
                let _ = self.compte.send(self.m.strong_count());
            }
        }
        let (a, _b) = banc().await;
        let (compte, au_reveil) = std::sync::mpsc::channel();
        let reveil = std::task::Waker::from(Arc::new(Reveil { m: Arc::downgrade(&a.m), compte }));
        let p = a.m.pair(&B);
        let mut lecture = Box::pin(a.m.etat_ui(B));
        {
            // Verrou de l'ami pris : l'opération ne peut pas finir avant d'être attendue.
            let _occupe = p.verrou();
            assert!(lecture.as_mut().poll(&mut std::task::Context::from_waker(&reveil)).is_pending());
        }
        assert_eq!(au_reveil.recv_timeout(Duration::from_secs(30)), Ok(1), "seul l'appelant tient encore le gestionnaire");
        lecture.await;
    }

    /// Au réveil de l'appelant, son résultat est déjà à prendre, et plus rien de ce qu'il lui faut n'est tenu. Un
    /// exécuteur a le droit de le reprendre DANS ce réveil, sur le fil même de l'opération : une attente, même
    /// courte, le bloquerait alors pour toujours.
    #[test]
    fn p9_appelant_repris_dans_son_reveil_finit_aussitot() {
        use std::future::Future;
        /// Reprend sa tâche sur place, dès le réveil.
        struct SurPlace(Mutex<Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>>);
        impl std::task::Wake for SurPlace {
            fn wake(self: Arc<Self>) {
                let prise = self.0.lock().unwrap().take();
                let Some(mut tache) = prise else { return };
                let reveil = std::task::Waker::from(self.clone());
                if tache.as_mut().poll(&mut std::task::Context::from_waker(&reveil)).is_pending() {
                    *self.0.lock().unwrap() = Some(tache);
                }
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (a, _b) = rt.block_on(banc());
        let (fini, attendre) = std::sync::mpsc::channel();
        let (m, p) = (a.m.clone(), a.m.pair(&B));
        let tache = Box::pin(async move {
            let _ = fini.send(m.etat_ui(B).await.0.statut);
        });
        {
            // Verrou de l'ami pris : l'opération ne peut pas finir avant d'être attendue.
            let _occupe = p.verrou();
            let _dans = rt.enter();
            std::task::Wake::wake(Arc::new(SurPlace(Mutex::new(Some(tache)))));
        }
        let resultat = attendre.recv_timeout(Duration::from_secs(30));
        rt.shutdown_background(); // un fil bloqué ne doit pas bloquer le test qui le dit
        assert_eq!(resultat, Ok("aucun"), "l'appelant repris dans son réveil n'a pas fini");
    }

    /// Livre une trame de `de` à `vers` en notant les positions de toute trame 13 qui passe.
    async fn livrer_note(de: &Cote, vers: &Cote, notees: &mut Vec<u64>) -> bool {
        let Some(t) = de.file.prendre() else { return false };
        if t[0] == KIND_MASQUE && t.len() >= SURCOUT_TRAME {
            notees.push(position(&t));
        }
        vers.recevoir(&t).await;
        true
    }

    async fn pomper_note(a: &Cote, b: &Cote, notees: &mut Vec<u64>) {
        for _ in 0..200 {
            let x = livrer_note(a, b, notees).await;
            let mut rien = Vec::new();
            let y = livrer_note(b, a, &mut rien).await;
            if !x && !y {
                return;
            }
        }
        panic!("les files ne se vident pas");
    }

    /// Le recul se prouve alors que l'ami attend une réponse sur deux liens : chacun reçoit son statut 9, une fois, et
    /// plus aucune annonce ne part.
    #[tokio::test]
    async fn p9_recul_prouve_dit_a_chaque_reponse_due() {
        let (a, _b, annonce) = annonce_qui_brule().await;
        let f2 = Arc::new(FileMemoire::default());
        let (_g2, _) = a.m.ouvrir_session(B, LIEN2, f2.clone()).await;
        let liens = [(a.lien, a.file.clone(), [1; 16]), (LIEN2, f2, [2; 16])];
        for (lien, file, defi) in &liens {
            file.vider();
            file.refuser_prochains(1);
            a.m.recevoir(B, *lien, &trame_defi(&[9; 16], T, 0, &[9; 16])).await; // un statut gardé…
            a.m.recevoir(B, *lien, &trame_defi(defi, T, 0, &ID)).await; // … donc une réponse en attente
        }
        assert!(a.recevoir(&annonce).await.contains(&Avis::Restauration));
        a.h.avancer(Duration::from_secs(5));
        for (lien, file, defi) in &liens {
            a.m.tic(B, *lien).await;
            a.m.tic(B, *lien).await;
            assert!(file.types().iter().all(|t| *t == KIND_MASQUE_STATUT), "{:?}", file.types());
            assert_eq!(statuts(file), [(R_AUTRE_MASQUE, [9; 16]), (R_RESTAURE, *defi)]);
        }
    }

    /// A est restauré deux fois de la même copie. Entre les deux, une annonce de A est perdue avec le lien,
    /// puis le reste de ce qu'il émet arrive chez B : la seconde restauration est donc prouvable, et la
    /// position de l'annonce perdue ne doit pas resservir.
    #[tokio::test]
    async fn p9_deux_restaurations_de_la_meme_copie() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        let mut emises = Vec::new();
        a.ouvrir().await;
        b.ouvrir().await;
        pomper_note(&a, &b, &mut emises).await;
        // La copie est prise après l'échange initial.
        let photo = a.disque.instantane();

        // Première restauration : rien n'a été émis depuis la copie, elle ne se voit pas encore.
        a.disque.restaurer(photo.clone());
        a.redemarrer().await;
        a.ouvrir().await;
        b.ouvrir().await;
        // Le défi de B arrive ; l'annonce de A qui y répond est perdue, puis le lien tombe.
        assert!(livrer(&b, &a).await.is_some(), "défi de B");
        let mut jetees = 0;
        for t in a.file.vider() {
            if t[0] == KIND_MASQUE && t.len() >= SURCOUT_TRAME {
                emises.push(position(&t));
                jetees += 1;
            }
        }
        assert_eq!(jetees, 1, "une annonce de A est perdue");
        // Reconnexion sans restauration : nouvelle annonce, à une position neuve, et deux textes qui arrivent.
        a.ouvrir().await;
        b.ouvrir().await;
        pomper_note(&a, &b, &mut emises).await;
        assert!(a.permis() && b.permis());
        for t in ["un", "deux"] {
            a.envoyer(t).await.0.unwrap();
            let t = a.file.prendre().unwrap();
            emises.push(position(&t));
            assert!(b.recevoir(&t).await.iter().any(|x| matches!(x, Avis::Texte { .. })), "texte reçu par B");
        }

        // Seconde restauration, de la même copie : ce que B a reçu la prouve.
        a.disque.restaurer(photo);
        a.redemarrer().await;
        a.ouvrir().await;
        b.ouvrir().await;
        pomper_note(&a, &b, &mut emises).await;
        let _ = a.envoyer("encore").await;
        pomper_note(&a, &b, &mut emises).await;
        for _ in 0..3 {
            a.h.avancer(Duration::from_secs(5));
            a.tic().await;
            b.tic().await;
            pomper_note(&a, &b, &mut emises).await;
        }
        let mut uniques = emises.clone();
        uniques.sort_unstable();
        uniques.dedup();
        assert_eq!(uniques.len(), emises.len(), "aucune position émise deux fois : {emises:?}");
        assert!(a.etat().brule, "le recul est prouvé");
        assert!(matches!(a.envoyer("x").await.0, Err(ErreurMasque::Brule)));
    }

    #[tokio::test]
    async fn p9_panne_disque_se_repare_sans_reconnexion() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        let defi_de_b = b.echange(|e| e.mon_defi).unwrap();
        a.disque.panne(panne(Geste::Ecrire, ".0", usize::MAX, 112));
        let mut avis = livrer(&b, &a).await.unwrap();
        assert!(!a.avec(|d| d.repondus.connus.contains(&defi_de_b)), "rien n'est écrit : ce défi n'est pas répondu");
        livrer(&a, &b).await; // le défi de A
        avis.extend(livrer(&b, &a).await.unwrap()); // l'annonce de B : appliquée
        assert!(matches!(a.envoyer("x").await.0, Err(ErreurMasque::Ecriture(_))));
        assert_eq!(a.envoyer("x").await.0.unwrap_err().to_string().split(':').next(), Some("MASQUE_ECRITURE"));
        let mut statuts_7 = 0;
        for s in 1..=20 {
            a.h.avancer(Duration::from_secs(1));
            if s == 12 {
                a.disque.reparer();
            }
            avis.extend(a.tic().await);
            for t in a.file.vider() {
                if t[0] == KIND_MASQUE_STATUT && lire_statut(&t).unwrap().0 == R_ETAT_NON_ECRIT {
                    statuts_7 += 1;
                }
                b.recevoir(&t).await;
            }
        }
        statuts_7 += statuts(&a.file).iter().filter(|s| s.0 == R_ETAT_NON_ECRIT).count();
        assert_eq!(statuts_7, 1, "statut 7 une fois");
        assert_eq!(nb(&avis, |x| matches!(x, Avis::AnnonceNonEcrite { .. })), 1, "{avis:?}");
        assert!(a.avec(|d| d.repondus.connus.contains(&defi_de_b)), "répondu une fois le disque réparé");
        pomper(&a, &b).await;
        assert!(a.permis() && b.permis(), "prêt sans reconnexion");
    }

    #[tokio::test]
    async fn p9_statut_7_dit_une_fois() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        a.file.vider();
        a.disque.panne(panne(Geste::Ecrire, ".0", usize::MAX, 112));
        livrer(&b, &a).await;
        for _ in 0..12 {
            a.h.avancer(Duration::from_secs(1));
            a.tic().await;
        }
        let st = statuts(&a.file);
        assert_eq!(st.iter().filter(|s| s.0 == R_ETAT_NON_ECRIT).count(), 1, "{st:?}");
    }

    /// Deux états dont la zone d'état est épuisée.
    fn masque_epuise(a: &Cote, b: &Cote) {
        let (ma, mb) = (moitie(T), autre_moitie(T));
        let mut ea = Etat::nouveau_createur(ID, T, 1, 9);
        ea.export_fini();
        ea.ajouter_reception(T);
        ea.reserve_etat = ea.fin_texte_e().unwrap();
        a.installer(b.moi, &mut ea, Some(&ma), Some(&mb));
        let mut eb = Etat::nouveau_destinataire(ID, 0, T, 9);
        eb.ajouter_emission(T, 1);
        eb.export_fini();
        eb.reserve_etat = eb.fin_texte_e().unwrap();
        b.installer(a.moi, &mut eb, Some(&mb), Some(&ma));
    }

    #[tokio::test]
    async fn p9_deux_moities_epuisees_ne_bouclent_pas() {
        let (mut a, mut b) = banc().await;
        masque_epuise(&a, &b);
        a.ouvrir().await;
        b.ouvrir().await;
        let avis = pomper(&a, &b).await;
        assert_eq!(nb(&avis, |x| *x == Avis::Absent { raison: R_ANNONCES_EPUISEES }), 2, "{avis:?}");
        for c in [&a, &b] {
            assert_eq!(c.echange(|e| (e.ami, e.refuse, e.prete)), (Some(R_ANNONCES_EPUISEES), false, false));
        }
        for _ in 0..5 {
            a.h.avancer(Duration::from_secs(1));
            a.tic().await;
            b.tic().await;
            assert!(a.file.vider().is_empty() && b.file.vider().is_empty(), "aucune relance");
        }
    }

    #[tokio::test]
    async fn p9_manquants_comptes_une_seule_fois() {
        let (a, b) = prets().await;
        let perdus = [texte(&b, "1").await, texte(&b, "2").await, texte(&b, "3").await];
        let d = defi_neuf(&a).await;
        b.recevoir(&d).await;
        let annonce = b.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        let avis = a.recevoir(&annonce).await;
        assert!(avis.contains(&Avis::Manquants { n: 3 }), "{avis:?}");
        // Un retardataire au-dessus du plancher (le plancher est abaissé à la main : sans attaquant, un
        // perdu annoncé est toujours sous le plancher que pose l'annonce).
        a.echange(|e| e.plancher_texte = Some(position(&perdus[2])));
        let avis = a.recevoir(&perdus[2]).await;
        assert!(avis.iter().any(|x| matches!(x, Avis::Texte { numero: 3, manquants: 0, .. })), "{avis:?}");
        assert!(avis.contains(&Avis::ManquantArrive));
        let quatre = texte(&b, "4").await;
        let avis = a.recevoir(&quatre).await;
        assert!(avis.iter().any(|x| matches!(x, Avis::Texte { numero: 4, manquants: 0, .. })), "{avis:?}");
        assert!(!avis.contains(&Avis::ManquantArrive));
    }

    /// Une trame de B vers A, scellée à la position voulue par qui a le masque.
    fn de_b(position: u64, clair: &[u8]) -> Vec<u8> {
        let debut = position as usize;
        chiffrer(&autre_moitie(T)[debut..debut + CLE + clair.len()], 1, position, &ID, clair).to_vec()
    }

    /// Ce que l'annonce de l'ami apprend : les textes manquants et non reçus, à partir d'un seul ; et son propre
    /// recul, une fois par lien.
    #[tokio::test]
    async fn p9_annonce_dit_les_textes_perdus_et_le_recul_de_l_ami() {
        let annonce = |defi: [u8; 16], position: u64, num_envoi: u64| {
            de_b(position, &clair_annonce(&Annonce { defi, marque: 0, num_recu: 0, num_envoi, reserve_texte: 0, plancher_etat: T }))
        };
        let dits = |avis: Vec<Avis>| -> Vec<Avis> { avis.into_iter().filter(|x| matches!(x, Avis::Manquants { .. } | Avis::NonRecus { .. } | Avis::AmiRestaure)).collect() };
        for (envoyes, attendus) in [(0, vec![]), (1, vec![Avis::Manquants { n: 1 }, Avis::NonRecus { n: 1 }])] {
            let (mut a, b) = banc().await;
            masque_de_test(&a, &b, T);
            a.ouvrir().await;
            modifier(&a, |e| e.num_envoi = envoyes);
            let mon_defi = a.echange(|e| e.mon_defi).unwrap();
            assert_eq!(dits(a.recevoir(&annonce(mon_defi, T - 96, envoyes)).await), attendus);
            assert!(a.echange(|e| e.prete));
        }
        // A a déjà reçu deux textes de B, qui dit n'en avoir envoyé qu'un : B a reculé.
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        modifier(&a, |e| e.num_recu = 2);
        let mon_defi = a.echange(|e| e.mon_defi).unwrap();
        assert_eq!(dits(a.recevoir(&annonce(mon_defi, T - 96, 1)).await), [Avis::AmiRestaure]);
        let autre = defi_de(&defi_neuf(&a).await);
        assert!(dits(a.recevoir(&annonce(autre, T - 2 * 96, 1)).await).is_empty(), "une fois par lien");
        a.ouvrir().await;
        let mon_defi = a.echange(|e| e.mon_defi).unwrap();
        assert_eq!(dits(a.recevoir(&annonce(mon_defi, T - 3 * 96, 1)).await), [Avis::AmiRestaure], "redit sur un autre lien");
    }

    /// Pourquoi un texte est refusé : l'utilisateur lit la vraie raison, et l'ami apprend lequel.
    #[tokio::test]
    async fn p9_motif_de_chaque_texte_refuse() {
        let refus = |avis: &[Avis], attendu: Refus| {
            assert!(avis.contains(&Avis::RefusMasque { motif: attendu }), "attendu {attendu:?} : {avis:?}");
            assert!(!avis.iter().any(|x| matches!(x, Avis::Texte { .. })), "{avis:?}");
        };
        // Aucun masque ici avec cet ami.
        let (mut a, _b) = banc().await;
        a.ouvrir().await;
        let t = de_b(288, &clair_texte(1, 0, "x"));
        refus(&a.recevoir(&t).await, Refus::HorsZone);
        assert_eq!(statuts(&a.file), [(R_TEXTE_REFUSE, champ_8(&t))]);
        // Ma copie du masque ne se lit pas : ce n'est pas un sceau faux.
        let (a, b) = prets().await;
        let t = texte(&b, "illisible").await;
        a.disque.panne(panne(Geste::LirePlage, ".r", 1, 5));
        refus(&a.recevoir(&t).await, Refus::MasqueIllisible);
        assert_eq!(statuts(&a.file), [(R_TEXTE_REFUSE, champ_8(&t))]);
        assert_eq!(a.session(|s| s.sceaux_faux), 0);
        // Un numéro déjà reçu, à une position neuve.
        let (a, b) = prets().await;
        a.recevoir(&texte(&b, "un").await).await;
        let t = de_b(288, &clair_texte(1, 0, "encore un"));
        refus(&a.recevoir(&t).await, Refus::Desordre);
        assert_eq!(statuts(&a.file), [(R_TEXTE_REFUSE, champ_8(&t))]);
        // Une trame tronquée, mais assez longue pour être citée.
        let (a, b) = prets().await;
        texte(&b, "un").await;
        let t = texte(&b, "deux").await;
        assert_eq!(position(&t), 288);
        refus(&a.recevoir(&t[..40]).await, Refus::Format);
        assert_eq!(statuts(&a.file), [(R_TEXTE_REFUSE, champ_8(&t[..40]))]);
    }

    #[tokio::test]
    async fn p9_soixante_cinquieme_refus_ferme_le_lien() {
        let (a, b) = prets().await;
        let t = texte(&a, "un").await;
        b.recevoir(&t).await;
        let mut avis = Vec::new();
        for i in 1..=67 {
            avis.extend(b.recevoir(&t).await);
            assert_eq!(b.file.fermetures(), usize::from(i > 64), "refus {i}");
        }
        assert_eq!(nb(&avis, |x| *x == Avis::Coupure { cause: CauseCoupure::TextesRefuses }), 1);
        let (a, b) = prets().await;
        let mut avis = Vec::new();
        for i in 1..=4 {
            let mut faux = texte(&a, "abîmé").await;
            let n = faux.len();
            faux[n - 1] ^= 1;
            avis.extend(b.recevoir(&faux).await);
            assert_eq!(b.file.fermetures(), usize::from(i >= 3), "sceau faux {i}");
        }
        assert_eq!(nb(&avis, |x| *x == Avis::Coupure { cause: CauseCoupure::SceauxFaux }), 1);
    }

    /// Une trame 13 trop courte pour être citée compte comme un texte refusé : la 65e ferme le lien, une fois.
    #[tokio::test]
    async fn p9_trames_trop_courtes_ferment_aussi_le_lien() {
        let (_a, b) = prets().await;
        let mut avis = Vec::new();
        for i in 1..=67 {
            avis.extend(b.recevoir(&[KIND_MASQUE; 20]).await);
            assert_eq!(b.file.fermetures(), usize::from(i > 64), "trame {i}");
        }
        assert_eq!(nb(&avis, |x| *x == Avis::Coupure { cause: CauseCoupure::TextesRefuses }), 1);
        assert!(b.file.vider().is_empty(), "rien à citer : aucun statut");
    }

    /// Les 64 derniers textes déposés sont retenus : un refus de l'ami retrouve le sien par sa position ET son
    /// sceau. Un texte plus ancien, ou un refus qui ne correspond qu'à moitié, va au Journal.
    #[tokio::test]
    async fn p9_refus_de_l_ami_retrouve_les_64_derniers_textes() {
        let (a, _b) = prets().await;
        let mut champs = Vec::new();
        for i in 1..=65 {
            champs.push(champ_8(&texte(&a, &i.to_string()).await));
        }
        let (mut autre_sceau, mut autre_position) = (champs[1], champs[1]);
        autre_sceau[15] ^= 1;
        autre_position[7] ^= 1;
        for (champ, quoi) in [(champs[0], "plus ancien que les 64 derniers"), (autre_sceau, "autre sceau"), (autre_position, "autre position")] {
            let avis = a.recevoir(&trame_statut(R_TEXTE_REFUSE, &champ)).await;
            assert_eq!((journaux(&avis), avis.len()), (1, 1), "{quoi} : {avis:?}");
        }
        for (champ, numero) in [(champs[1], 2), (champs[64], 65)] {
            let avis = a.recevoir(&trame_statut(R_TEXTE_REFUSE, &champ)).await;
            assert!(avis.contains(&Avis::TexteRefuse { numero }), "{avis:?}");
            assert_eq!(journaux(&avis), 0, "rien d'autre à en dire : {avis:?}");
        }
    }

    /// Un défi déjà répondu n'obtient pas une seconde annonce, tant qu'il est parmi les 1 024 derniers.
    #[tokio::test]
    async fn p9_defi_repondu_retenu_parmi_les_1024_derniers() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        a.file.vider();
        let defi = trame_defi(&[3; 16], T, 0, &ID);
        a.recevoir(&defi).await;
        assert_eq!(a.file.vider().len(), 1, "répondu");
        let en_repondre = |autres: std::ops::Range<u32>| {
            a.avec(|d| {
                for i in autres {
                    let mut x = [0u8; 16];
                    x[..4].copy_from_slice(&(i + 100).to_be_bytes());
                    d.repondus.inscrire(x);
                }
            })
        };
        for autres in [0..0, 0..1_023] {
            en_repondre(autres);
            let avis = a.recevoir(&defi).await;
            assert_eq!((journaux(&avis), avis.len()), (1, 1), "encore retenu : {avis:?}");
            assert!(a.file.vider().is_empty(), "aucune seconde annonce");
        }
        en_repondre(1_023..1_024);
        a.recevoir(&defi).await;
        assert_eq!(a.file.types(), [KIND_MASQUE], "oublié : répondu comme un défi neuf");
    }

    #[tokio::test]
    async fn p9_defi_hors_bornes_ou_deja_repondu_ignore() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        a.file.vider();
        let bas = a.etat().fin_texte_e().unwrap();
        let avis = a.recevoir(&trame_defi(&[1; 16], bas - ANNONCE, 0, &ID)).await;
        assert_eq!(journaux(&avis), 1);
        let avis = a.recevoir(&trame_defi(&[2; 16], T, bas + 1, &ID)).await;
        assert_eq!(journaux(&avis), 1);
        a.avec(|d| d.repondus.inscrire([3; 16]));
        let avis = a.recevoir(&trame_defi(&[3; 16], T, 0, &ID)).await;
        assert_eq!(journaux(&avis), 1);
        assert!(a.file.vider().is_empty(), "ignorés : rien ne part");
        a.avec(|d| {
            for i in 0..=REPONDUS_MAX as u32 {
                let mut x = [0u8; 16];
                x[..4].copy_from_slice(&(i + 100).to_be_bytes());
                d.repondus.inscrire(x);
            }
            assert_eq!(d.repondus.ordre.len(), REPONDUS_MAX);
            assert_eq!(d.repondus.connus.len(), REPONDUS_MAX);
            assert!(!d.repondus.connus.contains(&[3; 16]), "le plus ancien sort");
        });
    }

    #[tokio::test]
    async fn p9_indice_faux_rend_le_statut_2() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        a.file.vider();
        a.recevoir(&trame_defi(&[4; 16], T, 0, &[9; 16])).await;
        assert_eq!(statuts(&a.file), [(R_AUTRE_MASQUE, [4; 16])]);
        assert_eq!(a.echange(|e| e.ami), Some(R_AUTRE_MASQUE));
        a.recevoir(&trame_defi(&[5; 16], T, 0, &ID)).await;
        assert_eq!(a.echange(|e| e.ami), None, "effacé par un défi juste");
        assert_eq!(a.file.types(), [KIND_MASQUE]);
        // Prêt : le statut part, `ami` ne bouge pas.
        let (a, _b) = prets().await;
        a.recevoir(&trame_defi(&[6; 16], T, 0, &[9; 16])).await;
        assert_eq!(statuts(&a.file), [(R_AUTRE_MASQUE, [6; 16])]);
        assert_eq!(a.echange(|e| e.ami), None);
    }

    /// Trois annonces d'avance, puis une toutes les trente secondes ; au repos, le seau se remplit sans déborder.
    #[test]
    fn p9_seau_rend_un_jeton_toutes_les_trente_secondes() {
        let debut = Instant::now();
        let mut seau = Seau { jetons: 3, depuis: None };
        let mut prendre = |secondes: u64| {
            let oui = seau.disponible(debut + Duration::from_secs(secondes));
            if oui {
                seau.jetons -= 1;
            }
            oui
        };
        let demandes = [
            (0, [true, true, true, false]),
            (29, [false; 4]),
            (30, [true, false, false, false]),
            (59, [false; 4]),
            (60, [true, false, false, false]),
            (10_000, [true, true, true, false]),
        ];
        for (quand, attendu) in demandes {
            assert_eq!([(); 4].map(|()| prendre(quand)), attendu, "quatre demandes à {quand} s");
        }
    }

    /// La tâche de reprise passe au moins une fois par seconde : une réponse reportée d'une seconde part à son
    /// passage suivant. Une période nulle ferait paniquer son minuteur.
    #[test]
    fn p9_reprise_au_moins_chaque_seconde() {
        assert!(TIC > Duration::ZERO && TIC <= Duration::from_secs(1), "{TIC:?}");
    }

    /// Une réponse ratée est refaite cinq secondes plus tard, pas avant. État non écrit : rien n'est parti, la
    /// même position sert. État écrit, mais annonce non partie : la position est perdue, la suivante sert.
    #[tokio::test]
    async fn p9_reponse_ratee_refaite_cinq_secondes_plus_tard() {
        let annonces = |c: &Cote| -> Vec<u64> { c.file.vider().iter().filter(|t| t[0] == KIND_MASQUE).map(|t| position(t)).collect() };
        for (rate, attendue) in [("écriture", T - 96), ("lecture", T - 2 * 96), ("dépôt", T - 2 * 96)] {
            let (mut a, mut b) = banc().await;
            masque_de_test(&a, &b, T);
            a.ouvrir().await;
            b.ouvrir().await;
            a.file.vider();
            match rate {
                "écriture" => a.disque.panne(panne(Geste::Ecrire, ".0", 1, 112)),
                "lecture" => a.disque.panne(panne(Geste::LirePlage, ".e", 1, 5)),
                _ => a.file.refuser_prochains(1),
            }
            livrer(&b, &a).await;
            assert!(annonces(&a).is_empty(), "{rate} : l'annonce n'est pas partie");
            a.h.avancer(Duration::from_secs(4));
            a.tic().await;
            assert!(annonces(&a).is_empty(), "{rate} : trop tôt");
            a.h.avancer(Duration::from_secs(1));
            a.tic().await;
            assert_eq!(annonces(&a), [attendue], "{rate}");
        }
    }

    #[tokio::test]
    async fn p9_seau_de_trois_jetons() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        a.file.vider();
        let annonces = |c: &Cote| c.file.vider().iter().filter(|t| t[0] == KIND_MASQUE).count();
        for i in 1..=4u8 {
            a.recevoir(&trame_defi(&[i; 16], T, 0, &ID)).await;
        }
        assert_eq!(annonces(&a), 3);
        assert!(matches!(a.echange(|e| e.defi_ami.clone()), Some((_, Reponse::EnAttente { .. }))));
        a.h.avancer(PATIENCE);
        a.tic().await;
        assert_eq!(annonces(&a), 0, "seau vide");
        a.h.avancer(JETON - PATIENCE);
        a.tic().await;
        assert_eq!(annonces(&a), 1, "un jeton rendu après 30 s");
        a.h.avancer(JETON * 3);
        let avis = a.recevoir(&trame_defi(&[5; 16], T, 0, &ID)).await;
        assert_eq!(annonces(&a), 0, "plafond de 4 annonces par échange");
        assert_eq!(nb(&avis, |x| matches!(x, Avis::Journal(j) if j.contains("plafond d'annonces"))), 1, "dit au Journal : {avis:?}");
        assert!(matches!(a.echange(|e| e.defi_ami.clone()), Some((_, Reponse::Abandonnee))));
    }

    /// Une zone d'état réemployée sans attaquant : A ouvre deux liens (deux défis, plancher T) ; B répond au
    /// premier à T − 96, A l'applique ; B est restauré et répond au second défi, encore à T − 96 : une
    /// annonce au sceau vrai, pour le défi courant du second lien, dans une zone déjà vue.
    struct Reemploi {
        a: Cote,
        b: Cote,
        f2: Arc<FileMemoire>,
        _g2: GardeSession,
        defi2: Vec<u8>,
        annonce2: Vec<u8>,
        avis1: Vec<Avis>,
    }

    const LIEN2: usize = 900_001;

    async fn reemploi(panne_a: bool) -> Reemploi {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        let photo_b = b.disque.instantane();
        a.ouvrir().await;
        let f2 = Arc::new(FileMemoire::default());
        let (g2, _) = a.m.ouvrir_session(B, LIEN2, f2.clone()).await;
        let defi2 = f2.prendre().unwrap();
        b.ouvrir().await;
        b.file.vider();
        livrer(&a, &b).await;
        let annonce1 = b.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        if panne_a {
            a.disque.panne(panne(Geste::Ecrire, ".0", usize::MAX, 112));
        }
        let avis1 = a.recevoir(&annonce1).await;
        a.disque.reparer();
        assert_eq!(a.etat().plancher_etat_r, T - ANNONCE);
        b.disque.restaurer(photo_b);
        b.redemarrer().await;
        b.ouvrir().await;
        b.file.vider();
        b.recevoir(&defi2).await;
        let annonce2 = b.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        assert_eq!(position(&annonce2), T - ANNONCE, "la même position, réémise");
        Reemploi { a, b, f2, _g2: g2, defi2, annonce2, avis1 }
    }

    #[tokio::test]
    async fn p9_annonce_en_zone_reemployee_ne_rend_pas_pret() {
        let r = reemploi(false).await;
        let (a, b) = (&r.a, &r.b);
        let mut avis = Vec::new();
        for _ in 0..3 {
            avis.extend(a.m.recevoir(B, LIEN2, &r.annonce2).await);
        }
        assert_eq!(nb(&avis, |x| *x == Avis::ZoneReemployee), 1, "{avis:?}");
        let (prete, brule) = a.avec(|d| (d.sessions[&LIEN2].echange.as_ref().unwrap().prete, matches!(&d.charge, EtatCharge::Lu(e) if e.brule)));
        assert!(!prete && !brule);
        assert_eq!(a.m.envoyer_texte(B, LIEN2, "x").await.0.unwrap_err(), ErreurMasque::Attente);
        // B peut écrire sur ce lien (A a répondu à son défi), mais A refuse son texte : pas de plancher.
        let d = defi_neuf(b).await;
        a.m.recevoir(B, LIEN2, &d).await;
        let annonce_de_a = r.f2.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        b.recevoir(&annonce_de_a).await;
        let t = texte(b, "refusé").await;
        a.m.recevoir(B, LIEN2, &t).await;
        assert!(statuts(&r.f2).contains(&(R_TEXTE_REFUSE, champ_8(&t))));
        // Le même défi, une annonce à une position neuve : appliquée.
        b.avec(|d| d.repondus = DefisRepondus::default());
        b.recevoir(&r.defi2).await;
        let neuve = b.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        assert_eq!(position(&neuve), T - 2 * ANNONCE);
        a.m.recevoir(B, LIEN2, &neuve).await;
        assert!(a.avec(|d| d.sessions[&LIEN2].echange.as_ref().unwrap().prete));
    }

    #[tokio::test]
    async fn p9_plancher_garde_en_memoire_classe_en_zone_reemployee() {
        let r = reemploi(true).await;
        assert!(r.avis1.iter().any(|x| matches!(x, Avis::EtatNonEcrit { .. })), "{:?}", r.avis1);
        assert_eq!(r.a.etat_disque(B).plancher_etat_r, T, "le disque n'a pas le plancher");
        let avis = r.a.m.recevoir(B, LIEN2, &r.annonce2).await;
        assert!(avis.contains(&Avis::ZoneReemployee), "le plancher gardé en mémoire classe la seconde : {avis:?}");
    }

    #[tokio::test]
    async fn p9_zone_reemployee_sans_sceau_valide_ne_dit_rien() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        let mut ea = a.etat_disque(B);
        ea.plancher_etat_r = T - ANNONCE;
        stockage::ecrire_etat(&a.disque, a.cles(), &B, &mut ea).unwrap();
        a.ouvrir().await;
        let mon_defi = a.echange(|e| e.mon_defi).unwrap();
        let avant = a.etat();
        let annonce = Annonce { defi: mon_defi, marque: 0, num_recu: 0, num_envoi: 0, reserve_texte: 0, plancher_etat: T };
        let fausse = chiffrer(&[0u8; ANNONCE as usize], 1, T - ANNONCE, &ID, &clair_annonce(&annonce));
        let avis = a.recevoir(&fausse).await;
        assert_eq!(a.session(|s| s.sceaux_faux), 1);
        assert!(!avis.contains(&Avis::ZoneReemployee));
        assert_eq!(a.etat(), avant);
    }

    /// Mise en route pas à pas ; rend aussi le défi de A et l'annonce de B pour lui.
    async fn prets_a_la_main() -> (Cote, Cote, Vec<u8>, Vec<u8>) {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        b.ouvrir().await;
        let defi_de_a = a.file.prendre().unwrap();
        b.recevoir(&defi_de_a).await;
        let mut annonce_de_b = Vec::new();
        for t in b.file.vider() {
            if t[0] == KIND_MASQUE {
                annonce_de_b = t.clone();
            }
            a.recevoir(&t).await;
        }
        pomper(&a, &b).await;
        assert!(a.permis() && b.permis());
        (a, b, defi_de_a, annonce_de_b)
    }

    #[tokio::test]
    async fn p9_annonce_recue_apres_pret_ignoree() {
        let (a, b, defi_de_a, annonce_de_b) = prets_a_la_main().await;
        let avant = a.etat();
        a.disque.journal();
        let avis = a.recevoir(&annonce_de_b).await;
        assert!(avis.iter().all(|x| matches!(x, Avis::Journal(_))) && !avis.is_empty(), "{avis:?}");
        b.avec(|d| d.repondus = DefisRepondus::default());
        b.recevoir(&defi_de_a).await;
        let autre = b.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        let avis = a.recevoir(&autre).await;
        assert!(avis.iter().all(|x| matches!(x, Avis::Journal(_))) && !avis.is_empty(), "{avis:?}");
        assert!(a.disque.journal().is_empty(), "aucune écriture");
        assert_eq!(a.etat(), avant);
    }

    #[tokio::test]
    async fn p9_rejeu_apres_restauration_du_receveur_refuse() {
        let (mut a, mut b) = prets().await;
        let photo = b.disque.instantane();
        let mut trames = Vec::new();
        for t in ["1", "2", "3"] {
            let x = texte(&a, t).await;
            b.recevoir(&x).await;
            trames.push(x);
        }
        b.disque.restaurer(photo);
        b.redemarrer().await;
        a.ouvrir().await;
        b.ouvrir().await;
        pomper(&a, &b).await;
        assert!(b.echange(|e| e.prete));
        for x in &trames {
            let avis = b.recevoir(x).await;
            assert!(!avis.iter().any(|y| matches!(y, Avis::Texte { .. })), "{avis:?}");
            assert_eq!(statuts(&b.file), [(R_TEXTE_REFUSE, champ_8(x))]);
        }
        let neuf = texte(&a, "neuf").await;
        let avis = b.recevoir(&neuf).await;
        assert!(avis.iter().any(|y| matches!(y, Avis::Texte { texte, .. } if texte == "neuf")), "{avis:?}");
    }

    #[tokio::test]
    async fn p9_statuts_de_l_ami_et_avis_absent() {
        let raisons = [R_SANS_MASQUE, R_AUTRE_MASQUE, R_INUTILISABLE, R_ANNONCES_EPUISEES, R_INCOMPLET, R_ETAT_NON_ECRIT, R_RESTAURE];
        // Pas prêt.
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        let d = a.echange(|e| e.mon_defi).unwrap();
        a.file.vider();
        for r in raisons {
            let avis = a.recevoir(&trame_statut(r, &d)).await;
            assert_eq!(avis, [Avis::Absent { raison: r }], "raison {r}");
            let refuse = matches!(r, 1 | 2 | 3 | 5);
            assert_eq!(a.echange(|e| (e.ami, e.refuse)), (Some(r), refuse), "raison {r}");
            assert!(a.file.vider().is_empty(), "pas de défi neuf si pas prêt");
        }
        // Statut pour un autre défi : ignoré.
        let avis = a.recevoir(&trame_statut(R_SANS_MASQUE, &[0xEE; 16])).await;
        assert_eq!(journaux(&avis), avis.len());
        // Pas prêt, puis un défi juste de l'ami : après un refus de mon défi, j'en tire un neuf (l'ami vient de
        // prouver qu'il a le masque) ; sinon le mien reste en cours.
        for r in raisons {
            let (mut a, b) = banc().await;
            masque_de_test(&a, &b, T);
            a.ouvrir().await;
            let d = a.echange(|e| e.mon_defi).unwrap();
            a.file.vider();
            a.recevoir(&trame_statut(r, &d)).await;
            a.recevoir(&trame_defi(&[7; 16], T, 0, &ID)).await;
            let refus = matches!(r, 1 | 2 | 3 | 5);
            let attendu: &[u8] = if refus { &[KIND_MASQUE, KIND_MASQUE_DEFI] } else { &[KIND_MASQUE] };
            assert_eq!(a.file.types(), attendu, "raison {r}");
            assert_eq!(a.echange(|e| (e.mon_defi == Some(d), e.refuse)), (!refus, false), "raison {r}");
        }
        // Prêt.
        for r in raisons {
            let (a, _b) = prets().await;
            let d = a.echange(|e| e.mon_defi).unwrap();
            let avis = a.recevoir(&trame_statut(r, &d)).await;
            let neuf = a.file.types() == [KIND_MASQUE_DEFI];
            assert_eq!(neuf, r != R_ETAT_NON_ECRIT, "raison {r}");
            assert_eq!(a.echange(|e| e.ami), None);
            assert_eq!(nb(&avis, |x| matches!(x, Avis::Absent { .. })), 0);
        }
    }

    /// Le dernier statut de l'ami ne se redit que s'il change ; un statut déjà dit sur ce lien va au Journal, sous
    /// son nom.
    #[tokio::test]
    async fn p9_statut_de_l_ami_dit_seulement_s_il_change() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        let d = a.echange(|e| e.mon_defi).unwrap();
        assert_eq!(a.recevoir(&trame_statut(R_RESTAURE, &d)).await, [Avis::Absent { raison: 9 }]);
        let avis = a.recevoir(&trame_statut(R_RESTAURE, &d)).await;
        assert!(avis.is_empty(), "rien n'a changé : {avis:?}");
        assert_eq!(a.recevoir(&trame_statut(R_ANNONCES_EPUISEES, &d)).await, [Avis::Absent { raison: 4 }]);
        let avis = a.recevoir(&trame_statut(R_RESTAURE, &d)).await;
        assert!(matches!(&avis[..], [Avis::Journal(j)] if j.contains("« absent-9 »")), "{avis:?}");
    }

    /// L'ami n'arrive pas à écrire son état, puis m'envoie un défi juste : il a le bon masque, mais son disque n'est
    /// pas réparé pour autant. La raison affichée reste la sienne.
    #[tokio::test]
    async fn p9_defi_juste_n_efface_pas_la_panne_de_l_ami() {
        let (mut a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.ouvrir().await;
        let d = a.echange(|e| e.mon_defi).unwrap();
        a.recevoir(&trame_statut(R_ETAT_NON_ECRIT, &d)).await;
        a.recevoir(&trame_defi(&[5; 16], T, 0, &ID)).await;
        assert_eq!(a.envoyer("x").await.0.unwrap_err(), ErreurMasque::AbsentChezLAmi(R_ETAT_NON_ECRIT));
    }

    #[tokio::test]
    async fn p9_statut_6_dit_une_fois_par_lien() {
        let (mut a, _b) = banc().await;
        a.ouvrir().await;
        let un = a.recevoir(&trame_statut(R_CHAT_REFUSE, &[0; 16])).await;
        let deux = a.recevoir(&trame_statut(R_CHAT_REFUSE, &[0; 16])).await;
        assert_eq!(un, [Avis::RefuseParLAmi]);
        assert_eq!(journaux(&deux), 1);
        assert_eq!(deux.len(), 1);
        a.ouvrir().await;
        assert_eq!(a.recevoir(&trame_statut(R_CHAT_REFUSE, &[0; 16])).await, [Avis::RefuseParLAmi], "une fois PAR LIEN");
    }

    fn rangs(avis: &[Avis]) -> Vec<u64> {
        avis.iter()
            .filter_map(|x| match x {
                Avis::Attente { rang } | Avis::Pret { rang, .. } => Some(*rang),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn p9_rang_croissant_des_avis_attente_et_pret() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        let mut avis_a = a.ouvrir().await;
        b.ouvrir().await;
        for _ in 0..10 {
            if let Some(x) = livrer(&b, &a).await {
                avis_a.extend(x);
            }
            livrer(&a, &b).await;
        }
        let d = defi_neuf(&b).await;
        avis_a.extend(a.recevoir(&d).await);
        avis_a.extend(pomper(&a, &b).await.into_iter());
        avis_a.extend(a.tic().await);
        let r = rangs(&avis_a);
        assert!(r.len() >= 3, "{avis_a:?}");
        assert!(r.windows(2).all(|w| w[0] < w[1]), "{r:?}");
        assert!(r[0] > 0, "l'interface part de 0 et n'applique qu'un rang plus grand");
        // Moitié brûlée : la permission qui revient ne dit pas « pret ».
        a.avec(|d| {
            if let EtatCharge::Lu(e) = &mut d.charge {
                e.brule = true;
            }
        });
        a.session(|s| s.avis.permission = Some(false));
        let avis = a.tic().await;
        assert!(!avis.iter().any(|x| matches!(x, Avis::Pret { .. })), "{avis:?}");
    }

    #[tokio::test]
    async fn p9_avis_une_fois_et_journal_borne() {
        let (mut a, _b) = banc().await;
        a.ouvrir().await;
        let mut avis = Vec::new();
        for _ in 0..40 {
            avis.extend(a.recevoir(&[99, 1, 2, 3]).await);
        }
        assert_eq!(avis.len(), 33);
        assert!(avis.iter().all(|x| matches!(x, Avis::Journal(_))));
        assert_eq!(avis[32], Avis::Journal(FIN_DU_JOURNAL.into()));
        // Un pair qui ne s'arrête jamais : le compte reste au bout, il ne repart pas de zéro.
        a.session(|s| s.avis.journal = u32::MAX);
        for _ in 0..2 {
            assert_eq!(a.recevoir(&[99, 1, 2, 3]).await, []);
        }
    }

    // ---- Envoi, réception, effacement ----

    fn modifier(c: &Cote, f: impl FnOnce(&mut Etat)) {
        c.avec(|d| match &mut d.charge {
            EtatCharge::Lu(e) => f(e),
            _ => panic!("état non lu"),
        });
    }

    #[tokio::test]
    async fn p9_ordre_des_refus_a_l_envoi() {
        let essai = |c: &Cote| {
            let (m, ami, lien) = (c.m.clone(), c.ami, c.lien);
            async move { m.envoyer_texte(ami, lien, &"x".repeat(2_000)).await.0 }
        };
        // 1. Brûlé, « exiger » actif ou non, complet ou non : `Brule`, jamais `SansMasque`.
        for (exiger, complet) in [(true, true), (false, true), (false, false)] {
            let (a, _b) = prets().await;
            modifier(&a, |e| {
                (e.brule, e.exiger) = (true, exiger);
                if !complet {
                    e.presentes = EMISSION;
                }
            });
            assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::Brule, "exiger {exiger}, complet {complet}");
        }
        // 2. Absent ou incomplet : tunnel seul.
        let (mut a, b) = banc().await;
        a.ouvrir().await;
        assert!(matches!(essai(&a).await, Ok(IssueEnvoi::SansMasque)));
        let mut e = Etat::nouveau_createur(ID, T, 1, 9);
        e.export_fini();
        a.installer(B, &mut e, Some(&moitie(T)), None);
        a.avec(|d| d.charge = EtatCharge::NonLu);
        assert!(matches!(essai(&a).await, Ok(IssueEnvoi::SansMasque)), "incomplet");
        // 3. Illisible.
        a.disque.poser(&format!("{}.0", a.nom(&B)), b"abime");
        a.disque.poser(&format!("{}.1", a.nom(&B)), b"abime");
        a.avec(|d| d.charge = EtatCharge::NonLu);
        assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::Inutilisable("état abîmé".into()));
        // 4. Pas de session.
        let (a, _b2) = prets().await;
        assert_eq!(a.m.envoyer_texte(B, 4_242, "x").await.0.unwrap_err(), ErreurMasque::Envoi("la session vient de se terminer".into()));
        // 5 à 7. Envoi non permis.
        a.echange(|e| e.defi_ami = Some(([1; 16], Reponse::EnAttente { pas_avant: a.h.base, panne: Some("disque plein".into()) })));
        assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::Ecriture("disque plein".into()));
        a.echange(|e| {
            e.defi_ami = Some(([1; 16], Reponse::Abandonnee));
            e.ami = Some(R_INCOMPLET);
        });
        assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::AbsentChezLAmi(R_INCOMPLET));
        a.echange(|e| e.ami = None);
        assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::Attente);
        // 8. Trop long : le reste moins 32, jamais de repli.
        let (a, _b3) = prets().await;
        let fin = a.etat().fin_texte_e().unwrap();
        modifier(&a, |e| e.reserve_texte = fin - 1_000);
        assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::TropLong(968));
        // 9. Épuisé : « exiger » refuse, sinon tunnel seul.
        modifier(&a, |e| (e.reserve_texte, e.exiger) = (fin - 100, false));
        let r = essai(&a).await;
        assert!(matches!(r, Ok(IssueEnvoi::SansMasque)), "{r:?}");
        modifier(&a, |e| e.exiger = true);
        assert_eq!(essai(&a).await.unwrap_err(), ErreurMasque::Epuise);
        assert!(a.file.vider().iter().all(|t| t[0] != KIND_MASQUE), "rien n'est déposé");
        drop(b);
        // 10. Panique pendant l'envoi : le texte que l'interface montre, et une trace au journal.
        let (a, _b4) = prets().await;
        a.disque.avant(Geste::Ecrire, "", Arc::new(|| panic!("panne simulée pendant l'envoi")));
        let (r, avis) = a.envoyer("salut").await;
        assert_eq!(r.unwrap_err().to_string(), "erreur interne pendant l'envoi sous masque");
        assert_eq!(avis, [Avis::Journal("envoi sous masque interrompu".into())]);
        assert!(a.file.vider().is_empty(), "rien n'est déposé");
    }

    #[tokio::test]
    async fn p9_ecriture_d_etat_echouee_rien_ne_part() {
        let (a, _b) = prets().await;
        let avant = a.etat();
        a.disque.panne(panne(Geste::Ecrire, ".0", 1, 112));
        let r = a.envoyer("bonjour").await.0.unwrap_err();
        assert!(r.to_string().starts_with("MASQUE_ECRITURE:"), "{r}");
        let apres = a.etat();
        assert_eq!(apres.compteur, avant.compteur + 1, "le compteur avance quand même");
        assert_eq!(Etat { compteur: avant.compteur, ..apres }, avant, "le reste est restauré");
        assert!(a.file.vider().is_empty());
        let t = texte(&a, "bonjour").await;
        assert_eq!(position(&t), 0, "la même position reprise");
    }

    #[tokio::test]
    async fn p9_echec_ambigu_puis_panne_ne_rend_pas_illisible() {
        let (mut a, _b) = prets().await;
        a.disque.panne(Panne { apres: true, ..panne(Geste::Ecrire, ".1", 1, 112) });
        assert!(matches!(a.envoyer("un").await.0, Err(ErreurMasque::Ecriture(_))));
        a.disque.couper_apres(1);
        assert!(matches!(a.envoyer("deux").await.0, Err(ErreurMasque::Ecriture(_))));
        let attendu = a.etat().compteur;
        a.disque.reparer();
        match stockage::lire_etat(&a.disque, a.cles(), &B) {
            Lecture::Lu { etat, .. } => {
                assert_eq!(etat.compteur, attendu, "la seconde écriture, compteur le plus haut");
                assert_eq!(etat.num_envoi, 1, "sa position comptée consommée");
            }
            l => panic!("{l:?}"),
        }
        a.redemarrer().await;
        assert_eq!(a.statut().await, "complet");
    }

    #[tokio::test]
    async fn p9_brulure_gardee_en_memoire_si_l_ecriture_echoue() {
        let (mut a, mut b) = banc().await;
        masque_de_test(&a, &b, T);
        let photo = a.disque.instantane();
        a.ouvrir().await;
        b.ouvrir().await;
        pomper(&a, &b).await;
        a.disque.restaurer(photo);
        a.redemarrer().await;
        a.ouvrir().await;
        b.ouvrir().await;
        b.file.prendre();
        livrer(&a, &b).await;
        let annonce = b.file.prendre().unwrap();
        a.file.refuser_prochains(1);
        a.recevoir(&trame_defi(&[9; 16], T, 0, &[9; 16])).await;
        a.recevoir(&trame_defi(&[6; 16], T, 0, &ID)).await;
        a.disque.panne(panne(Geste::Ecrire, ".0", 1, 112));
        let avis = a.recevoir(&annonce).await;
        assert!(avis.contains(&Avis::Restauration), "{avis:?}");
        assert!(avis.iter().any(|x| matches!(x, Avis::EtatNonEcrit { .. })), "{avis:?}");
        let e = a.etat();
        let bas = e.fin_texte_e().unwrap();
        assert!(e.brule && e.reserve_texte == bas && e.reserve_etat == bas, "gardés en mémoire");
        assert!(!a.etat_disque(B).brule, "le disque n'a pas suivi");
        assert_eq!(a.envoyer("x").await.0.unwrap_err(), ErreurMasque::Brule);
        a.tic().await;
        assert!(statuts(&a.file).contains(&(R_RESTAURE, [6; 16])));
    }

    /// Les messages d'un ami partent un par un, dans l'ordre des appels : tant que le premier n'a pas fini,
    /// les suivants attendent leur tour hors du verrou de l'ami.
    #[tokio::test]
    async fn p9_un_envoi_attend_la_fin_du_precedent() {
        use std::future::Future;
        let (a, _b) = prets().await;
        let (entre, au_milieu) = std::sync::mpsc::channel::<()>();
        let (liberer, attendre) = std::sync::mpsc::channel::<()>();
        let attendre = Mutex::new(attendre);
        // Le premier s'arrête juste avant d'écrire son état, sur le fil bloquant ; un test qui échoue le libère.
        let arret = move || {
            let _ = entre.send(());
            let _ = attendre.lock().unwrap().recv();
        };
        a.disque.avant(Geste::Ecrire, ".0", Arc::new(arret));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let (mut un, mut deux) = (Box::pin(a.envoyer("un")), Box::pin(a.envoyer("deux")));
        assert!(un.as_mut().poll(&mut cx).is_pending());
        au_milieu.recv_timeout(Duration::from_secs(30)).expect("le premier envoi écrit son état");
        assert!(a.m.pair(&B).envoi.try_lock().is_err(), "le premier envoi garde son tour jusqu'au bout");
        assert!(deux.as_mut().poll(&mut cx).is_pending());
        liberer.send(()).unwrap();
        // Attendus à l'envers : c'est l'ordre des appels qui compte.
        let (deux, un) = tokio::join!(deux, un);
        let numero = |r: Result<IssueEnvoi, ErreurMasque>| match r {
            Ok(IssueEnvoi::SousMasque { numero, .. }) => numero,
            r => panic!("{r:?}"),
        };
        assert_eq!((numero(un.0), numero(deux.0)), (1, 2));
    }

    #[tokio::test]
    async fn p9_depot_refuse_position_consommee() {
        let (a, _b) = prets().await;
        a.file.refuser_prochains(1);
        assert_eq!(a.envoyer("un").await.0.unwrap_err(), ErreurMasque::Envoi("file pleine".into()));
        let (r, _) = a.envoyer("deux").await;
        assert!(matches!(r, Ok(IssueEnvoi::SousMasque { numero: 2, .. })), "{r:?}");
        let t = a.file.vider().into_iter().find(|x| x[0] == KIND_MASQUE).unwrap();
        assert_eq!(position(&t), TEXTE_MIN, "une position neuve");
    }

    #[tokio::test]
    async fn p9_texte_accepte_ecrit_avant_affichage() {
        let (a, b) = prets().await;
        let t = texte(&a, "bonjour").await;
        b.disque.panne(panne(Geste::Ecrire, ".0", 1, 112));
        let avis = b.recevoir(&t).await;
        assert!(avis.iter().any(|x| matches!(x, Avis::Texte { marque_ecrite: false, numero: 1, .. })), "{avis:?}");
        assert_eq!(b.etat().num_recu, 1, "valeurs gardées en mémoire");
        assert_eq!(b.etat_disque(A).num_recu, 0);
        let avis = b.recevoir(&t).await;
        assert!(!avis.iter().any(|x| matches!(x, Avis::Texte { .. })), "rejeu refusé : {avis:?}");
        assert_eq!(statuts(&b.file), [(R_TEXTE_REFUSE, champ_8(&t))]);
    }

    #[tokio::test]
    async fn p9_kind_chat_selon_l_etat() {
        let (a, b) = banc().await;
        masque_de_test(&a, &b, T);
        let complet_exiger = [0x71; 32];
        let brule_exiger = [0x72; 32];
        let complet = [0x73; 32];
        let incomplet = [0x74; 32];
        let illisible = [0x75; 32];
        let absent = [0x76; 32];
        for (ami, exiger, brule) in [(complet_exiger, true, false), (brule_exiger, true, true), (complet, false, false)] {
            let mut e = Etat::nouveau_createur(ID, T, 1, 9);
            e.export_fini();
            e.ajouter_reception(T);
            (e.exiger, e.brule) = (exiger, brule);
            a.installer(ami, &mut e, Some(&moitie(T)), Some(&moitie(T)));
        }
        let mut e = Etat::nouveau_destinataire(ID, 0, T, 9);
        a.installer(incomplet, &mut e, None, Some(&moitie(T)));
        a.disque.poser(&format!("{}.0", a.nom(&illisible)), b"abime");
        let cas = [
            (complet_exiger, SortChat::Refuser),
            (brule_exiger, SortChat::Refuser),
            (illisible, SortChat::Refuser),
            (complet, SortChat::Afficher { tunnel_seul: true }),
            (absent, SortChat::Afficher { tunnel_seul: false }),
            (incomplet, SortChat::Afficher { tunnel_seul: false }),
        ];
        for (i, (ami, attendu)) in cas.into_iter().enumerate() {
            let file = Arc::new(FileMemoire::default());
            let _g = a.m.ouvrir_session(ami, 5_000 + i, file.clone()).await;
            file.vider();
            let (sort, avis) = a.m.recevoir_chat(ami, 5_000 + i).await;
            assert_eq!(sort, attendu, "cas {i}");
            let (sort2, avis2) = a.m.recevoir_chat(ami, 5_000 + i).await;
            assert_eq!(sort2, attendu);
            if attendu == SortChat::Refuser {
                assert!(avis.contains(&Avis::RefusChat));
                assert!(!avis2.contains(&Avis::RefusChat), "une fois par lien");
                assert_eq!((journaux(&avis2), avis2.len()), (1, 1), "les refus suivants vont au Journal : {avis2:?}");
                assert_eq!(statuts(&file), [(R_CHAT_REFUSE, [0; 16])]);
            } else {
                assert!(avis.is_empty() && avis2.is_empty(), "{avis:?}");
                assert!(file.vider().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn p9_effacement_des_blocs_apres_envoi_et_reception() {
        let (a, b) = prets().await;
        let long = "m".repeat(140_000);
        let en_place = |c: &Cote, suffixe: &str| c.disque.journal().iter().filter(|(g, n)| *g == Geste::EnPlace && n.ends_with(suffixe)).count();
        a.disque.journal();
        let t = texte(&a, &long).await;
        assert_eq!(en_place(&a, ".e"), 2, "deux blocs entièrement consommés écrasés");
        assert_eq!(a.etat().efface_e, 2);
        assert_eq!(a.etat_disque(B).efface_e, 0, "écrit à l'écriture suivante");
        b.disque.journal();
        b.recevoir(&t).await;
        b.m.effacer_reception(A).await;
        assert_eq!(en_place(&b, ".r"), 2);
        assert_eq!(b.etat().efface_r, 2);
        // Panne sur le premier bloc suivant : arrêt au bloc raté, repris à l'envoi d'après.
        a.disque.panne(panne(Geste::EnPlace, ".e", 1, 5));
        let (r, avis) = a.envoyer(&long).await;
        assert!(r.is_ok());
        assert!(journaux(&avis) >= 1, "{avis:?}");
        assert_eq!(a.etat().efface_e, 2, "arrêt au bloc raté");
        assert_eq!(a.etat_disque(B).efface_e, 2, "l'avance précédente est écrite");
        a.envoyer("court").await.0.unwrap();
        assert_eq!(a.etat().efface_e, 4, "repris");
    }

    /// L'effacement décidé pour un masque ne touche pas celui qui l'a remplacé entre-temps.
    #[tokio::test]
    async fn p9_effacement_pour_un_masque_remplace_ne_touche_rien() {
        let (a, b) = banc().await;
        masque_de_test(&a, &b, T);
        a.m.etat_ui(B).await;
        modifier(&a, |e| e.reserve_texte = 3 * 65_536);
        a.m.effacer(B, Moitie::Emission, Some([9; 16])).await;
        assert_eq!(a.disque.journal(), []);
        a.m.effacer(B, Moitie::Emission, Some(ID)).await;
        let bloc = (Geste::EnPlace, format!("{}.e", a.nom(&B)));
        assert_eq!(a.disque.journal(), [bloc.clone(), bloc.clone(), bloc], "les trois blocs consommés de CE masque");
    }

    // ---- Simulation de deux pairs : l'ordonnanceur du modèle de référence (hors dépôt), porté sur le banc ----
    //
    // Deux pairs, un lien FIFO par sens, des gestes honnêtes mêlés de pannes (lien coupé, disque, arrêt, file
    // pleine), de suppressions, de masques refaits et de restaurations de profil. Sans attaquant. À chaque pas,
    // les invariants que le banc peut voir ; au calme, ce que lit chaque utilisateur doit être la vérité.

    /// splitmix64 : reproductible d'une graine.
    struct Hasard(u64);

    impl Hasard {
        fn suivant(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn reel(&mut self) -> f64 {
            (self.suivant() >> 11) as f64 / (1u64 << 53) as f64
        }
        fn entre(&mut self, bas: u64, haut: u64) -> u64 {
            bas + self.suivant() % (haut - bas + 1)
        }
    }

    /// La file d'un lien simulé : dépôts refusés à 2 % hors du calme, et plus rien une fois le lien coupé.
    struct FileSim {
        trames: Mutex<VecDeque<Vec<u8>>>,
        emises: Mutex<Vec<Vec<u8>>>,
        hasard: Arc<Mutex<Hasard>>,
        calme: Arc<std::sync::atomic::AtomicBool>,
        coupee: std::sync::atomic::AtomicBool,
    }

    impl FileSortie for FileSim {
        fn deposer(&self, trame: &[u8], _conversation: bool) -> Result<oneshot::Receiver<()>, &'static str> {
            if self.coupee.load(Ordering::SeqCst) {
                return Err("lien coupé");
            }
            if !self.calme.load(Ordering::SeqCst) && self.hasard.lock().unwrap().reel() < 0.02 {
                return Err("file pleine");
            }
            self.trames.lock().unwrap().push_back(trame.to_vec());
            if trame[0] == KIND_MASQUE {
                self.emises.lock().unwrap().push(trame.to_vec());
            }
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(());
            Ok(rx)
        }
        fn fermer(&self) {
            self.coupee.store(true, Ordering::SeqCst);
        }
    }

    struct SimPair {
        moi: [u8; 32],
        ami: [u8; 32],
        secret: u8,
        disque: Memoire,
        m: Arc<Masques>,
        sess: Option<(usize, Arc<FileSim>, GardeSession)>,
        copie: Option<(std::collections::BTreeMap<String, Vec<u8>>, [u8; 16])>,
        /// (numéro, uid) des textes déposés sur le lien courant.
        envoyes: Vec<(u64, u64)>,
        en_panne: bool,
    }

    impl SimPair {
        fn dedans<R>(&self, f: impl FnOnce(&mut Dedans) -> R) -> R {
            f(&mut self.m.pair(&self.ami).verrou())
        }
        fn etat(&self) -> Option<Etat> {
            self.dedans(|d| match &d.charge {
                EtatCharge::Lu(e) => Some(e.clone()),
                _ => None,
            })
        }
        fn permis(&self) -> bool {
            let Some((lien, _, _)) = &self.sess else { return false };
            let lien = *lien;
            self.dedans(|d| d.sessions.get(&lien).and_then(|s| s.echange.as_ref()).is_some_and(Echange::envoi_permis))
        }
        /// Ce que lirait l'utilisateur à l'envoi, sans rien émettre (même ordre que l'envoi).
        fn lecture(&self) -> String {
            let lien = self.sess.as_ref().map(|s| s.0);
            self.dedans(|d| {
                let e = match &d.charge {
                    EtatCharge::Lu(e) if e.brule => return "BRULE".into(),
                    EtatCharge::Lu(e) if e.complet() => e,
                    EtatCharge::Lu(_) | EtatCharge::Absent | EtatCharge::Supprime => return "SANS".into(),
                    _ => return "INUTILISABLE".into(),
                };
                let Some(s) = lien.and_then(|l| d.sessions.get(&l)) else { return "LIEN".into() };
                let Some(x) = s.echange.as_ref() else { return "ATTENTE".into() };
                if !x.envoi_permis() {
                    if let Some((_, Reponse::EnAttente { panne: Some(_), .. })) = &x.defi_ami {
                        return "ECRITURE".into();
                    }
                    return x.ami.map_or("ATTENTE".into(), |r| format!("ABSENT{r}"));
                }
                if e.reste_envoi() < TEXTE_MIN {
                    return "EPUISE".into();
                }
                "OK".into()
            })
        }
    }

    fn pad(id: &[u8; 16], sens: u8) -> Vec<u8> {
        let x = id[0] ^ id[1].wrapping_mul(7) ^ sens.wrapping_mul(91);
        moitie(T).iter().map(|o| o ^ x).collect()
    }

    struct Monde {
        h: Horloge,
        r: Arc<Mutex<Hasard>>,
        calme: Arc<std::sync::atomic::AtomicBool>,
        p: [SimPair; 2],
        n: u64,
        plafond: bool,
        envoyes: HashMap<u64, usize>,
        acceptes: HashMap<u64, u32>,
        marques: HashSet<u64>,
        perdus: HashSet<u64>,
        /// (expéditeur, position ‖ sceau[..8]) → uid.
        champs: HashMap<(usize, [u8; 16]), u64>,
        pos_t: HashMap<([u8; 16], usize), Vec<(u64, u64)>>,
        pos_a: HashMap<([u8; 16], usize), Vec<u64>>,
        restaure: [u32; 2],
        oubli: [u32; 2],
        pas_faits: Vec<String>,
    }

    type Issue = Result<(), String>;

    impl Monde {
        async fn neuf(graine: u64) -> Monde {
            let h = Horloge::neuve();
            let r = Arc::new(Mutex::new(Hasard(graine)));
            let mut p = Vec::new();
            for (moi, ami, secret) in [(A, B, 1u8), (B, A, 2u8)] {
                let disque = Memoire::default();
                let m = non_active(&h, &disque);
                m.activer(Secret::depuis(&[secret; 32]).unwrap(), moi).await.0.unwrap();
                p.push(SimPair { moi, ami, secret, disque, m, sess: None, copie: None, envoyes: Vec::new(), en_panne: false });
            }
            let p: [SimPair; 2] = p.try_into().unwrap_or_else(|_| unreachable!());
            let mut monde = Monde {
                h,
                r,
                calme: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                p,
                n: 0,
                plafond: false,
                envoyes: HashMap::new(),
                acceptes: HashMap::new(),
                marques: HashSet::new(),
                perdus: HashSet::new(),
                champs: HashMap::new(),
                pos_t: HashMap::new(),
                pos_a: HashMap::new(),
                restaure: [0; 2],
                oubli: [0; 2],
                pas_faits: Vec::new(),
            };
            monde.nouveau_masque(None).await;
            monde
        }

        fn reel(&self) -> f64 {
            self.r.lock().unwrap().reel()
        }
        fn entre(&self, bas: u64, haut: u64) -> u64 {
            self.r.lock().unwrap().entre(bas, haut)
        }
        fn uid(&mut self) -> u64 {
            self.n += 1;
            self.n
        }
        fn limite(&self, n: usize) -> bool {
            self.restaure[n] > 0
        }

        fn poser_panne(&mut self, n: usize, active: bool) {
            let p = &mut self.p[n];
            p.disque.reparer();
            if active {
                p.disque.panne(Panne::toujours(Geste::Ecrire, ""));
                p.disque.panne(Panne::toujours(Geste::Creer, ""));
            }
            p.en_panne = active;
        }

        /// Écrit un masque par les fonctions de `stockage`, puis le fait relire : la session en est avertie.
        async fn installer(&mut self, n: usize, id: [u8; 16], reception: bool) -> Issue {
            let panne = self.p[n].en_panne;
            self.poser_panne(n, false);
            let p = &self.p[n];
            let cles = &p.m.racine.get().unwrap().cles;
            let sens = n as u8;
            let nom = cles.nom(&p.ami);
            for s in ["e", "r", "0", "1"] {
                let _ = p.disque.supprimer(&format!("{nom}.{s}"));
            }
            let mut e = Etat::nouveau_createur(id, T, 1, 9);
            e.sens_emission = sens;
            e.export_fini();
            stockage::ecrire_moitie(&p.disque, cles, &p.ami, Moitie::Emission, &id, sens, &pad(&id, sens)).map_err(|x| x.to_string())?;
            if reception {
                e.ajouter_reception(T);
                stockage::ecrire_moitie(&p.disque, cles, &p.ami, Moitie::Reception, &id, 1 - sens, &pad(&id, 1 - sens)).map_err(|x| x.to_string())?;
            }
            stockage::ecrire_etat(&p.disque, cles, &p.ami, &mut e).map_err(|x| x.to_string())?;
            p.dedans(|d| d.charge = EtatCharge::NonLu);
            let (_, avis) = p.m.etat_ui(p.ami).await;
            self.poser_panne(n, panne);
            self.traiter(n, avis)
        }

        async fn nouveau_masque(&mut self, partiel: Option<usize>) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&self.uid().to_be_bytes());
            id[8] = 0x5a;
            for n in 0..2 {
                if self.p[n].etat().is_none() {
                    let _ = self.installer(n, id, partiel != Some(n)).await;
                }
            }
        }

        async fn completer(&mut self, n: usize) -> Issue {
            let Some(e) = self.p[n].etat() else { return Ok(()) };
            if e.presentes != EMISSION {
                // Déjà complet : le geste « activer » ne coûte rien si l'échange est en route.
                return self.tic_pair(n).await;
            }
            let panne = self.p[n].en_panne;
            self.poser_panne(n, false);
            let p = &self.p[n];
            let cles = &p.m.racine.get().unwrap().cles;
            let mut e = e;
            e.ajouter_reception(T);
            let sens = 1 - e.sens_emission;
            stockage::ecrire_moitie(&p.disque, cles, &p.ami, Moitie::Reception, &e.id, sens, &pad(&e.id, sens)).map_err(|x| x.to_string())?;
            stockage::ecrire_etat(&p.disque, cles, &p.ami, &mut e).map_err(|x| x.to_string())?;
            p.dedans(|d| d.charge = EtatCharge::NonLu);
            let (_, avis) = p.m.etat_ui(p.ami).await;
            self.poser_panne(n, panne);
            self.traiter(n, avis)
        }

        /// Ce qu'un avis dit aux invariants.
        fn traiter(&mut self, n: usize, avis: Vec<Avis>) -> Issue {
            for a in avis {
                match a {
                    Avis::Texte { texte, .. } => {
                        let uid: u64 = texte.trim_start_matches('u').split('.').next().unwrap().parse().unwrap();
                        if self.acceptes.get(&uid) == Some(&self.oubli[n]) {
                            return Err(format!("I6 : {n} accepte deux fois le texte {uid}"));
                        }
                        if self.marques.contains(&uid) {
                            return Err(format!("I1 : le texte {uid}, marqué refusé, est accepté ensuite"));
                        }
                        self.acceptes.insert(uid, self.oubli[n]);
                    }
                    Avis::TexteRefuse { numero } => {
                        if let Some(i) = self.p[n].envoyes.iter().position(|(x, _)| *x == numero) {
                            let (_, uid) = self.p[n].envoyes.remove(i);
                            if self.acceptes.contains_key(&uid) {
                                return Err(format!("I1 : le texte {uid}, accepté, est marqué refusé"));
                            }
                            self.marques.insert(uid);
                        }
                    }
                    Avis::RefusMasque { motif } => {
                        let (moi, ami) = (self.p[n].etat(), self.p[1 - n].etat());
                        let bon = matches!((&moi, &ami), (Some(x), Some(y)) if x.complet() && x.id == y.id);
                        if bon && !self.limite(1 - n) {
                            return Err(format!("I7 : {n} refuse un texte ({motif:?}) alors que son masque est le bon"));
                        }
                    }
                    Avis::Journal(j) if j.contains("plafond d'annonces") => self.plafond = true,
                    Avis::Coupure { cause } => return Err(format!("coupure sans attaquant : {cause:?}")),
                    _ => {}
                }
            }
            self.noter_emises()
        }

        /// Aucune position de texte ni d'annonce émise deux fois, hors restauration.
        fn noter_emises(&mut self) -> Issue {
            for n in 0..2 {
                let Some((_, f, _)) = &self.p[n].sess else { continue };
                let emises: Vec<Vec<u8>> = f.emises.lock().unwrap().drain(..).collect();
                let Some(id) = self.p[n].etat().map(|e| e.id) else { continue };
                for t in emises {
                    let (pos, l) = (position(&t), u32::from_be_bytes(t[9..13].try_into().unwrap()) as u64);
                    if l as usize == L_ETAT {
                        let vues = self.pos_a.entry((id, n)).or_default();
                        if vues.contains(&pos) && !(self.restaure[n] > 0) {
                            return Err(format!("I3 : {n} réemploie la position d'annonce {pos}"));
                        }
                        vues.push(pos);
                    } else {
                        let fin = pos + CLE as u64 + l;
                        let vues = self.pos_t.entry((id, n)).or_default();
                        if vues.iter().any(|(a, b)| pos < *b && *a < fin) && !(self.restaure[n] > 0) {
                            return Err(format!("I2 : {n} réemploie la position de texte [{pos}, {fin}["));
                        }
                        vues.push((pos, fin));
                    }
                }
            }
            Ok(())
        }

        /// Les trames qui ne seront jamais livrées : un texte perdu, ou le refus qui l'aurait dit.
        fn emporter(&mut self, n: usize, t: &[u8]) {
            if t[0] == KIND_MASQUE && t.len() > SURCOUT_TRAME + L_ETAT {
                if let Some(uid) = self.champs.get(&(n, champ_8(t))) {
                    self.perdus.insert(*uid);
                }
            }
            if t[0] == KIND_MASQUE_STATUT {
                if let Ok((R_TEXTE_REFUSE, champ)) = lire_statut(t) {
                    if let Some(uid) = self.champs.get(&(1 - n, champ)) {
                        self.perdus.insert(*uid);
                    }
                }
            }
        }

        fn couper(&mut self) {
            for n in 0..2 {
                let Some((lien, f, garde)) = self.p[n].sess.take() else { continue };
                f.coupee.store(true, Ordering::SeqCst);
                let mut perdues: Vec<Vec<u8>> = f.trames.lock().unwrap().drain(..).collect();
                let session = self.p[n].dedans(|d| d.sessions.remove(&lien));
                if let Some(s) = session {
                    perdues.extend(s.a_redire.iter().map(|x| x.to_vec()));
                }
                for t in perdues {
                    self.emporter(n, &t);
                }
                drop(garde);
                self.p[n].envoyes.clear();
            }
        }

        async fn connecter(&mut self) -> Issue {
            self.couper();
            self.plafond = false;
            let premier = usize::from(self.reel() < 0.5);
            for n in [premier, 1 - premier] {
                let lien = LIENS.fetch_add(1, Ordering::SeqCst);
                let f = Arc::new(FileSim {
                    trames: Mutex::new(VecDeque::new()),
                    emises: Mutex::new(Vec::new()),
                    hasard: self.r.clone(),
                    calme: self.calme.clone(),
                    coupee: std::sync::atomic::AtomicBool::new(false),
                });
                let p = &self.p[n];
                let (garde, avis) = p.m.ouvrir_session(p.ami, lien, f.clone()).await;
                self.p[n].sess = Some((lien, f, garde));
                self.traiter(n, avis)?;
            }
            Ok(())
        }

        async fn livrer(&mut self, n: usize) -> Issue {
            let (Some((_, f, _)), Some((lien, _, _))) = (&self.p[n].sess, &self.p[1 - n].sess) else { return Ok(()) };
            let (Some(t), lien) = (f.trames.lock().unwrap().pop_front(), *lien) else { return Ok(()) };
            let q = &self.p[1 - n];
            let avis = q.m.recevoir(q.ami, lien, &t).await;
            let mut tout = avis;
            if tout.iter().any(|a| matches!(a, Avis::Texte { .. })) {
                tout.extend(q.m.effacer_reception(q.ami).await);
            }
            self.traiter(1 - n, tout)
        }

        async fn envoyer(&mut self, n: usize, taille: u64) -> Result<String, String> {
            let Some((lien, f, _)) = &self.p[n].sess else { return Ok("LIEN".into()) };
            let (lien, f) = (*lien, f.clone());
            let uid = self.uid();
            let texte = format!("u{uid}.{}", "x".repeat(taille as usize * 100));
            let p = &self.p[n];
            let (r, avis) = p.m.envoyer_texte(p.ami, lien, &texte).await;
            self.traiter(n, avis)?;
            Ok(match r {
                Ok(IssueEnvoi::SousMasque { numero, .. }) => {
                    let t = f.trames.lock().unwrap().iter().rev().find(|t| t[0] == KIND_MASQUE && t.len() > SURCOUT_TRAME + L_ETAT).cloned().unwrap();
                    self.champs.insert((n, champ_8(&t)), uid);
                    self.envoyes.insert(uid, n);
                    self.p[n].envoyes.push((numero, uid));
                    if self.p[n].envoyes.len() > ENVOYES_MAX {
                        self.p[n].envoyes.remove(0);
                    }
                    "OK".into()
                }
                Ok(IssueEnvoi::SansMasque) => "SANS".into(),
                Err(e) => e.to_string(),
            })
        }

        async fn tic_pair(&mut self, n: usize) -> Issue {
            let Some((lien, _, _)) = &self.p[n].sess else { return Ok(()) };
            let p = &self.p[n];
            let avis = p.m.tic(p.ami, *lien).await;
            self.traiter(n, avis)
        }

        async fn tic(&mut self, secondes: u64) -> Issue {
            for _ in 0..secondes {
                self.h.avancer(Duration::from_secs(1));
                let premier = usize::from(self.reel() < 0.5);
                self.tic_pair(premier).await?;
                self.tic_pair(1 - premier).await?;
            }
            Ok(())
        }

        async fn redemarrer(&mut self, n: usize) {
            self.couper();
            let p = &self.p[n];
            if let (Some(mem), Lecture::Lu { etat: disque, .. }) = (p.etat(), stockage::lire_etat(&p.disque, &p.m.racine.get().unwrap().cles, &p.ami)) {
                if mem.marque_r != disque.marque_r || mem.plancher_etat_r != disque.plancher_etat_r || mem.brule != disque.brule {
                    self.oubli[n] += 1; // écriture ratée puis arrêt : la mémoire de réception est perdue
                }
            }
            let p = &mut self.p[n];
            let ancien = std::mem::replace(&mut p.m, non_active(&self.h, &p.disque));
            lacher(ancien).await;
            p.m.activer(Secret::depuis(&[p.secret; 32]).unwrap(), p.moi).await.0.unwrap();
        }

        async fn restaurer(&mut self, n: usize) -> Issue {
            let (Some((copie, id)), Some(mem)) = (self.p[n].copie.clone(), self.p[n].etat()) else { return Ok(()) };
            if id != mem.id {
                return Ok(());
            }
            self.couper();
            self.restaure[n] += 1;
            self.oubli[n] += 1;
            self.p[n].disque.restaurer(copie);
            self.redemarrer(n).await;
            self.connecter().await
        }

        async fn supprimer(&mut self, n: usize) -> Issue {
            let p = &self.p[n];
            let (_, avis) = p.m.supprimer(p.ami).await;
            self.traiter(n, avis)
        }

        async fn pas(&mut self) -> Issue {
            let x = self.reel();
            let n = usize::from(self.reel() < 0.5);
            self.pas_faits.push(format!("{x:.3}/{n}"));
            if x < 0.46 {
                self.livrer(n).await
            } else if x < 0.66 {
                let taille = self.entre(1, 6);
                self.envoyer(n, taille).await.map(|_| ())
            } else if x < 0.76 {
                let d = [1, 1, 5, 31][self.entre(0, 3) as usize];
                self.tic(d).await
            } else if x < 0.82 {
                self.connecter().await
            } else if x < 0.84 {
                self.couper();
                Ok(())
            } else if x < 0.88 {
                let active = !self.p[n].en_panne;
                self.poser_panne(n, active);
                Ok(())
            } else if x < 0.90 {
                let p = &self.p[n];
                if let Some(e) = p.etat() {
                    self.p[n].copie = Some((p.disque.instantane(), e.id));
                }
                Ok(())
            } else if x < 0.92 {
                self.restaurer(n).await
            } else if x < 0.94 {
                self.supprimer(n).await
            } else if x < 0.965 {
                match self.p[n].etat() {
                    None => {
                        let partiel = [None, None, Some(0), Some(1)][self.entre(0, 3) as usize];
                        self.nouveau_masque(partiel).await;
                        Ok(())
                    }
                    Some(_) => self.completer(n).await,
                }
            } else if x < 0.975 {
                self.redemarrer(n).await;
                Ok(())
            } else {
                Ok(())
            }
        }

        async fn vider(&mut self) -> Issue {
            for _ in 0..3_000 {
                let pleines: Vec<usize> =
                    (0..2).filter(|n| self.p[*n].sess.as_ref().is_some_and(|s| !s.1.trames.lock().unwrap().is_empty())).collect();
                if pleines.is_empty() || self.p[0].sess.is_none() || self.p[1].sess.is_none() {
                    return Ok(());
                }
                let n = pleines[self.entre(0, pleines.len() as u64 - 1) as usize];
                self.livrer(n).await?;
            }
            Err("I4 : échange sans fin".into())
        }

        fn silence(&self) -> Issue {
            for (uid, n) in &self.envoyes {
                if !self.acceptes.contains_key(uid) && !self.marques.contains(uid) && !self.perdus.contains(uid) {
                    return Err(format!("I1 : le texte {uid} de {n} est refusé sans que {n} le sache"));
                }
            }
            Ok(())
        }

        fn retard_vu(p: &Etat, q: &Etat) -> bool {
            q.plancher_etat_r < p.reserve_etat || q.marque_r > p.reserve_texte
        }

        /// Ce que l'utilisateur de `n` DOIT lire au calme.
        fn attendu(&self, n: usize) -> Vec<String> {
            let (a, b) = (self.p[n].etat(), self.p[1 - n].etat());
            let Some(a) = a.filter(|a| a.complet()) else { return vec!["SANS".into()] };
            if a.brule {
                return vec!["BRULE".into()];
            }
            let Some(b) = b else { return vec!["ABSENT1".into()] };
            if !b.complet() {
                return vec!["ABSENT5".into()];
            }
            if a.id != b.id {
                return vec!["ABSENT2".into()];
            }
            if b.brule || Self::retard_vu(&a, &b) || Self::retard_vu(&b, &a) {
                return vec!["ABSENT9".into()];
            }
            if b.annonces_restantes() == 0 && !self.p[n].permis() {
                return vec!["ABSENT4".into(), "OK".into()];
            }
            vec!["OK".into(), "EPUISE".into()]
        }

        async fn finir(&mut self) -> Issue {
            self.calme.store(true, Ordering::SeqCst);
            self.poser_panne(0, false);
            self.poser_panne(1, false);
            for _ in 0..8 {
                self.vider().await?;
                self.tic(31).await?;
            }
            self.vider().await?;
            self.silence()?;
            if self.p[0].sess.is_some() && self.p[1].sess.is_some() && !self.plafond {
                for n in 0..2 {
                    let (v, att) = (self.p[n].lecture(), self.attendu(n));
                    if !att.contains(&v) {
                        return Err(format!("I8 : sans reconnexion, {n} lit « {v} » ; la vérité est « {} »", att.join(" ou ")));
                    }
                }
            }
            self.connecter().await?;
            for _ in 0..5 {
                self.vider().await?;
                self.tic(31).await?;
            }
            self.vider().await?;
            for n in 0..2 {
                let (att, avant) = (self.attendu(n), self.acceptes.len());
                let v = self.p[n].lecture();
                if !att.contains(&v) {
                    return Err(format!("I5 : {n} lit « {v} » ; la vérité est « {} »", att.join(" ou ")));
                }
                if v == "OK" {
                    let r = self.envoyer(n, 1).await?;
                    self.vider().await?;
                    if r != "OK" || (self.acceptes.len() != avant + 1 && !self.limite(n)) {
                        return Err(format!("I5 : l'envoi de {n} est permis ({r}) mais son texte n'est pas accepté"));
                    }
                }
            }
            self.silence()
        }
    }

    async fn une_graine(graine: u64) -> Issue {
        let mut m = Monde::neuf(graine).await;
        let r = async {
            m.connecter().await?;
            let pas = m.entre(10, 110);
            for _ in 0..pas {
                m.pas().await?;
            }
            m.finir().await
        }
        .await;
        r.map_err(|e| format!("graine {graine} : {e} ; pas {:?}", m.pas_faits.iter().rev().take(12).collect::<Vec<_>>()))
    }

    #[test]
    fn p9_simulation_de_deux_pairs() {
        let graines: u64 = std::env::var("P9_GRAINES").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000);
        let fils = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 8) as u64;
        let debut = Instant::now();
        let echecs: Vec<String> = (0..fils)
            .map(|f| {
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                    let mut echecs = Vec::new();
                    let mut g = f;
                    while g < graines {
                        if let Err(e) = rt.block_on(une_graine(g)) {
                            echecs.push(e);
                        }
                        g += fils;
                    }
                    echecs
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        let duree = debut.elapsed();
        assert!(echecs.is_empty(), "{} graines sur {graines} en échec ; premières : {:#?}", echecs.len(), &echecs[..echecs.len().min(5)]);
        // Affichée, jamais vérifiée : la machine est partagée, et le temps réel dépend de sa charge.
        println!("simulation : {graines} graines en {duree:?}");
    }

    // ---- Coupures une par une ----
    //
    // `couper_apres(k)` : les k premières écritures aboutissent, puis tout échoue, lectures comprises ; disque
    // réparé puis gestionnaire relancé, c'est ce que trouverait le lancement suivant.

    /// Le nombre d'écritures d'un geste, mesuré sur un banc neuf sans coupure.
    async fn ecritures<F, Fut>(preparer: &F) -> usize
    where
        F: Fn(Option<usize>) -> Fut,
        Fut: std::future::Future<Output = Cote>,
    {
        let c = preparer(None).await;
        let n = c.disque.journal().len();
        assert!(n > 0 && n < 64, "{n} écritures");
        n
    }

    async fn relancer(mut c: Cote) -> (Cote, &'static str) {
        c.disque.reparer();
        c.redemarrer().await;
        let s = c.m.etat_ui(c.ami).await.0.statut;
        (c, s)
    }

    #[tokio::test]
    async fn p9_coupures_une_par_une() {
        let cle = Cle::neuve("e6-coupures", 1 << 40, 31);
        let racine = cle.racine.clone();

        // Création depuis rien, puis depuis réception seule.
        for depuis_reception in [false, true] {
            let preparer = |k: Option<usize>| {
                let racine = racine.clone();
                async move {
                    let (a, _b) = banc().await;
                    if depuis_reception {
                        let mut e = Etat::nouveau_destinataire(ID, 0, T, 9);
                        a.installer(B, &mut e, None, Some(&moitie(T)));
                    }
                    a.disque.journal();
                    if let Some(k) = k {
                        a.disque.couper_apres(k);
                    }
                    let r = a.m.creer_moitie(B, T, &racine, 31, false, FauxMateriel::neuf().0).await.0;
                    if r.is_ok() {
                        let fichiers: Vec<PathBuf> = std::fs::read_dir(&racine).unwrap().map(|f| f.unwrap().path()).collect();
                        for f in fichiers {
                            let _ = std::fs::remove_file(f);
                        }
                    }
                    a
                }
            };
            let n = ecritures(&preparer).await;
            for k in 0..n {
                let (a, s) = relancer(preparer(Some(k)).await).await;
                let admis: &[&str] = if depuis_reception { &["reception-seule", "complet"] } else { &["aucun", "inutilisable", "emission-seule"] };
                assert!(admis.contains(&s), "création (réception : {depuis_reception}), coupure à {k}/{n} : {s}");
                if s == "inutilisable" {
                    assert!(a.m.supprimer(B).await.0.is_ok(), "« Supprimer » termine");
                    assert_eq!(a.statut().await, "aucun");
                }
                assert!(std::fs::read_dir(&racine).unwrap().next().is_none(), "rien ne reste sur la clé ({k})");
            }
        }

        // Import depuis rien, puis depuis émission seule (le fichier n'est jamais effacé : rien n'est écrit sur la clé).
        let (a, _b) = banc().await;
        let (chemin, code) = fichier_de_a(&a, &cle, 31).await;
        let id = a.etat().id;
        for depuis_emission in [false, true] {
            let preparer = |k: Option<usize>| {
                let (chemin, code) = (chemin.clone(), code.clone());
                async move {
                    let (_a, b) = banc().await;
                    if depuis_emission {
                        let mut e = Etat::nouveau_createur(id, T, 1, 9);
                        e.sens_emission = 1;
                        e.export_fini();
                        b.installer(A, &mut e, Some(&moitie(T)), None);
                    }
                    b.disque.journal();
                    if let Some(k) = k {
                        b.disque.couper_apres(k);
                    }
                    let _ = b.m.importer(A, &chemin, code, false).await;
                    b
                }
            };
            let n = ecritures(&preparer).await;
            for k in 0..n {
                let (b, s) = relancer(preparer(Some(k)).await).await;
                let admis: &[&str] = if depuis_emission { &["emission-seule", "complet"] } else { &["aucun", "inutilisable", "reception-seule"] };
                assert!(admis.contains(&s), "import (émission : {depuis_emission}), coupure à {k}/{n} : {s}");
                if s == "inutilisable" {
                    let _ = b.m.supprimer(A).await;
                    assert_eq!(b.statut().await, "aucun");
                }
            }
        }

        // Texte envoyé : aucune position déposée deux fois.
        let preparer = |k: Option<usize>| async move {
            let (a, b) = prets().await;
            *DISQUE_DE_B.lock().unwrap() = Some(b.disque.clone());
            a.disque.journal();
            if let Some(k) = k {
                a.disque.couper_apres(k);
            }
            let _ = a.envoyer("coupé").await;
            a
        };
        let n = ecritures(&preparer).await;
        for k in 0..n {
            let a = preparer(Some(k)).await;
            let deposees: Vec<u64> = a.file.vider().iter().filter(|t| t[0] == KIND_MASQUE && t.len() > SURCOUT_TRAME + L_ETAT).map(|t| position(t)).collect();
            let (mut a, s) = relancer(a).await;
            assert_eq!(s, "complet");
            let disque = DISQUE_DE_B.lock().unwrap().take().unwrap();
            let m = non_active(&a.h, &disque);
            m.activer(secret(2), B).await.0.unwrap();
            let mut b = Cote { m, disque, moi: B, ami: A, secret: 2, h: a.h.clone(), file: Arc::new(FileMemoire::default()), lien: 0, garde: None };
            a.ouvrir().await;
            b.ouvrir().await;
            pomper(&a, &b).await;
            assert!(a.permis(), "coupure à {k}");
            let t = texte(&a, "après").await;
            assert!(!deposees.contains(&position(&t)), "position déposée deux fois (coupure à {k})");
            assert!(deposees.iter().all(|p| position(&t) > *p), "position reprise sous une position déposée ({k})");
            let avis = b.recevoir(&t).await;
            assert!(avis.iter().any(|x| matches!(x, Avis::Texte { .. })), "coupure à {k} : {avis:?}");
        }

        // Texte reçu : jamais montré deux fois, sauf mémoire de réception perdue (marque non écrite).
        let preparer = |k: Option<usize>| async move {
            let (a, b) = prets().await;
            let t = texte(&a, "reçu").await;
            b.disque.journal();
            if let Some(k) = k {
                b.disque.couper_apres(k);
            }
            let avis = b.recevoir(&t).await;
            *TRAME_RECUE.lock().unwrap() = (t, avis.iter().any(|x| matches!(x, Avis::Texte { marque_ecrite: true, .. })));
            b
        };
        let n = ecritures(&preparer).await;
        for k in 0..n {
            let b = preparer(Some(k)).await;
            let (t, ecrite) = TRAME_RECUE.lock().unwrap().clone();
            let (b, s) = relancer(b).await;
            assert_eq!(s, "complet");
            let marque = b.etat_disque(A).marque_r;
            if ecrite {
                assert!(marque > 0, "marque écrite puis perdue ({k})");
            }
            assert!(marque == 0 || marque >= position(&t) + (t.len() - SURCOUT_TRAME + CLE) as u64, "{k}");
        }

        // « Exiger » : l'ancien ou le nouveau réglage, jamais un état illisible.
        let preparer = |k: Option<usize>| async move {
            let (a, b) = banc().await;
            masque_de_test(&a, &b, T);
            a.m.etat_ui(B).await;
            a.disque.journal();
            if let Some(k) = k {
                a.disque.couper_apres(k);
            }
            let _ = a.m.regler_exiger(B, false).await;
            a
        };
        let n = ecritures(&preparer).await;
        for k in 0..n {
            let (_a, s) = relancer(preparer(Some(k)).await).await;
            assert_eq!(s, "complet", "exiger, coupure à {k}");
        }

        // Suppression : masque encore utilisable, ou illisible et « Supprimer » termine, ou absent.
        let preparer = |k: Option<usize>| async move {
            let (a, b) = banc().await;
            masque_de_test(&a, &b, T);
            a.m.etat_ui(B).await;
            a.disque.journal();
            if let Some(k) = k {
                a.disque.couper_apres(k);
            }
            let _ = a.m.supprimer(B).await;
            a
        };
        let n = ecritures(&preparer).await;
        for k in 0..n {
            let (a, s) = relancer(preparer(Some(k)).await).await;
            assert!(["complet", "inutilisable", "aucun"].contains(&s), "suppression, coupure à {k} : {s}");
            if s != "aucun" {
                let _ = a.m.supprimer(B).await;
                assert_eq!(a.statut().await, "aucun", "recliquer « Supprimer » termine ({k})");
            }
        }
        drop(cle);
    }

    static DISQUE_DE_B: Mutex<Option<Memoire>> = Mutex::new(None);
    static TRAME_RECUE: Mutex<(Vec<u8>, bool)> = Mutex::new((Vec::new(), false));

}
