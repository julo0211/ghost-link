//! État de sécurité du réseau (couches 2 et 8) : le coffre, le trousseau qu'il garde, les
//! appairages en attente et les changements de clé que l'utilisateur doit trancher.
//!
//! Toute connexion `file/1`, `group/1` et `appairage/1` passe par `accueillir` (répondeur) ou
//! `composer` (initiateur) : poignée de main du tunnel, puis mise à jour du trousseau (épingle,
//! secret d'appairage qui avance) et réécriture du coffre.

#![forbid(unsafe_code)]

use super::appairage::{self, Appairages};
use super::lien::{etablir, motif_du_pair, Demande, Lien};
use super::poignee::{self, Connaissance, ErreurPoignee, Issue, Mode, PaquetPair, Politique, Role};
use super::trousseau::{self, Acces, CopieSecours, NonRetenu, Trousseau};
use crate::crypto::coffre::{self, Coffre, ErreurCoffre, Ouverture, ParamsArgon, Puce, PuceSysteme, SansPuce};
use crate::crypto::identite::{afficher_empreinte, empreinte_identite, IdentitePq};
use crate::crypto::{secours, Secret};
use crate::net::GROUP_ALPN;
use iroh::endpoint::{Connection, ConnectionError};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, Semaphore};
use zeroize::Zeroizing;

/// Destination des événements de sécurité : l'application, ou un collecteur dans les tests.
pub(crate) trait Signaler: Send + Sync {
    fn signaler(&self, nom: &str, valeur: serde_json::Value);
}

impl<R: tauri::Runtime> Signaler for tauri::AppHandle<R> {
    fn signaler(&self, nom: &str, valeur: serde_json::Value) {
        use tauri::Emitter;
        if let Err(e) = self.emit(nom, valeur) {
            eprintln!("ghost link : événement {nom} non transmis à l'interface : {e}");
        }
    }
}

pub const APPAIRAGE_ALPN: &[u8] = b"ghost-link/appairage/1";
const NOM_COFFRE: &str = "coffre.bin";
const COFFRE_FERME: &str = "le coffre est verrouillé.";
/// Poignées de main entrantes menées en même temps : chacune vérifie des signatures, décapsule
/// McEliece et peut recevoir un paquet de 1 Mo.
const POIGNEES_SIMULTANEES: usize = 16;
/// Connexions entrantes admises à attendre leur tour, au plus `ATTENTE_POIGNEE` ; au-delà, « busy ».
/// L'attente absorbe la rafale d'un groupe qui démarre (chaque membre compose tous les autres en
/// même temps) ; la borne empêche un pair hostile d'empiler des connexions qui attendent.
const POIGNEES_EN_ATTENTE: usize = 64;
const ATTENTE_POIGNEE: Duration = Duration::from_secs(5);
/// Les mêmes bornes, à part, pour qui n'est pas encore connu : une identité iroh est gratuite, et un inconnu ne doit pas
/// pouvoir tenir les places des amis.
const INCONNUS_SIMULTANES: usize = 4;
const INCONNUS_EN_ATTENTE: usize = 16;
/// Poignées de main avec UN pair qui attendent ou tiennent son tour (voir `Pupitre`) ; au-delà,
/// « busy ». L'usage légitime en compte une ou deux.
const MAX_TOURS_PAR_PAIR: usize = 4;
/// Fermeture d'un appairage, posée par celui qui affiche le code une fois l'appairage conclu ET retenu.
const FIN_APPAIRAGE: &[u8] = b"appaire";
/// Celui qui a saisi le code l'attend au plus ce temps : celui que met QUIC à déclarer mort un chemin
/// qui ne répond plus.
pub(crate) const ATTENTE_FIN_APPAIRAGE: Duration = Duration::from_secs(15);
/// Un refus de poignée de main n'est signalé à l'UI qu'une fois par pair et par fenêtre.
const FENETRE_SIGNALEMENT: Duration = Duration::from_secs(10);
const MAX_SIGNALEMENTS: usize = 256;
/// Motifs différents retenus par pair dans `Securite::deja_dits` : plus qu'il n'en existe, un pair qui en
/// invente ne la fait pas grossir sans fin.
const MAX_MOTIFS_DITS: usize = 64;
/// Motif d'un pair qui parle une autre version du protocole (composition QUIC, avant le tunnel).
pub(crate) const MOTIF_VERSION: &str = "version-incompatible";
/// Pile du fil qui génère l'identité (McEliece, SLH-DSA) et dérive la clé Argon2id : jamais sur
/// un fil tokio (2 Mio de pile, et des secondes de calcul).
const PILE_COFFRE: usize = 64 * 1024 * 1024;

pub(crate) enum EtatCoffre {
    Absent,
    Verrouille,
    Illisible(String),
    /// Écrit par une version plus récente de ghost link : à ouvrir après une mise à jour. Jamais mis
    /// de côté ni remplacé d'ici là.
    PlusRecent,
    Ouvert { coffre: Arc<Coffre>, trousseau: Trousseau },
}

impl EtatCoffre {
    /// Voir `Securite::ecarte`.
    fn ecarte(&self, pair: &[u8; 32]) -> bool {
        matches!(self, Self::Ouvert { trousseau, .. } if trousseau.appaires_seulement && trousseau.statut(pair) != trousseau::Statut::Appaire)
    }

    /// Un coffre fermé au format d'une version plus récente se reconnaît sans la phrase : au démarrage, et avant toute
    /// mise de côté (le fichier ne se lisait peut-être pas au démarrage, ou une version plus récente l'a réécrit).
    fn relire_format(&mut self, chemin: &std::path::Path) {
        if matches!(self, Self::Verrouille | Self::Illisible(_)) && coffre::plus_recent(chemin) {
            *self = Self::PlusRecent;
        }
    }
}

#[derive(Default)]
struct Preparation {
    identite: Option<Arc<IdentitePq>>,
    politique: Politique,
    connu: Connaissance,
}

/// Ce que l'utilisateur a déjà lu d'un pair depuis la dernière liaison réussie avec lui, et que les essais que
/// l'application refait d'elle-même ne lui redisent pas.
#[derive(Default)]
struct DejaDit {
    motifs: HashSet<String>,
    /// Empreinte de la dernière clé changée annoncée (`ghost-cle-changee`).
    cle: Option<String>,
}

/// Places des poignées de main entrantes.
struct Places {
    menees: Arc<Semaphore>,
    /// Celles-là, plus celles qui attendent.
    admises: Arc<Semaphore>,
}

impl Places {
    fn new(menees: usize, admises: usize) -> Self {
        Self { menees: Arc::new(Semaphore::new(menees)), admises: Arc::new(Semaphore::new(admises)) }
    }
}

pub struct Securite {
    dossier: PathBuf,
    /// Coût Argon2id d'un coffre CRÉÉ ici (un coffre existant garde les siens).
    params: ParamsArgon,
    etat: Mutex<EtatCoffre>,
    /// Puce TPM du PC (troisième facteur du coffre).
    puce: Arc<dyn Puce>,
    pub(crate) appairages: Appairages,
    cles_changees: StdMutex<HashMap<[u8; 32], PaquetPair>>,
    places: Places,
    places_inconnus: Places,
    /// Une session anonyme vient d'être fermée après coup (`net::run_conn`) : l'ouverture du coffre en cours le redit, la page que
    /// l'avis visait se recharge.
    pub(crate) session_tardive: AtomicBool,
    /// Voir `appaires_allumages`.
    allumages: AtomicU64,
    signalements: StdMutex<HashMap<[u8; 32], Instant>>,
    /// Voir `dire_une_fois` et `cle_a_annoncer`.
    deja_dits: StdMutex<HashMap<[u8; 32], DejaDit>>,
    pupitres: Pupitres,
}

/// Quand retenir (épingler dans le coffre) un pair jamais rencontré qui nous joint en identifié.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PremierContact {
    /// Dès la poignée de main : l'utilisateur l'a déjà voulu (ami du maillage, code d'appairage).
    Retenir,
    /// Une fois sa demande acceptée (`retenir_accepte`). Un identifiant iroh est gratuit : retenir
    /// avant l'accord laissait un inconnu remplir le coffre et le disque, 1 Mo par contact.
    ApresAccord,
}

/// Tour de parole d'un pair : UNE poignée de main à la fois avec lui, dans un sens comme dans
/// l'autre, de la lecture du trousseau à la réécriture du coffre. Chaque côté traite alors les
/// sessions d'un pair l'une après l'autre, dans le même ordre : la suivante choisit son secret
/// d'appairage sur l'état laissé par la précédente, des deux côtés. C'est le régime où la règle de
/// `appairage::avancer` est démontrée sûre (simulation entrelacée : 0 désynchronisation à une
/// session en vol, des désynchronisations dès trois).
///
/// L'initiateur prend son tour AVANT de composer la connexion QUIC (`tour_sortant`) : un répondeur
/// qui tient le sien n'attend donc jamais qu'un initiateur qui tourne déjà. Le prendre après
/// laissait un cycle (mesuré : 30 s bloquées, le délai) : répondeur de P tenant P → initiateur de G
/// attendant G → répondeur de G tenant G → initiateur de P attendant P.
///
/// Reste le croisement : chacun compose l'autre au même instant ; chaque initiateur tient le tour
/// de son côté et attend le répondeur d'en face, qui attend son propre tour. Départage que les deux
/// côtés évaluent à l'identique (leçon 10 de CLAUDE.md) : le répondeur du PLUS PETIT identifiant
/// n'attend jamais derrière un initiateur, il refuse « croise » ; celui du plus grand attend. Une
/// seule des deux sessions passe.
#[derive(Default)]
struct Pupitre {
    verrou: Arc<Mutex<()>>,
    /// Une de NOS poignées de main sortantes tient le verrou.
    sortant: AtomicBool,
    /// Réveille les répondeurs en attente quand `sortant` passe à vrai.
    change: Notify,
}

type Pupitres = StdMutex<HashMap<[u8; 32], Arc<Pupitre>>>;

/// Place prise (ou attendue) au pupitre d'un pair. À la destruction, quel que soit le chemin de
/// sortie : le verrou est rendu, puis l'entrée retirée si plus personne ne l'attend (la table ne
/// grossit pas avec les identifiants éphémères).
pub(crate) struct Tour<'a> {
    pupitres: &'a Pupitres,
    pair: [u8; 32],
    pupitre: Option<Arc<Pupitre>>,
    garde: Option<OwnedMutexGuard<()>>,
    sortant: bool,
}

impl Drop for Tour<'_> {
    fn drop(&mut self) {
        let mut m = self.pupitres.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = self.pupitre.take() {
            if self.sortant && self.garde.is_some() {
                p.sortant.store(false, Ordering::SeqCst);
            }
            drop(self.garde.take());
        }
        if m.get(&self.pair).is_some_and(|v| Arc::strong_count(v) == 1) {
            m.remove(&self.pair);
        }
    }
}

/// Calcul long (génération d'identité, Argon2id) sur un fil dédié à grosse pile.
async fn sur_fil_dedie<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("ghost-link-coffre".into())
        .stack_size(PILE_COFFRE)
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| format!("calcul du coffre impossible : {e}"))?;
    rx.await.map_err(|_| "le calcul du coffre s'est interrompu".to_string())
}

fn copie_de(graine: &Secret<32>) -> Secret<32> {
    Secret::<32>::depuis(graine.octets()).expect("32 octets")
}

/// De quoi écrire le carnet de secours : la graine qui le chiffre et le nomme, et son contenu.
struct Secours {
    graine: Secret<32>,
    corps: Zeroizing<Vec<u8>>,
}

impl Secours {
    fn de(trousseau: &Trousseau) -> Self {
        Self { graine: copie_de(trousseau.identite().graine()), corps: trousseau.encoder_secours() }
    }

    fn ecrire(&self, coffre: &std::path::Path) -> Result<(), String> {
        let chemin = coffre.with_file_name(secours::nom_carnet(&self.graine));
        crate::net::ecrire_atomiquement(&chemin, &secours::sceller_carnet(&self.graine, &self.corps)).map_err(|e| format!("écriture du carnet de secours impossible : {e}"))
    }
}

/// Le carnet de secours de l'identité `graine` dans `dossier`. `Ok(None)` : il n'y en a pas. Présent
/// mais illisible (lecture, déchiffrement, contenu) : erreur préfixée `CARNET_ILLISIBLE:`, jamais
/// confondue avec « absent » (leçon n° 12).
fn lire_carnet_de_secours(dossier: &std::path::Path, graine: &Secret<32>) -> Result<Option<CopieSecours>, String> {
    let chemin = dossier.join(secours::nom_carnet(graine));
    let octets = match std::fs::metadata(&chemin).and_then(|m| if m.len() > secours::TAILLE_MAX_CARNET { Ok(None) } else { std::fs::read(&chemin).map(Some) }) {
        Ok(Some(octets)) => octets,
        Ok(None) => return Err("CARNET_ILLISIBLE:taille anormale".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("CARNET_ILLISIBLE:lecture impossible ({e})")),
    };
    let corps = secours::ouvrir_carnet(graine, &octets).map_err(|e| format!("CARNET_ILLISIBLE:{e}"))?;
    trousseau::lire_secours(&corps).map(Some).ok_or_else(|| "CARNET_ILLISIBLE:contenu inattendu".into())
}

pub(crate) fn code_de(pair: &[u8; 32]) -> String {
    iroh::EndpointId::from_bytes(pair).map(|i| i.to_string()).unwrap_or_default()
}

/// Explication, pour l'utilisateur, d'un motif de refus (posé par le pair ou par nous).
pub(crate) fn expliquer(motif: &str) -> Option<&'static str> {
    Some(match motif {
        "not-a-friend" => {
            "ce pair n'accepte que les connexions de ses amis. Ajoutez-vous MUTUELLEMENT en amis \
             (codes permanents) puis reconnecte-toi — ou demande-lui de décocher « N'accepter que \
             les connexions de mes amis » dans ses Réglages (sans effet sur un groupe, qui ne relie que \
             des amis)."
        }
        "refused" => "le pair a refusé la connexion (ou n'a pas répondu dans les 45 s).",
        "busy" => "le pair a déjà trop de demandes de connexion en attente : réessaie dans un moment.",
        "rate-limited" => "tentative trop rapprochée de la précédente : réessaie dans 2 s.",
        "reparti" => "le pair a raccroché avant l'ouverture de la session.",
        "tour-occupe" => "une autre connexion avec ce pair est déjà en cours : réessaie dans un moment.",
        "version" | "format" => "le pair utilise une version incompatible de ghost link : mettez-vous tous les deux à jour.",
        "mode" => "le type de connexion proposé a été refusé (version incompatible ou trafic altéré).",
        "verrouille" => "ton coffre n'est pas ouvert (voir la bannière en haut de la fenêtre) : d'ici là, tu ne peux pas joindre tes amis.",
        "retrogradation" => {
            "connexion refusée : elle aurait été moins protégée que d'habitude avec ce pair \
             (anonyme, ou sans votre secret d'appairage). Possible tentative d'interception ; si ton \
             ami a recréé son coffre ou réinstallé ghost link, refaites l'appairage en personne."
        }
        "appaires-seulement" => "connexion refusée : tu n'acceptes que tes amis appairés en personne (Réglages).",
        "appairage-non-attendu" => "le pair n'attend pas d'appairage de ta part : il doit d'abord afficher un code pour toi.",
        "code-incorrect" => "code d'appairage incorrect (ou affiché pour quelqu'un d'autre, ou expiré) : demande-lui d'en afficher un nouveau.",
        "appairage-desynchronise" | "appairage-inconnu" => {
            "vos secrets d'appairage ne correspondent plus (l'un de vous a peut-être recréé son coffre) : \
             refaites l'appairage en personne."
        }
        "appairage-impossible" => "l'appairage passe par le code PERMANENT du pair, pas par son code du moment.",
        "cle-changee" => "la clé d'identité a changé depuis le dernier contact : connexion bloquée jusqu'à comparaison des empreintes.",
        "paquet-invalide" => "le paquet de clés du pair est invalide (identité incohérente) : connexion refusée.",
        "authentification" => "échec de l'authentification du tunnel : la connexion est peut-être interceptée.",
        "delai" => "l'échange de sécurité n'a pas abouti à temps (réseau trop lent ?) : réessaie.",
        "croise" => "le pair établissait une autre connexion avec toi au même instant : réessaie dans un moment.",
        "exporteur" => "erreur interne du tunnel (exporteur TLS indisponible).",
        "ratchet" => {
            "connexion coupée : le renouvellement des clés de la session a échoué (message de contrôle \
             altéré, hors séquence ou sans réponse). Reconnectez-vous ; si ça se répète, quelqu'un \
             perturbe peut-être la connexion."
        }
        "cellules" => {
            "connexion coupée : une partie des messages n'a pas pu être remise dans l'ordre (réseau \
             trop lent, ou suite de messages altérée). Reconnectez-vous et renvoie ton dernier \
             message ; si ça se répète, quelqu'un perturbe peut-être la connexion."
        }
        "masque" => {
            "connexion coupée par l'autre appli : trop de messages sous masque altérés, refusés ou restés \
             sans réponse. Si ça se répète, quelqu'un perturbe peut-être la connexion, ou vos masques ne \
             correspondent plus."
        }
        _ => return None,
    })
}

/// Motifs dont le sens s'inverse quand c'est le PAIR qui refuse : `expliquer` les dit du point de
/// vue de celui qui refuse.
fn expliquer_refus_du_pair(motif: &str) -> Option<&'static str> {
    Some(match motif {
        "cle-changee" => {
            "le pair a refusé : ta clé d'identité n'est plus celle qu'il a retenue (coffre recréé ?). \
             Il doit l'accepter après avoir comparé les empreintes avec toi, en personne."
        }
        "verrouille" => "le pair n'a pas ouvert son coffre : il doit lancer ghost link et saisir sa phrase de passe.",
        "appaires-seulement" => "ce pair n'accepte que ses amis appairés en personne : appairez-vous d'abord.",
        "retrogradation" => {
            "le pair a refusé : il attendait votre secret d'appairage. Si tu as recréé ton coffre ou \
             réinstallé ghost link, refaites l'appairage en personne."
        }
        _ => return None,
    })
}

/// Explication d'une fermeture posée par le PAIR (motif lu sur la connexion).
pub(crate) fn expliquer_du_pair(motif: &str) -> Option<&'static str> {
    expliquer_refus_du_pair(motif).or_else(|| expliquer(motif))
}

/// Message d'erreur d'une poignée de main manquée, pour l'utilisateur.
pub(crate) fn expliquer_erreur(e: &ErreurPoignee) -> String {
    if let Some(t) = match e {
        ErreurPoignee::RefusDuPair(m) => expliquer_refus_du_pair(m),
        _ => None,
    } {
        return t.to_string();
    }
    let motif = match e {
        ErreurPoignee::RefusDuPair(m) => Some(m.as_str()),
        ErreurPoignee::Refuse(m) => Some(*m),
        _ => None,
    };
    if let Some(t) = motif.and_then(expliquer) {
        return t.to_string();
    }
    match e {
        ErreurPoignee::RefusDuPair(m) => format!("le pair a refusé la connexion ({m})."),
        ErreurPoignee::Refuse(m) => format!("connexion refusée ({m})."),
        ErreurPoignee::CleChangee(_) => expliquer("cle-changee").unwrap_or_default().to_string(),
        ErreurPoignee::Io(err) => format!("connexion interrompue pendant l'échange de sécurité ({err})."),
        ErreurPoignee::Delai => expliquer("delai").unwrap_or_default().to_string(),
    }
}

/// De quoi recréer un coffre depuis une sauvegarde de secours (`creer_depuis_graine`).
struct Restauration {
    graine: Secret<32>,
    reprendre: bool,
    ici: Option<Acces>,
}

impl Securite {
    pub fn new(dossier: PathBuf) -> Self {
        Self::avec(dossier, ParamsArgon::pour_ce_build(), puce_de_ce_build())
    }

    /// Tests : coffre sans puce (l'effet de la puce est testé dans `coffre.rs` et `p7_`).
    #[cfg(test)]
    pub(crate) fn avec_params(dossier: PathBuf, params: ParamsArgon) -> Self {
        Self::avec(dossier, params, Arc::new(SansPuce))
    }

    fn avec(dossier: PathBuf, params: ParamsArgon, puce: Arc<dyn Puce>) -> Self {
        let chemin = dossier.join(NOM_COFFRE);
        let mut etat = if coffre::rien_ici(&chemin) { EtatCoffre::Absent } else { EtatCoffre::Verrouille };
        etat.relire_format(&chemin);
        Self {
            dossier,
            params,
            etat: Mutex::new(etat),
            puce,
            appairages: Appairages::default(),
            cles_changees: StdMutex::new(HashMap::new()),
            places: Places::new(POIGNEES_SIMULTANEES, POIGNEES_EN_ATTENTE),
            places_inconnus: Places::new(INCONNUS_SIMULTANES, INCONNUS_EN_ATTENTE),
            session_tardive: AtomicBool::new(false),
            allumages: AtomicU64::new(0),
            signalements: StdMutex::new(HashMap::new()),
            deja_dits: StdMutex::new(HashMap::new()),
            pupitres: StdMutex::new(HashMap::new()),
        }
    }

    /// Tests : tient le verrou du coffre, comme un enregistrement en cours.
    #[cfg(test)]
    pub(crate) async fn tenir(&self) -> impl Sized + '_ {
        self.etat.lock().await
    }

    fn chemin_coffre(&self) -> PathBuf {
        self.dossier.join(NOM_COFFRE)
    }

    fn dossier_paquets(&self) -> PathBuf {
        self.dossier.join("paquets")
    }

    /// `absent` | `verrouille` | `illisible:<raison>` | `plus-recent` | `ouvert`.
    pub async fn etat(&self) -> String {
        match &*self.etat.lock().await {
            EtatCoffre::Absent => "absent".into(),
            EtatCoffre::Verrouille => "verrouille".into(),
            EtatCoffre::Illisible(r) => format!("illisible:{r}"),
            EtatCoffre::PlusRecent => "plus-recent".into(),
            EtatCoffre::Ouvert { .. } => "ouvert".into(),
        }
    }

    /// Crée le coffre et une identité post-quantique liée à l'identifiant iroh permanent.
    pub async fn creer(&self, phrase: Zeroizing<Vec<u8>>, id_perm: [u8; 32]) -> Result<(), String> {
        self.creer_avec(phrase, id_perm, None).await
    }

    /// Restauration : crée le coffre avec l'identité régénérée depuis la graine d'une sauvegarde de
    /// secours (même empreinte), sous une phrase de passe neuve. `reprendre` : y reprendre aussi le
    /// carnet de secours de cette identité s'il est là ; illisible, rien n'est créé. Sans reprise,
    /// un carnet déjà là est mis de côté. `ici` : le contrôle d'accès de ce PC, combiné avec celui
    /// de la sauvegarde DANS la création (`Trousseau::combiner_acces`) : pas de seconde écriture
    /// dont l'échec laisserait un coffre sans lui.
    pub(crate) async fn creer_depuis_graine(
        &self,
        phrase: Zeroizing<Vec<u8>>,
        graine: &Secret<32>,
        id_perm: [u8; 32],
        reprendre: bool,
        ici: Option<Acces>,
    ) -> Result<(), String> {
        self.creer_avec(phrase, id_perm, Some(Restauration { graine: copie_de(graine), reprendre, ici })).await
    }

    /// Le carnet de secours de l'identité `graine` : `Ok(false)` absent, `Ok(true)` lisible, erreur
    /// préfixée `CARNET_ILLISIBLE:` s'il est là mais ne se lit pas.
    pub fn carnet_de_secours(&self, graine: &Secret<32>) -> Result<bool, String> {
        Ok(lire_carnet_de_secours(&self.dossier, graine)?.is_some())
    }

    /// Réécrit le carnet de secours depuis le coffre ouvert (à l'ouverture : un fichier disparu en
    /// retrouve un sans attendre le prochain changement).
    pub async fn rafraichir_secours(&self) -> Result<(), String> {
        let g = self.etat.lock().await;
        let EtatCoffre::Ouvert { coffre, trousseau } = &*g else {
            return Err(COFFRE_FERME.into());
        };
        let (coffre, secours) = (coffre.clone(), Secours::de(trousseau));
        sur_fil_dedie(move || secours.ecrire(coffre.chemin())).await?
    }

    async fn creer_avec(&self, phrase: Zeroizing<Vec<u8>>, id_perm: [u8; 32], restauration: Option<Restauration>) -> Result<(), String> {
        let mut g = self.etat.lock().await;
        match &*g {
            EtatCoffre::Absent => {}
            EtatCoffre::Ouvert { .. } => return Err("le coffre est déjà ouvert.".into()),
            EtatCoffre::PlusRecent => return Err(ErreurCoffre::PlusRecent.to_string()),
            _ => return Err("un coffre existe déjà : ouvre-le, ou mets-le de côté d'abord.".into()),
        }
        // Avant de créer quoi que ce soit. Repris : illisible, rien ne change. Non repris : mis de
        // côté, sinon la première écriture du coffre neuf l'écraserait (leçon n° 12).
        let mut reprise = None;
        if let Some(r) = &restauration {
            let chemin = self.dossier.join(secours::nom_carnet(&r.graine));
            if r.reprendre {
                reprise = lire_carnet_de_secours(&self.dossier, &r.graine)?;
            } else if !coffre::rien_ici(&chemin) {
                crate::net::mettre_de_cote(&chemin).map_err(|e| format!("mise de côté du carnet de secours impossible : {e}"))?;
            }
        }
        let (chemin, params, puce) = (self.chemin_coffre(), self.params, self.puce.clone());
        let cree = sur_fil_dedie(move || -> Result<(Coffre, Trousseau), String> {
            let mut trousseau = Trousseau::nouveau(match &restauration {
                Some(r) => IdentitePq::depuis_graine(&r.graine, id_perm),
                None => IdentitePq::generer(id_perm),
            });
            if let Some(r) = restauration {
                if let Some(reprise) = reprise {
                    trousseau.reprendre(reprise);
                }
                trousseau.combiner_acces(r.ici);
            }
            let coffre = Coffre::creer(&chemin, &phrase, params, &trousseau.encoder(), &*puce).map_err(|e| e.to_string())?;
            Ok((coffre, trousseau))
        })
        .await??;
        *g = EtatCoffre::Ouvert { coffre: Arc::new(cree.0), trousseau: cree.1 };
        Ok(())
    }

    /// Ouvre le coffre. Si l'identifiant iroh permanent a changé (identité iroh recréée), le
    /// paquet est ré-émis pour le nouveau : même racine, donc même empreinte. Rend `true` si la
    /// puce TPM vient d'être ajoutée au coffre : il ne s'ouvre plus que sur CE PC, l'utilisateur
    /// doit le savoir (et faire sa sauvegarde de secours).
    pub async fn ouvrir(&self, phrase: Zeroizing<Vec<u8>>, id_perm: [u8; 32]) -> Result<bool, String> {
        let mut g = self.etat.lock().await;
        match &*g {
            EtatCoffre::Verrouille => {}
            EtatCoffre::Ouvert { .. } => return Ok(false),
            EtatCoffre::Absent => return Err("aucun coffre : crée-le d'abord.".into()),
            EtatCoffre::Illisible(r) => return Err(format!("coffre illisible ({r}) : mets-le de côté puis crée un nouveau coffre.")),
            EtatCoffre::PlusRecent => return Err(ErreurCoffre::PlusRecent.to_string()),
        }
        let (chemin, puce) = (self.chemin_coffre(), self.puce.clone());
        let ouvert = sur_fil_dedie(move || -> Result<(Coffre, Trousseau, bool), ErreurCoffre> {
            let Ouverture { coffre, contenu, tpm_ajoute } = Coffre::ouvrir(&chemin, &phrase, &*puce)?;
            let mut trousseau = match Trousseau::decoder(&contenu) {
                Some(t) => t,
                None if trousseau::plus_recent(&contenu) => return Err(ErreurCoffre::PlusRecent),
                None => return Err(ErreurCoffre::Illisible("contenu")),
            };
            if trousseau.identite().paquet().id_iroh != id_perm {
                trousseau.reemettre(id_perm);
                // Échec sans gravité : le paquet neuf sert déjà, la prochaine écriture du coffre ou la
                // prochaine ouverture le refait. Le remonter ferait perdre l'avis « puce ajoutée ».
                if let Err(e) = coffre.enregistrer(&trousseau.encoder()) {
                    eprintln!("ghost link : paquet d'identité ré-émis, mais pas encore écrit dans le coffre : {e}");
                }
            }
            Ok((coffre, trousseau, tpm_ajoute))
        })
        .await?;
        match ouvert {
            Ok((coffre, trousseau, tpm_ajoute)) => {
                *g = EtatCoffre::Ouvert { coffre: Arc::new(coffre), trousseau };
                Ok(tpm_ajoute)
            }
            Err(ErreurCoffre::Illisible(r)) => {
                *g = EtatCoffre::Illisible(r.to_string());
                Err(format!("coffre illisible ({r}) : mets-le de côté puis crée un nouveau coffre."))
            }
            Err(e @ ErreurCoffre::PlusRecent) => {
                *g = EtatCoffre::PlusRecent;
                Err(e.to_string())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Met le coffre de côté (copie, jamais d'effacement) et repart d'un état « absent ». Seulement
    /// pour un coffre illisible ou dont la phrase est perdue : jamais pour un coffre ouvert.
    pub async fn mettre_de_cote(&self) -> Result<String, String> {
        let mut g = self.etat.lock().await;
        g.relire_format(&self.chemin_coffre());
        if matches!(&*g, EtatCoffre::PlusRecent) {
            return Err(ErreurCoffre::PlusRecent.to_string());
        }
        if !matches!(&*g, EtatCoffre::Verrouille | EtatCoffre::Illisible(_)) {
            return Err("seul un coffre verrouillé ou illisible peut être mis de côté.".into());
        }
        let copie = coffre::mettre_de_cote(&self.chemin_coffre()).map_err(|e| format!("mise de côté impossible : {e}"))?;
        *g = EtatCoffre::Absent;
        Ok(copie.display().to_string())
    }

    /// Sauvegarde de secours (couche 7) : 3 parts dont 2 suffisent, chacune à écrire à la main.
    /// Elles contiennent la graine de l'identité post-quantique et la clé iroh permanente
    /// `cle_iroh` : de quoi tout régénérer, même empreinte, même code ami. Exige le coffre ouvert
    /// ET sa phrase redonnée (un PC laissé ouvert ne suffit pas), une identité qui sait se
    /// régénérer, et la clé iroh à laquelle l'identité est liée.
    pub async fn sauvegarde_de_secours(&self, phrase: Zeroizing<Vec<u8>>, cle_iroh: Secret<32>) -> Result<Vec<String>, String> {
        let (coffre, graine) = {
            let g = self.etat.lock().await;
            let EtatCoffre::Ouvert { coffre, trousseau } = &*g else {
                return Err("ouvre le coffre avant de faire une sauvegarde de secours.".into());
            };
            let identite = trousseau.identite();
            if !identite.graine_concorde() {
                return Err("la graine de ton identité ne redonne pas ta clé : sauvegarde refusée (coffre incohérent).".into());
            }
            let id = *iroh::SecretKey::from_bytes(cle_iroh.octets()).public().as_bytes();
            if identite.paquet().id_iroh != id {
                return Err("ton identité post-quantique n'est pas liée à ta clé permanente actuelle : relance l'app puis réessaie.".into());
            }
            (coffre.clone(), copie_de(identite.graine()))
        };
        // La phrase se vérifie hors du verrou : Argon2id prend environ une seconde.
        let puce = self.puce.clone();
        let bonne = sur_fil_dedie(move || coffre.verifier_phrase(&phrase, &*puce)).await?.map_err(|e| e.to_string())?;
        if !bonne {
            return Err("phrase de passe incorrecte.".into());
        }
        Ok(secours::decouper(&secours::Materiel { graine_identite: graine, cle_iroh }))
    }

    /// Avant une restauration : le coffre actuel, s'il existe, est mis de côté (copie conservée).
    /// Jamais par-dessus un coffre ouvert : c'est une identité qui marche.
    pub async fn preparer_restauration(&self) -> Result<Option<String>, String> {
        let mut g = self.etat.lock().await;
        g.relire_format(&self.chemin_coffre());
        match &*g {
            EtatCoffre::Absent => Ok(None),
            EtatCoffre::Ouvert { .. } => Err("ton coffre est ouvert : relance l'app et restaure depuis l'écran de déverrouillage, sans l'ouvrir.".into()),
            EtatCoffre::PlusRecent => Err(ErreurCoffre::PlusRecent.to_string()),
            EtatCoffre::Verrouille | EtatCoffre::Illisible(_) => {
                let copie = coffre::mettre_de_cote(&self.chemin_coffre()).map_err(|e| format!("mise de côté du coffre impossible : {e}"))?;
                *g = EtatCoffre::Absent;
                Ok(Some(copie.display().to_string()))
            }
        }
    }

    /// Contrôle d'accès gardé dans le coffre : (« amis uniquement », amis). `Ok(None)` : jamais
    /// enregistré ici (coffre qui vient d'être créé). Erreur si le coffre n'est pas ouvert.
    pub async fn acces(&self) -> Result<Option<(bool, Vec<String>)>, String> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { trousseau, .. } => Ok(trousseau.acces.as_ref().map(|a| (a.seul_amis, a.amis.clone()))),
            _ => Err(COFFRE_FERME.into()),
        }
    }

    /// Enregistre le contrôle d'accès dans le coffre : codes nettoyés, triés, sans doublon. Rien
    /// n'est réécrit s'il n'a pas changé (le coffre fait plus d'un Mo).
    pub async fn enregistrer_acces(&self, seul_amis: bool, amis: Vec<String>) -> Result<(), String> {
        self.enregistrer_acces_lu(|| (seul_amis, amis)).await
    }

    /// Le même, l'accès étant lu une fois le verrou du coffre PRIS : de deux réglages à la suite, le
    /// dernier à écrire porte l'état le plus récent.
    pub(crate) async fn enregistrer_acces_lu(&self, lire: impl FnOnce() -> (bool, Vec<String>)) -> Result<(), String> {
        let mut g = self.etat.lock().await;
        let EtatCoffre::Ouvert { coffre, trousseau } = &mut *g else {
            return Err(COFFRE_FERME.into());
        };
        let (seul_amis, amis) = lire();
        let nouveau = Some(Acces::nouveau(seul_amis, amis)?);
        if trousseau.acces == nouveau {
            return Ok(());
        }
        let avant = std::mem::replace(&mut trousseau.acces, nouveau);
        let res = Self::enregistrer(coffre, trousseau).await;
        if res.is_err() {
            trousseau.acces = avant;
        }
        res
    }

    /// Carnet de l'UI (JSON), vide s'il n'a jamais été écrit. Erreur si le coffre n'est pas ouvert.
    pub async fn carnet(&self) -> Result<String, String> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { trousseau, .. } => String::from_utf8(trousseau.carnet.to_vec()).map_err(|_| "carnet illisible (pas de l'UTF-8).".into()),
            _ => Err(COFFRE_FERME.into()),
        }
    }

    /// Remplace le carnet de l'UI. Borné ; rien n'est réécrit s'il n'a pas changé.
    pub async fn enregistrer_carnet(&self, carnet: String) -> Result<(), String> {
        let carnet = Zeroizing::new(carnet.into_bytes());
        if carnet.len() > trousseau::MAX_CARNET {
            return Err(format!("carnet trop grand ({} octets, {} au plus).", carnet.len(), trousseau::MAX_CARNET));
        }
        let mut g = self.etat.lock().await;
        let EtatCoffre::Ouvert { coffre, trousseau } = &mut *g else {
            return Err(COFFRE_FERME.into());
        };
        if trousseau.carnet[..] == carnet[..] {
            return Ok(());
        }
        let avant = std::mem::replace(&mut trousseau.carnet, carnet);
        let res = Self::enregistrer(coffre, trousseau).await;
        if res.is_err() {
            trousseau.carnet = avant;
        }
        res
    }

    /// Protection du coffre ouvert : `tpm`, ou `sans-tpm:<raison>` ; `None` s'il n'est pas ouvert.
    pub async fn protection(&self) -> Option<String> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { coffre, .. } if coffre.protege_par_tpm() => Some("tpm".into()),
            EtatCoffre::Ouvert { coffre, .. } => Some(format!("sans-tpm:{}", coffre.pourquoi_sans_tpm().unwrap_or("puce non utilisée"))),
            _ => None,
        }
    }

    /// Clé maîtresse des fichiers de masques, tirée de l'identité du coffre ouvert.
    pub(crate) async fn cle_masques(&self) -> Result<Secret<32>, String> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { trousseau, .. } => Ok(trousseau.identite().cle_masques()),
            _ => Err(COFFRE_FERME.to_string()),
        }
    }

    /// Ce que le coffre ouvert sait de ce pair ; `None` s'il est inconnu ou si le coffre est fermé.
    pub(crate) async fn statut_de(&self, pair: &[u8; 32]) -> Option<trousseau::Statut> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { trousseau, .. } => match trousseau.statut(pair) {
                trousseau::Statut::Inconnu => None,
                s => Some(s),
            },
            _ => None,
        }
    }

    /// La puce protège-t-elle le coffre ouvert ? `None` si le coffre est fermé.
    pub(crate) async fn protege_par_tpm(&self) -> Option<bool> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { coffre, .. } => Some(coffre.protege_par_tpm()),
            _ => None,
        }
    }

    /// Tests : épingle `pair` dans le trousseau du coffre ouvert, avec le paquet de clés de `identite`.
    #[cfg(test)]
    pub(crate) async fn epingler_de_test(&self, pair: [u8; 32], identite: &IdentitePq, paquets: &std::path::Path) {
        self.retenir_de_test(Mode::Identifie, pair, identite, paquets).await;
    }

    /// Tests : le même, appairé en personne.
    #[cfg(test)]
    pub(crate) async fn appairer_de_test(&self, pair: [u8; 32], identite: &IdentitePq, paquets: &std::path::Path) {
        self.retenir_de_test(Mode::Appairage, pair, identite, paquets).await;
    }

    #[cfg(test)]
    async fn retenir_de_test(&self, mode: Mode, pair: [u8; 32], identite: &IdentitePq, paquets: &std::path::Path) {
        let mut g = self.etat.lock().await;
        let EtatCoffre::Ouvert { trousseau, .. } = &mut *g else { panic!("coffre fermé") };
        std::fs::create_dir_all(paquets).unwrap();
        let issue = poignee::tests_communs::issue_de_test(mode, Some(identite), true, None);
        assert!(trousseau.appliquer(pair, &issue, paquets).unwrap());
    }

    pub async fn mon_empreinte(&self) -> Option<String> {
        match &*self.etat.lock().await {
            EtatCoffre::Ouvert { trousseau, .. } => Some(afficher_empreinte(&trousseau.identite().paquet().empreinte())),
            _ => None,
        }
    }

    pub async fn appaires_seulement(&self) -> bool {
        matches!(&*self.etat.lock().await, EtatCoffre::Ouvert { trousseau, .. } if trousseau.appaires_seulement)
    }

    pub async fn set_appaires_seulement(&self, on: bool) -> Result<(), String> {
        let mut g = self.etat.lock().await;
        let EtatCoffre::Ouvert { coffre, trousseau } = &mut *g else {
            return Err("le coffre est verrouillé.".into());
        };
        let avant = trousseau.sauvegarder(&[0; 32]);
        trousseau.appaires_seulement = on;
        self.allumages.fetch_add(on.into(), Ordering::SeqCst);
        let res = Self::enregistrer(coffre, trousseau).await;
        if res.is_err() {
            trousseau.restaurer(avant);
        }
        res
    }

    /// Combien de fois ce réglage a été allumé depuis le lancement. Un appel que fait l'utilisateur ne craint que l'allumage qui le
    /// suit : ouvrir le coffre, qui garde le réglage, n'en est pas un.
    pub(crate) fn appaires_allumages(&self) -> u64 {
        self.allumages.load(Ordering::SeqCst)
    }

    /// « N'accepter que mes amis appairés » écarte-t-il ce pair : réglage allumé, pair non appairé ?
    /// Coffre fermé, non : le réglage y est gardé, et rien n'entre alors (`Settings::refuser`).
    pub(crate) async fn ecarte(&self, pair: &[u8; 32]) -> bool {
        self.etat.lock().await.ecarte(pair)
    }

    /// Fait `inscrire` si ce réglage n'écarte pas ce pair, `None` sinon. Il ne peut pas changer pendant ce
    /// temps : l'allumer passe avant (écarté ici), ou après, et la coupure qui le suit
    /// (`net::couper_les_non_appaires`) trouve alors la connexion inscrite.
    pub(crate) async fn inscrire<T>(&self, pair: &[u8; 32], inscrire: impl FnOnce() -> T) -> Option<T> {
        let g = self.etat.lock().await;
        (!g.ecarte(pair)).then(inscrire)
    }

    /// Seul point d'écriture du coffre ouvert. Le carnet de secours s'écrit AVANT : s'il échoue,
    /// rien n'a changé et l'appelant revient en arrière. L'ordre inverse laisserait sur le disque un
    /// coffre en avance sur la mémoire. Le carnet de secours peut, lui, être en avance d'un
    /// changement (coffre non écrit ensuite) : l'écriture ou l'ouverture suivante le recale.
    async fn enregistrer(coffre: &Arc<Coffre>, trousseau: &Trousseau) -> Result<(), String> {
        let (coffre, octets, secours) = (coffre.clone(), trousseau.encoder(), Secours::de(trousseau));
        tokio::task::spawn_blocking(move || {
            secours.ecrire(coffre.chemin())?;
            coffre.enregistrer(&octets).map_err(|e| format!("écriture du coffre impossible : {e}"))
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Statut de sécurité de chaque code : `inconnu` | `epingle` | `appaire` | `cle-changee`, et
    /// l'empreinte épinglée. Coffre verrouillé : `verrouille` pour tous.
    pub async fn statuts(&self, codes: &[String]) -> Vec<serde_json::Value> {
        let g = self.etat.lock().await;
        let changees = self.cles_changees.lock().unwrap_or_else(|e| e.into_inner());
        codes
            .iter()
            .filter_map(|code| {
                let id: iroh::EndpointId = code.trim().parse().ok()?;
                let pair = *id.as_bytes();
                let (statut, empreinte) = match &*g {
                    EtatCoffre::Ouvert { trousseau, .. } => {
                        let s = if changees.contains_key(&pair) { "cle-changee" } else { trousseau.statut(&pair).nom() };
                        (s, trousseau.empreinte(&pair).map(|e| afficher_empreinte(&e)))
                    }
                    _ => ("verrouille", None),
                };
                Some(serde_json::json!({ "code": code, "statut": statut, "empreinte": empreinte }))
            })
            .collect()
    }

    /// Ce que la poignée de main doit savoir de ce pair (coffre verrouillé : rien, et le mode
    /// identifié sera refusé « verrouille »).
    async fn preparer(&self, pair: [u8; 32], ephemere: bool) -> Preparation {
        let instantane = {
            let g = self.etat.lock().await;
            match &*g {
                EtatCoffre::Ouvert { trousseau, .. } if ephemere => {
                    let politique = Politique { appaires_seulement: trousseau.appaires_seulement };
                    return Preparation { identite: None, politique, connu: trousseau.connaissance_minimale(&pair) };
                }
                EtatCoffre::Ouvert { trousseau, .. } => trousseau.instantane(&pair),
                _ => return Preparation::default(),
            }
        };
        let dossier = self.dossier_paquets();
        match tokio::task::spawn_blocking(move || instantane.charger(&pair, &dossier)).await {
            Ok((identite, politique, connu)) => Preparation { identite: Some(identite), politique, connu },
            Err(_) => Preparation::default(),
        }
    }

    /// Après une poignée de main réussie : trousseau à jour, coffre réécrit.
    async fn retenir(&self, pair: [u8; 32], issue: &Issue) -> Result<(), NonRetenu> {
        if issue.mode == Mode::Anonyme {
            return Ok(());
        }
        let mut g = self.etat.lock().await;
        let EtatCoffre::Ouvert { coffre, trousseau } = &mut *g else {
            return Err(NonRetenu::Coffre("le coffre s'est fermé pendant la poignée de main.".into()));
        };
        let avant = trousseau.sauvegarder(&pair);
        let res = match trousseau.appliquer(pair, issue, &self.dossier_paquets()) {
            Ok(true) => Self::enregistrer(coffre, trousseau).await.map_err(NonRetenu::Coffre),
            Ok(false) => Ok(()),
            Err(e) => Err(e),
        };
        // Jamais d'état en mémoire en avance sur le disque : au redémarrage il serait perdu, après
        // avoir servi à choisir des secrets que le pair, lui, a peut-être oubliés depuis.
        if res.is_err() {
            trousseau.restaurer(avant);
        }
        res
    }

    async fn connait(&self, pair: &[u8; 32]) -> bool {
        matches!(&*self.etat.lock().await, EtatCoffre::Ouvert { trousseau, .. } if trousseau.connait(pair))
    }

    /// L'utilisateur vient d'accepter la demande d'un pair jamais rencontré : le retenir
    /// maintenant. Sans effet pour un pair déjà retenu à la poignée de main. `false` : une autre
    /// identité a été épinglée pour lui entre-temps, l'appelant doit fermer la session.
    pub(crate) async fn retenir_accepte(&self, s: &dyn Signaler, pair: [u8; 32], issue: &Issue) -> bool {
        if !issue.en_attente {
            return true;
        }
        match self.retenir(pair, issue).await {
            Ok(()) => true,
            Err(e) => {
                Self::signaler_non_retenu(s, &pair, &e);
                !matches!(e, NonRetenu::AutreIdentite)
            }
        }
    }

    /// La session est établie, mais l'épingle ou le secret d'appairage ne seront pas retrouvés au
    /// prochain lancement : il faut que l'utilisateur le sache.
    fn signaler_non_retenu(s: &dyn Signaler, pair: &[u8; 32], e: &NonRetenu) {
        s.signaler("ghost-tunnel-refus", serde_json::json!({ "peer": code_de(pair), "motif": "coffre", "texte": e.to_string() }));
    }

    /// Prend le tour de parole de `pair` (voir `Pupitre`), au plus `attente`. `sortant` : pour une
    /// poignée de main que NOUS composons. Erreur : le motif du refus (`busy`, `croise`, `delai`).
    async fn tour(&self, pair: [u8; 32], id_local: [u8; 32], sortant: bool, attente: Duration) -> Result<Tour<'_>, &'static str> {
        let pupitre = {
            let mut m = self.pupitres.lock().unwrap_or_else(|e| e.into_inner());
            let p = m.entry(pair).or_default();
            // Les références au pupitre : la table, plus une par poignée de main qui le tient ou
            // l'attend.
            if Arc::strong_count(p) > MAX_TOURS_PAR_PAIR {
                return Err("busy");
            }
            p.clone()
        };
        // Dès ici, le `Drop` nettoie l'entrée quel que soit le chemin de sortie.
        let mut tour = Tour { pupitres: &self.pupitres, pair, pupitre: Some(pupitre), garde: None, sortant };
        // Emprunté, pas cloné : la limite ci-dessus compte les références.
        let pupitre = tour.pupitre.as_deref().expect("posé à l'instant");
        let cede = !sortant && id_local < pair;
        let attendre = async {
            loop {
                // Inscrit AVANT de lire `sortant` : un passage à vrai entre la lecture et l'attente
                // nous réveille quand même.
                let notifie = pupitre.change.notified();
                tokio::pin!(notifie);
                notifie.as_mut().enable();
                if cede && pupitre.sortant.load(Ordering::SeqCst) {
                    return Err("croise");
                }
                tokio::select! {
                    g = pupitre.verrou.clone().lock_owned() => return Ok(g),
                    _ = &mut notifie => {}
                }
            }
        };
        let garde = tokio::time::timeout(attente, attendre).await.map_err(|_| "delai")??;
        tour.garde = Some(garde);
        if sortant {
            pupitre.sortant.store(true, Ordering::SeqCst);
            pupitre.change.notify_waiters();
        }
        Ok(tour)
    }

    fn doit_signaler(&self, pair: &[u8; 32]) -> bool {
        let mut m = self.signalements.lock().unwrap_or_else(|e| e.into_inner());
        let maintenant = Instant::now();
        m.retain(|_, t| maintenant.duration_since(*t) < FENETRE_SIGNALEMENT);
        if m.contains_key(pair) || m.len() >= MAX_SIGNALEMENTS {
            return false;
        }
        m.insert(*pair, maintenant);
        true
    }

    /// Refus d'un essai que l'application refait d'elle-même : elle compose les membres d'un groupe, et une
    /// invitation en attente repart toutes les 60 s. Dit une fois par pair et par motif, jusqu'à une liaison
    /// réussie avec lui, au lieu de rouvrir la bannière à chaque essai. Retenu seulement s'il est dit : celui que
    /// la fenêtre écarte le sera à l'essai suivant.
    fn dire_une_fois(&self, pair: &[u8; 32], motif: &str) -> bool {
        let mut dits = self.deja_dits.lock().unwrap_or_else(|e| e.into_inner());
        let connu = dits.get(pair);
        if connu.is_some_and(|d| d.motifs.contains(motif)) {
            return false;
        }
        // Plus de place : la fenêtre seule, plutôt que de se taire.
        let place = connu.map_or(dits.len() < MAX_SIGNALEMENTS, |d| d.motifs.len() < MAX_MOTIFS_DITS);
        // Une autre version ne prend pas la fenêtre des refus du tunnel de ce pair, qui restent dits.
        if !(place && motif == MOTIF_VERSION) && !self.doit_signaler(pair) {
            return false;
        }
        if place {
            dits.entry(*pair).or_default().motifs.insert(motif.to_string());
        }
        true
    }

    /// Clé changée : l'alerte reste affichée jusqu'à la réponse de l'utilisateur. Rend `false` si cette clé est la
    /// dernière annoncée depuis une liaison réussie : un groupe ne redemande pas ce qui vient d'être refusé.
    fn cle_a_annoncer(&self, pair: &[u8; 32], empreinte: &str) -> bool {
        let mut dits = self.deja_dits.lock().unwrap_or_else(|e| e.into_inner());
        if dits.len() >= MAX_SIGNALEMENTS && !dits.contains_key(pair) {
            return true;
        }
        let dit = dits.entry(*pair).or_default();
        let nouvelle = dit.cle.as_deref() != Some(empreinte);
        dit.cle = Some(empreinte.to_string());
        nouvelle
    }

    /// L'interface vient d'être chargée (démarrage, coffre ouvert, F5) et écoute : ses notices et son Journal sont
    /// vides. Ce qui a été dit à la page d'avant, ou pendant le chargement, peut se redire.
    pub(crate) fn page_neuve(&self) {
        self.deja_dits.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.signalements.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Signale un refus survenu hors de la poignée de main (avant elle : composition QUIC), avec
    /// la même limite qu'un refus du tunnel : un par pair toutes les `FENETRE_SIGNALEMENT`. Sauf
    /// `MOTIF_VERSION`, que seul un groupe signale : voir `dire_une_fois`.
    pub(crate) fn signaler_refus(&self, s: &dyn Signaler, pair: [u8; 32], motif: &str, texte: &str) {
        let dire = if motif == MOTIF_VERSION { self.dire_une_fois(&pair, motif) } else { self.doit_signaler(&pair) };
        if dire {
            s.signaler("ghost-tunnel-refus", serde_json::json!({ "peer": code_de(&pair), "motif": motif, "texte": texte }));
        }
    }

    async fn conclure(&self, s: &dyn Signaler, pair: [u8; 32], alpn: &[u8], res: Result<(Lien, Issue), ErreurPoignee>, premier: PremierContact) -> Result<(Lien, Issue), ErreurPoignee> {
        let code = code_de(&pair);
        match res {
            Ok((lien, mut issue)) => {
                // La liaison marche de nouveau : le prochain refus de ce pair sera une nouvelle.
                self.deja_dits.lock().unwrap_or_else(|e| e.into_inner()).remove(&pair);
                if premier == PremierContact::ApresAccord && issue.mode == Mode::Identifie && !self.connait(&pair).await {
                    issue.en_attente = true;
                } else if let Err(e) = self.retenir(pair, &issue).await {
                    Self::signaler_non_retenu(s, &pair, &e);
                    if matches!(e, NonRetenu::AutreIdentite) {
                        lien.close(0u32.into(), b"tunnel:cle-changee");
                        return Err(ErreurPoignee::Refuse("cle-changee"));
                    }
                    issue.non_retenu = Some(e.to_string());
                }
                // Un appairage que rien ne retient n'a pas eu lieu de ce côté : le code affiché reste valable
                // pour recommencer.
                if issue.mode == Mode::Appairage && issue.non_retenu.is_none() {
                    self.appairages.retirer(&pair);
                }
                Ok((lien, issue))
            }
            Err(ErreurPoignee::CleChangee(p)) => {
                let ancienne = match &*self.etat.lock().await {
                    EtatCoffre::Ouvert { trousseau, .. } => trousseau.empreinte(&pair).map(|e| afficher_empreinte(&e)),
                    _ => None,
                };
                let nouvelle = afficher_empreinte(&p.paquet.empreinte());
                self.cles_changees.lock().unwrap_or_else(|e| e.into_inner()).insert(pair, (*p).clone());
                if self.cle_a_annoncer(&pair, &nouvelle) || alpn != GROUP_ALPN {
                    s.signaler("ghost-cle-changee", serde_json::json!({ "peer": code, "ancienne": ancienne, "nouvelle": nouvelle }));
                }
                Err(ErreurPoignee::CleChangee(p))
            }
            // Croisement perdu : l'autre poignée de main passe, rien à montrer.
            Err(ErreurPoignee::RefusDuPair(m)) if m == "croise" => Err(ErreurPoignee::RefusDuPair(m)),
            Err(e) => {
                // La session et l'appairage sont des gestes de l'utilisateur : chaque essai répond.
                let dire = if alpn != GROUP_ALPN {
                    self.doit_signaler(&pair)
                } else if matches!(e, ErreurPoignee::Io(_)) {
                    self.dire_une_fois(&pair, "io") // texte variable : un seul motif
                } else {
                    self.dire_une_fois(&pair, &e.motif())
                };
                if dire {
                    let motif = match &e {
                        ErreurPoignee::RefusDuPair(m) => m.clone(),
                        autre => autre.motif(),
                    };
                    s.signaler("ghost-tunnel-refus", serde_json::json!({ "peer": code, "motif": motif, "texte": expliquer_erreur(&e) }));
                }
                Err(e)
            }
        }
    }

    /// Répondeur. `None` : refusée (la connexion est déjà fermée, avec son motif).
    pub(crate) async fn accueillir(&self, s: &dyn Signaler, conn: Connection, alpn: &[u8], id_local: [u8; 32], ephemere: bool, premier: PremierContact) -> Option<(Lien, Issue)> {
        let pair = *conn.remote_id().as_bytes();
        // Seule une demande de session vient d'un inconnu : ailleurs, l'appelant a déjà trié (ami d'un groupe, code affiché).
        let inconnu = premier == PremierContact::ApresAccord && !self.connait(&pair).await;
        let places = if inconnu { &self.places_inconnus } else { &self.places };
        let Ok(_admise) = places.admises.clone().try_acquire_owned() else {
            conn.close(0u32.into(), b"busy");
            return None;
        };
        // Un pair joint sur notre identité éphémère n'a ni épingle ni secret d'appairage : rien à
        // sérialiser.
        let _tour = if ephemere {
            None
        } else {
            match self.tour(pair, id_local, false, poignee::DELAI).await {
                Ok(t) => Some(t),
                Err(motif) => {
                    conn.close(0u32.into(), format!("tunnel:{motif}").as_bytes());
                    return None;
                }
            }
        };
        // Après le tour : un pair qui l'attend ne retient pas la place d'un autre.
        let Ok(Ok(_menee)) = tokio::time::timeout(ATTENTE_POIGNEE, places.menees.clone().acquire_owned()).await else {
            conn.close(0u32.into(), b"busy");
            return None;
        };
        let prep = self.preparer(pair, ephemere).await;
        let code = if alpn == APPAIRAGE_ALPN { self.appairages.secret_pour(&pair) } else { None };
        let d = Demande { role: Role::Repondeur, alpn, id_local, ephemere, identite: prep.identite.as_deref(), connu: &prep.connu, politique: prep.politique, appairage: code.as_ref() };
        let res = etablir(conn, &d, poignee::DELAI).await;
        self.conclure(s, pair, alpn, res, premier).await.ok()
    }

    /// Tour de parole pour composer `pair`, à prendre AVANT d'ouvrir la connexion QUIC (voir
    /// `Pupitre`) et à passer à `composer`. Depuis une identité éphémère : pas de tour.
    pub(crate) async fn tour_sortant(&self, pair: [u8; 32], id_local: [u8; 32], ephemere: bool) -> Result<Option<Tour<'_>>, ErreurPoignee> {
        if ephemere {
            return Ok(None);
        }
        // Refus LOCAL (« busy » ou « delai ») : ce sont nos propres poignées de main avec ce pair qui
        // occupent son tour, il n'a même pas été composé.
        self.tour(pair, id_local, true, poignee::DELAI).await.map(Some).map_err(|_| ErreurPoignee::Refuse("tour-occupe"))
    }

    /// Initiateur, sur une connexion ouverte APRÈS `tour_sortant`. `code` : secret d'appairage saisi
    /// (mode appairage). Le tour est rendu une fois le coffre réécrit.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn composer(&self, s: &dyn Signaler, tour: Option<Tour<'_>>, conn: Connection, alpn: &[u8], id_local: [u8; 32], ephemere: bool, code: Option<&Secret<32>>) -> Result<(Lien, Issue), ErreurPoignee> {
        let pair = *conn.remote_id().as_bytes();
        if tour.as_ref().map_or(!ephemere, |t| t.pair != pair) {
            // Erreur de programmation : la connexion n'est pas celle dont on tient le tour.
            conn.close(0u32.into(), b"tunnel:mode");
            return Err(ErreurPoignee::Refuse("mode"));
        }
        let _tour = tour;
        let prep = self.preparer(pair, ephemere).await;
        let d = Demande { role: Role::Initiateur, alpn, id_local, ephemere, identite: prep.identite.as_deref(), connu: &prep.connu, politique: prep.politique, appairage: code };
        let res = etablir(conn, &d, poignee::DELAI).await;
        self.conclure(s, pair, alpn, res, PremierContact::Retenir).await
    }

    /// Appairage, côté qui affiche le code. Il reçoit le dernier message de la poignée de main : c'est à lui
    /// de fermer, dès qu'il a conclu. Fermer une connexion QUIC jette ce qui n'est pas encore remis : quand
    /// celui qui saisit fermait, ce message pouvait se perdre, et il restait seul à se croire appairé.
    pub(crate) async fn accueillir_appairage(&self, s: &dyn Signaler, conn: Connection, id_local: [u8; 32]) {
        let pair = *conn.remote_id().as_bytes();
        // Ni bannière ni filtre d'amis devant cet ALPN : sans code affiché pour lui, ce pair n'entre pas, ne prend aucune
        // place et ne fait rien afficher ici. Celui qui saisit un code lit ce motif.
        if self.appairages.secret_pour(&pair).is_none() {
            conn.close(0u32.into(), b"tunnel:appairage-non-attendu");
            return;
        }
        let Some((lien, issue)) = self.accueillir(s, conn, APPAIRAGE_ALPN, id_local, false, PremierContact::Retenir).await else {
            return;
        };
        let fin: &[u8] = if resultat_d_appairage(&issue).is_ok() {
            annoncer_appairage(s, &pair, &issue);
            FIN_APPAIRAGE
        } else if issue.mode == Mode::Appairage {
            // Conclu, mais rien de retenu ici (`conclure` l'a dit) : sans `appaire`, celui qui a saisi le code
            // lit que son ami n'a pas confirmé, au lieu d'un succès d'un seul côté.
            b""
        } else {
            b"tunnel:mode"
        };
        lien.close(0u32.into(), fin);
    }

    /// Appairage, côté qui saisit le code, sur une connexion ouverte APRÈS `tour_sortant`. Attend que l'autre
    /// côté ferme (voir `accueillir_appairage`) : le succès n'est annoncé que s'il dit l'avoir retenu. Rend ce
    /// que son utilisateur lit.
    pub(crate) async fn composer_appairage(&self, s: &dyn Signaler, tour: Option<Tour<'_>>, conn: Connection, id_local: [u8; 32], code: &Secret<32>) -> Result<String, String> {
        let pair = *conn.remote_id().as_bytes();
        let (lien, issue) = self.composer(s, tour, conn, APPAIRAGE_ALPN, id_local, false, Some(code)).await.map_err(|e| expliquer_erreur(&e))?;
        let fin = tokio::time::timeout(ATTENTE_FIN_APPAIRAGE, lien.closed()).await.ok();
        lien.close(0u32.into(), FIN_APPAIRAGE);
        let empreinte = resultat_d_appairage(&issue)?;
        match fin {
            Some(ConnectionError::ApplicationClosed(c)) if c.reason == FIN_APPAIRAGE => {
                annoncer_appairage(s, &pair, &issue);
                Ok(empreinte)
            }
            autre => Err(appairage_sans_reponse(autre.as_ref().and_then(motif_du_pair))),
        }
    }

    /// Code d'appairage à montrer à l'ami `code` (10 minutes, une fois).
    pub async fn afficher_code(&self, code: &str) -> Result<String, String> {
        if !matches!(&*self.etat.lock().await, EtatCoffre::Ouvert { .. }) {
            return Err("ouvre d'abord ton coffre.".into());
        }
        let id: iroh::EndpointId = code.trim().parse().map_err(|_| "code d'ami invalide".to_string())?;
        Ok(self.appairages.afficher(*id.as_bytes()))
    }

    /// L'utilisateur accepte la nouvelle clé d'un pair (empreintes comparées en personne).
    /// `empreinte` : celle qu'il avait sous les yeux. Le pair a pu en présenter une autre depuis :
    /// on n'accepte que la clé qui a été comparée, l'autre reste en attente.
    pub async fn accepter_cle(&self, code: &str, empreinte: &str) -> Result<(), String> {
        use std::collections::hash_map::Entry;
        let id: iroh::EndpointId = code.trim().parse().map_err(|_| "code invalide".to_string())?;
        let pair = *id.as_bytes();
        let mut g = self.etat.lock().await;
        let EtatCoffre::Ouvert { coffre, trousseau } = &mut *g else {
            return Err("le coffre est verrouillé.".into());
        };
        let p = match self.cles_changees.lock().unwrap_or_else(|e| e.into_inner()).entry(pair) {
            Entry::Occupied(e) if afficher_empreinte(&e.get().paquet.empreinte()) == empreinte => e.remove(),
            Entry::Occupied(_) => return Err("la clé de cet ami a encore changé depuis l'affichage : rien n'a été accepté. Compare avec lui, en personne, la nouvelle empreinte affichée.".into()),
            Entry::Vacant(_) => return Err("aucun changement de clé en attente pour ce pair.".into()),
        };
        let avant = trousseau.sauvegarder(&pair);
        let res = match trousseau.accepter_cle(&p, &self.dossier_paquets()) {
            Ok(()) => Self::enregistrer(coffre, trousseau).await,
            Err(e) => Err(format!("clé du pair non enregistrée : {e}")),
        };
        if let Err(e) = res {
            trousseau.restaurer(avant);
            // Sans écraser une clé plus récente, arrivée pendant l'écriture.
            self.cles_changees.lock().unwrap_or_else(|e| e.into_inner()).entry(pair).or_insert(p);
            return Err(e);
        }
        Ok(())
    }

    pub fn oublier_cle_changee(&self, code: &str) {
        if let Ok(id) = code.trim().parse::<iroh::EndpointId>() {
            self.cles_changees.lock().unwrap_or_else(|e| e.into_inner()).remove(id.as_bytes());
        }
    }
}

/// Empreinte, à afficher, de l'identité que le pair a présentée dans cette session.
pub(crate) fn empreinte_du_pair(issue: &Issue) -> Option<String> {
    issue.racine_pair.as_ref().map(|r| afficher_empreinte(&empreinte_identite(r)))
}

fn annoncer_appairage(s: &dyn Signaler, pair: &[u8; 32], issue: &Issue) {
    s.signaler("ghost-appairage", serde_json::json!({ "peer": code_de(pair), "empreinte": empreinte_du_pair(issue), "remplacee": issue.racine_remplacee }));
}

/// Ce que l'utilisateur lit après avoir saisi un code : l'empreinte du pair, ou pourquoi l'appairage
/// est à refaire.
pub(crate) fn resultat_d_appairage(issue: &Issue) -> Result<String, String> {
    if issue.mode != Mode::Appairage {
        return Err("le pair n'a pas mené l'appairage : recommencez.".into());
    }
    match &issue.non_retenu {
        Some(texte) => Err(texte.clone()),
        None => Ok(empreinte_du_pair(issue).unwrap_or_default()),
    }
}

/// Ce que lit celui qui a saisi le code quand il a retenu l'appairage sans que l'autre côté ait dit
/// l'avoir retenu. `motif` : celui du refus de l'autre côté, s'il en a donné un. Sans motif, rien ne
/// distingue une connexion perdue d'un coffre qui n'a pas pu écrire : le texte nomme les deux.
fn appairage_sans_reponse(motif: Option<String>) -> String {
    let cause = match motif {
        Some(m) => format!(" : {}", expliquer_erreur(&ErreurPoignee::RefusDuPair(m))),
        None => " (connexion perdue avant sa réponse, ou coffre qui n'a rien pu retenir chez lui).".to_string(),
    };
    format!("l'appairage est enregistré chez toi, mais ton ami ne l'a pas confirmé{cause} Si son écran n'affiche pas « ✅ Appairés », recommencez.")
}

/// Décode un code d'appairage saisi (erreur lisible pour l'utilisateur).
pub(crate) fn lire_code(saisie: &str) -> Result<Secret<32>, String> {
    appairage::decoder(saisie).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p5_chaque_motif_de_refus_du_tunnel_est_explique() {
        for m in [
            "version", "mode", "format", "verrouille", "retrogradation", "appaires-seulement", "appairage-non-attendu", "code-incorrect",
            "appairage-desynchronise", "appairage-inconnu", "appairage-impossible", "cle-changee", "paquet-invalide", "authentification", "delai",
            "exporteur", "croise", "ratchet", "cellules", "masque", "not-a-friend", "refused", "busy", "rate-limited", "reparti", "tour-occupe",
        ] {
            assert!(expliquer(m).is_some(), "motif sans explication : {m}");
        }
        assert!(expliquer("inconnu-xyz").is_none());
        assert!(expliquer_erreur(&ErreurPoignee::RefusDuPair("code-incorrect".into())).contains("code d'appairage"));
        assert!(expliquer_erreur(&ErreurPoignee::Refuse("retrogradation")).contains("moins protégée"));
        assert!(expliquer_erreur(&ErreurPoignee::RefusDuPair("bizarre".into())).contains("bizarre"));
    }

    #[test]
    fn p5_un_refus_se_lit_selon_qui_refuse() {
        // « cle-changee » chez soi : la clé du PAIR a changé ; reçu du pair : c'est la NÔTRE.
        assert!(expliquer("cle-changee").unwrap().contains("a changé"));
        let recu = expliquer_erreur(&ErreurPoignee::RefusDuPair("cle-changee".into()));
        assert!(recu.contains("ta clé"), "{recu}");
        // « verrouille » : notre coffre, ou celui du pair.
        let local = expliquer_erreur(&ErreurPoignee::Refuse("verrouille"));
        assert!(local.contains("ton coffre"), "{local}");
        assert!(!local.contains("ouvre-le"), "absent, illisible ou d'une version plus récente, il ne s'ouvre pas : {local}");
        let recu = expliquer_erreur(&ErreurPoignee::RefusDuPair("verrouille".into()));
        assert!(recu.contains("le pair") && !recu.contains("ton coffre"), "{recu}");
        // Rétrogradation et secrets inconnus : le cas légitime (coffre recréé) est nommé.
        for e in [ErreurPoignee::Refuse("retrogradation"), ErreurPoignee::RefusDuPair("retrogradation".into()), ErreurPoignee::RefusDuPair("appairage-inconnu".into())] {
            let t = expliquer_erreur(&e);
            assert!(t.contains("recréé") && t.contains("appairage en personne"), "{t}");
        }
        let recu = expliquer_erreur(&ErreurPoignee::RefusDuPair("retrogradation".into()));
        assert!(recu.contains("le pair a refusé"), "{recu}");
        // Lu sur une fermeture du pair (`net::motif_de_refus`) : même orientation.
        assert_eq!(expliquer_du_pair("verrouille"), expliquer_refus_du_pair("verrouille"));
        assert_eq!(expliquer_du_pair("busy"), expliquer("busy"));
        assert!(expliquer_du_pair("inconnu-xyz").is_none());
    }

    /// La limite annoncée est la vraie : quatre poignées de main par pair, celle qui tient le tour et
    /// trois qui l'attendent. Chaque attente comptait double : la quatrième était déjà refusée.
    #[tokio::test(start_paused = true)]
    async fn quatre_poignees_de_main_par_pair_tiennent_le_tour_ou_l_attendent() {
        let s = Securite::avec_params(std::env::temp_dir().join("gl-tour-places-absent"), ParamsArgon::LEGER);
        let (pair, moi) = ([7u8; 32], [8u8; 32]);
        let tenant = s.tour(pair, moi, true, poignee::DELAI).await.unwrap();
        let attente = || async { s.tour(pair, moi, true, Duration::from_secs(5)).await.map(|_| ()) };
        let (a, b, c, d) = tokio::join!(attente(), attente(), attente(), attente());
        assert_eq!([a, b, c, d], [Err("delai"), Err("delai"), Err("delai"), Err("busy")]);
        assert!(s.tour([9u8; 32], moi, true, poignee::DELAI).await.is_ok(), "un autre pair a son propre tour");
        drop(tenant);
        assert!(attente().await.is_ok(), "les places sont rendues");
        assert!(s.pupitres.lock().unwrap().is_empty(), "rien ne reste derrière");
    }

    /// Nos propres poignées de main avec un pair occupent son tour : c'est un refus LOCAL, le pair n'a
    /// même pas été composé. Le texte accusait le pair (« trop de demandes ») ou le réseau (« trop lent »).
    #[tokio::test(start_paused = true)]
    async fn un_tour_deja_pris_n_accuse_ni_le_pair_ni_le_reseau() {
        let s = Securite::avec_params(std::env::temp_dir().join("gl-tour-local-absent"), ParamsArgon::LEGER);
        let (pair, moi) = ([7u8; 32], [8u8; 32]);
        let tenant = s.tour(pair, moi, true, poignee::DELAI).await.unwrap();
        // Les premières attendent jusqu'au délai, la dernière n'a pas de place : même explication.
        let composer = || async { s.tour_sortant(pair, moi, false).await.map(|_| ()).map_err(|e| expliquer_erreur(&e)) };
        let (a, b, c, d) = tokio::join!(composer(), composer(), composer(), composer());
        for (i, r) in [a, b, c, d].into_iter().enumerate() {
            let t = r.expect_err("le tour est pris");
            assert!(t.contains("une autre connexion avec ce pair est déjà en cours"), "{i} : {t}");
        }
        drop(tenant);
        assert!(composer().await.is_ok());
    }

    #[tokio::test]
    async fn p5_coffre_cree_ouvert_et_reemis_si_l_identifiant_iroh_change() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-securite-{}", u64::from_le_bytes(n)));
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        assert_eq!(s.etat().await, "absent");
        assert!(s.ouvrir(Zeroizing::new(b"phrase".to_vec()), [1; 32]).await.is_err());
        // Création (identité post-quantique générée hors des fils tokio).
        s.creer(Zeroizing::new(b"une phrase de passe".to_vec()), [1; 32]).await.unwrap();
        assert_eq!(s.etat().await, "ouvert");
        let empreinte = s.mon_empreinte().await.unwrap();
        assert!(s.creer(Zeroizing::new(b"autre".to_vec()), [1; 32]).await.is_err(), "jamais deux coffres");
        s.set_appaires_seulement(true).await.unwrap();

        // Relance : verrouillé ; mauvaise phrase refusée ; la bonne ouvre, avec un autre id iroh.
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        assert_eq!(s.etat().await, "verrouille");
        assert_eq!(s.ouvrir(Zeroizing::new(b"mauvaise".to_vec()), [2; 32]).await.unwrap_err(), "phrase de passe incorrecte");
        assert_eq!(s.etat().await, "verrouille");
        s.ouvrir(Zeroizing::new(b"une phrase de passe".to_vec()), [2; 32]).await.unwrap();
        assert_eq!(s.mon_empreinte().await.unwrap(), empreinte, "même racine, même empreinte");
        assert!(s.appaires_seulement().await);
        assert_eq!(s.appaires_allumages(), 0, "ouvrir le coffre couperait un appel que l'utilisateur vient de faire");
        match &*s.etat.lock().await {
            EtatCoffre::Ouvert { trousseau, .. } => assert_eq!(trousseau.identite().paquet().id_iroh, [2; 32], "paquet ré-émis"),
            _ => panic!("coffre fermé"),
        }

        // Illisible (fichier abîmé) : jamais écrasé, mis de côté sur demande.
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        std::fs::write(dossier.join(NOM_COFFRE), b"abime").unwrap();
        assert!(s.ouvrir(Zeroizing::new(b"une phrase de passe".to_vec()), [2; 32]).await.is_err());
        assert!(s.etat().await.starts_with("illisible:"));
        assert!(s.creer(Zeroizing::new(b"x".to_vec()), [2; 32]).await.is_err(), "pas de création par-dessus un coffre illisible");
        let copie = s.mettre_de_cote().await.unwrap();
        assert!(std::path::Path::new(&copie).exists());
        assert_eq!(s.etat().await, "absent");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    fn phrase(p: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(p.as_bytes().to_vec())
    }

    /// L'écriture du paquet ré-émis échoue (disque plein, fichier verrouillé) : le coffre s'ouvre
    /// quand même, avec le paquet neuf en mémoire, et l'ouverture suivante refait l'écriture.
    #[tokio::test]
    async fn p7_une_reemission_non_ecrite_n_empeche_pas_d_ouvrir() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-reemission-{}", u64::from_le_bytes(n)));
        let id_en_memoire = |s: &Securite| match &*s.etat.try_lock().unwrap() {
            EtatCoffre::Ouvert { trousseau, .. } => trousseau.identite().paquet().id_iroh,
            _ => panic!("coffre fermé"),
        };
        Securite::avec_params(dossier.clone(), ParamsArgon::LEGER).creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        let avant = std::fs::read(dossier.join(NOM_COFFRE)).unwrap();

        // Un dossier non vide à la place du temporaire : `ecrire_atomiquement` ne peut pas écrire.
        let bloque = dossier.join(format!("{NOM_COFFRE}.tmp"));
        std::fs::create_dir_all(bloque.join("x")).unwrap();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.ouvrir(phrase("une phrase de passe"), [2; 32]).await.unwrap();
        assert_eq!(id_en_memoire(&s), [2; 32], "le paquet neuf sert déjà");
        assert_eq!(std::fs::read(dossier.join(NOM_COFFRE)).unwrap(), avant, "coffre intact sur le disque");

        std::fs::remove_dir_all(&bloque).unwrap();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.ouvrir(phrase("une phrase de passe"), [2; 32]).await.unwrap();
        assert_ne!(std::fs::read(dossier.join(NOM_COFFRE)).unwrap(), avant, "écrit à l'ouverture suivante");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Sauvegarde de secours puis restauration sur un « autre PC » (autre dossier) : même empreinte
    /// et même clé iroh. Phrase vérifiée ; clé iroh étrangère refusée ; pas de restauration sur un
    /// coffre ouvert ; un coffre verrouillé est mis de côté d'abord.
    #[tokio::test]
    async fn p7_sauvegarde_de_secours_puis_restauration() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let base = std::env::temp_dir().join(format!("gl-secours-{}", u64::from_le_bytes(n)));
        let cle_iroh = Secret::<32>::aleatoire();
        let id = *iroh::SecretKey::from_bytes(cle_iroh.octets()).public().as_bytes();
        let copie = |s: &Secret<32>| Secret::<32>::depuis(s.octets()).unwrap();
        let s = Securite::avec_params(base.join("pc1"), ParamsArgon::LEGER);
        assert!(s.sauvegarde_de_secours(phrase("une phrase de passe"), copie(&cle_iroh)).await.is_err(), "coffre absent");
        s.creer(phrase("une phrase de passe"), id).await.unwrap();
        let empreinte = s.mon_empreinte().await.unwrap();
        let e = s.sauvegarde_de_secours(phrase("pas la bonne phrase"), copie(&cle_iroh)).await.unwrap_err();
        assert!(e.contains("phrase"), "{e}");
        assert!(s.sauvegarde_de_secours(phrase("une phrase de passe"), Secret::aleatoire()).await.is_err(), "clé iroh étrangère");
        let parts = s.sauvegarde_de_secours(phrase("une phrase de passe"), copie(&cle_iroh)).await.unwrap();
        assert_eq!(parts.len(), 3);

        let m = crate::crypto::secours::recomposer(&parts[2], &parts[0]).unwrap();
        assert!(m.cle_iroh.egal(&cle_iroh));
        let r = Securite::avec_params(base.join("pc2"), ParamsArgon::LEGER);
        assert_eq!(r.preparer_restauration().await.unwrap(), None);
        r.creer_depuis_graine(phrase("nouvelle phrase longue"), &m.graine_identite, id, true, None).await.unwrap();
        assert_eq!(r.mon_empreinte().await.unwrap(), empreinte, "même empreinte : aucun changement de clé chez les amis");
        assert!(r.preparer_restauration().await.is_err(), "jamais par-dessus un coffre ouvert");
        let r = Securite::avec_params(base.join("pc2"), ParamsArgon::LEGER);
        assert_eq!(r.etat().await, "verrouille");
        let mis_de_cote = r.preparer_restauration().await.unwrap().expect("coffre mis de côté");
        assert!(std::path::Path::new(&mis_de_cote).exists());
        assert_eq!(r.etat().await, "absent");
        let _ = std::fs::remove_dir_all(&base);
    }

    fn dossier_secours(nom: &str) -> PathBuf {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        std::env::temp_dir().join(format!("gl-carnet-{nom}-{}", u64::from_le_bytes(n)))
    }

    fn fichiers_secours(dossier: &std::path::Path) -> usize {
        std::fs::read_dir(dossier).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("carnet-secours-")).count()
    }

    /// Windows ne sait pas dire s'il y a un coffre (ici, un chemin qu'il refuse de lire) : l'état est
    /// fermé, pas « absent », qui ouvrirait l'accès à tous et proposerait de créer un coffre.
    #[cfg(windows)]
    #[tokio::test]
    async fn un_coffre_aux_attributs_illisibles_n_est_pas_absent() {
        let s = Securite::avec_params(std::env::temp_dir().join("gl<attributs-illisibles>"), ParamsArgon::LEGER);
        assert_eq!(s.etat().await, "verrouille");
        assert!(s.creer(phrase("une phrase de passe"), [1; 32]).await.unwrap_err().contains("un coffre existe déjà"));
        let e = s.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap_err();
        assert!(e.contains("inaccessible"), "l'erreur de Windows se voit : {e}");
        assert_eq!(s.etat().await, "verrouille", "on peut réessayer");
        // Un lien dont la cible a disparu porte quand même le nom du coffre ; et sur un disque débranché, on n'en sait rien.
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-coffre-lien-rompu");
        crate::dossier_de_test::lien_rompu(&d.0.join(NOM_COFFRE));
        for dossier in [d.0.clone(), crate::dossier_de_test::lecteur_absent().join("ghost-link")] {
            assert_eq!(Securite::avec_params(dossier, ParamsArgon::LEGER).etat().await, "verrouille");
        }
    }

    /// Un carnet de secours que l'on ne sait pas lire n'est pas « absent » : sans reprise, il est mis
    /// de côté, et si c'est impossible rien n'est créé (la première écriture du coffre l'écraserait).
    #[cfg(windows)]
    #[tokio::test]
    async fn un_carnet_de_secours_illisible_n_est_pas_absent() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-carnet-lien-rompu");
        let graine = Secret::aleatoire();
        crate::dossier_de_test::lien_rompu(&d.0.join(crate::crypto::secours::nom_carnet(&graine)));
        let s = Securite::avec_params(d.0.clone(), ParamsArgon::LEGER);
        let e = s.creer_depuis_graine(phrase("une phrase de passe"), &graine, [1; 32], false, None).await.unwrap_err();
        assert!(e.contains("mise de côté du carnet de secours impossible"), "{e}");
        assert_eq!(s.etat().await, "absent");
        assert!(!d.0.join(NOM_COFFRE).exists(), "rien de créé");
    }

    /// Coffre d'une version plus récente (retour à un ghost link plus ancien), par son format ou par
    /// son contenu : ni « illisible », ni remplaçable. Il attend la mise à jour, intact.
    #[tokio::test]
    async fn un_coffre_plus_recent_attend_la_mise_a_jour() {
        for contenu in [false, true] {
            let d = crate::dossier_de_test::DossierDeTest::neuf("gl-coffre-plus-recent");
            let f = d.0.join(NOM_COFFRE);
            Securite::avec_params(d.0.clone(), ParamsArgon::LEGER).creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
            if contenu {
                let Ouverture { coffre, contenu: mut c, .. } = Coffre::ouvrir(&f, b"une phrase de passe", &SansPuce).unwrap();
                c[0] += 1;
                coffre.enregistrer(&c).unwrap();
            } else {
                coffre::poser_version(&f, 3);
            }
            let avant = std::fs::read(&f).unwrap();
            let s = Securite::avec_params(d.0.clone(), ParamsArgon::LEGER);
            for essai in 1..=2 {
                let e = s.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap_err();
                assert!(e.contains("mets ghost link à jour"), "essai {essai} : {e}");
                assert_eq!(s.etat().await, "plus-recent", "essai {essai}");
            }
            let refus = [
                s.mettre_de_cote().await.map(drop),
                s.preparer_restauration().await.map(drop),
                s.creer(phrase("une autre phrase"), [1; 32]).await,
            ];
            for r in refus {
                let e = r.expect_err("le coffre reste en place");
                assert!(e.contains("mets ghost link à jour"), "{e}");
            }
            assert_eq!(std::fs::read(&f).unwrap(), avant);
        }
    }

    /// La version du format se lit sans la phrase : dès le démarrage, un coffre plus récent n'est ni mis de côté ni
    /// remplacé. Celle du contenu ne se voit qu'une fois le coffre ouvert (test précédent).
    #[tokio::test]
    async fn un_format_plus_recent_se_sait_avant_toute_phrase() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-format-plus-recent");
        let f = d.0.join(NOM_COFFRE);
        let lancer = || Securite::avec_params(d.0.clone(), ParamsArgon::LEGER);
        lancer().creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        // Lancées quand le fichier ne se lisait pas (tenu par un autre programme) ou n'était pas encore plus récent.
        let sans_le_savoir = [lancer(), lancer(), lancer(), lancer()];
        for s in &sans_le_savoir[2..] {
            *s.etat.lock().await = EtatCoffre::Illisible("abîmé".into());
        }
        coffre::poser_version(&f, 3);
        let avant = std::fs::read(&f).unwrap();
        for s in [lancer(), lancer()] {
            assert_eq!(s.etat().await, "plus-recent", "dès le démarrage");
        }
        for (i, s) in sans_le_savoir.iter().chain(&[lancer(), lancer()]).enumerate() {
            let r = if i % 2 == 0 { s.mettre_de_cote().await.map(drop) } else { s.preparer_restauration().await.map(drop) };
            let e = r.expect_err("le coffre reste en place");
            assert!(e.contains("mets ghost link à jour"), "{i} : {e}");
            assert_eq!(s.etat().await, "plus-recent", "{i} : l'interface ne le propose plus");
        }
        assert_eq!(std::fs::read(&f).unwrap(), avant);
    }

    /// Illisible pour une autre raison, le coffre garde son chemin : verrouillé jusqu'à une phrase, et mis de côté si
    /// l'utilisateur le demande.
    #[tokio::test]
    async fn un_coffre_illisible_au_demarrage_reste_verrouille_et_se_met_de_cote() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-coffre-abime");
        let f = d.0.join(NOM_COFFRE);
        let lancer = || Securite::avec_params(d.0.clone(), ParamsArgon::LEGER);
        lancer().creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        coffre::poser_version(&f, 1);
        let ancien = std::fs::read(&f).unwrap();
        for contenu in [&ancien[..], &ancien[..100], b""] {
            std::fs::write(&f, contenu).unwrap();
            let s = lancer();
            assert_eq!(s.etat().await, "verrouille", "{} octets", contenu.len());
            let copie = s.mettre_de_cote().await.unwrap();
            assert_eq!(std::fs::read(&copie).unwrap(), contenu);
            assert_eq!(s.etat().await, "absent");
            std::fs::remove_file(copie).unwrap();
        }
    }

    /// Le carnet de secours suit chaque écriture du coffre : lisible avec la graine seulement, rien
    /// en clair ; disparu, l'ouverture suivante le réécrit.
    #[tokio::test]
    async fn p7_le_carnet_de_secours_suit_le_coffre() {
        let dossier = dossier_secours("suit");
        let graine = Secret::aleatoire();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer_depuis_graine(phrase("une phrase de passe"), &graine, [1; 32], false, None).await.unwrap();
        s.enregistrer_acces(true, vec!["ami-b".into()]).await.unwrap();
        s.enregistrer_carnet("{\"ghostlink_friends\":\"Bob\"}".into()).await.unwrap();
        let chemin = dossier.join(crate::crypto::secours::nom_carnet(&graine));
        let blob = std::fs::read(&chemin).expect("carnet de secours écrit avec le coffre");
        assert!(!blob.windows(3).any(|w| w == b"Bob") && !blob.windows(5).any(|w| w == b"ami-b"), "rien en clair");
        assert_eq!(s.carnet_de_secours(&graine), Ok(true));
        assert_eq!(s.carnet_de_secours(&Secret::aleatoire()), Ok(false), "une autre identité n'en a pas ici");
        std::fs::remove_file(&chemin).unwrap();
        let s2 = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s2.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        s2.rafraichir_secours().await.unwrap();
        assert_eq!(s2.carnet_de_secours(&graine), Ok(true), "réécrit à l'ouverture");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Phrase perdue (ou puce réinitialisée) : la restauration depuis la graine recrée le coffre ET
    /// reprend le carnet de secours (accès, carnet, « appairés seulement ») ; sans reprise demandée,
    /// le coffre neuf est vide.
    #[tokio::test]
    async fn p7_restaurer_reprend_le_carnet_de_secours() {
        let dossier = dossier_secours("reprise");
        let graine = Secret::aleatoire();
        {
            let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
            s.creer_depuis_graine(phrase("phrase bientot oubliee"), &graine, [1; 32], false, None).await.unwrap();
            s.enregistrer_acces(true, vec!["ami-b".into()]).await.unwrap();
            s.enregistrer_carnet("{\"ghostlink_friends\":\"Bob\"}".into()).await.unwrap();
            s.set_appaires_seulement(true).await.unwrap();
        }
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        assert_eq!(s.etat().await, "verrouille");
        assert_eq!(s.carnet_de_secours(&graine), Ok(true));
        s.preparer_restauration().await.unwrap().expect("ancien coffre mis de côté");
        s.creer_depuis_graine(phrase("une phrase neuve"), &graine, [1; 32], true, None).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["ami-b".to_string()])));
        assert_eq!(s.carnet().await.unwrap(), "{\"ghostlink_friends\":\"Bob\"}");
        assert!(s.appaires_seulement().await);

        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.preparer_restauration().await.unwrap().expect("coffre restauré mis de côté");
        s.creer_depuis_graine(phrase("une phrase neuve"), &graine, [1; 32], false, None).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec![])), "ni reprise, ni accès de ce PC : fermé à tous");
        assert_eq!(s.carnet().await.unwrap(), "");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Un carnet de secours abîmé est SIGNALÉ (préfixe de contrat `CARNET_ILLISIBLE:`) avant toute
    /// restauration ; une restauration qui voudrait le reprendre échoue sans rien créer ; sans
    /// reprise, le coffre se crée vide.
    #[tokio::test]
    async fn p7_un_carnet_de_secours_abime_est_signale() {
        let dossier = dossier_secours("abime");
        let graine = Secret::aleatoire();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer_depuis_graine(phrase("une phrase de passe"), &graine, [1; 32], false, None).await.unwrap();
        s.enregistrer_carnet("Bob".into()).await.unwrap();
        let chemin = dossier.join(crate::crypto::secours::nom_carnet(&graine));
        let mut blob = std::fs::read(&chemin).unwrap();
        blob[50] ^= 1;
        std::fs::write(&chemin, &blob).unwrap();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.preparer_restauration().await.unwrap();
        let e = s.carnet_de_secours(&graine).unwrap_err();
        assert!(e.starts_with("CARNET_ILLISIBLE:") && e.contains("abîmé"), "{e}");
        let e = s.creer_depuis_graine(phrase("une phrase neuve"), &graine, [1; 32], true, None).await.unwrap_err();
        assert!(e.starts_with("CARNET_ILLISIBLE:"), "{e}");
        assert_eq!(s.etat().await, "absent", "rien de créé");
        s.creer_depuis_graine(phrase("une phrase neuve"), &graine, [1; 32], false, None).await.unwrap();
        assert_eq!(s.carnet().await.unwrap(), "");
        // Leçon n° 12 : le premier enregistrement du coffre neuf n'écrase pas ce qu'on n'a pas su lire.
        s.enregistrer_carnet("neuf".into()).await.unwrap();
        let gardes: Vec<PathBuf> = std::fs::read_dir(&dossier).unwrap().map(|e| e.unwrap().path()).filter(|p| p.file_name().unwrap().to_string_lossy().contains(".bin.illisible-")).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("carnet-secours-")).collect();
        assert_eq!(gardes.len(), 1, "le carnet abîmé est mis de côté");
        assert_eq!(std::fs::read(&gardes[0]).unwrap(), blob, "octet pour octet");
        assert_eq!(s.carnet_de_secours(&graine), Ok(true), "et le neuf est en place");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Un carnet de secours qui se déchiffre mais dont le contenu n'est pas une copie de secours est
    /// signalé `CARNET_ILLISIBLE:`, jamais pris pour « pas de carnet » ; la restauration qui voudrait
    /// le reprendre échoue sans rien créer.
    #[tokio::test]
    async fn p7_un_carnet_de_secours_au_contenu_inattendu_est_signale() {
        let dossier = dossier_secours("inattendu");
        let graine = Secret::aleatoire();
        std::fs::create_dir_all(&dossier).unwrap();
        let chemin = dossier.join(crate::crypto::secours::nom_carnet(&graine));
        std::fs::write(&chemin, crate::crypto::secours::sceller_carnet(&graine, b"pas une copie de secours")).unwrap();
        assert!(crate::crypto::secours::ouvrir_carnet(&graine, &std::fs::read(&chemin).unwrap()).is_ok(), "le carnet se déchiffre");
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        let e = s.carnet_de_secours(&graine).unwrap_err();
        assert!(e.starts_with("CARNET_ILLISIBLE:") && e.contains("contenu inattendu"), "{e}");
        let e = s.creer_depuis_graine(phrase("une phrase neuve"), &graine, [1; 32], true, None).await.unwrap_err();
        assert!(e.starts_with("CARNET_ILLISIBLE:"), "{e}");
        assert_eq!(s.etat().await, "absent", "rien de créé");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Le carnet de secours s'écrit AVANT le coffre : s'il échoue, rien ne change (ni en mémoire, ni
    /// le coffre sur le disque) et l'erreur le nomme.
    #[tokio::test]
    async fn p7_un_echec_du_carnet_de_secours_ne_change_rien() {
        let dossier = dossier_secours("echec");
        let graine = Secret::aleatoire();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer_depuis_graine(phrase("une phrase de passe"), &graine, [1; 32], false, None).await.unwrap();
        s.enregistrer_carnet("A".into()).await.unwrap();
        let chemin = dossier.join(crate::crypto::secours::nom_carnet(&graine));
        std::fs::remove_file(&chemin).unwrap();
        std::fs::create_dir_all(chemin.join("occupe")).unwrap();
        let e = s.enregistrer_carnet("B".into()).await.unwrap_err();
        assert!(e.contains("carnet de secours"), "{e}");
        assert_eq!(s.carnet().await.unwrap(), "A");
        let s2 = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s2.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        assert_eq!(s2.carnet().await.unwrap(), "A", "le coffre sur le disque n'a pas bougé");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Une identité NOUVELLE (coffre recréé sans restauration) écrit son carnet sous son propre nom :
    /// celui de l'ancienne reste intact, et restaurable plus tard avec ses parts.
    #[tokio::test]
    async fn p7_une_nouvelle_identite_n_ecrase_pas_le_carnet_d_une_autre() {
        let dossier = dossier_secours("autre");
        let g1 = Secret::aleatoire();
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer_depuis_graine(phrase("premiere phrase"), &g1, [1; 32], false, None).await.unwrap();
        s.enregistrer_carnet("ancien".into()).await.unwrap();
        let chemin1 = dossier.join(crate::crypto::secours::nom_carnet(&g1));
        let avant = std::fs::read(&chemin1).unwrap();
        let s2 = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s2.mettre_de_cote().await.unwrap();
        s2.creer(phrase("une autre phrase"), [1; 32]).await.unwrap();
        s2.enregistrer_carnet("nouveau".into()).await.unwrap();
        assert_eq!(std::fs::read(&chemin1).unwrap(), avant, "l'ancien carnet de secours est intact");
        assert_eq!(fichiers_secours(&dossier), 2, "un carnet par identité");
        assert_eq!(s2.carnet_de_secours(&g1), Ok(true));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Couche 7 : contrôle d'accès et carnet de l'UI ne se lisent et ne s'écrivent que coffre
    /// ouvert, survivent à la relance, et le carnet est borné.
    #[tokio::test]
    async fn p7_acces_et_carnet_dans_le_coffre() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-carnet-{}", u64::from_le_bytes(n)));
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        assert!(s.acces().await.is_err(), "coffre absent");
        assert!(s.carnet().await.is_err());
        assert!(s.enregistrer_carnet("{}".into()).await.is_err());
        s.creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), None, "jamais enregistré");
        assert_eq!(s.carnet().await.unwrap(), "");
        s.enregistrer_acces(true, vec!["b".into(), " a ".into(), "b".into(), "".into()]).await.unwrap();
        s.enregistrer_carnet(r#"{"ghostlink_name":"moi"}"#.into()).await.unwrap();
        let e = s.enregistrer_carnet("x".repeat(crate::tunnel::trousseau::MAX_CARNET + 1)).await.unwrap_err();
        assert!(e.contains("trop"), "{e}");
        assert_eq!(s.carnet().await.unwrap(), r#"{"ghostlink_name":"moi"}"#, "un refus ne touche à rien");

        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        assert!(s.carnet().await.is_err(), "verrouillé");
        assert!(s.enregistrer_acces(false, vec![]).await.is_err(), "verrouillé : rien ne change");
        s.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["a".to_string(), "b".to_string()])), "trié, sans doublon ni vide");
        assert_eq!(s.carnet().await.unwrap(), r#"{"ghostlink_name":"moi"}"#);
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Une graine qui ne redonne pas l'identité (coffre incohérent) : sauvegarde refusée. Sinon
    /// l'utilisateur recopierait des parts qui restaureraient une AUTRE identité.
    #[tokio::test]
    async fn p7_une_graine_discordante_ne_se_sauvegarde_pas() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-secours-discordante-{}", u64::from_le_bytes(n)));
        std::fs::create_dir_all(&dossier).unwrap();
        let cle_iroh = Secret::<32>::aleatoire();
        let id = *iroh::SecretKey::from_bytes(cle_iroh.octets()).public().as_bytes();
        let mut secret = IdentitePq::depuis_graine(&Secret::aleatoire(), id).encoder_secret().to_vec();
        let dernier = secret.len() - 1;
        secret[dernier] ^= 1; // dernier octet du format : la graine
        let identite = IdentitePq::decoder_secret(&secret).unwrap();
        assert!(!identite.graine_concorde());
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        let trousseau = Trousseau::nouveau(identite);
        let coffre = Coffre::creer(&dossier.join(NOM_COFFRE), b"phrase de test", ParamsArgon::LEGER, &trousseau.encoder(), &SansPuce).unwrap();
        *s.etat.lock().await = EtatCoffre::Ouvert { coffre: Arc::new(coffre), trousseau };
        let e = s.sauvegarde_de_secours(phrase("phrase de test"), cle_iroh).await.unwrap_err();
        assert!(e.contains("incohérent"), "{e}");
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Un contrôle d'accès hors bornes n'entre pas dans le coffre : le trousseau qui le contiendrait
    /// serait refusé à la lecture suivante, et le coffre deviendrait illisible.
    #[tokio::test]
    async fn p7_acces_hors_bornes_refuse_sans_rien_ecrire() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-acces-bornes-{}", u64::from_le_bytes(n)));
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        s.enregistrer_acces(true, vec!["a".into()]).await.unwrap();
        let trop: Vec<String> = (0..=crate::tunnel::trousseau::MAX_AMIS).map(|i| format!("ami-{i}")).collect();
        assert!(s.enregistrer_acces(true, trop).await.is_err(), "trop d'amis");
        assert!(s.enregistrer_acces(true, vec!["x".repeat(crate::tunnel::trousseau::MAX_CODE + 1)]).await.is_err(), "code trop long");
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["a".to_string()])), "rien n'a changé");
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["a".to_string()])));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Le coffre ne peut plus s'écrire : l'accès et le carnet en mémoire restent ceux du coffre
    /// sur le disque (sinon l'app appliquerait un réglage qui disparaîtrait au redémarrage), et une
    /// valeur inchangée ne provoque aucune écriture.
    #[tokio::test]
    async fn p7_un_echec_d_ecriture_du_coffre_ne_change_rien_en_memoire() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-coffre-bloque-{}", u64::from_le_bytes(n)));
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        s.enregistrer_acces(true, vec!["a".into()]).await.unwrap();
        s.enregistrer_carnet("A".into()).await.unwrap();
        // Le fichier du coffre devient un dossier non vide : tout remplacement échoue.
        let chemin = dossier.join(NOM_COFFRE);
        std::fs::rename(&chemin, dossier.join("coffre.vrai")).unwrap();
        std::fs::create_dir(&chemin).unwrap();
        std::fs::write(chemin.join("occupe"), b"x").unwrap();
        s.enregistrer_carnet("A".into()).await.expect("inchangé : aucune écriture");
        s.enregistrer_acces(true, vec!["a".into()]).await.expect("inchangé : aucune écriture");
        assert!(s.enregistrer_carnet("B".into()).await.is_err());
        assert_eq!(s.carnet().await.unwrap(), "A");
        assert!(s.enregistrer_acces(false, vec!["b".into()]).await.is_err());
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["a".to_string()])));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// La puce qui protège le coffre se perd (BIOS mis à jour) : le coffre reste « verrouillé »,
    /// intact, l'erreur renvoie à la sauvegarde de secours, et il peut être mis de côté.
    #[tokio::test]
    async fn p7_coffre_lie_a_une_puce_qui_se_perd() {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-securite-puce-{}", u64::from_le_bytes(n)));
        let puce = Arc::new(crate::crypto::coffre::PuceSimulee::new());
        let s = Securite::avec(dossier.clone(), ParamsArgon::LEGER, puce.clone());
        s.creer(Zeroizing::new(b"une phrase de passe".to_vec()), [1; 32]).await.unwrap();
        assert_eq!(s.protection().await.as_deref(), Some("tpm"));
        let avant = std::fs::read(dossier.join(NOM_COFFRE)).unwrap();
        puce.reinitialiser();
        let s = Securite::avec(dossier.clone(), ParamsArgon::LEGER, puce.clone());
        let e = s.ouvrir(Zeroizing::new(b"une phrase de passe".to_vec()), [1; 32]).await.unwrap_err();
        assert!(e.contains("sauvegarde de secours"), "{e}");
        assert_eq!(s.etat().await, "verrouille", "puce perdue : pas « illisible », le coffre est intact");
        assert_eq!(std::fs::read(dossier.join(NOM_COFFRE)).unwrap(), avant);
        assert!(s.protection().await.is_none());
        s.mettre_de_cote().await.unwrap();
        assert_eq!(s.etat().await, "absent");
        // Sans puce : création quand même, et la raison est dite.
        let s = Securite::avec(dossier.clone(), ParamsArgon::LEGER, Arc::new(SansPuce));
        s.creer(Zeroizing::new(b"une phrase de passe".to_vec()), [1; 32]).await.unwrap();
        assert!(s.protection().await.is_some_and(|p| p.starts_with("sans-tpm:")));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    /// Le masque ne reçoit sa clé, le statut d'un pair et la protection du coffre que coffre
    /// ouvert ; absent ou verrouillé, rien.
    #[tokio::test]
    async fn p9_securite_donne_la_cle_seulement_coffre_ouvert() {
        use crate::tunnel::poignee::tests_communs::{identite_de_test, issue_de_test};
        use trousseau::Statut;
        let (b, c) = (identite_de_test("b"), identite_de_test("c"));
        let (id_b, id_c) = (b.paquet().id_iroh, c.paquet().id_iroh);
        let puces: [(Arc<dyn Puce>, bool); 2] = [(Arc::new(crate::crypto::coffre::PuceSimulee::new()), true), (Arc::new(SansPuce), false)];
        for (puce, tpm) in puces {
            let mut n = [0u8; 8];
            crate::crypto::alea::remplir(&mut n);
            let dossier = std::env::temp_dir().join(format!("gl-p9-securite-{}", u64::from_le_bytes(n)));
            let _garde = crate::dossier_de_test::DossierDeTest::garder(&dossier);
            let s = Securite::avec(dossier.clone(), ParamsArgon::LEGER, puce.clone());
            assert_eq!(s.cle_masques().await.unwrap_err(), COFFRE_FERME, "coffre absent");
            assert_eq!(s.statut_de(&id_b).await, None);
            assert_eq!(s.protege_par_tpm().await, None);

            s.creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
            let cle = s.cle_masques().await.expect("coffre ouvert");
            assert_eq!(s.protege_par_tpm().await, Some(tpm));
            assert_eq!(s.statut_de(&id_b).await, None, "inconnu");
            {
                let mut g = s.etat.lock().await;
                let EtatCoffre::Ouvert { trousseau, .. } = &mut *g else { panic!("coffre ouvert") };
                assert!(cle.egal(&trousseau.identite().cle_masques()), "la clé de l'identité du coffre");
                let paquets = dossier.join("paquets-de-test");
                std::fs::create_dir_all(&paquets).unwrap();
                assert!(trousseau.appliquer(id_b, &issue_de_test(Mode::Identifie, Some(b), true, None), &paquets).unwrap());
                assert!(trousseau.appliquer(id_c, &issue_de_test(Mode::Appairage, Some(c), true, None), &paquets).unwrap());
            }
            assert_eq!(s.statut_de(&id_b).await, Some(Statut::Epingle));
            assert_eq!(s.statut_de(&id_c).await, Some(Statut::Appaire));

            // Même coffre relu : verrouillé, rien ; rouvert, la même clé.
            let s = Securite::avec(dossier.clone(), ParamsArgon::LEGER, puce);
            assert_eq!(s.etat().await, "verrouille");
            assert_eq!(s.cle_masques().await.unwrap_err(), COFFRE_FERME, "coffre verrouillé");
            assert_eq!(s.statut_de(&id_b).await, None);
            assert_eq!(s.protege_par_tpm().await, None);
            s.ouvrir(phrase("une phrase de passe"), [1; 32]).await.unwrap();
            assert!(s.cle_masques().await.unwrap().egal(&cle), "stable d'une ouverture à l'autre");
            assert_eq!(s.protege_par_tpm().await, Some(tpm));
        }
    }

    /// Dernière empreinte annoncée par `ghost-cle-changee` : celle que la bannière affiche.
    #[derive(Default)]
    struct Banniere(StdMutex<String>);

    impl Signaler for Banniere {
        fn signaler(&self, nom: &str, valeur: serde_json::Value) {
            assert_eq!(nom, "ghost-cle-changee");
            *self.0.lock().unwrap() = valeur["nouvelle"].as_str().unwrap().to_string();
        }
    }

    /// `pair` se présente avec une autre identité que celle épinglée ; rend l'empreinte affichée.
    async fn presenter_cle(s: &Securite, pair: [u8; 32], identite: &IdentitePq) -> String {
        let paquet = PaquetPair { paquet: identite.paquet().clone(), mceliece: Arc::from(identite.mceliece_pk()) };
        let banniere = Banniere::default();
        let r = s.conclure(&banniere, pair, crate::net::ALPN, Err(ErreurPoignee::CleChangee(Box::new(paquet))), PremierContact::Retenir).await;
        assert!(matches!(r, Err(ErreurPoignee::CleChangee(_))));
        banniere.0.into_inner().unwrap()
    }

    /// Statut et empreinte épinglée de l'ami `code`, tels que la liste d'amis les montre.
    async fn statut_et_empreinte(s: &Securite, code: &str) -> (String, String) {
        let v = s.statuts(&[code.to_string()]).await.remove(0);
        (v["statut"].as_str().unwrap().to_string(), v["empreinte"].as_str().unwrap().to_string())
    }

    /// L'accord porte sur l'empreinte que l'utilisateur a comparée, pas sur « la clé en attente » :
    /// le pair a pu en présenter une autre depuis l'affichage. Celle-ci n'est ni acceptée ni oubliée.
    #[tokio::test]
    async fn accepter_une_cle_exige_l_empreinte_affichee() {
        use crate::tunnel::poignee::tests_communs::identite_de_test;
        let dossier = dossier_secours("cle-affichee");
        let _garde = crate::dossier_de_test::DossierDeTest::garder(&dossier);
        let s = Securite::avec_params(dossier.clone(), ParamsArgon::LEGER);
        s.creer(phrase("une phrase de passe"), [1; 32]).await.unwrap();
        let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
        let (pair, code) = (*id.as_bytes(), id.to_string());
        let identite = |quoi: &str| {
            let mut i = IdentitePq::decoder_secret(&identite_de_test(quoi).encoder_secret()).unwrap();
            i.reemettre(pair);
            i
        };
        s.epingler_de_test(pair, &identite("b"), &s.dossier_paquets()).await;
        let epinglee = statut_et_empreinte(&s, &code).await.1;

        let montree = presenter_cle(&s, pair, &identite("autre_b")).await;
        let arrivee = presenter_cle(&s, pair, &identite("c")).await;
        assert_ne!(montree, arrivee);
        let sur_disque = std::fs::read(dossier.join(NOM_COFFRE)).unwrap();
        let e = s.accepter_cle(&code, &montree).await.expect_err("la clé en attente n'est plus celle affichée");
        assert!(e.contains("encore changé"), "{e}");
        assert_eq!(statut_et_empreinte(&s, &code).await, ("cle-changee".to_string(), epinglee), "rien d'accepté, la clé arrivée reste à trancher");
        assert_eq!(std::fs::read(dossier.join(NOM_COFFRE)).unwrap(), sur_disque, "coffre intact");

        s.accepter_cle(&code, &arrivee).await.unwrap();
        assert_eq!(statut_et_empreinte(&s, &code).await, ("epingle".to_string(), arrivee.clone()));
        assert!(s.accepter_cle(&code, &arrivee).await.is_err(), "plus rien en attente");
    }
}

/// La puce du PC ; aucune en profil jetable avec `GHOSTLINK_SANS_TPM=1` (e2e du cas sans puce).
fn puce_de_ce_build() -> Arc<dyn Puce> {
    if crate::profil::profil_jetable() && std::env::var_os("GHOSTLINK_SANS_TPM").is_some_and(|v| v == "1") {
        Arc::new(SansPuce)
    } else {
        Arc::new(PuceSysteme)
    }
}

/// `Securite` de bout en bout sur de vraies connexions QUIC locales : premier contact, appairage
/// par code, puis sessions concurrentes dans les deux sens avec réécriture du coffre à chaque fois.
#[cfg(test)]
mod tests_reseau {
    use super::*;
    use crate::tunnel::poignee::tests_communs::identite_de_test;
    use iroh::endpoint::presets;
    use iroh::protocol::{AcceptError, ProtocolHandler, Router};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ALPN_FICHIER: &[u8] = b"ghost-link/test-securite/1";
    const ALPN_DEMANDE: &[u8] = b"ghost-link/test-demande/1";

    #[derive(Default)]
    struct Collecteur(StdMutex<Vec<(String, serde_json::Value)>>);

    impl Signaler for Collecteur {
        fn signaler(&self, nom: &str, valeur: serde_json::Value) {
            self.0.lock().unwrap().push((nom.to_string(), valeur));
        }
    }

    impl Collecteur {
        fn noms(&self) -> Vec<String> {
            self.0.lock().unwrap().iter().map(|(n, v)| format!("{n} {v}")).collect()
        }
    }

    struct Cote {
        securite: Arc<Securite>,
        signaux: Arc<Collecteur>,
        ep: iroh::Endpoint,
        _routeur: Router,
        dossier: PathBuf,
        demandes: Arc<StdMutex<Vec<Issue>>>,
    }

    impl Cote {
        fn id(&self) -> [u8; 32] {
            *self.ep.id().as_bytes()
        }

        async fn statut(&self, pair: [u8; 32]) -> String {
            self.securite.statuts(&[code_de(&pair)]).await[0]["statut"].as_str().unwrap().to_string()
        }
    }

    /// Répondeur d'une demande de session 1-à-1 : l'issue attend l'accord de l'utilisateur, comme
    /// dans `net::Ghost::accept`.
    #[derive(Clone)]
    struct Demandes {
        securite: Arc<Securite>,
        signaux: Arc<Collecteur>,
        id_local: [u8; 32],
        recues: Arc<StdMutex<Vec<Issue>>>,
    }

    impl std::fmt::Debug for Demandes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Demandes")
        }
    }

    impl ProtocolHandler for Demandes {
        async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
            if let Some((lien, issue)) = self.securite.accueillir(&*self.signaux, conn, ALPN_DEMANDE, self.id_local, false, PremierContact::ApresAccord).await {
                self.recues.lock().unwrap().push(issue);
                lien.close(0u32.into(), b"fin");
            }
            Ok(())
        }
    }

    /// Répondeur : poignée de main par `accueillir`, puis écho des flux jusqu'à la fermeture. Sur l'ALPN
    /// d'appairage : `accueillir_appairage`, comme `net::AppairageHandler`.
    #[derive(Clone)]
    struct Accueil {
        securite: Arc<Securite>,
        signaux: Arc<Collecteur>,
        id_local: [u8; 32],
        alpn: &'static [u8],
    }

    impl std::fmt::Debug for Accueil {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Accueil")
        }
    }

    impl ProtocolHandler for Accueil {
        async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
            if self.alpn == APPAIRAGE_ALPN {
                self.securite.accueillir_appairage(&*self.signaux, conn, self.id_local).await;
                return Ok(());
            }
            let Some((lien, _)) = self.securite.accueillir(&*self.signaux, conn, self.alpn, self.id_local, false, PremierContact::Retenir).await else {
                return Ok(());
            };
            while let Ok((mut s, mut r)) = lien.accept_bi().await {
                let mut v = Vec::new();
                if r.read_to_end(&mut v).await.is_ok() {
                    let _ = s.write_all(&v).await;
                    let _ = s.shutdown().await;
                }
            }
            Ok(())
        }
    }

    /// Point d'accès de test ; `adresse` : n'écouter que là.
    async fn point(adresse: Option<&str>) -> iroh::Endpoint {
        let mut ep = crate::net::regler_tls(iroh::Endpoint::builder(presets::Minimal))
            .relay_mode(iroh::RelayMode::Disabled)
            .alpns(vec![ALPN_FICHIER.to_vec(), APPAIRAGE_ALPN.to_vec(), ALPN_DEMANDE.to_vec(), GROUP_ALPN.to_vec()]);
        if let Some(adresse) = adresse {
            ep = ep.clear_ip_transports().bind_addr(adresse).unwrap();
        }
        ep.bind().await.unwrap()
    }

    async fn cote(nom: &str) -> Cote {
        cote_sur(nom, point(None).await).await
    }

    async fn cote_sur(nom: &str, ep: iroh::Endpoint) -> Cote {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let dossier = std::env::temp_dir().join(format!("gl-securite-reseau-{nom}-{}", u64::from_le_bytes(n)));
        std::fs::create_dir_all(&dossier).unwrap();
        let securite = Arc::new(Securite::avec_params(dossier.clone(), ParamsArgon::LEGER));
        let mut identite = IdentitePq::decoder_secret(&identite_de_test(nom).encoder_secret()).unwrap();
        identite.reemettre(*ep.id().as_bytes());
        let trousseau = Trousseau::nouveau(identite);
        let coffre = Coffre::creer(&dossier.join(NOM_COFFRE), b"phrase de test", ParamsArgon::LEGER, &trousseau.encoder(), &SansPuce).unwrap();
        *securite.etat.lock().await = EtatCoffre::Ouvert { coffre: Arc::new(coffre), trousseau };
        let signaux = Arc::new(Collecteur::default());
        let id_local = *ep.id().as_bytes();
        let accueil = |alpn| Accueil { securite: securite.clone(), signaux: signaux.clone(), id_local, alpn };
        let demandes = Arc::new(StdMutex::new(Vec::new()));
        let sur_demande = Demandes { securite: securite.clone(), signaux: signaux.clone(), id_local, recues: demandes.clone() };
        let routeur = Router::builder(ep.clone())
            .accept(ALPN_FICHIER, accueil(ALPN_FICHIER))
            .accept(APPAIRAGE_ALPN, accueil(APPAIRAGE_ALPN))
            .accept(GROUP_ALPN, accueil(GROUP_ALPN))
            .accept(ALPN_DEMANDE, sur_demande)
            .spawn();
        Cote { securite, signaux, ep, _routeur: routeur, dossier, demandes }
    }

    /// Un inconnu qui se présente en identifié n'entre dans le coffre qu'avec l'accord de
    /// l'utilisateur. Avant, la poignée de main suffisait : en changeant d'identifiant iroh à chaque
    /// fois (gratuit), un client modifié gonflait le coffre jusqu'à le rendre illisible, et déposait
    /// 1 Mo de clé par contact, sans que personne ait rien accepté.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn p7_un_inconnu_n_entre_dans_le_coffre_qu_avec_l_accord() {
        let (a, b) = (cote("a").await, cote("b").await);
        let fichier = b.dossier.join(NOM_COFFRE);
        let avant = std::fs::read(&fichier).unwrap();
        let demande = |attendues: usize| {
            let d = b.demandes.clone();
            async move {
                for _ in 0..200 {
                    if d.lock().unwrap().len() >= attendues {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                panic!("la demande n'est jamais arrivée");
            }
        };

        assert_eq!(session(&a, &b, ALPN_DEMANDE, None).await, Ok(Mode::Identifie));
        demande(1).await;
        assert_eq!(b.statut(a.id()).await, "inconnu", "demande pas encore acceptée");
        assert_eq!(std::fs::read(&fichier).unwrap(), avant, "coffre non réécrit");
        assert!(!b.securite.dossier_paquets().exists(), "aucune clé de pair écrite");

        // Refusée : l'issue est jetée, rien ne reste. Puis acceptée : épinglé.
        b.demandes.lock().unwrap().clear();
        assert_eq!(b.statut(a.id()).await, "inconnu");
        assert_eq!(session(&a, &b, ALPN_DEMANDE, None).await, Ok(Mode::Identifie));
        demande(1).await;
        let issue = b.demandes.lock().unwrap().remove(0);
        assert!(b.securite.retenir_accepte(&*b.signaux, a.id(), &issue).await);
        assert_eq!(b.statut(a.id()).await, "epingle");
        assert_eq!(std::fs::read_dir(b.securite.dossier_paquets()).unwrap().count(), 1);

        // Déjà connu : la session suivante n'attend plus rien, et l'accord ne retient pas deux fois.
        let coffre = std::fs::read(&fichier).unwrap();
        assert_eq!(session(&a, &b, ALPN_DEMANDE, None).await, Ok(Mode::Identifie));
        demande(1).await;
        let issue = b.demandes.lock().unwrap().remove(0);
        assert!(!issue.en_attente);
        let apres_session = std::fs::read(&fichier).unwrap();
        assert_ne!(apres_session, coffre, "pair connu : le coffre se met à jour dès la poignée de main");
        assert!(b.securite.retenir_accepte(&*b.signaux, a.id(), &issue).await);
        assert_eq!(std::fs::read(&fichier).unwrap(), apres_session, "retenu une seule fois");
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// « version-incompatible » : une fois par pair jusqu'à une liaison réussie, quel que soit le rythme des
    /// réessais (une invitation en attente est retentée toutes les 60 s), et sans prendre la fenêtre
    /// des vrais refus du tunnel de ce pair.
    #[test]
    fn t19_une_autre_version_est_signalee_une_fois_par_lancement_sans_masquer_les_refus() {
        let securite = Securite::avec_params(std::env::temp_dir().join("gl-t19-version-absent"), ParamsArgon::LEGER);
        let c = Collecteur::default();
        let pair = [7u8; 32];
        securite.signaler_refus(&c, pair, "version-incompatible", "autre version");
        // Le réessai suivant arrive après la fenêtre des refus du tunnel.
        for t in securite.signalements.lock().unwrap().values_mut() {
            *t = t.checked_sub(FENETRE_SIGNALEMENT + Duration::from_secs(1)).unwrap();
        }
        securite.signaler_refus(&c, pair, "version-incompatible", "autre version");
        let noms = c.noms();
        assert_eq!(noms.len(), 1, "{noms:?}");
        assert!(securite.doit_signaler(&pair), "un vrai refus du tunnel de ce pair doit rester dit");
    }

    /// Après une connexion réussie avec ce pair, une nouvelle différence de version est redite.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn t19_une_autre_version_est_redite_apres_une_connexion_reussie() {
        let (a, b) = (cote("a").await, cote("b").await);
        let c = Collecteur::default();
        a.securite.signaler_refus(&c, b.id(), "version-incompatible", "autre version");
        assert_eq!(session(&a, &b, ALPN_FICHIER, None).await, Ok(Mode::Identifie));
        a.securite.signaler_refus(&c, b.id(), "version-incompatible", "autre version");
        let noms = c.noms();
        assert_eq!(noms.len(), 2, "{noms:?}");
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// Refus signalés jusqu'ici chez `c` : motif et texte lu par l'utilisateur.
    fn refus_dits(c: &Cote) -> Vec<(String, String)> {
        let champ = |v: &serde_json::Value, nom: &str| v[nom].as_str().unwrap().to_string();
        c.signaux.0.lock().unwrap().iter().filter(|(n, _)| n == "ghost-tunnel-refus").map(|(_, v)| (champ(v, "motif"), champ(v, "texte"))).collect()
    }

    /// Une minute passe : le délai entre deux réessais d'une invitation de groupe en attente.
    fn une_minute_passe(s: &Securite) {
        for t in s.signalements.lock().unwrap().values_mut() {
            *t = t.checked_sub(Duration::from_secs(60)).unwrap();
        }
    }

    /// `a` compose `b`, chacun conclut (le tour se rend après le signalement), puis une minute passe.
    /// Rend si la liaison a réussi.
    async fn essai(a: &Cote, b: &Cote, alpn: &'static [u8]) -> bool {
        let reussi = session(a, b, alpn, None).await.is_ok();
        for c in [a, b] {
            let conclu = || c.securite.pupitres.lock().unwrap().is_empty();
            for _ in 0..400 {
                if conclu() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(conclu(), "poignée de main jamais conclue");
            une_minute_passe(&c.securite);
        }
        reussi
    }

    /// Un groupe compose ses membres tout seul, et une invitation en attente repart toutes les 60 s : le
    /// même refus rouvrait la bannière à chaque essai, chez celui qui est refusé et chez celui qui refuse.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn un_refus_de_groupe_est_dit_une_fois_des_deux_cotes_jusqu_a_une_liaison_reussie() {
        let (a, b) = (cote("a").await, cote("b").await);
        let _gardes = [&a, &b].map(|c| crate::dossier_de_test::DossierDeTest::garder(&c.dossier));
        let dit = |motif: &str, texte: Option<&str>| (motif.to_string(), texte.unwrap().to_string());
        let refuse = dit("appaires-seulement", expliquer_refus_du_pair("appaires-seulement"));
        let refuseur = dit("appaires-seulement", expliquer("appaires-seulement"));
        b.securite.set_appaires_seulement(true).await.unwrap();
        for _ in 0..3 {
            assert!(!essai(&a, &b, GROUP_ALPN).await);
        }
        assert_eq!(refus_dits(&a), [refuse.clone()], "celui qui est refusé");
        assert_eq!(refus_dits(&b), [refuseur.clone()], "celui qui refuse");

        // Un autre motif est une nouvelle : dit, une fois lui aussi.
        let ouvert = std::mem::replace(&mut *b.securite.etat.lock().await, EtatCoffre::Verrouille);
        for _ in 0..2 {
            assert!(!essai(&a, &b, GROUP_ALPN).await);
        }
        *b.securite.etat.lock().await = ouvert;
        let ferme = [dit("verrouille", expliquer_refus_du_pair("verrouille")), dit("verrouille", expliquer("verrouille"))];
        assert_eq!(refus_dits(&a), [refuse.clone(), ferme[0].clone()]);
        assert_eq!(refus_dits(&b), [refuseur.clone(), ferme[1].clone()]);

        // Une liaison réussie remet tout à zéro : le refus suivant se dit de nouveau.
        b.securite.set_appaires_seulement(false).await.unwrap();
        assert!(essai(&a, &b, GROUP_ALPN).await);
        b.securite.set_appaires_seulement(true).await.unwrap();
        for _ in 0..2 {
            assert!(!essai(&a, &b, GROUP_ALPN).await);
        }
        assert_eq!(refus_dits(&a), [refuse.clone(), ferme[0].clone(), refuse.clone()]);
        assert_eq!(refus_dits(&b), [refuseur.clone(), ferme[1].clone(), refuseur.clone()]);

        // Une session est un geste de l'utilisateur : chaque essai répond, des deux côtés.
        for _ in 0..2 {
            assert!(!essai(&a, &b, ALPN_FICHIER).await);
        }
        assert_eq!(refus_dits(&a)[3..], [refuse.clone(), refuse]);
        assert_eq!(refus_dits(&b)[3..], [refuseur.clone(), refuseur]);
    }

    /// Fin d'une poignée de main manquée avec `pair` : est-elle dite ? Puis une minute passe, sauf `sitot`.
    async fn manquee(s: &Securite, alpn: &[u8], pair: u8, e: ErreurPoignee, sitot: bool) -> bool {
        let c = Collecteur::default();
        assert!(s.conclure(&c, [pair; 32], alpn, Err(e), PremierContact::Retenir).await.is_err());
        if !sitot {
            une_minute_passe(s);
        }
        !c.noms().is_empty()
    }

    /// Un refus de groupe ne compte comme dit que s'il l'a été : retenu par la fenêtre d'un refus de session, il
    /// se dit à l'essai suivant. Et une page rechargée, sans notice ni Journal, a droit au sien.
    #[tokio::test]
    async fn le_premier_refus_de_groupe_reste_toujours_visible() {
        let s = Securite::avec_params(std::env::temp_dir().join("gl-refus-visible-absent"), ParamsArgon::LEGER);
        let recu = || ErreurPoignee::RefusDuPair("appaires-seulement".into());
        assert!(manquee(&s, ALPN_FICHIER, 7, recu(), true).await);
        assert!(!manquee(&s, GROUP_ALPN, 7, recu(), false).await, "la session vient de le dire");
        assert!(manquee(&s, GROUP_ALPN, 7, recu(), false).await, "le groupe ne l'avait pas encore dit");
        assert!(!manquee(&s, GROUP_ALPN, 7, recu(), false).await);

        // Même motif, mais c'est nous qui refusons : une autre nouvelle, un autre texte.
        assert!(manquee(&s, GROUP_ALPN, 7, ErreurPoignee::Refuse("appaires-seulement"), false).await);
        assert!(manquee(&s, GROUP_ALPN, 8, recu(), false).await, "un autre pair a le sien");

        s.page_neuve();
        assert!(manquee(&s, GROUP_ALPN, 7, recu(), true).await);
        s.page_neuve();
        assert!(manquee(&s, GROUP_ALPN, 7, recu(), true).await, "la fenêtre d'avant ne retient pas une page neuve");
    }

    /// Un réseau qui coupe donne un texte différent à chaque fois : un seul motif. Un pair qui invente les siens
    /// ne fait pas grossir la table sans fin, et passé la limite la fenêtre joue seule : jamais de silence.
    #[tokio::test]
    async fn des_motifs_variables_ne_rouvrent_pas_la_banniere_et_restent_bornes() {
        let s = Securite::avec_params(std::env::temp_dir().join("gl-motifs-variables-absent"), ParamsArgon::LEGER);
        let coupure = |t: &str| ErreurPoignee::Io(std::io::Error::other(t.to_string()));
        assert!(manquee(&s, GROUP_ALPN, 7, coupure("timed out"), false).await);
        assert!(!manquee(&s, GROUP_ALPN, 7, coupure("reset by peer"), false).await);

        for i in 0..2 * MAX_MOTIFS_DITS {
            assert!(manquee(&s, GROUP_ALPN, 8, ErreurPoignee::RefusDuPair(format!("invente-{i}")), false).await, "{i}");
        }
        assert_eq!(s.deja_dits.lock().unwrap()[&[8; 32]].motifs.len(), MAX_MOTIFS_DITS);
        assert!(manquee(&s, GROUP_ALPN, 9, ErreurPoignee::Delai, false).await, "un autre pair n'y perd rien");
        assert!(!manquee(&s, GROUP_ALPN, 9, ErreurPoignee::Delai, false).await);
    }

    /// `c` a recréé son coffre : même identifiant iroh, une autre identité, plus rien de retenu.
    async fn recreer_son_coffre(c: &Cote, identite: &str) {
        let mut neuve = IdentitePq::decoder_secret(&identite_de_test(identite).encoder_secret()).unwrap();
        neuve.reemettre(c.id());
        let mut g = c.securite.etat.lock().await;
        let EtatCoffre::Ouvert { trousseau, .. } = &mut *g else { panic!("coffre fermé") };
        *trousseau = Trousseau::nouveau(neuve);
    }

    /// La clé d'un membre a changé : l'alerte reste affichée jusqu'à la réponse, et un groupe la rouvrait une
    /// minute après chaque « Refuser ». Il ne le fait plus, sauf pour une autre clé ; une session la rouvre
    /// toujours.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn un_groupe_ne_redemande_pas_une_cle_changee_deja_refusee() {
        let (a, b) = (cote("a").await, cote("b").await);
        let _gardes = [&a, &b].map(|c| crate::dossier_de_test::DossierDeTest::garder(&c.dossier));
        let alertes = || {
            let m = b.signaux.0.lock().unwrap();
            m.iter().filter(|(n, _)| n == "ghost-cle-changee").map(|(_, v)| v["nouvelle"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        assert!(essai(&a, &b, GROUP_ALPN).await, "premier contact : la clé est retenue");
        recreer_son_coffre(&a, "c").await;
        let c = a.securite.mon_empreinte().await.unwrap();
        for _ in 0..3 {
            assert!(!essai(&a, &b, GROUP_ALPN).await);
            assert_eq!(b.statut(a.id()).await, "cle-changee", "la liste d'amis le montre toujours");
            b.securite.oublier_cle_changee(&code_de(&a.id())); // « Refuser »
        }
        assert_eq!(alertes(), [c.clone()], "celui qui refuse");
        assert_eq!(refus_dits(&a).len(), 1, "celui qui est refusé : {:?}", refus_dits(&a));

        assert!(!essai(&a, &b, ALPN_FICHIER).await);
        assert_eq!(alertes(), [c.clone(), c.clone()], "une session est un geste de l'utilisateur");
        recreer_son_coffre(&a, "autre_b").await;
        let autre = a.securite.mon_empreinte().await.unwrap();
        assert!(!essai(&a, &b, GROUP_ALPN).await);
        assert_eq!(alertes()[2..], [autre.clone()], "une autre clé est une nouvelle");

        // Une liaison réussie remet à zéro.
        recreer_son_coffre(&a, "a").await;
        assert!(essai(&a, &b, GROUP_ALPN).await);
        recreer_son_coffre(&a, "autre_b").await;
        assert!(!essai(&a, &b, GROUP_ALPN).await);
        assert_eq!(alertes()[3..], [autre]);
    }

    /// Une session de `de` vers `vers` ; vérifie que le tunnel transporte un écho intact. Sans écho, c'est le
    /// répondeur qui ferme, une fois conclu : fermer d'ici pourrait jeter notre dernier message. `code` : un
    /// appairage.
    async fn session(de: &Cote, vers: &Cote, alpn: &'static [u8], code: Option<&Secret<32>>) -> Result<Mode, String> {
        let tour = de.securite.tour_sortant(vers.id(), de.id(), false).await.map_err(|e| expliquer_erreur(&e))?;
        let conn = de.ep.connect(vers.ep.addr(), alpn).await.map_err(|e| format!("connexion : {e}"))?;
        if let Some(code) = code {
            return de.securite.composer_appairage(&*de.signaux, tour, conn, de.id(), code).await.map(|_| Mode::Appairage);
        }
        let (lien, issue) = de.securite.composer(&*de.signaux, tour, conn, alpn, de.id(), false, None).await.map_err(|e| expliquer_erreur(&e))?;
        if alpn == ALPN_FICHIER || alpn == GROUP_ALPN {
            let (mut s, mut r) = lien.open_bi().await.map_err(|e| e.to_string())?;
            let message: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
            s.write_all(&message).await.map_err(|e| e.to_string())?;
            s.shutdown().await.map_err(|e| e.to_string())?;
            let mut v = Vec::new();
            r.read_to_end(&mut v).await.map_err(|e| e.to_string())?;
            if v != message {
                return Err("écho altéré".into());
            }
        } else {
            for _ in 0..400 {
                if lien.close_reason().is_some() {
                    return Ok(issue.mode);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            return Err("le répondeur n'a jamais fermé".into());
        }
        lien.close(0u32.into(), b"fin");
        Ok(issue.mode)
    }

    /// Quatre identités iroh, gratuites, suffisaient à tenir les seize poignées de main entrantes, trente secondes à la
    /// fois : un ami déjà épinglé lisait « trop de demandes ». Les inconnus ont leurs propres places.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn des_inconnus_muets_ne_prennent_pas_la_place_d_un_ami() {
        let (ami, b) = (cote("a").await, cote("b").await);
        assert_eq!(session(&ami, &b, ALPN_FICHIER, None).await, Ok(Mode::Identifie));
        let mut muettes = Vec::new();
        for _ in 0..POIGNEES_SIMULTANEES / MAX_TOURS_PAR_PAIR {
            let inconnu = point(None).await;
            for _ in 0..MAX_TOURS_PAR_PAIR {
                muettes.push((inconnu.clone(), inconnu.connect(b.ep.addr(), ALPN_DEMANDE).await.unwrap()));
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await; // chacune a pris sa place, ou s'est vu répondre « busy »
        assert_eq!(session(&ami, &b, ALPN_DEMANDE, None).await, Ok(Mode::Identifie));
        assert!(muettes.iter().any(|(_, c)| c.close_reason().is_none()), "aucune connexion muette n'était en attente : l'essai ne prouve rien");
        for c in [&ami, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// L'appairage n'a ni bannière ni filtre d'amis devant lui : sans code affiché pour ce pair, il n'y prend aucune place
    /// et ne fait rien afficher. Une connexion muette y tenait la sienne trente secondes, à qui voulait, « amis uniquement »
    /// allumé ou non.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sans_code_affiche_l_appairage_ne_prend_aucune_place() {
        let (a, b) = (cote("a").await, cote("b").await);
        let muette = a.ep.connect(b.ep.addr(), APPAIRAGE_ALPN).await.unwrap();
        let fin = tokio::time::timeout(Duration::from_secs(5), muette.closed()).await.expect("une connexion muette a gardé sa place");
        assert_eq!(motif_du_pair(&fin).as_deref(), Some("appairage-non-attendu"));
        // Celui qui saisit un code que personne n'a affiché lit pourquoi ; en face, rien ne s'affiche.
        let code = lire_code(&a.securite.afficher_code(&code_de(&b.id())).await.unwrap()).unwrap();
        assert_eq!(session(&a, &b, APPAIRAGE_ALPN, Some(&code)).await, Err(expliquer("appairage-non-attendu").unwrap().to_string()));
        assert!(b.signaux.noms().is_empty(), "{:?}", b.signaux.noms());
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// L'ALPN d'appairage ne sert qu'à l'appairage. Elle retient dès la poignée de main : même un code affiché, tout
    /// autre mode y est refusé, avant l'échange des paquets.
    /// Avant, un SALUT identifié y déposait une épingle et 1 Mo de clé sans qu'aucun code soit
    /// affiché ; en changeant d'identifiant à chaque fois, un inconnu remplissait le trousseau.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l_alpn_d_appairage_refuse_tout_autre_mode_sans_rien_retenir() {
        let (a, b) = (cote("a").await, cote("b").await);
        let fichier = b.dossier.join(NOM_COFFRE);
        let avant = std::fs::read(&fichier).unwrap();
        let refus = expliquer("mode").unwrap().to_string();
        let affiche = b.securite.afficher_code(&code_de(&a.id())).await.unwrap(); // sans lui, rien n'entre du tout

        let identifie = session(&a, &b, APPAIRAGE_ALPN, None).await;
        // Le répondeur a conclu quand il a signalé son refus, ou (à tort) épinglé.
        for _ in 0..200 {
            if b.statut(a.id()).await != "inconnu" || !b.signaux.noms().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(b.statut(a.id()).await, "inconnu", "aucune épingle sans code affiché");
        assert!(!b.securite.dossier_paquets().exists(), "aucune clé de pair écrite");
        assert_eq!(std::fs::read(&fichier).unwrap(), avant, "coffre non réécrit");
        assert_eq!(identifie, Err(refus.clone()));

        let conn = a.ep.connect(b.ep.addr(), APPAIRAGE_ALPN).await.unwrap();
        let anonyme = a.securite.composer(&*a.signaux, None, conn, APPAIRAGE_ALPN, a.id(), true, None).await;
        assert_eq!(anonyme.map(|(_, i)| i.mode).map_err(|e| expliquer_erreur(&e)), Err(refus));

        // L'appairage, lui, passe toujours.
        assert_eq!(session(&a, &b, APPAIRAGE_ALPN, Some(&lire_code(&affiche).unwrap())).await, Ok(Mode::Appairage));
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// `de` compose le code du moment de `vers` depuis sa propre identité éphémère, comme
    /// `net::connect` vers un inconnu. Rend ce que lit le composeur, et si `vers` montrerait sa bannière.
    async fn vers_le_code_du_moment(de: &Cote, vers: &Cote) -> (Result<Mode, String>, bool) {
        let point = || async {
            crate::net::regler_tls(iroh::Endpoint::builder(presets::Minimal))
                .relay_mode(iroh::RelayMode::Disabled)
                .alpns(vec![ALPN_DEMANDE.to_vec()])
                .bind()
                .await
                .unwrap()
        };
        let (ep_de, ep_vers) = (point().await, point().await);
        let composer = async {
            let conn = ep_de.connect(ep_vers.addr(), ALPN_DEMANDE).await.unwrap();
            de.securite.composer(&*de.signaux, None, conn, ALPN_DEMANDE, *ep_de.id().as_bytes(), true, None).await
        };
        let accueillir = async {
            let conn = ep_vers.accept().await.unwrap().await.unwrap();
            vers.securite.accueillir(&*vers.signaux, conn, ALPN_DEMANDE, *ep_vers.id().as_bytes(), true, PremierContact::ApresAccord).await
        };
        let (compose, accueilli) = tokio::join!(composer, accueillir);
        let r = (compose.as_ref().map(|(_, i)| i.mode).map_err(expliquer_erreur), accueilli.is_some());
        ep_de.close().await;
        ep_vers.close().await;
        r
    }

    /// « Appairés seulement » vaut sur les deux points d'accès : avant, un inconnu refusé sur le code
    /// permanent arrivait à la bannière en composant le code du moment. L'appairage passe toujours :
    /// c'est lui qui fait entrer un ami dans la liste.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn appaires_seulement_vaut_aussi_sur_le_code_du_moment() {
        let (a, b) = (cote("a").await, cote("b").await);
        assert_eq!(vers_le_code_du_moment(&a, &b).await, (Ok(Mode::Anonyme), true), "sans l'option, un inconnu arrive à la bannière");

        b.securite.set_appaires_seulement(true).await.unwrap();
        let (lu, banniere) = vers_le_code_du_moment(&a, &b).await;
        assert!(!banniere, "un inconnu ne doit pas arriver à la bannière");
        let lu = lu.expect_err("session anonyme acceptée malgré « appairés seulement »");
        assert!(lu.contains("ce pair n'accepte que ses amis appairés"), "{lu}");
        // Celui qui refuse l'apprend du bon côté : c'est SON réglage.
        let chez_b = b.signaux.noms();
        assert!(chez_b.iter().any(|n| n.contains("appaires-seulement") && n.contains("tu n'acceptes que")), "{chez_b:?}");
        // Appeler soi-même reste un geste volontaire : `b` compose toujours qui il veut.
        assert_eq!(vers_le_code_du_moment(&b, &a).await, (Ok(Mode::Anonyme), true));

        let affiche = b.securite.afficher_code(&code_de(&a.id())).await.unwrap();
        assert_eq!(session(&a, &b, APPAIRAGE_ALPN, Some(&lire_code(&affiche).unwrap())).await, Ok(Mode::Appairage));
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// Il n'écarte que les pairs non appairés, une fois allumé. Un pair écarté n'est pas inscrit, et le
    /// réglage ne change pas tant qu'une inscription se fait.
    #[tokio::test]
    async fn appaires_seulement_n_ecarte_que_les_pairs_non_appaires() {
        let a = cote("a").await;
        let (s, paquets) = (&a.securite, a.securite.dossier_paquets());
        let (inconnu, epingle, appaire) = ([1; 32], [2; 32], [3; 32]);
        s.epingler_de_test(epingle, &identite_de_test("b"), &paquets).await;
        s.appairer_de_test(appaire, &identite_de_test("c"), &paquets).await;
        for pair in [inconnu, epingle, appaire] {
            assert!(!s.ecarte(&pair).await, "écarté réglage éteint");
        }
        s.set_appaires_seulement(true).await.unwrap();
        for (pair, attendu) in [(inconnu, true), (epingle, true), (appaire, false)] {
            assert_eq!(s.ecarte(&pair).await, attendu, "pair {}", pair[0]);
            assert_eq!(s.inscrire(&pair, || ()).await.is_none(), attendu, "pair {}", pair[0]);
        }
        assert_eq!(s.inscrire(&appaire, || s.etat.try_lock().is_err()).await, Some(true), "le réglage peut changer pendant l'inscription");
        let _ = std::fs::remove_dir_all(&a.dossier);
    }

    /// Le fichier du coffre de `c` devient un dossier non vide (toute réécriture échoue), ou redevient
    /// lui-même.
    fn bloquer_le_coffre(c: &Cote, bloque: bool) {
        let (fichier, vrai) = (c.dossier.join(NOM_COFFRE), c.dossier.join("coffre.vrai"));
        if bloque {
            std::fs::rename(&fichier, &vrai).unwrap();
            std::fs::create_dir_all(fichier.join("occupe")).unwrap();
        } else {
            std::fs::remove_dir_all(&fichier).unwrap();
            std::fs::rename(&vrai, &fichier).unwrap();
        }
    }

    /// `de` saisit le code affiché par `vers`, comme `net::appairer`. Rend ce que son utilisateur lit.
    async fn appairer(de: &Cote, vers: &Cote, affiche: &str) -> Result<String, String> {
        saisir(de, vers.ep.addr(), &lire_code(affiche)?).await
    }

    async fn saisir(de: &Cote, vers: iroh::EndpointAddr, secret: &Secret<32>) -> Result<String, String> {
        let tour = de.securite.tour_sortant(*vers.id.as_bytes(), de.id(), false).await.map_err(|e| expliquer_erreur(&e))?;
        let conn = de.ep.connect(vers, APPAIRAGE_ALPN).await.map_err(|e| format!("connexion : {e}"))?;
        de.securite.composer_appairage(&*de.signaux, tour, conn, de.id(), secret).await
    }

    /// Combien de fois `c` a annoncé un appairage réussi.
    fn succes(c: &Cote) -> usize {
        c.signaux.noms().iter().filter(|n| n.starts_with("ghost-appairage")).count()
    }

    /// Attend que `c` ait dit que son coffre n'a pas pu retenir le pair (le répondeur conclut après l'initiateur).
    async fn coffre_signale(c: &Cote) {
        for _ in 0..200 {
            if c.signaux.noms().iter().any(|n| n.starts_with("ghost-tunnel-refus") && n.contains("\"motif\":\"coffre\"")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("échec du coffre jamais signalé : {:?}", c.signaux.noms());
    }

    /// Celui qui saisit le code n'a rien pu retenir : c'est un échec, avec sa cause. Avant, l'écran
    /// annonçait un appairage réussi, que la session suivante démentait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn un_appairage_non_retenu_chez_celui_qui_saisit_est_un_echec() {
        let (a, b) = (cote("a").await, cote("b").await);
        let affiche = b.securite.afficher_code(&code_de(&a.id())).await.unwrap();
        bloquer_le_coffre(&a, true);
        let e = appairer(&a, &b, &affiche).await.expect_err("annoncé réussi alors que rien n'est retenu");
        assert!(e.contains("écriture du coffre impossible"), "{e}");
        coffre_signale(&a).await;
        assert_eq!((succes(&a), a.statut(b.id()).await), (0, "inconnu".to_string()));
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// Celui qui affiche le code n'a rien pu retenir : aucun succès annoncé, d'aucun côté, et son code reste
    /// valable, pour recommencer. Avant, il fermait comme après une réussite, et celui qui saisit lisait un
    /// appairage réussi que la session suivante démentait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn un_appairage_non_retenu_chez_celui_qui_affiche_garde_son_code() {
        let (a, b) = (cote("a").await, cote("b").await);
        let affiche = b.securite.afficher_code(&code_de(&a.id())).await.unwrap();
        bloquer_le_coffre(&b, true);
        let lu = appairer(&a, &b, &affiche).await.expect_err("annoncé réussi alors que l'autre côté n'a rien retenu");
        assert!(lu.contains("ton ami ne l'a pas confirmé") && lu.contains("rien pu retenir chez lui") && lu.contains("recommencez"), "{lu}");
        assert_eq!(succes(&a), 0, "succès annoncé d'un seul côté");
        coffre_signale(&b).await;
        assert_eq!((succes(&b), b.statut(a.id()).await), (0, "inconnu".to_string()));
        assert!(b.securite.appairages.secret_pour(&a.id()).is_some(), "code consommé pour rien");

        bloquer_le_coffre(&b, false);
        appairer(&a, &b, &affiche).await.expect("le même code, une fois le coffre réparé");
        for _ in 0..200 {
            if succes(&b) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!((succes(&b), b.statut(a.id()).await), (1, "appaire".to_string()));
        assert!(b.securite.appairages.secret_pour(&a.id()).is_none(), "un code ne sert qu'une fois");
        assert_eq!(session(&a, &b, ALPN_FICHIER, None).await, Ok(Mode::Identifie), "même secret des deux côtés");
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// Relais UDP vers `vers`, sur une adresse IPv4 : la seule façon de joindre un point d'accès qui
    /// n'écoute qu'en IPv6. Tant que `perdre` est vrai, aucun gros paquet de l'aller ne passe.
    struct Relais {
        adresse: std::net::SocketAddr,
        perdre: Arc<AtomicBool>,
        perdus: Arc<std::sync::atomic::AtomicUsize>,
    }

    async fn relayer(vers: std::net::SocketAddr) -> Relais {
        let ecoute = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sortie = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let relais = Relais { adresse: ecoute.local_addr().unwrap(), perdre: Arc::default(), perdus: Arc::default() };
        let (perdre, perdus) = (relais.perdre.clone(), relais.perdus.clone());
        tokio::spawn(async move {
            let (mut aller, mut retour) = (vec![0u8; 65_536], vec![0u8; 65_536]);
            let mut compose = None;
            loop {
                tokio::select! {
                    lu = ecoute.recv_from(&mut aller) => {
                        let Ok((n, de)) = lu else { continue };
                        compose = Some(de);
                        if n >= 1000 && perdre.load(Ordering::SeqCst) {
                            perdus.fetch_add(1, Ordering::SeqCst);
                        } else {
                            let _ = sortie.send_to(&aller[..n], vers).await;
                        }
                    }
                    lu = sortie.recv_from(&mut retour) => {
                        if let (Ok((n, _)), Some(de)) = (lu, compose) {
                            let _ = ecoute.send_to(&retour[..n], de).await;
                        }
                    }
                }
            }
        });
        relais
    }

    /// Sens écriture qui lève `parti` quand M2 (trame de type 4) commence à partir : la poignée de main
    /// n'attend plus alors que le dernier message de celui qui compose.
    struct Guet<W> {
        dans: W,
        parti: Arc<AtomicBool>,
    }

    impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Guet<W> {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            if b.len() == 5 && b[0] == 4 {
                self.parti.store(true, Ordering::SeqCst);
            }
            std::pin::Pin::new(&mut self.dans).poll_write(cx, b)
        }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.dans).poll_flush(cx)
        }
        fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.dans).poll_shutdown(cx)
        }
    }

    /// Celui qui affiche `secret`, joué à la main sur `ep`. Conclut, puis ferme avec `motif` (`None` : se
    /// tait jusqu'à la fermeture du pair). `m2_parti` : voir `Guet`.
    async fn afficher_a_la_main(ep: &iroh::Endpoint, secret: &Secret<32>, m2_parti: Arc<AtomicBool>, motif: Option<&[u8]>) -> Result<Mode, String> {
        let (id_local, connu) = (*ep.id().as_bytes(), Connaissance::default());
        // Avant d'accepter : la première fabrication d'une identité prend des secondes, des dizaines sur une
        // machine chargée, et celui qui saisit abandonne la poignée de main au bout de 30 s.
        let moi = crate::tunnel::lien::pour("b", id_local);
        let entrante = tokio::time::timeout(Duration::from_secs(60), ep.accept()).await.expect("personne n'a composé");
        let conn = entrante.unwrap().await.unwrap();
        let mut exporteur = Secret::<{ poignee::TAILLE_EXPORTEUR }>::zero();
        conn.export_keying_material(exporteur.octets_mut(), poignee::LABEL_EXPORTEUR, APPAIRAGE_ALPN).unwrap();
        let (w, mut r) = conn.accept_bi().await.unwrap();
        let mut w = Guet { dans: w, parti: m2_parti };
        let ctx = poignee::Contexte {
            role: Role::Repondeur,
            alpn: APPAIRAGE_ALPN,
            id_local,
            id_distant: *conn.remote_id().as_bytes(),
            exporteur: &exporteur,
            ephemere: false,
            identite: Some(&moi),
            connu: &connu,
            politique: Politique::default(),
            appairage: Some(secret),
        };
        let issue = poignee::negocier(&mut w, &mut r, &ctx, Duration::from_secs(60)).await.map_err(|e| format!("{e:?}"))?;
        match motif {
            Some(m) => conn.close(0u32.into(), m),
            None => drop(conn.closed().await),
        }
        Ok(issue.mode)
    }

    /// Le dernier message d'un appairage vient de celui qui saisit le code. Perdu en route, QUIC le renvoie,
    /// tant que la connexion vit : fermer aussitôt le jetait. L'un lisait alors « appairés », l'autre
    /// « connexion interrompue », et leurs sessions suivantes se refusaient.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn le_dernier_message_perdu_en_route_n_appaire_pas_d_un_seul_cote() {
        // IPv4 seulement d'un côté, IPv6 de l'autre : tout passe par le relais.
        let a = cote_sur("a", point(Some("127.0.0.1:0")).await).await;
        let ep_b = point(Some("[::1]:0")).await;
        let relais = relayer(ep_b.bound_sockets()[0]).await;
        let vers_b = iroh::EndpointAddr::new(ep_b.id()).with_ip_addr(relais.adresse);
        let secret = Secret::<32>::aleatoire();
        let rendu = AtomicBool::new(false);
        let saisie = async {
            let lu = saisir(&a, vers_b, &secret).await;
            rendu.store(true, Ordering::SeqCst);
            lu
        };
        let retablir = async {
            // `a` a conclu, le réseau est encore coupé : s'il fermait maintenant, tout serait perdu.
            while a.statut(*ep_b.id().as_bytes()).await != "appaire" && !rendu.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            relais.perdre.store(false, Ordering::SeqCst);
        };
        let (affiche, saisi, ()) = tokio::join!(afficher_a_la_main(&ep_b, &secret, relais.perdre.clone(), Some(b"appaire")), saisie, retablir);
        assert!(relais.perdus.load(Ordering::SeqCst) > 0, "rien n'a été perdu, l'essai ne prouve rien : {affiche:?}, {saisi:?}");
        assert_eq!((affiche, saisi.map(|_| ())), (Ok(Mode::Appairage), Ok(())), "appairés d'un seul côté");
        assert_eq!(succes(&a), 1);
        let _ = std::fs::remove_dir_all(&a.dossier);
    }

    /// Celui qui affiche le code reçoit le dernier message : lui seul sait quand fermer ne coupe plus rien.
    /// Il ferme donc sans attendre l'autre, et pas avant d'avoir retenu l'appairage.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn celui_qui_affiche_le_code_ferme_une_fois_l_appairage_retenu() {
        let (a, b) = (cote("a").await, cote("b").await);
        let secret = lire_code(&b.securite.afficher_code(&code_de(&a.id())).await.unwrap()).unwrap();
        let tour = a.securite.tour_sortant(b.id(), a.id(), false).await.unwrap();
        let conn = a.ep.connect(b.ep.addr(), APPAIRAGE_ALPN).await.unwrap();
        // `a` compose, et ne ferme pas.
        let (lien, _) = a.securite.composer(&*a.signaux, tour, conn, APPAIRAGE_ALPN, a.id(), false, Some(&secret)).await.map_err(|e| expliquer_erreur(&e)).unwrap();
        for _ in 0..200 {
            let ferme = lien.close_reason();
            if succes(&b) > 0 {
                break;
            }
            assert!(ferme.is_none(), "fermé avant d'avoir conclu : {ferme:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!((succes(&b), b.statut(a.id()).await), (1, "appaire".to_string()));
        for _ in 0..100 {
            if lien.close_reason().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let fin = lien.close_reason().expect("`b` a conclu, et laisse la connexion ouverte");
        assert!(matches!(&fin, iroh::endpoint::ConnectionError::ApplicationClosed(c) if &c.reason[..] == b"appaire"), "{fin:?}");
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }

    /// Celui qui saisit a retenu l'appairage, mais l'autre côté n'a pas dit l'avoir reçu (connexion
    /// perdue, refus tardif, silence) : aucun succès annoncé, même un instant, et il apprend quoi vérifier.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn un_appairage_que_l_autre_cote_ne_confirme_pas_est_dit() {
        for (motif, attendu) in [
            (Some(&b""[..]), "connexion perdue avant sa réponse"),
            (Some(&b"tunnel:delai"[..]), "n'a pas abouti à temps"),
            (None, "connexion perdue avant sa réponse"),
        ] {
            let a = cote("a").await;
            let ep_b = point(None).await;
            let secret = Secret::<32>::aleatoire();
            let (affiche, saisi) = tokio::join!(afficher_a_la_main(&ep_b, &secret, Arc::default(), motif), saisir(&a, ep_b.addr(), &secret));
            assert_eq!(affiche, Ok(Mode::Appairage));
            let lu = saisi.expect_err("annoncé réussi sans réponse de l'autre côté");
            assert!(lu.contains("enregistré chez toi") && lu.contains(attendu) && lu.contains("recommencez"), "{lu}");
            assert_eq!(succes(&a), 0, "succès annoncé sans attendre l'autre côté");
            assert_eq!(a.statut(*ep_b.id().as_bytes()).await, "appaire");
            let _ = std::fs::remove_dir_all(&a.dossier);
        }
    }

    /// Époques des secrets d'appairage que `de` garde pour `pair`, relues depuis le coffre.
    async fn psk_relus(de: &Cote, pair: [u8; 32]) -> Vec<(u64, [u8; 16])> {
        let (contenu, dossier) = {
            let g = de.securite.etat.lock().await;
            let EtatCoffre::Ouvert { coffre, .. } = &*g else { panic!("coffre fermé") };
            let _ = coffre;
            (Coffre::ouvrir(&de.dossier.join(NOM_COFFRE), b"phrase de test", &SansPuce).unwrap().contenu, de.securite.dossier_paquets())
        };
        let t = Trousseau::decoder(&contenu).expect("coffre relisible");
        let (_, _, connu) = t.instantane(&pair).charger(&pair, &dossier);
        connu.psk.iter().map(|p| (p.epoque, poignee::id_psk(&p.secret))).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn p5_securite_premier_contact_appairage_puis_sessions_concurrentes() {
        let (a, b) = (cote("a").await, cote("b").await);
        let code_a = iroh::EndpointId::from_bytes(&a.id()).unwrap().to_string();

        // Premier contact : identifié, chacun épingle l'autre.
        assert_eq!(session(&a, &b, ALPN_FICHIER, None).await, Ok(Mode::Identifie));
        let statut = |c: &Cote, pair: [u8; 32]| {
            let s = c.securite.clone();
            async move { s.statuts(&[iroh::EndpointId::from_bytes(&pair).unwrap().to_string()]).await[0]["statut"].as_str().unwrap().to_string() }
        };
        assert_eq!(statut(&a, b.id()).await, "epingle");

        // Appairage : B affiche un code pour A, A en saisit d'abord un autre, bien formé (une faute de
        // frappe s'arrête à la lecture du code) : refusé, et dit des deux côtés.
        b.securite.afficher_code(&code_a).await.unwrap();
        let faux = lire_code(&appairage::encoder(&Secret::aleatoire())).expect("code bien formé");
        assert_eq!(session(&a, &b, APPAIRAGE_ALPN, Some(&faux)).await, Err(expliquer("code-incorrect").unwrap().to_string()), "un autre code ne doit pas appairer");
        for c in [&a, &b] {
            for _ in 0..100 {
                if c.signaux.noms().iter().any(|n| n.contains("code-incorrect")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let noms = std::mem::take(&mut *c.signaux.0.lock().unwrap());
            assert!(matches!(&noms[..], [(n, v)] if n == "ghost-tunnel-refus" && v["motif"] == "code-incorrect"), "{noms:?}");
            // Un refus par pair et par fenêtre : la rouvrir, pour que les suivants se voient.
            c.securite.signalements.lock().unwrap().clear();
        }
        assert_eq!((statut(&a, b.id()).await, statut(&b, a.id()).await), ("epingle".to_string(), "epingle".to_string()));
        let affiche = b.securite.afficher_code(&code_a).await.unwrap();
        let secret = lire_code(&affiche).unwrap();
        assert_eq!(session(&a, &b, APPAIRAGE_ALPN, Some(&secret)).await, Ok(Mode::Appairage));
        // Le répondeur conclut à la réception de M3 : on lui laisse le temps d'enregistrer.
        for _ in 0..50 {
            if statut(&b, a.id()).await == "appaire" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!((statut(&a, b.id()).await, statut(&b, a.id()).await), ("appaire".to_string(), "appaire".to_string()));
        assert!(a.signaux.noms().iter().any(|n| n.starts_with("ghost-appairage")), "{:?}", a.signaux.noms());
        assert!(b.signaux.noms().iter().any(|n| n.starts_with("ghost-appairage")), "{:?}", b.signaux.noms());

        // Sessions concurrentes dans les deux sens : des croisements à chaque tour. Celles du plus
        // petit identifiant passent toujours ; celles du plus grand passent, ou perdent un
        // croisement (« croise ») ; aucune n'attend jusqu'au délai (pas d'interblocage).
        let (petit, grand) = if a.id() < b.id() { (&a, &b) } else { (&b, &a) };
        let croise = expliquer("croise").unwrap().to_string();
        let mut croisements = 0;
        for tour in 0..4 {
            let debut = Instant::now();
            let (r1, r2, r3, r4) = tokio::join!(
                session(petit, grand, ALPN_FICHIER, None),
                session(petit, grand, ALPN_FICHIER, None),
                session(grand, petit, ALPN_FICHIER, None),
                session(grand, petit, ALPN_FICHIER, None),
            );
            assert!(debut.elapsed() < Duration::from_secs(20), "tour {tour} : {:?} (interblocage ?)", debut.elapsed());
            assert_eq!((r1, r2), (Ok(Mode::Identifie), Ok(Mode::Identifie)), "tour {tour}");
            for r in [r3, r4] {
                match r {
                    Ok(m) => assert_eq!(m, Mode::Identifie, "tour {tour}"),
                    Err(e) if e == croise => croisements += 1,
                    Err(e) => panic!("tour {tour} : {e}"),
                }
            }
        }
        eprintln!("croisements perdus : {croisements} sur 8");
        // Laisser les répondeurs finir d'enregistrer, puis vérifier sur disque : un secret commun,
        // et une dernière session dans chaque sens.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (pa, pb) = (psk_relus(&a, b.id()).await, psk_relus(&b, a.id()).await);
        assert!(pa.iter().any(|x| pb.iter().any(|y| y.1 == x.1)), "plus de secret commun : A={pa:?} B={pb:?}");
        assert!(pa.iter().map(|p| p.0).max() > Some(4), "le secret n'a pas avancé : {pa:?}");
        assert_eq!(session(&a, &b, ALPN_FICHIER, None).await, Ok(Mode::Identifie));
        assert_eq!(session(&b, &a, ALPN_FICHIER, None).await, Ok(Mode::Identifie));
        let refus: Vec<_> = a.signaux.noms().into_iter().chain(b.signaux.noms()).filter(|n| n.starts_with("ghost-tunnel-refus")).collect();
        assert!(refus.is_empty(), "refus inattendus : {refus:?}");

        // Le tour de parole ne laisse rien derrière lui.
        assert!(a.securite.pupitres.lock().unwrap().is_empty() && b.securite.pupitres.lock().unwrap().is_empty());
        for c in [&a, &b] {
            let _ = std::fs::remove_dir_all(&c.dossier);
        }
    }
}
