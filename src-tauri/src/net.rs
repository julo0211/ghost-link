// Cœur réseau P2P de ghost link — iroh (QUIC, hole-punching + relais chiffré).
// Modèle « session » : on se connecte une fois, puis on s'envoie autant de fichiers
// qu'on veut (dans les deux sens). Avec débit, annulation et déconnexion propagée.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use iroh::{
    endpoint::{presets, Connection},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, EndpointId, SecretKey,
};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::crypto::coffre::rien_ici;
use crate::masque::format::{KIND_MASQUE, KIND_MASQUE_DEFI, KIND_MASQUE_STATUT};
use crate::masque::{self, Avis, GardeSession, IssueEnvoi, Masques, SortChat};
use crate::tunnel::etat::{expliquer_erreur, PremierContact};
use crate::tunnel::poignee::Mode;
use crate::tunnel::trousseau::Acces;
use crate::tunnel::cadence::{Trame, KIND_CELLULE};
use crate::tunnel::etat::Signaler;
use crate::tunnel::lien::{Envoi, Reception};
use crate::tunnel::{Lien, Securite, APPAIRAGE_ALPN};

/// Session 1-à-1. `/1` : tout le trafic passe par le tunnel (couches 2 et 4,
/// `docs/securite/tunnel-v1.md`) ; `/0` (sans tunnel) n'est plus servie.
pub const ALPN: &[u8] = b"ghost-link/file/1";
// Protocole léger de présence : si la connexion s'établit, le pair est en ligne.
pub const PRESENCE_ALPN: &[u8] = b"ghost-link/presence/0";
const CHUNK: usize = 256 * 1024;
// Premier octet de chaque flux bi-directionnel : type de message.
const KIND_FILE: u8 = 1;
const KIND_CHAT: u8 = 2;
const KIND_FREQ: u8 = 3; // demande d'ami
const KIND_FACCEPT: u8 = 4; // acceptation d'ami
const KIND_CALL_START: u8 = 5; // début d'appel vocal
const KIND_CALL_STOP: u8 = 6; // fin d'appel vocal
const KIND_HELLO: u8 = 7; // poignée de main applicative : l'initiateur n'est « connecté » qu'après l'ack du pair
const KIND_FDATA: u8 = 8; // flux de données d'un transfert (multi-flux parallèles)
const KIND_IMG: u8 = 9; // image inline 1-à-1 (octets)
const NSTREAMS: u64 = 4; // nombre de flux parallèles par fichier
static FILE_SEQ: AtomicU64 = AtomicU64::new(1); // identifiants de transfert
static STREAMS: AtomicU64 = AtomicU64::new(NSTREAMS); // nb de flux parallèles, réglable à chaud (1..=8)

/// Règle le nombre de flux parallèles par transfert (borné 1..=8).
pub fn set_streams(n: u64) {
    STREAMS.store(n.clamp(1, 8), Ordering::SeqCst);
}

// --- Groupes (maillage, ALPN séparé du 1-à-1) ---
/// Maillage de groupe, tunnel en mode identifié exigé ; servi sur l'identité PERMANENTE seulement.
pub const GROUP_ALPN: &[u8] = b"ghost-link/group/1";
const GKIND_CHAT: u8 = 1; // message de channel de groupe
const GKIND_INVITE: u8 = 2; // invitation à un groupe
const GKIND_CALL: u8 = 3; // signal de début d'appel de groupe
const GKIND_SIGNAL: u8 = 4; // signalisation WebRTC (vidéo) pair-à-pair
const GKIND_GFILE: u8 = 5; // fichier diffusé dans le groupe (flux de contrôle)
const GKIND_GFDATA: u8 = 6; // flux de données d'un fichier de groupe (multi-flux)
pub const GKIND_VIDEO: u8 = 7; // partage d'écran NATIF (H.264 sur flux uni, video.rs)
const GKIND_GMEMBERS: u8 = 8; // sync de roster de groupe (ajout de membres → union)
const GKIND_KICK: u8 = 9; // un vote d'exclusion (vote-kick décentralisé)
const GKIND_VOICE: u8 = 10; // beacon de présence vocale de groupe
const GKIND_GIMG: u8 = 11; // image inline de groupe (octets)
/// Taille maximale d'UNE image H.264 reçue (une keyframe 1440p à 12 Mb/s fait ~1-2 Mo) :
/// borne les allocations pilotées par le réseau (même famille de garde que GL-1).
const VIDEO_FRAME_MAX: usize = 8 * 1024 * 1024;
/// Borne dure d'allocation pour une image inline reçue (spec : inline ≤ 5 Mo côté UI).
const MAX_IMG_WIRE: usize = 8 * 1024 * 1024;
/// Demandes de connexion entrantes SIMULTANÉMENT en attente de réponse de l'utilisateur.
/// Chacune retient une connexion QUIC, une tâche et une entrée de map pendant 45 s.
/// 8 : très au-dessus de tout usage réel (l'UI n'affiche qu'une bannière à la fois), très
/// en dessous de ce qu'un attaquant faisant tourner ses identités peut empiler.
/// Compromis assumé : un attaquant peut occuper les 8 créneaux et retarder une demande
/// légitime de 45 s — bien préférable à une application figée.
const MAX_PENDING_INCOMING: usize = 8;

#[derive(Default)]
pub struct ConnState {
    generation: u64,
    conn: Option<Lien>,
    /// La session passe par l'identité ÉPHÉMÈRE (entrante sur ce code, ou composée depuis
    /// lui vers un non-ami). `rotate_eph` doit alors la fermer proprement, sinon elle meurt
    /// en silence avec l'ancien endpoint (cf. rotate_eph).
    via_eph: bool,
}
pub type Slot = Arc<Mutex<ConnState>>;

/// Une connexion de maillage, avec ce qu'il faut pour départager une numérotation croisée.
pub struct MeshEntry {
    /// Jeton unique : seule la tâche qui l'a obtenu peut retirer l'entrée en partant.
    pub token: u64,
    pub conn: Lien,
    /// Instant d'admission : seule une connexion RÉCENTE peut être en course avec une autre.
    since: std::time::Instant,
    /// true = c'est nous qui avons composé.
    outgoing: bool,
}

/// Maillage de groupe : code permanent du pair → sa connexion.
pub type Mesh = Arc<StdMutex<HashMap<String, MeshEntry>>>;
static MESH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Fenêtre dans laquelle deux connexions de SENS OPPOSÉS vers le même pair sont une
/// numérotation croisée, et non une reconnexion légitime après une coupure.
const GLARE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);

/// Admet (ou non) une connexion de maillage. Renvoie le jeton si elle devient LA connexion
/// du pair, `None` si elle doit être fermée comme doublon (celle en place est gardée).
///
/// RÉGRESSION CORRIGÉE (reproduite : experiences-audit-2026-09-22, `glare` → 27 essais sur
/// 30 où tout meurt). Deux membres qui se composent en même temps obtiennent deux connexions
/// croisées. On remplaçait inconditionnellement l'entrée par la dernière arrivée en fermant
/// l'autre : selon l'ordre, chacun gardait la connexion que l'autre venait de fermer — les
/// DEUX mouraient, en silence, et personne ne recomposait. Départage DÉTERMINISTE : on garde
/// la connexion composée par le plus petit identifiant, les deux côtés font donc le même
/// choix (`glare_fix` → 30/30). Hors fenêtre de course, ou si la connexion en place est déjà
/// morte, on remplace comme avant : c'est une reconnexion après coupure.
fn mesh_admit(mesh: &Mesh, peer: &str, conn: &Lien, outgoing: bool, me: &str) -> Option<u64> {
    let mut m = mesh.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(e) = m.get(peer) {
        let croisee = e.outgoing != outgoing
            && e.since.elapsed() < GLARE_WINDOW
            && e.conn.close_reason().is_none();
        // Minuscules des deux côtés : l'ordre doit être le même chez les deux pairs, et
        // l'ordre ASCII des majuscules hexadécimales ne suit pas celui des chiffres.
        let je_suis_le_plus_petit = me.trim().to_lowercase() < peer.trim().to_lowercase();
        if croisee && outgoing != je_suis_le_plus_petit {
            return None;
        }
    }
    let token = MESH_SEQ.fetch_add(1, Ordering::SeqCst);
    let entry = MeshEntry { token, conn: conn.clone(), since: std::time::Instant::now(), outgoing };
    if let Some(old) = m.insert(peer.to_string(), entry) {
        old.conn.close(0u32.into(), b"reconnect");
    }
    Some(token)
}

/// Pourquoi la connexion d'un pair n'entre pas au maillage.
#[derive(Debug, PartialEq, Eq)]
enum HorsMaillage {
    /// Il n'est pas, ou plus, dans les amis.
    PasAmi,
    /// Il n'est pas appairé, et l'utilisateur n'accepte que ses amis appairés (`Securite::ecarte`).
    PasAppaire,
    /// Doublon d'une numérotation croisée (`mesh_admit`).
    Doublon,
}

/// Admet au maillage la connexion d'un AMI (voir `mesh_admit` pour le jeton). L'amitié se relit ici,
/// après la poignée de main du tunnel, qui peut durer des dizaines de secondes. La liste reste
/// verrouillée jusqu'à l'inscription : un retrait passe avant (refusé ici), ou après, et
/// `couper_maillage_non_amis` trouve alors la connexion.
fn admettre_ami(settings: &Settings, mesh: &Mesh, peer: &str, conn: &Lien, outgoing: bool, me: &str) -> Result<u64, HorsMaillage> {
    let amis = settings.friends.lock().unwrap_or_else(|e| e.into_inner());
    if !amis.contains(peer) {
        return Err(HorsMaillage::PasAmi);
    }
    mesh_admit(mesh, peer, conn, outgoing, me).ok_or(HorsMaillage::Doublon)
}

/// `admettre_ami`, sauf si « N'accepter que mes amis appairés » écarte ce pair : le réglage a pu
/// s'allumer pendant la poignée de main (voir `Securite::inscrire`).
async fn admettre_membre(securite: &Securite, settings: &Settings, mesh: &Mesh, peer: &str, conn: &Lien, outgoing: bool, me: &str) -> Result<u64, HorsMaillage> {
    let admis = securite.inscrire(conn.remote_id().as_bytes(), || admettre_ami(settings, mesh, peer, conn, outgoing, me)).await;
    admis.unwrap_or(Err(HorsMaillage::PasAppaire))
}

/// Réception de la vidéo native, commune à toutes les connexions du maillage (cloner partage).
#[derive(Clone, Default)]
pub struct VideoRx {
    /// Canal binaire vers la WebView (video_receive_attach). Un seul récepteur : le dernier attach
    /// (rechargement de page) remplace le précédent.
    canal: Arc<StdMutex<Option<tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>>>>,
    /// Budget du relais de chaque pair, gardé d'une connexion à l'autre (voir `seau_du_pair`).
    seaux: Arc<StdMutex<HashMap<String, RelayBudget>>>,
    /// Pairs exclus de l'appel de groupe en cours. Rangée ici parce que la réception vidéo la lit
    /// sur chaque connexion du maillage ; main.rs la passe aussi au partage natif et s'en sert pour
    /// l'appel vocal et le son d'écran (`group_call_exclude`).
    pub exclus: Exclus,
}

/// Pairs retirés de l'appel de groupe EN COURS : leur groupe les a exclus pendant l'appel. Une seule
/// liste, consultée par la voix, le son d'écran, le partage natif et la réception vidéo : aucun de
/// ces chemins n'en garde une copie prise au départ (leçon n° 11). Leur connexion du maillage reste
/// ouverte, ils peuvent être dans un autre groupe. Clé : l'identité AUTHENTIFIÉE de la connexion
/// (`remote_id`). Vidée au début de l'appel suivant. Cloner partage.
#[derive(Clone, Default)]
pub struct Exclus(Arc<tokio::sync::watch::Sender<HashSet<EndpointId>>>);

impl Exclus {
    /// Exclut (`exclu`) ou réadmet `pair`.
    pub fn regler(&self, pair: EndpointId, exclu: bool) {
        self.0.send_if_modified(|e| if exclu { e.insert(pair) } else { e.remove(&pair) });
    }

    pub fn vider(&self) {
        self.0.send_if_modified(|e| !std::mem::take(e).is_empty());
    }

    pub fn contient(&self, pair: &EndpointId) -> bool {
        self.0.borrow().contains(pair)
    }

    /// Les connexions de `conns` dont le pair n'est pas exclu.
    pub fn filtrer(&self, conns: Vec<(String, Lien)>) -> Vec<(String, Lien)> {
        let e = self.0.borrow();
        conns.into_iter().filter(|(_, c)| !e.contains(&c.remote_id())).collect()
    }

    /// Prévient de chaque changement de la liste (partage natif : relu seulement quand elle change).
    pub fn abonner(&self) -> tokio::sync::watch::Receiver<HashSet<EndpointId>> {
        self.0.subscribe()
    }

    /// Rend la main dès que `pair` est exclu, tout de suite s'il l'est déjà.
    pub async fn attendre(&self, pair: EndpointId) {
        // L'émetteur vit dans `self` : l'attente ne peut pas échouer.
        let _ = self.0.subscribe().wait_for(|e| e.contains(&pair)).await;
    }
}

/// Le code d'un pair, tel que l'interface le donne, en identité. Erreur : ce n'est pas un code.
pub fn code_du_pair(code: &str) -> Result<EndpointId, String> {
    code.trim().parse().map_err(|_| "code de pair invalide".to_string())
}

impl VideoRx {
    /// Le seau de ce pair (`code` : son identité AUTHENTIFIÉE). Il survit à ses connexions : créé
    /// plein à chacune, il rendait `RELAY_BURST` octets à un pair qui se reconnecte en boucle
    /// (audit 2026-11). Un partage normal n'y perd rien : il consomme moins que `RELAY_RATE`.
    ///
    /// La table reste bornée aux pairs connectés et à ceux partis depuis moins de `RELAY_BURST` /
    /// `RELAY_RATE` (2,3 s) : un seau que plus aucune connexion ne tient et qui s'est rempli ne se
    /// distingue pas d'un neuf, on l'oublie.
    fn seau_du_pair(&self, code: &str, maintenant: std::time::Instant) -> RelayBudget {
        let mut seaux = self.seaux.lock().unwrap_or_else(|e| e.into_inner());
        seaux.retain(|_, s| Arc::strong_count(s) > 1 || remplir(&mut s.lock().unwrap_or_else(|e| e.into_inner()), maintenant) < RELAY_BURST);
        Arc::clone(seaux.entry(code.to_string()).or_insert_with(|| Arc::new(StdMutex::new((RELAY_BURST, maintenant)))))
    }
}

/// Codes dont une connexion de maillage est EN COURS d'établissement.
/// Évite que deux appels concurrents (invitation + open_group, ou deux groupes
/// partageant un membre au démarrage) ne composent le même pair en parallèle —
/// la 2ᵉ connexion fermait alors la 1ʳᵉ, faisant parfois perdre l'invitation.
pub type Connecting = Arc<StdMutex<HashSet<String>>>;

pub async fn current(slot: &Slot) -> Option<Lien> {
    slot.lock().await.conn.clone()
}

/// Réglages partagés, modifiables à chaud depuis l'UI.
#[derive(Clone, Default)]
pub struct Settings {
    pub download_dir: Arc<StdMutex<Option<PathBuf>>>,
    pub only_friends: Arc<AtomicBool>,
    pub friends: Arc<StdMutex<HashSet<String>>>,
    /// Offres de fichiers en attente d'autorisation : celles de la session 1-à-1…
    pub offres: Offres,
    /// … et celles des groupes, numérotées et comptées à part.
    pub offres_groupe: Offres,
    // F5 : horodatage de la derniere demande de connexion par pair (anti-spam de la banniere).
    pub rate: Arc<StdMutex<HashMap<String, std::time::Instant>>>,
    /// Fichiers EFFECTIVEMENT reçus pendant cette session (chemins canoniques, bornés) : seule
    /// autorisation de lecture de `read_image_bytes` pour l'aperçu d'une image reçue. Même
    /// motif que `DroppedPaths` (main.rs) : alimenté uniquement par le code réseau, jamais par
    /// une commande. Remplace l'ancien confinement « tout ce qui est sous le dossier de
    /// réception », contournable en deux appels : `set_download_dir("C:\\")` puis lecture.
    /// Chaque entrée : (forme canonique, forme écrite).
    pub received: Arc<StdMutex<std::collections::VecDeque<(PathBuf, PathBuf)>>>,
    /// Couche 7 : l'accès en mémoire n'est que le « fermé à tous » posé au démarrage parce qu'un
    /// coffre existait ; il redevient réel dès qu'un coffre est ouvert ou créé.
    pub acces_provisoire: Arc<AtomicBool>,
}

/// Borne du registre des fichiers reçus (les plus anciens sortent en premier).
const MAX_RECEIVED: usize = 64;

/// Offres de fichier d'UN pair qui peuvent attendre la réponse de l'utilisateur en même temps. Une
/// offre attend 120 s : sans ce plafond, un ami en empilait autant qu'il voulait (audit 2026-11).
const MAX_OFFRES_PAR_PAIR: usize = 16;

/// Temps laissé à l'utilisateur pour répondre à une offre.
const DELAI_OFFRE: std::time::Duration = std::time::Duration::from_secs(120);

/// Offres de fichier entrantes qui attendent une réponse de l'utilisateur (cloner partage).
#[derive(Clone, Default)]
pub struct Offres(Arc<StdMutex<EtatOffres>>);

#[derive(Default)]
struct EtatOffres {
    suivante: u64,
    /// La place de chaque offre, rendue par la réponse de l'utilisateur, sinon à la fin du délai, même si l'offre
    /// s'est retirée avant : proposer et retirer en boucle ne contourne pas le plafond.
    places: HashMap<u64, Place>,
    dernier_trop_plein_dit: Option<std::time::Instant>,
}

struct Place {
    pair: String,
    depuis: tokio::time::Instant,
    reponse: tokio::sync::oneshot::Sender<bool>,
}

/// UNE offre montrée à l'utilisateur. Si elle n'aboutit pas, tous les chemins de sortie l'annoncent à l'interface
/// (comme `DemandeEnAttente`) : sa bannière s'en va, et un « Accepter » n'échoue jamais sans un mot.
struct OffreEnAttente<'a> {
    s: &'a dyn Signaler,
    id: u64,
    pair: &'a str,
    nom: &'a str,
    /// Événement qui annonce la fin de l'offre.
    fin: &'static str,
    /// L'expéditeur a l'accord, ou la fin est annoncée : il n'y a plus rien à dire.
    conclue: bool,
}

impl Drop for OffreEnAttente<'_> {
    fn drop(&mut self) {
        if !self.conclue {
            self.annoncer_la_fin(false);
        }
    }
}

impl OffreEnAttente<'_> {
    /// `refusee` : par l'utilisateur. Sinon le délai est écoulé, ou l'expéditeur n'attend plus, et l'interface le dit.
    fn annoncer_la_fin(&mut self, refusee: bool) {
        self.conclue = true;
        self.s.signaler(self.fin, serde_json::json!({ "id": self.id, "name": self.nom, "from": self.pair, "refusee": refusee }));
    }

    /// Attend la réponse de l'utilisateur, 120 s au plus, et la donne à l'expéditeur (1 : il envoie, 0 : non).
    /// `parti` se termine quand l'expéditeur n'attend plus (`offre_retiree`) : l'offre se retire alors aussitôt, comme
    /// une demande de connexion (`demander_l_accord`). Vrai : acceptée, et l'accord est parti.
    async fn conclure(mut self, reponse: tokio::sync::oneshot::Receiver<bool>, parti: impl std::future::Future<Output = ()>, send: &mut (impl AsyncWriteExt + Unpin)) -> bool {
        let reponse = tokio::select! {
            biased; // la réponse d'abord : donnée au moment où l'expéditeur s'en va, elle compte
            r = tokio::time::timeout(DELAI_OFFRE, reponse) => r.ok().and_then(Result::ok),
            _ = parti => None,
        };
        if reponse == Some(true) {
            self.conclue = send.write_all(&[1u8]).await.is_ok() && send.flush().await.is_ok();
            return self.conclue;
        }
        if reponse == Some(false) {
            self.annoncer_la_fin(true);
        }
        drop(self); // fin annoncée d'abord : un pair qui retient l'écriture ne retient pas la bannière
        let _ = send.write_all(&[0u8]).await;
        let _ = send.flush().await;
        false
    }
}

impl Offres {
    /// Inscrit une offre de `pair` (son code authentifié) et rend le canal de la réponse. `None` : ce
    /// pair en a déjà trop sans réponse. Elle est à refuser, et l'utilisateur l'apprend, au même rythme
    /// que pour les images refusées. Contrôle et insertion sous le même verrou.
    fn inscrire<'a>(&self, s: &'a dyn Signaler, pair: &'a str, nom: &'a str, fin: &'static str) -> Option<(OffreEnAttente<'a>, tokio::sync::oneshot::Receiver<bool>)> {
        let mut o = self.0.lock().unwrap_or_else(|e| e.into_inner());
        o.places.retain(|_, p| p.depuis.elapsed() < DELAI_OFFRE);
        if o.places.values().filter(|p| p.pair == pair).count() >= MAX_OFFRES_PAR_PAIR {
            let dit = doit_signaler(&mut o.dernier_trop_plein_dit, std::time::Instant::now(), FENETRE_REFUS_IMAGE);
            drop(o);
            if dit {
                let motif = format!("{MAX_OFFRES_PAR_PAIR} de ses propositions sont restées sans réponse en deux minutes");
                s.signaler("ghost-offer-refused", serde_json::json!({ "from": pair, "reason": motif }));
            }
            return None;
        }
        let id = o.suivante;
        o.suivante += 1;
        let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
        o.places.insert(id, Place { pair: pair.to_string(), depuis: tokio::time::Instant::now(), reponse: tx });
        Some((OffreEnAttente { s, id, pair, nom, fin, conclue: false }, rx))
    }

    fn repondre(&self, id: u64, accepte: bool) {
        if let Some(place) = self.0.lock().unwrap_or_else(|e| e.into_inner()).places.remove(&id) {
            let _ = place.reponse.send(accepte);
        }
    }
}

impl Settings {
    /// Mémorise un fichier que NOUS venons d'écrire et de vérifier (intégrité OK), sous sa forme
    /// canonique ET sous la forme écrite : l'UI en demande l'aperçu sous la forme écrite (`dest`),
    /// qui peut différer de la canonique (DFS, casse d'un NAS) et qu'on ne résout pas avant contrôle.
    pub fn note_received(&self, p: &Path) {
        if let Ok(c) = p.canonicalize() {
            let mut r = self.received.lock().unwrap_or_else(|e| e.into_inner());
            r.retain(|x| x.0 != c);
            r.push_back((c, p.to_path_buf()));
            while r.len() > MAX_RECEIVED {
                r.pop_front();
            }
        }
    }
    /// `p` est-il un fichier reçu pendant cette session, sous sa forme canonique ou sous la forme
    /// exacte sous laquelle nous l'avons écrit ?
    ///
    /// Comparaison de TEXTE (`cle_de_chemin`), sans aucun accès disque : `chemin_autorise` (main.rs)
    /// l'appelle AVANT de résoudre quoi que ce soit.
    pub fn was_received(&self, p: &Path) -> bool {
        let cle = cle_de_chemin(&p.to_string_lossy());
        self.received
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(c, ecrit)| cle_de_chemin(&c.to_string_lossy()) == cle || cle_de_chemin(&ecrit.to_string_lossy()) == cle)
    }
    /// Dossier de réception choisi par l'utilisateur.
    fn dossier_choisi(&self) -> Option<PathBuf> {
        // Anti-poison, comme partout ailleurs dans le fichier : un `unwrap()` nu ici ferait paniquer TOUTE
        // réception ultérieure si un thread panique un jour en tenant ce verrou.
        self.download_dir.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    /// Dossier de réception courant (configuré, sinon Téléchargements, sinon temp).
    fn recv_dir(&self) -> PathBuf {
        self.dossier_choisi().unwrap_or_else(|| crate::profil::telechargements().unwrap_or_else(std::env::temp_dir))
    }
    /// Un pair entrant est-il autorisé ? (toujours oui si le filtre amis est désactivé)
    fn allows(&self, peer_id: &str) -> bool {
        if !self.only_friends.load(Ordering::SeqCst) {
            return true;
        }
        self.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(peer_id)
    }

    /// Filtre d'entrée d'une connexion, avant le tunnel. Refusée : elle est fermée, et le motif est
    /// rendu (contrat avec `tunnel::etat::expliquer`). `amis_requis` : le maillage de groupe n'admet
    /// que des amis, quel que soit le réglage.
    ///
    /// Tant que le coffre est fermé, la liste d'amis l'est avec lui : on refuse tout le monde sans
    /// savoir qui est ami. Le motif est alors « verrouille » : « pas ami » enverrait un ami mutuel
    /// chercher la cause au mauvais endroit.
    fn refuser(&self, connexion: &Connection, amis_requis: bool) -> Option<&'static str> {
        // Lu AVANT la liste : l'ouverture du coffre remplit la liste, PUIS lève ce drapeau.
        let provisoire = self.acces_provisoire.load(Ordering::SeqCst);
        let pair = connexion.remote_id().to_string();
        let admis = if amis_requis { self.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(&pair) } else { self.allows(&pair) };
        if admis {
            return None;
        }
        let (motif, raison) = if provisoire { ("verrouille", "tunnel:verrouille") } else { ("not-a-friend", "not-a-friend") };
        connexion.close(0u32.into(), raison.as_bytes());
        Some(motif)
    }
}

/// Filtre d'entrée d'une demande de session. `true` : refusée, la connexion est déjà fermée.
fn refuser_session(s: &dyn Signaler, settings: &Settings, securite: &Securite, connexion: &Connection) -> bool {
    let Some(motif) = settings.refuser(connexion, false) else {
        return false;
    };
    if motif == "verrouille" {
        // `ghost-refused` dirait « un inconnu, ou un ami qui ne t'a pas ajouté » : c'est notre coffre.
        let texte = crate::tunnel::etat::expliquer(motif).unwrap_or_default();
        securite.signaler_refus(s, *connexion.remote_id().as_bytes(), motif, texte);
    } else {
        s.signaler("ghost-refused", serde_json::json!(connexion.remote_id().to_string()));
    }
    true
}

/// Deux demandes de session d'un même pair plus rapprochées que ça : la seconde est ignorée
/// (« rate-limited »).
const ANTI_SPAM: std::time::Duration = std::time::Duration::from_secs(2);

/// Connexions entrantes en attente d'autorisation (id → pair, canal de réponse Accepter/Refuser).
#[derive(Clone, Default)]
pub struct Incoming {
    pending: Arc<StdMutex<HashMap<u64, (String, tokio::sync::oneshot::Sender<bool>)>>>,
    counter: Arc<AtomicU64>,
}

/// Place retenue par UNE demande de connexion entrante en attente de réponse. Elle est rendue à
/// la destruction de la garde, QUEL QUE SOIT le chemin de sortie : réponse, délai, ou abandon du
/// futur. Ce dernier cas est celui qu'un `remove` placé après l'attente manquait : iroh abandonne
/// les tâches d'un routeur arrêté (`rotate_eph` remplace le routeur éphémère), et chaque entrée
/// orpheline comptait pour toujours dans le plafond — huit abandons, et toute connexion entrante
/// était refusée « busy » jusqu'au redémarrage (audit 2026-11).
///
/// Sans réponse, elle l'annonce aussi à l'interface (`ghost-incoming-cancel`), par le même chemin :
/// la bannière d'une demande abandonnée restait sinon à l'écran jusqu'au clic.
struct DemandeEnAttente<'a> {
    s: &'a dyn Signaler,
    incoming: Incoming,
    id: u64,
}

impl Drop for DemandeEnAttente<'_> {
    fn drop(&mut self) {
        // Encore inscrite : personne n'a répondu (`respond_incoming` l'aurait retirée).
        let sans_reponse = self.incoming.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
        if let Some((pair, _)) = sans_reponse {
            self.s.signaler("ghost-incoming-cancel", serde_json::json!({ "id": self.id, "peer": pair }));
        }
    }
}

impl Incoming {
    /// Enregistre une demande SI le plafond n'est pas atteint. Contrôle ET insertion se font sous le
    /// même verrou : avant, deux demandes simultanées passaient toutes deux le contrôle avant que
    /// l'une n'insère. Renvoie la garde (qui libère la place) et le canal de la réponse.
    fn enregistrer<'a>(&self, s: &'a dyn Signaler, pair: &str) -> Option<(DemandeEnAttente<'a>, tokio::sync::oneshot::Receiver<bool>)> {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if p.len() >= MAX_PENDING_INCOMING {
            return None;
        }
        let id = self.counter.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
        p.insert(id, (pair.to_string(), tx));
        Some((DemandeEnAttente { s, incoming: self.clone(), id }, rx))
    }

    /// La demande de ce pair est-elle à l'écran, sans réponse encore ?
    fn demande_de(&self, pair: &str) -> bool {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).values().any(|(p, _)| p == pair)
    }
}

/// Montre la demande de connexion de `pair` et attend la réponse de l'utilisateur, 45 s au plus.
/// `parti` se termine quand le pair raccroche : sa demande se retire alors aussitôt, sinon un
/// « Accepter » tardif remplacerait la session en cours par une connexion morte.
/// `None` : trop de demandes attendent déjà (`MAX_PENDING_INCOMING`), celle-ci n'est pas montrée.
async fn demander_l_accord(s: &dyn Signaler, incoming: &Incoming, pair: &str, mode: &str, parti: impl std::future::Future<Output = ()>) -> Option<bool> {
    let (demande, rx) = incoming.enregistrer(s, pair)?;
    s.signaler("ghost-incoming", serde_json::json!({ "id": demande.id, "peer": pair, "mode": mode }));
    tokio::select! {
        biased; // la réponse d'abord : donnée au moment où le pair raccroche, elle compte (voir `reparti`)
        reponse = tokio::time::timeout(std::time::Duration::from_secs(45), rx) => Some(matches!(reponse, Ok(Ok(true)))),
        _ = parti => Some(false),
    }
}

/// Le pair a-t-il raccroché entre l'accord de l'utilisateur et l'ouverture de la session ? La session
/// en cours reste alors en place, et l'utilisateur, qui vient d'accepter, apprend pourquoi rien ne vient.
fn reparti(s: &dyn Signaler, securite: &Securite, lien: &Lien) -> bool {
    if lien.close_reason().is_none() {
        return false;
    }
    let texte = crate::tunnel::etat::expliquer("reparti").unwrap_or_default();
    securite.signaler_refus(s, *lien.remote_id().as_bytes(), "reparti", texte);
    true
}

/// « N'accepter que mes amis appairés » allumé pendant que la bannière attendait la réponse : la session
/// n'ouvre pas, et l'utilisateur, qui vient d'accepter, apprend que c'est son réglage.
async fn refuser_non_appaire(s: &dyn Signaler, securite: &Securite, lien: &Lien) -> bool {
    let pair = *lien.remote_id().as_bytes();
    if !securite.ecarte(&pair).await {
        return false;
    }
    lien.close(0u32.into(), FERMETURE_NON_APPAIRE);
    let texte = crate::tunnel::etat::expliquer("appaires-seulement").unwrap_or_default();
    securite.signaler_refus(s, pair, "appaires-seulement", texte);
    true
}

/// Réponse de l'utilisateur à une demande de connexion entrante. Faux : elle n'attendait plus, et la
/// réponse n'est allée nulle part.
pub fn respond_incoming(incoming: &Incoming, id: u64, accept: bool) -> bool {
    let demande = incoming.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    demande.is_some_and(|(_, tx)| tx.send(accept).is_ok())
}

#[derive(Clone)]
pub struct Ghost {
    pub app: AppHandle,
    pub slot: Slot,
    pub recv_cancel: Arc<AtomicBool>,
    pub settings: Settings,
    pub incoming: Incoming,
    /// Handler du routeur ÉPHÉMÈRE (et non permanent) : une session acceptée ici vit et
    /// meurt avec l'endpoint éphémère.
    pub eph: bool,
    pub securite: Arc<Securite>,
    /// Masques jetables : le même gestionnaire pour les deux points d'accès.
    pub masques: Arc<Masques>,
    /// Identifiant de l'endpoint qui sert ce handler (transcription du tunnel).
    pub id_local: [u8; 32],
}

impl std::fmt::Debug for Ghost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ghost")
    }
}

impl ProtocolHandler for Ghost {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (peer, pair) = (connection.remote_id().to_string(), *connection.remote_id().as_bytes());
        // F5 : anti-spam — ignorer les connexions repetees d'un meme pair trop rapprochees.
        {
            let mut r = self.settings.rate.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            if let Some(t) = r.get(&peer) {
                if now.duration_since(*t) < ANTI_SPAM {
                    connection.close(0u32.into(), b"rate-limited");
                    return Ok(());
                }
            }
            // Borner la HashMap : purger les entrées hors fenêtre (2 s) à l'insertion,
            // sinon un pair changeant d'identité éphémère la fait croître sans limite.
            r.retain(|_, t| now.duration_since(*t) < ANTI_SPAM);
            r.insert(peer.clone(), now);
        }
        // Filtre « amis uniquement » : on refuse les pairs inconnus avant tout.
        if refuser_session(&self.app, &self.settings, &self.securite, &connection) {
            return Ok(());
        }
        // Plafond de demandes SIMULTANÉES en attente. L'anti-spam ci-dessus est indexé sur
        // `peer` = remote_id, or fabriquer une identité iroh est gratuit : un attaquant qui
        // fait tourner ses clés le contourne intégralement. Chaque connexion armait alors
        // 45 s d'attente, une entrée de HashMap et un événement `ghost-incoming` (repeinture
        // + un invoke `fingerprint` chacun) — de quoi rendre la fenêtre inutilisable.
        // On refuse EN SILENCE au-delà du plafond : émettre un événement remplacerait un
        // flot de tâches par un flot d'événements, c'est-à-dire le même déni de service.
        // Demander l'autorisation à l'utilisateur (toujours), avec délai de 45 s. `enregistrer`
        // contrôle le plafond ET inscrit la demande ; la garde rend la place quoi qu'il arrive.
        //
        // Couche 2 : le tunnel AVANT la bannière, pour qu'elle dise qui est vraiment là (mode,
        // identité vérifiée). Échec : connexion déjà fermée avec son motif, signalé à l'UI.
        let Some((lien, issue)) = self.securite.accueillir(&self.app, connection, ALPN, self.id_local, self.eph, PremierContact::ApresAccord).await else {
            return Ok(());
        };
        let parti = async {
            lien.closed().await;
        };
        let accepte = demander_l_accord(&self.app, &self.incoming, &peer, issue.mode.nom(), parti).await;
        if accepte != Some(true) {
            lien.close(0u32.into(), if accepte.is_some() { b"refused" } else { b"busy" });
            return Ok(());
        }
        // L'accord vaut pour l'identité que la bannière a montrée : c'est maintenant qu'on la retient.
        if !self.securite.retenir_accepte(&self.app, pair, &issue).await {
            lien.close(0u32.into(), b"tunnel:cle-changee");
            return Ok(());
        }
        if reparti(&self.app, &self.securite, &lien) || refuser_non_appaire(&self.app, &self.securite, &lien).await {
            return Ok(());
        }
        run_conn(
            Arc::new(self.app.clone()),
            self.slot.clone(),
            self.recv_cancel.clone(),
            self.settings.clone(),
            lien,
            self.eph,
            Arc::clone(&self.masques),
            Arc::clone(&self.securite),
            None,
        )
        .await;
        Ok(())
    }
}

/// Handler de présence : ne fait rien — une poignée de main réussie suffit à prouver qu'on est en ligne.
///
/// DURCISSEMENT : cet ALPN était le seul des trois à n'appliquer NI le filtre « amis
/// uniquement » NI l'anti-spam. Conséquence : quiconque détenait le code permanent pouvait
/// sonder la présence indéfiniment — même retiré des amis, même avec l'isolement activé —
/// et reconstituer les horaires de présence devant la machine en interrogeant toutes les
/// 30 s. C'est exactement la métadonnée que le produit promet de ne pas laisser fuir, et
/// il n'existe aucune révocation du code permanent (seul l'éphémère tourne).
///
/// Aucun changement pour la majorité des utilisateurs : `allows()` renvoie `true` quand le
/// filtre est désactivé, ce qui est le défaut. Le durcissement ne s'applique qu'à ceux qui
/// ont explicitement coché la case — c'est précisément son intention affichée.
///
/// ⚠️ Ce refus n'a d'effet que parce que `probe` lit la RAISON de fermeture : ce handler ne
/// s'exécute qu'après la poignée de main, que le sondeur a déjà réussie (voir `probe`). Seul,
/// il ne cachait rien (v0.37.0 → v0.37.3). La raison « not-a-friend » est donc un contrat.
#[derive(Clone)]
pub struct Presence {
    pub settings: Settings,
}

impl std::fmt::Debug for Presence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Presence")
    }
}

impl ProtocolHandler for Presence {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        if !self.settings.allows(&connection.remote_id().to_string()) {
            connection.close(0u32.into(), b"not-a-friend");
        }
        Ok(())
    }
}

pub struct Net {
    pub app: AppHandle,
    pub perm: Endpoint,
    _perm_router: Router,
    pub eph: Arc<Mutex<Eph>>,
    pub slot: Slot,
    pub send_cancel: Arc<AtomicBool>,
    pub recv_cancel: Arc<AtomicBool>,
    pub settings: Settings,
    pub incoming: Incoming,
    pub mesh: Mesh,
    pub connecting: Connecting,
    pub video_rx: VideoRx,
    /// Coffre, trousseau et poignées de main du tunnel (couches 2 et 8).
    pub securite: Arc<Securite>,
    /// Masques jetables (couche 5) : actifs à l'ouverture du coffre, servent aux seules sessions identifiées.
    pub masques: Arc<Masques>,
    /// Avis à montrer à l'utilisateur au démarrage (identité recréée ou temporaire, dossier de
    /// réception écarté…), décidés AVANT que la WebView existe : l'UI les lit par la commande
    /// `startup_notices` (un événement émis ici serait parti dans le vide).
    pub startup_notices: Vec<String>,
    /// L'identité permanente de ce lancement n'est pas sur le disque (`IdentiteChargee::temporaire`).
    pub identite_temporaire: bool,
}

/// Identité éphémère : clé aléatoire en mémoire, remplaçable à chaud (rotation).
pub struct Eph {
    endpoint: Endpoint,
    _router: Router,
}

/// Emplacement du fichier d'identité (clé secrète ed25519), dans le dossier de données de l'app.
pub(crate) fn identity_path() -> PathBuf {
    let base = crate::profil::donnees_locales();
    base.join("ghost-link").join("identity.key")
}

/// Ancien emplacement (Roaming) — pour migrer une identite creee avant le passage en Local.
pub(crate) fn legacy_identity_path() -> PathBuf {
    let base = crate::profil::donnees_roaming();
    base.join("ghost-link").join("identity.key")
}

/// La place libre du disque de ce dossier, si elle ne suffit pas à un fichier de cette taille. Pas mesurable : on laisse essayer.
fn place_insuffisante(dir: &Path, taille: u64) -> Option<u64> {
    let libre = fs2::available_space(dir).ok()?;
    ne_tient_pas(taille, libre).then_some(libre)
}

/// 64 Mio restent toujours libres.
fn ne_tient_pas(taille: u64, libre: u64) -> bool {
    taille > libre.saturating_sub(64 << 20)
}

/// Identité permanente chargée, avec l'éventuel avis à montrer à l'utilisateur.
pub struct IdentiteChargee {
    pub cle: SecretKey,
    /// `Some` dès que l'identité n'est PAS celle que l'utilisateur avait, ou n'a pas pu être
    /// enregistrée : l'UI doit le dire (jamais de changement d'identité silencieux).
    pub avis: Option<String>,
    /// Clé absente du disque (fichier inaccessible, ou écriture refusée) : elle sera différente au
    /// prochain lancement, donc jamais mise dans une sauvegarde de secours.
    pub temporaire: bool,
}

/// Lectures du fichier d'identité avant de le déclarer inaccessible : un antivirus ou un logiciel
/// de sauvegarde le verrouille parfois quelques centaines de millisecondes. Ne coûte du temps
/// qu'au démarrage ET seulement quand la lecture échoue (5 × 200 ms au pire).
const ESSAIS_LECTURE_IDENTITE: u32 = 5;
const PAUSE_LECTURE_IDENTITE: std::time::Duration = std::time::Duration::from_millis(200);

/// Ce que contient (ou non) le fichier d'identité.
enum LectureIdentite {
    /// Premier lancement : le fichier n'existe pas.
    Absente,
    /// Clé déchiffrée (format courant, protégé par DPAPI).
    Chiffree(SecretKey),
    /// Ancien format : 32 octets EN CLAIR, à rechiffrer.
    Claire(SecretKey),
    /// Lu, mais ni un blob DPAPI que ce compte sait déchiffrer, ni 32 octets : abîmé, ou lié à
    /// un autre compte Windows (réinstallation sans la sauvegarde de l'identité).
    Indechiffrable,
    /// Impossible à lire (droits, verrou persistant, disque…).
    Inaccessible(std::io::Error),
}

/// Chiffrement au repos du fichier d'identité ; remplacé dans les tests par un DPAPI en panne.
struct Protection {
    proteger: fn(&[u8]) -> std::io::Result<Vec<u8>>,
    deproteger: fn(&[u8]) -> std::io::Result<Zeroizing<Vec<u8>>>,
}

/// Format de toutes les versions : blob DPAPI du compte Windows, sans entropie. Hors Windows, la
/// clé telle quelle, dans un fichier 0600 (`creer_exclusif`).
const DPAPI: Protection = Protection {
    proteger: |clair| crate::crypto::dpapi::proteger(clair, b""),
    deproteger: |blob| crate::crypto::dpapi::deproteger(blob, b""),
};

fn cle_de(octets: &[u8]) -> Option<SecretKey> {
    let cle = Zeroizing::new(<[u8; 32]>::try_from(octets).ok()?);
    Some(SecretKey::from_bytes(&cle))
}

/// Refus de DPAPI que réessayer ne changera pas : blob abîmé, ou clé maîtresse d'un autre compte
/// (`NTE_BAD_KEY_STATE`, réinstallation sans la sauvegarde du profil).
fn identite_perdue(e: &std::io::Error) -> bool {
    const NTE_BAD_KEY_STATE: i32 = 0x8009_000B_u32 as i32;
    crate::crypto::dpapi::blob_abime(e) || e.raw_os_error() == Some(NTE_BAD_KEY_STATE)
}

fn lire_identite(path: &Path, p: &Protection) -> LectureIdentite {
    let mut dernier = None;
    for essai in 0..ESSAIS_LECTURE_IDENTITE {
        if essai > 0 {
            std::thread::sleep(PAUSE_LECTURE_IDENTITE);
        }
        // `Zeroizing` : `SecretKey` garde sa copie pour la vie du processus, mais ces tampons-ci
        // partent au recyclage du tas et peuvent finir dans le fichier d'échange, l'hibernation ou
        // un vidage mémoire.
        let octets = match std::fs::read(path) {
            Ok(o) => Zeroizing::new(o),
            // Un lien dont la cible a disparu (disque débranché) se lit « introuvable » : son nom est pris.
            Err(_) if rien_ici(path) => return LectureIdentite::Absente,
            Err(e) => {
                dernier = Some(e);
                continue;
            }
        };
        // Priorité au format chiffré (DPAPI) ; sinon ancien format clair (32 octets), à migrer.
        match (p.deproteger)(&octets) {
            Ok(clair) => {
                return match cle_de(&clair) {
                    Some(cle) => LectureIdentite::Chiffree(cle),
                    None => LectureIdentite::Indechiffrable,
                }
            }
            Err(e) => {
                if let Some(cle) = cle_de(&octets) {
                    return LectureIdentite::Claire(cle);
                }
                if identite_perdue(&e) {
                    return LectureIdentite::Indechiffrable;
                }
                // DPAPI ne répond pas comme attendu (service arrêté, RPC) : peut-être passager.
                dernier = Some(e);
            }
        }
    }
    LectureIdentite::Inaccessible(dernier.expect("au moins un essai de lecture"))
}

/// Migration : si une clé existe à l'ancien emplacement (Roaming) mais pas dans Local, la déplacer.
/// Une clé présente mais illisible (verrou, droits) est une erreur, et rien ne bouge : prise pour
/// absente, une identité neuve prendrait sa place dans Local et elle ne serait plus jamais lue.
fn migrer_ancien_emplacement(path: &Path, legacy: &Path) -> std::io::Result<()> {
    // Quelque chose dans Local, même illisible : c'est à `lire_identite` d'en juger.
    if legacy == path || !rien_ici(path) || rien_ici(legacy) {
        return Ok(());
    }
    let cle = Zeroizing::new(std::fs::read(legacy)?);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if std::fs::rename(legacy, path).is_err() {
        ecrire_atomiquement(path, &cle)?;
        let _ = std::fs::remove_file(legacy);
    }
    Ok(())
}

/// Ouvre `path` en écriture, en CRÉATION EXCLUSIVE : ne tronque rien et ne suit pas un lien
/// préexistant (physique ou symbolique) placé à cet emplacement. Unix : mode 0600 dès la
/// création, sans fenêtre pendant laquelle la clé serait lisible par d'autres.
pub(crate) fn creer_exclusif(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Met de côté, sans JAMAIS écraser quoi que ce soit, un fichier d'identité que l'on ne sait pas
/// lire : copie octet pour octet vers `<nom>.illisible-<horodatage>` (suffixe `-n` si un incident
/// de la même seconde l'a déjà pris), puis retrait de l'original. L'original n'est retiré
/// qu'une fois la copie sur le disque : en cas d'échec, il reste en place.
pub(crate) fn mettre_de_cote(path: &Path) -> std::io::Result<PathBuf> {
    let copie = copier_de_cote(path, "illisible")?;
    std::fs::remove_file(path)?;
    Ok(copie)
}

/// Copie octet pour octet vers `<nom>.<motif>-<horodatage>` (création exclusive, jamais
/// d'écrasement), l'original restant en place.
pub(crate) fn copier_de_cote(path: &Path, motif: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let nom = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "identity.key".into());
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for n in 0u32..1000 {
        let suffixe = if n == 0 { String::new() } else { format!("-{n}") };
        let cible = path.with_file_name(format!("{nom}.{motif}-{secs}{suffixe}"));
        match creer_exclusif(&cible) {
            Ok(mut out) => {
                let copie = (|| -> std::io::Result<()> {
                    let mut src = std::fs::File::open(path)?;
                    std::io::copy(&mut src, &mut out)?;
                    out.flush()?;
                    out.sync_all()
                })();
                if let Err(e) = copie {
                    drop(out);
                    let _ = std::fs::remove_file(&cible); // copie partielle : pas question qu'elle passe pour l'original
                    return Err(e);
                }
                return Ok(cible);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "trop de copies d'identité déjà mises de côté"))
}

/// Génère une identité, l'enregistre, et complète l'avis si l'enregistrement échoue.
fn nouvelle_identite(path: &Path, avis: Option<String>, p: &Protection) -> IdentiteChargee {
    let cle = SecretKey::generate();
    let temporaire = save_secret(path, &cle, p).err();
    let avis = match temporaire.as_ref() {
        None => avis,
        Some(e) => {
            let non_enregistree = format!(
                "Ta nouvelle identité n'a pas pu être enregistrée ({e}) : elle sera DIFFÉRENTE au prochain lancement. Vérifie les droits d'écriture sur {}.",
                path.parent().unwrap_or(path).display()
            );
            Some(match avis {
                Some(a) => format!("{a} {non_enregistree}"),
                None => non_enregistree,
            })
        }
    };
    IdentiteChargee { cle, avis, temporaire: temporaire.is_some() }
}

/// Identité TEMPORAIRE, jamais écrite : le fichier existant n'est ni remplacé ni déplacé.
fn identite_temporaire(avis: String) -> IdentiteChargee {
    IdentiteChargee { cle: SecretKey::generate(), avis: Some(avis), temporaire: true }
}

/// Restauration (couche 7) : la clé de la sauvegarde de secours devient l'identité permanente.
/// L'ancien fichier est d'abord COPIÉ de côté (`.avant-restauration-<horodatage>`), puis remplacé
/// par un `rename` atomique : un échec d'écriture laisse l'original en place. Rend la copie.
fn remplacer_identite(path: &Path, cle: &[u8; 32], p: &Protection) -> std::io::Result<Option<PathBuf>> {
    // Chiffrée avant toute copie : un DPAPI en panne ne laisse aucun fichier de plus.
    let chiffree = (p.proteger)(cle)?;
    // Sans copie possible (illisible, lien rompu), l'ancien fichier n'est pas remplacé.
    let copie = if rien_ici(path) { None } else { Some(copier_de_cote(path, "avant-restauration")?) };
    ecrire_identite(path, &chiffree)?;
    Ok(copie)
}

/// Charge la clé secrète persistante, ou en crée une (et la sauvegarde) au premier lancement.
/// C'est elle qui fixe l'identité du nœud — donc le « code ami » — de façon stable dans le temps.
///
/// RÈGLE : on ne REMPLACE jamais un fichier d'identité existant. Avant v0.38.4, tout fichier que
/// l'on ne parvenait pas à relire (DPAPI lié à un autre compte après une réinstallation, fichier
/// tronqué, lecture refusée un instant) donnait une NOUVELLE clé écrite par-dessus, sans un mot :
/// code permanent perdu, amis à re-inviter, ancienne clé irrécupérable. Désormais : introuvable =
/// premier lancement ; illisible = mis de côté puis nouvelle identité ET avis ; inaccessible =
/// identité temporaire ET avis, disque intact.
fn charger_identite(path: &Path, legacy: &Path, p: &Protection) -> IdentiteChargee {
    let mut essais = ESSAIS_LECTURE_IDENTITE;
    while let Err(e) = migrer_ancien_emplacement(path, legacy) {
        essais -= 1;
        if essais == 0 {
            return identite_temporaire(format!(
                "Ton fichier d'identité n'a pas pu être déplacé de {} vers {} ({e}). Cette session utilise une identité TEMPORAIRE, et ton fichier est intact. Relance ghost link ; si ça se répète, répare l'accès à ces deux emplacements.",
                legacy.display(),
                path.display()
            ));
        }
        std::thread::sleep(PAUSE_LECTURE_IDENTITE);
    }
    match lire_identite(path, p) {
        LectureIdentite::Chiffree(cle) => IdentiteChargee { cle, avis: None, temporaire: false },
        LectureIdentite::Claire(cle) => {
            // Si l'écriture échoue, le fichier clair reste en place et sera relu tel quel.
            let avis = save_secret(path, &cle, p).err().map(|e| {
                format!(
                    "Ta clé d'identité est encore EN CLAIR sur ce disque ({}) : elle n'a pas pu être chiffrée pour ton compte Windows ({e}). Nouvel essai au prochain lancement.",
                    path.display()
                )
            });
            IdentiteChargee { cle, avis, temporaire: false }
        }
        LectureIdentite::Absente => nouvelle_identite(path, None, p),
        LectureIdentite::Indechiffrable => match mettre_de_cote(path) {
            Ok(copie) => nouvelle_identite(
                path,
                Some(format!(
                    "Ton fichier d'identité n'a pas pu être déchiffré (lié à un autre compte Windows, ou abîmé). Une NOUVELLE identité a été créée : ton code permanent a changé et tes amis devront t'ajouter à nouveau. L'ancien fichier est conservé, intact : {}",
                    copie.display()
                )),
                p,
            ),
            Err(e) => identite_temporaire(format!(
                "Ton fichier d'identité est illisible et n'a pas pu être mis de côté ({e}). Cette session utilise une identité TEMPORAIRE : rien n'a été modifié sur le disque. Ferme ghost link, répare l'accès à {} puis relance-le.",
                path.display()
            )),
        },
        LectureIdentite::Inaccessible(e) => identite_temporaire(format!(
            "Impossible de lire ton fichier d'identité ({e}). Cette session utilise une identité TEMPORAIRE : rien n'a été modifié sur le disque. Relance ghost link ; si ça se répète, répare l'accès à {}, ou déplace ce fichier ailleurs pour repartir d'une nouvelle identité.",
            path.display()
        )),
    }
}

/// Écrit la clé d'identité, chiffrée pour le compte Windows courant (DPAPI). Chiffrement refusé :
/// erreur, et rien n'est écrit. Avant, la clé partait EN CLAIR sur le disque, sans un mot.
fn save_secret(path: &Path, sk: &SecretKey, p: &Protection) -> std::io::Result<()> {
    let clair = Zeroizing::new(sk.to_bytes());
    ecrire_identite(path, &(p.proteger)(&clair[..])?)
}

fn ecrire_identite(path: &Path, chiffree: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    ecrire_atomiquement(path, chiffree)
}

/// Écrit `data` dans un fichier voisin puis le fait passer sur `path` d'un seul `rename` : une
/// coupure de courant ou un plantage en plein milieu laisse l'ANCIEN fichier intact au lieu d'un
/// fichier tronqué — et un fichier d'identité tronqué, c'est une identité perdue.
pub(crate) fn ecrire_atomiquement(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let nom = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = path.with_file_name(format!("{nom}.tmp"));
    let fin = (|| -> std::io::Result<()> {
        // Création EXCLUSIVE : un temporaire ORPHELIN (plantage en pleine écriture) ou un lien posé
        // à cet emplacement n'est pas suivi. On retire ce qui l'occupe (le LIEN lui-même, jamais sa
        // cible) puis on recrée : un lien replanté entre-temps fait échouer la création, pas suivre.
        let mut f = match creer_exclusif(&tmp) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&tmp)?;
                creer_exclusif(&tmp)?
            }
            r => r?,
        };
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if fin.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    fin
}

/// Fichier mémorisant le dossier de réception choisi.
fn download_dir_path() -> PathBuf {
    #[cfg(test)]
    return FICHIER_DOSSIER_TEST
        .with(|f| f.borrow().clone())
        .unwrap_or_else(|| std::env::temp_dir().join("gl-tests-download_dir.txt"));
    #[cfg(not(test))]
    crate::profil::donnees_roaming().join("ghost-link").join("download_dir.txt")
}

// Les tests n'écrivent jamais le vrai réglage de l'utilisateur : chacun désigne son propre fichier.
#[cfg(test)]
thread_local! {
    static FICHIER_DOSSIER_TEST: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}
// Seul utilisateur aujourd'hui : un test du crochet de développement, lui-même sous debug_assertions.
#[cfg(all(test, debug_assertions))]
pub(crate) fn fichier_dossier_pour_ce_test(p: Option<PathBuf>) {
    FICHIER_DOSSIER_TEST.with(|f| *f.borrow_mut() = p);
}

/// Première ligne de `download_dir.txt` depuis que le dossier ne vient plus que de la boîte native.
/// Un fichier sans elle a été écrit par une version antérieure, où la vue pouvait y faire écrire
/// n'importe quel chemin (`set_download_dir`, retiré).
pub(crate) const MARQUE_DOSSIER: &str = "ghost-link dossier-de-reception v1";

/// Clé de comparaison TEXTUELLE d'un chemin : seules tolérances, la casse et « / » pris pour « \ ».
pub(crate) fn cle_de_chemin(s: &str) -> String {
    s.replace('/', "\\").to_lowercase()
}

/// `<lettre ASCII>:\…` (ou `:/`) : chemin absolu sur un lecteur.
fn chemin_a_lettre(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Relit `download_dir.txt` au démarrage et rend (dossier, avis de démarrage).
///
/// - format marqué : revalidé comme avant (`dossier_de_reception_au_demarrage`) ;
/// - ancien format (chemin nu) à lettre de lecteur : revalidé, puis réécrit au format marqué ;
/// - ancien format sous toute autre forme (`\\hôte\…`, `\\?\…`, `\??\…`, relatif) : JAMAIS résolu
///   (une résolution contacterait l'hôte en SMB), retour au défaut, fichier vidé, avis ;
/// - illisible en UTF-8 ou plusieurs chemins : même traitement ;
/// - absent ou vide : défaut, sans avis.
///
/// Un fichier qu'on n'arrive pas à LIRE (verrou, droits, disque débranché) n'est pas touché (leçon 12) :
/// défaut pour ce lancement seulement, avec un avis.
fn dossier_de_reception_au_demarrage_depuis(fichier: &Path) -> (Option<PathBuf>, Vec<String>) {
    let octets = match std::fs::read(fichier) {
        Ok(o) => o,
        Err(_) if crate::crypto::coffre::rien_ici(fichier) => return (None, vec![]),
        Err(e) => {
            return (None, vec![format!("Le réglage du dossier de réception n'a pas pu être relu ({e}) : les fichiers reçus vont dans Téléchargements pour ce lancement.")]);
        }
    };
    match juger_reglage(octets) {
        Reglage::Defaut => (None, vec![]),
        Reglage::Dossier { chemin, reecrire } => revalider_dossier(fichier, &chemin, reecrire),
        Reglage::Ecarte(raison) => ecarter_dossier(fichier, raison),
    }
}

/// Ce que demande `download_dir.txt`.
enum Reglage {
    Defaut,
    Dossier { chemin: String, reecrire: bool },
    Ecarte(String),
}

/// Jugé sur son seul texte : ni disque ni réseau.
fn juger_reglage(octets: Vec<u8>) -> Reglage {
    let illisible = || Reglage::Ecarte("Le réglage du dossier de réception était illisible.".into());
    let Ok(texte) = String::from_utf8(octets) else { return illisible() };
    let lignes: Vec<&str> = texte.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    match lignes.as_slice() {
        [] => Reglage::Defaut,
        [m] if *m == MARQUE_DOSSIER => Reglage::Defaut,
        [m, d] if *m == MARQUE_DOSSIER => Reglage::Dossier { chemin: d.to_string(), reecrire: false },
        [d] if chemin_a_lettre(d) => Reglage::Dossier { chemin: d.to_string(), reecrire: true },
        [d] => Reglage::Ecarte(format!(
            "Ton dossier de réception « {d} » a été enregistré par une version antérieure et n'est pas un dossier local : il n'a pas été ouvert."
        )),
        _ => illisible(),
    }
}

fn revalider_dossier(fichier: &Path, d: &str, reecrire: bool) -> (Option<PathBuf>, Vec<String>) {
    let (garde, avis) = dossier_de_reception_au_demarrage(Some(PathBuf::from(d)));
    if let Some(a) = avis {
        return (None, vec![avec_effacement(fichier, a)]);
    }
    let mut avis = Vec::new();
    if reecrire {
        if let Err(e) = ecrire_atomiquement(fichier, contenu_reglage(d).as_bytes()) {
            avis.push(format!("Le réglage du dossier de réception n'a pas pu être mis à jour ({e}) : il sera relu de la même façon au prochain lancement."));
        }
    }
    (garde, avis)
}

fn ecarter_dossier(fichier: &Path, raison: String) -> (Option<PathBuf>, Vec<String>) {
    let avis = format!("{raison} Retour au dossier Téléchargements ; choisis de nouveau ton dossier dans les Réglages (📂 Choisir un dossier).");
    (None, vec![avec_effacement(fichier, avis)])
}

/// Vide le réglage (il ne sera ni repris ni re-signalé) ; un échec s'ajoute à l'avis, jamais en silence.
fn avec_effacement(fichier: &Path, avis: String) -> String {
    match ecrire_atomiquement(fichier, b"") {
        Ok(()) => avis,
        Err(e) => format!("{avis} (Le réglage n'a pas pu être effacé : {e}.)"),
    }
}

/// Contenu de `download_dir.txt` pour `dossier` ("" = défaut : fichier vide).
fn contenu_reglage(dossier: &str) -> String {
    if dossier.is_empty() {
        String::new()
    } else {
        format!("{MARQUE_DOSSIER}\n{dossier}\n")
    }
}

/// Écrit le réglage au format marqué (écriture atomique) PUIS le pose en mémoire. Un échec
/// d'écriture est rendu à l'appelant et ne change rien : avant, il était avalé, la vue affichait le
/// dossier et le redémarrage suivant revenait en silence à l'ancien.
pub(crate) fn enregistrer_dossier_reception(settings: &Settings, fichier: &Path, dossier: &str) -> Result<(), String> {
    let p = dossier.trim();
    fichier
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| ecrire_atomiquement(fichier, contenu_reglage(p).as_bytes()))
        .map_err(|e| format!("réglage non enregistré ({e}) : le dossier de réception n'a pas changé"))?;
    poser_dossier_en_memoire(settings, (!p.is_empty()).then(|| PathBuf::from(p)));
    Ok(())
}

/// Pose le dossier de réception pour CE lancement seulement, sans rien écrire.
pub fn poser_dossier_en_memoire(settings: &Settings, dossier: Option<PathBuf>) {
    *settings.download_dir.lock().unwrap_or_else(|e| e.into_inner()) = dossier;
}

/// Valide le dossier de réception relu de `download_dir.txt` au démarrage : jusqu'ici il était
/// repris tel quel, sans aucune des vérifications de `set_download_dir`. Un dossier INTERDIT
/// (Démarrage, Windows, données de l'app) est écarté : `(None, Some(avis))`, l'appelant efface
/// alors le fichier. Un dossier simplement ABSENT (clé USB débranchée) est conservé : le perdre
/// serait pire.
fn dossier_de_reception_au_demarrage(lu: Option<PathBuf>) -> (Option<PathBuf>, Option<String>) {
    match lu {
        Some(d) if crate::dossier_interdit(&d) => {
            let avis = format!(
                "Ton dossier de réception « {} » est refusé : un fichier reçu pourrait s'y exécuter tout seul (Démarrage, Windows) ou toucher à l'identité de ghost link. Retour au dossier Téléchargements ; choisis-en un autre dans les Réglages.",
                d.display()
            );
            (None, Some(avis))
        }
        autre => (autre, None),
    }
}

/// Définit et mémorise le dossier de réception. Chaîne vide = défaut (Téléchargements). Un échec
/// d'écriture est rendu : rien n'a changé.
pub fn set_download_dir(settings: &Settings, path: &str) -> Result<(), String> {
    enregistrer_dossier_reception(settings, &download_dir_path(), path)
}
pub fn get_download_dir(settings: &Settings) -> String {
    settings.recv_dir().to_string_lossy().to_string()
}
/// Fichier mémorisant le CONTRÔLE D'ACCÈS (filtre « amis uniquement » + carnet).
///
/// Ces deux valeurs ne vivaient que dans le localStorage de la WebView et n'étaient
/// poussées vers Rust qu'à l'évaluation du module `main.js`. Or les routeurs iroh
/// acceptent dès `setup()`, avant même que la WebView soit chargée : pendant toute la
/// fenêtre de démarrage, `allows()` renvoyait `true` pour n'importe qui alors que
/// l'utilisateur avait coché « n'accepter que les amis ». Le dossier de réception, lui,
/// était déjà persisté — le réglage de SÉCURITÉ était le seul à ne pas l'être.
fn access_path() -> PathBuf {
    let base = crate::profil::donnees_roaming();
    base.join("ghost-link").join("access.json")
}

pub(crate) fn chemin_acces() -> PathBuf {
    access_path()
}

/// Relit le contrôle d'accès. Fichier absent = première exécution : on garde le
/// comportement historique (ouvert). Fichier présent mais ILLISIBLE = l'utilisateur a
/// configuré quelque chose que l'on n'arrive pas à relire : on échoue du côté FERMÉ
/// (filtre actif, carnet vide) le temps que la WebView repousse ses réglages. Échouer
/// ouvert dans ce cas rouvrirait exactement le trou que l'on ferme.
fn charger_acces(chemin: &Path) -> (bool, HashSet<String>) {
    lire_acces(chemin).map_or((true, HashSet::new()), Option::unwrap_or_default)
}

/// Le contenu d'access.json ; `None` : pas de fichier. Lu mais abîmé, il vaut « fermé, aucun ami ».
/// Un fichier qu'on n'a pas pu LIRE (verrou, droits) est une erreur : ni absent, ni vide.
fn lire_acces(chemin: &Path) -> std::io::Result<Option<(bool, HashSet<String>)>> {
    let octets = match std::fs::read(chemin) {
        Ok(o) => o,
        Err(_) if rien_ici(chemin) => return Ok(None),
        Err(e) => return Err(e),
    };
    let v: serde_json::Value = match serde_json::from_slice(&octets) {
        Ok(v) => v,
        Err(_) => return Ok(Some((true, HashSet::new()))),
    };
    let only = v.get("only_friends").and_then(|b| b.as_bool()).unwrap_or(true);
    let friends: HashSet<String> = v
        .get("friends")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Ok(Some((only, friends)))
}

/// Une écriture d'access.json à la fois : le fichier temporaire porte un nom fixe.
static ECRITURE_ACCES: StdMutex<()> = StdMutex::new(());

/// L'instantané se prend SOUS le verrou : de deux réglages à la suite, le dernier à écrire porte l'état
/// le plus récent.
fn enregistrer_acces(path: &Path, settings: &Settings) -> std::io::Result<()> {
    let _verrou = ECRITURE_ACCES.lock().unwrap_or_else(|e| e.into_inner());
    poser_access_json(path, &instantane_acces(settings))
}

fn ecrire_acces(path: &Path, acces: &(bool, Vec<String>)) -> std::io::Result<()> {
    let _verrou = ECRITURE_ACCES.lock().unwrap_or_else(|e| e.into_inner());
    poser_access_json(path, acces)
}

/// À appeler sous `ECRITURE_ACCES`. Une coupure en pleine écriture ne laisse pas un access.json tronqué,
/// que le démarrage suivant lirait comme illisible (donc fermé à tous, amis compris) : voir
/// `ecrire_atomiquement`.
fn poser_access_json(path: &Path, (seul, amis): &(bool, Vec<String>)) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let v = serde_json::json!({ "only_friends": seul, "friends": amis });
    ecrire_atomiquement(path, v.to_string().as_bytes())
}

// ---- Couche 7 : le contrôle d'accès quitte access.json pour le coffre ----
// La liste d'amis est le graphe social de l'utilisateur : en clair dans Roaming, elle se lit sur
// un disque volé et part avec un profil itinérant. Avec un coffre, elle vit DANS le coffre :
// fermé à tous au démarrage, appliqué à l'ouverture. Sans coffre, access.json comme avant.

/// Pose le contrôle d'accès au démarrage. Coffre présent : FERMÉ (amis uniquement, aucun ami)
/// jusqu'à son ouverture, quoi que dise un access.json resté sur le disque : c'est un réglage
/// `acces_provisoire`, pas celui de l'utilisateur. Sans coffre : access.json.
fn acces_au_demarrage(settings: &Settings, coffre_present: bool, chemin: &Path) {
    let (seul, amis) = if coffre_present { (true, HashSet::new()) } else { charger_acces(chemin) };
    settings.only_friends.store(seul, Ordering::SeqCst);
    *settings.friends.lock().unwrap_or_else(|e| e.into_inner()) = amis;
    settings.acces_provisoire.store(coffre_present, Ordering::SeqCst);
}

fn appliquer_amis(settings: &Settings, codes: Vec<String>) {
    let mut s = settings.friends.lock().unwrap_or_else(|e| e.into_inner());
    s.clear();
    for c in codes {
        let c = c.trim();
        if !c.is_empty() {
            s.insert(c.to_string());
        }
    }
}

fn instantane_acces(settings: &Settings) -> (bool, Vec<String>) {
    let amis = settings.friends.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
    (settings.only_friends.load(Ordering::SeqCst), amis)
}

/// Écrase un fichier par des zéros, puis le supprime : sinon son contenu en clair reste dans les
/// secteurs libérés. Au mieux : un SSD ou un cliché de volume peut en garder l'ancienne version.
pub(crate) fn effacer_fichier(chemin: &Path) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(chemin)?;
    let taille = f.metadata()?.len();
    std::io::copy(&mut std::io::repeat(0).take(taille), &mut f)?;
    f.flush()?;
    f.sync_all()?;
    drop(f);
    std::fs::remove_file(chemin)
}

/// access.json ne doit plus rester en clair une fois son contenu dans le coffre.
fn supprimer_access_json(chemin: &Path) -> Result<(), String> {
    match effacer_fichier(chemin) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("ta liste d'amis est dans le coffre, mais sa copie en clair ({}) n'a pas pu être supprimée : {e}", chemin.display())),
    }
}

/// L'accès réglé sur CE PC : celui en mémoire, sauf s'il n'est que le « fermé à tous » provisoire
/// du démarrage (un coffre existait, mis de côté depuis). Un access.json resté sur le disque est
/// alors la seule copie de la liste d'amis, mais il date d'avant le coffre : sa liste sert, son
/// « ouvert à tous » non. Sans lui, `None`. Illisible, il reste intact et l'appelant s'arrête : le
/// remplacer ou l'effacer perdrait cette liste.
fn acces_de_ce_pc(settings: &Settings, chemin: &Path) -> Result<Option<(bool, Vec<String>)>, String> {
    if !settings.acces_provisoire.load(Ordering::SeqCst) {
        return Ok(Some(instantane_acces(settings)));
    }
    let lu = lire_acces(chemin).map_err(|e| acces_illisible(chemin, &e))?;
    Ok(lu.map(|(_, amis)| (true, amis.into_iter().collect())))
}

fn acces_illisible(chemin: &Path, e: &std::io::Error) -> String {
    format!("la liste d'amis enregistrée sur ce PC est illisible ({} : {e}). Le fichier est intact et personne ne peut te joindre en attendant : libère-le (antivirus, sauvegarde, droits), puis relance ghost link.", chemin.display())
}

/// Enregistre l'accès dans le coffre, l'applique, puis supprime access.json. Échec d'écriture du
/// coffre : rien n'est appliqué et access.json reste.
async fn placer_acces(settings: &Settings, securite: &Securite, chemin: &Path, (seul, amis): (bool, Vec<String>)) -> Result<(), String> {
    securite.enregistrer_acces(seul, amis.clone()).await?;
    settings.only_friends.store(seul, Ordering::SeqCst);
    appliquer_amis(settings, amis);
    settings.acces_provisoire.store(false, Ordering::SeqCst);
    supprimer_access_json(chemin)
}

/// Un coffre vient d'être créé : le contrôle d'accès de ce PC y entre.
pub(crate) async fn acces_vers_le_coffre(settings: &Settings, securite: &Securite, chemin: &Path) -> Result<(), String> {
    let acces = acces_de_ce_pc(settings, chemin)?.unwrap_or_else(|| instantane_acces(settings));
    placer_acces(settings, securite, chemin, acces).await
}

/// À faire AVANT de mettre un coffre de côté : il gardait le contrôle d'accès, et sans lui le
/// lancement suivant lirait access.json, souvent absent (donc ouvert à tous). « Amis uniquement » y
/// est donc écrit, avec la liste d'amis s'il en reste une.
fn rester_ferme_sans_coffre(settings: &Settings, chemin: &Path) -> Result<(), String> {
    if !settings.acces_provisoire.load(Ordering::SeqCst) {
        return Ok(());
    }
    let ferme = acces_de_ce_pc(settings, chemin).map_err(|e| format!("ton coffre est resté en place : {e}"))?.unwrap_or((true, Vec::new()));
    ecrire_acces(chemin, &ferme).map_err(|e| format!("ton coffre est resté en place : impossible d'enregistrer d'abord le contrôle d'accès « fermé à tous » ({e})."))
}

/// Coffre illisible ou phrase perdue : le coffre est mis de côté (copie conservée, son chemin est
/// rendu), l'accès reste fermé à tous jusqu'à un nouveau réglage.
pub(crate) async fn mettre_coffre_de_cote(settings: &Settings, securite: &Securite, chemin: &Path) -> Result<String, String> {
    rester_ferme_sans_coffre(settings, chemin)?;
    securite.mettre_de_cote().await
}

pub(crate) async fn restaurer(settings: &Settings, securite: &Securite, m: &crate::crypto::secours::Materiel, phrase: Zeroizing<Vec<u8>>, reprendre: bool) -> Result<(), String> {
    restaurer_dans(settings, securite, (&access_path(), &identity_path()), m, phrase, reprendre, &DPAPI).await
}

/// Témoin vide, à côté de l'identité : le coffre vient d'être restauré. L'app redémarre aussitôt, c'est donc
/// à sa première ouverture de dire qu'il n'est pas scellé par la puce TPM (`premiere_ouverture_restauree`).
fn temoin_de_restauration(identite: &Path) -> PathBuf {
    identite.with_file_name("coffre-restaure")
}

/// Le coffre s'ouvre-t-il pour la première fois depuis sa restauration ? Vrai une seule fois.
pub(crate) fn premiere_ouverture_restauree() -> bool {
    retirer_temoin(&identity_path())
}

fn retirer_temoin(identite: &Path) -> bool {
    std::fs::remove_file(temoin_de_restauration(identite)).is_ok()
}

/// Restauration : le coffre actuel (verrouillé, illisible) et le fichier d'identité sont mis de
/// côté, l'identité de la sauvegarde est réécrite, un coffre neuf est créé sous `phrase`, avec le
/// carnet de secours si `reprendre`. Chaque étape laisse un état d'où l'on peut relancer la
/// restauration. L'app doit redémarrer ensuite : le réseau tourne encore sur l'ancienne identité.
async fn restaurer_dans(
    settings: &Settings,
    securite: &Securite,
    (acces, identite): (&Path, &Path),
    m: &crate::crypto::secours::Materiel,
    phrase: Zeroizing<Vec<u8>>,
    reprendre: bool,
    p: &Protection,
) -> Result<(), String> {
    // Lu AVANT `rester_ferme_sans_coffre` : son access.json « fermé » n'est pas un choix de
    // l'utilisateur, il ne doit pas rendre « amis uniquement » actif pour de bon.
    let ici = acces_de_ce_pc(settings, acces)?.map(|(seul, amis)| Acces::nouveau(seul, amis)).transpose()?;
    rester_ferme_sans_coffre(settings, acces)?;
    securite.preparer_restauration().await?;
    remplacer_identite(identite, m.cle_iroh.octets(), p).map_err(|e| format!("identité non restaurée (rien n'est perdu, réessaie) : {e}"))?;
    let id = *SecretKey::from_bytes(m.cle_iroh.octets()).public().as_bytes();
    securite.creer_depuis_graine(phrase, &m.graine_identite, id, reprendre, ici).await?;
    if let Err(e) = ecrire_atomiquement(&temoin_de_restauration(identite), b"") {
        eprintln!("restauration : {e}");
    }
    // Le contrôle d'accès est entré dans le coffre à sa création : reste à effacer access.json. Un
    // échec est refait, et montré, à la prochaine ouverture.
    if let Err(e) = acces_apres_ouverture(settings, securite, acces).await {
        eprintln!("restauration : {e}");
    }
    Ok(())
}

/// Le coffre vient de s'ouvrir : l'accès qu'il garde s'applique. Coffre d'avant la couche 7
/// (rien dedans) : access.json y migre (absent = réglage d'origine : ouvert, aucun ami). Dans
/// tous les cas access.json ne reste pas sur le disque. Échec de lecture ou d'écriture : on reste
/// fermé, et access.json reste.
pub(crate) async fn acces_apres_ouverture(settings: &Settings, securite: &Securite, chemin: &Path) -> Result<(), String> {
    let (seul, amis) = match securite.acces().await? {
        Some(a) => a,
        None => {
            let (seul, amis) = lire_acces(chemin).map_err(|e| acces_illisible(chemin, &e))?.unwrap_or_default();
            securite.enregistrer_acces(seul, amis.into_iter().collect()).await?;
            securite.acces().await?.unwrap_or((seul, Vec::new()))
        }
    };
    settings.only_friends.store(seul, Ordering::SeqCst);
    appliquer_amis(settings, amis);
    settings.acces_provisoire.store(false, Ordering::SeqCst);
    supprimer_access_json(chemin)
}

/// Change le contrôle d'accès (réglage « amis uniquement » et/ou liste d'amis) et l'enregistre
/// là où il vit. Sans coffre : access.json. Coffre ouvert : le coffre. Coffre verrouillé, illisible ou
/// plus récent : REFUSÉ et rien ne change (fermé à tous jusqu'à l'ouverture). De même tant que le
/// coffre ouvert n'a pas pu reprendre access.json : le réglage en prendrait la place, et l'effacerait
/// sans l'avoir lu. Sinon le réglage prend effet en mémoire, et un échec d'enregistrement est RENVOYÉ
/// pour être montré.
pub(crate) async fn regler_acces(settings: &Settings, securite: &Securite, chemin: &Path, seul: Option<bool>, amis: Option<Vec<String>>) -> Result<(), String> {
    let etat = securite.etat().await;
    let ouvert = etat == "ouvert";
    if !ouvert && etat != "absent" {
        let quoi = if etat == "plus-recent" { "vient d'une version plus récente : mets ghost link à jour" } else { "est verrouillé : ouvre-le" };
        return Err(format!("ton coffre {quoi} pour changer tes amis ou « amis uniquement » (en attendant, personne ne peut te joindre)."));
    }
    // Absent, il n'y a rien à reprendre : on part du « fermé à tous » du démarrage.
    if ouvert && settings.acces_provisoire.load(Ordering::SeqCst) && !rien_ici(chemin) {
        let reprise = acces_apres_ouverture(settings, securite, chemin).await;
        // Repris, mais resté sur le disque : redit plus bas, le réglage passe.
        if settings.acces_provisoire.load(Ordering::SeqCst) {
            return reprise;
        }
    }
    // L'erreur nomme le réglage touché : la notice doit dire LEQUEL ne survivra pas au redémarrage.
    let quoi = match (seul.is_some(), amis.is_some()) {
        (true, false) => "« amis uniquement » appliqué mais non enregistré",
        (false, true) => "liste d'amis appliquée mais non enregistrée",
        _ => "contrôle d'accès appliqué mais non enregistré",
    };
    if let Some(on) = seul {
        settings.only_friends.store(on, Ordering::SeqCst);
    }
    if let Some(codes) = amis {
        appliquer_amis(settings, codes);
    }
    if ouvert {
        securite.enregistrer_acces_lu(|| instantane_acces(settings)).await.map_err(|e| format!("{quoi} : {e}"))?;
        supprimer_access_json(chemin)
    } else {
        enregistrer_acces(chemin, settings).map_err(|e| format!("{quoi} : {e}"))
    }
}

/// Ferme les connexions de maillage de tout pair qui n'est PAS dans `amis`. Renvoie leur nombre.
///
/// Le maillage de groupe est réservé aux amis, mais ce contrôle n'avait lieu qu'une fois, à
/// l'accept : retirer un ami remplaçait la liste sans toucher à sa connexion déjà ouverte, que
/// le keep-alive de 10 s maintenait indéfiniment — messages, appels, vidéo et offres de
/// fichiers continuaient d'arriver (reproduit en sandbox, audit 2026-11). On ne retire pas
/// l'entrée de la table : `run_mesh_conn` la retire et émet `ghost-mesh-down` en voyant la
/// connexion se fermer, ce qui prévient l'UI.
fn couper_non_amis_du_maillage(mesh: &Mesh, amis: &HashSet<String>) -> usize {
    let m = mesh.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = 0;
    for (code, e) in m.iter() {
        if !amis.contains(code) {
            e.conn.close(0u32.into(), b"not-a-friend");
            n += 1;
        }
    }
    n
}

/// À appeler après chaque mise à jour de la liste d'amis (voir `couper_non_amis_du_maillage`).
pub fn couper_maillage_non_amis(net: &Net) -> usize {
    let amis = net.settings.friends.lock().unwrap_or_else(|e| e.into_inner()).clone();
    couper_non_amis_du_maillage(&net.mesh, &amis)
}

/// Fermeture d'un lien qu'écarte « N'accepter que mes amis appairés » : le motif de la poignée de main.
const FERMETURE_NON_APPAIRE: &[u8] = b"tunnel:appaires-seulement";

/// Ce réglage vient de s'allumer : ferme la session à deux et les liens de groupe ouverts avec des pairs
/// non appairés. Rend leurs codes, que l'interface nomme.
pub(crate) async fn couper_les_non_appaires(mesh: &Mesh, slot: &Slot, securite: &Securite) -> Vec<String> {
    let mut liens: Vec<Lien> = mesh.lock().unwrap_or_else(|e| e.into_inner()).values().map(|e| e.conn.clone()).collect();
    liens.extend(current(slot).await);
    let mut coupes = Vec::new();
    for lien in liens {
        if securite.ecarte(lien.remote_id().as_bytes()).await {
            lien.close(0u32.into(), FERMETURE_NON_APPAIRE);
            coupes.push(lien.remote_id().to_string());
        }
    }
    coupes.sort();
    coupes.dedup(); // un même pair en session et en groupe
    coupes
}

/// Réponse de l'utilisateur à une offre de fichier entrante (true = accepter, false = refuser).
pub fn respond_file(settings: &Settings, id: u64, accept: bool) {
    settings.offres.repondre(id, accept);
}

/// Réponse de l'utilisateur à une offre de fichier de GROUPE entrante.
pub fn respond_gfile(settings: &Settings, id: u64, accept: bool) {
    settings.offres_groupe.repondre(id, accept);
}

/// Fournisseur TLS de TOUS les endpoints de l'app : celui du preset (ring), avec les groupes
/// d'échange de clés réduits à `[X25519MLKEM768, X25519, P-256]`.
///
/// Pourquoi pas P-384 : depuis rustls 0.23.49, le SERVEUR choisit le groupe par un rang fixe
/// (hybrides post-quantiques, puis P-384/P-521/X448, puis X25519/P-256 ; `NamedGroup::rank`),
/// et non plus par l'ordre du fournisseur. Un serveur qui propose P-384 répond donc par un
/// HelloRetryRequest à tout client qui envoie d'abord une part X25519, c'est-à-dire à toute la
/// 0.38. Or un client iroh 0.98 ne survit pas à un HelloRetryRequest : le `Router` d'iroh lit
/// l'ALPN trop tôt et coupe la connexion (« No ALPN available »). Mesuré sur le banc mixte du
/// 2026-12-12 : un client 0.38 vers une build iroh 1.7 échoue avec P-384, passe sans. La 0.38
/// compose encore cette version sur la présence (`/0`, seul ALPN commun) et doit y recevoir une
/// réponse propre. Gardé par les tests `t1_`.
///
/// Couche 1 (post-quantique) : X25519MLKEM768 en tête, l'implémentation de noq (le QUIC d'iroh)
/// sur RustCrypto `ml-kem`, pur Rust, sans aws-lc. Le serveur rustls le classe au rang 0 : deux
/// pairs de cette version le négocient toujours. X25519 juste derrière : rustls en tire une seconde
/// part, gratuite (la moitié classique de l'hybride), qu'un pair classique (la 0.38, qui n'a plus en
/// commun avec nous que la présence) choisit directement, sans HelloRetryRequest. Garde : `t5_le_fournisseur_offre_l_hybride_en_tete_sans_p384`, T1-T6.
///
/// Suites : AES-256-GCM d'abord. AES-128-GCM reste dans la liste UNIQUEMENT parce que QUIC
/// protège ses paquets Initial avec elle (RFC 9001 §5.2, clés dérivées d'un identifiant de
/// connexion public, donc sans valeur de confidentialité) et que noq refuse un fournisseur qui ne
/// l'a pas (`initial_suite_from_provider`). Le serveur suit l'ordre du client et tous les clients
/// honnêtes, 0.38 comprise, mettent AES-256 en tête : seul un pair modifié pourrait négocier
/// AES-128, et iroh n'expose ni `ignore_client_order` ni la suite négociée pour l'empêcher. Les
/// suites TLS 1.2 gardées (AES-256 seulement) ne servent qu'à l'HTTPS des relais et de pkarr :
/// les pairs sont en TLS 1.3 seul. ChaCha20 est retiré.
///
/// `ring::default_provider()` est déprécié depuis rustls 0.23.48 parce qu'il n'a pas de
/// post-quantique ; seuls ses suites et son fournisseur de clés servent ici.
#[allow(deprecated)]
pub(crate) fn fournisseur_tls() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::{default_provider, kx_group};
    use rustls::CipherSuite as C;
    let base = default_provider();
    let rang = |s: &rustls::SupportedCipherSuite| match s.suite() {
        C::TLS13_AES_256_GCM_SHA384 => Some(0),
        C::TLS13_AES_128_GCM_SHA256 => Some(1),
        C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => Some(2),
        C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Some(3),
        _ => None,
    };
    let mut cipher_suites: Vec<_> = base.cipher_suites.iter().copied().filter(|s| rang(s).is_some()).collect();
    cipher_suites.sort_by_key(|s| rang(s));
    std::sync::Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![noq::crypto::rustls::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1],
        cipher_suites,
        ..base
    })
}

/// Réglages TLS de tout endpoint pair-à-pair, partagés par la production et les tests.
///
/// `max_tls_tickets(0)` : aucun cache de session TLS côté client. Ce cache retient, par pair, le
/// groupe choisi la dernière fois (« indice ») et rustls n'envoie ensuite QUE la part de ce
/// groupe. Un ami resté en 0.38 laisse l'indice X25519 (une sonde de présence suffit) ; une fois
/// à jour, il répond par un HelloRetryRequest (aller-retour de plus), et l'inverse vaut pour un
/// ami qui redescend. Un
/// client qui envoie un SNI (iroh 0.98) perd même la connexion : noq signale le handshake prêt
/// dès le premier ClientHello, avant que l'ALPN soit choisi, et le `Router` abandonne. Depuis
/// rustls 0.23.49, une taille de 1 garde encore un pair (`limited_cache.rs`) : seul 0 supprime
/// l'indice (témoin `l1_temoin_rustls_garde_l_indice_a_1_et_aucun_a_0`, régression T6).
/// Effets de bord voulus : plus de reprise de session ni de 0-RTT (ghost link n'utilise ni
/// l'une ni l'autre), donc plus de ticket de session lisible dans le ClientHello, que les paquets
/// Initial ne protègent pas. Chaque connexion refait une poignée de main complète.
pub(crate) fn regler_tls(b: iroh::endpoint::Builder) -> iroh::endpoint::Builder {
    b.crypto_provider(fournisseur_tls()).max_tls_tickets(0)
}

/// Groupe d'échange de clés que la poignée de main TLS de cette connexion a négocié. `None` si
/// noq ne le donne pas, ce qui arriverait si la version de noq tirée par iroh divergeait de la
/// nôtre (le downcast échouerait) : les tests `t1_quic_` le verraient.
pub(crate) fn groupe_negocie(c: &Connection) -> Option<rustls::NamedGroup> {
    c.handshake_data()?
        .downcast::<noq::crypto::rustls::HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

/// Couche 1 : quel échange de clés protège une connexion, pour l'UI (`ghost-tls`). C'est la
/// preuve par connexion : un pair qui parle notre protocole sans offrir l'hybride (client modifié :
/// aucune version publiée ne sert `/1` sans lui) négocie X25519, classique, et l'UI le dit au lieu
/// de laisser croire que tout est post-quantique.
#[derive(Clone, serde::Serialize)]
pub(crate) struct EtatTls {
    pub peer: String,
    /// Nom du groupe négocié (`X25519MLKEM768`, `X25519`…), ou « inconnu ».
    pub groupe: String,
    /// Le groupe résiste-t-il à un ordinateur quantique (classement de rustls) ?
    pub pq: bool,
    /// « session » (1-à-1) ou « groupe » (maillage).
    pub portee: &'static str,
}

pub(crate) fn etat_tls(peer: String, groupe: Option<rustls::NamedGroup>, portee: &'static str) -> EtatTls {
    EtatTls {
        peer,
        groupe: groupe.map_or_else(|| "inconnu".to_string(), |g| format!("{g:?}")),
        pq: groupe.is_some_and(|g| g.post_quantum_secure()),
        portee,
    }
}

fn signaler_tls(s: &dyn Signaler, lien: &Lien, portee: &'static str) {
    let c = lien.connexion();
    s.signaler("ghost-tls", serde_json::json!(etat_tls(c.remote_id().to_string(), groupe_negocie(c), portee)));
}

/// Résolveur DNS de l'endpoint : celui du système, et rien d'autre tant qu'il donne des serveurs.
///
/// Par défaut, iroh 1.x ajoute un second niveau, les résolveurs publics de Cloudflare, Google et
/// Quad9, interrogés dès que les serveurs du système échouent : trois tiers de plus verraient
/// quels codes l'utilisateur cherche. `IfSystemEmpty` reproduit la 0.38 (iroh 0.98) : le repli
/// ne sert que si la configuration du système ne donne aucun serveur (design v0.39 §7.5).
fn resolveur_dns() -> iroh::dns::DnsResolver {
    iroh::dns::DnsResolver::builder()
        .with_system_defaults()
        .with_fallback_mode(iroh::dns::FallbackMode::IfSystemEmpty)
        .build()
}

/// Inactivité au bout de laquelle QUIC déclare la connexion morte (aucun paquet reçu, pas même
/// un accusé de keep-alive). Une coupure réseau plus courte ne coupe rien : le ratchet de session
/// attend donc l'accusé d'un pas PLUS longtemps (`tunnel::ratchet::DELAI_CONTROLE`).
pub(crate) const INACTIVITE_MAX_QUIC: std::time::Duration = std::time::Duration::from_secs(180);

/// Couche 6, mode « sans relais » : posé une fois au démarrage (`main.rs`, avant `start`). Les
/// points d'accès se construisent selon lui ; le changer demande de relancer l'app (iroh ne sait
/// pas retirer son transport relais d'un point d'accès vivant).
static SANS_RELAIS: AtomicBool = AtomicBool::new(false);

pub fn regler_sans_relais(actif: bool) {
    SANS_RELAIS.store(actif, Ordering::SeqCst);
}

/// Vrai si CE processus a démarré sans relais.
pub fn sans_relais() -> bool {
    SANS_RELAIS.load(Ordering::SeqCst)
}

/// Mode « sans relais » : plus aucun paquet par les relais n0, pas même la mise en relation. Le
/// relais ne voit plus ni la présence, ni qui joint qui, ni les volumes. En échange :
/// - l'annuaire n0 reçoit et publie nos adresses IP (réseau local compris) à la place de l'URL du
///   relais, sinon personne ne nous trouverait par notre code. Le filtre par défaut de l'éditeur
///   pkarr (`relay_only`) publierait un enregistrement VIDE, d'où `ip_only` ;
/// - sans relais, pas de percée de NAT (elle passe par une connexion déjà établie) : il faut que
///   l'un des deux pairs soit joignable directement : même réseau local, port ouvert par sa box à la
///   demande d'iroh (UPnP, une fois par lancement), ou adresse publique portée par le PC. Une
///   redirection réglée à la main ne suffit pas : `build_endpoint` ne fixe aucun port, il change à
///   chaque lancement, et sans relais iroh n'apprend pas l'adresse publique de la box ;
/// - on ne joint plus un pair qui ne publie que son relais (un pair en mode normal) ; lui peut
///   encore nous joindre, si nous sommes joignables directement ;
/// - le code du moment et le code permanent publient la même adresse, ce qui les relie.
/// L'annuaire voit toujours qui cherche qui : ce mode ne cache rien au DNS.
fn sans_relais_n0(b: iroh::endpoint::Builder) -> iroh::endpoint::Builder {
    use iroh::address_lookup::{AddrFilter, DnsAddressLookup, PkarrPublisher, PkarrResolver};
    b.relay_mode(iroh::RelayMode::Disabled)
        .clear_address_lookup()
        .address_lookup(PkarrPublisher::n0_dns().addr_filter(AddrFilter::ip_only()))
        .address_lookup(PkarrResolver::n0_dns())
        .address_lookup(DnsAddressLookup::n0_dns())
}

/// Réglages QUIC de tous les endpoints : fenêtres élargies pour viser ~1 Gbps.
fn reglages_quic() -> iroh::endpoint::QuicTransportConfig {
    iroh::endpoint::QuicTransportConfig::builder()
        .stream_receive_window(iroh::endpoint::VarInt::from_u32(16 * 1024 * 1024))
        .receive_window(iroh::endpoint::VarInt::from_u32(64 * 1024 * 1024))
        .send_window(64 * 1024 * 1024)
        // Gros transferts : un fichier de 30 Go+ est haché (SHA-256) en entier AVANT
        // d'ouvrir le moindre flux ; sans keep-alive, la connexion reste inactive
        // pendant ce calcul et l'idle-timeout par défaut la coupe → l'envoi échoue.
        // Keep-alive 10 s + idle-timeout généreux (3 min) gardent la connexion vivante.
        .keep_alive_interval(std::time::Duration::from_secs(10))
        .max_idle_timeout(Some(INACTIVITE_MAX_QUIC.try_into().unwrap()))
        .build()
}

/// Construit un endpoint iroh.
async fn build_endpoint(secret: SecretKey) -> anyhow::Result<Endpoint> {
    let b = regler_tls(Endpoint::builder(presets::N0));
    let b = if sans_relais() { sans_relais_n0(b) } else { b };
    b.secret_key(secret)
        .transport_config(reglages_quic())
        .dns_resolver(resolveur_dns())
        .bind()
        .await
        .map_err(|e| anyhow::anyhow!("bind iroh: {e}"))
}

/// Les protocoles que sert chaque point d'accès. Groupe et appairage : identité PERMANENTE seulement
/// (un groupe n'a de sens qu'entre identités épinglées, et l'appairage épingle le code permanent).
/// Servis sur le code du moment, ils laissaient qui le connaît entrer dans le maillage (audit 2026-11).
fn servir(
    endpoint: &Endpoint,
    eph: bool,
    session: impl ProtocolHandler,
    presence: impl ProtocolHandler,
    groupe: impl ProtocolHandler,
    appairage: impl ProtocolHandler,
) -> Router {
    let routeur = Router::builder(endpoint.clone()).accept(ALPN, session).accept(PRESENCE_ALPN, presence);
    if eph {
        return routeur.spawn();
    }
    routeur.accept(GROUP_ALPN, groupe).accept(APPAIRAGE_ALPN, appairage).spawn()
}

/// Démarre le Router (protocoles fichier/chat/voix + présence) sur un endpoint.
#[allow(clippy::too_many_arguments)]
fn build_router(
    endpoint: &Endpoint,
    app: &AppHandle,
    slot: &Slot,
    recv_cancel: &Arc<AtomicBool>,
    settings: &Settings,
    incoming: &Incoming,
    mesh: &Mesh,
    video_rx: &VideoRx,
    me: &str,
    eph: bool,
    securite: &Arc<Securite>,
    masques: &Arc<Masques>,
) -> Router {
    let id_local = *endpoint.id().as_bytes();
    servir(
        endpoint,
        eph,
        Ghost {
            app: app.clone(),
            slot: slot.clone(),
            recv_cancel: recv_cancel.clone(),
            settings: settings.clone(),
            incoming: incoming.clone(),
            eph,
            securite: securite.clone(),
            masques: masques.clone(),
            id_local,
        },
        Presence {
            settings: settings.clone(),
        },
        GroupHandler {
            app: app.clone(),
            mesh: mesh.clone(),
            settings: settings.clone(),
            video_rx: video_rx.clone(),
            me: me.to_string(),
            securite: securite.clone(),
            id_local,
        },
        AppairageHandler { app: app.clone(), securite: securite.clone(), id_local },
    )
}

// ===== Maillage de groupe (chat à plusieurs) =====

#[derive(Clone)]
pub struct GroupHandler {
    pub app: AppHandle,
    pub mesh: Mesh,
    pub settings: Settings,
    pub video_rx: VideoRx,
    /// Notre code PERMANENT : sert au départage d'une numérotation croisée (mesh_admit).
    pub me: String,
    pub securite: Arc<Securite>,
    pub id_local: [u8; 32],
}
impl std::fmt::Debug for GroupHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupHandler")
    }
}
impl ProtocolHandler for GroupHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let peer = connection.remote_id().to_string();
        // Le maillage de groupe n'accepte que les amis connus.
        if self.settings.refuser(&connection, true).is_some() {
            return Ok(());
        }
        let Some((lien, issue)) = self.securite.accueillir(&self.app, connection, GROUP_ALPN, self.id_local, false, PremierContact::Retenir).await else {
            return Ok(());
        };
        // Le maillage n'admet que des identités vérifiées (pas d'anonyme, pas d'appairage).
        if issue.mode != Mode::Identifie {
            lien.close(0u32.into(), b"tunnel:mode");
            return Ok(());
        }
        match admettre_membre(&self.securite, &self.settings, &self.mesh, &peer, &lien, false, &self.me).await {
            Ok(token) => {
                run_mesh_conn(Arc::new(self.app.clone()), self.mesh.clone(), self.settings.clone(), self.video_rx.clone(), peer, lien, token).await
            }
            // Retiré des amis pendant la poignée de main.
            Err(HorsMaillage::PasAmi) => lien.close(0u32.into(), b"not-a-friend"),
            Err(HorsMaillage::PasAppaire) => lien.close(0u32.into(), FERMETURE_NON_APPAIRE),
            // Numérotation croisée perdue au départage : l'autre sens est la connexion gardée.
            Err(HorsMaillage::Doublon) => lien.close(0u32.into(), b"duplicate"),
        }
        Ok(())
    }
}

/// Appairage en personne (couche 8) : une poignée de main en mode appairage, puis plus rien. Le
/// code affiché (`Securite::afficher_code`) désigne le pair attendu : sans lui, la poignée de main
/// est refusée (« appairage-non-attendu »).
#[derive(Clone)]
pub struct AppairageHandler {
    pub app: AppHandle,
    pub securite: Arc<Securite>,
    pub id_local: [u8; 32],
}
impl std::fmt::Debug for AppairageHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppairageHandler")
    }
}
impl ProtocolHandler for AppairageHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.securite.accueillir_appairage(&self.app, connection, self.id_local).await;
        Ok(())
    }
}

/// Lit exactement `n` octets annoncés par le pair. Le tampon grandit au rythme des octets REÇUS
/// (au plus deux fois ce qui est arrivé) : avant, 4 octets d'en-tête lp32 faisaient réserver les
/// 512 Kio annoncés, et un pair qui ouvrait 100 flux sans rien envoyer d'autre faisait réserver
/// 50 Mio par connexion (trouvé à l'audit de la couche 9).
async fn lire_exactement<R: AsyncReadExt + Unpin>(recv: &mut R, n: usize) -> anyhow::Result<Vec<u8>> {
    let mut b = Vec::with_capacity(n.min(16 * 1024));
    while b.len() < n {
        if b.len() == b.capacity() {
            // Doubler, jamais au-delà de `n`. `read_to_end` réservait encore AVANT de constater la
            // fin du flux : un message de 512 Kio pile finissait dans un tampon de 1 Mio.
            b.reserve_exact((n - b.len()).min(b.capacity()));
        }
        // Lit dans la capacité libre (non initialisée, rien n'est remis à zéro), au plus ce qui manque.
        if (&mut *recv).take((n - b.len()) as u64).read_buf(&mut b).await? == 0 {
            anyhow::bail!("flux tronqué : {} octets sur {n}", b.len());
        }
    }
    Ok(b)
}

async fn read_lp16<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<String> {
    let mut l = [0u8; 2];
    recv.read_exact(&mut l).await?;
    let b = lire_exactement(recv, u16::from_be_bytes(l) as usize).await?;
    Ok(String::from_utf8_lossy(&b).to_string())
}
async fn read_lp32<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<String> {
    let mut l = [0u8; 4];
    recv.read_exact(&mut l).await?;
    let n = u32::from_be_bytes(l) as usize;
    if n > LP32_MAX {
        anyhow::bail!("message trop long");
    }
    let b = lire_exactement(recv, n).await?;
    Ok(String::from_utf8_lossy(&b).to_string())
}
/// Plus long texte d'un message de groupe (chat, liste de membres, signal WebRTC).
const LP32_MAX: usize = 512 * 1024;

// ---- Lecteurs de fil -------------------------------------------------------------------
// Couche 9 : chaque format reçu d'un pair est lu par UNE fonction, sans état, qui borne ce
// qu'elle alloue AVANT d'allouer. net_fuzz.rs les fuzze telles quelles (le code de production).

/// Délai pour recevoir un en-tête : l'émetteur l'écrit d'un bloc en ouvrant le flux. Sans lui, un
/// flux ouvert puis laissé muet gardait sa tâche, et sa place parmi les 100 flux de la connexion,
/// aussi longtemps qu'elle (audit 2026-11). PLUS que l'inactivité QUIC : après une coupure réseau, un flux
/// est annoncé avant que ses premiers octets soient retransmis, il n'est pas muet pour autant. Il ne couvre
/// pas la suite (octets d'un fichier, images d'une vidéo), qui a ses propres règles.
const DELAI_ENTETE: std::time::Duration = std::time::Duration::from_secs(INACTIVITE_MAX_QUIC.as_secs() + 30);

/// Borne la lecture d'un en-tête à `DELAI_ENTETE`. `Err` : le pair s'est tu. L'horloge n'est touchée
/// que si la lecture attend : celles des cellules et du fuzzing se font en mémoire.
#[allow(clippy::redundant_async_block)]
async fn a_temps<T>(lecture: impl std::future::Future<Output = T>) -> anyhow::Result<T> {
    tokio::select! {
        biased;
        lu = lecture => Ok(lu),
        _ = async { tokio::time::sleep(DELAI_ENTETE).await } => anyhow::bail!("en-tête incomplet après {} s", DELAI_ENTETE.as_secs()),
    }
}

/// Octet de type, en tête de chaque flux entrant. `None` : flux coupé, ou muet.
async fn lire_type<R: AsyncReadExt + Unpin>(recv: &mut R) -> Option<u8> {
    let mut kind = [0u8; 1];
    a_temps(recv.read_exact(&mut kind)).await.ok()?.ok()?;
    Some(kind[0])
}

/// Plafond d'un message 1-à-1 (KIND_CHAT).
pub(crate) const CHAT_MAX: usize = 256 * 1024;

/// En-tête d'une offre de fichier, même format en 1-à-1 (KIND_FILE) et en groupe (GKIND_GFILE) :
/// `[u64 id][u16 nom_len][nom][u64 taille][u8 nflux]`. Le nom rendu est ASSAINI.
/// `nflux` fait partie du format mais n'est pas utilisé : la réception suit les flux réels.
/// L'empreinte du fichier vient après l'accord, sur le même flux : voir `lire_empreinte`.
#[derive(Debug)]
struct EnteteOffre {
    id: u64,
    nom: String,
    taille: u64,
}

async fn lire_entete_offre<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<EnteteOffre> {
    a_temps(async {
        let mut b8 = [0u8; 8];
        recv.read_exact(&mut b8).await?;
        let id = u64::from_be_bytes(b8);
        let mut l2 = [0u8; 2];
        recv.read_exact(&mut l2).await?;
        let nbuf = lire_exactement(recv, u16::from_be_bytes(l2) as usize).await?;
        recv.read_exact(&mut b8).await?;
        let taille = u64::from_be_bytes(b8);
        let mut nflux = [0u8; 1];
        recv.read_exact(&mut nflux).await?;
        Ok(EnteteOffre { id, nom: sanitize(&String::from_utf8_lossy(&nbuf)), taille })
    })
    .await?
}

/// Un signe de vie toutes les vingt secondes (`SIGNE_DE_VIE`), cela fait vingt-trois jours de calcul. Un pair qui en enverrait sans
/// fin occuperait un cœur de ce PC, et « Annuler » n'aurait plus la main.
const SIGNES_AU_PLUS: u64 = 100_000;

/// Ce que l'expéditeur écrit sur le flux de l'offre une fois l'accord reçu, jamais avant : un octet nul de temps en temps tant que
/// son calcul avance (`signes` les compte), puis `[1][32 empreinte SHA-256 du fichier]`. Sans délai propre : `attendre_les_octets`
/// juge du silence.
async fn lire_empreinte<R: AsyncReadExt + Unpin>(controle: &mut R, signes: &AtomicU64) -> std::io::Result<[u8; 32]> {
    loop {
        match controle.read_u8().await? {
            0 if signes.fetch_add(1, Ordering::SeqCst) < SIGNES_AU_PLUS => {}
            1 => break,
            _ => return Err(std::io::ErrorKind::InvalidData.into()),
        }
    }
    let mut empreinte = [0u8; 32];
    controle.read_exact(&mut empreinte).await?;
    Ok(empreinte)
}

/// En-tête d'un flux de données, même format en 1-à-1 (KIND_FDATA) et en groupe (GKIND_GFDATA) :
/// `[u64 id][u64 offset][u64 len]`. La plage est validée par l'appelant contre la taille ACCEPTÉE.
async fn lire_entete_donnees<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<(u64, u64, u64)> {
    a_temps(async {
        let mut b = [0u8; 8];
        recv.read_exact(&mut b).await?;
        let id = u64::from_be_bytes(b);
        recv.read_exact(&mut b).await?;
        let offset = u64::from_be_bytes(b);
        recv.read_exact(&mut b).await?;
        Ok((id, offset, u64::from_be_bytes(b)))
    })
    .await?
}

/// Message 1-à-1 (KIND_CHAT) : `[u16 nom_len][nom][u32 texte_len ≤ 256 Kio][texte]`.
async fn lire_chat<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<(String, String)> {
    let mut l2 = [0u8; 2];
    recv.read_exact(&mut l2).await?;
    let nbuf = lire_exactement(recv, u16::from_be_bytes(l2) as usize).await?;
    let mut l4 = [0u8; 4];
    recv.read_exact(&mut l4).await?;
    let len = u32::from_be_bytes(l4) as usize;
    if len > CHAT_MAX {
        anyhow::bail!("message trop long");
    }
    let tbuf = lire_exactement(recv, len).await?;
    Ok((String::from_utf8_lossy(&nbuf).to_string(), String::from_utf8_lossy(&tbuf).to_string()))
}

/// Demande ou acceptation d'ami (KIND_FREQ / KIND_FACCEPT) : `[u16 nom_len][nom]` puis, depuis
/// 0.14.1, `[u16 code_len][code permanent]`, best-effort (un ancien pair n'envoie pas de code).
/// Comportement d'origine conservé : une lecture ratée rend des chaînes vides et l'événement part
/// quand même, car il porte `from`, la seule identité authentifiée.
async fn lire_demande_ami<R: AsyncReadExt + Unpin>(recv: &mut R) -> (String, String) {
    async {
        let mut l2 = [0u8; 2];
        recv.read_exact(&mut l2).await?;
        let nbuf = lire_exactement(recv, u16::from_be_bytes(l2) as usize).await?;
        let name = String::from_utf8_lossy(&nbuf).to_string();
        let mut code = String::new();
        let mut c2 = [0u8; 2];
        if recv.read_exact(&mut c2).await.is_ok() {
            if let Ok(cbuf) = lire_exactement(recv, u16::from_be_bytes(c2) as usize).await {
                code = String::from_utf8_lossy(&cbuf).to_string();
            }
        }
        anyhow::Ok((name, code))
    }
    .await
    .unwrap_or_default()
}

/// Messages de groupe sans pièce jointe : des champs lp16/lp32 (et un octet pour la présence
/// vocale). Image, fichier et vidéo ont leur propre lecteur.
#[derive(Debug, PartialEq)]
enum MessageGroupe {
    Chat { gid: String, auteur: String, texte: String },
    Invitation { gid: String, nom: String, membres: String },
    Appel { gid: String },
    Signal { donnees: String },
    Membres { gid: String, nom: String, membres: String },
    Exclusion { gid: String, cible: String, votant: String },
    PresenceVocale { gid: String, en_appel: bool },
}

/// `None` : `kind` n'est pas un message simple, et rien n'a été lu. `Some(Err)` : message
/// tronqué ou hors bornes, ignoré comme avant.
async fn lire_message_groupe<R: AsyncReadExt + Unpin>(kind: u8, recv: &mut R) -> Option<anyhow::Result<MessageGroupe>> {
    if !matches!(kind, GKIND_CHAT | GKIND_INVITE | GKIND_CALL | GKIND_SIGNAL | GKIND_GMEMBERS | GKIND_KICK | GKIND_VOICE) {
        return None;
    }
    Some(
        a_temps(async {
            Ok(match kind {
                GKIND_CHAT => {
                    let gid = read_lp16(recv).await?;
                    let auteur = read_lp16(recv).await?;
                    MessageGroupe::Chat { gid, auteur, texte: read_lp32(recv).await? }
                }
                GKIND_INVITE => {
                    let gid = read_lp16(recv).await?;
                    let nom = read_lp16(recv).await?;
                    MessageGroupe::Invitation { gid, nom, membres: read_lp32(recv).await? }
                }
                GKIND_CALL => MessageGroupe::Appel { gid: read_lp16(recv).await? },
                GKIND_SIGNAL => MessageGroupe::Signal { donnees: read_lp32(recv).await? },
                GKIND_GMEMBERS => {
                    // Sync de roster : un membre a ajouté des gens → l'UI fait l'union.
                    let gid = read_lp16(recv).await?;
                    let nom = read_lp16(recv).await?;
                    MessageGroupe::Membres { gid, nom, membres: read_lp32(recv).await? }
                }
                GKIND_KICK => {
                    // Un vote d'exclusion : [gid][cible][votant]. L'UI tallie et applique.
                    let gid = read_lp16(recv).await?;
                    let cible = read_lp16(recv).await?;
                    MessageGroupe::Exclusion { gid, cible, votant: read_lp16(recv).await? }
                }
                GKIND_VOICE => {
                    // [u16 gid][u8 inCall] : présence dans le vocal du groupe.
                    let gid = read_lp16(recv).await?;
                    let mut f = [0u8; 1];
                    recv.read_exact(&mut f).await?;
                    MessageGroupe::PresenceVocale { gid, en_appel: f[0] == 1 }
                }
                _ => anyhow::bail!("type de message de groupe inattendu"),
            })
        })
        .await
        .flatten(),
    )
}

/// Événement Tauri d'un message de groupe : nom et charge JSON INCHANGÉS depuis la 0.38
/// (contrat avec l'UI, vérifié par un test). `from` = remote_id, l'identité authentifiée.
fn evenement_groupe(m: MessageGroupe, from: &str) -> (&'static str, serde_json::Value) {
    use serde_json::json;
    match m {
        MessageGroupe::Chat { gid, auteur, texte } => ("ghost-gchat", json!({ "group": gid, "author": auteur, "text": texte, "from": from })),
        MessageGroupe::Invitation { gid, nom, membres } => ("ghost-ginvite", json!({ "id": gid, "name": nom, "members": membres, "from": from })),
        MessageGroupe::Appel { gid } => ("ghost-gcall", json!({ "group": gid, "from": from })),
        MessageGroupe::Signal { donnees } => ("ghost-signal", json!({ "from": from, "data": donnees })),
        MessageGroupe::Membres { gid, nom, membres } => ("ghost-gmembers", json!({ "group": gid, "name": nom, "members": membres, "from": from })),
        MessageGroupe::Exclusion { gid, cible, votant } => ("ghost-kick", json!({ "group": gid, "target": cible, "voter": votant, "from": from })),
        MessageGroupe::PresenceVocale { gid, en_appel } => ("ghost-voice-presence", json!({ "group": gid, "code": from, "inCall": en_appel })),
    }
}

/// Champ d'une trame : chaîne précédée de sa longueur sur 2 ou 4 octets, ou octet seul.
enum Champ<'a> {
    Court(&'a str),
    Long(&'a str),
    Octet(u8),
}

/// Trame d'un petit message : `type ‖ champs`, telle que la relisent les lecteurs de fil. Elle
/// est construite en entier AVANT de partir : écrite morceau par morceau, elle ferait autant
/// d'enregistrements, dont le nombre et les tailles se lisent sur la ligne (couche 6). Un champ
/// trop long est refusé ici, où l'erreur se voit, plutôt qu'ignoré en silence par celui qui reçoit.
fn trame(kind: u8, champs: &[Champ]) -> anyhow::Result<Trame> {
    let taille = 1 + champs
        .iter()
        .map(|c| match c {
            Champ::Court(s) => 2 + s.len(),
            Champ::Long(s) => 4 + s.len(),
            Champ::Octet(_) => 1,
        })
        .sum::<usize>();
    let mut t = Zeroizing::new(Vec::with_capacity(taille));
    t.push(kind);
    for c in champs {
        match *c {
            Champ::Court(s) => {
                let n = u16::try_from(s.len()).map_err(|_| anyhow::anyhow!("champ trop long ({} octets, 65 535 au plus)", s.len()))?;
                t.extend_from_slice(&n.to_be_bytes());
                t.extend_from_slice(s.as_bytes());
            }
            Champ::Long(s) => {
                anyhow::ensure!(s.len() <= LP32_MAX, "message trop long ({} Kio au plus)", LP32_MAX / 1024);
                t.extend_from_slice(&(s.len() as u32).to_be_bytes());
                t.extend_from_slice(s.as_bytes());
            }
            Champ::Octet(o) => t.push(o),
        }
    }
    Ok(t)
}

impl MessageGroupe {
    /// La trame que `lire_message_groupe` relit à l'identique (vérifié par un test).
    fn trame(&self) -> anyhow::Result<Trame> {
        use Champ::{Court, Long, Octet};
        match self {
            Self::Chat { gid, auteur, texte } => trame(GKIND_CHAT, &[Court(gid), Court(auteur), Long(texte)]),
            Self::Invitation { gid, nom, membres } => trame(GKIND_INVITE, &[Court(gid), Court(nom), Long(membres)]),
            Self::Appel { gid } => trame(GKIND_CALL, &[Court(gid)]),
            Self::Signal { donnees } => trame(GKIND_SIGNAL, &[Long(donnees)]),
            Self::Membres { gid, nom, membres } => trame(GKIND_GMEMBERS, &[Court(gid), Court(nom), Long(membres)]),
            Self::Exclusion { gid, cible, votant } => trame(GKIND_KICK, &[Court(gid), Court(cible), Court(votant)]),
            Self::PresenceVocale { gid, en_appel } => trame(GKIND_VOICE, &[Court(gid), Octet(u8::from(*en_appel))]),
        }
    }
}

/// Image inline : `type ‖ champs ‖ [u32 taille][octets]`, d'un seul tenant pour partir en UNE
/// écriture. Une image ne passe pas par les cellules : sa taille se voit (limite dite).
fn trame_image(kind: u8, champs: &[&str], data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let taille = u32::try_from(data.len()).ok().filter(|_| data.len() <= MAX_IMG_WIRE).ok_or_else(|| anyhow::anyhow!("image trop lourde ({} Mio au plus)", MAX_IMG_WIRE >> 20))?;
    let mut t = Vec::with_capacity(1 + champs.iter().map(|c| 2 + c.len()).sum::<usize>() + 4 + data.len());
    t.push(kind);
    for c in champs {
        let n = u16::try_from(c.len()).map_err(|_| anyhow::anyhow!("champ trop long ({} octets, 65 535 au plus)", c.len()))?;
        t.extend_from_slice(&n.to_be_bytes());
        t.extend_from_slice(c.as_bytes());
    }
    t.extend_from_slice(&taille.to_be_bytes());
    t.extend_from_slice(data);
    Ok(t)
}

async fn ouvrir_un_flux(lien: &Lien) -> anyhow::Result<(Envoi, Reception)> {
    lien.open_bi().await.map_err(|e| anyhow::anyhow!("ouverture du flux: {e}"))
}

/// Écrit une trame sur un flux à elle, en une écriture, puis ferme le flux. Rendu fermé : `Envoi::arrive` dit s'il est arrivé.
async fn ecrire_sur_un_flux(lien: &Lien, trame: &[u8]) -> anyhow::Result<Envoi> {
    let (mut send, _retour) = ouvrir_un_flux(lien).await?;
    send.write_all(trame).await.map_err(echec_d_envoi)?;
    send.shutdown().await.map_err(echec_d_envoi)?;
    Ok(send)
}

/// Liens du maillage vers ceux des membres donnés qui sont reliés, chacun avec son code.
fn liens_du_groupe(mesh: &Mesh, members: &[String]) -> Vec<(String, Lien)> {
    let m = mesh.lock().unwrap_or_else(|e| e.into_inner());
    members
        .iter()
        .filter_map(|code| {
            let code = code.trim();
            m.get(code).map(|e| (code.to_string(), e.conn.clone()))
        })
        .collect()
}

/// Contrat avec l'interface (`diffusion-logique.ts`), qui en fait une phrase.
const PERSONNE_RELIEE: &str = "personne d'autre n'est relié à toi";

/// Ce que l'utilisateur lit quand rien ne part au groupe, faute de membre relié. « Relié », pas « en ligne » : le
/// maillage ne dit rien de plus. « N'accepter que mes amis appairés » y est nommé s'il écarte des amis du groupe :
/// même en ligne, ils ne sont pas reliés (`composer_membre`, `admettre_membre`).
pub async fn personne_reliee(settings: &Settings, securite: &Securite, members: &[String]) -> String {
    let amis: Vec<EndpointId> = {
        let amis = settings.friends.lock().unwrap_or_else(|e| e.into_inner());
        members.iter().map(|m| m.trim()).filter(|m| amis.contains(*m)).filter_map(|m| m.parse().ok()).collect()
    };
    let mut ecartes = 0;
    for ami in amis {
        ecartes += usize::from(securite.ecarte(ami.as_bytes()).await);
    }
    let reglage = match ecartes {
        0 => String::new(),
        1 => " ; tu n'acceptes que tes amis appairés (Réglages), et un membre ne l'est pas".to_string(),
        n => format!(" ; tu n'acceptes que tes amis appairés (Réglages), et {n} membres ne le sont pas"),
    };
    format!("{PERSONNE_RELIEE}{reglage}")
}

/// Les membres reliés (leurs codes) qui n'ont pas, ou peut-être pas, un message de l'utilisateur : sa bulle les nomme.
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize)]
pub struct Pertes {
    /// Ils ne l'ont pas : leur lien venait de tomber, ou leur application a refusé l'image en route.
    manques: Vec<String>,
    /// C'est parti, et leur lien est tombé avant leur réponse : personne ne sait s'ils l'ont.
    incertains: Vec<String>,
}

/// Où une diffusion au groupe est partie, parmi les membres reliés.
#[derive(Default)]
struct Remise {
    atteints: usize,
    pertes: Pertes,
    /// Le dernier échec.
    echec: Option<String>,
}

impl Remise {
    /// `Ok(false)` : parti, sans qu'on sache s'il est arrivé.
    fn noter(&mut self, code: String, issue: Result<bool, String>) {
        match issue {
            Ok(arrive) => {
                self.atteints += 1;
                if !arrive {
                    self.pertes.incertains.push(code);
                }
            }
            Err(m) => {
                self.pertes.manques.push(code);
                self.echec = Some(m);
            }
        }
    }

    /// Le maillage est « au mieux » : une diffusion n'est une erreur que si elle a échoué chez TOUS les
    /// membres reliés.
    fn au_mieux(self) -> anyhow::Result<Self> {
        match &self.echec {
            Some(m) if self.atteints == 0 => Err(anyhow::anyhow!("message non remis au groupe : {m}")),
            _ => Ok(self),
        }
    }

    /// Un message que l'utilisateur écrit (texte, image) doit partir chez quelqu'un : sans membre relié,
    /// l'interface l'afficherait comme envoyé.
    async fn chez_quelqu_un(self, settings: &Settings, securite: &Securite, members: &[String]) -> anyhow::Result<Pertes> {
        if self.atteints == 0 {
            anyhow::bail!(personne_reliee(settings, securite, members).await);
        }
        Ok(self.pertes)
    }
}

/// Un envoi par membre relié, tous en même temps (chaque lien a son propre rythme).
async fn chez_chacun<F>(mesh: &Mesh, members: &[String], envoyer: impl Fn(Lien) -> F) -> anyhow::Result<Remise>
where
    F: std::future::Future<Output = Result<bool, String>> + Send + 'static,
{
    let envois: Vec<_> = liens_du_groupe(mesh, members).into_iter().map(|(code, lien)| (code, tokio::spawn(envoyer(lien)))).collect();
    let mut remise = Remise::default();
    for (code, e) in envois {
        remise.noter(code, e.await.unwrap_or_else(|_| Err("envoi interrompu".to_string())));
    }
    remise.au_mieux()
}

/// Diffuse une trame aux membres reliés par les cellules de chaque lien. Personne de relié : personne d'atteint, et une trame de
/// service s'arrête là. `conversation` : un message de l'utilisateur, dont on attend que chacun l'ait lu, ou que son lien tombe.
async fn diffuser(mesh: &Mesh, members: &[String], trame: Trame, conversation: bool) -> anyhow::Result<Remise> {
    let trame = Arc::new(trame);
    chez_chacun(mesh, members, |lien| {
        let trame = Arc::clone(&trame);
        async move {
            let issue = if conversation {
                lien.envoyer_trame_lue(&trame, true).await
            } else {
                lien.envoyer_trame(&trame, false).await.map(|()| true)
            };
            issue.map_err(|m| m.to_string())
        }
    })
    .await
}

/// Un message du groupe vient d'arriver ou de partir : la couverture démarre ou se prolonge sur
/// les liens vers TOUS ses membres en ligne. Sans cela, le premier message de chacun se verrait
/// sur ses liens encore muets (couche 6).
pub fn couvrir_le_groupe(mesh: &Mesh, members: &[String]) {
    for (_, lien) in liens_du_groupe(mesh, members) {
        lien.noter_conversation();
    }
}

/// Flux entrant qui porte une cellule (son type est lu) : livre les trames qu'elle complète, dans
/// l'ordre d'envoi. `contexte` : celui de la session 1-à-1 ; `None` : connexion du maillage.
/// L'ordre est tenu pendant tout le traitement, masque compris.
async fn accueillir_cellule(s: &dyn Signaler, lien: &Lien, from: &str, retour: Envoi, recv: &mut Reception, contexte: Option<&ContexteSession>) {
    if let Some((trames, _ordre)) = lien.recevoir_cellule(retour, recv).await {
        for t in trames {
            match contexte {
                Some(c) => traiter_trame_session(s, lien, from, &t, c).await,
                None => traiter_trame_groupe(s, lien, from, &t).await,
            }
        }
    }
}

/// Une trame de la session 1-à-1 arrivée par les cellules. Les événements sont ceux d'avant la
/// couche 6 (contrat avec l'UI) ; un message de l'utilisateur lance la couverture de NOTRE sens,
/// sinon la ligne dirait lequel des deux écrit.
async fn traiter_trame_session(s: &dyn Signaler, lien: &Lien, from: &str, trame: &[u8], contexte: &ContexteSession) {
    let Some((&kind, mut corps)) = trame.split_first() else {
        return;
    };
    let c = contexte;
    match kind {
        KIND_CHAT => {
            if let Ok((name, text)) = lire_chat(&mut corps).await {
                lien.noter_conversation();
                // Session identifiée : le masque décide (un ami qui l'exige refuse le message ordinaire).
                let marque = if c.identifie {
                    let (sort, avis) = c.masques.recevoir_chat(c.pair, lien.stable_id()).await;
                    masque::signaler(s, &c.pair, avis);
                    match sort {
                        SortChat::Afficher { tunnel_seul: true } => "tunnel-seul",
                        SortChat::Afficher { tunnel_seul: false } => "sans",
                        SortChat::Refuser => return,
                    }
                } else {
                    "sans"
                };
                s.signaler("ghost-chat", serde_json::json!({ "name": name, "text": text, "masque": marque }));
            }
        }
        // Les fonctions du masque reçoivent la trame ENTIÈRE, octet de type compris. Un texte lance la
        // couverture comme un message ordinaire (sa longueur est en clair) ; une annonce, jamais.
        KIND_MASQUE if c.identifie => {
            if masque::format::lire_trame(trame).is_ok_and(|t| t.chiffre.len() != masque::format::L_ETAT) {
                lien.noter_conversation();
            }
            let avis = c.masques.recevoir(c.pair, lien.stable_id(), trame).await;
            masque::signaler(s, &c.pair, avis);
            // Après l'affichage, verrou rendu.
            let avis = c.masques.effacer_reception(c.pair).await;
            masque::signaler(s, &c.pair, avis);
        }
        // Session anonyme : jamais affiché, dit une fois par session.
        KIND_MASQUE => {
            if !c.refus_dit.swap(true, Ordering::SeqCst) {
                masque::signaler(s, &c.pair, vec![Avis::RefusAnonyme]);
            }
        }
        KIND_MASQUE_DEFI | KIND_MASQUE_STATUT if c.identifie => {
            let avis = c.masques.recevoir(c.pair, lien.stable_id(), trame).await;
            masque::signaler(s, &c.pair, avis);
        }
        KIND_FREQ | KIND_FACCEPT => {
            let (name, code) = lire_demande_ami(&mut corps).await;
            lien.noter_conversation();
            let ev = if kind == KIND_FREQ { "ghost-freq" } else { "ghost-faccept" };
            // `from` = remote_id : la SEULE identité authentifiée par le TLS.
            // `code` reste auto-déclaré par l'émetteur — il n'est PAS une preuve.
            // TOUS les messages de groupe (GKIND_*) portent déjà `from` ; les
            // demandes d'ami étaient les seules à ne pas le faire, alors que ce
            // sont elles qui alimentent la liste blanche pilotant `allows()` et
            // `GroupHandler::accept`. Un code qui n'en est pas un y vaut un code absent.
            let code = code_du_pair(&code).map(|id| id.to_string()).unwrap_or_default();
            s.signaler(ev, serde_json::json!({ "name": name, "code": code, "from": from }));
        }
        KIND_CALL_START => s.signaler("ghost-call-start", serde_json::json!({})),
        KIND_CALL_STOP => s.signaler("ghost-call-stop", serde_json::json!({})),
        // Image, fichier, poignée applicative : sur leur propre flux, jamais en cellules.
        _ => {}
    }
}

/// Une trame de groupe arrivée par les cellules. Le signal WebRTC n'y passe pas (flux direct).
async fn traiter_trame_groupe(s: &dyn Signaler, lien: &Lien, from: &str, trame: &[u8]) {
    let Some((&kind, mut corps)) = trame.split_first() else {
        return;
    };
    if kind == GKIND_SIGNAL {
        return;
    }
    if let Some(Ok(m)) = lire_message_groupe(kind, &mut corps).await {
        if matches!(m, MessageGroupe::Chat { .. }) {
            lien.noter_conversation();
        }
        let (ev, v) = evenement_groupe(m, from);
        s.signaler(ev, v);
    }
}

/// Budget d'images inline EN VOL, pour tout le processus : trois fois les octets REÇUS de chaque
/// image, tenus jusqu'à la fin de son traitement.
///
/// La borne unitaire (MAX_IMG_WIRE) était correcte mais ne bornait QUE l'image courante :
/// chaque flux bidi est traité dans son propre `tokio::spawn`, et quinn autorise 100 flux
/// bidi concurrents par défaut (iroh ne réduit pas ce réglage). Un pair pouvait donc faire
/// allouer ~100 × 8 Mio d'un coup. 96 Mio = 4 images de 8 Mio réservées ×3 : très au-dessus de
/// tout usage légitime — deux personnes qui collent une image en même temps passent sans s'en
/// apercevoir.
///
/// Ce que l'affichage ajoute n'est PAS dans ce budget : l'image ré-encodée, son base64 et le JSON
/// de l'événement. Deux limites le bornent (reencodage.rs) : une connexion ne ré-encode qu'une
/// image à la fois (`reencoder_a_son_tour`), et un résultat ne dépasse pas `SORTIE_MAX` (48 Mio).
const MAX_IMG_INFLIGHT: u64 = 96 * 1024 * 1024;
static IMG_INFLIGHT: AtomicU64 = AtomicU64::new(0);

/// Réservation RAII : le budget est rendu quoi qu'il arrive (fin normale, `?`, panique).
/// Un fetch_add/fetch_sub manuel oublierait forcément un des chemins de sortie.
struct ImgBudget(u64, Arc<AtomicU64>);

/// Part du budget global qu'UNE connexion peut tenir en vol : 24 Mio = une image de 8 Mio
/// (réservée ×3). Sans ce plafond, un seul pair qui annonce quatre images de 8 Mio puis se tait
/// occupait les 96 Mio pendant 30 s, puis recommençait : toutes les images des autres pairs
/// étaient refusées en silence (reproduit en sandbox, audit 2026-11). Le plafond est par
/// connexion (`run_conn`, `run_mesh_conn`) : il en faut quatre pour assécher le budget global.
const MAX_IMG_PAR_CONNEXION: u64 = 24 * 1024 * 1024;

impl ImgBudget {
    fn acquire(n: u64, quota_connexion: &Arc<AtomicU64>) -> Option<Self> {
        // 1) quota de la connexion
        let mut q = quota_connexion.load(Ordering::SeqCst);
        loop {
            if q + n > MAX_IMG_PAR_CONNEXION {
                return None;
            }
            match quota_connexion.compare_exchange(q, q + n, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(c) => q = c,
            }
        }
        // 2) budget global (rendre le quota si on échoue ici)
        let mut cur = IMG_INFLIGHT.load(Ordering::SeqCst);
        loop {
            if cur + n > MAX_IMG_INFLIGHT {
                quota_connexion.fetch_sub(n, Ordering::SeqCst);
                return None;
            }
            match IMG_INFLIGHT.compare_exchange(cur, cur + n, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(ImgBudget(n, quota_connexion.clone())),
                Err(c) => cur = c,
            }
        }
    }
}
impl Drop for ImgBudget {
    fn drop(&mut self) {
        IMG_INFLIGHT.fetch_sub(self.0, Ordering::SeqCst);
        self.1.fetch_sub(self.0, Ordering::SeqCst);
    }
}

/// Lit une image inline : borne unitaire AVANT allocation, puis réservation du budget
/// global tenue jusqu'à la fin du traitement (l'appelant garde la garde dans son tuple).
async fn read_img_bytes<R: AsyncReadExt + Unpin>(
    recv: &mut R,
    quota_connexion: &Arc<AtomicU64>,
) -> anyhow::Result<(Vec<u8>, ImgBudget)> {
    let mut l = [0u8; 4];
    a_temps(recv.read_exact(&mut l)).await.map_err(|_| RefusImage::TropLente)??;
    let n = u32::from_be_bytes(l) as usize;
    if n == 0 || n > MAX_IMG_WIRE {
        return Err(RefusImage::TropGrande.into()); // borne AVANT alloc
    }
    let budget = ImgBudget::acquire(n as u64 * 3, quota_connexion).ok_or(RefusImage::TropEnVol)?;
    let mut b = vec![0u8; n];
    // Délai OBLIGATOIRE : le budget est retenu pendant toute la lecture. Sans lui, un pair
    // qui annonce 8 Mio puis envoie un octet par seconde assécherait le budget GLOBAL et
    // couperait les images de tout le monde — un déni de service moins cher que celui
    // qu'on corrige. 30 s couvrent très largement 8 Mio sur un lien utilisable.
    tokio::time::timeout(std::time::Duration::from_secs(30), recv.read_exact(&mut b))
        .await
        .map_err(|_| RefusImage::TropLente)??;
    Ok((b, budget))
}
/// Image inline 1-à-1 (KIND_IMG) : `[u16 auteur][u16 nom][u16 mime][u32 octets]`. Le mime annoncé
/// est filtré par liste blanche puis IGNORÉ (le ré-encodage décide du vrai type). La garde de
/// budget rendue doit vivre jusqu'à la fin du traitement de l'image.
async fn lire_image_1a1<R: AsyncReadExt + Unpin>(
    recv: &mut R,
    quota: &Arc<AtomicU64>,
) -> anyhow::Result<(String, String, String, Vec<u8>, ImgBudget)> {
    let champs = async { anyhow::Ok((read_lp16(recv).await?, read_lp16(recv).await?, read_lp16(recv).await?)) };
    let (author, name, mime) = a_temps(champs).await.map_err(|_| RefusImage::TropLente)??;
    if !mime_ok(&mime) {
        anyhow::bail!(RefusImage::Mime);
    }
    let (data, budget) = read_img_bytes(recv, quota).await?;
    Ok((author, name, mime, data, budget))
}

/// Image inline de groupe (GKIND_GIMG) : `[u16 gid]` puis le format 1-à-1.
async fn lire_image_groupe<R: AsyncReadExt + Unpin>(
    recv: &mut R,
    quota: &Arc<AtomicU64>,
) -> anyhow::Result<(String, String, String, String, Vec<u8>, ImgBudget)> {
    let gid = a_temps(read_lp16(recv)).await.map_err(|_| RefusImage::TropLente)??;
    let (author, name, mime, data, budget) = lire_image_1a1(recv, quota).await?;
    Ok((gid, author, name, mime, data, budget))
}

/// Refus VOLONTAIRE d'une image entrante (une limite de ghost link), à distinguer d'une coupure
/// réseau : seul le premier mérite d'être dit à l'utilisateur. Le texte (`Display`) est celui que
/// l'UI affiche entre parenthèses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusImage {
    TropGrande,
    TropEnVol,
    TropLente,
    Mime,
    /// Couche 9 : refusée par le ré-encodage (reencodage.rs), avant d'atteindre la WebView.
    FormatInconnu,
    Demesuree,
    Illisible,
}

impl std::fmt::Display for RefusImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RefusImage::TropGrande => "image trop grande",
            RefusImage::TropEnVol => "trop d'images en vol",
            RefusImage::TropLente => "image trop lente",
            RefusImage::Mime => "mime refusé",
            RefusImage::FormatInconnu => "format d'image non pris en charge",
            RefusImage::Demesuree => "image démesurée",
            RefusImage::Illisible => "image illisible ou forgée",
        })
    }
}

impl From<&crate::reencodage::Refus> for RefusImage {
    fn from(r: &crate::reencodage::Refus) -> Self {
        match r {
            crate::reencodage::Refus::FormatInconnu => RefusImage::FormatInconnu,
            crate::reencodage::Refus::Demesuree(_) => RefusImage::Demesuree,
            crate::reencodage::Refus::Illisible(_) => RefusImage::Illisible,
        }
    }
}

impl std::error::Error for RefusImage {}

/// Le refus volontaire que porte cette erreur, s'il y en a un (une coupure réseau n'en est pas un).
fn extraire_refus(e: &anyhow::Error) -> Option<RefusImage> {
    e.downcast_ref::<RefusImage>().copied()
}

/// Fenêtre minimale entre deux signalements de refus d'image sur une même connexion : un pair qui
/// enchaîne les images refusées ne doit pas inonder l'interface (même logique que le plafond de
/// demandes entrantes : un événement par refus serait le déni de service qu'on évite).
const FENETRE_REFUS_IMAGE: std::time::Duration = std::time::Duration::from_secs(10);

/// Faut-il signaler maintenant ? La fenêtre court depuis le dernier signalement DIT : un
/// signalement étouffé ne la repousse pas.
fn doit_signaler(dernier: &mut Option<std::time::Instant>, maintenant: std::time::Instant, fenetre: std::time::Duration) -> bool {
    match *dernier {
        Some(t) if maintenant.duration_since(t) < fenetre => false,
        _ => {
            *dernier = Some(maintenant);
            true
        }
    }
}

/// Prévient l'UI qu'une image entrante a été refusée par une limite de ghost link. Événement
/// LOCAL : rien ne part sur le fil, l'expéditeur n'est pas prévenu (cela demanderait un changement
/// de protocole). Avant, ce refus était muet — l'image n'arrivait jamais, sans une ligne de Journal.
fn signaler_refus_image(s: &dyn Signaler, limiteur: &StdMutex<Option<std::time::Instant>>, from: &str, e: &anyhow::Error) {
    let Some(refus) = extraire_refus(e) else { return };
    let dit = doit_signaler(&mut limiteur.lock().unwrap_or_else(|e| e.into_inner()), std::time::Instant::now(), FENETRE_REFUS_IMAGE);
    if dit {
        s.signaler("ghost-img-refused", serde_json::json!({ "from": from, "reason": refus.to_string() }));
    }
}

pub fn mime_ok(m: &str) -> bool {
    matches!(m, "image/png" | "image/jpeg" | "image/gif" | "image/webp")
}

/// Seau à jetons du relais vidéo d'UN pair, partagé entre ses flux et ses connexions successives :
/// (budget, dernier refill).
type RelayBudget = Arc<StdMutex<(i64, std::time::Instant)>>;
/// Débit de relais soutenu par pair : SOUS les ~3,5 Mo/s que la WebView sait consommer
/// (mesure exp3), et NETTEMENT AU-DESSUS du flux légitime le plus lourd.
///
/// ⚠️ INVARIANT (régression vécue) : ce seau doit garder une vraie marge au-dessus de
/// `video::MAX_BITRATE_BPS`, sinon il jette des trames — et comme un rejet impose
/// d'attendre la prochaine image CLÉ (la plus grosse, donc rejetée à son tour), le
/// partage devient TOTALEMENT invisible chez les pairs alors que l'émetteur diffuse
/// normalement. C'est exactement ce qui est arrivé quand le passage à 60 fps par défaut
/// a porté le pire cas (1440p60) à 2,25 Mio/s, au ras des 2,5 Mio/s d'alors.
/// Le test `relay_rate_couvre_le_debit_video_max` verrouille cette marge.
const RELAY_RATE: i64 = 3_670_016; // 3,5 Mio/s
const RELAY_BURST: i64 = 8 * 1024 * 1024;

/// Ajoute au seau ce qu'il a gagné depuis son dernier refill, et rend son nouveau niveau.
fn remplir(seau: &mut (i64, std::time::Instant), maintenant: std::time::Instant) -> i64 {
    let gagne = (maintenant.saturating_duration_since(seau.1).as_micros() as i64).saturating_mul(RELAY_RATE) / 1_000_000;
    *seau = ((seau.0 + gagne).min(RELAY_BURST), maintenant);
    seau.0
}

/// Fait payer une image de `len` octets au seau. Faux : il n'a pas de quoi, l'image est à jeter.
fn payer(seau: &mut (i64, std::time::Instant), maintenant: std::time::Instant, len: usize) -> bool {
    let assez = remplir(seau, maintenant) >= len as i64;
    if assez {
        seau.0 -= len as i64;
    }
    assez
}

/// Relaie les images d'un flux vidéo natif entrant vers la WebView (canal binaire).
/// Message poussé au JS : [u8 peer_len][peer][u8 flags][u64 frame_id][octets H.264].
/// Sans canal attaché (UI pas prête), les images sont lues et jetées (drainage).
///
/// Garde-fou anti-flood (même famille que GL-1) : le canal Tauri n'a AUCUNE
/// contre-pression — un pair qui pousse plus vite que ce que la WebView consomme
/// ferait grossir la file du renderer sans limite. Le budget est PARTAGÉ entre les
/// flux d'un même pair (sinon 2 flux = 2× le débit) ; une image au-dessus du budget
/// est lue puis JETÉE, et les deltas suivantes avec elle jusqu'à la prochaine image
/// clé (les relayer donnerait un GOP au référentiel manquant, décodé en bouillie).
async fn recv_video_frames<R: AsyncReadExt + Unpin>(
    from: &str,
    recv: &mut R,
    video_rx: &VideoRx,
    relay_budget: &RelayBudget,
) {
    let peer = from.as_bytes();
    if peer.len() > 255 {
        return;
    }
    let mut wait_key = false;
    loop {
        // Framing émetteur : [u64 frame_id][u8 flags][u32 len][len octets].
        let mut hdr = [0u8; 13];
        if AsyncReadExt::read_exact(recv, &mut hdr).await.is_err() {
            return; // fin du partage (FIN) ou connexion perdue
        }
        let len = u32::from_be_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
        if len == 0 || len > VIDEO_FRAME_MAX {
            return; // taille aberrante : on coupe (borne anti-allocation, cf. GL-1)
        }
        let pl = peer.len();
        let mut msg = vec![0u8; 1 + pl + 1 + 8 + len];
        msg[0] = pl as u8;
        msg[1..1 + pl].copy_from_slice(peer);
        msg[1 + pl] = hdr[8]; // flags (bit0 = keyframe, bit1 = nouvelle session)
        msg[2 + pl..10 + pl].copy_from_slice(&hdr[..8]); // frame_id
        if AsyncReadExt::read_exact(recv, &mut msg[10 + pl..]).await.is_err() {
            return;
        }
        let key = hdr[8] & 1 == 1;
        if wait_key && !key {
            continue; // GOP amputé par un rejet précédent : attendre la prochaine clé
        }
        let allowed = {
            let mut b = relay_budget.lock().unwrap_or_else(|e| e.into_inner());
            payer(&mut b, std::time::Instant::now(), len)
        };
        if !allowed {
            wait_key = true; // image jetée (flood ou WebView à la traîne)
            continue;
        }
        wait_key = false;
        let ch = video_rx.canal.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(ch) = ch {
            let _ = ch.send(tauri::ipc::InvokeResponseBody::Raw(msg));
        }
    }
}

/// Flux UNI-directionnels entrants d'une connexion de maillage : vidéo native (GKIND_VIDEO). Rend
/// la main quand la connexion tombe.
async fn suivre_les_videos(s: Arc<dyn Signaler>, conn: Lien, from: String, video_rx: VideoRx) {
    // Au plus 2 flux vidéo décodés en même temps par pair : le cas légitime
    // en vaut 1 (+1 pour le chevauchement stop/relance) — au-delà, c'est un
    // pair hostile qui cherche à saturer CPU/mémoire : flux ignorés. Le seau
    // à jetons du relais est LUI AUSSI par pair (partagé entre ses flux), et il
    // survit à cette connexion : se reconnecter ne le remplit pas.
    let active = Arc::new(AtomicU64::new(0));
    let id = conn.remote_id();
    let relay_budget = video_rx.seau_du_pair(&id.to_string(), std::time::Instant::now());
    while let Ok(mut recv) = conn.accept_uni().await {
        let (s, from, video_rx) = (Arc::clone(&s), from.clone(), video_rx.clone());
        let (active, relay_budget) = (active.clone(), relay_budget.clone());
        tokio::spawn(async move {
            let Some(kind) = lire_type(&mut recv).await else {
                return;
            };
            if kind == GKIND_VIDEO {
                // Exclu de l'appel en cours : son partage n'est pas lu (le flux est abandonné).
                if video_rx.exclus.contient(&id) {
                    return;
                }
                if active.fetch_add(1, Ordering::SeqCst) >= 2 {
                    active.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
                // Exclu en plein partage : on cesse de relayer à l'instant, et la vignette se ferme.
                tokio::select! {
                    _ = recv_video_frames(&from, &mut recv, &video_rx, &relay_budget) => {}
                    _ = video_rx.exclus.attendre(id) => {}
                }
                active.fetch_sub(1, Ordering::SeqCst);
                // Le flux est fini (arrêt, erreur, connexion) : le dire à l'UI,
                // sinon la vignette resterait figée en ayant l'air vivante.
                s.signaler("ghost-video-rx-end", serde_json::json!(from));
            }
            // Autre type : ignoré (compat ascendante + sécurité).
        });
    }
}

/// Boucle de réception d'une connexion de maillage (un pair du groupe). `token` = celui
/// rendu par `mesh_admit` : la connexion est DÉJÀ inscrite au maillage.
async fn run_mesh_conn(s: Arc<dyn Signaler>, mesh: Mesh, settings: Settings, video_rx: VideoRx, peer: String, connection: Lien, token: u64) {
    signaler_tls(&*s, &connection, "groupe");
    s.signaler("ghost-mesh-up", peer.as_str().into());
    let inbounds: Inbounds = Arc::new(StdMutex::new(HashMap::new()));
    let quota_img: Arc<AtomicU64> = Arc::new(AtomicU64::new(0)); // images en vol de CETTE connexion
    let tour_img = Arc::new(tokio::sync::Semaphore::new(1)); // un ré-encodage à la fois (reencodage.rs)
    let refus_img: Arc<StdMutex<Option<std::time::Instant>>> = Arc::new(StdMutex::new(None)); // rythme des signalements de refus

    // Flux UNI-directionnels entrants : vidéo native. Tâche sœur de la boucle bi ci-dessous,
    // abandonnée quand la connexion tombe (uni_task.abort()).
    let uni_task = tokio::spawn(suivre_les_videos(Arc::clone(&s), connection.clone(), peer.clone(), video_rx));

    #[allow(clippy::while_let_loop)]
    loop {
        match connection.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let s = Arc::clone(&s);
                let from = peer.clone();
                let settings = settings.clone();
                let inbounds = inbounds.clone();
                let quota_img = quota_img.clone();
                let tour_img = tour_img.clone();
                let refus_img = refus_img.clone();
                let lien = connection.clone();
                tokio::spawn(async move {
                    let Some(kind) = lire_type(&mut recv).await else {
                        return;
                    };
                    if kind == KIND_CELLULE {
                        // Couche 6 : les petits messages (chat, invitation, membres, vote, appel,
                        // présence vocale) n'arrivent plus que par là. Sur un flux direct, ils
                        // sont ignorés : un seul chemin.
                        accueillir_cellule(&*s, &lien, &from, send, &mut recv, None).await;
                    } else if kind == GKIND_SIGNAL {
                        if let Some(Ok(m)) = lire_message_groupe(GKIND_SIGNAL, &mut recv).await {
                            let (ev, v) = evenement_groupe(m, &from);
                            s.signaler(ev, v);
                        }
                    } else if kind == GKIND_GIMG {
                        // Une image est un échange de l'utilisateur : la couverture suit.
                        lien.noter_conversation();
                        let parsed = lire_image_groupe(&mut recv, &quota_img).await;
                        // `_budget` est nommé pour vivre jusqu'à la fin du bloc : c'est
                        // l'emit (base64 + sérialisation) qui coûte le plus de mémoire, le
                        // rendre avant serait compter faux. `_b` le libérerait aussitôt.
                        match parsed {
                            // Couche 9 : les octets du pair ne vont JAMAIS à la WebView ; seuls ceux
                            // de NOS encodeurs y vont, avec leur vrai type (le mime annoncé n'est pas cru).
                            Ok((gid, author, name, _mime_annonce, data, _budget)) => match crate::reencodage::reencoder_a_son_tour(&tour_img, data).await {
                                Ok(propre) => {
                                    use base64::Engine;
                                    let b64 = base64::engine::general_purpose::STANDARD.encode(&propre.octets);
                                    s.signaler("ghost-gchat-img", serde_json::json!({ "group": gid, "author": author, "name": name, "mime": propre.mime, "dataB64": b64, "from": from }));
                                }
                                Err(r) => signaler_refus_image(&*s, &refus_img, &from, &anyhow::Error::from(RefusImage::from(&r))),
                            },
                            // Refus volontaire : le dire des deux côtés (sinon l'image n'arrive jamais, sans trace).
                            Err(e) => {
                                recv.refuser();
                                signaler_refus_image(&*s, &refus_img, &from, &e);
                            }
                        }
                    } else if kind == GKIND_GFILE {
                        lien.noter_conversation();
                        // Seule erreur rendue : un en-tête illisible, donc aucune offre montrée.
                        let _ = recv_gfile(&*s, &settings, &from, &lien, &mut send, &mut recv, &inbounds).await;
                    } else if kind == GKIND_GFDATA {
                        recevoir_tranche(&mut recv, &inbounds).await;
                    }
                });
            }
            Err(_) => break,
        }
    }
    uni_task.abort();
    signaler_coupure_ratchet(&*s, &connection);
    let etait_la_courante = {
        let mut m = mesh.lock().unwrap_or_else(|e| e.into_inner());
        if m.get(&peer).map(|e| e.token == token).unwrap_or(false) {
            m.remove(&peer);
            true
        } else {
            false
        }
    };
    // Ne dire « pair parti » que si c'était SA connexion courante. Une connexion REMPLACÉE
    // (reconnexion, ou perdante d'une numérotation croisée) se termine APRÈS le mesh-up de sa
    // remplaçante : émettre ici faisait passer hors ligne, dans l'UI, un pair bel et bien
    // connecté (et fermait sa vignette vidéo native). Préexistant, mais E4 (départage) rend
    // ce cas courant : avant lui, les deux connexions mouraient.
    if etait_la_courante {
        s.signaler("ghost-mesh-down", peer.into());
    }
}

/// Ce qu'il faut pour composer un membre du maillage hors de `Net` (tâches de `open_group`).
#[derive(Clone)]
struct AccesMaillage {
    perm: Endpoint,
    securite: Arc<Securite>,
    app: AppHandle,
    mesh: Mesh,
    settings: Settings,
    video_rx: VideoRx,
}

impl Net {
    fn acces_maillage(&self) -> AccesMaillage {
        AccesMaillage {
            perm: self.perm.clone(),
            securite: self.securite.clone(),
            app: self.app.clone(),
            mesh: self.mesh.clone(),
            settings: self.settings.clone(),
            video_rx: self.video_rx.clone(),
        }
    }
}

/// Compose `code` sur l'ALPN de groupe (tunnel identifié), l'admet au maillage et lance sa boucle.
/// Renvoie LA connexion du maillage vers ce pair : la nôtre, ou la sienne si elle a gagné le
/// départage de `mesh_admit`, ou un croisement du tunnel (« croise » : le pair nous composait au
/// même instant et c'est sa poignée de main qui passe). Dans ce dernier cas sa connexion arrive
/// d'elle-même par `GroupHandler` ; sinon (il composait pour une session 1-à-1), on recompose une
/// fois qu'il a fini.
async fn rejoindre_maillage(acces: &AccesMaillage, code: &str) -> anyhow::Result<Lien> {
    let id: EndpointId = code.parse().map_err(|_| anyhow::anyhow!("code invalide"))?;
    let (pair, id_local) = (*id.as_bytes(), *acces.perm.id().as_bytes());
    for essai in 0..2 {
        // Le tour AVANT la connexion : voir `tunnel::etat::Pupitre`.
        let tour = acces.securite.tour_sortant(pair, id_local, false).await.map_err(|e| anyhow::anyhow!("{}", expliquer_erreur(&e)))?;
        let conn = composer_membre(&acces.perm, &acces.securite, &acces.app, id, DELAI_MAILLAGE).await?;
        let (lien, issue) = match acces.securite.composer(&acces.app, tour, conn, GROUP_ALPN, id_local, false, None).await {
            Ok(v) => v,
            Err(crate::tunnel::poignee::ErreurPoignee::RefusDuPair(m)) if m == "croise" && essai == 0 => {
                for _ in 0..50 {
                    if let Some(e) = acces.mesh.lock().unwrap_or_else(|e| e.into_inner()).get(code) {
                        return Ok(e.conn.clone());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                continue;
            }
            Err(e) => anyhow::bail!("{}", expliquer_erreur(&e)),
        };
        if issue.mode != Mode::Identifie {
            lien.close(0u32.into(), b"tunnel:mode");
            anyhow::bail!("le pair a répondu dans un mode inattendu pour un groupe");
        }
        let me = acces.perm.id().to_string();
        let token = match admettre_membre(&acces.securite, &acces.settings, &acces.mesh, code, &lien, true, &me).await {
            Ok(token) => token,
            Err(HorsMaillage::PasAmi) => {
                lien.close(0u32.into(), b"not-a-friend");
                anyhow::bail!("ce pair n'est plus dans tes amis : maillage de groupe refusé");
            }
            Err(HorsMaillage::PasAppaire) => {
                lien.close(0u32.into(), FERMETURE_NON_APPAIRE);
                anyhow::bail!(MEMBRE_NON_APPAIRE);
            }
            Err(HorsMaillage::Doublon) => {
                // Le pair nous a composés au même instant et SA connexion a gagné le départage :
                // c'est elle qu'on utilise (fermer la nôtre sans rien rendre ferait perdre
                // l'invitation que l'appelant s'apprête à envoyer).
                lien.close(0u32.into(), b"duplicate");
                return acces
                    .mesh
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(code)
                    .map(|e| e.conn.clone())
                    .ok_or_else(|| anyhow::anyhow!("connexion de groupe perdue pendant l'ouverture"));
            }
        };
        let a = acces.clone();
        let (peer, l2) = (code.to_string(), lien.clone());
        tokio::spawn(async move { run_mesh_conn(Arc::new(a.app), a.mesh, a.settings, a.video_rx, peer, l2, token).await });
        return Ok(lien);
    }
    anyhow::bail!("{}", crate::tunnel::etat::expliquer("croise").unwrap_or_default())
}

/// Délai de composition QUIC d'un lien de groupe.
const DELAI_MAILLAGE: std::time::Duration = std::time::Duration::from_secs(8);

/// Pourquoi l'application n'appelle pas d'elle-même un membre de groupe non appairé.
const MEMBRE_NON_APPAIRE: &str = "ce membre n'est pas appairé avec toi, et tu n'acceptes que tes amis appairés (Réglages) : \
     appairez-vous en personne (🤝) pour le relier à tes groupes.";

/// Compose un membre sur l'ALPN de groupe, sans attendre plus que `delai`. Le maillage compose en
/// tâche de fond, sans `#connStatus` : une autre version est signalée par `s`, un membre hors ligne
/// reste silencieux.
async fn composer_membre(
    ep: &Endpoint,
    securite: &Securite,
    s: &dyn Signaler,
    id: EndpointId,
    delai: std::time::Duration,
) -> anyhow::Result<iroh::endpoint::Connection> {
    let pair = *id.as_bytes();
    // Appeler soi-même (`connect`) et s'appairer, des gestes de l'utilisateur, ne passent pas par ici.
    if securite.ecarte(&pair).await {
        anyhow::bail!(MEMBRE_NON_APPAIRE);
    }
    composer_alpn(ep, EndpointAddr::from(id), GROUP_ALPN, delai).await.map_err(|e| match e {
        EchecComposition::Ferme(e) => echec_composition_maillage(securite, s, pair, &e),
        // Membre resté en 0.38 : sa pastille de présence est verte, il ne doit pas manquer en silence.
        EchecComposition::MuetMaisPresent => {
            securite.signaler_refus(s, pair, crate::tunnel::etat::MOTIF_VERSION, VERSION_MUETTE);
            anyhow::anyhow!(VERSION_MUETTE)
        }
        EchecComposition::SansReponse => anyhow::anyhow!("délai dépassé"),
    })
}

/// Renvoie la connexion de maillage vers `code`, en l'ouvrant si besoin (ALPN groupe).
/// Garde anti-course : si un autre appel compose déjà ce pair, on patiente que sa
/// connexion apparaisse plutôt que d'en ouvrir une 2ᵉ (qui fermerait la 1ʳᵉ et
/// pouvait faire perdre l'invitation portée par cette connexion).
async fn ensure_mesh(net: &Net, code: &str) -> anyhow::Result<Lien> {
    let code = code.trim();
    // Même règle que `GroupHandler::accept` : le maillage est réservé aux amis, dans les DEUX
    // sens. Les invitations en attente (`pinv`) relançaient ce dial vers un ex-ami.
    if !net.settings.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(code) {
        anyhow::bail!("ce pair n'est pas dans tes amis : maillage de groupe refusé");
    }
    if let Some(e) = net.mesh.lock().unwrap_or_else(|e| e.into_inner()).get(code) {
        return Ok(e.conn.clone());
    }
    // Réserver le dial, ou attendre qu'un dial concurrent aboutisse. 45 s : tour de parole,
    // connexion (8 s, 11 s si la sonde de présence a répondu) et poignée de main du tunnel (30 s au
    // plus).
    let mut waited = 0u64;
    loop {
        {
            if let Some(e) = net.mesh.lock().unwrap_or_else(|e| e.into_inner()).get(code) {
                return Ok(e.conn.clone());
            }
            let mut connecting = net.connecting.lock().unwrap_or_else(|e| e.into_inner());
            if !connecting.contains(code) {
                connecting.insert(code.to_string());
                break; // c'est nous qui composons ce pair
            }
        }
        if waited >= 45_000 {
            anyhow::bail!("connexion de groupe déjà en cours");
        }
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        waited += 80;
    }
    let r = rejoindre_maillage(&net.acces_maillage(), code).await;
    net.connecting.lock().unwrap_or_else(|e| e.into_inner()).remove(code);
    r
}

/// Ouvre/rejoint un groupe : se connecte à chaque membre en ligne, en parallèle (non bloquant).
pub async fn open_group(net: &Net, members: Vec<String>) {
    for code in members {
        let code = code.trim().to_string();
        if code.is_empty() {
            continue;
        }
        // Amis seulement (comme l'accept) : l'UI filtre déjà, mais Rust ne doit pas s'y fier.
        if !net.settings.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(&code) {
            continue;
        }
        // Sauter si déjà connecté OU déjà en cours de connexion (garde anti double-dial).
        {
            if net.mesh.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&code) {
                continue;
            }
            let mut connecting = net.connecting.lock().unwrap_or_else(|e| e.into_inner());
            if connecting.contains(&code) {
                continue;
            }
            connecting.insert(code.clone());
        }
        let acces = net.acces_maillage();
        let connecting = net.connecting.clone();
        tokio::spawn(async move {
            // Échec : membre hors ligne (normal), non appairé quand on n'accepte que ses amis appairés
            // (le panneau du groupe le montre), ou refus du tunnel, déjà signalé à l'UI par
            // `Securite::composer` (ghost-tunnel-refus).
            let _ = rejoindre_maillage(&acces, &code).await;
            connecting.lock().unwrap_or_else(|e| e.into_inner()).remove(&code);
        });
    }
}

/// Diffuse un message de channel aux membres du groupe présents dans le maillage. Rend la main quand chacun l'a lu, ou que sa
/// liaison est tombée : trois minutes au plus. Erreur, tout de suite, s'il n'est parti chez personne.
pub async fn send_gchat(net: &Net, members: Vec<String>, gid: &str, author: &str, text: &str) -> anyhow::Result<Pertes> {
    let m = MessageGroupe::Chat { gid: gid.to_string(), auteur: author.to_string(), texte: text.to_string() };
    diffuser_texte(&net.mesh, &net.settings, &net.securite, &members, m.trame()?).await
}

async fn diffuser_texte(mesh: &Mesh, settings: &Settings, securite: &Securite, members: &[String], trame: Trame) -> anyhow::Result<Pertes> {
    diffuser(mesh, members, trame, true).await?.chez_quelqu_un(settings, securite, members).await
}

/// Diffuse une image inline (octets) aux membres du groupe présents. Même contrat qu'un texte.
pub async fn send_gimg(net: &Net, members: Vec<String>, gid: &str, author: &str, name: &str, mime: &str, data: &[u8]) -> anyhow::Result<Pertes> {
    diffuser_image(&net.mesh, &net.settings, &net.securite, &members, trame_image(GKIND_GIMG, &[gid, author, name, mime], data)?).await
}

async fn diffuser_image(mesh: &Mesh, settings: &Settings, securite: &Securite, members: &[String], image: Vec<u8>) -> anyhow::Result<Pertes> {
    let image = Arc::new(image);
    let remise = chez_chacun(mesh, members, |lien| {
        let image = Arc::clone(&image);
        async move {
            lien.noter_conversation();
            let mut flux = ecrire_sur_un_flux(&lien, &image).await.map_err(|e| e.to_string())?;
            flux.recue().await.map_err(|e| e.to_string()) // sur son PC ; un texte, lui, attend que son application l'ait lu
        }
    });
    remise.await?.chez_quelqu_un(settings, securite, members).await
}

/// Diffuse le roster à jour d'un groupe aux membres présents (ajout de membres → ils
/// font l'union). `roster` = CSV de TOUS les membres (le nouvel état). Best-effort :
/// un membre hors ligne rattrapera à une rediffusion ultérieure.
pub async fn send_gmembers(net: &Net, members: Vec<String>, gid: &str, name: &str, roster: &str) -> anyhow::Result<()> {
    let m = MessageGroupe::Membres { gid: gid.to_string(), nom: name.to_string(), membres: roster.to_string() };
    diffuser(&net.mesh, &members, m.trame()?, false).await.map(|_| ())
}

/// Diffuse MON vote d'exclusion de `target` aux membres du groupe en ligne. Chaque
/// client tallie de son côté ; le quorum (60 % des en-ligne) déclenche le retrait.
pub async fn send_kick(net: &Net, members: Vec<String>, gid: &str, target: &str, voter: &str) -> anyhow::Result<()> {
    let m = MessageGroupe::Exclusion { gid: gid.to_string(), cible: target.to_string(), votant: voter.to_string() };
    diffuser(&net.mesh, &members, m.trame()?, false).await.map(|_| ())
}

/// Envoie une invitation de groupe à un membre (le connecte au maillage si besoin).
pub async fn send_ginvite(net: &Net, member: &str, gid: &str, name: &str, members_csv: &str) -> anyhow::Result<()> {
    let conn = ensure_mesh(net, member).await?;
    let m = MessageGroupe::Invitation { gid: gid.to_string(), nom: name.to_string(), membres: members_csv.to_string() };
    conn.envoyer_trame(&m.trame()?, false).await.map_err(|e| anyhow::anyhow!(e))
}

/// Renvoie les connexions du maillage vers les membres donnés (ceux qui sont reliés).
pub fn group_conns(net: &Net, members: &[String]) -> Vec<(String, Lien)> {
    liens_du_groupe(&net.mesh, members)
}

/// Annonce le début d'un appel de groupe aux membres (ils proposeront de rejoindre).
pub async fn send_gcall(net: &Net, members: Vec<String>, gid: &str) -> anyhow::Result<()> {
    diffuser(&net.mesh, &members, MessageGroupe::Appel { gid: gid.to_string() }.trame()?, false).await.map(|_| ())
}

/// Diffuse ma présence (ou absence) dans le vocal du groupe aux membres en ligne.
pub async fn send_voice_presence(net: &Net, members: Vec<String>, gid: &str, in_call: bool) -> anyhow::Result<()> {
    diffuser(&net.mesh, &members, MessageGroupe::PresenceVocale { gid: gid.to_string(), en_appel: in_call }.trame()?, false).await.map(|_| ())
}

/// Envoie un message de signalisation WebRTC (vidéo) à UN pair précis du maillage. Sur un flux à
/// lui, en une écriture : il doit arriver tout de suite, et la vidéo WebRTC se voit de toute façon.
pub async fn send_signal(net: &Net, peer: &str, data: &str) -> anyhow::Result<()> {
    let conn = net.mesh.lock().unwrap_or_else(|e| e.into_inner()).get(peer.trim()).map(|e| e.conn.clone());
    let conn = conn.ok_or_else(|| anyhow::anyhow!("pair non connecté"))?;
    ecrire_sur_un_flux(&conn, &MessageGroupe::Signal { donnees: data.to_string() }.trame()?).await.map(drop)
}

/// Se termine avec le flux qui a porté une offre. Erreur : l'expéditeur a renoncé, ou la liaison est coupée ; sinon il
/// a tout envoyé.
async fn fin_du_controle<R: AsyncReadExt + Unpin>(controle: &mut R) -> std::io::Result<()> {
    let mut ignores = [0u8; 64];
    while controle.read(&mut ignores).await? > 0 {}
    Ok(())
}

/// Se termine quand l'expéditeur n'attend plus de réponse à son offre.
async fn offre_retiree<R: AsyncReadExt + Unpin>(lien: &Lien, controle: &mut R) {
    tokio::select! {
        _ = lien.closed() => {}
        _ = fin_du_controle(controle) => {}
    }
}

/// Événement d'une réception acceptée qui finit sans fichier : « corrompu » (`verifier_le_recu`), « annulee » par l'utilisateur,
/// ou ce qu'il doit savoir (`attendre_les_octets`).
fn fin_sans_fichier(nom: &str, raison: &str) -> (&'static str, serde_json::Value) {
    match raison {
        "corrompu" => ("ghost-recv-corrupt", serde_json::json!({ "name": nom })),
        _ => ("ghost-recv-cancel", serde_json::json!({ "name": nom, "raison": raison })),
    }
}

/// Relit un fichier reçu en entier : est-ce bien celui qu'on nous a envoyé ? Erreur : pourquoi il n'est pas gardé. Des minutes sur
/// 200 Go : « Annuler » les arrête aussi.
async fn verifier_le_recu(
    provisoire: &Path,
    nom: &str,
    empreinte: &[u8; 32],
    annulee: &Arc<AtomicBool>,
    avance: impl FnMut(u64) + Send + 'static,
) -> Result<PathBuf, &'static str> {
    match sha256_file_prog(provisoire, None, Some(annulee), avance).await {
        _ if annulee.load(Ordering::SeqCst) => Err("annulee"),
        Ok(h) if h == *empreinte => nommer(provisoire, nom).await.ok_or("ecriture"),
        Ok(_) => Err("corrompu"),
        Err(_) => Err("ecriture"), // illisible (disque débranché, fichier supprimé) : rien ne dit qu'il était faux
    }
}

/// Un antivirus tient parfois un fichier neuf un instant : on réessaie, trois secondes. Un temps et non un nombre d'essais : sur un
/// partage réseau perdu, chaque essai attend déjà.
async fn insister<T, F: std::future::Future<Output = Option<T>>>(mut essai: impl FnMut() -> F) -> Option<T> {
    let debut = std::time::Instant::now();
    loop {
        match essai().await {
            None if debut.elapsed().as_secs() < 3 => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            issue => return issue,
        }
    }
}

/// Donne au fichier provisoire le premier de ses noms qui soit libre, sans le réserver d'abord : un fichier vide pourrait y rester.
/// Rien si un autre programme tient le fichier, s'il a disparu, ou si tous ces noms sont pris.
fn prendre_son_nom(provisoire: &Path, nom: &str) -> Option<PathBuf> {
    for dest in homonymes(provisoire.parent()?, nom) {
        match crate::crypto::coffre::renommer_sans_remplacer(provisoire, &dest) {
            Ok(()) => return Some(dest),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Donne son nom à un fichier complet et vérifié, sans jamais écraser. Tenu pour de bon, il garde son nom provisoire, et c'est ce
/// chemin qui est rendu, donc montré. Rien s'il a disparu depuis sa vérification.
async fn nommer(provisoire: &Path, nom: &str) -> Option<PathBuf> {
    let nomme = insister(|| {
        let (de, nom) = (provisoire.to_owned(), nom.to_owned());
        async move { tokio::task::spawn_blocking(move || prendre_son_nom(&de, &nom)).await.ok().flatten() }
    })
    .await;
    match nomme {
        None if tokio::fs::metadata(provisoire).await.is_ok() => Some(provisoire.to_owned()),
        nomme => nomme,
    }
}

/// Efface ce qu'a laissé une réception qui n'aboutit pas. `dire` l'annonce dès le premier essai : personne n'attend un fichier tenu.
async fn jeter(provisoire: &Path, dire: impl FnOnce()) {
    let effacer = || async {
        match tokio::fs::remove_file(provisoire).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => None,
            _ => Some(()),
        }
    };
    let efface = effacer().await;
    dire();
    if efface.is_none() {
        insister(effacer).await;
    }
}

/// Attente des octets d'un fichier ACCEPTÉ, à deux comme au groupe : jusqu'à quand.
struct AttenteOctets {
    recus: u64,
    fermee: bool,
    depuis: std::time::Instant,
}

impl AttenteOctets {
    fn depuis(debut: std::time::Instant) -> Self {
        Self { recus: 0, fermee: false, depuis: debut }
    }

    /// Pourquoi abandonner, s'il le faut. GL-LF-1 : cinq minutes sans un octet, en temps réel, pour ne pas perdre un
    /// gros transfert (100 Go et plus) sur une pause réseau passagère. Liaison fermée : il ne reste qu'à écrire ce
    /// qui est déjà arrivé, dix secondes suffisent.
    fn abandon(&mut self, recus: u64, fermee: bool, maintenant: std::time::Instant) -> Option<&'static str> {
        if (recus, fermee) != (self.recus, self.fermee) {
            *self = Self { recus, fermee, depuis: maintenant };
        }
        let (patience, pourquoi) = if fermee { (10, "coupure") } else { (300, "inactivite") };
        (maintenant.duration_since(self.depuis).as_secs() >= patience).then_some(pourquoi)
    }
}

/// Attend les octets d'un fichier accepté, à deux comme au groupe (les flux de données remplissent `inb`), et son empreinte, qui
/// vient par `controle`, le flux de l'offre. Erreur : pourquoi ils ne viendront plus, ou « ecriture » : ce PC n'a pas pu les écrire.
async fn attendre_les_octets<R: AsyncReadExt + Unpin>(
    inb: &Inbound,
    lien: &Lien,
    controle: &mut R,
    annulee: &AtomicBool,
    mut avance: impl FnMut(u64),
) -> Result<[u8; 32], &'static str> {
    let mut attente = AttenteOctets::depuis(std::time::Instant::now());
    let (signes, empreinte) = (AtomicU64::new(0), std::sync::OnceLock::new());
    let fin = async {
        let _ = empreinte.set(lire_empreinte(controle, &signes).await?);
        fin_du_controle(controle).await // il peut encore renoncer
    };
    tokio::pin!(fin);
    let (mut fini, mut renonce) = (false, false);
    let issue = loop {
        if annulee.load(Ordering::SeqCst) {
            break Err("annulee");
        }
        if inb.pas_ecrit.load(Ordering::SeqCst) {
            break Err("ecriture");
        }
        let recus = inb.received.load(Ordering::SeqCst);
        if let (true, Some(h)) = (recus >= inb.size, empreinte.get()) {
            break Ok(*h);
        }
        if renonce {
            break Err("expediteur");
        }
        // Un octet reçu, ou un signe de vie de son calcul : il est toujours là.
        let signe = recus.saturating_add(signes.load(Ordering::SeqCst));
        if let Some(pourquoi) = attente.abandon(signe, lien.close_reason().is_some(), std::time::Instant::now()) {
            break Err(pourquoi);
        }
        avance(recus);
        tokio::select! {
            controle = &mut fin, if !fini => {
                fini = true;
                // Sinon tout est parti, ou la liaison est coupée : les derniers octets peuvent encore arriver.
                renonce = controle.is_err() && lien.close_reason().is_none();
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(60)) => {}
        }
    };
    // Complet ou non, le fichier se referme : les flux de données encore ouverts n'y écrivent plus. L'échec de la dernière
    // écriture n'est rendu qu'ici.
    let fichier = inb.file.lock().await.take();
    let ecrit = match fichier {
        Some(mut f) => f.flush().await.is_ok() && !inb.pas_ecrit.load(Ordering::SeqCst),
        None => false,
    };
    if ecrit || issue == Err("annulee") {
        issue
    } else {
        Err("ecriture")
    }
}

/// Écrit une tranche d'un fichier accepté, à deux comme au groupe : [u64 id][u64 offset][u64 len] puis les octets.
async fn recevoir_tranche<R: AsyncReadExt + Unpin>(recv: &mut R, inbounds: &Inbounds) {
    use tokio::io::AsyncSeekExt;
    let Ok((id, offset, len)) = lire_entete_donnees(recv).await else { return };
    // Attendre que le flux de contrôle ait enregistré ce transfert (course réseau).
    let mut inb = None;
    for _ in 0..200 {
        inb = inbounds.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned();
        if inb.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let Some(inb) = inb else { return };
    // GL-1 : refuser toute tranche [offset, offset+len) qui sort de la taille acceptée — évite l'écriture non bornée
    // (DoS disque) et l'offset arbitraire.
    if offset.checked_add(len).is_none_or(|fin| fin > inb.size) {
        return;
    }
    let mut buf = vec![0u8; CHUNK];
    let (mut pos, mut reste) = (offset, len);
    while reste > 0 {
        let n = reste.min(CHUNK as u64) as usize;
        if recv.read_exact(&mut buf[..n]).await.is_err() {
            return;
        }
        let mut fichier = inb.file.lock().await;
        // Regardé sous ce verrou, que la fin de la réception prend aussi : un fichier vérifié ne change plus.
        let Some(f) = fichier.as_mut() else { return };
        if f.seek(std::io::SeekFrom::Start(pos)).await.is_err() || f.write_all(&buf[..n]).await.is_err() {
            // Noté avant que ce flux se ferme : l'expéditeur, honnête, renoncera aussitôt.
            inb.pas_ecrit.store(true, Ordering::SeqCst);
            return;
        }
        drop(fichier);
        pos += n as u64;
        reste -= n as u64;
        inb.received.fetch_add(n as u64, Ordering::SeqCst);
    }
    drop((inb, buf));
    // Fermé avant que l'expéditeur ait refermé le sien, le flux lui rendrait une erreur : son envoi entier passerait pour un échec.
    let _ = recv.read_u8().await;
}

/// Reçoit un fichier de groupe : entête → DEMANDE D'AUTORISATION (comme le 1-à-1) → octets.
async fn recv_gfile<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    s: &dyn Signaler,
    settings: &Settings,
    from: &str,
    lien: &Lien,
    send: &mut W,
    recv: &mut R,
    inbounds: &Inbounds,
) -> anyhow::Result<()> {
    // En-tête (flux de contrôle), même format qu'en 1-à-1 : voir lire_entete_offre.
    let EnteteOffre { id, nom: name, taille: size } = lire_entete_offre(recv).await?;

    // SEC-2 : refuser si l'espace disque libre est insuffisant.
    if let Some(free) = place_insuffisante(&settings.recv_dir(), size) {
        let _ = send.write_all(&[0u8]).await;
        let _ = send.flush().await;
        s.signaler(
            "ghost-recv-nospace",
            serde_json::json!({ "name": name, "size": size, "free": free, "from": from, "dir": settings.recv_dir().to_string_lossy() }),
        );
        return Ok(());
    }

    // Demander l'autorisation AVANT de recevoir (plus de téléchargement silencieux).
    let Some((offre, reponse)) = settings.offres_groupe.inscrire(s, from, &name, "ghost-grecv-rejected") else {
        let _ = send.write_all(&[0u8]).await; // refus
        let _ = send.flush().await;
        return Ok(());
    };
    let offer_id = offre.id;
    // `dir` : le consentement doit dire OÙ le fichier va atterrir (la racine d'écriture est
    // un réglage modifiable, pas une constante — recommandation #29 du 25/07).
    s.signaler(
        "ghost-grecv-offer",
        serde_json::json!({ "id": offer_id, "name": name, "size": size, "from": from, "dir": settings.recv_dir().to_string_lossy() }),
    );
    if !offre.conclure(reponse, offre_retiree(lien, recv), send).await {
        return Ok(());
    }

    let (inb, provisoire, marque) = match ouvrir_reception(inbounds, id, settings, &name, size).await {
        Ok(v) => v,
        Err(e) => {
            // L'utilisateur vient de cliquer « Accepter » : un `return` muet ici (dossier de
            // réception sur un disque débranché, droits, disque plein) le laissait sans rien.
            s.signaler("ghost-recv-failed", serde_json::json!({ "name": name, "from": from, "error": e.to_string() }));
            return Ok(());
        }
    };
    s.signaler("ghost-grecv-start", serde_json::json!({ "name": name, "size": size, "from": from }));

    // Attendre le réassemblage complet, puis relire. Personne n'annule une réception de groupe.
    let jamais = Arc::default();
    let arrive = attendre_les_octets(&inb, lien, recv, &jamais, |_| {}).await;
    inbounds.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    let issue = match arrive {
        Ok(hash) => verifier_le_recu(&provisoire, &name, &hash, &jamais, |_| {}).await,
        Err(raison) => Err(raison),
    };
    match issue {
        Ok(dest) => {
            settings.note_received(&dest); // autorise son aperçu par read_image_bytes
            s.signaler("ghost-grecv-done", serde_json::json!({ "name": name, "from": from, "path": dest.to_string_lossy(), "motw": marque, "provisoire": dest == provisoire }));
        }
        Err(raison) => {
            jeter(&provisoire, || s.signaler("ghost-grecv-corrupt", serde_json::json!({ "name": name, "from": from, "raison": raison }))).await;
        }
    }
    Ok(())
}

/// Envoie un fichier à tous les membres reliés du groupe (un flux par membre, sans accusé).
/// Renvoie le nombre de membres à qui le fichier est PROPOSÉ ; le résultat de chacun
/// (accepté et envoyé, refusé, échec) arrive ensuite par `ghost-gsend-result`.
pub async fn send_gfile(net: &Net, members: Vec<String>, path: &str) -> anyhow::Result<usize> {
    refuser_fichier_de_masque(path).await?;
    let conns = group_conns(net, &members);
    if conns.is_empty() {
        anyhow::bail!(personne_reliee(&net.settings, &net.securite, &members).await);
    }
    envoyer_aux_membres(Arc::new(net.app.clone()), conns, path).await
}

/// Taille d'un fichier à envoyer, ouvert pour de bon : Windows la donne aussi pour un fichier qu'un autre programme garde pour lui,
/// et l'échec n'arriverait qu'après l'accord du destinataire.
async fn taille_lisible(chemin: &Path) -> anyhow::Result<u64> {
    let lue = async { tokio::fs::File::open(chemin).await?.metadata().await };
    Ok(lue.await.map_err(|e| anyhow::anyhow!("lecture du fichier impossible : {e}"))?.len())
}

/// `send_gfile`, une fois trouvés les liens des membres reliés.
async fn envoyer_aux_membres(s: Arc<dyn Signaler>, conns: Vec<(String, Lien)>, path: &str) -> anyhow::Result<usize> {
    let p = Path::new(path);
    // Le NOM affiché vient toujours du fichier original ; les octets lus viennent de
    // la copie NETTOYÉE de ses métadonnées (voir meta.rs) quand il y en a une.
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fichier")
        .to_string();
    let a_lire = Arc::new(prepare_meta(&*s, path, &name, true).await);
    let taille = taille_lisible(a_lire.chemin()).await?;
    let fichier = Arc::new(FichierDeGroupe { a_lire, nom: name, taille, empreinte: Default::default() });
    let n = conns.len();
    for (peer, conn) in conns {
        let (fichier, s) = (Arc::clone(&fichier), Arc::clone(&s));
        tokio::spawn(async move {
            // Le résultat était jeté (`let _ =`) : si tout le monde refusait, l'expéditeur
            // lisait quand même « 📎 Fichier envoyé au groupe ».
            let r = send_one_gfile(&conn, &fichier).await;
            s.signaler(
                "ghost-gsend-result",
                serde_json::json!({ "name": fichier.nom, "peer": peer, "ok": r.is_ok(), "error": r.err().map(|e| e.to_string()) }),
            );
        });
    }
    Ok(n)
}

/// Première instruction de `send_file` et `send_gfile`, avant toute copie ou lecture du fichier : une moitié
/// de masque ne passe jamais par le réseau. Une vérification qui panique refuse l'envoi.
async fn refuser_fichier_de_masque(path: &str) -> anyhow::Result<()> {
    let chemin = PathBuf::from(path);
    let refuse = tokio::task::spawn_blocking(move || masque::transfert::est_fichier_de_masque(&chemin)).await.unwrap_or(true);
    anyhow::ensure!(!refuse, "ce fichier est un masque jetable : il ne doit jamais passer par le réseau.");
    Ok(())
}

/// Le fichier que lit un envoi. À garder jusqu'au dernier octet envoyé : lâcher la copie nettoyée
/// la supprime.
enum ALire {
    Copie(crate::meta::CopieNettoyee),
    Original(PathBuf),
}

impl ALire {
    fn chemin(&self) -> &Path {
        match self {
            ALire::Copie(c) => c.as_ref(),
            ALire::Original(p) => p,
        }
    }
}

/// Nettoie les métadonnées du fichier avant envoi (meta.rs) et prévient l'UI du
/// résultat. Renvoie le fichier à LIRE : la copie nettoyée, ou l'original si rien à
/// changer / nettoyage impossible (dans ce dernier cas l'UI est avertie — on n'échoue
/// jamais l'envoi pour ça, mais on ne se tait jamais non plus). `groupe` : aucun bouton n'arrête
/// un envoi de groupe, l'avis le dit autrement.
async fn prepare_meta(s: &dyn Signaler, path: &str, name: &str, groupe: bool) -> ALire {
    let owned = path.to_string();
    let prep = tokio::task::spawn_blocking(move || crate::meta::prepare(Path::new(&owned)))
        .await
        .unwrap_or_else(|e| crate::meta::Prep::Failed(format!("préparation interrompue: {e}")));
    match &prep {
        crate::meta::Prep::Cleaned(copie) => {
            let reserve = (!copie.reserve.est_vide()).then_some(&copie.reserve);
            s.signaler("ghost-meta", serde_json::json!({ "name": name, "status": "cleaned", "reserve": reserve, "groupe": groupe }));
        }
        crate::meta::Prep::Skipped(info) => {
            s.signaler("ghost-meta", serde_json::json!({ "name": name, "status": "skipped", "info": info, "groupe": groupe }));
        }
        crate::meta::Prep::Failed(info) => {
            s.signaler("ghost-meta", serde_json::json!({ "name": name, "status": "failed", "info": info, "groupe": groupe }));
        }
        crate::meta::Prep::Untouched => {}
    }
    match prep {
        crate::meta::Prep::Cleaned(copie) => ALire::Copie(copie),
        _ => ALire::Original(path.into()),
    }
}

/// L'empreinte SHA-256 d'un fichier, calculée pendant qu'il part. Avant, le calcul précédait l'offre : sur un fichier de 200 Go, le
/// destinataire ne voyait rien pendant des minutes. Le calcul s'arrête quand plus personne ne l'attend.
#[derive(Clone)]
struct Empreinte {
    /// Octets lus, et l'issue une fois le calcul fini.
    etat: tokio::sync::watch::Receiver<(u64, Option<Result<[u8; 32], String>>)>,
    _arret: Arc<ArretSiLachee>,
}

struct ArretSiLachee(Arc<AtomicBool>);

impl Drop for ArretSiLachee {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Un signe de vie au plus tous les vingt secondes : le destinataire renonce après cinq minutes de silence (`AttenteOctets`), et le
/// calcul peut finir bien après le dernier octet (disque lent, réseau rapide).
const SIGNE_DE_VIE: std::time::Duration = std::time::Duration::from_secs(20);

impl Empreinte {
    /// Celle des `taille` premiers octets, ceux de l'offre : un journal a pu s'allonger depuis. `a_lire` n'est lâché qu'à la fin du
    /// calcul : c'est peut-être une copie, effacée alors.
    fn calculer(a_lire: Arc<ALire>, taille: u64) -> Self {
        let (dire, etat) = tokio::sync::watch::channel((0, None));
        let arret = Arc::new(AtomicBool::new(false));
        let garde = Arc::new(ArretSiLachee(Arc::clone(&arret)));
        tokio::spawn(async move {
            let dire = Arc::new(dire);
            let avance = {
                let dire = Arc::clone(&dire);
                move |lus| dire.send_modify(|e| e.0 = lus)
            };
            let issue = sha256_file_prog(a_lire.chemin(), Some(taille), Some(&arret), avance).await.map_err(|e| e.to_string());
            dire.send_modify(|e| e.1 = Some(issue));
        });
        Self { etat, _arret: garde }
    }

    /// `annoncer`, sauf si le destinataire renonce ou si la liaison tombe d'ici là. Un échec abandonne aussitôt le flux de l'offre : le
    /// destinataire cesse d'attendre, et les tranches s'arrêtent avec lui au lieu de partir pour rien.
    async fn donner(self, envoi: &mut Envoi, avance: impl FnMut(u64)) -> anyhow::Result<()> {
        let abandon = envoi.abandonne();
        let issue = tokio::select! {
            biased;
            issue = self.annoncer(envoi, avance) => issue,
            e = abandon => Err(echec_d_envoi(e)),
        };
        if issue.is_err() {
            envoi.reset(0u32.into());
        }
        issue
    }

    /// Donne l'empreinte au destinataire, sur le flux de l'offre, dès qu'elle est prête : en général bien avant le dernier octet.
    /// `avance` reçoit les octets lus d'ici là.
    async fn annoncer<W: AsyncWriteExt + Unpin>(mut self, envoi: &mut W, mut avance: impl FnMut(u64)) -> anyhow::Result<()> {
        let (mut signe, mut lus) = (tokio::time::Instant::now(), 0);
        loop {
            let (fait, issue) = self.etat.borrow_and_update().clone();
            if let Some(issue) = issue {
                let empreinte = issue.map_err(|e| anyhow::anyhow!(e))?;
                envoi.write_all(&[&[1][..], &empreinte].concat()).await.map_err(echec_d_envoi)?;
                return envoi.flush().await.map_err(echec_d_envoi);
            }
            if fait > lus {
                lus = fait;
                avance(fait);
                if signe.elapsed() >= SIGNE_DE_VIE {
                    envoi.write_all(&[0]).await.map_err(echec_d_envoi)?;
                    envoi.flush().await.map_err(echec_d_envoi)?;
                    signe = tokio::time::Instant::now();
                }
            }
            self.etat.changed().await.map_err(|_| anyhow::anyhow!("calcul d'empreinte interrompu"))?;
        }
    }
}

/// Attend que toutes les tranches soient parties, et l'empreinte avec elles. Une tranche qui échoue suffit ; elles finissent toutes
/// d'elles-mêmes, « Annuler » compris : abandonnées en route, elles laisseraient partir ce que QUIC garde encore. L'échec du calcul
/// passe avant le leur, qui n'en est que la suite (`Empreinte::donner`).
async fn tout_est_parti(tranches: Vec<tokio::task::JoinHandle<anyhow::Result<()>>>, empreinte: impl std::future::Future<Output = anyhow::Result<()>>) -> anyhow::Result<()> {
    let tranches = async {
        let mut issue = Ok(());
        for t in tranches {
            issue = issue.and(t.await.unwrap_or_else(|e| Err(anyhow::anyhow!("tâche d'envoi: {e}"))));
        }
        issue
    };
    let mut perdue = Ok(());
    let issue = tokio::try_join!(tranches, async {
        perdue = empreinte.await;
        Ok(())
    });
    perdue.and(issue.map(|_| ()))
}

/// Un fichier proposé aux membres d'un groupe. L'empreinte est la même pour tous : lue une fois, à partir du premier accord.
struct FichierDeGroupe {
    a_lire: Arc<ALire>,
    nom: String,
    taille: u64,
    empreinte: std::sync::OnceLock<Empreinte>,
}

async fn send_one_gfile(conn: &Lien, fichier: &FichierDeGroupe) -> anyhow::Result<()> {
    let (path, name, size) = (fichier.a_lire.chemin(), fichier.nom.as_str(), fichier.taille);
    conn.noter_conversation();
    // Flux de CONTRÔLE : entête, accord, empreinte. Les octets passent par N flux GKIND_GFDATA parallèles.
    let id = FILE_SEQ.fetch_add(1, Ordering::SeqCst);
    let nstreams = STREAMS.load(Ordering::SeqCst).clamp(1, 8);
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    let mut head = Vec::with_capacity(1 + 8 + 2 + name.len() + 8 + 1);
    head.push(GKIND_GFILE);
    head.extend_from_slice(&id.to_be_bytes());
    let nb = name.as_bytes();
    head.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    head.extend_from_slice(nb);
    head.extend_from_slice(&size.to_be_bytes());
    head.push(nstreams as u8);
    send.write_all(&head).await.map_err(echec_d_envoi)?;
    // Attendre la décision du destinataire (accepté / refusé) avant d'envoyer les octets.
    attendre_l_accord(&mut recv).await?;
    let empreinte = fichier.empreinte.get_or_init(|| Empreinte::calculer(Arc::clone(&fichier.a_lire), size)).clone();
    // Découper en NSTREAMS tranches contiguës, une par flux parallèle.
    let part = size.div_ceil(nstreams);
    let mut tasks = Vec::new();
    for i in 0..nstreams {
        let offset = i * part;
        if offset >= size {
            break;
        }
        let len = std::cmp::min(part, size - offset);
        tasks.push(tokio::spawn(send_one_gpart(conn.clone(), id, offset, len, path.to_path_buf())));
    }
    if let Err(e) = tout_est_parti(tasks, empreinte.donner(&mut send, |_| {})).await {
        send.reset(0u32.into());
        return Err(e);
    }
    let _ = send.shutdown().await;
    Ok(())
}

/// Envoie une tranche [offset, offset+len) d'un fichier de groupe sur son propre flux.
async fn send_one_gpart(conn: Lien, id: u64, offset: u64, len: u64, path: PathBuf) -> anyhow::Result<()> {
    let (mut send, _recv) = conn.open_bi().await.map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    ecrire_tranche(&mut send, GKIND_GFDATA, id, offset, len, &path, |_| {}).await
}

/// Écrit une tranche de fichier sur le flux ouvert pour elle : [u8 genre][u64 id][u64 offset][u64 len] puis les octets. `partis`
/// reçoit la taille de chaque morceau envoyé.
async fn ecrire_tranche(send: &mut Envoi, genre: u8, id: u64, offset: u64, len: u64, path: &Path, mut partis: impl FnMut(u64)) -> anyhow::Result<()> {
    use tokio::io::AsyncSeekExt;
    let mut hdr = Vec::with_capacity(25);
    hdr.push(genre);
    hdr.extend_from_slice(&id.to_be_bytes());
    hdr.extend_from_slice(&offset.to_be_bytes());
    hdr.extend_from_slice(&len.to_be_bytes());
    send.write_all(&hdr).await.map_err(echec_d_envoi)?;
    let mut file = tokio::fs::File::open(path).await.map_err(|e| anyhow::anyhow!("ouverture: {e}"))?;
    file.seek(std::io::SeekFrom::Start(offset)).await.map_err(|e| anyhow::anyhow!("seek: {e}"))?;
    let mut buf = vec![0u8; CHUNK];
    let mut remaining = len;
    while remaining > 0 {
        let want = std::cmp::min(CHUNK as u64, remaining) as usize;
        AsyncReadExt::read_exact(&mut file, &mut buf[..want]).await.map_err(|e| anyhow::anyhow!("lecture: {e}"))?;
        send.write_all(&buf[..want]).await.map_err(echec_d_envoi)?;
        remaining -= want as u64;
        partis(want as u64);
    }
    send.shutdown().await.map_err(echec_d_envoi)
}

/// Un fichier qui ne part plus, dans les mots de l'utilisateur. Le pair arrête un flux quand il annule, ou que son disque ne suit
/// pas : nous ne savons pas lequel.
fn echec_d_envoi(e: std::io::Error) -> anyhow::Error {
    match e.kind() {
        std::io::ErrorKind::ConnectionReset => anyhow::anyhow!("le pair a arrêté la réception"),
        std::io::ErrorKind::NotConnected => anyhow::anyhow!("la connexion s'est coupée"),
        _ => anyhow::anyhow!("envoi: {e}"),
    }
}

/// Code permanent (identité stable, à partager seulement avec les amis).
pub fn perm_code(net: &Net) -> String {
    net.perm.addr().id.to_string()
}

/// Code éphémère du moment (jetable, régénéré à chaque lancement).
pub async fn eph_code(net: &Net) -> String {
    net.eph.lock().await.endpoint.addr().id.to_string()
}

/// La session 1-à-1 en cours passe-t-elle par l'identité éphémère ?
pub async fn session_is_ephemeral(net: &Net) -> bool {
    let g = net.slot.lock().await;
    g.conn.is_some() && g.via_eph
}

/// Régénère le code éphémère : nouvel endpoint aléatoire, l'ancien est FERMÉ.
///
/// RÉGRESSION CORRIGÉE (reproduite : experiences-audit-2026-09-22, `rotation`). On se
/// contentait de remplacer `Eph` : l'ancien endpoint était détruit sans `close()`, ce qui
/// ABANDONNE son socket (iroh `socket.rs`, « Endpoint dropped without calling close ») et
/// avorte la tâche de son routeur — donc la boucle `run_conn` d'une session entrante. Toute
/// session passée par ce code mourait EN SILENCE : les envois renvoyaient Ok mais n'arrivaient
/// plus, dans les deux sens, et l'UI restait « Connecté » (jusqu'à 3 min, ou pour toujours
/// côté session entrante). Désormais : fermeture PROPRE de la session concernée (l'UI reçoit
/// `ghost-disconnected`), puis `close()` de l'ancien endpoint — le pair est prévenu en ~1 ms.
/// Une session passée par l'identité PERMANENTE (un ami) n'est pas touchée.
pub async fn rotate_eph(net: &Net) -> anyhow::Result<String> {
    let endpoint = build_endpoint(SecretKey::generate()).await?;
    let router = build_router(
        &endpoint,
        &net.app,
        &net.slot,
        &net.recv_cancel,
        &net.settings,
        &net.incoming,
        &net.mesh,
        &net.video_rx,
        &net.perm.id().to_string(),
        true,
        &net.securite,
        &net.masques,
    );
    let id = endpoint.addr().id.to_string();
    if session_is_ephemeral(net).await {
        disconnect(&net.app, &net.slot).await;
    }
    let ancien = {
        let mut g = net.eph.lock().await;
        std::mem::replace(&mut *g, Eph { endpoint, _router: router })
    };
    ancien.endpoint.close().await;
    Ok(id)
}

pub async fn start(app: AppHandle) -> anyhow::Result<Net> {
    let slot: Slot = Arc::new(Mutex::new(ConnState::default()));
    let send_cancel = Arc::new(AtomicBool::new(false));
    let recv_cancel = Arc::new(AtomicBool::new(false));
    let settings = Settings::default();
    let mut startup_notices: Vec<String> = Vec::new();
    let (dossier, avis_dossier) = dossier_de_reception_au_demarrage_depuis(&download_dir_path());
    startup_notices.extend(avis_dossier);
    if dossier.is_some() {
        poser_dossier_en_memoire(&settings, dossier);
    }
    // Coffre à côté de identity.key : verrouillé (ou absent) jusqu'à ce que l'UI l'ouvre. Verrouillé :
    // sessions et groupes sont refusés « verrouille », à tous (`Settings::refuser`). Absent : les amis
    // le sont aussi, par le tunnel, et l'identité éphémère marche en anonyme.
    let securite = Arc::new(Securite::new(crate::profil::donnees_locales().join("ghost-link")));
    // Masques jetables : rien n'est lu ni verrouillé avant l'ouverture du coffre.
    let masques = Arc::new(Masques::new(crate::profil::donnees_locales().join("ghost-link").join("masques")));
    // Contrôle d'accès posé AVANT la construction des routeurs : ceux-ci acceptent des
    // connexions dès qu'ils existent, bien avant que la WebView ait pu pousser quoi que ce
    // soit. Couche 7 : avec un coffre, fermé à tous jusqu'à son ouverture.
    acces_au_demarrage(&settings, securite.etat().await != "absent", &access_path());
    let incoming = Incoming::default();
    let mesh: Mesh = Arc::new(StdMutex::new(HashMap::new()));
    let connecting: Connecting = Arc::new(StdMutex::new(HashSet::new()));
    let video_rx = VideoRx::default();

    // Identité PERMANENTE : clé persistante = code ami stable.
    let IdentiteChargee { cle, avis, temporaire: identite_temporaire } = charger_identite(&identity_path(), &legacy_identity_path(), &DPAPI);
    startup_notices.extend(avis);
    startup_notices.extend(crate::plantage::avis());
    let perm = build_endpoint(cle).await?;
    // Le départage du maillage compare TOUJOURS le code permanent (c'est lui que les pairs
    // composent pour le groupe), y compris dans le routeur éphémère.
    let me = perm.id().to_string();
    let _perm_router = build_router(&perm, &app, &slot, &recv_cancel, &settings, &incoming, &mesh, &video_rx, &me, false, &securite, &masques);

    // Identité ÉPHÉMÈRE : clé aléatoire en mémoire, régénérée à chaque lancement.
    let eph_ep = build_endpoint(SecretKey::generate()).await?;
    let eph_router = build_router(&eph_ep, &app, &slot, &recv_cancel, &settings, &incoming, &mesh, &video_rx, &me, true, &securite, &masques);
    let eph = Arc::new(Mutex::new(Eph {
        endpoint: eph_ep,
        _router: eph_router,
    }));

    Ok(Net {
        app,
        perm,
        _perm_router,
        eph,
        slot,
        send_cancel,
        recv_cancel,
        settings,
        incoming,
        mesh,
        connecting,
        video_rx,
        securite,
        masques,
        startup_notices,
        identite_temporaire,
    })
}

/// Attache (ou remplace) le canal binaire WebView qui recevra la vidéo native.
pub fn video_attach(net: &Net, channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>) {
    *net.video_rx.canal.lock().unwrap_or_else(|e| e.into_inner()) = Some(channel);
}

/// Sonde un ami par son code : tente une connexion légère (ALPN présence) avec un délai borné.
/// Renvoie true s'il est joignable ET qu'il ne nous a pas refusés, false sinon.
///
/// ⚠️ Réussir `connect()` NE suffit PAS à conclure « en ligne et d'accord pour le dire » :
/// iroh n'appelle le handler du pair (`Presence::accept`, qui applique `allows()`) qu'APRÈS
/// la fin de la poignée de main (iroh `protocol.rs`, handle_connection), alors que notre
/// `connect()` rend la main dès NOTRE poignée de main finie — donc toujours avant. Jusqu'en
/// v0.37.3, ce test seul rendait le filtre « amis uniquement » de la présence inopérant :
/// un ex-ami voyait toujours « en ligne » (reproduit : experiences-audit-2026-09-22,
/// `presence`). On attend donc la fermeture et on lit sa raison : « not-a-friend » = refus.
/// Rien ne change sur le fil : un pair ≤ v0.36 (sans filtre) ferme sans raison → en ligne.
///
/// LIMITE ASSUMÉE : un client MODIFIÉ peut toujours déduire la présence de la simple
/// réussite de la poignée de main. Ceci fait respecter le filtre par l'application standard ;
/// seul le fait de ne pas divulguer son code permanent protège contre un client hostile.
pub async fn probe(net: &Net, id_str: &str) -> bool {
    let id: EndpointId = match id_str.trim().parse() {
        Ok(i) => i,
        Err(_) => return false,
    };
    let addr = EndpointAddr::from(id);
    // On sonde via l'identité permanente (les amis nous connaissent par elle).
    let conn = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        net.perm.connect(addr, PRESENCE_ALPN),
    )
    .await
    {
        Ok(Ok(conn)) => conn,
        _ => return false,
    };
    // Le handler du pair rend la main aussitôt (autorisé) ou ferme avec « not-a-friend »
    // (refusé) : dans les deux cas la fermeture arrive en un aller-retour. Sans fermeture
    // sous 1,5 s, on garde le verdict historique (joignable = en ligne).
    let refuse = match tokio::time::timeout(std::time::Duration::from_millis(1500), conn.closed()).await {
        Ok(e) => est_refus_de_presence(&e),
        Err(_) => false,
    };
    conn.close(0u32.into(), b"bye");
    !refuse
}

/// La fermeture reçue est-elle le refus explicite de `Presence::accept` ?
fn est_refus_de_presence(e: &iroh::endpoint::ConnectionError) -> bool {
    matches!(e, iroh::endpoint::ConnectionError::ApplicationClosed(c) if c.reason.as_ref() == b"not-a-friend")
}

/// Poignée de main applicative du composeur : on n'est « connecté » qu'une fois que le pair
/// a ACCEPTÉ (côté récepteur, l'ack n'est envoyé qu'après le clic « Accepter »). Évite le
/// faux « Connecté » suivi d'un « Déconnecté » quand le pair refuse.
///
/// En cas d'échec, l'erreur dit POURQUOI. `Ghost::accept` ferme avec un motif précis, mais
/// on renvoyait « connexion refusée ou pair injoignable » quel qu'il soit : un non-ami qui
/// composait un pair réglé sur « amis uniquement » ne pouvait pas deviner qu'il lui suffisait
/// d'être ajouté (vécu sur la v0.38.0 : « rien ne se passe »).
async fn poignee_de_main(conn: &Lien) -> anyhow::Result<()> {
    let essai = async {
        let (mut s, mut r) = conn.open_bi().await?;
        AsyncWriteExt::write_all(&mut s, &[KIND_HELLO]).await?;
        let _ = s.shutdown().await;
        let mut ack = [0u8; 1];
        AsyncReadExt::read_exact(&mut r, &mut ack).await?;
        anyhow::ensure!(ack[0] == 1, "réponse inattendue du pair");
        anyhow::Ok(())
    };
    // 50 s : au-delà des 45 s d'attente de la bannière chez le pair, dont le « refused »
    // arrive donc toujours avant.
    let echec = match tokio::time::timeout(std::time::Duration::from_secs(50), essai).await {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(e)) => Some(e),
        Err(_) => None,
    };
    // Lire le motif AVANT de fermer nous-mêmes (sinon on ne lirait que notre propre fermeture).
    let motif = conn.close_reason().as_ref().and_then(motif_de_refus);
    conn.close(0u32.into(), b"no-hello");
    Err(match (motif, echec) {
        (Some(m), _) => anyhow::anyhow!("{m}"),
        (None, None) => anyhow::anyhow!("pas de réponse du pair en 50 s."),
        (None, Some(e)) => anyhow::anyhow!("connexion interrompue avant l'acceptation ({e})."),
    })
}

/// Motifs de fermeture posés par `Ghost::accept` (et par le tunnel) : c'est un CONTRAT avec
/// `poignee_de_main`, qui les traduit ici pour l'utilisateur. Chaque motif a son texte dans
/// `tunnel::etat::expliquer` ; en poser un nouveau = l'y ajouter (et dans `MOTIFS_HORS_TUNNEL`
/// s'il ne vient pas du tunnel).
fn motif_de_refus(e: &iroh::endpoint::ConnectionError) -> Option<&'static str> {
    crate::tunnel::etat::expliquer_du_pair(&crate::tunnel::lien::motif_du_pair(e)?)
}

/// Le pair a coupé la poignée de main TLS faute de protocole commun (alerte TLS 120,
/// `no_application_protocol`) : il parle une autre version du protocole. Lu sur le code d'erreur QUIC,
/// jamais sur le texte. Un 0.38, lui, ne répond rien : voir `composer_alpn`.
fn version_incompatible(e: &iroh::endpoint::ConnectError) -> Option<String> {
    version_incompatible_selon(e, "")
}

/// Pour un groupe ou un appairage, l'alerte 120 a une autre cause : l'identité éphémère (code du
/// moment) ne sert que la session et la présence (`build_router`).
fn version_incompatible_hors_session(e: &iroh::endpoint::ConnectError) -> Option<String> {
    version_incompatible_selon(
        e,
        " Ou bien tu l'as enregistré sous son code du moment : les groupes et l'appairage demandent son \
         code permanent (dans ses Réglages). Demande-le-lui et remplace l'ancien dans tes amis.",
    )
}

fn version_incompatible_selon(e: &iroh::endpoint::ConnectError, autre_cause: &str) -> Option<String> {
    use iroh::endpoint::{ConnectError, ConnectingError, ConnectionError, TransportErrorCode};
    let c = match e {
        ConnectError::Connection { source, .. } => source,
        ConnectError::Connecting { source: ConnectingError::ConnectionError { source, .. }, .. } => source,
        _ => return None,
    };
    match c {
        ConnectionError::ConnectionClosed(f) if f.error_code == TransportErrorCode::crypto(120) => Some(format!(
            "pair joignable mais incompatible : sa version de ghost link ne parle pas le même protocole que \
             la tienne (le chiffrement des connexions a changé). Mettez-vous tous les deux à jour vers la \
             même version.{autre_cause} ({e})"
        )),
        _ => None,
    }
}

const VERSION_MUETTE: &str = "pair joignable, mais il ne répond pas sur le protocole de session : sa version de ghost \
     link est sans doute plus ancienne que la tienne (le chiffrement des connexions a changé). Mettez-vous tous \
     les deux à jour vers la même version.";

/// Composition QUIC qui n'a pas donné de connexion.
enum EchecComposition {
    /// Le pair a fermé la poignée de main (refus, alerte 120…).
    Ferme(iroh::endpoint::ConnectError),
    /// Il répond à la présence, mais la recomposition est restée muette : une autre version.
    MuetMaisPresent,
    /// Rien n'a répondu dans le délai.
    SansReponse,
}

/// Part de la fin du délai de composition prise par la sonde de présence, au plus.
const SONDE_MAX: std::time::Duration = std::time::Duration::from_secs(5);

/// Compose `alpn`. Personne ne répond : échec au bout de `delai`, pas une seconde de plus.
///
/// Un 0.38 (iroh 0.98) ne renvoie pas l'alerte 120 à notre ClientHello post-quantique, qui tient sur
/// deux paquets : il se tait, et passerait pour « hors ligne » (mesuré avec un vrai iroh 0.98, en
/// direct et par relais). Toutes les versions servent la présence (`/0`) : sur la fin du délai, une
/// sonde de présence part en parallèle de la composition. Sa poignée de main suffit, sans lire la
/// raison de fermeture (« not-a-friend » veut aussi dire « joignable »). Si elle répond, le pair est
/// là maintenant, sans l'avoir forcément été pendant la composition (appli lancée ou relancée,
/// premier contact lent) : on le recompose sur `alpn`, au plus `RECOMPOSITION`. Une composition
/// neuve relit l'annuaire, donc trouve la nouvelle adresse d'un ami qui vient de relancer son appli.
/// Seule une recomposition restée muette conclut à une autre version. La première composition court
/// jusqu'au bout du délai ; la première connexion obtenue gagne, abandonner l'autre la ferme.
async fn composer_alpn(
    ep: &Endpoint,
    addr: EndpointAddr,
    alpn: &[u8],
    delai: std::time::Duration,
) -> Result<iroh::endpoint::Connection, EchecComposition> {
    let sonde = (delai / 2).min(SONDE_MAX);
    let present = AtomicBool::new(false);
    let premiere = tokio::time::timeout(delai, ep.connect(addr.clone(), alpn));
    let reprise = async {
        tokio::time::sleep(delai - sonde).await;
        match tokio::time::timeout(sonde, ep.connect(addr.clone(), PRESENCE_ALPN)).await {
            Ok(Ok(c)) => c.close(0u32.into(), b""),
            _ => return std::future::pending().await,
        }
        present.store(true, Ordering::SeqCst);
        tokio::time::timeout(RECOMPOSITION, ep.connect(addr.clone(), alpn)).await
    };
    tokio::pin!(premiere, reprise);
    let recomposition = tokio::select! {
        r = &mut premiere => match r {
            Ok(Ok(c)) => return Ok(c),
            Ok(Err(e)) if !present.load(Ordering::SeqCst) => return Err(EchecComposition::Ferme(e)),
            Err(_) if !present.load(Ordering::SeqCst) => return Err(EchecComposition::SansReponse),
            // Le pair vient de répondre à la présence : la recomposition tranche.
            _ => reprise.as_mut().await,
        },
        r = &mut reprise => r,
    };
    match recomposition {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(EchecComposition::Ferme(e)),
        Err(_) => Err(EchecComposition::MuetMaisPresent),
    }
}

/// Échec de la composition QUIC d'un lien de groupe. Le maillage compose en tâche de fond, sans
/// `#connStatus` : une version incompatible est signalée (notice + Journal, une fois par pair jusqu'à une
/// liaison réussie, voir `Securite::signaler_refus`) ; un membre hors ligne reste silencieux, c'est le cas
/// normal d'un groupe.
fn echec_composition_maillage(
    securite: &Securite,
    s: &dyn crate::tunnel::etat::Signaler,
    pair: [u8; 32],
    e: &iroh::endpoint::ConnectError,
) -> anyhow::Error {
    match version_incompatible_hors_session(e) {
        Some(t) => {
            securite.signaler_refus(s, pair, crate::tunnel::etat::MOTIF_VERSION, &t);
            anyhow::anyhow!("{t}")
        }
        None => anyhow::anyhow!("connexion groupe: {e}"),
    }
}

/// Texte d'un échec de connexion QUIC d'une session 1-à-1 (avant tout échange applicatif).
fn texte_injoignable(e: &iroh::endpoint::ConnectError) -> String {
    texte_injoignable_selon(e, sans_relais())
}

/// En mode « sans relais », un échec a une cause de plus, et c'est souvent elle : la dire.
fn texte_injoignable_selon(e: &iroh::endpoint::ConnectError, sans_relais: bool) -> String {
    version_incompatible(e).unwrap_or_else(|| {
        let direct = cause_sans_relais(sans_relais);
        format!(
            "pair injoignable : il est hors ligne, ou ce code n'est plus valable (un code du \
             moment change à chaque lancement de son appli et quand il clique « Changer »).{direct} ({e})"
        )
    })
}

/// La cause d'échec propre au mode « sans relais », à joindre à tout échec de composition.
fn cause_sans_relais(sans_relais: bool) -> &'static str {
    if sans_relais {
        " Tu es en mode « sans relais » : ce pair doit en plus être joignable directement (même \
         réseau local, port que sa box ouvre toute seule, ou adresse publique sur son PC) et publier \
         ses adresses, ce que ne fait pas un pair resté en mode normal ; lui peut te joindre si tu es \
         joignable directement."
    } else {
        ""
    }
}

/// Texte d'une composition restée sans aucune réponse pendant `delai`.
fn texte_sans_reponse(delai: std::time::Duration, sans_relais: bool) -> String {
    format!(
        "pair injoignable : aucune réponse en {} s. Il est hors ligne, ou ce code n'est plus valable \
         (un code du moment change à chaque lancement de son appli et quand il clique « Changer »).{}",
        delai.as_secs(),
        cause_sans_relais(sans_relais)
    )
}

/// Délai de composition d'une session 1-à-1 : recherche de l'adresse, relais, poignée de main QUIC.
/// Sans lui, un pair muet fait attendre `INACTIVITE_MAX_QUIC` (3 min) sous un écran qui annonce
/// « 45 s max » : pair hors ligne dont l'adresse est encore publiée, ou, en mode « sans relais »,
/// pair resté en mode normal (il ne publie que son relais).
const DELAI_COMPOSITION: std::time::Duration = std::time::Duration::from_secs(30);

/// Recomposition sur l'ALPN d'origine quand la sonde de présence a répondu.
const RECOMPOSITION: std::time::Duration = std::time::Duration::from_secs(3);

/// Compose la connexion QUIC d'une session 1-à-1 (voir `composer_alpn` pour les délais).
async fn composer_quic(ep: &Endpoint, addr: EndpointAddr, delai: std::time::Duration) -> anyhow::Result<iroh::endpoint::Connection> {
    composer_alpn(ep, addr, ALPN, delai).await.map_err(|e| match e {
        EchecComposition::Ferme(e) => anyhow::anyhow!("{}", texte_injoignable(&e)),
        EchecComposition::MuetMaisPresent => anyhow::anyhow!(VERSION_MUETTE),
        EchecComposition::SansReponse => anyhow::anyhow!("{}", texte_sans_reponse(delai, sans_relais())),
    })
}

pub async fn connect(net: &Net, input: &str) -> anyhow::Result<String> {
    let input = input.trim();
    // Accepte soit une adresse complète (JSON), soit un simple « code » (EndpointId).
    let addr: EndpointAddr = match serde_json::from_str::<EndpointAddr>(input) {
        Ok(a) => a,
        Err(_) => {
            let id: EndpointId = input
                .parse()
                .map_err(|_| anyhow::anyhow!("code ou adresse invalide"))?;
            EndpointAddr::from(id)
        }
    };
    // Auto : ami connu → identité PERMANENTE (il nous reconnaît, marche avec « amis uniquement ») ;
    // inconnu → identité ÉPHÉMÈRE (on ne révèle pas notre code permanent).
    let target = addr.id.to_string();
    let is_friend = net.settings.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(&target);
    let ep = if is_friend { net.perm.clone() } else { net.eph.lock().await.endpoint.clone() };
    let (pair, id_local, ephemere) = (*addr.id.as_bytes(), *ep.id().as_bytes(), !is_friend);
    // « N'accepter que mes amis appairés » dit qui peut m'appeler, pas qui j'appelle : cette session ne se ferme que si on l'allume d'ici là.
    let allumages = net.securite.appaires_allumages();
    let mut deuxieme_essai = false;
    let conn = loop {
        // Le tour AVANT la connexion : voir `tunnel::etat::Pupitre`.
        let tour = net.securite.tour_sortant(pair, id_local, ephemere).await.map_err(|e| anyhow::anyhow!("{}", expliquer_erreur(&e)))?;
        let conn = composer_quic(&ep, addr.clone(), DELAI_COMPOSITION).await?;
        // Couche 2 : tunnel identifié vers un ami, anonyme depuis l'identité éphémère.
        match net.securite.composer(&net.app, tour, conn, ALPN, id_local, ephemere, None).await {
            Ok((conn, _issue)) => break conn,
            Err(e) => {
                let texte = expliquer_erreur(&e);
                // Il nous composait au même instant, en général pour un groupe commun (les deux apps
                // viennent de s'ouvrir) : on recompose quand il a fini, passé son anti-spam. Sauf
                // s'il demande lui aussi une session : sa bannière est à l'écran.
                let croisement = matches!(&e, crate::tunnel::poignee::ErreurPoignee::RefusDuPair(m) if m == "croise");
                if !croisement || deuxieme_essai {
                    anyhow::bail!(texte);
                }
                deuxieme_essai = true;
                tokio::time::sleep(ANTI_SPAM + std::time::Duration::from_millis(200)).await;
                if net.incoming.demande_de(&target) || current(&net.slot).await.is_some_and(|c| c.remote_id() == addr.id) {
                    anyhow::bail!(texte);
                }
            }
        }
    };

    poignee_de_main(&conn).await?;

    let peer = conn.remote_id().to_string();
    let app2 = net.app.clone();
    let slot2 = net.slot.clone();
    let rc = net.recv_cancel.clone();
    let st = net.settings.clone();
    // Un non-ami a été composé depuis l'identité ÉPHÉMÈRE (cf. plus haut) : la session vit
    // avec cet endpoint, rotate_eph devra la fermer proprement.
    let via_eph = !is_friend;
    let (masques, securite) = (Arc::clone(&net.masques), Arc::clone(&net.securite));
    tokio::spawn(async move { run_conn(Arc::new(app2), slot2, rc, st, conn, via_eph, masques, securite, Some(allumages)).await });
    Ok(peer)
}

/// Connexion d'un appairage. L'attente la plus longue de celui qui saisit le code (son tour, cette
/// connexion, la poignée de main, la réponse de l'autre côté) est annoncée par l'interface
/// (`coffre-logique.ts`) : un test tient les deux ensemble.
const DELAI_CONNEXION_APPAIRAGE: std::time::Duration = std::time::Duration::from_secs(15);

/// Appairage en personne, côté saisie (couche 8) : compose le code PERMANENT de l'ami, qui a
/// affiché un code pour nous, et mène la poignée de main en mode appairage avec le secret saisi.
/// Renvoie l'empreinte de l'ami, désormais épinglée des deux côtés.
pub async fn appairer(net: &Net, ami: &str, saisie: &str) -> Result<String, String> {
    let secret = crate::tunnel::etat::lire_code(saisie)?;
    let id: EndpointId = ami.trim().parse().map_err(|_| "code d'ami invalide".to_string())?;
    let id_local = *net.perm.id().as_bytes();
    let tour = net.securite.tour_sortant(*id.as_bytes(), id_local, false).await.map_err(|e| expliquer_erreur(&e))?;
    let conn = tokio::time::timeout(DELAI_CONNEXION_APPAIRAGE, net.perm.connect(EndpointAddr::from(id), APPAIRAGE_ALPN))
        .await
        .map_err(|_| "pair injoignable (délai dépassé) : son appli doit être ouverte et à jour, avec le code affiché.".to_string())?
        .map_err(|e| texte_echec_appairage(&e))?;
    net.securite.composer_appairage(&net.app, tour, conn, id_local, &secret).await
}

/// Texte d'un échec de la composition QUIC d'un appairage.
fn texte_echec_appairage(e: &iroh::endpoint::ConnectError) -> String {
    version_incompatible_hors_session(e).unwrap_or_else(|| format!("pair injoignable : {e}"))
}

/// Ferme la connexion en cours et prévient l'UI locale (le pair est prévenu par la fermeture QUIC).
pub async fn disconnect(app: &AppHandle, slot: &Slot) {
    let peer = {
        let mut g = slot.lock().await;
        g.generation += 1;
        g.via_eph = false;
        match g.conn.take() {
            Some(c) => {
                let id = c.remote_id().to_string();
                c.close(0u32.into(), b"bye");
                Some(id)
            }
            None => None,
        }
    };
    if let Some(p) = peer {
        let _ = app.emit("ghost-disconnected", p);
    }
}

/// Transfert de fichier entrant en cours de réassemblage (plusieurs flux écrivent à leur offset).
struct Inbound {
    /// `None` : pas créé, ou réception finie, complète ou non. Rien ne s'y écrit.
    file: tokio::sync::Mutex<Option<tokio::fs::File>>,
    received: AtomicU64,
    pas_ecrit: AtomicBool, // le disque a refusé une écriture : ce n'est pas l'expéditeur qui a renoncé
    size: u64, // GL-1 : taille déclarée/acceptée — borne les écritures des flux de données.
}

impl Inbound {
    fn neuf(fichier: Option<tokio::fs::File>, size: u64) -> Self {
        Self { file: tokio::sync::Mutex::new(fichier), received: Default::default(), pas_ecrit: Default::default(), size }
    }
}

type Inbounds = Arc<StdMutex<HashMap<u64, Arc<Inbound>>>>;

/// Enregistre une réception acceptée et crée son fichier : rend aussi son chemin, et si la marque « venu d'Internet » est posée.
/// Les octets arrivent dès l'accord : leurs flux attendent le fichier derrière son verrou, car un disque en veille met des
/// secondes à répondre. S'il ne peut pas être créé, l'inscription reste, sans fichier : ils se ferment aussitôt, même arrivés après.
async fn ouvrir_reception(inbounds: &Inbounds, id: u64, settings: &Settings, nom: &str, size: u64) -> anyhow::Result<(Arc<Inbound>, PathBuf, bool)> {
    let inb = Arc::new(Inbound::neuf(None, size));
    let mut fichier = inb.file.lock().await;
    inbounds.lock().unwrap_or_else(|e| e.into_inner()).insert(id, inb.clone());
    let dir = settings.recv_dir();
    // Téléchargements, supprimé entre-temps, est recréé. Pas un dossier choisi : la clé USB qu'il désigne a pu être remplacée par
    // une autre, où le fichier partirait en clair.
    if settings.dossier_choisi().is_none() {
        let _ = tokio::fs::create_dir_all(&dir).await; // en vain, la création du fichier dit pourquoi
    }
    let (dest, cree, marque) = create_recv_file(&dir, nom, size).await?;
    *fichier = Some(cree);
    drop(fichier);
    Ok((inb, dest, marque))
}

/// SHA-256 d'un fichier : l'expéditeur l'annonce, le destinataire relit ce qu'il a reçu. Rapporte les octets déjà hachés (~4 fois par
/// seconde) : sur un fichier de 200 Go ce calcul dure des minutes (mesuré : 1,2 Go/s sur un i7-14700K avec le fichier en cache, donc
/// ≥ 2,8 min ; un disque ordinaire est bien plus lent). `limite` : ses premiers octets seulement, et il doit les avoir.
async fn sha256_file_prog(
    path: &Path,
    limite: Option<u64>,
    cancel: Option<&Arc<AtomicBool>>,
    on_progress: impl FnMut(u64) + Send + 'static,
) -> anyhow::Result<[u8; 32]> {
    let path = path.to_path_buf();
    let cancel = cancel.cloned();
    tokio::task::spawn_blocking(move || sha256_blocking(&path, limite, cancel.as_ref(), on_progress))
        .await
        .map_err(|e| anyhow::anyhow!("calcul d'empreinte interrompu: {e}"))?
}

/// Cœur BLOQUANT du hachage. Un fil lit par blocs de 4 Mio pendant que celui-ci hache : le
/// disque n'attend plus la fin du calcul de chaque bloc (avant : lecture 1 Mio, calcul,
/// lecture suivante — le disque restait inactif pendant tout le calcul).
fn sha256_blocking(
    path: &Path,
    limite: Option<u64>,
    cancel: Option<&Arc<AtomicBool>>,
    mut on_progress: impl FnMut(u64),
) -> anyhow::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    const BLOC: usize = 4 << 20;
    let illisible = |e: std::io::Error| anyhow::anyhow!("lecture du fichier impossible : {e}");
    let mut f = std::fs::File::open(path).map_err(illisible)?.take(limite.unwrap_or(u64::MAX));
    // Canal borné : le lecteur ne prend jamais plus de ~12 Mio d'avance.
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<Vec<u8>>>(3);
    let lecteur = std::thread::spawn(move || loop {
        let mut buf = vec![0u8; BLOC];
        match f.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                let fin = n == 0;
                if tx.send(Ok(buf)).is_err() || fin {
                    return; // récepteur parti (annulation/erreur) ou fin de fichier
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                let _ = tx.send(Err(e));
                return;
            }
        }
    });
    let mut h = Sha256::new();
    let mut fait = 0u64;
    let mut dernier = std::time::Instant::now();
    let res: anyhow::Result<()> = loop {
        // Annulation réactive : vérifiée avant chaque bloc de 4 Mio.
        if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            break Err(anyhow::anyhow!("annulé"));
        }
        match rx.recv() {
            Ok(Ok(b)) if b.is_empty() => break Ok(()),
            Ok(Ok(b)) => {
                h.update(&b);
                fait += b.len() as u64;
                if dernier.elapsed() >= std::time::Duration::from_millis(250) {
                    on_progress(fait);
                    dernier = std::time::Instant::now();
                }
            }
            Ok(Err(e)) => break Err(illisible(e)),
            Err(_) => break Err(anyhow::anyhow!("lecture interrompue")),
        }
    };
    drop(rx); // débloque le lecteur s'il attend de la place dans le canal
    let _ = lecteur.join();
    res?;
    if limite.is_some_and(|l| fait < l) {
        return Err(illisible(std::io::ErrorKind::UnexpectedEof.into()));
    }
    on_progress(fait);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

/// Arrête une tâche quand la session finit, retour ou abandon de `run_conn`.
struct GardeTache(tokio::task::AbortHandle);

impl Drop for GardeTache {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Ce que les tâches de flux d'une session 1-à-1 partagent.
pub(crate) struct ContexteSession {
    masques: Arc<Masques>,
    pair: [u8; 32],
    identifie: bool,
    /// L'avis « texte sous masque reçu dans une session anonyme » : une fois par session.
    refus_dit: AtomicBool,
}

/// Session identifiée : ouvre la session de masque et lance sa tâche de reprise. Session anonyme : None.
/// Les gardes rendues arrêtent la tâche, puis retirent la session, quand on les lâche.
async fn demarrer_masque(s: Arc<dyn Signaler>, masques: &Arc<Masques>, lien: &Lien) -> Option<(GardeTache, GardeSession)> {
    if lien.mode() != Mode::Identifie {
        return None;
    }
    let pair = *lien.remote_id().as_bytes();
    let id_lien = lien.stable_id();
    let (garde, avis) = masques.ouvrir_session(pair, id_lien, Arc::new(lien.clone())).await;
    masque::signaler(&*s, &pair, avis);
    // La tâche tient le gestionnaire et le signaleur, jamais le lien. Boucle sans fin : seul `abort` l'arrête.
    let masques = Arc::clone(masques);
    let reprise = tokio::spawn(async move {
        let mut horloge = tokio::time::interval(masque::TIC);
        horloge.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            horloge.tick().await;
            let avis = masques.tic(pair, id_lien).await;
            masque::signaler(&*s, &pair, avis);
        }
    });
    // Détruit dans l'ordre des champs : la tâche d'abord, la session ensuite.
    Some((GardeTache(reprise.abort_handle()), garde))
}

/// `appel` : si c'est l'utilisateur qui appelle, `Securite::appaires_allumages` à son clic.
#[allow(clippy::too_many_arguments)]
async fn run_conn(s: Arc<dyn Signaler>, slot: Slot, recv_cancel: Arc<AtomicBool>, settings: Settings, connection: Lien, via_eph: bool, masques: Arc<Masques>, securite: Arc<Securite>, appel: Option<u64>) {
    let peer = connection.remote_id().to_string();
    let (mygen, remplacee) = {
        let mut g = slot.lock().await;
        let remplacee = g.conn.take().map(|old| {
            old.close(0u32.into(), b"reconnect");
            old.remote_id().to_string()
        });
        g.generation += 1;
        g.conn = Some(connection.clone());
        g.via_eph = via_eph;
        (g.generation, remplacee)
    };
    // Une session REMPLACÉE (connexion entrante acceptée pendant une session) doit être vue
    // comme terminée AVANT que la nouvelle ne commence. Sans cet événement, l'ancienne boucle
    // sortait sans rien dire (génération périmée) : l'UI gardait l'appel en cours — micro
    // OUVERT — et l'historique du chat de l'ancien pair dans la conversation du nouveau.
    if let Some(ancien) = remplacee {
        s.signaler("ghost-disconnected", ancien.into());
    }
    signaler_tls(&*s, &connection, "session");
    s.signaler("ghost-connected", peer.as_str().into());
    // Dans cet ordre, inscrite puis relue : le coffre a pu s'ouvrir, ou « N'accepter que mes amis appairés » s'allumer, pendant
    // la poignée de main. Plus tôt, la coupure qui suit ces gestes ne trouvait pas la session. Fermée ici, elle finit plus bas.
    let ecartee = appel.is_none_or(|n| n != securite.appaires_allumages()) && refuser_non_appaire(&*s, &securite, &connection).await;
    if !ecartee && anonyme_d_un_ami(&connection, &securite).await {
        connection.close(0u32.into(), FERMETURE_ANONYME);
        securite.session_tardive.store(true, Ordering::SeqCst);
        dire_session_anonyme(&*s, connection.remote_id().as_bytes(), "session-tardive");
    }
    // Après `ghost-connected` (l'interface n'applique un avis du masque qu'à la session affichée), avant la
    // boucle (le premier défi part avant tout le reste). Les gardes tombent au retour comme à l'abandon :
    // `let _gardes`, jamais `let _`, qui les détruirait sur-le-champ.
    let pair = *connection.remote_id().as_bytes();
    let identifie = connection.mode() == Mode::Identifie;
    let _gardes = demarrer_masque(Arc::clone(&s), &masques, &connection).await;
    let contexte = Arc::new(ContexteSession { masques, pair, identifie, refus_dit: AtomicBool::new(false) });
    let inbounds: Inbounds = Arc::new(StdMutex::new(HashMap::new()));
    let quota_img: Arc<AtomicU64> = Arc::new(AtomicU64::new(0)); // images en vol de CETTE session
    let tour_img = Arc::new(tokio::sync::Semaphore::new(1)); // un ré-encodage à la fois (reencodage.rs)
    let refus_img: Arc<StdMutex<Option<std::time::Instant>>> = Arc::new(StdMutex::new(None)); // rythme des signalements de refus

    #[allow(clippy::while_let_loop)]
    loop {
        match connection.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let s = Arc::clone(&s);
                let cancel = recv_cancel.clone();
                let quota_img = quota_img.clone();
                let tour_img = tour_img.clone();
                let refus_img = refus_img.clone();
                let settings = settings.clone();
                let inbounds = inbounds.clone();
                // Identité AUTHENTIFIÉE du pair (remote_id, garantie par le TLS d'iroh).
                // Les demandes d'ami portent un code PERMANENT auto-déclaré : l'UI doit
                // pouvoir comparer les deux, sinon elle enregistre un code arbitraire.
                let from = peer.clone();
                let lien = connection.clone();
                let contexte = Arc::clone(&contexte);
                tokio::spawn(async move {
                    // Premier octet : type de flux.
                    let Some(kind) = lire_type(&mut recv).await else {
                        return;
                    };
                    if kind == KIND_CELLULE {
                        // Couche 6 : chat, demandes d'ami et signaux d'appel n'arrivent plus que
                        // par là. Sur un flux direct, ils sont ignorés : un seul chemin.
                        accueillir_cellule(&*s, &lien, &from, send, &mut recv, Some(&*contexte)).await;
                        return;
                    }
                    if kind == KIND_IMG {
                        // Une image est un échange de l'utilisateur : la couverture suit.
                        lien.noter_conversation();
                        let parsed = lire_image_1a1(&mut recv, &quota_img).await;
                        // Voir la note du chemin de groupe : la garde doit survivre à l'emit.
                        match parsed {
                            // Couche 9 : ré-encodé avant la WebView (voir le chemin de groupe).
                            Ok((author, name, _mime_annonce, data, _budget)) => match crate::reencodage::reencoder_a_son_tour(&tour_img, data).await {
                                Ok(propre) => {
                                    use base64::Engine;
                                    let b64 = base64::engine::general_purpose::STANDARD.encode(&propre.octets);
                                    s.signaler("ghost-chat-img", serde_json::json!({ "author": author, "name": name, "mime": propre.mime, "dataB64": b64 }));
                                }
                                Err(r) => signaler_refus_image(&*s, &refus_img, &from, &anyhow::Error::from(RefusImage::from(&r))),
                            },
                            Err(e) => signaler_refus_image(&*s, &refus_img, &from, &e),
                        }
                        return;
                    }
                    if kind == KIND_HELLO {
                        // Poignée de main : on a accepté la connexion → on confirme à l'initiateur.
                        let _ = AsyncWriteExt::write_all(&mut send, &[1u8]).await;
                        let _ = send.shutdown().await;
                        return;
                    }
                    if kind == KIND_FDATA {
                        recevoir_tranche(&mut recv, &inbounds).await;
                        return;
                    }
                    if kind != KIND_FILE {
                        return; // type de flux inconnu : on ignore (compat ascendante + sécurité)
                    }
                    // Une offre de fichier est un échange de l'utilisateur : la couverture suit.
                    lien.noter_conversation();

                    // KIND_FILE (flux de contrôle d'un transfert multi-flux) :
                    // [u64 id][u16 nom_len][nom][u64 taille][u8 nflux], puis, après l'accord, l'empreinte (`lire_empreinte`)
                    // NE PAS effacer ici l'annulation de l'utilisateur : ce code s'exécute pour
                    // CHAQUE flux KIND_FILE du pair, avant l'analyse de l'entête et avant tout
                    // consentement. Un pair qui ouvrait des flux d'un octet (0x01) pendant un
                    // transfert annulé effaçait l'annulation avant que la boucle de réception
                    // (60 ms) ne la lise : le fichier arrivait quand même (audit 2026-11). Elle
                    // n'est remise à zéro qu'APRÈS l'acceptation d'une offre, plus bas.
                    let (id, name, size) = match lire_entete_offre(&mut recv).await {
                        Ok(e) => (e.id, e.nom, e.taille),
                        Err(_) => return,
                    };

                    // SEC-2 : refuser d'emblée si l'espace disque libre est insuffisant.
                    // On répond [2] (et non [0]) pour que l'émetteur affiche la VRAIE raison
                    // (« espace disque insuffisant ») au lieu d'un « refusé » générique. Rétro-compatible :
                    // un ancien émetteur traite [2] comme « != 1 » = refus.
                    if let Some(free) = place_insuffisante(&settings.recv_dir(), size) {
                        let _ = AsyncWriteExt::write_all(&mut send, &[2u8]).await;
                        let _ = send.shutdown().await;
                        s.signaler(
                            "ghost-recv-nospace",
                            serde_json::json!({ "name": name, "size": size, "free": free, "dir": settings.recv_dir().to_string_lossy() }),
                        );
                        return;
                    }

                    // Demander l'autorisation AVANT de recevoir.
                    let Some((offre, reponse)) = settings.offres.inscrire(&*s, &from, &name, "ghost-recv-rejected") else {
                        let _ = AsyncWriteExt::write_all(&mut send, &[0u8]).await;
                        let _ = send.shutdown().await;
                        return;
                    };
                    let offer_id = offre.id;
                    // `dir` : le consentement dit OÙ le fichier va atterrir (cf. groupe).
                    s.signaler(
                        "ghost-recv-offer",
                        serde_json::json!({ "id": offer_id, "name": name, "size": size, "dir": settings.recv_dir().to_string_lossy() }),
                    );
                    if !offre.conclure(reponse, offre_retiree(&lien, &mut recv), &mut send).await {
                        let _ = send.shutdown().await;
                        return;
                    }
                    // L'utilisateur vient d'ACCEPTER cette offre : une annulation d'un transfert
                    // précédent ne doit pas tuer celui-ci (voir plus haut).
                    cancel.store(false, Ordering::SeqCst);

                    let (inb, provisoire, marque) = match ouvrir_reception(&inbounds, id, &settings, &name, size).await {
                        Ok(v) => v,
                        Err(e) => {
                            // Acceptation déjà envoyée : un `return` muet laissait l'utilisateur
                            // (qui vient de cliquer « Accepter ») et l'émetteur sans rien. Le
                            // reset fait échouer l'émetteur tout de suite au lieu d'attendre.
                            send.reset(0u32.into());
                            s.signaler("ghost-recv-failed", serde_json::json!({ "name": name, "error": e.to_string() }));
                            return;
                        }
                    };
                    s.signaler("ghost-recv-start", serde_json::json!({ "name": name, "size": size }));
                    s.signaler("ghost-recv-progress", serde_json::json!({ "name": name, "received": 0u64, "size": size }));

                    // Attendre le réassemblage complet (les flux KIND_FDATA remplissent `received`).
                    let mut last_emit = std::time::Instant::now();
                    let arrive = attendre_les_octets(&inb, &lien, &mut recv, &cancel, |recus| {
                        if last_emit.elapsed().as_millis() >= 100 {
                            s.signaler("ghost-recv-progress", serde_json::json!({ "name": name, "received": recus, "size": size }));
                            last_emit = std::time::Instant::now();
                        }
                    })
                    .await;
                    inbounds.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                    let issue = match arrive {
                        Ok(hash) => {
                            // La barre reste à 100 % pendant la relecture : sa progression dit pourquoi.
                            let (s_v, n_v) = (Arc::clone(&s), name.clone());
                            let relecture = move |fait| {
                                s_v.signaler("ghost-recv-verifying", serde_json::json!({ "name": n_v, "done": fait, "size": size }));
                            };
                            verifier_le_recu(&provisoire, &name, &hash, &cancel, relecture).await
                        }
                        Err(raison) => Err(raison),
                    };
                    match issue {
                        Ok(dest) => {
                            let _ = AsyncWriteExt::write_all(&mut send, b"ok").await;
                            let _ = send.shutdown().await;
                            settings.note_received(&dest); // autorise son aperçu par read_image_bytes
                            s.signaler(
                                "ghost-recv-done",
                                serde_json::json!({ "name": name, "size": size, "path": dest.to_string_lossy(), "motw": marque, "provisoire": dest == provisoire }),
                            );
                        }
                        Err(raison) => {
                            let dire = || {
                                let (ev, donnees) = fin_sans_fichier(&name, raison);
                                s.signaler(ev, donnees);
                                drop(send); // l'expéditeur attend notre réponse
                            };
                            jeter(&provisoire, dire).await;
                        }
                    }
                });
            }
            Err(_) => break,
        }
    }

    signaler_coupure_ratchet(&*s, &connection);
    let mut g = slot.lock().await;
    if g.generation == mygen {
        g.conn = None;
        g.via_eph = false;
        drop(g);
        s.signaler("ghost-disconnected", peer.into());
    }
}

/// Une session coupée par une panne du ratchet (couche 3) le dit, au lieu d'un simple
/// « déconnecté » : trame de contrôle altérée, hors séquence ou sans réponse. Une fois par
/// connexion au plus (elle est morte), donc sans fenêtre anti-rafale.
fn signaler_coupure_ratchet(s: &dyn crate::tunnel::etat::Signaler, lien: &Lien) -> bool {
    let (Some(motif), Some(texte)) = (lien.motif_de_coupure(), lien.coupure_expliquee()) else {
        return false;
    };
    s.signaler("ghost-tunnel-refus", serde_json::json!({ "peer": lien.remote_id().to_string(), "motif": motif, "texte": texte }));
    true
}

/// Envoie un fichier sur la connexion ouverte. Annulable via `send_cancel`, que l'appelant remet à faux avant de toucher au disque.
pub async fn send_file(
    s: Arc<dyn Signaler>,
    slot: &Slot,
    send_cancel: &Arc<AtomicBool>,
    path: &str,
) -> anyhow::Result<String> {
    refuser_fichier_de_masque(path).await?;
    let conn = current(slot)
        .await
        .ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    conn.noter_conversation();
    // Le NOM affiché vient du fichier original ; les octets lus (taille, hash,
    // tranches) viennent de la copie NETTOYÉE de ses métadonnées (meta.rs).
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fichier")
        .to_string();
    let a_lire = Arc::new(prepare_meta(&*s, path, &name, false).await);
    let p = a_lire.chemin();
    let size = taille_lisible(p).await?;

    let id = FILE_SEQ.fetch_add(1, Ordering::SeqCst);
    let nstreams = STREAMS.load(Ordering::SeqCst).clamp(1, 8);

    // Flux de CONTRÔLE : entête, accord du pair, empreinte. Les octets passent par les flux de données.
    let (mut send, mut recv) = sauf_annulation(send_cancel, ouvrir_un_flux(&conn)).await?;

    let mut head = Vec::with_capacity(1 + 8 + 2 + name.len() + 8 + 1);
    head.push(KIND_FILE);
    head.extend_from_slice(&id.to_be_bytes());
    let nb = name.as_bytes();
    head.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    head.extend_from_slice(nb);
    head.extend_from_slice(&size.to_be_bytes());
    head.push(nstreams as u8);
    let accord = async {
        AsyncWriteExt::write_all(&mut send, &head).await.map_err(echec_d_envoi)?;
        // C'est seulement maintenant que le pair VOIT la proposition.
        s.signaler("ghost-send-await", serde_json::json!({ "name": name, "size": size }));
        attendre_l_accord(&mut recv).await
    };
    // Attendre que le pair accepte (ou refuse) le fichier avant d'envoyer les octets.
    if let Err(e) = sauf_annulation(send_cancel, accord).await {
        send.reset(0u32.into());
        return Err(e);
    }

    s.signaler("ghost-send-progress", serde_json::json!({ "name": name, "sent": 0u64, "size": size }));
    // Le pair vérifiera le fichier réassemblé avec elle.
    let empreinte = Empreinte::calculer(Arc::clone(&a_lire), size);

    // Découper le fichier en NSTREAMS tranches contiguës, une par flux parallèle.
    let part = size.div_ceil(nstreams);
    let sent = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for i in 0..nstreams {
        let offset = i * part;
        if offset >= size {
            break; // fichier plus petit que NSTREAMS tranches
        }
        let len = std::cmp::min(part, size - offset);
        let task = send_one_part(
            conn.clone(),
            id,
            offset,
            len,
            p.to_path_buf(),
            size,
            send_cancel.clone(),
            Arc::clone(&s),
            name.clone(),
            sent.clone(),
        );
        tasks.push(tokio::spawn(task));
    }
    // Tout est parti et le calcul dure encore (disque lent, réseau rapide) : sans ceci, la barre resterait à 100 % sans rien dire.
    let avance = |lus| {
        if sent.load(Ordering::SeqCst) == size && lus < size {
            s.signaler("ghost-send-hashing", serde_json::json!({ "name": name, "done": lus, "size": size }));
        }
    };
    let donnee = sauf_annulation(send_cancel, empreinte.donner(&mut send, avance));
    if let Err(e) = tout_est_parti(tasks, donnee).await {
        send.reset(0u32.into());
        return Err(e);
    }
    if let Err(e) = clore(&mut send, send_cancel).await {
        send.reset(0u32.into());
        return Err(e);
    }

    // Tous les octets sont arrivés, mais le pair doit relire le fichier entier pour vérifier
    // son empreinte avant de répondre : sur 200 Go c'est de nouveau des minutes, pendant
    // lesquelles la barre affichait 100 % sans rien dire.
    s.signaler("ghost-send-verifying", serde_json::json!({ "name": name }));
    // Accusé final du pair : "ok" si l'intégrité est vérifiée.
    let mut ack = [0u8; 2];
    match AsyncReadExt::read_exact(&mut recv, &mut ack).await {
        Ok(_) if &ack == b"ok" => Ok(name),
        _ => Err(anyhow::anyhow!(
            "le pair a rejeté le fichier (intégrité non vérifiée ou transfert interrompu)"
        )),
    }
}

/// La réponse du pair à notre offre de fichier. S'il dit oui puis coupe aussitôt (son disque refuse le fichier), la coupure peut
/// doubler le oui.
async fn attendre_l_accord<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<()> {
    let mut decision = [0u8; 1];
    recv.read_exact(&mut decision).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => anyhow::anyhow!("le pair n'a pas répondu"),
        _ => echec_d_envoi(e),
    })?;
    match decision[0] {
        1 => Ok(()),
        // SEC-2 : espace disque insuffisant chez le pair.
        2 => Err(anyhow::anyhow!("espace disque insuffisant chez le pair pour ce fichier")),
        _ => Err(anyhow::anyhow!("refusé par le pair")),
    }
}

/// Rend la main quand l'utilisateur a cliqué « Annuler ».
async fn annulation(annule: &AtomicBool) {
    while !annule.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// `attente`, sauf si l'utilisateur annule d'abord. Un pair qui n'absorbe plus rien bloque chaque écriture, puis chaque ouverture de
/// flux : trois minutes si son PC ne répond plus (veille, câble débranché), sans limite si seul son disque est figé.
async fn sauf_annulation<T>(annule: &AtomicBool, attente: impl std::future::Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    tokio::select! {
        biased; // les deux au même instant : annulé
        () = annulation(annule) => Err(anyhow::anyhow!("annulé")),
        issue = attente => issue,
    }
}

/// Ferme l'échange une fois tout arrivé. Trop tard pour « Annuler », le pair a le fichier ; sauf si la fermeture bloque : il n'absorbe
/// plus rien.
async fn clore<W: AsyncWriteExt + Unpin>(envoi: &mut W, annule: &AtomicBool) -> anyhow::Result<()> {
    tokio::select! {
        biased; // les deux au même instant : arrivé
        _ = envoi.shutdown() => Ok(()), // en erreur : le pair a pu tout vérifier, et fermer, avant nous
        () = annulation(annule) => Err(anyhow::anyhow!("annulé")),
    }
}

/// Envoie une tranche [offset, offset+len) du fichier sur son propre flux QUIC.
#[allow(clippy::too_many_arguments)]
async fn send_one_part(
    conn: Lien,
    id: u64,
    offset: u64,
    len: u64,
    path: PathBuf,
    total: u64,
    send_cancel: Arc<AtomicBool>,
    s: Arc<dyn Signaler>,
    name: String,
    sent: Arc<AtomicU64>,
) -> anyhow::Result<()> {
    let mut last_emit = std::time::Instant::now();
    let avance = |n| {
        let partis = sent.fetch_add(n, Ordering::SeqCst) + n;
        if last_emit.elapsed().as_millis() >= 100 || partis == total {
            s.signaler("ghost-send-progress", serde_json::json!({ "name": name, "sent": partis, "size": total }));
            last_emit = std::time::Instant::now();
        }
    };
    let (mut send, _recv) = sauf_annulation(&send_cancel, ouvrir_un_flux(&conn)).await?;
    let tranche = async {
        ecrire_tranche(&mut send, KIND_FDATA, id, offset, len, &path, avance).await?;
        send.arrive().await; // jusqu'à 64 Mio attendent encore chez nous, ou sont en route : « Annuler » vaut pour eux aussi
        Ok(())
    };
    let issue = sauf_annulation(&send_cancel, tranche).await;
    if issue.is_err() {
        send.reset(0u32.into());
    }
    issue
}

/// Ce qu'est devenu un message de chat envoyé.
#[derive(serde::Serialize)]
pub struct Envoye {
    protection: masque::Protection,
    numero: Option<u64>,
}

/// Envoie un message de chat sur la connexion ouverte : sous masque si l'état du masque avec cet ami le
/// demande, sinon par le tunnel seul. Une erreur du masque ne retombe jamais sur le tunnel seul.
pub async fn send_chat(s: &dyn Signaler, slot: &Slot, masques: &Arc<Masques>, name: &str, text: &str) -> anyhow::Result<Envoye> {
    let conn = current(slot).await.ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    anyhow::ensure!(text.len() <= CHAT_MAX, "message trop long ({} Kio au plus)", CHAT_MAX / 1024);
    if conn.mode() == Mode::Identifie {
        let pair = *conn.remote_id().as_bytes();
        let (issue, avis) = masques.envoyer_texte(pair, conn.stable_id(), text).await;
        masque::signaler(s, &pair, avis);
        match issue.map_err(|e| anyhow::anyhow!("{e}"))? {
            IssueEnvoi::SousMasque { numero, depart } => {
                // Échec : le texte n'est peut-être pas parti ; sa position reste consommée, rien n'est renvoyé.
                depart.await.map_err(|_| anyhow::anyhow!(crate::tunnel::cadence::FERME))?;
                return Ok(Envoye { protection: masque::Protection::Masque, numero: Some(numero) });
            }
            IssueEnvoi::SansMasque => {}
        }
    }
    // Session anonyme, ou pas de masque en service avec cet ami : `name` ne part que par ce chemin.
    let t = trame(KIND_CHAT, &[Champ::Court(name), Champ::Long(text)])?;
    conn.envoyer_trame(&t, true).await.map_err(|e| anyhow::anyhow!(e))?;
    Ok(Envoye { protection: masque::Protection::Tunnel, numero: None })
}

/// Session montée coffre fermé, au nom d'un ami déjà épinglé : elle n'a jamais prouvé son identité.
async fn anonyme_d_un_ami(lien: &Lien, securite: &Securite) -> bool {
    lien.mode() != Mode::Identifie && securite.statut_de(lien.remote_id().as_bytes()).await.is_some()
}

const FERMETURE_ANONYME: &[u8] = b"tunnel:retrogradation";

/// Le coffre vient de s'ouvrir : ferme la session en cours si elle est de celles-là, et rend l'ami concerné. Celle qui se
/// monte encore est relue par `run_conn`.
pub(crate) async fn fermer_session_anonyme(slot: &Slot, securite: &Securite) -> Option<[u8; 32]> {
    let lien = current(slot).await?;
    if !anonyme_d_un_ami(&lien, securite).await {
        return None;
    }
    lien.close(0u32.into(), FERMETURE_ANONYME);
    Some(*lien.remote_id().as_bytes())
}

/// Le dit à l'interface, sans accuser personne : la session s'était seulement ouverte avant le coffre. `quoi` : « session-anonyme »,
/// que l'interface n'écrit qu'au Journal (l'ouverture du coffre a son propre avis), ou « session-tardive », qui s'affiche.
pub(crate) fn dire_session_anonyme(s: &dyn Signaler, pair: &[u8; 32], quoi: &str) {
    let texte = "La session avec {nom} avait été ouverte coffre fermé, sans vérifier son identité : elle est fermée. Reconnectez-vous.";
    s.signaler("ghost-masque", serde_json::json!({ "peer": crate::tunnel::etat::code_de(pair), "quoi": quoi, "texte": texte }));
}

/// Envoie une image inline (octets) sur la connexion 1-à-1 ouverte.
pub async fn send_img(slot: &Slot, author: &str, name: &str, mime: &str, data: &[u8]) -> anyhow::Result<()> {
    let conn = current(slot).await.ok_or_else(|| anyhow::anyhow!("pas connecté"))?;
    let image = trame_image(KIND_IMG, &[author, name, mime], data)?;
    conn.noter_conversation();
    ecrire_sur_un_flux(&conn, &image).await.map(drop)
}

/// Envoie un message « type + nom d'affichage » (demandes d'ami) sur la connexion ouverte.
async fn send_named(slot: &Slot, kind: u8, name: &str, code: &str) -> anyhow::Result<()> {
    let conn = current(slot).await.ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    // Code PERMANENT de l'expéditeur : l'ami enregistre ce code (stable), pas l'éphémère.
    let t = trame(kind, &[Champ::Court(name), Champ::Court(code)])?;
    conn.envoyer_trame(&t, true).await.map_err(|e| anyhow::anyhow!(e))
}

/// Demande d'ami (au pair connecté) : nom d'affichage + code permanent.
pub async fn send_freq(slot: &Slot, name: &str, code: &str) -> anyhow::Result<()> {
    send_named(slot, KIND_FREQ, name, code).await
}

/// Acceptation d'une demande d'ami : nom d'affichage + code permanent.
pub async fn send_faccept(slot: &Slot, name: &str, code: &str) -> anyhow::Result<()> {
    send_named(slot, KIND_FACCEPT, name, code).await
}

/// Envoie un simple signal (un octet) — utilisé pour la signalisation d'appel vocal.
async fn send_kind_only(slot: &Slot, kind: u8) -> anyhow::Result<()> {
    let conn = current(slot).await.ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    conn.envoyer_trame(&trame(kind, &[])?, false).await.map_err(|e| anyhow::anyhow!(e))
}

/// Signale au pair le début d'un appel vocal.
pub async fn send_call_start(slot: &Slot) -> anyhow::Result<()> {
    send_kind_only(slot, KIND_CALL_START).await
}

/// Signale au pair la fin d'un appel vocal.
pub async fn send_call_stop(slot: &Slot) -> anyhow::Result<()> {
    send_kind_only(slot, KIND_CALL_STOP).await
}

/// Empreinte lisible d'un code (16 premiers octets de SHA-256, en 8 groupes hex).
///
/// Elle se compare en personne et vérifie ce code seulement ; l'identité post-quantique, elle, se vérifie
/// par l'appairage. À 8 octets, une SECONDE PRÉIMAGE — fabriquer une identité dont
/// l'empreinte affichée est identique à celle d'une cible — ne coûtait que 2^64 essais,
/// à portée d'un attaquant disposant de moyens. 16 octets ferment le sujet définitivement.
///
/// Extension GRACIEUSE : les 8 premiers octets sont inchangés, donc une empreinte déjà
/// notée par un utilisateur reste un PRÉFIXE valide de la nouvelle. Aucune compatibilité
/// de protocole en jeu — l'empreinte est calculée localement et ne circule jamais sur le
/// fil. Les ÉTIQUETTES d'affichage restent tronquées à 4 groupes côté UI (fpLabel).
pub fn fingerprint(code: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(code.trim().to_lowercase().as_bytes());
    let out = h.finalize();
    let hex: String = out.iter().take(16).map(|b| format!("{:02X}", b)).collect();
    hex.as_bytes()
        .chunks(4)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join("-")
}

/// Caractères Unicode de FORMATAGE ou invisibles que `char::is_control()` ne couvre pas : la
/// catégorie Cf en entier, et les séparateurs de ligne et de paragraphe (U+2028, U+2029).
///
/// `is_control()` ne teste que la catégorie Cc (C0/C1). La catégorie Cf passe donc
/// entière — dont U+202E RIGHT-TO-LEFT OVERRIDE, qui INVERSE le rendu de la fin du nom :
/// `facture\u{202E}cod.exe` s'affiche « facturexe.doc » dans la bannière d'acceptation.
/// Or cette bannière EST le contrôle de sécurité : c'est le seul moment où l'utilisateur
/// décide qu'un fichier venu du réseau touche son disque. Les invisibles (ZWSP, BOM,
/// soft hyphen) servent, eux, à fabriquer deux noms visuellement identiques, et les étiquettes
/// (U+E0020…) à y cacher un texte entier.
fn est_trompeur(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                  // SOFT HYPHEN
        | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{0890}'..='\u{0891}' | '\u{08E2}' // arabe (061C : ALM, sens d'écriture)
        | '\u{070F}' | '\u{180E}'   // syriaque, mongol
        | '\u{200B}'..='\u{200F}'   // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | '\u{2028}'..='\u{202E}'   // LS, PS, puis LRE, RLE, PDF, LRO, RLO
        | '\u{2060}'..='\u{2064}'   // WORD JOINER et opérateurs invisibles
        | '\u{2066}'..='\u{206F}'   // isolates LRI/RLI/FSI/PDI, et les six commandes obsolètes
        | '\u{FEFF}'                // BOM / ZWNBSP
        | '\u{FFF9}'..='\u{FFFB}'   // annotations interlinéaires
        | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' // kaithi, hiéroglyphes
        | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' // sténographie, musique
        | '\u{E0001}' | '\u{E0020}'..='\u{E007F}' // étiquettes invisibles
    )
}

/// Noms de périphériques DOS : sous Windows ils désignent un périphérique dans N'IMPORTE
/// quel dossier, y compris suffixés (`NUL.txt`, `COM3.jpg`). Ils ne contiennent aucun
/// caractère interdit, donc aucun filtre par caractère ne les attrape. Les chiffres en exposant
/// (¹ ² ³) comptent comme des chiffres pour Windows, et le numéro 0 est réservé aussi.
const PERIPHERIQUES_DOS: [&str; 32] = [
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5",
    "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4",
    "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

fn est_peripherique_dos(nom: &str) -> bool {
    // Windows regarde le radical avant le premier point, espaces de fin ignorés.
    let base = nom.split('.').next().unwrap_or(nom).trim_end_matches(' ');
    PERIPHERIQUES_DOS.iter().any(|p| base.eq_ignore_ascii_case(p))
}

/// Tronque sur une FRONTIÈRE DE CARACTÈRE (jamais au milieu d'un UTF-8 multi-octets).
fn tronque_octets(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut fin = max;
    while fin > 0 && !s.is_char_boundary(fin) {
        fin -= 1;
    }
    s[..fin].to_string()
}

fn sanitize(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fichier");
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !est_trompeur(*c)
                && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .collect();
    // Windows ignore les points/espaces de fin → on les retire (collisions / noms pièges).
    let cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_string();
    // Borner la longueur : le pair annonce le nom sur 2 octets, donc jusqu'à 65 535.
    // 200 octets laissent la place à « .incomplet » et au suffixe « (9999) » de `create_unique`
    // sous la limite NTFS de 255. Tronquer AVANT le test de vacuité, et re-retirer les points/espaces
    // que la troncature peut ré-exposer en fin de chaîne.
    let cleaned = tronque_octets(&cleaned, 200)
        .trim_end_matches(['.', ' '])
        .to_string();
    if cleaned.is_empty() {
        return "fichier".to_string();
    }
    if est_peripherique_dos(&cleaned) {
        // Préfixer plutôt que rejeter : l'utilisateur a accepté CE fichier, il doit
        // arriver — mais jamais sur un port série ou sur la console.
        return format!("_{cleaned}");
    }
    cleaned
}

/// « nom.ext », puis « nom (1).ext », « nom (2).ext »…
fn homonymes(dir: &Path, name: &str) -> impl Iterator<Item = PathBuf> {
    let stem = Path::new(name).file_stem().and_then(|s| s.to_str()).unwrap_or("fichier").to_string();
    let ext = Path::new(name).extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
    let (dir, name) = (dir.to_owned(), name.to_owned());
    (0..10000u32).map(move |i| if i == 0 { dir.join(&name) } else { dir.join(format!("{stem} ({i}){ext}")) })
}

/// Crée le fichier de réception SANS JAMAIS écraser : `create_new` échoue si le nom est
/// pris, on essaie alors le suivant (« nom (1).ext »…). Renvoie le chemin retenu.
///
/// Remplace `unique_path` + `File::create` : entre le test `exists()` et la création (qui
/// TRONQUE), il y avait des `await` — deux réceptions simultanées du même nom visaient le
/// même chemin, la seconde tronquait la première, et la suppression après un échec
/// d'intégrité pouvait effacer le fichier de l'autre. Après 9 999 homonymes, l'ancien code
/// retombait même sur le nom d'origine, c'est-à-dire sur l'écrasement d'un fichier existant.
async fn create_unique(dir: &Path, name: &str) -> std::io::Result<(PathBuf, tokio::fs::File)> {
    let mut neuf = tokio::fs::OpenOptions::new();
    neuf.write(true).create_new(true);
    // Partagé en lecture et en écriture, pas en suppression : supprimé à la main pendant sa réception, il céderait son nom à une
    // autre, dont le fichier serait vérifié puis effacé à sa place.
    #[cfg(windows)]
    neuf.share_mode(3);
    for cand in homonymes(dir, name) {
        match neuf.open(&cand).await {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "trop de fichiers homonymes"))
}

/// Marque le fichier « creux » (NTFS/ReFS), à faire AVANT de l'agrandir.
///
/// Les flux écrivent chacun à leur offset : avec 4 flux sur 200 Go, le 4e écrit à 150 Go. Sur un
/// fichier agrandi par `set_len`, NTFS doit d'abord remplir de zéros tout ce qui précède le
/// premier octet écrit (sa « valid data length » est restée à 0). Mesuré ici : 1re écriture à
/// 6 Go d'un fichier de 8 Go = 0,79 s, contre 0,001 s à l'offset 0 — sur un SSD très rapide ;
/// sur un SATA ou un disque dur ce sont des minutes, pendant lesquelles les flux, qui se
/// partagent un verrou, n'avancent plus, et le chien de garde « 5 min sans octet » avorte la
/// réception. Un fichier creux n'a pas ce remplissage. Meilleur effort : échec silencieux sur
/// FAT/exFAT (clé USB), où le comportement reste celui d'avant.
#[cfg(windows)]
fn marquer_creux(f: &tokio::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut octets = 0u32;
    // SAFETY: le handle est valide et tenu par `f` pendant tout l'appel ; FSCTL_SET_SPARSE
    // sans tampon d'entrée marque le fichier creux (SetSparse = TRUE par défaut) et n'a pas
    // de tampon de sortie.
    let ok = unsafe {
        DeviceIoControl(
            f.as_raw_handle() as _,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut octets,
            std::ptr::null_mut(),
        )
    };
    ok != 0
}
#[cfg(not(windows))]
fn marquer_creux(_f: &tokio::fs::File) -> bool {
    false
}

/// Ce que porte en plus le nom d'un fichier tant qu'il n'est pas complet et vérifié (`nommer`) : une réception coupée net,
/// application fermée ou panne de courant, laisse un fichier déjà à sa taille finale, plein de trous.
const EN_COURS: &str = ".incomplet";

/// Crée puis pré-alloue le fichier de réception, sous son nom provisoire ; en cas d'échec de la
/// pré-allocation (disque plein), ne laisse pas de fichier vide derrière soi.
///
/// Le booléen dit si la marque « venu d'Internet » a été posée (couche 9) : `false` sur un
/// disque sans flux alternatifs, et l'appelant doit alors prévenir l'utilisateur.
async fn create_recv_file(dir: &Path, name: &str, size: u64) -> anyhow::Result<(PathBuf, tokio::fs::File, bool)> {
    let (dest, f) = create_unique(dir, &format!("{name}{EN_COURS}")).await?;
    marquer_creux(&f);
    // Avant le premier octet reçu : un fichier ouvert en cours de transfert est déjà marqué.
    let marque = {
        let d = dest.clone();
        tokio::task::spawn_blocking(move || crate::surface::marquer_venu_d_internet(&d)).await.unwrap_or(false)
    };
    if let Err(e) = f.set_len(size).await {
        drop(f);
        jeter(&dest, || ()).await;
        return Err(e.into());
    }
    Ok((dest, f, marque))
}

#[cfg(test)]
#[path = "net_fuzz.rs"]
mod fuzz;

#[cfg(test)]
mod tests {
    /// GARDE-FOU DE RÉGRESSION : le seau à jetons du relais vidéo doit rester nettement
    /// au-dessus du débit maximal qu'un partage d'écran peut demander à l'encodeur.
    ///
    /// Vécu en production : le passage à 60 fps par défaut (+50 % de débit) a porté le
    /// pire cas à 2,25 Mio/s contre 2,5 Mio/s de budget. Le relais s'est mis à jeter des
    /// trames ; or un rejet impose d'attendre la prochaine image CLÉ — la plus grosse,
    /// donc rejetée elle aussi. Résultat : le partage était TOTALEMENT invisible chez les
    /// pairs, alors que l'émetteur affichait fps et débit normaux et que le son passait.
    /// Un simple ratio aurait suffi à l'attraper : c'est ce que fait ce test.
    #[test]
    fn relay_rate_couvre_le_debit_video_max() {
        let max_octets_par_s = (crate::video::MAX_BITRATE_BPS / 8) as i64;
        assert!(
            super::RELAY_RATE >= max_octets_par_s * 3 / 2,
            "RELAY_RATE ({} o/s) doit garder ≥50 % de marge sur le débit vidéo max ({} o/s) \
             pour absorber les images clés — sinon le partage devient invisible",
            super::RELAY_RATE,
            max_octets_par_s
        );
        // Et rester sous ce que la WebView sait consommer (~3,5 Mo/s, mesure exp3),
        // sinon on relaie plus vite qu'elle ne décode et la latence s'effondre.
        assert!(super::RELAY_RATE <= 3_670_016, "au-delà de ~3,5 Mio/s la WebView décroche");
    }

    // ---- Relais vidéo : le budget suit le PAIR, pas sa connexion (audit 2026-11) ----

    /// Réception vidéo qui note ce qu'elle relaie (pair et taille de chaque image) au lieu de l'envoyer
    /// à la WebView.
    fn reception_comptee() -> (super::VideoRx, Arc<std::sync::Mutex<Vec<(String, usize)>>>) {
        let relayees = Arc::new(std::sync::Mutex::new(Vec::new()));
        let vers = Arc::clone(&relayees);
        let canal = tauri::ipc::Channel::new(move |corps| {
            if let tauri::ipc::InvokeResponseBody::Raw(m) = corps {
                // [u8 pl][pair][u8 drapeaux][u64 id][image]
                let pl = m[0] as usize;
                vers.lock().unwrap().push((String::from_utf8(m[1..1 + pl].to_vec()).unwrap(), m.len() - 10 - pl));
            }
            Ok(())
        });
        let video_rx = super::VideoRx::default();
        *video_rx.canal.lock().unwrap() = Some(canal);
        (video_rx, relayees)
    }

    /// Une image au format de `video::peer_writer` : [u64 id][u8 drapeaux][u32 taille][octets].
    fn image_video(id: u64, cle: bool, taille: usize) -> Vec<u8> {
        [&id.to_be_bytes()[..], &[u8::from(cle)], &(taille as u32).to_be_bytes(), &vec![0x55; taille]].concat()
    }

    /// Le pair `de` se connecte, diffuse `n` images clés de 1 Mio, et coupe une fois tout lu.
    async fn se_connecter_et_diffuser(de: &iroh::Endpoint, vers: &iroh::Endpoint, video_rx: &super::VideoRx, n: u64) {
        use tokio::io::AsyncWriteExt;
        let (chez_lui, chez_nous) = relier(de, vers).await;
        let fin = Arc::new(Collecteur::default());
        let boucle = tokio::spawn(super::suivre_les_videos(fin.clone(), chez_nous, de.id().to_string(), video_rx.clone()));
        let mut flux = chez_lui.open_uni().await.unwrap();
        flux.write_all(&[super::GKIND_VIDEO]).await.unwrap();
        for id in 1..=n {
            flux.write_all(&image_video(id, true, 1 << 20)).await.unwrap();
        }
        flux.shutdown().await.unwrap();
        assert_eq!(evenements(&fin, 1).await[0].0, "ghost-video-rx-end", "le flux n'a pas été lu jusqu'au bout");
        chez_lui.close(0u32.into(), b"reconnexion");
        boucle.await.unwrap(); // la connexion est tombée
    }

    /// RÉGRESSION (audit 2026-11) : le seau naissait PLEIN à chaque connexion. Un pair qui se
    /// reconnecte en boucle (le maillage accepte un ami d'office) regagnait 8 Mio de rafale à chaque
    /// fois et faisait grossir sans limite la file de la WebView, qui n'a aucune contre-pression.
    #[tokio::test]
    async fn po_a_n_reconnexions_rapprochees_ne_relaient_pas_plus_que_rafale_plus_debit() {
        let (pair, nous) = (ep_local().await, ep_local().await);
        let (video_rx, relayees) = reception_comptee();
        let depart = std::time::Instant::now();
        const CONNEXIONS: u64 = 6;
        for _ in 0..CONNEXIONS {
            se_connecter_et_diffuser(&pair, &nous, &video_rx, 9).await; // plus que la rafale à chaque fois
        }
        let mio = |o: f64| o / (1024.0 * 1024.0);
        let relaye = relayees.lock().unwrap().iter().map(|(_, taille)| taille).sum::<usize>() as f64;
        let temps = depart.elapsed().as_secs_f64();
        let plafond = super::RELAY_BURST as f64 + super::RELAY_RATE as f64 * temps;
        assert!(
            relaye <= plafond,
            "{:.1} Mio relayés en {CONNEXIONS} connexions et {temps:.1} s : au plus {:.1} (rafale + débit x temps)",
            mio(relaye),
            mio(plafond)
        );
        assert!(relaye >= super::RELAY_BURST as f64 * 0.9, "la première rafale doit passer : {:.1} Mio", mio(relaye));
        pair.close().await;
        nous.close().await;
    }

    /// Leçon n° 2 : un partage NORMAL ne doit perdre aucune image, même coupé puis repris. Pire débit
    /// que l'encodeur puisse demander (1440p60), et chaque reprise repart d'une image clé : jetée, elle
    /// rendrait le partage invisible jusqu'à la suivante. Le seau est repris par le code du pair.
    #[test]
    fn po_a_un_partage_1440p60_coupe_et_repris_ne_perd_aucune_image() {
        use std::time::Duration;
        // Taille supposée d'une image clé 1440p. Le récepteur en accepte de plus grosses, jusqu'à
        // VIDEO_FRAME_MAX (8 Mio) : ce test ne les couvre pas.
        const CLE: usize = 2 << 20;
        // Une image clé toutes les 2 s, et 119 images qui se partagent le reste du débit.
        let delta = (2 * crate::video::MAX_BITRATE_BPS as usize / 8 - CLE) / 119;
        let video_rx = super::VideoRx::default();
        let mut t = std::time::Instant::now();
        let passe = |t, taille, quand: String| {
            let seau = video_rx.seau_du_pair("pair", t); // repris à CHAQUE image : pire qu'à chaque connexion
            let paye = super::payer(&mut seau.lock().unwrap(), t, taille);
            assert!(paye, "image de {taille} octets jetée : {quand}");
        };
        // Réseau qui claque : trois reprises en 300 ms, chacune avec son image clé.
        for i in 0..3 {
            passe(t, CLE, format!("reprise immédiate {i}"));
            t += Duration::from_millis(100);
        }
        // Puis une coupure par seconde, pendant une minute.
        for reprise in 0..60 {
            for i in 0..60 {
                passe(t, if i == 0 { CLE } else { delta }, format!("reprise {reprise}, image {i}"));
                t += Duration::from_micros(16_667);
            }
        }
    }

    /// La table des seaux ne grandit pas avec le nombre de pairs passés : il n'y reste que ceux qui
    /// sont connectés, et ceux dont le seau n'a pas eu le temps de se remplir.
    #[test]
    fn po_a_la_table_des_seaux_reste_bornee() {
        let video_rx = super::VideoRx::default();
        let t0 = std::time::Instant::now();
        let ms = |n: u64| t0 + std::time::Duration::from_millis(n);
        let table = || video_rx.seaux.lock().unwrap().len();
        let tenu = video_rx.seau_du_pair("connecté", t0);
        // 5 000 pairs passent, un par milliseconde, et vident leur seau avant de partir.
        for i in 0..5_000 {
            let seau = video_rx.seau_du_pair(&format!("passant {i}"), ms(i));
            assert!(super::payer(&mut seau.lock().unwrap(), ms(i), super::RELAY_BURST as usize));
        }
        let remplissage_ms = (super::RELAY_BURST * 1000 / super::RELAY_RATE) as usize; // 2 285
        assert!(table() <= remplissage_ms + 3, "{} seaux gardés après 5 000 passages", table());
        // Un pair qui revient trop tôt retrouve son seau vide, pas un neuf.
        assert!(!super::payer(&mut video_rx.seau_du_pair("passant 4999", ms(5_000)).lock().unwrap(), ms(5_000), 1 << 20));
        // Un pair connecté garde LE SIEN, même plein : ses connexions croisées partagent le même.
        assert!(std::sync::Arc::ptr_eq(&tenu, &video_rx.seau_du_pair("connecté", ms(60_000))));
        assert_eq!(table(), 1, "les autres sont partis et leurs seaux pleins");
        drop(tenu);
        video_rx.seau_du_pair("dernier", ms(60_001));
        assert_eq!(table(), 1);
    }

    // ---- Exclu de l'appel en cours : sa vidéo n'est plus reçue (envoi : audio.rs, video.rs) ----

    /// Ouvre un flux vidéo natif et y écrit une image clé.
    async fn partager(chez_lui: &crate::tunnel::Lien, id: u64) -> super::Envoi {
        use tokio::io::AsyncWriteExt;
        let mut flux = chez_lui.open_uni().await.unwrap();
        flux.write_all(&[&[super::GKIND_VIDEO][..], &image_video(id, true, 1000)].concat()).await.unwrap();
        flux
    }

    /// Images relayées pour `code`, dans `relayees`.
    fn relayees_de(relayees: &std::sync::Mutex<Vec<(String, usize)>>, code: &str) -> usize {
        relayees.lock().unwrap().iter().filter(|(p, _)| p == code).count()
    }

    /// Attend, 5 s au plus, que `n` images de `code` aient été relayées.
    async fn attendre_relayees(relayees: &std::sync::Mutex<Vec<(String, usize)>>, code: &str, n: usize) -> bool {
        for _ in 0..200 {
            if relayees_de(relayees, code) >= n {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        false
    }

    /// Audit 2026-11 : exclure un membre ne coupait rien de ce qu'il diffusait dans l'appel en cours.
    /// Son partage natif continuait d'arriver à l'écran. Vraies connexions ; celle du maillage reste
    /// ouverte (il peut être dans un autre groupe), et il redevient visible s'il est réinvité.
    #[tokio::test]
    async fn po_c_la_video_d_un_exclu_n_est_plus_relayee_et_revient_s_il_est_readmis() {
        use tokio::io::AsyncWriteExt;
        let (nous, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (video_rx, relayees) = reception_comptee();
        let fin = Arc::new(Collecteur::default());
        let (code_b, code_c) = (b.id().to_string(), c.id().to_string());
        let mut liens = Vec::new();
        for ep in [&b, &c] {
            let (chez_lui, chez_nous) = relier(ep, &nous).await;
            tokio::spawn(super::suivre_les_videos(fin.clone(), chez_nous.clone(), ep.id().to_string(), video_rx.clone()));
            liens.push((chez_lui, chez_nous));
        }
        let (mut flux_b, mut flux_c) = (partager(&liens[0].0, 1).await, partager(&liens[1].0, 1).await);
        assert!(attendre_relayees(&relayees, &code_b, 1).await && attendre_relayees(&relayees, &code_c, 1).await, "les deux partages sont reçus");

        video_rx.exclus.regler(b.id(), true);
        // Il continue d'émettre, puis relance son partage ; l'autre membre continue aussi.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let _ = flux_b.write_all(&image_video(2, true, 1000)).await;
        let _relance = partager(&liens[0].0, 3).await;
        flux_c.write_all(&image_video(2, true, 1000)).await.unwrap();
        assert!(attendre_relayees(&relayees, &code_c, 2).await, "le partage des autres n'est pas touché");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(relayees_de(&relayees, &code_b), 1, "images d'un exclu relayées à l'écran");
        // Sa vignette se ferme, une fois.
        assert_eq!(*fin.0.lock().unwrap(), [("ghost-video-rx-end".to_string(), serde_json::json!(code_b))]);
        assert!(liens[0].1.close_reason().is_none(), "la connexion du maillage doit rester ouverte");

        // Réinvité dans le groupe : son partage suivant est reçu.
        video_rx.exclus.regler(b.id(), false);
        let _apres = partager(&liens[0].0, 4).await;
        assert!(attendre_relayees(&relayees, &code_b, 2).await, "réadmis, son partage doit revenir");
        for ep in [nous, b, c] {
            ep.close().await;
        }
    }

    /// La liste des exclus filtre ce que `group_call_sync` rattache, et se vide d'un coup.
    #[tokio::test]
    async fn po_c_la_liste_des_exclus_filtre_les_connexions() {
        let (nous, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let ((vers_b, _), (vers_c, _)) = (relier(&nous, &b).await, relier(&nous, &c).await);
        let exclus = super::Exclus::default();
        let membres = || vec![("B".to_string(), vers_b.clone()), ("C".to_string(), vers_c.clone())];
        let codes = |v: Vec<(String, crate::tunnel::Lien)>| v.into_iter().map(|(code, _)| code).collect::<Vec<_>>();
        assert_eq!(codes(exclus.filtrer(membres())), ["B", "C"]);
        exclus.regler(b.id(), true);
        assert_eq!(codes(exclus.filtrer(membres())), ["C"]);
        assert!(exclus.contient(&b.id()) && !exclus.contient(&c.id()));
        exclus.vider();
        assert_eq!(codes(exclus.filtrer(membres())), ["B", "C"]);
        assert_eq!(super::code_du_pair(&format!(" {} ", b.id())), Ok(b.id()));
        assert!(super::code_du_pair("pas un code").is_err());
        for ep in [nous, b, c] {
            ep.close().await;
        }
    }

    // ---- Présence : seul le refus explicite de Presence::accept vaut « hors ligne » ----

    #[test]
    fn presence_seul_not_a_friend_est_un_refus() {
        use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};
        let ferme = |r: &'static [u8]| {
            ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt::from_u32(0),
                reason: bytes::Bytes::from_static(r),
            })
        };
        assert!(super::est_refus_de_presence(&ferme(b"not-a-friend")));
        // Pair autorisé (le handler rend la main → fermeture implicite sans raison) et pair
        // ≤ v0.36 (sans filtre) : tous deux doivent rester « en ligne ».
        assert!(!super::est_refus_de_presence(&ferme(b"")));
        assert!(!super::est_refus_de_presence(&ferme(b"bye")));
        assert!(!super::est_refus_de_presence(&ConnectionError::TimedOut));
    }

    // ---- Maillage : départage d'une numérotation croisée (mesh_admit) ----
    // Vraies connexions QUIC locales (sans relais ni annuaire) : c'est l'ordre d'arrivée réel
    // de deux connexions croisées qui tuait le maillage (reproduit 27/30, cf. mesh_admit).

    async fn ep_local() -> iroh::Endpoint {
        ep_local_alpn(super::GROUP_ALPN).await
    }

    /// Signaleur qui garde les événements, pour les tests qui les lisent.
    #[derive(Default)]
    struct Collecteur(std::sync::Mutex<Vec<(String, serde_json::Value)>>);
    impl crate::tunnel::etat::Signaler for Collecteur {
        fn signaler(&self, nom: &str, valeur: serde_json::Value) {
            self.0.lock().unwrap().push((nom.to_string(), valeur));
        }
    }

    #[tokio::test]
    async fn le_maillage_signale_un_membre_d_une_autre_version_une_fois_par_fenetre() {
        // Le maillage compose en tâche de fond, sans `#connStatus` : un membre resté en 0.38
        // ne doit pas échouer en silence (sa pastille de présence, hors tunnel, reste verte).
        let ancien = ep_local_alpn(b"ghost-link/group/0").await;
        let a = ep_local_alpn(super::GROUP_ALPN).await;
        let mut erreurs = Vec::new();
        for _ in 0..2 {
            let accepter = async {
                if let Some(inc) = ancien.accept().await {
                    let _ = inc.await;
                }
            };
            let (res, ()) = tokio::join!(a.connect(ancien.addr(), super::GROUP_ALPN), accepter);
            erreurs.push(res.expect_err("aucun ALPN commun : la connexion doit échouer"));
        }
        let securite = super::Securite::new(std::env::temp_dir().join(format!("gl-net-maillage-{}", a.id())));
        let c = Collecteur::default();
        let pair = *ancien.id().as_bytes();
        for e in &erreurs {
            let err = super::echec_composition_maillage(&securite, &c, pair, e);
            assert!(err.to_string().contains("version"), "{err}");
        }
        {
            let signaux = c.0.lock().unwrap();
            assert_eq!(signaux.len(), 1, "un seul signalement par pair et par fenêtre : {signaux:?}");
            assert_eq!(signaux[0].0, "ghost-tunnel-refus");
            assert_eq!(signaux[0].1["motif"], "version-incompatible");
            assert_eq!(signaux[0].1["peer"], ancien.id().to_string());
            assert!(signaux[0].1["texte"].as_str().unwrap().contains("version"));
        }
        // Un membre simplement injoignable reste silencieux : c'est le cas normal d'un groupe.
        let refuseur = ep_local_alpn(super::GROUP_ALPN).await;
        let refuser = async {
            if let Some(inc) = refuseur.accept().await {
                inc.refuse();
            }
        };
        let (res, ()) = tokio::join!(a.connect(refuseur.addr(), super::GROUP_ALPN), refuser);
        let e = res.expect_err("connexion refusée : elle doit échouer");
        let err = super::echec_composition_maillage(&securite, &c, *refuseur.id().as_bytes(), &e);
        assert!(err.to_string().contains("connexion groupe") && !err.to_string().contains("version"), "{err}");
        assert_eq!(c.0.lock().unwrap().len(), 1, "aucun signalement pour un pair injoignable");
        a.close().await;
        ancien.close().await;
        refuseur.close().await;
    }

    #[tokio::test]
    async fn un_pair_d_avant_le_tunnel_est_annonce_comme_version_incompatible() {
        // Un pair de la même génération d'iroh qui ne sert pas notre ALPN : la poignée de main TLS
        // échoue avec l'alerte 120. Le texte doit parler de version, pas de pair « hors ligne ».
        let ancien = ep_local_alpn(b"ghost-link/file/0").await;
        let a = ep_local_alpn(super::ALPN).await;
        let accepter = async {
            if let Some(inc) = ancien.accept().await {
                let _ = inc.await;
            }
        };
        let (res, ()) = tokio::join!(a.connect(ancien.addr(), super::ALPN), accepter);
        let e = res.expect_err("aucun ALPN commun : la connexion doit échouer");
        let t = super::texte_injoignable(&e);
        assert!(t.contains("version"), "{t}");
        // Témoin : une autre fermeture de la poignée de main (refus QUIC, code CONNECTION_REFUSED)
        // garde le texte « injoignable ». Seul le code 0x100|120 désigne une version incompatible.
        let refuseur = ep_local_alpn(super::ALPN).await;
        let refuser = async {
            if let Some(inc) = refuseur.accept().await {
                inc.refuse();
            }
        };
        let (res, ()) = tokio::join!(a.connect(refuseur.addr(), super::ALPN), refuser);
        let e = res.expect_err("connexion refusée : elle doit échouer");
        let t = super::texte_injoignable(&e);
        assert!(t.contains("injoignable") && !t.contains("version"), "{t}");
        // Couche 6 : en mode « sans relais », l'échec nomme la cause propre à ce mode ; sinon jamais.
        assert!(!t.contains("sans relais") && !super::texte_injoignable_selon(&e, false).contains("sans relais"), "{t}");
        let t = super::texte_injoignable_selon(&e, true);
        assert!(t.contains("injoignable") && t.contains("sans relais") && t.contains("joignable directement"), "{t}");
        a.close().await;
        ancien.close().await;
        refuseur.close().await;
    }

    /// Un vrai 0.38 se tait sur la session et répond à la présence : c'est une autre version, pas un
    /// pair hors ligne. Le pair du test n'accepte que la sonde de présence, puis ignore tout, y
    /// compris la recomposition de la session : il reste muet sur la session quel que soit le moment.
    #[tokio::test]
    async fn un_pair_muet_mais_present_est_annonce_comme_autre_version() {
        let annuaire = iroh::address_lookup::memory::MemoryLookup::new();
        let a = ep_annuaire(&annuaire).await;
        let ancien = ep_local_alpns(&[super::PRESENCE_ALPN]).await;
        let _prise = adresse_perimee(&annuaire, ancien.id());
        let delai = std::time::Duration::from_secs(6);
        let debut = std::time::Instant::now();
        let e = tokio::select! {
            r = super::composer_quic(&a, iroh::EndpointAddr::from(ancien.id()), delai) => r.err().expect("la session reste sans réponse"),
            _ = servir(&ancien, true) => unreachable!(),
            _ = publier_apres(&annuaire, ancien.addr(), std::time::Duration::from_secs(1)) => unreachable!(),
        };
        assert_eq!(e.to_string(), super::VERSION_MUETTE);
        assert!(debut.elapsed() < delai + super::RECOMPOSITION + std::time::Duration::from_secs(3), "{:?}", debut.elapsed());
        a.close().await;
        ancien.close().await;
    }

    /// Point d'accès local, avec les réglages QUIC de l'application : ceux d'usine coupent après 30 s de silence, et la
    /// création d'un coffre fige le seul fil d'un test plus longtemps sur un PC chargé.
    fn point_local() -> iroh::endpoint::Builder {
        iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .crypto_provider(super::fournisseur_tls())
            .transport_config(super::reglages_quic())
    }

    /// Point d'accès local qui trouve ses pairs dans `annuaire` (l'annuaire n0, ici en mémoire) :
    /// chaque composition le relit, comme en vrai.
    async fn ep_annuaire(annuaire: &iroh::address_lookup::memory::MemoryLookup) -> iroh::Endpoint {
        point_local().address_lookup(annuaire.clone()).bind().await.unwrap()
    }

    async fn ep_local_alpns(alpns: &[&[u8]]) -> iroh::Endpoint {
        point_local().alpns(alpns.iter().map(|a| a.to_vec()).collect()).bind().await.unwrap()
    }

    /// Publie pour `id` une adresse où personne ne répond : son port d'avant une relance de son appli
    /// (en mode « sans relais », un nouveau port à chaque lancement). Garder la prise rendue ouverte.
    fn adresse_perimee(annuaire: &iroh::address_lookup::memory::MemoryLookup, id: iroh::EndpointId) -> std::net::UdpSocket {
        let muet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        annuaire.set_endpoint_info(iroh::EndpointAddr::new(id).with_ip_addr(muet.local_addr().unwrap()));
        muet
    }

    /// Publie la vraie adresse au bout de `apres` (l'ami vient de relancer son appli), puis attend.
    async fn publier_apres(annuaire: &iroh::address_lookup::memory::MemoryLookup, addr: iroh::EndpointAddr, apres: std::time::Duration) {
        tokio::time::sleep(apres).await;
        annuaire.set_endpoint_info(addr);
        std::future::pending::<()>().await
    }

    /// Accepte les connexions entrantes de `ep` et les garde ouvertes. `une_seule` : n'accepte que la
    /// première, puis ignore tout (un 0.38 : la sonde de présence passe, la session reste muette).
    async fn servir(ep: &iroh::Endpoint, une_seule: bool) {
        let mut tenues = Vec::new();
        while let Some(inc) = ep.accept().await {
            if une_seule && !tenues.is_empty() {
                inc.ignore();
            } else if let Ok(c) = inc.await {
                tenues.push(c);
            }
        }
    }

    /// Un ami À JOUR qui relance son appli (nouvelle adresse) pendant la composition d'une session :
    /// la sonde de présence le trouve, la session doit alors passer, jamais « autre version ».
    #[tokio::test]
    async fn t19_un_ami_a_jour_qui_relance_son_appli_pendant_la_composition_se_connecte() {
        let annuaire = iroh::address_lookup::memory::MemoryLookup::new();
        let a = ep_annuaire(&annuaire).await;
        let ami = ep_local_alpns(&[super::ALPN, super::PRESENCE_ALPN, super::GROUP_ALPN]).await;
        let _prise = adresse_perimee(&annuaire, ami.id());
        let delai = std::time::Duration::from_secs(6);
        let r = tokio::select! {
            r = super::composer_quic(&a, iroh::EndpointAddr::from(ami.id()), delai) => r,
            _ = servir(&ami, false) => unreachable!(),
            _ = publier_apres(&annuaire, ami.addr(), std::time::Duration::from_secs(1)) => unreachable!(),
        };
        let conn = r.unwrap_or_else(|e| panic!("ami à jour et joignable : la session doit passer, pas « {e} »"));
        assert_eq!(conn.remote_id(), ami.id());
        a.close().await;
        ami.close().await;
    }

    /// Même cas pour un lien de groupe, composé sans geste à l'ouverture du coffre : connecté, et
    /// aucune notice « version ».
    #[tokio::test]
    async fn t19_un_membre_a_jour_qui_relance_son_appli_rejoint_le_maillage_sans_notice() {
        let annuaire = iroh::address_lookup::memory::MemoryLookup::new();
        let a = ep_annuaire(&annuaire).await;
        let ami = ep_local_alpns(&[super::ALPN, super::PRESENCE_ALPN, super::GROUP_ALPN]).await;
        let _prise = adresse_perimee(&annuaire, ami.id());
        let securite = super::Securite::new(std::env::temp_dir().join(format!("gl-t19-maillage-{}", a.id())));
        let c = Collecteur::default();
        let r = tokio::select! {
            r = super::composer_membre(&a, &securite, &c, ami.id(), std::time::Duration::from_secs(6)) => r,
            _ = servir(&ami, false) => unreachable!(),
            _ = publier_apres(&annuaire, ami.addr(), std::time::Duration::from_secs(1)) => unreachable!(),
        };
        let conn = r.unwrap_or_else(|e| panic!("membre à jour et joignable : le lien doit passer, pas « {e} »"));
        assert_eq!(conn.remote_id(), ami.id());
        let signaux = c.0.lock().unwrap().clone();
        assert!(signaux.is_empty(), "aucune notice pour un membre à jour : {signaux:?}");
        a.close().await;
        ami.close().await;
    }

    /// Un membre resté en 0.38 (muet sur le groupe, présent) : le lien échoue et le dit, par un seul
    /// `ghost-tunnel-refus` de motif « version-incompatible ».
    #[tokio::test]
    async fn t19_un_membre_muet_mais_present_est_signale_une_fois() {
        let annuaire = iroh::address_lookup::memory::MemoryLookup::new();
        let a = ep_annuaire(&annuaire).await;
        let ancien = ep_local_alpns(&[super::PRESENCE_ALPN]).await;
        let _prise = adresse_perimee(&annuaire, ancien.id());
        let securite = super::Securite::new(std::env::temp_dir().join(format!("gl-t19-muet-{}", a.id())));
        let c = Collecteur::default();
        let r = tokio::select! {
            r = super::composer_membre(&a, &securite, &c, ancien.id(), std::time::Duration::from_secs(6)) => r,
            _ = servir(&ancien, true) => unreachable!(),
            _ = publier_apres(&annuaire, ancien.addr(), std::time::Duration::from_secs(1)) => unreachable!(),
        };
        assert_eq!(r.err().expect("le membre reste muet sur le groupe").to_string(), super::VERSION_MUETTE);
        let signaux = c.0.lock().unwrap();
        assert_eq!(signaux.len(), 1, "{signaux:?}");
        assert_eq!(signaux[0].0, "ghost-tunnel-refus");
        assert_eq!(signaux[0].1["motif"], "version-incompatible");
        assert_eq!(signaux[0].1["peer"], ancien.id().to_string());
        drop(signaux);
        a.close().await;
        ancien.close().await;
    }

    /// Un pair éteint : l'échec arrive dans le délai que le texte annonce, sonde de présence comprise.
    #[tokio::test]
    async fn t19_un_pair_eteint_echoue_dans_le_delai_annonce() {
        let a = ep_local_alpn(super::ALPN).await;
        let muet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = iroh::EndpointAddr::new(iroh::SecretKey::generate().public()).with_ip_addr(muet.local_addr().unwrap());
        let delai = std::time::Duration::from_secs(3);
        let debut = std::time::Instant::now();
        let e = super::composer_quic(&a, addr, delai).await.err().expect("personne ne répond");
        let duree = debut.elapsed();
        assert!(e.to_string().contains("aucune réponse en 3 s"), "{e}");
        assert!(duree >= delai && duree < delai + std::time::Duration::from_millis(1500), "échec rendu en {duree:?} pour un délai annoncé de {delai:?}");
        a.close().await;
    }

    /// Un ami enregistré sous son code du moment : son identité éphémère ne sert que la session et la
    /// présence (`build_router`), donc un groupe ou un appairage reçoit l'alerte 120 comme d'une autre
    /// version. Le texte doit nommer cette autre cause ; celui de la session, qui marche, non.
    #[tokio::test]
    async fn t19_un_code_du_moment_compose_pour_un_groupe_ou_un_appairage_est_nomme() {
        let eph = ep_local_alpns(&[super::ALPN, super::PRESENCE_ALPN]).await;
        let a = ep_local_alpn(super::ALPN).await;
        let securite = super::Securite::new(std::env::temp_dir().join(format!("gl-t19-eph-{}", a.id())));
        let c = Collecteur::default();
        let essai = |alpn: &'static [u8]| {
            let (a, eph) = (a.clone(), eph.clone());
            async move {
                let accepter = async {
                    if let Some(inc) = eph.accept().await {
                        let _ = inc.await;
                    }
                };
                let (res, ()) = tokio::join!(a.connect(eph.addr(), alpn), accepter);
                res.expect_err("ALPN non servi par une identité éphémère : la connexion doit échouer")
            }
        };
        let e = essai(super::GROUP_ALPN).await;
        let t = super::echec_composition_maillage(&securite, &c, *eph.id().as_bytes(), &e).to_string();
        assert!(t.contains("version") && t.contains("code du moment") && t.contains("code permanent"), "{t}");
        let e = essai(super::APPAIRAGE_ALPN).await;
        let t = super::texte_echec_appairage(&e);
        assert!(t.contains("version") && t.contains("code du moment") && t.contains("code permanent"), "{t}");
        let t = super::texte_injoignable(&e);
        assert!(t.contains("version") && !t.contains("code permanent"), "{t}");
        a.close().await;
        eph.close().await;
    }

    /// Un pair muet (aucune réponse à la poignée de main QUIC) : la composition d'une session rend
    /// la main au bout de SON délai, pas au bout de l'inactivité QUIC (3 min), et elle le dit.
    #[tokio::test]
    async fn p8_un_pair_muet_fait_echouer_la_composition_dans_son_delai() {
        let a = ep_local_alpn(super::ALPN).await;
        // Une prise UDP ouverte qui ne répond jamais : les paquets y arrivent et y restent.
        let muet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fantome = iroh::SecretKey::generate().public();
        let addr = iroh::EndpointAddr::new(fantome).with_ip_addr(muet.local_addr().unwrap());
        let delai = std::time::Duration::from_millis(600);
        let debut = std::time::Instant::now();
        let res = tokio::time::timeout(std::time::Duration::from_secs(8), super::composer_quic(&a, addr, delai)).await;
        let e = res
            .expect("la composition doit rendre la main dans son délai, pas après l'inactivité QUIC")
            .err()
            .expect("personne ne répond : la composition doit échouer");
        assert!(debut.elapsed() >= delai, "rendu trop tôt : {:?}", debut.elapsed());
        let t = e.to_string();
        assert!(t.contains("injoignable") && t.contains("aucune réponse en 0 s"), "{t}");
        assert!(!t.contains("sans relais"), "{t}");
        // En mode « sans relais », le même échec nomme la cause propre à ce mode.
        let t = super::texte_sans_reponse(std::time::Duration::from_secs(30), true);
        assert!(t.contains("aucune réponse en 30 s") && t.contains("sans relais") && t.contains("joignable directement"), "{t}");
        a.close().await;
    }

    /// L'interface annonce l'attente la plus longue d'un appairage saisi : la vraie, somme des délais
    /// que `appairer` enchaîne. Elle en annonçait un seul (15 s) pour quatre.
    #[test]
    fn l_attente_annoncee_d_un_appairage_est_la_vraie() {
        use crate::tunnel::{etat::ATTENTE_FIN_APPAIRAGE, poignee};
        // Notre tour avec ce pair, puis la connexion, la poignée de main, et la réponse de l'autre côté.
        let borne = poignee::DELAI + super::DELAI_CONNEXION_APPAIRAGE + poignee::DELAI + ATTENTE_FIN_APPAIRAGE;
        let attendu = format!("export const APPAIRAGE_MAX_S = {};", borne.as_secs());
        assert!(include_str!("../../ui/src/coffre-logique.ts").contains(&attendu), "coffre-logique.ts doit dire : {attendu}");
    }

    /// Une session coupée par une panne du ratchet le dit des deux côtés (au lieu d'un simple
    /// « déconnecté ») ; une fermeture ordinaire ne dit rien.
    #[tokio::test]
    async fn p6_une_coupure_du_ratchet_est_signalee_et_une_fermeture_ordinaire_jamais() {
        use crate::tunnel::ratchet::{sabotage, Reglages};
        let alpn: &[u8] = b"ghost-link/test-coupure/1";
        let (a, b) = (ep_local_alpn(alpn).await, ep_local_alpn(alpn).await);
        let reg = Reglages { rythme: std::time::Duration::from_secs(3600), grace: std::time::Duration::from_secs(120), delai_controle: std::time::Duration::from_secs(30) };
        let (la, lb) = crate::tunnel::lien::relier_anonyme_avec(&a, &b, alpn, reg).await;
        la.ratchet().sabotage.store(sabotage::AVANCE_ALTEREE, std::sync::atomic::Ordering::SeqCst);
        la.ratchet().declencheur.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(30), la.closed()).await.expect("coupure jamais vue côté initiateur");
        tokio::time::timeout(std::time::Duration::from_secs(10), lb.closed()).await.expect("coupure jamais vue côté répondeur");
        for (l, pair) in [(&la, b.id()), (&lb, a.id())] {
            let c = Collecteur(std::sync::Mutex::new(Vec::new()));
            assert!(super::signaler_coupure_ratchet(&c, l));
            let v = c.0.lock().unwrap();
            assert_eq!(v.len(), 1, "{v:?}");
            assert_eq!(v[0].0, "ghost-tunnel-refus");
            assert_eq!(v[0].1["motif"], "ratchet");
            assert_eq!(v[0].1["peer"], pair.to_string());
            assert!(v[0].1["texte"].as_str().unwrap().contains("renouvellement des clés"), "{v:?}");
        }
        let (lc, ld) = crate::tunnel::lien::relier_anonyme(&a, &b, alpn).await;
        lc.close(0u32.into(), b"bye");
        tokio::time::timeout(std::time::Duration::from_secs(10), ld.closed()).await.unwrap();
        let c = Collecteur(std::sync::Mutex::new(Vec::new()));
        assert!(!super::signaler_coupure_ratchet(&c, &lc) && !super::signaler_coupure_ratchet(&c, &ld));
        assert!(c.0.lock().unwrap().is_empty());
        a.close().await;
        b.close().await;
    }

    /// Couche 4 : AES-256-GCM est préféré dehors, pas exigé. Raison vérifiée ici : iroh construit
    /// ses configs QUIC depuis la liste du fournisseur, et les paquets Initial de QUIC exigent
    /// AES-128-GCM. Si ce test échoue un jour (le point d'accès démarre sans AES-128), iroh sait
    /// séparer la suite des paquets Initial : on pourra exiger AES-256 pour le trafic.
    #[tokio::test]
    async fn l4_sans_aes_128_gcm_quic_ne_demarre_pas() {
        use rustls::CipherSuite as C;
        let complet = super::fournisseur_tls();
        let sans_128 = std::sync::Arc::new(rustls::crypto::CryptoProvider {
            cipher_suites: complet.cipher_suites.iter().copied().filter(|s| s.suite() != C::TLS13_AES_128_GCM_SHA256).collect(),
            ..(*complet).clone()
        });
        assert!(sans_128.cipher_suites.iter().any(|s| s.suite() == C::TLS13_AES_256_GCM_SHA384));
        let point = |p: std::sync::Arc<rustls::crypto::CryptoProvider>| {
            iroh::Endpoint::builder(iroh::endpoint::presets::Minimal).relay_mode(iroh::RelayMode::Disabled).crypto_provider(p).bind()
        };
        let r = point(sans_128).await;
        assert!(
            matches!(r, Err(iroh::endpoint::BindError::TlsConfigError { .. })),
            "sans AES-128-GCM, iroh devrait refuser la configuration TLS : {:?}",
            r.as_ref().map(|_| "démarré")
        );
        let temoin = point(complet).await.expect("témoin : le fournisseur complet démarre");
        temoin.close().await;
    }

    async fn ep_local_alpn(alpn: &[u8]) -> iroh::Endpoint {
        ep_local_alpns(&[alpn]).await
    }

    // ---- Fournisseur TLS : groupes d'échange de clés (T1, design v0.39 §7.3) ----

    fn groupes(p: &rustls::crypto::CryptoProvider) -> Vec<rustls::NamedGroup> {
        p.kx_groups.iter().map(|g| g.name()).collect()
    }

    /// T5 (garde) : l'hybride en tête, X25519 juste derrière (c'est sa présence qui
    /// fait envoyer la part X25519 « gratuite » qu'un pair classique choisit sans
    /// HelloRetryRequest), P-256 pour l'HTTPS. Jamais P-384/P-521/X448 : rustls >= 0.23.49 les
    /// classe au-dessus de X25519 et répondrait par un HelloRetryRequest à tout client 0.38.
    #[test]
    fn t5_le_fournisseur_offre_l_hybride_en_tete_sans_p384() {
        use rustls::NamedGroup::{secp256r1, secp384r1, secp521r1, X25519MLKEM768, X25519, X448};
        let g = groupes(&super::fournisseur_tls());
        assert_eq!(g, [X25519MLKEM768, X25519, secp256r1]);
        assert!(!g.iter().any(|x| [secp384r1, secp521r1, X448].contains(x)), "{g:?}");
    }

    /// Couche 1 : AES-256 d'abord. AES-128 reste UNIQUEMENT parce que QUIC en a besoin pour les
    /// paquets Initial (noq refuse un fournisseur sans elle) ; ChaCha20 et AES-128 en TLS 1.2
    /// sont retirés, les suites TLS 1.2 restantes ne servent qu'à l'HTTPS des relais.
    #[test]
    fn l1_les_suites_sont_aes256_d_abord_sans_chacha() {
        use rustls::CipherSuite as C;
        let suites: Vec<_> = super::fournisseur_tls().cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(suites[..2], [C::TLS13_AES_256_GCM_SHA384, C::TLS13_AES_128_GCM_SHA256], "{suites:?}");
        for s in &suites[2..] {
            assert!(
                [C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384].contains(s),
                "suite inattendue {s:?} dans {suites:?}"
            );
        }
    }

    /// Témoin : depuis rustls 0.23.48, le fournisseur ring par défaut met P-384 en tête.
    #[test]
    #[allow(deprecated)]
    fn t1_temoin_rustls_met_p384_en_tete_par_defaut() {
        use rustls::NamedGroup::{secp256r1, secp384r1, X25519};
        assert_eq!(groupes(&rustls::crypto::ring::default_provider()), [secp384r1, X25519, secp256r1]);
    }

    /// Vérificateur de TEST : accepte toute clé brute (RFC 7250). Ces tests mesurent le choix du
    /// groupe d'échange de clés, pas l'authentification (iroh vérifie l'identité ailleurs).
    #[derive(Debug)]
    struct AccepteCleBrute;

    impl rustls::client::danger::ServerCertVerifier for AccepteCleBrute {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    /// Poignée de main TLS 1.3 en mémoire, sans QUIC : le serveur y choisit son groupe par le
    /// même code (`server/hs.rs`) que sous QUIC. Clé Ed25519 brute dérivée d'une clé iroh fixe.
    /// Renvoie le type de poignée de main vu par le serveur, le groupe et la suite négociés.
    fn poignee_tls(
        serveur: std::sync::Arc<rustls::crypto::CryptoProvider>,
        client: std::sync::Arc<rustls::crypto::CryptoProvider>,
    ) -> (Option<rustls::HandshakeKind>, rustls::NamedGroup, rustls::CipherSuite) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::Arc;
        let graine = [9u8; 32];
        let publique = *iroh::SecretKey::from_bytes(&graine).public().as_bytes();
        let pkcs8: Vec<u8> = [&[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20][..], &graine].concat();
        let spki: Vec<u8> = [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &publique].concat();
        let cle = serveur
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
            .expect("clé Ed25519");
        let certifiee = Arc::new(rustls::sign::CertifiedKey::new(vec![CertificateDer::from(spki)], cle));
        let cfg_s = rustls::ServerConfig::builder_with_provider(serveur)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::AlwaysResolvesServerRawPublicKeys::new(certifiee)));
        let cfg_c = rustls::ClientConfig::builder_with_provider(client)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AccepteCleBrute))
            .with_no_client_auth();
        let mut c = rustls::ClientConnection::new(Arc::new(cfg_c), "ghost-link".try_into().unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(cfg_s)).unwrap();
        for _ in 0..10 {
            let mut a = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut a).unwrap();
            }
            let mut r = &a[..];
            while !r.is_empty() {
                s.read_tls(&mut r).unwrap();
            }
            s.process_new_packets().unwrap();
            let mut b = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut b).unwrap();
            }
            let mut r = &b[..];
            while !r.is_empty() {
                c.read_tls(&mut r).unwrap();
            }
            c.process_new_packets().unwrap();
            if !c.is_handshaking() && !s.is_handshaking() {
                let groupe = s.negotiated_key_exchange_group().expect("groupe négocié").name();
                let suite = s.negotiated_cipher_suite().expect("suite négociée").suite();
                return (s.handshake_kind(), groupe, suite);
            }
        }
        panic!("poignée de main TLS inachevée");
    }

    /// Le client tel que l'envoie la 0.38 (rustls 0.23.40) : `[X25519, P-256, P-384]`, une seule
    /// part de clé, pour X25519.
    #[allow(deprecated)]
    fn client_0_38() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
        use rustls::crypto::ring::{default_provider, kx_group};
        std::sync::Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            ..default_provider()
        })
    }

    /// GARDE-FOU (banc mixte du 2026-12-12) : un client iroh 0.98 ne survit pas à un
    /// HelloRetryRequest, le `Router` d'iroh coupe la connexion (« No ALPN available »). Un pair
    /// 0.38 qui compose vers nous ne doit donc JAMAIS en recevoir un.
    #[test]
    fn t1_un_client_0_38_n_a_jamais_de_hello_retry_request() {
        let (genre, groupe, suite) = poignee_tls(super::fournisseur_tls(), client_0_38());
        assert_eq!(genre, Some(rustls::HandshakeKind::Full), "HelloRetryRequest envoyé à un client 0.38");
        assert_eq!(groupe, rustls::NamedGroup::X25519);
        assert_eq!(suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    }

    /// Témoin de la cause : avec P-384 dans le fournisseur, rustls >= 0.23.49 choisit P-384 par
    /// son rang fixe (`NamedGroup::rank`), quel que soit l'ordre, et le client 0.38 reçoit un
    /// HelloRetryRequest. Si rustls revient à l'ordre du fournisseur, ce témoin échoue : relire
    /// alors `fournisseur_tls` avant toute autre chose.
    #[test]
    fn t1_temoin_p384_declenche_un_hello_retry_request() {
        let (genre, groupe, _) = poignee_tls(client_0_38(), client_0_38());
        assert_eq!(genre, Some(rustls::HandshakeKind::FullWithHelloRetryRequest));
        assert_eq!(groupe, rustls::NamedGroup::secp384r1);
    }

    // ---- Couche 1 : échange de clés hybride post-quantique (T1-T6) ----

    /// Le fournisseur d'un pair qui n'offre pas l'hybride : `[X25519, P-256]`. Aucune version
    /// publiée n'est ainsi : c'est un client modifié, ou une build de développement d'avant la
    /// couche 1.
    #[allow(deprecated)]
    fn pair_sans_hybride() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
        use rustls::crypto::ring::{default_provider, kx_group};
        std::sync::Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
            ..default_provider()
        })
    }

    /// `p` réduit aux groupes `garder`, dans l'ordre de `p`.
    fn reduit(
        p: std::sync::Arc<rustls::crypto::CryptoProvider>,
        garder: &[rustls::NamedGroup],
    ) -> std::sync::Arc<rustls::crypto::CryptoProvider> {
        let mut q = (*p).clone();
        q.kx_groups.retain(|g| garder.contains(&g.name()));
        std::sync::Arc::new(q)
    }

    #[test]
    fn l1_deux_pairs_du_lot_negocient_l_hybride_en_aes256_sans_hrr() {
        let r = poignee_tls(super::fournisseur_tls(), super::fournisseur_tls());
        assert_eq!(
            r,
            (Some(rustls::HandshakeKind::Full), rustls::NamedGroup::X25519MLKEM768, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
    }

    /// Un pair sans hybride : X25519 dans les deux sens, sans HelloRetryRequest. Notre client lui
    /// envoie la part X25519 tirée de l'hybride, qu'il choisit directement.
    #[test]
    fn l1_un_pair_sans_hybride_negocie_x25519_sans_hrr_dans_les_deux_sens() {
        for (serveur, client) in [(super::fournisseur_tls(), pair_sans_hybride()), (pair_sans_hybride(), super::fournisseur_tls())] {
            let (genre, groupe, suite) = poignee_tls(serveur, client);
            assert_eq!(genre, Some(rustls::HandshakeKind::Full));
            assert_eq!(groupe, rustls::NamedGroup::X25519);
            assert_eq!(suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        }
    }

    /// Notre client face à un serveur au fournisseur de la 0.38 (`[X25519, P-256, P-384]`).
    #[test]
    fn l1_notre_client_vers_un_serveur_0_38_negocie_x25519_sans_hrr() {
        let (genre, groupe, suite) = poignee_tls(client_0_38(), super::fournisseur_tls());
        assert_eq!(genre, Some(rustls::HandshakeKind::Full));
        assert_eq!(groupe, rustls::NamedGroup::X25519);
        assert_eq!(suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    }

    /// Témoin de la raison de `max_tls_tickets(0)` : depuis rustls 0.23.49, un cache client de
    /// taille 1 GARDE l'indice de groupe qu'il vient d'enregistrer (`limited_cache.rs`, « a
    /// capacity of 1 still keeps the item that was just added ») ; à 0, il n'en garde aucun. En
    /// 0.23.40, une taille de 1 n'en gardait pas non plus. Si ce témoin casse, relire `regler_tls`.
    #[test]
    fn l1_temoin_rustls_garde_l_indice_a_1_et_aucun_a_0() {
        use rustls::client::{ClientSessionMemoryCache, ClientSessionStore};
        let nom: rustls::pki_types::ServerName<'static> = "pair.iroh.invalid".try_into().unwrap();
        for (taille, attendu) in [(1usize, Some(rustls::NamedGroup::X25519)), (0, None)] {
            let cache = ClientSessionMemoryCache::new(taille);
            cache.set_kx_hint(nom.clone(), rustls::NamedGroup::X25519);
            assert_eq!(cache.kx_hint(&nom), attendu, "cache de taille {taille}");
        }
    }

    /// Enveloppe de TEST : délègue au vrai groupe et compte les parts de clé AUTONOMES que le
    /// client génère (`start`) et les échanges que le serveur conclut (`start_and_complete`). La
    /// part X25519 « gratuite » d'un hybride réutilise la clé interne de l'hybride
    /// (`client/tls13.rs`, `KeyShare::component`) : elle ne passe pas par `start`. Une part
    /// X25519 autonome ne naît donc que d'un indice de groupe ou d'un HelloRetryRequest.
    #[derive(Debug)]
    struct Compteur {
        vrai: &'static dyn rustls::crypto::SupportedKxGroup,
        client: std::sync::atomic::AtomicUsize,
        serveur: std::sync::atomic::AtomicUsize,
    }

    impl rustls::crypto::SupportedKxGroup for Compteur {
        fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
            self.client.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.vrai.start()
        }
        fn start_and_complete(&self, part: &[u8]) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
            self.serveur.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.vrai.start_and_complete(part)
        }
        fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
            self.vrai.ffdhe_group()
        }
        fn name(&self) -> rustls::NamedGroup {
            self.vrai.name()
        }
        fn usable_for_version(&self, v: rustls::ProtocolVersion) -> bool {
            self.vrai.usable_for_version(v)
        }
    }

    impl Compteur {
        fn client(&self) -> usize {
            self.client.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn serveur(&self) -> usize {
            self.serveur.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// `p` avec chaque groupe enveloppé dans un `Compteur`. Fuite volontaire : `kx_groups` exige
    /// des références `'static`, et un test vit peu.
    fn compte(
        p: std::sync::Arc<rustls::crypto::CryptoProvider>,
    ) -> (std::sync::Arc<rustls::crypto::CryptoProvider>, Vec<&'static Compteur>) {
        let compteurs: Vec<&'static Compteur> = p
            .kx_groups
            .iter()
            .map(|&vrai| &*Box::leak(Box::new(Compteur { vrai, client: 0.into(), serveur: 0.into() })))
            .collect();
        let mut q = (*p).clone();
        q.kx_groups = compteurs.iter().map(|&c| c as &'static dyn rustls::crypto::SupportedKxGroup).collect();
        (std::sync::Arc::new(q), compteurs)
    }

    fn compteur(c: &[&'static Compteur], g: rustls::NamedGroup) -> &'static Compteur {
        c.iter().copied().find(|c| c.vrai.name() == g).expect("groupe compté")
    }

    /// Endpoint local réglé comme en production (`regler_tls`), puis avec la clé, le fournisseur
    /// et le cache de tickets TLS donnés s'ils sont fournis.
    async fn ep_tls(
        cle: Option<iroh::SecretKey>,
        fournisseur: Option<std::sync::Arc<rustls::crypto::CryptoProvider>>,
        tickets: Option<usize>,
    ) -> iroh::Endpoint {
        let mut b = super::regler_tls(iroh::Endpoint::builder(iroh::endpoint::presets::Minimal))
            .relay_mode(iroh::RelayMode::Disabled)
            .alpns(vec![super::ALPN.to_vec()]);
        if let Some(c) = cle {
            b = b.secret_key(c);
        }
        if let Some(f) = fournisseur {
            b = b.crypto_provider(f);
        }
        if let Some(n) = tickets {
            b = b.max_tls_tickets(n);
        }
        b.bind().await.unwrap()
    }

    type Groupes = (Option<rustls::NamedGroup>, Option<rustls::NamedGroup>);

    /// Connexion QUIC réelle `de` → `vers` (accept direct, sans `Router`) ; renvoie les groupes
    /// négociés vus du composeur et de l'accepteur, ou l'erreur du composeur.
    async fn relier_tls(de: &iroh::Endpoint, vers: &iroh::Endpoint) -> Result<Groupes, String> {
        let delai = std::time::Duration::from_secs(10);
        let composer = async { tokio::time::timeout(delai, de.connect(vers.addr(), super::ALPN)).await };
        let accepter = async {
            let entrant = tokio::time::timeout(delai, vers.accept()).await.ok()??;
            tokio::time::timeout(delai, entrant).await.ok()?.ok()
        };
        let (c, s) = tokio::join!(composer, accepter);
        let c = c.map_err(|_| "délai dépassé".to_string())?.map_err(|e| e.to_string())?;
        Ok((super::groupe_negocie(&c), s.as_ref().and_then(super::groupe_negocie)))
    }

    /// T1 : deux endpoints de production, en direct : l'hybride des deux côtés, et aucun échange
    /// X25519 seul (ni part autonome côté client, ni X25519 conclu côté serveur).
    #[tokio::test]
    async fn t1_quic_deux_pairs_de_production_negocient_l_hybride() {
        use rustls::NamedGroup::{X25519MLKEM768, X25519};
        let (fa, ca) = compte(super::fournisseur_tls());
        let (fb, cb) = compte(super::fournisseur_tls());
        let (a, b) = (ep_tls(None, Some(fa), None).await, ep_tls(None, Some(fb), None).await);
        assert_eq!(relier_tls(&a, &b).await, Ok((Some(X25519MLKEM768), Some(X25519MLKEM768))));
        assert_eq!(compteur(&ca, X25519).client(), 0, "part X25519 autonome envoyée");
        assert_eq!(compteur(&cb, X25519).serveur(), 0, "X25519 seul conclu par le serveur");
        assert_eq!(compteur(&cb, X25519MLKEM768).serveur(), 1);
        a.close().await;
        b.close().await;
    }

    /// T2 et T3 : production ↔ fournisseur de la 0.38 (`[X25519, P-256, P-384]`), dans les deux
    /// sens, et production ↔ pair sans hybride : la connexion aboutit en X25519.
    #[tokio::test]
    async fn t2_t3_quic_production_et_pairs_classiques_negocient_x25519() {
        use rustls::NamedGroup::X25519;
        for classique in [client_0_38(), pair_sans_hybride()] {
            let prod = ep_tls(None, None, None).await;
            let vieux = ep_tls(None, Some(classique), None).await;
            assert_eq!(relier_tls(&prod, &vieux).await, Ok((Some(X25519), Some(X25519))), "production → classique");
            assert_eq!(relier_tls(&vieux, &prod).await, Ok((Some(X25519), Some(X25519))), "classique → production");
            prod.close().await;
            vieux.close().await;
        }
    }

    /// T4 : un client post-quantique SEUL face à un serveur classique doit échouer (preuve que
    /// l'hybride est réellement offert, pas ignoré en silence) ; PQ seul ↔ PQ seul réussit.
    #[tokio::test]
    async fn t4_quic_post_quantique_seul() {
        use rustls::NamedGroup::X25519MLKEM768;
        let pq = || reduit(super::fournisseur_tls(), &[X25519MLKEM768]);
        let (a, b) = (ep_tls(None, Some(pq()), None).await, ep_tls(None, Some(pair_sans_hybride()), None).await);
        assert!(relier_tls(&a, &b).await.is_err(), "un client PQ seul a joint un serveur classique");
        let c = ep_tls(None, Some(pq()), None).await;
        assert_eq!(relier_tls(&a, &c).await, Ok((Some(X25519MLKEM768), Some(X25519MLKEM768))));
        for e in [a, b, c] {
            e.close().await;
        }
    }

    /// Gestionnaire de TEST pour un vrai `Router` : garde la connexion jusqu'à sa fermeture.
    #[derive(Debug, Clone)]
    struct Garde;

    impl iroh::protocol::ProtocolHandler for Garde {
        async fn accept(&self, c: iroh::endpoint::Connection) -> Result<(), iroh::protocol::AcceptError> {
            c.closed().await;
            Ok(())
        }
    }

    /// Audit 2026-11 : le routeur du code du moment servait aussi le groupe. Quiconque connaissait ce
    /// code (donné pour UNE session) entrait par là dans le maillage, réservé aux identités
    /// permanentes. Vrais points d'accès et vrai routeur : `servir` est celui de la production.
    #[tokio::test]
    async fn po_b_le_point_d_acces_ephemere_ne_sert_ni_groupe_ni_appairage() {
        let pair = ep_local().await;
        let tous = [super::ALPN, super::PRESENCE_ALPN, super::GROUP_ALPN, super::APPAIRAGE_ALPN];
        for (eph, servis) in [(true, &tous[..2]), (false, &tous[..])] {
            let nous = ep_local_alpn(b"remplace par le routeur").await;
            let routeur = super::servir(&nous, eph, Garde, Garde, Garde, Garde);
            for alpn in tous {
                let r = tokio::time::timeout(std::time::Duration::from_secs(10), pair.connect(nous.addr(), alpn)).await.expect("délai dépassé");
                let nom = String::from_utf8_lossy(alpn);
                match r {
                    Ok(c) => {
                        assert!(servis.contains(&alpn), "{nom} servi (éphémère : {eph})");
                        c.close(0u32.into(), b"fin");
                    }
                    // Refusé parce que l'ALPN n'est pas servi, pas pour une autre raison.
                    Err(e) => assert!(!servis.contains(&alpn) && super::version_incompatible(&e).is_some(), "{nom} (éphémère : {eph}) : {e:?}"),
                }
            }
            routeur.shutdown().await.unwrap();
        }
        pair.close().await;
    }

    /// A (déjà lancé) joint un ami B sans hybride (comme une 0.38 sondée sur la présence) ; B passe
    /// en production et redémarre avec la MÊME clé, derrière un vrai `Router` à chaque fois ; A le
    /// rejoint. Renvoie le groupe négocié des deux connexions, vu de A.
    async fn ami_mis_a_jour(a: &iroh::Endpoint) -> (Option<rustls::NamedGroup>, Option<rustls::NamedGroup>) {
        let cle_b = iroh::SecretKey::from_bytes(&[0x6b; 32]);
        let mut groupes = Vec::new();
        for fournisseur in [Some(pair_sans_hybride()), None] {
            let b = ep_tls(Some(cle_b.clone()), fournisseur, None).await;
            let routeur = iroh::protocol::Router::builder(b.clone()).accept(super::ALPN, Garde).spawn();
            let c = tokio::time::timeout(std::time::Duration::from_secs(10), a.connect(b.addr(), super::ALPN))
                .await
                .expect("délai de connexion dépassé")
                .expect("connexion à l'ami");
            groupes.push(super::groupe_negocie(&c));
            c.close(0u32.into(), b"fin");
            routeur.shutdown().await.unwrap();
        }
        (groupes[0], groupes[1])
    }

    /// Couche 1 : ce que l'UI reçoit pour chaque connexion (`ghost-tls`).
    #[test]
    fn l1_l_etat_tls_dit_si_la_connexion_est_post_quantique() {
        use rustls::NamedGroup::{secp256r1, X25519MLKEM768, X25519};
        let e = super::etat_tls("pair".into(), Some(X25519MLKEM768), "session");
        assert_eq!((e.groupe.as_str(), e.pq, e.portee), ("X25519MLKEM768", true, "session"));
        for g in [X25519, secp256r1] {
            assert!(!super::etat_tls("pair".into(), Some(g), "groupe").pq, "{g:?}");
        }
        let inconnu = super::etat_tls("pair".into(), None, "groupe");
        assert_eq!((inconnu.groupe.as_str(), inconnu.pq), ("inconnu", false));
    }

    /// T6 (régression) : l'instance déjà lancée rejoint l'ami qui vient de
    /// passer en post-quantique, en X25519MLKEM768, SANS part X25519 autonome, c'est-à-dire sans
    /// indice de groupe périmé et donc sans HelloRetryRequest. Avec un indice, le serveur répond
    /// par un HelloRetryRequest ; un client qui envoie un SNI (iroh 0.98) y perd la connexion,
    /// le `Router` lisant l'ALPN trop tôt.
    #[tokio::test]
    async fn t6_un_ami_passe_en_post_quantique_est_rejoint_sans_indice_perime() {
        use rustls::NamedGroup::{X25519MLKEM768, X25519};
        let (fa, ca) = compte(super::fournisseur_tls());
        let a = ep_tls(None, Some(fa), None).await;
        assert_eq!(ami_mis_a_jour(&a).await, (Some(X25519), Some(X25519MLKEM768)));
        assert_eq!(compteur(&ca, X25519).client(), 0, "part X25519 autonome : indice de groupe périmé");
        a.close().await;
    }

    /// Témoin de T6 : avec un cache de session d'UN serveur, l'indice
    /// périmé sert, le serveur répond par un HelloRetryRequest, et la reconnexion ne passe que
    /// parce qu'iroh 1.7 n'envoie plus de SNI. Si ce témoin casse, relire `regler_tls`.
    #[tokio::test]
    async fn t6_temoin_un_cache_d_un_serveur_garde_l_indice_perime() {
        use rustls::NamedGroup::{X25519MLKEM768, X25519};
        let (fa, ca) = compte(super::fournisseur_tls());
        let a = ep_tls(None, Some(fa), Some(1)).await;
        assert_eq!(ami_mis_a_jour(&a).await, (Some(X25519), Some(X25519MLKEM768)));
        assert_eq!(compteur(&ca, X25519).client(), 1, "l'indice X25519 aurait dû servir une fois");
        a.close().await;
    }

    // ---- Continuité d'identité entre versions d'iroh (T4, design v0.39 §2.3) ----

    #[test]
    fn t4_une_cle_fixe_garde_son_code_et_son_empreinte() {
        // Valeurs relevées sur la 0.38.4 (iroh-base 0.98.0), identiques en 1.6.0 (design 2.3).
        let code = iroh::SecretKey::from_bytes(&[0x42; 32]).public().to_string();
        assert_eq!(code, "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12");
        assert_eq!(super::fingerprint(&code), "89F5-F8AD-250C-485A-7393-72F7-4689-E3F1");
        let relu: iroh::EndpointId = code.parse().unwrap();
        assert_eq!(relu.to_string(), code);
    }

    // ---- Connexion 1-à-1 : le composeur apprend POURQUOI il est refusé ----
    // Vécu sur la v0.38.0 : un non-ami composait un pair réglé sur « amis uniquement » →
    // `Ghost::accept` fermait avec « not-a-friend », mais le composeur n'affichait qu'un
    // « connexion refusée ou pair injoignable » dans le Journal (caché dans les Réglages).
    // Côté utilisateur : « rien ne se passe ».

    /// Signaleur muet : ces tests lisent l'erreur rendue, pas les événements de l'UI.
    struct Muet;
    impl crate::tunnel::etat::Signaler for Muet {
        fn signaler(&self, _nom: &str, _valeur: serde_json::Value) {}
    }

    #[tokio::test]
    async fn le_composeur_apprend_pourquoi_il_est_refuse() {
        // Refus posés AVANT le tunnel (`Ghost::accept`, `Securite::accueillir`) : le composeur les
        // apprend par la poignée de main du tunnel, qui les traduit (`expliquer_erreur`).
        let avant: [(&[u8], &str); 3] = [(b"not-a-friend", "amis"), (b"busy", "trop de demandes"), (b"rate-limited", "2 s")];
        for (motif, attendu) in avant {
            let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
            let dossier = std::env::temp_dir().join(format!("gl-net-refus-{}", b.id()));
            // Coffre absent : la composition depuis une identité éphémère (anonyme) n'en a pas besoin.
            let securite = super::Securite::new(dossier);
            let composer = async {
                let c = a.connect(b.addr(), super::ALPN).await.unwrap();
                let t = std::time::Instant::now();
                let r = securite.composer(&Muet, None, c, super::ALPN, *a.id().as_bytes(), true, None).await;
                // Le motif doit arriver en un aller-retour, pas au bout du délai de 30 s.
                assert!(t.elapsed() < std::time::Duration::from_secs(5), "refus lu en {:?}", t.elapsed());
                r.map(|_| ()).map_err(|e| super::expliquer_erreur(&e))
            };
            // Exactement ce que fait `Ghost::accept` : fermeture motivée juste après la poignée de
            // main QUIC, avant tout échange.
            let accepter = async {
                let c = b.accept().await.unwrap().await.unwrap();
                c.close(0u32.into(), motif);
                c
            };
            let (res, _c) = tokio::join!(composer, accepter);
            let err = res.expect_err("un refus ne doit pas passer pour une connexion");
            assert!(err.contains(attendu), "motif {:?} → « {err} »", String::from_utf8_lossy(motif));
            a.close().await;
            b.close().await;
        }
        // Refus posés APRÈS le tunnel (bannière refusée, trop de demandes en attente) : par la
        // poignée de main applicative.
        let apres: [(&[u8], &str); 2] = [(b"refused", "refusé"), (b"busy", "trop de demandes")];
        for (motif, attendu) in apres {
            let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
            let (li, lr) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
            let composer = async {
                let t = std::time::Instant::now();
                let r = super::poignee_de_main(&li).await;
                assert!(t.elapsed() < std::time::Duration::from_secs(5), "refus lu en {:?}", t.elapsed());
                r
            };
            let accepter = async {
                lr.close(0u32.into(), motif);
            };
            let (res, ()) = tokio::join!(composer, accepter);
            let err = res.expect_err("un refus ne doit pas passer pour une connexion").to_string();
            assert!(err.contains(attendu), "motif {:?} → « {err} »", String::from_utf8_lossy(motif));
            a.close().await;
            b.close().await;
        }
    }

    #[tokio::test]
    async fn la_poignee_de_main_aboutit_quand_le_pair_accepte() {
        let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        let (li, lr) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
        // Même réponse que `run_conn` à un KIND_HELLO.
        let accepter = async {
            let (mut s, mut r) = lr.accept_bi().await.unwrap();
            let mut k = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut r, &mut k).await.unwrap();
            assert_eq!(k[0], super::KIND_HELLO);
            tokio::io::AsyncWriteExt::write_all(&mut s, &[1u8]).await.unwrap();
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut s).await;
        };
        let (res, ()) = tokio::join!(super::poignee_de_main(&li), accepter);
        assert!(res.is_ok(), "poignée de main acceptée : {res:?}");
        a.close().await;
        b.close().await;
    }

    /// Ouvre une connexion `de` → `vers` ; renvoie (vue du composeur, vue de l'accepteur).
    async fn relier(de: &iroh::Endpoint, vers: &iroh::Endpoint) -> (crate::tunnel::Lien, crate::tunnel::Lien) {
        crate::tunnel::lien::relier_anonyme(de, vers, super::GROUP_ALPN).await
    }

    /// Coût du tunnel, en local : débit d'un gros envoi fait comme un fichier (`NSTREAMS` flux parallèles,
    /// tranches de `CHUNK`, réglages QUIC de l'application) par QUIC seul, puis par le tunnel ; puis temps de
    /// calcul d'un datagramme de voix. Ni disque ni SHA-256 : ils coûtent autant dans les deux cas.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "mesure de perf (lancer en --release)"]
    async fn perf_debit_tunnel() {
        use tokio::io::AsyncWriteExt;
        const MIO: u64 = 1 << 20;
        /// Mio/s de `$octets` octets, de l'ouverture du premier flux au dernier octet lu par `$vers`.
        macro_rules! debit {
            ($de:expr, $vers:expr, $octets:expr) => {{
                let (octets, debut) = ($octets, std::time::Instant::now());
                let lecteurs = async {
                    let mut lecteurs = tokio::task::JoinSet::new();
                    for _ in 0..super::NSTREAMS {
                        let (_retour, mut r) = $vers.accept_bi().await.unwrap();
                        lecteurs.spawn(async move {
                            let (mut tampon, mut lus) = (vec![0u8; super::CHUNK], 0u64);
                            loop {
                                match AsyncReadExt::read(&mut r, &mut tampon).await.unwrap() {
                                    0 => return lus,
                                    n => lus += n as u64,
                                }
                            }
                        });
                    }
                    lecteurs.join_all().await.iter().sum::<u64>()
                };
                let ecrivains = async {
                    let mut ecrivains = tokio::task::JoinSet::new();
                    for _ in 0..super::NSTREAMS {
                        let (mut s, _retour) = $de.open_bi().await.unwrap();
                        ecrivains.spawn(async move {
                            let tranche = vec![0x5a_u8; super::CHUNK];
                            for _ in 0..octets / super::NSTREAMS / super::CHUNK as u64 {
                                AsyncWriteExt::write_all(&mut s, &tranche).await.unwrap();
                            }
                            AsyncWriteExt::shutdown(&mut s).await.unwrap();
                        });
                    }
                    ecrivains.join_all().await;
                };
                let (lus, ()) = tokio::join!(lecteurs, ecrivains);
                assert_eq!(lus, octets, "tout est arrivé");
                (octets / MIO) as f64 / debut.elapsed().as_secs_f64()
            }};
        }
        let point = || async {
            let b = super::regler_tls(iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)).relay_mode(iroh::RelayMode::Disabled);
            b.alpns(vec![super::GROUP_ALPN.to_vec()]).transport_config(super::reglages_quic()).bind().await.unwrap()
        };
        let (a, b) = (point().await, point().await);
        let (vers_b, chez_b) = relier(&a, &b).await;
        let (nu_a, nu_b) = (vers_b.connexion().clone(), chez_b.connexion().clone());
        // Un premier passage pour rien : la fenêtre de congestion s'ouvre.
        let _ = (debit!(nu_a, nu_b, 256 * MIO), debit!(vers_b, chez_b, 256 * MIO));
        let (quic, tunnel) = (debit!(nu_a, nu_b, 1024 * MIO), debit!(vers_b, chez_b, 1024 * MIO));

        // Ce que le tunnel ajoute à un datagramme de voix : étiquette et 20 ms d'Opus au débit de l'application.
        const DATAGRAMMES: u32 = 200_000;
        let voix = [0x5a_u8; 81];
        let cles = vers_b.ratchet().epoques().emission();
        let debut = std::time::Instant::now();
        let scelles: Vec<Vec<u8>> = (0..DATAGRAMMES).map(|_| cles.dgram_envoi.sceller(&voix).unwrap()).collect();
        let sceller = debut.elapsed() / DATAGRAMMES;
        let cles = chez_b.ratchet().epoques().par_octet(cles.numero as u8).unwrap();
        let debut = std::time::Instant::now();
        assert!(scelles.iter().all(|s| cles.dgram_reception.ouvrir(s).is_some_and(|clair| clair[..] == voix)));
        let ouvrir = debut.elapsed() / DATAGRAMMES;
        println!(
            "perf_debit_tunnel : QUIC seul {quic:.0} Mio/s, avec le tunnel {tunnel:.0} Mio/s ; \
             datagramme de voix de {} o : {sceller:?} pour le sceller, {ouvrir:?} pour l'ouvrir, {} o de plus",
            voix.len(),
            1 + scelles[0].len() - voix.len(),
        );
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn maillage_croise_les_deux_cotes_gardent_la_meme_connexion() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (ida, idb) = (a.id().to_string(), b.id().to_string());
        let (x_chez_a, x_chez_b) = relier(&a, &b).await; // X : composée par A
        let (y_chez_b, y_chez_a) = relier(&b, &a).await; // Y : composée par B
        let (mesh_a, mesh_b) = (super::Mesh::default(), super::Mesh::default());
        // Ordres d'arrivée OPPOSÉS de part et d'autre : exactement le cas où l'ancien code
        // faisait garder à chacun la connexion que l'autre venait de fermer.
        assert!(super::mesh_admit(&mesh_a, &idb, &x_chez_a, true, &ida).is_some());
        let _ = super::mesh_admit(&mesh_a, &idb, &y_chez_a, false, &ida);
        assert!(super::mesh_admit(&mesh_b, &ida, &y_chez_b, true, &idb).is_some());
        let _ = super::mesh_admit(&mesh_b, &ida, &x_chez_b, false, &idb);
        let a_garde_x = mesh_a.lock().unwrap()[&idb].outgoing;
        let b_garde_x = !mesh_b.lock().unwrap()[&ida].outgoing;
        assert_eq!(a_garde_x, b_garde_x, "les deux côtés doivent garder la MÊME connexion");
        assert_eq!(a_garde_x, ida < idb, "la connexion gardée est celle du plus petit identifiant");
        a.close().await;
        b.close().await;
    }

    /// RÉGRESSION (audit 2026-11) : une connexion ne peut tenir qu'une part du budget d'images.
    /// Avant, quatre annonces muettes de 8 Mio d'un seul pair occupaient les 96 Mio et toutes
    /// les images des autres pairs étaient refusées.
    #[tokio::test]
    async fn une_connexion_ne_peut_pas_monopoliser_le_budget_d_images() {
        // Budget GLOBAL partagé avec la campagne de fuzz des images : un à la fois.
        let _verrou = super::fuzz::VERROU_BUDGET_IMAGES.lock().await;
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        let huit = (8u32 * 1024 * 1024).to_be_bytes();
        let hostile: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
        // Le pair hostile annonce 8 Mio (24 Mio réservés) puis se tait.
        let (mut w1, mut r1) = tokio::io::duplex(64);
        w1.write_all(&huit).await.unwrap();
        let q = hostile.clone();
        let t1 = tokio::spawn(async move { super::read_img_bytes(&mut r1, &q).await.map(|(b, _g)| b.len()) });
        let t = std::time::Instant::now();
        while hostile.load(SeqCst) < super::MAX_IMG_PAR_CONNEXION {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "réservation jamais prise");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Une 2e annonce du MÊME pair est refusée sur-le-champ...
        let (mut w2, mut r2) = tokio::io::duplex(64);
        w2.write_all(&huit).await.unwrap();
        let e2 = super::read_img_bytes(&mut r2, &hostile).await.err().expect("refusée").to_string();
        assert!(e2.contains("trop d'images en vol"), "{e2}");
        // ... mais l'image légitime d'une AUTRE connexion passe.
        let autre: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
        let (mut w3, mut r3) = tokio::io::duplex(4096);
        w3.write_all(&1024u32.to_be_bytes()).await.unwrap();
        w3.write_all(&[9u8; 1024]).await.unwrap();
        let (octets, garde) = super::read_img_bytes(&mut r3, &autre).await.expect("l'autre pair doit passer");
        assert_eq!(octets.len(), 1024);
        drop(garde);
        assert_eq!(autre.load(SeqCst), 0, "le quota est rendu");
        // Le pair hostile se déconnecte : sa réservation est rendue.
        drop(w1);
        assert!(t1.await.unwrap().is_err());
        assert_eq!(hostile.load(SeqCst), 0);
    }

    /// RÉGRESSION (audit 2026-11) : retirer un ami coupe sa connexion de groupe ouverte ; un ami
    /// conservé n'est pas touché.
    #[tokio::test]
    async fn retirer_un_ami_coupe_sa_connexion_de_maillage() {
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let (vers_b, _b) = relier(&a, &b).await;
        let (vers_c, _c) = relier(&a, &c).await;
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
        assert!(super::mesh_admit(&mesh, &idc, &vers_c, true, &ida).is_some());
        let amis: std::collections::HashSet<String> = [idc.clone()].into_iter().collect(); // B retiré
        assert_eq!(super::couper_non_amis_du_maillage(&mesh, &amis), 1);
        assert!(vers_b.close_reason().is_some(), "l'ex-ami doit être déconnecté");
        assert!(vers_c.close_reason().is_none(), "l'ami conservé ne doit pas l'être");
        a.close().await;
        b.close().await;
        c.close().await;
    }

    /// Un ami retiré PENDANT la poignée de main du tunnel (des dizaines de secondes possibles) : sa
    /// connexion n'entre pas au maillage. Le contrôle d'arrivée l'avait laissé passer, et son retrait
    /// ne coupe que les connexions déjà inscrites : il gardait un lien de groupe.
    #[tokio::test]
    async fn un_ami_retire_pendant_la_poignee_de_main_n_entre_pas_au_maillage() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (ida, idb) = (a.id().to_string(), b.id().to_string());
        let (r, mesh) = (super::Settings::default(), super::Mesh::default());
        super::appliquer_amis(&r, vec![idb.clone()]);
        let (vers_b, _chez_b) = relier(&a, &b).await;
        // L'utilisateur le retire entre-temps : la liste d'abord, les connexions inscrites ensuite.
        super::appliquer_amis(&r, vec![]);
        assert_eq!(super::couper_non_amis_du_maillage(&mesh, &r.friends.lock().unwrap().clone()), 0, "pas encore inscrit");
        for sortante in [false, true] {
            assert_eq!(super::admettre_ami(&r, &mesh, &idb, &vers_b, sortante, &ida), Err(super::HorsMaillage::PasAmi), "sortante : {sortante}");
        }
        assert!(mesh.lock().unwrap().is_empty(), "un ex-ami est entré au maillage");
        // Toujours ami : admis.
        super::appliquer_amis(&r, vec![idb.clone()]);
        assert!(super::admettre_ami(&r, &mesh, &idb, &vers_b, true, &ida).is_ok());
        a.close().await;
        b.close().await;
    }

    /// Le retrait d'un ami et l'admission ne se croisent pas : la liste d'amis reste verrouillée jusqu'à
    /// l'inscription. Un retrait passe donc avant (refusé), ou après, et trouve la connexion à couper.
    #[tokio::test]
    async fn le_retrait_d_un_ami_attend_la_fin_de_son_admission() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (ida, idb) = (a.id().to_string(), b.id().to_string());
        let (r, mesh) = (super::Settings::default(), super::Mesh::default());
        super::appliquer_amis(&r, vec![idb.clone()]);
        let (vers_b, _chez_b) = relier(&a, &b).await;
        // L'admission est arrêtée au dernier moment : amitié contrôlée, table du maillage occupée.
        let table = mesh.lock().unwrap();
        let admission = {
            let (r, mesh, vers_b, ida, idb) = (r.clone(), mesh.clone(), vers_b.clone(), ida.clone(), idb.clone());
            std::thread::spawn(move || super::admettre_ami(&r, &mesh, &idb, &vers_b, true, &ida))
        };
        let tenue = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(25));
            r.friends.try_lock().is_err()
        });
        assert!(tenue, "un retrait passerait entre le contrôle et l'inscription");
        drop(table);
        assert!(admission.join().unwrap().is_ok());
        super::appliquer_amis(&r, vec![]);
        assert_eq!(super::couper_non_amis_du_maillage(&mesh, &r.friends.lock().unwrap().clone()), 1, "le retrait suivant la coupe");
        a.close().await;
        b.close().await;
    }

    // ---- « N'accepter que mes amis appairés » : appels de l'application et liens déjà ouverts ----

    /// Coffre ouvert où `epingle` n'est qu'épinglé et `appaire` appairé en personne.
    async fn coffre_avec(nom: &str, epingle: &iroh::Endpoint, appaire: &iroh::Endpoint) -> (super::Securite, crate::dossier_de_test::DossierDeTest) {
        let (s, dossier) = securite_de_test(nom);
        let garde = crate::dossier_de_test::DossierDeTest::garder(&dossier);
        s.creer(phrase(), [1; 32]).await.unwrap();
        let paquets = dossier.join("paquets");
        s.epingler_de_test(id(epingle), &crate::tunnel::lien::pour("b", id(epingle)), &paquets).await;
        s.appairer_de_test(id(appaire), &crate::tunnel::lien::pour("c", id(appaire)), &paquets).await;
        (s, garde)
    }

    /// Réglage allumé, l'application n'appelle plus d'elle-même un membre de groupe non appairé : rien ne
    /// part vers lui. L'appeler soi-même (session) reste possible.
    #[tokio::test]
    async fn appaires_seulement_l_appli_n_appelle_plus_un_membre_non_appaire() {
        let annuaire = iroh::address_lookup::memory::MemoryLookup::new();
        let a = ep_annuaire(&annuaire).await;
        let deux = [super::GROUP_ALPN, super::ALPN];
        let (b, c) = (ep_local_alpns(&deux).await, ep_local_alpns(&deux).await);
        for e in [&b, &c] {
            annuaire.set_endpoint_info(e.addr());
        }
        let (s, _garde) = coffre_avec("appels", &b, &c).await;
        let (col, delai) = (Collecteur::default(), std::time::Duration::from_secs(6));
        let joint = |vers: iroh::Endpoint| {
            let (a, s, col) = (&a, &s, &col);
            async move {
                tokio::select! {
                    r = super::composer_membre(a, s, col, vers.id(), delai) => r.map(|_| ()).map_err(|e| e.to_string()),
                    _ = servir(&vers, false) => unreachable!(),
                }
            }
        };
        assert_eq!(joint(b.clone()).await, Ok(()), "réglage éteint : comme avant");

        s.set_appaires_seulement(true).await.unwrap();
        let refus = tokio::select! {
            r = super::composer_membre(&a, &s, &col, b.id(), delai) => r.err().expect("rien ne doit partir").to_string(),
            _ = b.accept() => panic!("l'application appelle un membre non appairé"),
        };
        assert!(refus.contains("n'est pas appairé"), "{refus}");
        assert!(col.0.lock().unwrap().is_empty(), "une notice par membre à chaque relance");
        assert_eq!(joint(c.clone()).await, Ok(()), "membre appairé : appelé comme avant");
        let session = tokio::select! {
            r = super::composer_quic(&a, iroh::EndpointAddr::from(b.id()), delai) => r.map(|c| c.remote_id()).map_err(|e| e.to_string()),
            _ = servir(&b, false) => unreachable!(),
        };
        assert_eq!(session, Ok(b.id()), "un appel volontaire passe toujours");
        for e in [a, b, c] {
            e.close().await;
        }
    }

    /// L'allumer ferme les liens déjà ouverts avec des pairs non appairés, session à deux comprise. Eux
    /// lisent pourquoi ; un ami appairé garde les siens.
    #[tokio::test]
    async fn allumer_appaires_seulement_ferme_les_liens_non_appaires() {
        let (a, b, c, d) = (ep_local().await, ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let (s, _garde) = coffre_avec("coupure", &b, &c).await;
        let ((vers_b, chez_b), (vers_c, _chez_c), (vers_d, chez_d)) = (relier(&a, &b).await, relier(&a, &c).await, relier(&a, &d).await);
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
        assert!(super::mesh_admit(&mesh, &idc, &vers_c, true, &ida).is_some());
        let (inconnu, appaire) = (slot_de(&vers_d), slot_de(&vers_c));
        assert!(super::couper_les_non_appaires(&mesh, &inconnu, &s).await.is_empty(), "réglage éteint");

        s.set_appaires_seulement(true).await.unwrap();
        let mut attendu = vec![idb, d.id().to_string()];
        attendu.sort();
        assert_eq!(super::couper_les_non_appaires(&mesh, &inconnu, &s).await, attendu);
        for chez_lui in [chez_b, chez_d] {
            tokio::time::timeout(std::time::Duration::from_secs(10), chez_lui.closed()).await.expect("lien laissé ouvert");
            let lu = Collecteur::default();
            assert!(super::signaler_coupure_ratchet(&lu, &chez_lui), "coupé sans un mot");
            let texte = crate::tunnel::etat::expliquer_du_pair("appaires-seulement").unwrap();
            assert!(texte.contains("ce pair n'accepte que ses amis appairés"), "{texte}");
            let attendu = serde_json::json!({ "peer": ida, "motif": "appaires-seulement", "texte": texte });
            assert_eq!(*lu.0.lock().unwrap(), [("ghost-tunnel-refus".to_string(), attendu)]);
        }
        // Chez nous, c'est l'interface qui nomme les pairs coupés : pas de notice en plus.
        assert!(!super::signaler_coupure_ratchet(&Collecteur::default(), &vers_b));
        assert!(super::couper_les_non_appaires(&super::Mesh::default(), &appaire, &s).await.is_empty());
        assert!(vers_c.close_reason().is_none(), "un ami appairé garde ses liens");
        for e in [a, b, c, d] {
            e.close().await;
        }
    }

    /// Rien ne part au groupe, faute de membre relié : « N'accepter que mes amis appairés » n'est nommé que s'il en
    /// est une cause. Un membre qui n'est pas un ami ne serait pas relié non plus sans ce réglage : il ne compte pas.
    #[tokio::test]
    async fn personne_de_relie_ne_nomme_le_reglage_que_s_il_en_est_la_cause() {
        let (b, c) = (ep_local().await, ep_local().await);
        let (s, _garde) = coffre_avec("personne", &b, &c).await;
        let r = super::Settings::default();
        let [epingle, appaire] = [&b, &c].map(|e| e.id().to_string());
        let [jamais_vu, pas_ami] = [7u8, 8].map(|n| iroh::SecretKey::from_bytes(&[n; 32]).public().to_string());
        super::appliquer_amis(&r, vec![epingle.clone(), appaire.clone(), jamais_vu.clone()]);
        let dit = async |membres: &[&String]| super::personne_reliee(&r, &s, &membres.iter().map(|m| format!(" {m} ")).collect::<Vec<_>>()).await;
        let nue = "personne d'autre n'est relié à toi";
        assert_eq!(dit(&[&epingle, &appaire, &jamais_vu, &pas_ami]).await, nue, "réglage éteint");
        s.set_appaires_seulement(true).await.unwrap();
        assert_eq!(dit(&[&appaire, &pas_ami]).await, nue, "le réglage n'écarte aucun ami du groupe");
        let reglage = format!("{nue} ; tu n'acceptes que tes amis appairés (Réglages), et");
        assert_eq!(dit(&[&epingle, &appaire, &pas_ami]).await, format!("{reglage} un membre ne l'est pas"));
        assert_eq!(dit(&[&epingle, &appaire, &jamais_vu]).await, format!("{reglage} 2 membres ne le sont pas"));
        for e in [b, c] {
            e.close().await;
        }
        // Le texte nu n'a pas d'autre issue vers l'utilisateur.
        let source = include_str!("net.rs");
        let production = &source[..source.find("\n#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(production.matches("PERSONNE_RELIEE").count(), 2, "sa définition et personne_reliee");
    }

    /// Allumé pendant la poignée de main d'un lien de groupe (des dizaines de secondes possibles) : un pair
    /// non appairé n'entre pas au maillage. La coupure ne voit que les liens inscrits, il aurait gardé le sien.
    #[tokio::test]
    async fn allume_pendant_la_poignee_de_main_un_pair_non_appaire_n_entre_pas_au_maillage() {
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let (s, _garde) = coffre_avec("admission", &b, &c).await;
        let ((vers_b, _chez_b), (vers_c, _chez_c)) = (relier(&a, &b).await, relier(&a, &c).await);
        let (r, mesh) = (super::Settings::default(), super::Mesh::default());
        super::appliquer_amis(&r, vec![idb.clone(), idc.clone()]);
        s.set_appaires_seulement(true).await.unwrap();
        for sortante in [false, true] {
            let admis = super::admettre_membre(&s, &r, &mesh, &idb, &vers_b, sortante, &ida).await;
            assert_eq!(admis, Err(super::HorsMaillage::PasAppaire), "sortante : {sortante}");
        }
        assert!(mesh.lock().unwrap().is_empty(), "un pair non appairé est entré au maillage");
        assert!(super::admettre_membre(&s, &r, &mesh, &idc, &vers_c, true, &ida).await.is_ok(), "appairé");
        s.set_appaires_seulement(false).await.unwrap();
        assert!(super::admettre_membre(&s, &r, &mesh, &idb, &vers_b, true, &ida).await.is_ok(), "réglage éteint");
        // L'amitié reste exigée.
        super::appliquer_amis(&r, vec![]);
        assert_eq!(super::admettre_membre(&s, &r, &mesh, &idc, &vers_c, true, &ida).await, Err(super::HorsMaillage::PasAmi));
        for e in [a, b, c] {
            e.close().await;
        }
        // Aucun chemin du maillage ne passe à côté : `admettre_ami` n'a qu'un appelant.
        let source = include_str!("net.rs");
        let production = &source[..source.find("\n#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(production.matches("admettre_ami(").count(), 2, "sa définition et admettre_membre");
        assert_eq!(production.matches("admettre_membre(").count(), 3, "sa définition, l'accueil et l'appel d'un membre");
    }

    /// Allumé pendant qu'une bannière attendait : l'accord donné ensuite n'ouvre pas de session, et chacun
    /// lit que c'est le réglage de celui qui refuse.
    #[tokio::test]
    async fn un_accord_donne_apres_avoir_allume_appaires_seulement_n_ouvre_pas_de_session() {
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (s, _garde) = coffre_avec("banniere", &b, &c).await;
        let ((chez_lui, chez_nous), (_chez_c, avec_c)) = (relier(&b, &a).await, relier(&c, &a).await);
        let signaux = Collecteur::default();
        assert!(!super::refuser_non_appaire(&signaux, &s, &chez_nous).await, "réglage éteint");
        s.set_appaires_seulement(true).await.unwrap();
        assert!(!super::refuser_non_appaire(&signaux, &s, &avec_c).await, "ami appairé");
        assert!(signaux.0.lock().unwrap().is_empty());
        assert!(super::refuser_non_appaire(&signaux, &s, &chez_nous).await, "session ouverte avec un pair non appairé");
        let texte = crate::tunnel::etat::expliquer("appaires-seulement").unwrap();
        let attendu = serde_json::json!({ "peer": b.id().to_string(), "motif": "appaires-seulement", "texte": texte });
        assert_eq!(*signaux.0.lock().unwrap(), [("ghost-tunnel-refus".to_string(), attendu)]);
        let fin = tokio::time::timeout(std::time::Duration::from_secs(10), chez_lui.closed()).await.expect("lien laissé ouvert");
        assert!(super::motif_de_refus(&fin).unwrap().contains("ce pair n'accepte que ses amis appairés"));
        for e in [a, b, c] {
            e.close().await;
        }
        // L'accueil d'une session le relit juste avant de l'ouvrir.
        let source = include_str!("net.rs");
        let accueil = &source[source.find("impl ProtocolHandler for Ghost {").unwrap()..];
        assert!(accueil.find("refuser_non_appaire(").unwrap() < accueil.find("run_conn(").unwrap());
    }

    #[tokio::test]
    async fn maillage_une_connexion_morte_est_toujours_remplacee() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (ida, idb) = (a.id().to_string(), b.id().to_string());
        let (x_chez_a, _x_chez_b) = relier(&a, &b).await;
        let (_y_chez_b, y_chez_a) = relier(&b, &a).await;
        // Côté A : la connexion en place est la PRÉFÉRÉE, la nouvelle la non préférée.
        let (en_place, en_place_sortante, nouvelle, nouvelle_sortante) =
            if ida < idb { (x_chez_a, true, y_chez_a, false) } else { (y_chez_a, false, x_chez_a, true) };
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &en_place, en_place_sortante, &ida).is_some());
        // Vivante et récente : doublon d'une numérotation croisée → refusée.
        assert!(super::mesh_admit(&mesh, &idb, &nouvelle, nouvelle_sortante, &ida).is_none());
        // Morte (le pair a redémarré, le réseau a changé) : c'est une reconnexion → acceptée,
        // sinon le pair resterait exclu jusqu'au délai d'inactivité de 3 min.
        en_place.close(0u32.into(), b"test");
        assert!(super::mesh_admit(&mesh, &idb, &nouvelle, nouvelle_sortante, &ida).is_some());
        a.close().await;
        b.close().await;
    }

    // ---- Gros fichiers : hachage fidèle, annulable, avec progression ----

    #[test]
    fn le_hachage_pipeline_donne_le_meme_resultat_que_sha2() {
        use sha2::{Digest, Sha256};
        let d = std::env::temp_dir().join("gl-hash-pipeline");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // 9 Mio + 7 octets : plusieurs blocs de 4 Mio ET un dernier bloc partiel.
        let data: Vec<u8> = (0..(9 * 1024 * 1024 + 7)).map(|i: usize| (i.wrapping_mul(31) ^ (i >> 7)) as u8).collect();
        let p = d.join("f.bin");
        std::fs::write(&p, &data).unwrap();
        let mut dernier = 0u64;
        let h = super::sha256_blocking(&p, None, None, |fait| {
            assert!(fait >= dernier, "la progression ne recule jamais");
            dernier = fait;
        })
        .unwrap();
        assert_eq!(h.as_slice(), Sha256::digest(&data).as_slice(), "même empreinte que sha2 d'un bloc");
        assert_eq!(dernier, data.len() as u64, "le dernier rapport couvre tout le fichier");
        // Les premiers octets seulement, et ils doivent y être.
        let debut = data.len() as u64 / 2 + 1;
        assert_eq!(super::sha256_blocking(&p, Some(debut), None, |_| {}).unwrap().as_slice(), Sha256::digest(&data[..debut as usize]).as_slice());
        let e = super::sha256_blocking(&p, Some(data.len() as u64 + 1), None, |_| {}).unwrap_err().to_string();
        assert!(e.starts_with("lecture du fichier impossible"), "{e}");
        // Fichier vide : empreinte de la chaîne vide, pas d'erreur.
        let vide = d.join("vide.bin");
        std::fs::write(&vide, b"").unwrap();
        assert_eq!(super::sha256_blocking(&vide, None, None, |_| {}).unwrap().as_slice(), Sha256::digest(b"").as_slice());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn le_hachage_annule_rend_annule_sans_bloquer() {
        let d = std::env::temp_dir().join("gl-hash-cancel");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("f.bin");
        std::fs::write(&p, vec![7u8; 20 * 1024 * 1024]).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let t = std::time::Instant::now();
        let e = super::sha256_blocking(&p, None, Some(&stop), |_| {}).unwrap_err().to_string();
        assert_eq!(e, "annulé");
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "l'annulation ne doit pas attendre la fin du fichier");
        // Fichier introuvable : une erreur, pas un blocage ni une panique du lecteur.
        let e = super::sha256_blocking(&d.join("absent"), None, None, |_| {}).unwrap_err().to_string();
        assert!(e.starts_with("lecture du fichier impossible : "), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Couche 7 : avec un coffre, le contrôle d'accès part FERMÉ (amis uniquement, aucun ami)
    /// jusqu'à son ouverture, quoi que dise access.json ; sans coffre, access.json comme avant.
    #[test]
    fn p7_acces_au_demarrage_ferme_tant_que_le_coffre_l_est() {
        let d = std::env::temp_dir().join(format!("gl-p7-acces-demarrage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let chemin = d.join("access.json");
        let r = super::Settings::default();
        r.friends.lock().unwrap().insert("ami".into());
        super::enregistrer_acces(&chemin, &r).unwrap();
        let au_demarrage = |coffre: bool, chemin: &std::path::Path| {
            let r = super::Settings::default();
            super::acces_au_demarrage(&r, coffre, chemin);
            (lire(&r), r.acces_provisoire.load(std::sync::atomic::Ordering::SeqCst))
        };
        assert_eq!(au_demarrage(true, &chemin), ((true, vec![]), true));
        assert_eq!(au_demarrage(false, &chemin), ((false, vec!["ami".to_string()]), false));
        assert_eq!(au_demarrage(false, &d.join("absent.json")), ((false, vec![]), false));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn securite_de_test(nom: &str) -> (crate::tunnel::etat::Securite, std::path::PathBuf) {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let d = std::env::temp_dir().join(format!("gl-p7-{nom}-{}", u64::from_le_bytes(n)));
        std::fs::create_dir_all(&d).unwrap();
        (crate::tunnel::etat::Securite::avec_params(d.clone(), crate::crypto::coffre::ParamsArgon::LEGER), d)
    }

    /// Aucun coffre : ni pair épinglé, ni réglage.
    fn sans_coffre() -> Arc<crate::tunnel::etat::Securite> {
        Arc::new(crate::tunnel::etat::Securite::avec_params(std::env::temp_dir().join("gl-sans-coffre-absent"), crate::crypto::coffre::ParamsArgon::LEGER))
    }

    fn phrase() -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(b"une phrase de passe".to_vec())
    }

    fn lire(r: &super::Settings) -> (bool, Vec<String>) {
        let mut amis: Vec<String> = r.friends.lock().unwrap().iter().cloned().collect();
        amis.sort();
        (r.only_friends.load(std::sync::atomic::Ordering::SeqCst), amis)
    }

    /// Création du coffre : l'accès en mémoire (venu d'access.json) entre dans le coffre et
    /// access.json disparaît. Relance : fermé, puis l'ouverture rend l'accès du coffre.
    #[tokio::test]
    async fn p7_access_json_entre_dans_le_coffre_puis_revient_a_l_ouverture() {
        let (s, d) = securite_de_test("migration");
        let chemin = d.join("access.json");
        let r = super::Settings::default();
        r.friends.lock().unwrap().extend(["b".to_string(), "a".to_string()]);
        super::enregistrer_acces(&chemin, &r).unwrap();
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::acces_vers_le_coffre(&r, &s, &chemin).await.unwrap();
        assert!(!chemin.exists(), "access.json en clair supprimé");
        assert_eq!(s.acces().await.unwrap(), Some((false, vec!["a".to_string(), "b".to_string()])));

        let s = crate::tunnel::etat::Securite::avec_params(d.clone(), crate::crypto::coffre::ParamsArgon::LEGER);
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        assert_eq!(lire(&r), (true, vec![]), "fermé tant que verrouillé");
        s.ouvrir(phrase(), [1; 32]).await.unwrap();
        super::acces_apres_ouverture(&r, &s, &chemin).await.unwrap();
        assert_eq!(lire(&r), (false, vec!["a".to_string(), "b".to_string()]));
        // Un access.json réapparu (course avec la création) est supprimé à l'ouverture suivante.
        super::enregistrer_acces(&chemin, &r).unwrap();
        super::acces_apres_ouverture(&r, &s, &chemin).await.unwrap();
        assert!(!chemin.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Coffre d'avant la couche 7 (aucun accès dedans) : access.json y migre à l'ouverture.
    #[tokio::test]
    async fn p7_un_coffre_sans_acces_reprend_access_json_a_l_ouverture() {
        let (s, d) = securite_de_test("ancien");
        let chemin = d.join("access.json");
        s.creer(phrase(), [1; 32]).await.unwrap();
        let ancien = super::Settings::default();
        ancien.only_friends.store(true, std::sync::atomic::Ordering::SeqCst);
        ancien.friends.lock().unwrap().insert("c".into());
        super::enregistrer_acces(&chemin, &ancien).unwrap();
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        super::acces_apres_ouverture(&r, &s, &chemin).await.unwrap();
        assert_eq!(lire(&r), (true, vec!["c".to_string()]));
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["c".to_string()])));
        assert!(!chemin.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Coffre recréé après une mise de côté (ou une restauration) : l'accès en mémoire n'est que
    /// le « fermé à tous » provisoire du démarrage. Un access.json resté sur le disque (coffre
    /// d'avant la couche 7 jamais rouvert) est alors la seule copie de la liste d'amis : c'est
    /// lui qui entre dans le coffre. Sans lui, le coffre neuf reste fermé à tous.
    #[tokio::test]
    async fn p7_un_coffre_recree_reprend_access_json_plutot_que_le_provisoire() {
        let (s, d) = securite_de_test("recree");
        let chemin = d.join("access.json");
        let ancien = super::Settings::default();
        ancien.friends.lock().unwrap().insert("z".into());
        super::enregistrer_acces(&chemin, &ancien).unwrap();
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::acces_vers_le_coffre(&r, &s, &chemin).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["z".to_string()])), "sa liste, mais pas son « ouvert à tous »");
        assert_eq!(lire(&r), (true, vec!["z".to_string()]), "appliqué");
        assert!(!r.acces_provisoire.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!chemin.exists());

        let (s, d2) = securite_de_test("recree-sans-fichier");
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::acces_vers_le_coffre(&r, &s, &chemin).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec![])), "fermé à tous");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&d2);
    }

    /// `a` compose `b` sur `alpn` ; `b` applique son filtre d'entrée juste après la poignée de main
    /// QUIC, comme ses gestionnaires. Rend ce que lit le composeur s'il est refusé (`None` : admis), et
    /// ce que l'interface de `b` apprend.
    async fn filtrer(a: &iroh::Endpoint, b: &iroh::Endpoint, alpn: &[u8], r: &super::Settings, securite: &super::Securite) -> (Option<String>, Vec<(String, serde_json::Value)>) {
        let chez_b = Collecteur::default();
        let accepter = async {
            let c = b.accept().await.unwrap().await.unwrap();
            let refuse = if alpn == super::GROUP_ALPN { r.refuser(&c, true).is_some() } else { super::refuser_session(&chez_b, r, securite, &c) };
            (refuse, c)
        };
        let (compose, (refuse, _c)) = tokio::join!(a.connect(b.addr(), alpn), accepter);
        let compose = compose.unwrap();
        let mut lu = None;
        if refuse {
            // Dans la raison de fermeture comme pendant l'échange de sécurité : la même explication.
            let raison = super::motif_de_refus(&compose.closed().await).expect("motif sans texte");
            let (chez_a, d) = securite_de_test("composeur");
            let e = chez_a.composer(&Muet, None, compose.clone(), alpn, *a.id().as_bytes(), true, None).await.map(|_| ()).expect_err("refusé");
            assert_eq!(super::expliquer_erreur(&e), raison);
            lu = Some(raison.to_string());
            let _ = std::fs::remove_dir_all(&d);
        }
        compose.close(0u32.into(), b"fin");
        let appris = chez_b.0.lock().unwrap().clone();
        (lu, appris)
    }

    /// Coffre fermé : la liste d'amis est dedans, on ne sait donc pas qui est ami. Le refus dit à tous
    /// ce qui bloque vraiment, pour une session comme pour un groupe ; avant, un ami mutuel lisait
    /// « ajoutez-vous MUTUELLEMENT en amis ». Coffre ouvert : l'ami passe, un inconnu lit qu'il faut
    /// être ami.
    #[tokio::test]
    async fn coffre_ferme_le_refus_dit_que_le_coffre_n_est_pas_ouvert() {
        let (s, d) = securite_de_test("refus-provisoire");
        let chemin = d.join("access.json");
        let alpns: [&[u8]; 2] = [super::ALPN, super::GROUP_ALPN];
        let (ami, inconnu, b) = (ep_local_alpns(&alpns).await, ep_local_alpns(&alpns).await, ep_local_alpns(&alpns).await);
        s.creer(phrase(), *b.id().as_bytes()).await.unwrap();
        s.enregistrer_acces(true, vec![ami.id().to_string()]).await.unwrap();

        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        for alpn in alpns {
            let (lu, appris) = filtrer(&ami, &b, alpn, &r, &s).await;
            let (lu, alpn) = (lu.expect("fermé à tous"), String::from_utf8_lossy(alpn));
            assert!(lu.contains("le pair n'a pas ouvert son coffre"), "{alpn} : {lu}");
            // Chez soi, une session refusée le dit une fois (la ligne du Journal sur le coffre verrouillé).
            let motifs: Vec<_> = appris.iter().map(|(n, v)| (n.as_str(), v["motif"].as_str())).collect();
            let attendu: &[(&str, Option<&str>)] = if alpn == "ghost-link/group/1" { &[] } else { &[("ghost-tunnel-refus", Some("verrouille"))] };
            assert_eq!(motifs, attendu, "{alpn}");
        }

        super::acces_apres_ouverture(&r, &s, &chemin).await.unwrap();
        for alpn in alpns {
            assert_eq!(filtrer(&ami, &b, alpn, &r, &s).await, (None, vec![]), "un ami passe, coffre ouvert");
            let (lu, appris) = filtrer(&inconnu, &b, alpn, &r, &s).await;
            let lu = lu.expect("un inconnu est refusé");
            assert!(lu.contains("n'accepte que les connexions de ses amis"), "{lu}");
            assert!(lu.contains("sans effet sur un groupe"), "un groupe n'admet que des amis, réglage ou pas : {lu}");
            assert_eq!(appris.len(), usize::from(alpn == super::ALPN), "{appris:?}");
        }
        for e in [ami, inconnu, b] {
            e.close().await;
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Seul un access.json ABSENT (première exécution) ouvre l'accès : illisible, il ferme.
    #[test]
    fn p7_un_access_json_illisible_ferme_l_acces() {
        let (_, d) = securite_de_test("acces-illisible");
        std::fs::create_dir_all(&d).unwrap();
        let chemin = d.join("access.json");
        assert_eq!(super::charger_acces(&chemin), (false, std::collections::HashSet::new()), "absent");
        for contenu in [&b"{\"only_friends\": fal"[..], b"\xff\xfe\x00", b""] {
            std::fs::write(&chemin, contenu).unwrap();
            assert_eq!(super::charger_acces(&chemin), (true, std::collections::HashSet::new()), "{contenu:?}");
        }
        std::fs::remove_file(&chemin).unwrap();
        std::fs::create_dir(&chemin).unwrap();
        assert!(super::charger_acces(&chemin).0, "erreur de lecture");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un access.json qu'un autre programme tient fermé n'est ni absent ni vide. Le coffre ne prend pas
    /// « aucun ami » à sa place et ne l'efface pas : l'erreur se dit, l'accès reste fermé, et la liste
    /// revient une fois le fichier libéré.
    #[cfg(windows)]
    #[tokio::test]
    async fn un_access_json_illisible_n_est_pas_une_liste_vide() {
        use crate::dossier_de_test::verrouiller;
        let (s, d) = securite_de_test("acces-tenu");
        let chemin = d.join("access.json");
        super::ecrire_acces(&chemin, &(true, vec!["ami".into()])).unwrap();
        let avant = std::fs::read(&chemin).unwrap();
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        let provisoire = |r: &super::Settings| r.acces_provisoire.load(std::sync::atomic::Ordering::SeqCst);
        s.creer(phrase(), [1; 32]).await.unwrap();

        // À la création du coffre, puis à son ouverture suivante.
        let tenu = verrouiller(&chemin);
        let creation = super::acces_vers_le_coffre(&r, &s, &chemin).await.unwrap_err();
        let ouverture = super::acces_apres_ouverture(&r, &s, &chemin).await.unwrap_err();
        assert_eq!(s.acces().await.unwrap(), None, "une liste vide a pris la place de la vraie");
        for e in [creation, ouverture] {
            assert!(e.contains("illisible") && e.contains(&*chemin.to_string_lossy()), "{e}");
        }
        assert_eq!((lire(&r), provisoire(&r)), ((true, vec![]), true), "fermé à tous en attendant");
        drop(tenu);
        assert_eq!(std::fs::read(&chemin).unwrap(), avant, "intact");
        super::acces_apres_ouverture(&r, &s, &chemin).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["ami".to_string()])));
        assert_eq!((lire(&r), provisoire(&r)), ((true, vec!["ami".to_string()]), false));
        assert!(!chemin.exists());

        // Coffre verrouillé à mettre de côté, ou restauration : rien ne commence.
        super::ecrire_acces(&chemin, &(false, vec!["ami".into()])).unwrap();
        let (r, s) = lancer(&d).await;
        let identite = d.join("identity.key");
        super::charger_identite(&identite, &d.join("absent"), &super::DPAPI);
        let fichiers = entrees_commencant_par(&d, "");
        let (avant, tenu) = (std::fs::read(&chemin).unwrap(), verrouiller(&chemin));
        let e = super::mettre_coffre_de_cote(&r, &s, &chemin).await.unwrap_err();
        assert!(e.contains("resté en place") && e.contains("illisible"), "{e}");
        let e = super::restaurer_dans(&r, &s, (&chemin, &identite), &materiel(), phrase(), false, &super::DPAPI).await.unwrap_err();
        assert!(e.contains("illisible"), "{e}");
        drop(tenu);
        assert_eq!((s.etat().await.as_str(), entrees_commencant_par(&d, "")), ("verrouille", fichiers), "rien n'a bougé");
        assert_eq!(std::fs::read(&chemin).unwrap(), avant);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L'interface repousse sa liste d'amis dès l'ouverture du coffre. Tant qu'access.json n'a pas pu être
    /// lu, elle n'en prend pas la place : il serait effacé sans l'avoir jamais été. Libéré, il est repris
    /// d'abord, « amis uniquement » compris, puis le réglage s'applique.
    #[cfg(windows)]
    #[tokio::test]
    async fn un_reglage_ne_remplace_pas_un_access_json_jamais_lu() {
        let (s, d) = securite_de_test("acces-jamais-lu");
        let chemin = d.join("access.json");
        super::ecrire_acces(&chemin, &(false, vec!["ami".into()])).unwrap();
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        s.creer(phrase(), [1; 32]).await.unwrap();
        let liste = || Some(vec!["ami".to_string(), "neuf".to_string()]);

        let tenu = crate::dossier_de_test::verrouiller(&chemin);
        assert!(super::acces_apres_ouverture(&r, &s, &chemin).await.is_err());
        let e = super::regler_acces(&r, &s, &chemin, None, liste()).await.unwrap_err();
        assert_eq!((s.acces().await.unwrap(), lire(&r)), (None, (true, vec![])), "réglé par-dessus un fichier jamais lu");
        assert!(e.contains("illisible") && e.contains(&*chemin.to_string_lossy()), "{e}");
        // Même refus s'il est sur un disque débranché : introuvable n'est pas « rien à reprendre ».
        let debranche = crate::dossier_de_test::lecteur_absent().join("ghost-link").join("access.json");
        assert!(super::regler_acces(&r, &s, &debranche, None, liste()).await.is_err());
        assert_eq!((s.acces().await.unwrap(), lire(&r)), (None, (true, vec![])), "réglé par-dessus un fichier qu'on ne voit pas");
        drop(tenu);
        super::regler_acces(&r, &s, &chemin, None, liste()).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), liste().map(|amis| (false, amis)));
        assert!(!chemin.exists() && !r.acces_provisoire.load(std::sync::atomic::Ordering::SeqCst));

        // Rien à reprendre : le réglage part du « fermé à tous » du démarrage, jamais d'un accès ouvert.
        let (s, d2) = securite_de_test("acces-rien-a-lire");
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::regler_acces(&r, &s, &chemin, None, liste()).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), liste().map(|amis| (true, amis)), "ouvert à tous sans que personne l'ait choisi");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&d2);
    }

    /// Un lien vers un access.json disparu (disque débranché) n'est pas une première exécution :
    /// l'accès reste fermé, et le lien n'est pas pris pour « rien à reprendre ».
    #[cfg(windows)]
    #[test]
    fn un_lien_rompu_vers_access_json_ferme_l_acces() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-acces-lien-rompu");
        let chemin = d.0.join("access.json");
        crate::dossier_de_test::lien_rompu(&chemin);
        assert_eq!(super::charger_acces(&chemin), (true, std::collections::HashSet::new()));
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        assert!(super::rester_ferme_sans_coffre(&r, &chemin).is_err());
        assert!(chemin.read_link().is_ok(), "le lien a été remplacé");
    }

    /// Disque débranché, partage pas encore remonté : la lecture dit « introuvable », comme au premier lancement.
    /// L'accès reste fermé, et aucune identité neuve ne prend la place de celle qu'on ne voit pas.
    #[cfg(windows)]
    #[test]
    fn un_disque_debranche_n_est_pas_un_premier_lancement() {
        let absent = crate::dossier_de_test::lecteur_absent().join("ghost-link");
        assert_eq!(super::charger_acces(&absent.join("access.json")), (true, std::collections::HashSet::new()), "ouvert à tous");
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-disque-debranche");
        let (ici, la_bas) = (d.0.join("identity.key"), absent.join("identity.key"));
        // L'avis dit laquelle des deux clés ne se lit pas : prise pour absente, une autre serait posée à sa place dès que le
        // disque revient.
        let temporaire = |chemin: &std::path::Path, ancien: &std::path::Path, dit: &str| {
            let i = super::charger_identite(chemin, ancien, &super::DPAPI);
            assert!(i.temporaire && i.avis.as_ref().is_some_and(|a| a.contains(dit)), "{chemin:?} : {:?}", i.avis);
        };
        temporaire(&ici, &la_bas, "n'a pas pu être déplacé");
        assert!(!ici.exists(), "écrite à la place de celle qu'on ne voit pas");
        // Une clé attend au vieil emplacement : elle y reste, celle du disque absent ne s'est pas laissé lire.
        std::fs::write(&ici, b"ancienne").unwrap();
        temporaire(&la_bas, &ici, "Impossible de lire");
        assert_eq!(std::fs::read(&ici).unwrap(), b"ancienne");
    }

    /// Un lancement de l'app sur le dossier `d` : coffre verrouillé ou absent, accès du démarrage.
    async fn lancer(d: &std::path::Path) -> (super::Settings, crate::tunnel::etat::Securite) {
        let s = crate::tunnel::etat::Securite::avec_params(d.to_path_buf(), crate::crypto::coffre::ParamsArgon::LEGER);
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, s.etat().await != "absent", &d.join("access.json"));
        (r, s)
    }

    /// Coffre mis de côté, puis app relancée SANS en recréer un : l'accès reste fermé à tous. Le
    /// coffre gardait le contrôle d'accès ; avant, le lancement suivant était ouvert à n'importe qui.
    #[tokio::test]
    async fn p7_un_coffre_mis_de_cote_laisse_l_acces_ferme() {
        let (s, d) = securite_de_test("mis-de-cote");
        let chemin = d.join("access.json");
        s.creer(phrase(), [1; 32]).await.unwrap();
        s.enregistrer_acces(false, vec!["ami".into()]).await.unwrap();
        let (r, s) = lancer(&d).await;

        // Impossible d'écrire « fermé à tous » : le coffre reste en place.
        let bloque = d.join("bloque");
        std::fs::write(&bloque, b"x").unwrap();
        let e = super::mettre_coffre_de_cote(&r, &s, &bloque.join("access.json")).await.unwrap_err();
        assert!(e.contains("resté en place"), "{e}");
        assert_eq!(s.etat().await, "verrouille");

        let copie = super::mettre_coffre_de_cote(&r, &s, &chemin).await.unwrap();
        assert!(std::path::Path::new(&copie).exists());
        let (r, s) = lancer(&d).await;
        assert_eq!((s.etat().await.as_str(), lire(&r)), ("absent", (true, vec![])), "toujours fermé à tous");

        // Un access.json d'avant le coffre n'avait pas pu être supprimé : sa liste d'amis est gardée,
        // son « ouvert à tous » ne revient pas.
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::ecrire_acces(&chemin, &(false, vec!["ancien".into()])).unwrap();
        let (r, s) = lancer(&d).await;
        super::mettre_coffre_de_cote(&r, &s, &chemin).await.unwrap();
        let (r, s) = lancer(&d).await;
        assert_eq!(lire(&r), (true, vec!["ancien".to_string()]));

        // Coffre ouvert ou absent : rien à mettre de côté, et access.json n'est pas touché.
        super::regler_acces(&r, &s, &chemin, Some(false), Some(vec!["ami".into()])).await.unwrap();
        assert!(super::mettre_coffre_de_cote(&r, &s, &chemin).await.is_err());
        assert_eq!(super::charger_acces(&chemin), (false, std::collections::HashSet::from(["ami".to_string()])));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn materiel() -> crate::crypto::secours::Materiel {
        use crate::crypto::Secret;
        crate::crypto::secours::Materiel { graine_identite: Secret::<32>::aleatoire(), cle_iroh: Secret::<32>::aleatoire() }
    }

    /// PC `d` avec un coffre restaurable : identité `m`, accès `acces` dans le coffre et donc dans
    /// le carnet de secours.
    async fn pc_avec_coffre(d: &std::path::Path, m: &crate::crypto::secours::Materiel, acces: (bool, &str)) {
        let (_, s) = lancer(d).await;
        let id = *iroh::SecretKey::from_bytes(m.cle_iroh.octets()).public().as_bytes();
        s.creer_depuis_graine(phrase(), &m.graine_identite, id, false, None).await.unwrap();
        s.enregistrer_acces(acces.0, vec![acces.1.into()]).await.unwrap();
    }

    /// Ce que l'utilisateur a réglé après une restauration, relu comme au lancement suivant.
    async fn restaure(d: &std::path::Path, r: &super::Settings, s: &crate::tunnel::etat::Securite, m: &crate::crypto::secours::Materiel, reprendre: bool) -> (bool, Vec<String>) {
        let (acces, identite) = (d.join("access.json"), d.join("identity.key"));
        super::restaurer_dans(r, s, (&acces, &identite), m, phrase(), reprendre, &super::DPAPI).await.unwrap();
        assert!(!acces.exists(), "access.json en clair supprimé");
        assert_eq!(super::charger_identite(&identite, &d.join("absent"), &super::DPAPI).cle.to_bytes(), *m.cle_iroh.octets());
        let (r, s) = lancer(d).await;
        assert_eq!(lire(&r), (true, vec![]), "fermé jusqu'à l'ouverture");
        s.ouvrir(phrase(), *iroh::SecretKey::from_bytes(m.cle_iroh.octets()).public().as_bytes()).await.unwrap();
        super::acces_apres_ouverture(&r, &s, &acces).await.unwrap();
        assert_eq!(s.acces().await.unwrap().unwrap(), lire(&r));
        lire(&r)
    }

    /// Restauration : l'accès repris du carnet de secours n'est jamais écrasé par le « fermé à tous »
    /// provisoire du démarrage, et « amis uniquement » reste actif s'il l'était sur ce PC OU dans la
    /// sauvegarde. Sans accès repris, c'est celui de ce PC qui entre dans le coffre. (En trois tests, joués ensemble :
    /// chaque restauration refait une identité, des secondes de calcul.)
    #[tokio::test]
    async fn p7_acces_apres_restauration() {
        let ami = |seul| (seul, vec!["ami".to_string()]);
        let m = materiel();

        // Phrase perdue, coffre verrouillé : l'accès en mémoire n'est que le provisoire.
        let d = dossier_identite("rest-a");
        pc_avec_coffre(&d, &m, (false, "ami")).await;
        let (r, s) = lancer(&d).await;
        assert_eq!(restaure(&d, &r, &s, &m, true).await, ami(false));

        // Autre PC, sans coffre, avec « amis uniquement » : le réglage reste actif, la liste d'amis
        // est celle de la sauvegarde. Carnet copié à la main depuis l'ancien PC.
        let d3 = dossier_identite("rest-b");
        for f in std::fs::read_dir(&d).unwrap().flatten().filter(|f| f.file_name().to_string_lossy().starts_with("carnet-secours-") && f.path().extension().is_some_and(|e| e == "bin")) {
            std::fs::copy(f.path(), d3.join(f.file_name())).unwrap();
        }
        let (r, s) = lancer(&d3).await;
        super::regler_acces(&r, &s, &d3.join("access.json"), Some(true), Some(vec!["local".into()])).await.unwrap();
        assert_eq!(restaure(&d3, &r, &s, &m, true).await, ami(true));
        for d in [d, d3] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[tokio::test]
    async fn p7_amis_uniquement_apres_restauration() {
        let (m, d) = (materiel(), dossier_identite("rest-a2"));
        pc_avec_coffre(&d, &m, (true, "ami")).await;
        let (r, s) = lancer(&d).await;
        assert_eq!(restaure(&d, &r, &s, &m, true).await, (true, vec!["ami".to_string()]));
        // Phrase perdue, sans reprendre le carnet : rien ne dit qui étaient les amis, fermé à tous.
        let (r, s) = lancer(&d).await;
        assert_eq!(restaure(&d, &r, &s, &m, false).await, (true, vec![]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Rien de repris : l'accès de ce PC entre dans le coffre, comme à une création.
    #[tokio::test]
    async fn p7_acces_de_ce_pc_apres_restauration() {
        let (m, d) = (materiel(), dossier_identite("rest-d"));
        let (r, s) = lancer(&d).await;
        super::regler_acces(&r, &s, &d.join("access.json"), None, Some(vec!["local".into()])).await.unwrap();
        assert_eq!(restaure(&d, &r, &s, &m, true).await, (false, vec!["local".to_string()]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Une restauration interrompue (DPAPI en panne au moment de réécrire l'identité) ne perd rien
    /// et n'ouvre rien : ancienne identité intacte, accès fermé à tous, et on peut la relancer.
    #[tokio::test]
    async fn p7_une_restauration_interrompue_se_relance() {
        let m = materiel();
        let d = dossier_identite("rest-panne");
        let (acces, identite) = (d.join("access.json"), d.join("identity.key"));
        let avant = super::charger_identite(&identite, &d.join("absent"), &super::DPAPI).cle.to_bytes();
        let octets = std::fs::read(&identite).unwrap();
        pc_avec_coffre(&d, &m, (false, "ami")).await;

        let (r, s) = lancer(&d).await;
        let e = super::restaurer_dans(&r, &s, (&acces, &identite), &m, phrase(), true, &DPAPI_EN_PANNE).await.unwrap_err();
        assert!(e.contains("identité non restaurée"), "{e}");
        assert_eq!(std::fs::read(&identite).unwrap(), octets, "identity.key intact");
        assert_eq!(entrees_commencant_par(&d, "identity.key"), ["identity.key"], "ni clé en clair, ni copie");
        let (r, s) = lancer(&d).await;
        assert_eq!((s.etat().await.as_str(), lire(&r)), ("absent", (true, vec![])), "fermé à tous en attendant");
        assert_ne!(avant, *m.cle_iroh.octets());

        // Relancée (DPAPI revenu) : amis repris. « Amis uniquement » est resté actif, faute de savoir
        // que le réglage du moment n'était pas un choix : côté fermé, et visible dans les Réglages.
        assert_eq!(restaure(&d, &r, &s, &m, true).await, (true, vec!["ami".to_string()]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un coffre restauré sur un PC sans puce a un facteur de moins, mais l'application redémarre aussitôt : c'est
    /// à la première ouverture de le dire, une seule fois. Une restauration interrompue ne laisse rien à dire.
    #[tokio::test]
    async fn p7_un_coffre_restaure_se_signale_a_sa_premiere_ouverture_seulement() {
        let (m, d) = (materiel(), dossier_identite("rest-temoin"));
        let (acces, identite) = (d.join("access.json"), d.join("identity.key"));
        let (r, s) = lancer(&d).await;
        super::restaurer_dans(&r, &s, (&acces, &identite), &m, phrase(), false, &DPAPI_EN_PANNE).await.unwrap_err();
        assert!(!super::retirer_temoin(&identite), "rien n'a été restauré");
        super::restaurer_dans(&r, &s, (&acces, &identite), &m, phrase(), false, &super::DPAPI).await.unwrap();
        assert_eq!(s.protection().await.map(|p| p.starts_with("sans-tpm:")), Some(true), "le banc n'a pas de puce");
        assert!(super::retirer_temoin(&identite), "la première ouverture ne sait pas que le coffre vient d'être restauré");
        assert!(!super::retirer_temoin(&identite), "redit à chaque ouverture");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un fichier sensible supprimé est d'abord écrasé : un lien physique vers le même fichier ne
    /// montre plus que des zéros.
    #[test]
    fn p7_access_json_est_ecrase_avant_sa_suppression() {
        let d = dossier_identite("ecrase");
        let (chemin, autre_nom) = (d.join("access.json"), d.join("autre-nom"));
        let r = super::Settings::default();
        r.friends.lock().unwrap().insert("CODE-AMI-SENSIBLE".into());
        super::enregistrer_acces(&chemin, &r).unwrap();
        let taille = std::fs::metadata(&chemin).unwrap().len() as usize;
        if std::fs::hard_link(&chemin, &autre_nom).is_err() {
            eprintln!("liens physiques indisponibles sur ce volume : test non concluant");
        } else {
            super::supprimer_access_json(&chemin).unwrap();
            assert_eq!(std::fs::read(&autre_nom).unwrap(), vec![0u8; taille]);
        }
        assert!(!chemin.exists());
        super::supprimer_access_json(&chemin).unwrap(); // déjà parti : pas une erreur
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Régler l'accès : sans coffre → access.json ; coffre ouvert → le coffre (et pas de
    /// access.json) ; coffre verrouillé → refusé, RIEN ne change (fermé jusqu'à l'ouverture).
    #[tokio::test]
    async fn p7_regler_l_acces_selon_l_etat_du_coffre() {
        let (s, d) = securite_de_test("regler");
        let chemin = d.join("access.json");
        let r = super::Settings::default();
        super::regler_acces(&r, &s, &chemin, None, Some(vec!["x".into()])).await.unwrap();
        assert_eq!(super::charger_acces(&chemin), (false, std::collections::HashSet::from(["x".to_string()])));
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::acces_vers_le_coffre(&r, &s, &chemin).await.unwrap();
        super::regler_acces(&r, &s, &chemin, Some(true), None).await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((true, vec!["x".to_string()])));
        assert!(!chemin.exists(), "jamais de access.json quand le coffre est ouvert");

        let s = crate::tunnel::etat::Securite::avec_params(d.clone(), crate::crypto::coffre::ParamsArgon::LEGER);
        let r = super::Settings::default();
        super::acces_au_demarrage(&r, true, &chemin);
        let e = super::regler_acces(&r, &s, &chemin, Some(false), Some(vec!["y".into()])).await.unwrap_err();
        assert!(e.contains("verrouillé"), "{e}");
        assert_eq!(lire(&r), (true, vec![]), "rien n'a bougé");
        assert!(!chemin.exists());

        // Un coffre d'une version plus récente ne s'ouvre pas ici : le conseil est la mise à jour.
        crate::crypto::coffre::poser_version(&d.join("coffre.bin"), 3);
        let s = crate::tunnel::etat::Securite::avec_params(d.clone(), crate::crypto::coffre::ParamsArgon::LEGER);
        let e = super::regler_acces(&r, &s, &chemin, Some(false), None).await.unwrap_err();
        assert!(e.contains("mets ghost link à jour") && !e.contains("verrouillé"), "{e}");
        assert_eq!(lire(&r), (true, vec![]), "rien n'a bougé");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un échec d'enregistrement NOMME le réglage touché, sans coffre comme coffre ouvert. Un
    /// « réglage appliqué mais non enregistré » ne dit pas lequel : c'est ce qu'on lisait quand
    /// `regler_acces` n'avait qu'un libellé pour les deux (vu par l'e2e c9-acces).
    #[tokio::test]
    async fn p7_un_echec_d_enregistrement_nomme_le_reglage() {
        let (s, d) = securite_de_test("nomme");
        let r = super::Settings::default();
        let seul = "« amis uniquement » appliqué mais non enregistré : ";
        let liste = "liste d'amis appliquée mais non enregistrée : ";
        // Sans coffre : access.json est un dossier non vide, son remplacement échoue.
        let chemin = d.join("access.json");
        std::fs::create_dir_all(chemin.join("occupe")).unwrap();
        let e = super::regler_acces(&r, &s, &chemin, Some(true), None).await.unwrap_err();
        assert!(e.starts_with(seul), "{e}");
        let e = super::regler_acces(&r, &s, &chemin, None, Some(vec!["x".into()])).await.unwrap_err();
        assert!(e.starts_with(liste), "{e}");
        // Coffre ouvert : le fichier du coffre devient un dossier non vide.
        std::fs::remove_dir_all(&chemin).unwrap();
        s.creer(phrase(), [1; 32]).await.unwrap();
        let coffre = d.join("coffre.bin");
        std::fs::rename(&coffre, d.join("coffre.vrai")).unwrap();
        std::fs::create_dir_all(coffre.join("occupe")).unwrap();
        let e = super::regler_acces(&r, &s, &chemin, Some(false), None).await.unwrap_err();
        assert!(e.starts_with(seul), "{e}");
        let e = super::regler_acces(&r, &s, &chemin, None, Some(vec!["y".into()])).await.unwrap_err();
        assert!(e.starts_with(liste), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// access.json s'écrit comme les autres fichiers de l'app : un lien posé d'avance à la place du
    /// fichier temporaire est retiré, jamais suivi (son autre nom serait écrasé).
    #[test]
    fn l_ecriture_d_access_json_ne_suit_pas_un_lien_prepose() {
        let d = dossier_identite("acces-lien");
        let (chemin, ailleurs) = (d.join("access.json"), d.join("ailleurs.txt"));
        std::fs::write(&ailleurs, b"a garder").unwrap();
        if std::fs::hard_link(&ailleurs, d.join("access.json.tmp")).is_err() {
            eprintln!("liens physiques indisponibles sur ce volume : test non concluant");
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        super::enregistrer_acces(&chemin, &super::Settings::default()).unwrap();
        assert_eq!(std::fs::read(&ailleurs).unwrap(), b"a garder", "écrit à travers le lien");
        assert_eq!(entrees_commencant_par(&d, "access"), ["access.json"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Deux réglages à la suite, écrits par deux fils : le fichier garde le dernier. Son contenu se lit
    /// au moment d'écrire ; pris avant l'attente du verrou, un ami retiré entre-temps y revenait.
    #[test]
    fn access_json_porte_l_etat_du_moment_de_l_ecriture() {
        let d = dossier_identite("acces-ordre");
        let chemin = d.join("access.json");
        let r = super::Settings::default();
        super::appliquer_amis(&r, vec!["ami".into(), "retire".into()]);
        let en_cours = super::ECRITURE_ACCES.lock().unwrap_or_else(|e| e.into_inner());
        let premier = {
            let (r, chemin) = (r.clone(), chemin.clone());
            std::thread::spawn(move || super::enregistrer_acces(&chemin, &r))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        super::appliquer_amis(&r, vec!["ami".into()]);
        drop(en_cours);
        premier.join().unwrap().unwrap();
        assert_eq!(super::charger_acces(&chemin).1, std::collections::HashSet::from(["ami".to_string()]), "l'ami retiré est revenu");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le même, coffre ouvert : un réglage qui attend le verrou du coffre y enregistre l'accès du moment
    /// où il écrit. Lu avant l'attente, un ami retiré entre-temps y revenait.
    #[tokio::test]
    async fn le_coffre_garde_l_acces_du_moment_de_l_ecriture() {
        /// Fait avancer `f` jusqu'à sa prochaine attente ; elle ne doit pas être finie.
        async fn avancer(f: &mut (impl std::future::Future + Unpin)) {
            let fini = std::future::poll_fn(|cx| std::task::Poll::Ready(std::pin::Pin::new(&mut *f).poll(cx).is_ready())).await;
            assert!(!fini, "n'a pas attendu le verrou du coffre");
        }
        let (s, d) = securite_de_test("coffre-ordre");
        let chemin = d.join("access.json");
        let r = super::Settings::default();
        s.creer(phrase(), [1; 32]).await.unwrap();
        super::acces_vers_le_coffre(&r, &s, &chemin).await.unwrap();

        let tenu = s.tenir().await;
        let mut premier = Box::pin(super::regler_acces(&r, &s, &chemin, None, Some(vec!["ami".into(), "retire".into()])));
        avancer(&mut premier).await; // attend de lire l'état du coffre
        let mut en_cours = Box::pin(s.tenir());
        avancer(&mut en_cours).await; // une autre écriture prend rang derrière lui
        drop(tenu);
        avancer(&mut premier).await; // réglé en mémoire, attend d'écrire
        assert_eq!(lire(&r).1, ["ami", "retire"]);
        let en_cours = en_cours.await;
        super::appliquer_amis(&r, vec!["ami".into()]);
        drop(en_cours);
        premier.await.unwrap();
        assert_eq!(s.acces().await.unwrap(), Some((false, vec!["ami".to_string()])), "l'ami retiré est revenu");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// « Amis uniquement » est le réglage de sécurité que les routeurs appliquent AVANT la WebView :
    /// un échec d'écriture doit se savoir (avant : avalé, et le choix disparaissait au redémarrage).
    #[test]
    fn un_echec_d_ecriture_du_controle_d_acces_est_signale() {
        let d = std::env::temp_dir().join("gl-acces-ecriture");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        use super::{charger_acces, enregistrer_acces, Settings};
        use std::collections::HashSet;
        use std::sync::atomic::Ordering;
        let reglages = Settings::default();
        reglages.only_friends.store(true, Ordering::SeqCst);
        reglages.friends.lock().unwrap().insert("ami-1".into());
        // Réussite : relu à l'identique, et aucun fichier temporaire laissé derrière.
        let chemin = d.join("ghost-link").join("access.json");
        enregistrer_acces(&chemin, &reglages).unwrap();
        let (seul, amis) = charger_acces(&chemin);
        assert!(seul);
        assert_eq!(amis, HashSet::from(["ami-1".to_string()]));
        let restes: Vec<_> = std::fs::read_dir(chemin.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(restes, ["access.json"], "fichiers laissés : {restes:?}");
        // Échec : le dossier parent est un FICHIER, rien ne peut s'écrire.
        std::fs::write(d.join("bloque"), b"x").unwrap();
        let impossible = d.join("bloque").join("access.json");
        assert!(enregistrer_acces(&impossible, &reglages).is_err(), "échec d'écriture avalé");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Couche 9 : la marque « venu d'Internet » est posée dès la création du fichier de
    /// réception, donc avant le premier octet reçu : un fichier ouvert en cours de transfert
    /// est déjà marqué.
    #[cfg(windows)]
    #[tokio::test]
    async fn c9_un_fichier_en_reception_est_marque_des_sa_creation() {
        let d = std::env::temp_dir().join("gl-c9-recv");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (dest, f, marque) = super::create_recv_file(&d, "facture.docm", 4096).await.unwrap();
        assert!(std::fs::remove_file(&dest).is_err(), "supprimé à la main pendant sa réception, il céderait son nom à une autre");
        drop(f);
        assert!(marque, "marque absente alors que le disque est en NTFS");
        let mut flux = dest.as_os_str().to_owned();
        flux.push(":Zone.Identifier");
        assert!(std::fs::read_to_string(&flux).unwrap().contains("ZoneId=3"));
        assert_eq!(std::fs::metadata(&dest).unwrap().len(), 4096, "la pré-allocation a toujours lieu");
        assert_eq!(dest, d.join("facture.docm.incomplet"), "il porte déjà le nom d'un fichier entier");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Téléchargements, supprimé entre-temps, est recréé pour le fichier accepté. Un dossier choisi, non : la clé USB qu'il désigne a
    /// pu être remplacée par une autre.
    #[cfg(windows)]
    #[test]
    fn seul_telechargements_est_recree_pour_un_fichier_accepte() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-supprime");
        let Some(profil) = crate::dossier_de_test::dans_le_profil(module_path!(), "seul_telechargements_est_recree_pour_un_fichier_accepte", &d.0) else { return };
        let ouvrir = |choisi: Option<std::path::PathBuf>| {
            let settings = super::Settings::default();
            super::poser_dossier_en_memoire(&settings, choisi);
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(super::ouvrir_reception(&Default::default(), 7, &settings, "x", 3)).map(|(_, dest, _)| dest)
        };
        let cle = profil.join("cle").join("recus");
        assert!(ouvrir(Some(cle.clone())).is_err() && !cle.exists(), "un dossier choisi a été recréé");
        let defaut = crate::profil::telechargements().expect("Téléchargements");
        if defaut.starts_with(&profil) {
            assert_eq!(ouvrir(None).expect("réception acceptée, puis perdue"), defaut.join("x.incomplet"));
        } // ailleurs : l'utilisateur de ce PC l'a déplacé, et rien ne doit y être écrit
    }

    /// Le fichier préalloué d'une réception ne doit pas réserver (donc remplir de zéros) toute sa
    /// taille : c'est ce remplissage qui figeait les flux d'un transfert de 200 Go sur disque lent.
    #[cfg(windows)]
    #[tokio::test]
    async fn la_reception_preallouee_est_creuse() {
        use fs2::FileExt;
        use tokio::io::{AsyncSeekExt, AsyncWriteExt};
        let d = std::env::temp_dir().join("gl-sparse-recv");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let temoin = tokio::fs::File::create(d.join("temoin")).await.unwrap();
        let possible = super::marquer_creux(&temoin);
        let taille: u64 = 512 * 1024 * 1024;
        let (_dest, mut f, _) = super::create_recv_file(&d, "gros.bin", taille).await.unwrap();
        // Comme un flux de données qui démarre loin dans le fichier.
        f.seek(std::io::SeekFrom::Start(taille - 4096)).await.unwrap();
        f.write_all(&[1u8; 4096]).await.unwrap();
        f.flush().await.unwrap();
        let std_f = f.into_std().await;
        assert_eq!(std_f.metadata().unwrap().len(), taille, "la taille logique est bien celle de l'offre");
        let alloue = std_f.allocated_size().unwrap();
        // Hors NTFS/ReFS (clé FAT/exFAT), le marquage échoue : on ne peut rien affirmer.
        if possible {
            assert!(alloue < taille / 2, "fichier creux attendu, {alloue} octets alloués sur {taille}");
        } else {
            eprintln!("volume sans fichiers creux : test non concluant ({alloue} octets alloués)");
        }
        drop((std_f, temoin));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn une_taille_refusee_par_le_disque_ne_laisse_rien() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-taille-refusee");
        assert!(super::create_recv_file(&d.0, "x", u64::MAX).await.is_err());
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0, "un fichier vide est resté");
    }

    // ---- Réception : jamais d'écrasement d'un fichier existant ----

    #[tokio::test]
    async fn la_reception_n_ecrase_jamais_un_fichier_existant() {
        let d = std::env::temp_dir().join("gl-create-unique");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("photo.jpg"), b"ORIGINAL").unwrap();
        let (p1, f1) = super::create_unique(&d, "photo.jpg").await.unwrap();
        let (p2, f2) = super::create_unique(&d, "photo.jpg").await.unwrap();
        drop((f1, f2));
        assert_eq!(p1.file_name().unwrap(), "photo (1).jpg");
        assert_eq!(p2.file_name().unwrap(), "photo (2).jpg");
        // L'ancien File::create TRONQUAIT : le fichier de l'utilisateur doit être intact.
        assert_eq!(std::fs::read(d.join("photo.jpg")).unwrap(), b"ORIGINAL");
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- sanitize : le nom vient du PAIR, c'est une entrée hostile ----

    #[test]
    fn sanitize_coupe_la_traversee_de_repertoire() {
        // Non-régression du comportement historique : ces cas étaient déjà couverts.
        assert_eq!(super::sanitize("../../evil"), "evil");
        assert_eq!(super::sanitize(r"..\..\evil"), "evil");
        assert_eq!(super::sanitize("/etc/passwd"), "passwd");
        assert_eq!(super::sanitize(r"C:\Windows\System32\evil.dll"), "evil.dll");
        // Flux de données alternatif NTFS.
        assert_eq!(super::sanitize("rapport.txt:cache.exe"), "rapport.txtcache.exe");
        // Rien d'exploitable ne doit jamais donner un nom vide.
        assert_eq!(super::sanitize(".."), "fichier");
        assert_eq!(super::sanitize("   "), "fichier");
    }

    #[test]
    fn sanitize_retire_le_maquillage_d_extension_bidi() {
        // U+202E inverse le rendu : « facturexe.doc » à l'écran, .exe sur le disque.
        let piege = "facture\u{202E}cod.exe";
        let out = super::sanitize(piege);
        assert!(!out.contains('\u{202E}'), "le RLO doit être retiré : {out:?}");
        assert_eq!(out, "facturecod.exe");
        // Invisibles : deux noms visuellement identiques ne doivent pas être possibles.
        assert_eq!(super::sanitize("fac\u{200B}ture.pdf"), "facture.pdf");
        assert_eq!(super::sanitize("\u{FEFF}note.txt"), "note.txt");
    }

    #[test]
    fn sanitize_neutralise_les_peripheriques_dos() {
        // Aucun de ces noms ne contient de caractère interdit : seul un test dédié
        // les attrape. Écrire dessus peut bloquer la tâche de réception ou émettre
        // les octets du pair sur un port série réellement présent.
        assert_eq!(super::sanitize("CON"), "_CON");
        assert_eq!(super::sanitize("nul"), "_nul");
        assert_eq!(super::sanitize("COM3.jpg"), "_COM3.jpg");
        assert_eq!(super::sanitize("LPT1.txt"), "_LPT1.txt");
        // Un nom normal qui COMMENCE par ces lettres ne doit pas être touché.
        assert_eq!(super::sanitize("console.log"), "console.log");
        assert_eq!(super::sanitize("nullable.rs"), "nullable.rs");
    }

    /// Audit 2026-11 : Windows réserve aussi les chiffres en exposant et le numéro 0.
    #[test]
    fn po_e1_sanitize_neutralise_tous_les_noms_reserves() {
        let reserves = ["COM0", "LPT0", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³", "com¹.txt", "Lpt0 .jpg"];
        let passes: Vec<_> = reserves.into_iter().filter(|n| super::sanitize(n) != format!("_{n}")).collect();
        assert!(passes.is_empty(), "noms réservés laissés tels quels : {passes:?}");
        for n in ["COM10", "COM⁴", "COM¹a.txt", "surface 12 m².pdf"] {
            assert_eq!(super::sanitize(n), n, "nom ordinaire modifié");
        }
    }

    /// Audit 2026-11 : la liste des caractères de format était incomplète. Catégorie Cf d'Unicode en
    /// entier (170 caractères, `unicodedata` 15.0), et les séparateurs de ligne et de paragraphe.
    #[test]
    fn po_e2_sanitize_retire_toute_la_categorie_cf() {
        let cf = [
            0x00AD..=0x00AD, 0x0600..=0x0605, 0x061C..=0x061C, 0x06DD..=0x06DD, 0x070F..=0x070F, 0x0890..=0x0891,
            0x08E2..=0x08E2, 0x180E..=0x180E, 0x200B..=0x200F, 0x202A..=0x202E, 0x2060..=0x2064, 0x2066..=0x206F,
            0xFEFF..=0xFEFF, 0xFFF9..=0xFFFB, 0x110BD..=0x110BD, 0x110CD..=0x110CD, 0x13430..=0x1343F,
            0x1BCA0..=0x1BCA3, 0x1D173..=0x1D17A, 0xE0001..=0xE0001, 0xE0020..=0xE007F,
        ];
        let cf: Vec<char> = cf.into_iter().flatten().map(|c: u32| char::from_u32(c).unwrap()).collect();
        assert_eq!(cf.len(), 170);
        let reste: Vec<_> = cf.into_iter().chain(['\u{2028}', '\u{2029}']).filter(|c| super::sanitize(&format!("a{c}b.txt")) != "ab.txt").collect();
        assert!(reste.is_empty(), "{} caractères de format laissés : {reste:?}", reste.len());
        // Leurs voisins visibles restent.
        for n in ["؛ ۞ ࣣ.txt", "tiret—cadratin ‖ 5 €.txt", "𝄞 𓀀.txt"] {
            assert_eq!(super::sanitize(n), n);
        }
    }

    #[test]
    fn sanitize_borne_la_longueur_sans_couper_un_caractere() {
        // Le pair annonce le nom sur 2 octets : jusqu'à 65 535.
        let long = "é".repeat(40_000) + ".txt";
        let out = super::sanitize(&long);
        assert!(out.len() <= 200, "longueur non bornée : {}", out.len());
        // Doit rester de l'UTF-8 valide (troncature sur frontière de caractère) :
        // le simple fait que `out` soit un String le prouve, mais on vérifie le contenu.
        assert!(out.chars().all(|c| c == 'é'), "troncature au milieu d'un caractère");
        assert!(!out.is_empty());
    }

    #[test]
    fn sanitize_preserve_les_noms_legitimes() {
        // Accents, emoji, CJK, espaces internes : aucun n'est en catégorie Cf.
        assert_eq!(super::sanitize("Rapport été 2026.pdf"), "Rapport été 2026.pdf");
        assert_eq!(super::sanitize("photo 🎉.png"), "photo 🎉.png");
        assert_eq!(super::sanitize("報告書.docx"), "報告書.docx");
    }

    // ---- Identité : jamais de perte ni de changement silencieux ----
    // Fichiers et DPAPI réels (un dossier temporaire par test) : ce qui compte, c'est CE QU'IL
    // RESTE SUR LE DISQUE après un chargement raté.

    fn dossier_identite(nom: &str) -> std::path::PathBuf {
        // Le numéro du processus : deux lancements des tests en même temps (un banc de mutation et
        // la suite, par exemple) ne se marchent pas dessus.
        let d = std::env::temp_dir().join(format!("gl-identite-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Noms (triés) des entrées de `d` qui commencent par `prefixe`.
    fn entrees_commencant_par(d: &std::path::Path, prefixe: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(prefixe))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn identite_la_premiere_cle_est_creee_puis_retrouvee_sans_avis() {
        let d = dossier_identite("premiere");
        let chemin = d.join("identity.key");
        let absent = d.join("ancien-emplacement-absent");
        let a = super::charger_identite(&chemin, &absent, &super::DPAPI);
        assert!(a.avis.is_none(), "un premier lancement n'a rien à signaler : {:?}", a.avis);
        let b = super::charger_identite(&chemin, &absent, &super::DPAPI);
        assert_eq!(a.cle.to_bytes(), b.cle.to_bytes(), "même identité au lancement suivant");
        assert!(b.avis.is_none());
        // Rien d'autre que le fichier d'identité : ni temporaire oublié, ni copie.
        assert_eq!(entrees_commencant_par(&d, ""), vec!["identity.key".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Restauration (couche 7) : la clé restaurée remplace le fichier, l'ancien est MIS DE CÔTÉ
    /// octet pour octet (jamais effacé), et la clé relue au lancement suivant est la restaurée.
    #[test]
    fn p7_restaurer_l_identite_met_l_ancienne_de_cote() {
        let d = dossier_identite("restauration");
        let chemin = d.join("identity.key");
        let absent = d.join("absent");
        let ancienne = super::charger_identite(&chemin, &absent, &super::DPAPI);
        assert!(!ancienne.temporaire);
        let octets_avant = std::fs::read(&chemin).unwrap();
        let copie = super::remplacer_identite(&chemin, &[42u8; 32], &super::DPAPI).unwrap().expect("ancienne mise de côté");
        assert!(copie.file_name().unwrap().to_string_lossy().starts_with("identity.key.avant-restauration-"), "{copie:?}");
        assert_eq!(std::fs::read(&copie).unwrap(), octets_avant, "copie octet pour octet");
        let relue = super::charger_identite(&chemin, &absent, &super::DPAPI);
        assert_eq!(relue.cle.to_bytes(), [42u8; 32]);
        assert!(relue.avis.is_none() && !relue.temporaire);
        assert_ne!(ancienne.cle.to_bytes(), [42u8; 32]);
        // Sans fichier existant : simple écriture, rien à mettre de côté.
        let autre = d.join("vide").join("identity.key");
        assert!(super::remplacer_identite(&autre, &[1u8; 32], &super::DPAPI).unwrap().is_none());
        assert_eq!(super::charger_identite(&autre, &absent, &super::DPAPI).cle.to_bytes(), [1u8; 32]);
        // Une identité temporaire (fichier inaccessible) se signale : jamais sauvegardée.
        assert!(super::identite_temporaire("x".into()).temporaire);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn identite_une_cle_claire_est_migree_sans_changer_d_identite() {
        let d = dossier_identite("migration");
        let chemin = d.join("identity.key");
        std::fs::write(&chemin, [7u8; 32]).unwrap();
        let i = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert_eq!(i.cle.to_bytes(), [7u8; 32], "la clé en clair doit rester LA clé de l'utilisateur");
        assert!(i.avis.is_none());
        if cfg!(windows) {
            assert_ne!(std::fs::read(&chemin).unwrap(), vec![7u8; 32], "désormais chiffrée au repos");
        }
        let encore = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert_eq!(encore.cle.to_bytes(), [7u8; 32]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un DPAPI en panne : service arrêté, RPC injoignable (code passager).
    const DPAPI_EN_PANNE: super::Protection = super::Protection {
        proteger: |_| Err(std::io::Error::from_raw_os_error(1722)),
        deproteger: |_| Err(std::io::Error::from_raw_os_error(1722)),
    };

    /// DPAPI en panne : la clé ne va JAMAIS en clair sur le disque (avant : repli silencieux).
    /// Premier lancement : identité temporaire. Clé en clair d'un vieux format : elle reste celle de
    /// l'utilisateur, mais il le sait. Remplacement : refusé, fichier intact.
    #[test]
    fn p7_dpapi_en_panne_aucune_cle_en_clair_sur_le_disque() {
        let d = dossier_identite("dpapi-en-panne");
        let (chemin, absent) = (d.join("identity.key"), d.join("absent"));
        let i = super::charger_identite(&chemin, &absent, &DPAPI_EN_PANNE);
        assert!(i.temporaire && i.avis.is_some());
        assert_eq!(entrees_commencant_par(&d, ""), Vec::<String>::new(), "rien n'est écrit");

        std::fs::write(&chemin, [7u8; 32]).unwrap();
        let i = super::charger_identite(&chemin, &absent, &DPAPI_EN_PANNE);
        assert_eq!(i.cle.to_bytes(), [7u8; 32]);
        assert!(!i.temporaire && i.avis.unwrap().contains("EN CLAIR"));
        assert!(super::remplacer_identite(&chemin, &[9u8; 32], &DPAPI_EN_PANNE).is_err());
        assert_eq!(std::fs::read(&chemin).unwrap(), [7u8; 32], "intact");
        assert_eq!(entrees_commencant_par(&d, ""), ["identity.key"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DPAPI en panne à la LECTURE : ce n'est pas une identité perdue. Ni mise de côté, ni
    /// remplacée : identité temporaire, et la vraie revient au lancement suivant. Une clé maîtresse
    /// inconnue (autre compte Windows), elle, est définitive.
    #[test]
    fn p7_une_panne_passagere_de_dpapi_ne_change_pas_l_identite() {
        let d = dossier_identite("dpapi-lecture");
        let (chemin, absent) = (d.join("identity.key"), d.join("absent"));
        let vraie = super::charger_identite(&chemin, &absent, &super::DPAPI).cle.to_bytes();
        let i = super::charger_identite(&chemin, &absent, &DPAPI_EN_PANNE);
        assert!(i.temporaire && i.avis.is_some());
        assert_eq!(entrees_commencant_par(&d, ""), ["identity.key"], "rien n'a bougé");
        assert_eq!(super::charger_identite(&chemin, &absent, &super::DPAPI).cle.to_bytes(), vraie);

        let code = |c: u32| super::identite_perdue(&std::io::Error::from_raw_os_error(c as i32));
        assert!(code(0x8009_000B) && code(13) && code(87));
        assert!(!code(1722) && !code(5) && !code(2));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// RÉGRESSION : un fichier d'identité que l'on ne sait pas lire (DPAPI lié à un autre compte
    /// Windows après une réinstallation, fichier tronqué) était REMPLACÉ en silence par une
    /// nouvelle clé : code permanent perdu, amis à re-inviter, et plus aucun moyen de récupérer
    /// l'ancien même en retrouvant le bon compte. Il doit être MIS DE CÔTÉ, octet pour octet,
    /// et l'avis doit dire où.
    #[test]
    fn identite_illisible_est_mise_de_cote_jamais_ecrasee() {
        let d = dossier_identite("illisible");
        let chemin = d.join("identity.key");
        let abime = vec![0xA5u8; 64]; // ni un blob DPAPI, ni 32 octets en clair
        std::fs::write(&chemin, &abime).unwrap();

        let i = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);

        let gardes = entrees_commencant_par(&d, "identity.key.illisible-");
        assert_eq!(gardes.len(), 1, "l'ancien fichier doit être conservé : {gardes:?}");
        assert_eq!(std::fs::read(d.join(&gardes[0])).unwrap(), abime, "conservé octet pour octet");
        let avis = i.avis.expect("changer d'identité doit se voir");
        assert!(avis.contains(&gardes[0]), "l'avis doit dire où est l'ancien fichier : {avis}");

        // La nouvelle identité est enregistrée : au lancement suivant, rien à signaler.
        let suivante = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert_eq!(i.cle.to_bytes(), suivante.cle.to_bytes());
        assert!(suivante.avis.is_none());
        assert_eq!(entrees_commencant_par(&d, "identity.key.illisible-").len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Deux incidents dans la même seconde ne doivent pas se marcher dessus : la copie mise de
    /// côté la première fois est tout ce qui reste de la première identité.
    #[test]
    fn identite_deux_incidents_conservent_chacun_leur_fichier() {
        let d = dossier_identite("deux-incidents");
        let chemin = d.join("identity.key");
        std::fs::write(&chemin, vec![0xA5u8; 64]).unwrap();
        let _ = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        std::fs::write(&chemin, vec![0x5Au8; 40]).unwrap(); // second dégât
        let _ = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        let gardes = entrees_commencant_par(&d, "identity.key.illisible-");
        assert_eq!(gardes.len(), 2, "{gardes:?}");
        let mut contenus: Vec<Vec<u8>> = gardes.iter().map(|n| std::fs::read(d.join(n)).unwrap()).collect();
        contenus.sort();
        assert_eq!(contenus, vec![vec![0x5Au8; 40], vec![0xA5u8; 64]]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un fichier d'identité impossible à LIRE (droits, disque) n'est ni remplacé ni mis de
    /// côté : session sur une identité TEMPORAIRE, avis, disque intact.
    #[test]
    fn identite_inaccessible_donne_une_identite_temporaire_sans_rien_toucher() {
        let d = dossier_identite("inaccessible");
        let chemin = d.join("identity.key");
        std::fs::create_dir(&chemin).unwrap(); // « fichier » que read() refuse d'ouvrir

        let i = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);

        assert!(i.avis.is_some(), "une identité temporaire doit se voir");
        assert!(chemin.is_dir(), "l'élément en place ne doit pas être touché");
        assert_eq!(entrees_commencant_par(&d, ""), vec!["identity.key".to_string()], "rien n'est créé à côté");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un verrou PASSAGER (antivirus, logiciel de sauvegarde) ne doit pas changer l'identité :
    /// on réessaie au lieu de conclure « illisible ».
    #[cfg(windows)]
    #[test]
    fn identite_un_verrou_passager_ne_change_pas_l_identite() {
        let d = dossier_identite("verrou");
        let chemin = d.join("identity.key");
        let absent = d.join("absent");
        let origine = super::charger_identite(&chemin, &absent, &super::DPAPI); // crée le fichier
        assert!(crate::dossier_de_test::malgre_un_verrou_bref(&chemin, || {
            let relue = super::charger_identite(&chemin, &absent, &super::DPAPI);
            relue.cle.to_bytes() == origine.cle.to_bytes() && relue.avis.is_none()
        }));
        assert_eq!(entrees_commencant_par(&d, ""), vec!["identity.key".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Une identité restée à l'ancien emplacement mais illisible n'est pas absente : aucune identité neuve
    /// ne s'enregistre à sa place (l'ancienne n'aurait plus jamais été lue), l'utilisateur est prévenu, et
    /// elle revient dès qu'elle se lit. Un verrou passager ne se remarque même pas.
    #[cfg(windows)]
    #[test]
    fn identite_illisible_a_l_ancien_emplacement_n_est_pas_remplacee() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-identite-ancienne");
        let (chemin, ancien) = (d.0.join("local").join("identity.key"), d.0.join("ancienne.key"));
        let vraie = super::charger_identite(&ancien, &d.0.join("absent"), &super::DPAPI).cle.to_bytes();
        let octets = std::fs::read(&ancien).unwrap();

        let verrou = crate::dossier_de_test::verrouiller(&ancien);
        let i = super::charger_identite(&chemin, &ancien, &super::DPAPI);
        assert!(i.temporaire, "une identité neuve a pris la place de l'ancienne");
        let avis = i.avis.expect("une identité temporaire doit se voir");
        assert!(avis.contains(&*ancien.to_string_lossy()), "l'avis doit dire où est le fichier : {avis}");
        assert!(!chemin.exists(), "rien d'écrit à la place");

        drop(verrou);
        assert!(crate::dossier_de_test::malgre_un_verrou_bref(&ancien, || {
            let i = super::charger_identite(&chemin, &ancien, &super::DPAPI);
            (i.cle.to_bytes(), i.temporaire, i.avis) == (vraie, false, None)
        }));
        assert!(!ancien.exists() && std::fs::read(&chemin).unwrap() == octets, "déplacée telle quelle");

        // Un lien dont la cible a disparu : il n'est ni suivi, ni déplacé, ni remplacé, d'un côté comme de l'autre.
        let (autre, lien) = (d.0.join("local-2").join("identity.key"), d.0.join("lien.key"));
        crate::dossier_de_test::lien_rompu(&lien);
        let absent = d.0.join("absent");
        for (chemin, ancien) in [(&autre, &lien), (&lien, &absent)] {
            let i = super::charger_identite(chemin, ancien, &super::DPAPI);
            assert!(i.temporaire && i.avis.is_some(), "{chemin:?}");
            assert!(lien.read_link().is_ok() && !autre.exists());
        }
        // Un lien symbolique se lit « introuvable », là où une jonction donne une autre erreur.
        let symbolique = d.0.join("symbolique.key");
        if std::os::windows::fs::symlink_file(d.0.join("disque-absent"), &symbolique).is_err() {
            eprintln!("liens symboliques indisponibles pour ce compte : test non concluant");
            return;
        }
        let i = super::charger_identite(&symbolique, &absent, &super::DPAPI);
        assert!(i.temporaire && i.avis.is_some() && symbolique.read_link().is_ok(), "lien pris pour un premier lancement");
    }

    /// Restauration par-dessus un fichier d'identité illisible : sans copie de côté, il n'est pas remplacé.
    #[cfg(windows)]
    #[test]
    fn restaurer_ne_remplace_pas_une_identite_illisible() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-identite-restaurer");
        let chemin = d.0.join("identity.key");
        crate::dossier_de_test::lien_rompu(&chemin);
        let issue = super::remplacer_identite(&chemin, &[42u8; 32], &super::DPAPI);
        assert!(issue.is_err(), "remplacée sans copie de côté : {issue:?}");
        assert!(chemin.read_link().is_ok(), "le lien n'est plus là");
        assert_eq!(entrees_commencant_par(&d.0, ""), ["identity.key"]);
    }

    /// Le temporaire de l'identité est créé en EXCLUSIVITÉ : un lien préexistant (physique ou
    /// symbolique) à son emplacement n'est PAS suivi — la clé n'est pas écrite dans le fichier
    /// qu'il désigne (revue de sécurité du commit d'identité).
    #[test]
    fn identite_le_temporaire_ne_suit_pas_un_lien_prepose() {
        let d = dossier_identite("temporaire-lien");
        let chemin = d.join("identity.key");
        let victime = d.join("victime.txt");
        std::fs::write(&victime, b"CONTENU A NE PAS TOUCHER").unwrap();
        if std::fs::hard_link(&victime, d.join("identity.key.tmp")).is_err() {
            eprintln!("liens physiques indisponibles sur ce volume : test non concluant");
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        let i = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert_eq!(
            std::fs::read(&victime).unwrap(),
            b"CONTENU A NE PAS TOUCHER",
            "le fichier visé par le lien doit rester intact"
        );
        let relue = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert_eq!(i.cle.to_bytes(), relue.cle.to_bytes(), "l'identité est bien enregistrée malgré le lien");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Garde contre l'excès inverse : un temporaire ORPHELIN (plantage au milieu d'une écriture)
    /// ne doit pas empêcher d'enregistrer l'identité pour toujours.
    #[test]
    fn identite_un_temporaire_orphelin_n_empeche_pas_l_enregistrement() {
        let d = dossier_identite("temporaire-orphelin");
        let chemin = d.join("identity.key");
        std::fs::write(d.join("identity.key.tmp"), b"reste d'un plantage").unwrap();
        let i = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert!(i.avis.is_none(), "{:?}", i.avis);
        let relue = super::charger_identite(&chemin, &d.join("absent"), &super::DPAPI);
        assert_eq!(i.cle.to_bytes(), relue.cle.to_bytes(), "l'identité a bien été enregistrée");
        assert_eq!(entrees_commencant_par(&d, ""), vec!["identity.key".to_string()], "plus de temporaire orphelin");
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- Dossier de réception relu au démarrage ----

    /// RÉGRESSION : download_dir.txt était relu sans AUCUNE validation. Un dossier interdit
    /// enregistré avant la validation (ou écrit par un autre processus) devenait la racine
    /// d'écriture des fichiers reçus.
    #[test]
    fn un_dossier_de_reception_interdit_est_ecarte_au_demarrage() {
        let Ok(sr) = std::env::var("SystemRoot") else { return };
        let (garde, avis) = super::dossier_de_reception_au_demarrage(Some(std::path::PathBuf::from(&sr)));
        assert_eq!(garde, None, "un dossier interdit ne doit pas être repris");
        let avis = avis.expect("l'utilisateur doit être prévenu");
        assert!(avis.contains(&sr), "l'avis doit nommer le dossier écarté : {avis}");
    }

    /// Garde contre l'excès inverse : un dossier absent (clé USB débranchée) ou ordinaire est
    /// conservé tel quel, sans avis.
    #[test]
    fn un_dossier_de_reception_absent_ou_ordinaire_est_conserve_au_demarrage() {
        let absent = std::env::temp_dir().join("gl-cle-usb-absente");
        assert_eq!(super::dossier_de_reception_au_demarrage(Some(absent.clone())), (Some(absent), None));
        assert_eq!(super::dossier_de_reception_au_demarrage(None), (None, None));
    }

    // ---- download_dir.txt : marque de format et échec d'écriture visible ----

    fn fichier_reglage(nom: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("gl-po-k-d2").join(nom);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("download_dir.txt")
    }

    /// Un chemin nu à lettre de lecteur (ancien format) est revalidé, puis réécrit au format marqué.
    #[test]
    fn po_k_ancien_format_local_est_revalide_puis_reecrit() {
        let f = fichier_reglage("local");
        let dossier = f.parent().unwrap().join("recus");
        std::fs::create_dir_all(&dossier).unwrap();
        let texte = dossier.to_str().unwrap().to_string();
        assert!(texte.as_bytes()[1] == b':', "le dossier temporaire doit être sur un lecteur : {texte}");
        std::fs::write(&f, &texte).unwrap();
        let (d, avis) = super::dossier_de_reception_au_demarrage_depuis(&f);
        assert_eq!(d, Some(dossier.clone()));
        assert!(avis.is_empty(), "{avis:?}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), format!("{}\n{texte}\n", super::MARQUE_DOSSIER));
        // Relu au lancement suivant : même dossier, fichier inchangé.
        assert_eq!(super::dossier_de_reception_au_demarrage_depuis(&f), (Some(dossier), vec![]));
        assert_eq!(std::fs::read_to_string(&f).unwrap(), format!("{}\n{texte}\n", super::MARQUE_DOSSIER));
    }

    /// Une forme réseau ou non locale de l'ancien format (posée par une vue compromise sous une
    /// version antérieure) n'est PAS résolue : défaut, fichier vidé, avis. Hôte en `.invalid` : si une
    /// résolution revenait, le test le verrait au temps de réponse.
    #[test]
    fn po_k_ancien_format_reseau_n_est_pas_resolu() {
        for brut in [
            r"\\gl-po-k.invalid\partage\recus",
            "//gl-po-k.invalid/partage/recus",
            r"\\?\UNC\gl-po-k.invalid\partage\recus",
            r"\??\UNC\gl-po-k.invalid\partage\recus",
            r"\Users\recus",
            "recus-relatif",
            "C:recus",
        ] {
            let f = fichier_reglage("reseau");
            std::fs::write(&f, brut).unwrap();
            let debut = std::time::Instant::now();
            let juge = super::juger_reglage(brut.into());
            // Le jugement seul : ensuite, vider le réglage peut prendre des secondes sur un disque chargé.
            assert!(debut.elapsed() < std::time::Duration::from_secs(1), "{brut} : résolu avant la décision ({:?})", debut.elapsed());
            assert!(matches!(juge, super::Reglage::Ecarte(_)), "{brut} serait ouvert");
            let (d, avis) = super::dossier_de_reception_au_demarrage_depuis(&f);
            assert_eq!(d, None, "{brut} ne doit pas être repris");
            assert_eq!(avis.len(), 1, "{brut} : {avis:?}");
            assert!(avis[0].contains("Réglages"), "l'avis doit dire où choisir de nouveau : {}", avis[0]);
            assert_eq!(std::fs::read_to_string(&f).unwrap(), "", "{brut} : le fichier doit être vidé");
        }
    }

    /// Le format marqué est revalidé comme aujourd'hui (le dossier vient de la boîte native).
    #[test]
    fn po_k_nouveau_format_est_revalide_comme_aujourd_hui() {
        let f = fichier_reglage("nouveau");
        let dossier = f.parent().unwrap().join("recus");
        std::fs::create_dir_all(&dossier).unwrap();
        let contenu = format!("{}\n{}\n", super::MARQUE_DOSSIER, dossier.display());
        std::fs::write(&f, &contenu).unwrap();
        assert_eq!(super::dossier_de_reception_au_demarrage_depuis(&f), (Some(dossier), vec![]));
        assert_eq!(std::fs::read_to_string(&f).unwrap(), contenu);
        // Interdit, même marqué : écarté, vidé, avis.
        let windows = std::env::var("SystemRoot").expect("SystemRoot");
        std::fs::write(&f, format!("{}\n{windows}\n", super::MARQUE_DOSSIER)).unwrap();
        let (d, avis) = super::dossier_de_reception_au_demarrage_depuis(&f);
        assert_eq!(d, None);
        assert_eq!(avis.len(), 1, "{avis:?}");
        assert!(avis[0].contains(&windows), "{}", avis[0]);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "");
    }

    /// Absent, vide, ou marque seule = dossier par défaut, sans avis ni écriture.
    #[test]
    fn po_k_fichier_vide_ou_absent_donne_le_defaut_sans_avis() {
        let f = fichier_reglage("vide");
        assert_eq!(super::dossier_de_reception_au_demarrage_depuis(&f), (None, vec![]));
        assert!(!f.exists(), "un fichier absent ne doit pas être créé");
        for contenu in ["", "  \r\n", &format!("{}\n", super::MARQUE_DOSSIER)] {
            std::fs::write(&f, contenu).unwrap();
            assert_eq!(super::dossier_de_reception_au_demarrage_depuis(&f), (None, vec![]), "{contenu:?}");
            assert_eq!(std::fs::read_to_string(&f).unwrap(), contenu, "rien à réécrire");
        }
    }

    /// Disque débranché : le réglage n'est pas « absent ». Les fichiers vont ailleurs pour ce lancement, et c'est dit.
    #[cfg(windows)]
    #[test]
    fn po_k_fichier_hors_d_atteinte_n_est_pas_absent() {
        let f = crate::dossier_de_test::lecteur_absent().join("ghost-link").join("download_dir.txt");
        let (d, avis) = super::dossier_de_reception_au_demarrage_depuis(&f);
        assert_eq!(d, None);
        assert_eq!(avis.len(), 1, "{avis:?}");
        // « pour ce lancement » : le réglage reste ; « choisis de nouveau » dirait qu'il a été effacé.
        assert!(avis[0].contains("Téléchargements pour ce lancement"), "{}", avis[0]);
    }

    /// Illisible en UTF-8, ou format marqué avec plusieurs chemins : défaut, fichier vidé, avis.
    #[test]
    fn po_k_fichier_corrompu_revient_au_defaut_avec_un_avis() {
        let f = fichier_reglage("corrompu");
        let marque_double = format!("{}\nC:\\un\nC:\\deux\n", super::MARQUE_DOSSIER);
        for contenu in [vec![0xff, 0xfe, 0x00, 0x41], marque_double.into_bytes()] {
            std::fs::write(&f, &contenu).unwrap();
            let (d, avis) = super::dossier_de_reception_au_demarrage_depuis(&f);
            assert_eq!(d, None);
            assert_eq!(avis.len(), 1, "{avis:?}");
            assert!(avis[0].contains("Réglages"), "{}", avis[0]);
            assert_eq!(std::fs::read_to_string(&f).unwrap(), "");
        }
    }

    /// Ce qu'écrit cette version porte la marque ; « par défaut » vide le fichier.
    #[test]
    fn po_k_l_ecriture_du_reglage_porte_la_marque() {
        let f = fichier_reglage("ecriture");
        let s = super::Settings::default();
        super::enregistrer_dossier_reception(&s, &f, r" D:\Reçus ").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), format!("{}\nD:\\Reçus\n", super::MARQUE_DOSSIER));
        assert_eq!(super::get_download_dir(&s), r"D:\Reçus");
        super::enregistrer_dossier_reception(&s, &f, "").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "");
        assert_eq!(*s.download_dir.lock().unwrap(), None);
    }

    /// L'échec d'écriture du réglage remonte (avant : avalé, la vue affichait un dossier qui
    /// disparaissait au redémarrage). Le réglage en mémoire ne change pas non plus.
    #[test]
    fn po_k_un_echec_d_ecriture_du_reglage_remonte() {
        let f = fichier_reglage("echec");
        let parent_fichier = f.parent().unwrap().join("pas-un-dossier");
        std::fs::write(&parent_fichier, b"x").unwrap();
        let s = super::Settings::default();
        let r = super::enregistrer_dossier_reception(&s, &parent_fichier.join("download_dir.txt"), r"D:\Reçus");
        assert!(r.is_err(), "l'échec doit remonter : {r:?}");
        assert_eq!(*s.download_dir.lock().unwrap(), None, "le réglage en mémoire ne doit pas changer");
    }

    // ---- Demandes de connexion entrantes en attente ----

    /// RÉGRESSION (audit 2026-11) : iroh abandonne les tâches d'un routeur arrêté (`rotate_eph`
    /// remplace le routeur éphémère) ; `accept` était alors interrompu à son `.await` et le
    /// `remove` placé APRÈS l'attente ne s'exécutait jamais. Les entrées orphelines comptaient
    /// pour toujours dans le plafond de 8 : après huit abandons, toute connexion entrante était
    /// refusée « busy » jusqu'au redémarrage de l'application.
    #[tokio::test]
    async fn une_demande_abandonnee_en_pleine_attente_libere_sa_place() {
        let incoming = super::Incoming::default();
        let mut taches = Vec::new();
        for _ in 0..super::MAX_PENDING_INCOMING {
            let inc = incoming.clone();
            taches.push(tokio::spawn(async move {
                let (_demande, rx) = inc.enregistrer(&Muet, "flood").expect("sous le plafond");
                let _ = tokio::time::timeout(std::time::Duration::from_secs(45), rx).await;
            }));
        }
        let t = std::time::Instant::now();
        while incoming.pending.lock().unwrap().len() < super::MAX_PENDING_INCOMING {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "les demandes ne se sont jamais inscrites");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(incoming.enregistrer(&Muet, "ami").is_none(), "plafond atteint : la 9e est refusée");
        assert!(incoming.demande_de("flood") && !incoming.demande_de("ami"));
        // Le routeur est arrêté : toutes les tâches sont abandonnées en pleine attente.
        for t in &taches {
            t.abort();
        }
        for t in taches {
            let _ = t.await;
        }
        assert_eq!(incoming.pending.lock().unwrap().len(), 0, "les demandes abandonnées doivent libérer leur place");
        assert!(incoming.enregistrer(&Muet, "ami").is_some(), "une nouvelle demande légitime doit pouvoir passer");
    }

    /// Gestionnaire de session réduit à ce qui précède l'accord de l'utilisateur.
    #[derive(Clone)]
    struct Banniere(Arc<Collecteur>, super::Incoming);
    impl std::fmt::Debug for Banniere {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Banniere")
        }
    }
    impl iroh::protocol::ProtocolHandler for Banniere {
        async fn accept(&self, c: iroh::endpoint::Connection) -> Result<(), iroh::protocol::AcceptError> {
            super::demander_l_accord(&*self.0, &self.1, &c.remote_id().to_string(), "verifie", std::future::pending()).await;
            Ok(())
        }
    }

    /// RÉGRESSION (audit 2026-11) : changer de code arrête le routeur éphémère et abandonne ses
    /// demandes en attente. La garde rendait la place, mais personne ne le disait à l'interface : la
    /// bannière d'une demande morte restait à l'écran jusqu'au clic. Vrai routeur, arrêté dans
    /// l'ordre de `rotate_eph`.
    #[tokio::test]
    async fn po_d_un_changement_de_code_annonce_la_demande_abandonnee() {
        let (pair, nous) = (ep_local().await, ep_local().await);
        let (s, incoming) = (Arc::new(Collecteur::default()), super::Incoming::default());
        let routeur = iroh::protocol::Router::builder(nous.clone()).accept(super::ALPN, Banniere(s.clone(), incoming.clone())).spawn();
        let _connexion = pair.connect(nous.addr(), super::ALPN).await.unwrap();
        let (nom, banniere) = evenements(&s, 1).await.remove(0);
        assert_eq!(nom, "ghost-incoming");
        nous.close().await;
        drop(routeur);
        let t = std::time::Instant::now();
        while !incoming.pending.lock().unwrap().is_empty() {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "la demande est restée inscrite");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let recus = s.0.lock().unwrap().clone();
        assert_eq!(
            recus[1..],
            [("ghost-incoming-cancel".to_string(), serde_json::json!({ "id": banniere["id"], "peer": pair.id().to_string() }))],
            "l'interface doit apprendre, une fois, que CETTE demande n'attend plus"
        );
        pair.close().await;
    }

    /// Une demande qui a reçu sa réponse n'a pas « disparu » : l'interface a déjà fermé la bannière au
    /// clic, et une annonce tardive pourrait tomber sur la suivante. Sans réponse, le délai l'annonce.
    #[tokio::test(start_paused = true)]
    async fn po_d_seule_une_demande_restee_sans_reponse_est_annoncee() {
        for (reponse, attendu) in [(Some(true), 0), (Some(false), 0), (None, 1)] {
            let (s, incoming) = (Collecteur::default(), super::Incoming::default());
            let attente = super::demander_l_accord(&s, &incoming, "pair", "verifie", std::future::pending());
            let clic = async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Some(r) = reponse {
                    super::respond_incoming(&incoming, 0, r);
                }
            };
            let (accepte, ()) = tokio::join!(attente, clic);
            assert_eq!(accepte, Some(reponse == Some(true)));
            let recus = s.0.lock().unwrap().clone();
            assert_eq!(recus.iter().filter(|(n, _)| n == "ghost-incoming-cancel").count(), attendu, "réponse {reponse:?} : {recus:?}");
            assert!(incoming.pending.lock().unwrap().is_empty());
        }
    }

    /// Le composeur raccroche pendant que sa bannière attend : la demande se retire tout de suite, et
    /// l'interface l'apprend. Avant, elle restait à l'écran jusqu'à 45 s ; un « Accepter » tardif
    /// installait un lien mort à la place de la session en cours.
    #[tokio::test]
    async fn une_demande_dont_le_composeur_raccroche_se_retire() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let (s, incoming) = (Collecteur::default(), super::Incoming::default());
        let pair = a.id().to_string();
        let parti = async {
            chez_nous.closed().await;
        };
        let attente = tokio::time::timeout(std::time::Duration::from_secs(10), super::demander_l_accord(&s, &incoming, &pair, "anonyme", parti));
        let raccroche = async {
            let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
            chez_lui.close(0u32.into(), b"bye");
            id
        };
        let (accepte, id) = tokio::join!(attente, raccroche);
        assert_eq!(accepte, Ok(Some(false)), "la bannière attend encore un composeur parti");
        let recus = s.0.lock().unwrap().clone();
        assert_eq!(recus[1..], [("ghost-incoming-cancel".to_string(), serde_json::json!({ "id": id, "peer": pair }))]);
        // Un clic tardif ne trouve plus rien à accepter.
        super::respond_incoming(&incoming, id, true);
        assert!(incoming.pending.lock().unwrap().is_empty() && !incoming.demande_de(&pair));
        a.close().await;
        b.close().await;
    }

    /// L'interface n'écrit « Connexion acceptée » que si la réponse a trouvé quelqu'un.
    #[tokio::test]
    async fn repondre_dit_si_la_demande_attendait_encore() {
        let incoming = super::Incoming::default();
        let (demande, reponse) = incoming.enregistrer(&Muet, "pair").unwrap();
        assert!(super::respond_incoming(&incoming, demande.id, true));
        assert_eq!(reponse.await, Ok(true));
        assert!(!super::respond_incoming(&incoming, demande.id, true), "déjà répondue");
        // Plus personne n'écoute, bien que sa place ne soit pas encore rendue.
        let (demande, reponse) = incoming.enregistrer(&Muet, "pair").unwrap();
        drop(reponse);
        assert!(!super::respond_incoming(&incoming, demande.id, true), "composeur déjà parti");
    }

    /// L'accord et le départ du pair arrivent ensemble : la réponse compte, et c'est `reparti` qui dit
    /// alors pourquoi rien ne vient. Perdu, le clic n'aurait eu aucune suite, ni aucun mot.
    #[tokio::test]
    async fn un_accord_donne_quand_le_pair_raccroche_n_est_pas_perdu() {
        let (s, incoming) = (Collecteur::default(), super::Incoming::default());
        let (raccroche, parti) = tokio::sync::oneshot::channel::<()>();
        let parti = async {
            let _ = parti.await;
        };
        let attente = super::demander_l_accord(&s, &incoming, "pair", "verifie", parti);
        let clic = async {
            let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
            super::respond_incoming(&incoming, id, true);
            drop(raccroche);
        };
        assert_eq!(tokio::join!(attente, clic).0, Some(true));
    }

    /// Reparti juste après l'accord : pas de session (celle en cours resterait fermée pour rien), et
    /// l'utilisateur qui vient d'accepter l'apprend.
    #[tokio::test]
    async fn un_accord_donne_a_un_pair_reparti_n_ouvre_pas_de_session() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let (s, (securite, d)) = (Collecteur::default(), securite_de_test("reparti"));
        assert!(!super::reparti(&s, &securite, &chez_nous), "toujours là");
        assert!(s.0.lock().unwrap().is_empty());
        chez_lui.close(0u32.into(), b"bye");
        chez_nous.closed().await;
        assert!(super::reparti(&s, &securite, &chez_nous));
        let texte = crate::tunnel::etat::expliquer("reparti").unwrap();
        let attendu = serde_json::json!({ "peer": a.id().to_string(), "motif": "reparti", "texte": texte });
        assert_eq!(*s.0.lock().unwrap(), [("ghost-tunnel-refus".to_string(), attendu)]);
        a.close().await;
        b.close().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le contrôle du plafond et l'insertion se font sous le MÊME verrou : avant, deux demandes
    /// simultanées passaient toutes deux le contrôle avant que l'une n'insère.
    #[test]
    fn le_plafond_de_demandes_en_attente_tient_en_concurrence() {
        let incoming = super::Incoming::default();
        let depart = std::sync::Arc::new(std::sync::Barrier::new(32));
        let fils: Vec<_> = (0..32)
            .map(|_| {
                let (inc, d) = (incoming.clone(), depart.clone());
                std::thread::spawn(move || {
                    d.wait();
                    inc.enregistrer(&Muet, "flood")
                })
            })
            .collect();
        let obtenues: Vec<_> = fils.into_iter().filter_map(|f| f.join().unwrap()).collect();
        assert_eq!(obtenues.len(), super::MAX_PENDING_INCOMING, "exactement le plafond, ni plus ni moins");
    }

    // ---- Offres de fichier en attente ----

    /// Offre de groupe de `pair` sur `lien`, lue par le vrai `recv_gfile`. Rend sa tâche et le flux vu par
    /// l'expéditeur (il y lit la décision).
    async fn offrir(s: &Arc<Collecteur>, settings: &super::Settings, lien: &crate::tunnel::Lien, pair: &'static str) -> (tokio::task::JoinHandle<anyhow::Result<()>>, tokio::io::DuplexStream) {
        use tokio::io::AsyncWriteExt;
        let (mut chez_lui, chez_nous) = tokio::io::duplex(1024);
        let entete = [&7u64.to_be_bytes()[..], &[0, 5], b"a.txt", &3u64.to_be_bytes(), &[4]].concat();
        chez_lui.write_all(&entete).await.unwrap();
        let (s, settings, lien) = (s.clone(), settings.clone(), lien.clone());
        let tache = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(chez_nous);
            super::recv_gfile(&*s, &settings, pair, &lien, &mut w, &mut r, &super::Inbounds::default()).await
        });
        (tache, chez_lui)
    }

    /// La fin d'une offre de « a.txt », telle que l'interface l'apprend.
    fn fin_d_offre(quoi: &str, id: u64, pair: &str, refusee: bool) -> (String, serde_json::Value) {
        (quoi.to_string(), serde_json::json!({ "id": id, "name": "a.txt", "from": pair, "refusee": refusee }))
    }

    /// Combien d'événements `nom` reçus, pour ce pair.
    fn combien(s: &Collecteur, nom: &str, pair: &str) -> usize {
        s.0.lock().unwrap().iter().filter(|(n, v)| n == nom && v["from"] == pair).count()
    }

    /// RÉGRESSION (audit 2026-11) : chaque offre gardait sa tâche et sa bannière 120 s, sans limite.
    /// Elle survivait à la connexion qui l'avait portée : un ami qui se reconnectait en boucle en empilait
    /// autant qu'il voulait. Au-delà du plafond : refusée tout de suite, et l'utilisateur l'apprend.
    #[tokio::test]
    async fn po_e3_les_offres_en_attente_d_un_pair_sont_bornees() {
        use tokio::io::AsyncReadExt;
        let delai = std::time::Duration::from_secs(5);
        let (a, b) = (ep_local().await, ep_local().await);
        let (_chez_lui, lien) = relier(&a, &b).await;
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        let mut en_attente = Vec::new();
        for _ in 0..super::MAX_OFFRES_PAR_PAIR {
            en_attente.push(offrir(&s, &settings, &lien, "bavard").await);
        }
        evenements(&s, super::MAX_OFFRES_PAR_PAIR).await;
        assert_eq!(combien(&s, "ghost-grecv-offer", "bavard"), super::MAX_OFFRES_PAR_PAIR);
        for _ in 0..3 {
            let (_tache, mut flux) = offrir(&s, &settings, &lien, "bavard").await;
            let decision = tokio::time::timeout(delai, flux.read_u8()).await.expect("l'offre de trop attend comme les autres, au lieu d'être refusée");
            assert_eq!(decision.unwrap(), 0, "refus simple : rien de neuf sur le fil");
        }
        assert_eq!(combien(&s, "ghost-grecv-offer", "bavard"), super::MAX_OFFRES_PAR_PAIR, "les offres de trop ne sont pas montrées");
        assert_eq!(combien(&s, "ghost-offer-refused", "bavard"), 1, "dit à l'utilisateur, une fois par rafale");
        // Un autre pair garde ses places.
        let _autre = offrir(&s, &settings, &lien, "discret").await;
        evenements(&s, super::MAX_OFFRES_PAR_PAIR + 2).await;
        assert_eq!(combien(&s, "ghost-grecv-offer", "discret"), 1);
        // Une place se libère par une réponse…
        let id = s.0.lock().unwrap()[0].1["id"].as_u64().unwrap();
        super::respond_gfile(&settings, id, false);
        let refusee = tokio::time::timeout(delai, en_attente.remove(0).1.read_u8()).await.expect("réponse jamais transmise").unwrap();
        assert_eq!(refusee, 0);
        let _suivante = offrir(&s, &settings, &lien, "bavard").await;
        evenements(&s, super::MAX_OFFRES_PAR_PAIR + 4).await;
        assert_eq!(combien(&s, "ghost-grecv-offer", "bavard"), super::MAX_OFFRES_PAR_PAIR + 1);
        // Une tâche abandonnée (leçon n° 13) dit à l'interface laquelle n'attend plus.
        let abandonnee = s.0.lock().unwrap()[1].1["id"].as_u64().unwrap();
        let (tache, _flux) = en_attente.remove(0);
        tache.abort();
        let _ = tache.await;
        let fins: Vec<_> = s.0.lock().unwrap().iter().filter(|(n, _)| n == "ghost-grecv-rejected").cloned().collect();
        assert_eq!(fins, [(id, true), (abandonnee, false)].map(|(id, refusee)| fin_d_offre("ghost-grecv-rejected", id, "bavard", refusee)));
        a.close().await;
        b.close().await;
    }

    /// Proposer puis retirer en boucle ne contourne pas ce plafond : sans réponse de l'utilisateur, une offre garde sa
    /// place deux minutes, même retirée ou abandonnée. Horloge simulée.
    #[tokio::test(start_paused = true)]
    async fn une_offre_retiree_garde_sa_place_deux_minutes() {
        let (s, offres) = (Collecteur::default(), super::Offres::default());
        /// Faux : refusée d'office, sans être montrée.
        async fn proposer_puis_retirer(s: &Collecteur, offres: &super::Offres, pair: &str) -> bool {
            let Some((offre, canal)) = offres.inscrire(s, pair, "a.txt", "ghost-grecv-rejected") else {
                return false;
            };
            assert!(!offre.conclure(canal, async {}, &mut tokio::io::sink()).await);
            true
        }
        for i in 0..super::MAX_OFFRES_PAR_PAIR {
            assert!(proposer_puis_retirer(&s, &offres, "bavard").await, "offre {i}");
        }
        assert!(!proposer_puis_retirer(&s, &offres, "bavard").await, "l'interface suit au rythme du pair");
        assert_eq!(combien(&s, "ghost-grecv-rejected", "bavard"), super::MAX_OFFRES_PAR_PAIR, "chaque retrait est dit");
        assert!(proposer_puis_retirer(&s, &offres, "discret").await, "un autre pair garde ses places");
        tokio::time::sleep(std::time::Duration::from_secs(119)).await;
        assert!(!proposer_puis_retirer(&s, &offres, "bavard").await);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(proposer_puis_retirer(&s, &offres, "bavard").await, "ses places ne reviennent jamais");
    }

    /// L'expéditeur d'un fichier de groupe s'en va pendant que son offre attend : elle se retire tout de
    /// suite, et l'interface l'apprend. Avant, sa bannière restait jusqu'à 120 s, et « Accepter » échouait
    /// sans un mot.
    #[tokio::test]
    async fn l_offre_d_un_expediteur_parti_se_retire() {
        use tokio::io::AsyncReadExt;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        let (tache, mut flux) = offrir(&s, &settings, &chez_nous, "parti").await;
        let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
        chez_lui.close(0u32.into(), b"bye");
        let fini = tokio::time::timeout(std::time::Duration::from_secs(10), tache).await.expect("l'offre attend encore un expéditeur parti");
        assert!(fini.unwrap().is_ok());
        assert_eq!(flux.read_u8().await.unwrap(), 0, "rien de neuf sur le fil : un refus simple");
        assert_eq!(s.0.lock().unwrap()[1..], [fin_d_offre("ghost-grecv-rejected", id, "parti", false)]);
        a.close().await;
        b.close().await;
    }

    /// Un flux de fichier de groupe entre deux vrais points d'accès, lu par le vrai `recv_gfile` : le contrôle vu par
    /// l'expéditeur, la tâche du destinataire, et les transferts en cours chez lui. L'offre est « a.txt », « abc ».
    async fn offrir_par_quic(s: &Arc<Collecteur>, settings: &super::Settings, chez_lui: &crate::tunnel::Lien, chez_nous: &crate::tunnel::Lien) -> (crate::tunnel::lien::Envoi, crate::tunnel::lien::Reception, tokio::task::JoinHandle<anyhow::Result<()>>, super::Inbounds) {
        use tokio::io::AsyncWriteExt;
        let (mut envoi, retour) = chez_lui.open_bi().await.unwrap();
        let entete = [&7u64.to_be_bytes()[..], &[0, 5], b"a.txt", &3u64.to_be_bytes(), &[4]].concat();
        envoi.write_all(&entete).await.unwrap();
        envoi.flush().await.unwrap();
        let (mut w, mut r) = chez_nous.accept_bi().await.unwrap();
        let en_cours = super::Inbounds::default();
        let (s, settings, lien, inb) = (s.clone(), settings.clone(), chez_nous.clone(), en_cours.clone());
        let tache = tokio::spawn(async move { super::recv_gfile(&*s, &settings, "ami", &lien, &mut w, &mut r, &inb).await });
        (envoi, retour, tache, en_cours)
    }

    /// L'expéditeur renonce, liaison ouverte. Pendant que l'offre attend, elle se retire ; après l'accord, la
    /// réception s'arrête et ne laisse rien. Avant : une bannière morte 120 s, puis cinq minutes à 0 %.
    #[tokio::test]
    async fn un_expediteur_qui_renonce_se_voit_tout_de_suite() {
        use tokio::io::AsyncReadExt;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        for apres_l_accord in [false, true] {
            let d = crate::dossier_de_test::DossierDeTest::neuf("gl-renonce");
            let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
            super::poser_dossier_en_memoire(&settings, Some(d.0.clone()));
            let (mut envoi, mut retour, tache, _en_cours) = offrir_par_quic(&s, &settings, &chez_lui, &chez_nous).await;
            let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
            if apres_l_accord {
                super::respond_gfile(&settings, id, true);
                assert_eq!(retour.read_u8().await.unwrap(), 1);
                evenements(&s, 2).await;
            }
            envoi.reset(0u32.into());
            let fini = tokio::time::timeout(std::time::Duration::from_secs(5), tache).await.expect("attend encore un expéditeur qui a renoncé");
            assert!(fini.unwrap().is_ok());
            let dit: Vec<String> = s.0.lock().unwrap()[1..].iter().map(|(nom, _)| nom.clone()).collect();
            assert_eq!(dit, if apres_l_accord { vec!["ghost-grecv-start", "ghost-grecv-corrupt"] } else { vec!["ghost-grecv-rejected"] });
            assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0, "un morceau de fichier est resté");
        }
        assert!(chez_nous.close_reason().is_none(), "la liaison, elle, reste ouverte");
        a.close().await;
        b.close().await;
    }

    /// Application fermée ou panne de courant en pleine réception : ce qui reste, déjà à sa taille finale et plein de trous,
    /// ne porte pas le nom du fichier.
    #[tokio::test]
    async fn une_reception_coupee_net_n_a_pas_l_air_entiere() {
        use tokio::io::AsyncReadExt;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-coupee-net");
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        super::poser_dossier_en_memoire(&settings, Some(d.0.clone()));
        let (_envoi, mut retour, tache, _en_cours) = offrir_par_quic(&s, &settings, &chez_lui, &chez_nous).await;
        super::respond_gfile(&settings, evenements(&s, 1).await[0].1["id"].as_u64().unwrap(), true);
        assert_eq!(retour.read_u8().await.unwrap(), 1);
        evenements(&s, 2).await; // la réception a commencé
        tache.abort();
        let _ = tache.await;
        let restes: Vec<_> = std::fs::read_dir(&d.0).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(restes, ["a.txt.incomplet"]);
        a.close().await;
        b.close().await;
    }

    /// Un expéditeur qui a FINI ferme aussi son flux de contrôle, et ses derniers octets peuvent arriver après.
    #[tokio::test]
    async fn un_expediteur_qui_a_fini_n_a_pas_renonce() {
        use sha2::Digest;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-fini");
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        super::poser_dossier_en_memoire(&settings, Some(d.0.clone()));
        let (mut envoi, mut retour, tache, en_cours) = offrir_par_quic(&s, &settings, &chez_lui, &chez_nous).await;
        let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
        super::respond_gfile(&settings, id, true);
        assert_eq!(retour.read_u8().await.unwrap(), 1);
        donner_l_empreinte(&mut envoi, sha2::Sha256::digest(b"abc").into()).await;
        envoi.shutdown().await.unwrap();
        evenements(&s, 2).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let inb = en_cours.lock().unwrap().get(&7).expect("abandonné trop tôt").clone();
        inb.file.lock().await.as_mut().unwrap().write_all(b"abc").await.unwrap();
        inb.received.fetch_add(3, std::sync::atomic::Ordering::SeqCst);
        assert!(tokio::time::timeout(std::time::Duration::from_secs(5), tache).await.expect("attend toujours").unwrap().is_ok());
        let dit: Vec<String> = s.0.lock().unwrap().iter().map(|(nom, _)| nom.clone()).collect();
        assert_eq!(dit, ["ghost-grecv-offer", "ghost-grecv-start", "ghost-grecv-done"]);
        assert_eq!(std::fs::read(d.0.join("a.txt")).unwrap(), b"abc");
        a.close().await;
        b.close().await;
    }

    /// Le pair arrête la réception, ou la liaison tombe, pendant les octets : l'expéditeur le lit en clair, à deux comme au groupe.
    #[tokio::test]
    async fn un_envoi_arrete_par_le_pair_se_dit_en_clair() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-arrete-par-lui");
        let (gros, taille) = (d.0.join("gros"), 64 << 20); // plus que QUIC n'en garde en route : l'écriture attend le pair
        std::fs::File::create(&gros).unwrap().set_len(taille).unwrap();
        for (coupee, groupe) in [(false, false), (false, true), (true, false), (true, true)] {
            let (a, b) = (ep_local().await, ep_local().await);
            let (chez_lui, chez_nous) = relier(&a, &b).await;
            let envoi = async {
                if groupe {
                    super::send_one_gpart(chez_lui.clone(), 7, 0, taille, gros.clone()).await
                } else {
                    let ui = Arc::new(Collecteur::default());
                    super::send_one_part(chez_lui.clone(), 7, 0, taille, gros.clone(), taille, Arc::default(), ui, "gros".into(), Arc::default()).await
                }
            };
            let pair = async {
                let (_w, mut r) = chez_nous.accept_bi().await.unwrap();
                tokio::io::AsyncReadExt::read_u8(&mut r).await.unwrap();
                if coupee {
                    chez_nous.close(0u32.into(), b"bye");
                }
            }; // `r` lâché : le flux s'arrête
            let issue = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, pair).0 }).await.expect("bloqué");
            let attendu = if coupee { "la connexion s'est coupée" } else { "le pair a arrêté la réception" };
            assert_eq!(issue.unwrap_err().to_string(), attendu, "groupe : {groupe}");
            a.close().await;
            b.close().await;
        }
        // Pareil s'il coupe au lieu de répondre à l'offre.
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        for attendu in ["le pair n'a pas répondu", "le pair a arrêté la réception", "la connexion s'est coupée"] {
            let (mut offre, mut retour) = chez_lui.open_bi().await.unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut offre, &[1]).await.unwrap();
            tokio::io::AsyncWriteExt::flush(&mut offre).await.unwrap();
            let (mut w, _r) = chez_nous.accept_bi().await.unwrap();
            match attendu {
                "le pair n'a pas répondu" => tokio::io::AsyncWriteExt::shutdown(&mut w).await.unwrap(),
                "le pair a arrêté la réception" => w.reset(0u32.into()),
                _ => chez_nous.close(0u32.into(), b"bye"),
            }
            assert_eq!(super::attendre_l_accord(&mut retour).await.unwrap_err().to_string(), attendu);
        }
        a.close().await;
        b.close().await;
    }

    /// Pourquoi une réception s'arrête : c'est ce que lit l'utilisateur. Le clic d'abord, puis l'expéditeur.
    #[tokio::test]
    async fn une_reception_arretee_dit_par_qui() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-par-qui");
        for (clic, renonce, attendu) in [(true, false, "annulee"), (true, true, "annulee"), (false, true, "expediteur")] {
            let (mut envoi, _retour) = chez_lui.open_bi().await.unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut envoi, &[1]).await.unwrap();
            tokio::io::AsyncWriteExt::flush(&mut envoi).await.unwrap();
            let (_w, mut r) = chez_nous.accept_bi().await.unwrap();
            tokio::io::AsyncReadExt::read_u8(&mut r).await.unwrap();
            let fichier = tokio::fs::File::create(d.0.join("x")).await.unwrap();
            let inb = super::Inbound::neuf(Some(fichier), 9);
            inb.received.store(2, std::sync::atomic::Ordering::SeqCst);
            if renonce {
                envoi.reset(0u32.into());
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            let (annulee, mut avance) = (std::sync::atomic::AtomicBool::new(clic), vec![]);
            let attente = super::attendre_les_octets(&inb, &chez_nous, &mut r, &annulee, |n| avance.push(n));
            let issue = tokio::time::timeout(std::time::Duration::from_secs(5), attente).await;
            assert_eq!(issue, Ok(Err(attendu)), "clic {clic}, renonce {renonce}");
            assert!(inb.file.lock().await.is_none(), "les flux de données continuent");
            // Une fois ou plus : sur un PC chargé, le renoncement arrive après le premier tour.
            assert!(avance.is_empty() == clic && avance.iter().all(|n| *n == 2), "clic {clic}, renonce {renonce} : {avance:?}");
        }
        a.close().await;
        b.close().await;
    }

    /// Liaison coupée en pleine réception : l'expéditeur n'a pas renoncé, et ses derniers octets peuvent encore être en route
    /// vers le disque. S'ils y arrivent, et que son empreinte était là, le fichier est gardé.
    #[tokio::test]
    async fn une_liaison_coupee_laisse_arriver_les_derniers_octets() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-coupee");
        let (mut envoi, _retour) = chez_lui.open_bi().await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut envoi, &[1]).await.unwrap();
        tokio::io::AsyncWriteExt::flush(&mut envoi).await.unwrap();
        let (_w, mut r) = chez_nous.accept_bi().await.unwrap();
        tokio::io::AsyncReadExt::read_u8(&mut r).await.unwrap();
        let inb = super::Inbound::neuf(Some(tokio::fs::File::create(d.0.join("x")).await.unwrap()), 9);
        donner_l_empreinte(&mut envoi, [7; 32]).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        chez_lui.close(0u32.into(), b"bye");
        chez_nous.closed().await;
        let (annulee, tours) = (std::sync::atomic::AtomicBool::new(false), std::cell::Cell::new(0));
        let mut attente = std::pin::pin!(super::attendre_les_octets(&inb, &chez_nous, &mut r, &annulee, |_| tours.set(tours.get() + 1)));
        assert!(tokio::time::timeout(std::time::Duration::from_millis(600), attente.as_mut()).await.is_err(), "coupure prise pour un renoncement");
        assert!(tours.get() >= 3, "progression figée : {} tours", tours.get());
        inb.received.store(9, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(attente.await, Ok([7; 32]));
        a.close().await;
        b.close().await;
    }

    /// Le disque refuse l'écriture pendant la réception (plein, débranché) : c'est ce que lit l'utilisateur, et pas « l'expéditeur
    /// a arrêté l'envoi », qui n'en est que la suite. L'échec d'une écriture n'est rendu qu'à l'opération suivante : ici à la
    /// deuxième tranche de trois, ou seulement à la fin.
    #[tokio::test]
    async fn une_ecriture_refusee_sur_ce_pc_n_accuse_pas_l_expediteur() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-disque");
        let fichier = d.0.join("x");
        for (morceaux, clic, attendu) in [(3, false, "ecriture"), (1, false, "ecriture"), (3, true, "annulee")] {
            let taille = morceaux * super::CHUNK;
            std::fs::write(&fichier, vec![b'.'; taille]).unwrap();
            let lecture_seule = tokio::fs::File::open(&fichier).await.unwrap();
            let inb = Arc::new(super::Inbound::neuf(Some(lecture_seule), taille as u64));
            let en_cours = super::Inbounds::default();
            en_cours.lock().unwrap().insert(7, inb.clone());
            let (mut envoi, _retour) = chez_lui.open_bi().await.unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut envoi, &[1]).await.unwrap();
            tokio::io::AsyncWriteExt::flush(&mut envoi).await.unwrap();
            let (_w, mut r) = chez_nous.accept_bi().await.unwrap();
            tokio::io::AsyncReadExt::read_u8(&mut r).await.unwrap();
            super::recevoir_tranche(&mut &tranche(0, taille as u64, &vec![b'X'; taille])[..], &en_cours).await;
            envoi.reset(0u32.into()); // son flux de données s'est fermé sous lui : il renonce
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let annulee = std::sync::atomic::AtomicBool::new(clic);
            let attente = super::attendre_les_octets(&inb, &chez_nous, &mut r, &annulee, |_| {});
            assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(5), attente).await, Ok(Err(attendu)), "{morceaux} morceaux, clic {clic}");
        }
        a.close().await;
        b.close().await;
    }

    /// Tout est écrit avant que l'expéditeur ait refermé ses flux : la réception ne les ferme pas sous lui (il croirait son envoi
    /// refusé), et s'il renonce à ce moment-là, le fichier est quand même gardé.
    #[tokio::test]
    async fn un_fichier_entier_ne_passe_pas_pour_un_envoi_arrete() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-entier");
        let (en_cours, inb) = transfert_en_cours(&d.0.join("x"), 9).await;
        let (mut controle, _retour) = chez_lui.open_bi().await.unwrap();
        controle.write_all(&[1]).await.unwrap();
        let (_w, mut r) = chez_nous.accept_bi().await.unwrap();
        r.read_u8().await.unwrap();
        let (mut envoi, _retour) = chez_lui.open_bi().await.unwrap();
        envoi.write_all(&tranche(0, 9, b"neuf mots")).await.unwrap();
        let (_w, mut flux) = chez_nous.accept_bi().await.unwrap();
        let reception = tokio::spawn(async move { super::recevoir_tranche(&mut flux, &en_cours).await });
        let delai = std::time::Duration::from_secs(5);
        let ecrit = async {
            while inb.received.load(std::sync::atomic::Ordering::SeqCst) < 9 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(delai, ecrit).await.expect("la tranche ne s'écrit pas");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        envoi.shutdown().await.expect("un envoi entier passe pour refusé");
        tokio::time::timeout(delai, reception).await.expect("la réception attend toujours").unwrap();
        // L'empreinte est lue depuis longtemps quand le dernier octet est compté, un instant avant le renoncement.
        donner_l_empreinte(&mut controle, [7; 32]).await;
        let (jamais, mut tours) = (std::sync::atomic::AtomicBool::new(false), 0);
        inb.received.store(8, std::sync::atomic::Ordering::SeqCst);
        let attente = super::attendre_les_octets(&inb, &chez_nous, &mut r, &jamais, |_| {
            tours += 1;
            if tours == 10 {
                inb.received.store(9, std::sync::atomic::Ordering::SeqCst);
                controle.reset(0u32.into());
            }
        });
        assert_eq!(tokio::time::timeout(delai, attente).await, Ok(Ok([7; 32])), "un fichier entier est jeté");
        a.close().await;
        b.close().await;
    }

    /// Un fichier reçu en entier est relu avant d'être gardé, et « Annuler » arrête aussi cette relecture.
    #[tokio::test]
    async fn la_relecture_d_un_fichier_recu_s_annule() {
        use sha2::Digest;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-relecture");
        let (fichier, voulu) = (d.0.join("x.incomplet"), d.0.join("x"));
        std::fs::write(&fichier, b"neuf mots").unwrap();
        let (bon, autre) = (sha2::Sha256::digest(b"neuf mots").into(), sha2::Sha256::digest(b"autre").into());
        for (empreinte, clic, attendu) in [(autre, false, "corrompu"), (bon, true, "annulee"), (autre, true, "annulee")] {
            let annulee = Arc::new(std::sync::atomic::AtomicBool::new(clic));
            let relus = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let avance = Arc::clone(&relus);
            let issue = super::verifier_le_recu(&fichier, "x", &empreinte, &annulee, move |n| avance.store(n, std::sync::atomic::Ordering::SeqCst)).await;
            assert_eq!((issue, relus.load(std::sync::atomic::Ordering::SeqCst)), (Err(attendu), if clic { 0 } else { 9 }), "clic {clic}");
            assert!(!voulu.exists(), "{attendu} : il a déjà le nom d'un fichier entier");
        }
        let jamais = Arc::default();
        assert_eq!(super::verifier_le_recu(&fichier, "x", &bon, &jamais, |_| {}).await, Ok(voulu.clone()));
        assert!(!fichier.exists() && std::fs::read(&voulu).unwrap() == b"neuf mots");
        assert_eq!(super::verifier_le_recu(&fichier, "x", &bon, &jamais, |_| {}).await, Err("ecriture"), "disparu : rien ne dit qu'il était faux");
        // Effacé à la main à la fin de sa relecture : il était bon, mais il n'est plus là.
        std::fs::write(&fichier, b"neuf mots").unwrap();
        let efface = fichier.clone();
        let issue = super::verifier_le_recu(&fichier, "x", &bon, &jamais, move |_| std::fs::remove_file(&efface).unwrap()).await;
        assert_eq!(issue, Err("ecriture"), "« reçu », alors que rien n'est là");
    }

    /// Un « Annuler » des derniers instants, que les tranches n'ont pas vu : tout est arrivé, le pair a le fichier, « annulé » serait faux.
    /// Si la fermeture bloque, il vaut encore.
    #[tokio::test]
    async fn annuler_ne_vaut_plus_une_fois_tout_arrive() {
        use tokio::io::AsyncWriteExt;
        let annule = std::sync::atomic::AtomicBool::new(true);
        super::clore(&mut tokio::io::sink(), &annule).await.expect("« annulé », alors que le pair a le fichier");
        let (tuyau, _bouche) = tokio::io::duplex(1);
        let mut bloque = tokio::io::BufWriter::new(tuyau);
        bloque.write_all(b"xx").await.unwrap(); // gardé là : le vider, avant de fermer, bloquera
        let issue = tokio::time::timeout(std::time::Duration::from_secs(10), super::clore(&mut bloque, &annule)).await;
        assert_eq!(issue.expect("« Annuler » attend toujours").unwrap_err().to_string(), "annulé");
    }

    /// Un fichier reçu prend son nom sans rien écraser, même si un antivirus le tient un instant, même au bout d'un chemin de plus de
    /// 260 caractères. Tenu pour de bon, il reste, entier, sous son nom provisoire : c'est ce chemin-là qui est rendu.
    #[cfg(windows)]
    #[tokio::test]
    async fn un_fichier_verifie_prend_son_nom_sans_rien_ecraser() {
        use std::os::windows::fs::OpenOptionsExt;
        let racine = crate::dossier_de_test::DossierDeTest::neuf("gl-nommer");
        let d = racine.0.join("a".repeat(150)).join("b".repeat(150));
        std::fs::create_dir_all(&d).unwrap();
        let (provisoire, pris) = (d.join("photo.jpg.incomplet"), d.join("photo.jpg"));
        std::fs::write(&pris, b"le mien").unwrap();
        let ouvert = std::fs::OpenOptions::new().read(true).share_mode(0).open(&pris).unwrap(); // un nom pris, même tenu, se saute
        // Lisible par les autres, comme sous un antivirus, mais ni renommable ni supprimable.
        let tenir = || std::fs::OpenOptions::new().read(true).share_mode(1).open(&provisoire).unwrap();
        for (tenu, attendu) in [(None, "photo (1).jpg"), (Some(400), "photo (2).jpg"), (Some(60_000), "photo.jpg.incomplet")] {
            std::fs::write(&provisoire, b"recu").unwrap();
            let relache = tenu.map(|ms| {
                let prise = tenir();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                    drop(prise);
                })
            });
            // Fermé pendant l'attente, ghost link laisserait le dossier tel quel : jamais de fichier vide sous le vrai nom.
            let vides = || std::fs::read_dir(&d).unwrap().filter(|f| f.as_ref().unwrap().metadata().is_ok_and(|m| m.len() == 0)).count();
            let mut nommage = std::pin::pin!(super::nommer(&provisoire, "photo.jpg"));
            let nomme = loop {
                tokio::select! {
                    n = &mut nommage => break n,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(10)) => assert_eq!(vides(), 0, "un fichier vide sous le vrai nom"),
                }
            };
            if let Some(tache) = relache {
                tache.abort();
                let _ = tache.await;
            }
            assert_eq!(nomme, Some(d.join(attendu)), "tenu {tenu:?} ms");
            assert_eq!(std::fs::read(d.join(attendu)).unwrap(), b"recu");
        }
        drop(ouvert);
        let mut restes: Vec<_> = std::fs::read_dir(&d).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        restes.sort();
        assert_eq!(restes, ["photo (1).jpg", "photo (2).jpg", "photo.jpg", "photo.jpg.incomplet"]);
        assert_eq!(std::fs::read(&pris).unwrap(), b"le mien");
    }

    /// Le vrai envoi d'un fichier de groupe vers la vraie réception, sur une vraie liaison : il arrive entier, de
    /// l'octet unique aux quatre flux, et l'expéditeur le sait.
    #[tokio::test]
    async fn un_fichier_de_groupe_arrive_entier() {
        use tokio::io::AsyncReadExt;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-groupe-entier");
        let (s, settings, en_cours) = (Arc::new(Collecteur::default()), super::Settings::default(), super::Inbounds::default());
        let recus = d.0.join("recus");
        std::fs::create_dir(&recus).unwrap();
        super::poser_dossier_en_memoire(&settings, Some(recus.clone()));
        // Le tri des flux de `run_mesh_conn`, réduit aux deux qui comptent ici, pour voir les transferts inscrits.
        let (s2, settings2, en_cours2) = (s.clone(), settings.clone(), en_cours.clone());
        let tri = tokio::spawn(async move {
            while let Ok((mut w, mut r)) = chez_nous.accept_bi().await {
                let (s, settings, lien, en_cours) = (s2.clone(), settings2.clone(), chez_nous.clone(), en_cours2.clone());
                tokio::spawn(async move {
                    match r.read_u8().await.unwrap() {
                        super::GKIND_GFILE => super::recv_gfile(&*s, &settings, "ami", &lien, &mut w, &mut r, &en_cours).await.unwrap(),
                        super::GKIND_GFDATA => super::recevoir_tranche(&mut r, &en_cours).await,
                        autre => assert_eq!(autre, crate::tunnel::cadence::KIND_CELLULE), // un leurre, toutes les 500 ms
                    }
                });
            }
        });
        for (tour, taille) in [0, 1, 3, super::CHUNK, 9 * super::CHUNK + 5].into_iter().enumerate() {
            let octets: Vec<u8> = (0..taille).map(|i| (i % 251) as u8).collect();
            let (original, nom) = (d.0.join("original"), format!("recu-{taille}.bin"));
            std::fs::write(&original, &octets).unwrap();
            let fichier = a_envoyer(&original, &nom, taille);
            let envoi = super::send_one_gfile(&chez_lui, &fichier);
            let accord = async {
                let offre = evenements(&s, 3 * tour + 1).await[3 * tour].clone();
                assert_eq!(offre.0, "ghost-grecv-offer");
                super::respond_gfile(&settings, offre.1["id"].as_u64().unwrap(), true);
            };
            let (envoye, ()) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, accord) }).await.expect("bloqué");
            envoye.unwrap();
            let fin = evenements(&s, 3 * tour + 3).await[3 * tour + 2].clone();
            assert_eq!(fin.0, "ghost-grecv-done", "{taille} octets : {}", fin.1);
            assert!(std::fs::read(recus.join(&nom)).unwrap() == octets, "{taille} octets : contenu différent");
            assert_eq!(fin.1["path"], recus.join(&nom).to_str().unwrap(), "le chemin montré n'est pas le sien");
            #[cfg(windows)]
            assert!(std::fs::read_to_string(recus.join(format!("{nom}:Zone.Identifier"))).unwrap().contains("ZoneId=3"), "la marque n'a pas suivi le nom");
            assert!(settings.was_received(&recus.join(&nom)), "{taille} octets : son aperçu serait refusé");
            assert!(en_cours.lock().unwrap().is_empty(), "{taille} octets : toujours inscrit");
        }
        // Fichier raccourci pendant l'envoi : l'expéditeur renonce, et son contact l'apprend tout de suite au lieu d'attendre cinq minutes.
        let (court, vus) = (d.0.join("court"), s.0.lock().unwrap().len());
        std::fs::write(&court, b"court").unwrap();
        let fichier = a_envoyer(&court, "court.bin", 3 * super::CHUNK);
        let envoi = super::send_one_gfile(&chez_lui, &fichier);
        let accord = async { super::respond_gfile(&settings, evenements(&s, vus + 1).await[vus].1["id"].as_u64().unwrap(), true) };
        let (envoye, ()) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, accord) }).await.expect("bloqué");
        assert!(envoye.is_err());
        let fin = evenements(&s, vus + 3).await[vus + 2..].to_vec();
        assert!(fin.len() == 1 && fin[0].0 == "ghost-grecv-corrupt" && fin[0].1["raison"] == "expediteur", "{fin:?}");
        assert!(std::fs::read_dir(&recus).unwrap().count() == 5 && en_cours.lock().unwrap().is_empty(), "un morceau est resté");
        tri.abort();
        a.close().await;
        b.close().await;
    }

    /// Un transfert de `taille` octets en cours sous le numéro 7, dans un fichier neuf plein de points.
    async fn transfert_en_cours(fichier: &std::path::Path, taille: usize) -> (super::Inbounds, Arc<super::Inbound>) {
        std::fs::write(fichier, vec![b'.'; taille]).unwrap();
        let ouvert = tokio::fs::OpenOptions::new().write(true).open(fichier).await.unwrap();
        let inb = Arc::new(super::Inbound::neuf(Some(ouvert), taille as u64));
        let en_cours = super::Inbounds::default();
        en_cours.lock().unwrap().insert(7, inb.clone());
        (en_cours, inb)
    }

    fn tranche(offset: u64, len: u64, octets: &[u8]) -> Vec<u8> {
        [&7u64.to_be_bytes(), &offset.to_be_bytes(), &len.to_be_bytes(), octets].concat()
    }

    /// Une tranche n'écrit que dans la taille acceptée : ni au-delà, ni à une position arbitraire, ni après un débordement.
    #[tokio::test]
    async fn une_tranche_hors_du_fichier_accepte_n_ecrit_rien() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-tranche");
        let fichier = d.0.join("x");
        for (offset, len, attendu) in [
            (0, 8, "XXXXXXXX"),
            (0, 3, "XXX....."),
            (5, 3, ".....XXX"),
            (8, 0, "........"),
            (0, 9, "........"),
            (8, 1, "........"),
            (7, 2, "........"),
            (1 << 40, 1, "........"),
            (u64::MAX, 1, "........"),
            (1, u64::MAX, "........"),
            (u64::MAX, u64::MAX, "........"),
        ] {
            let (en_cours, inb) = transfert_en_cours(&fichier, 8).await;
            super::recevoir_tranche(&mut &tranche(offset, len, &[b'X'; 64])[..], &en_cours).await;
            tokio::io::AsyncWriteExt::flush(inb.file.lock().await.as_mut().unwrap()).await.unwrap();
            assert_eq!(String::from_utf8(std::fs::read(&fichier).unwrap()).unwrap(), attendu, "tranche {offset}+{len}");
            let recus = attendu.bytes().filter(|o| *o == b'X').count() as u64;
            assert_eq!(inb.received.load(std::sync::atomic::Ordering::SeqCst), recus, "tranche {offset}+{len}");
        }
    }

    /// Les octets arrivent dès l'accord, avant que le fichier existe : leurs flux attendent un disque long à répondre, bien au-delà des
    /// 10 s laissées à un transfert inconnu. Si le fichier ne peut pas être créé, ils se ferment aussitôt. Horloge simulée.
    #[tokio::test(start_paused = true)]
    async fn les_octets_attendent_que_le_fichier_soit_cree() {
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-veille");
        let (en_cours, inb) = transfert_en_cours(&d.0.join("x"), 3).await;
        let mut verrou = inb.file.lock().await;
        let fichier = verrou.take(); // la création est en cours
        let en_cours2 = en_cours.clone();
        let flux = tokio::spawn(async move { super::recevoir_tranche(&mut &tranche(0, 3, b"abc")[..], &en_cours2).await });
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert!(!flux.is_finished(), "les octets n'attendent pas");
        *verrou = fichier;
        drop(verrou);
        flux.await.unwrap();
        assert_eq!(inb.received.load(std::sync::atomic::Ordering::SeqCst), 3);

        let (debut, octets) = (tokio::time::Instant::now(), tranche(0, 3, b"abc"));
        let (reglages, mut flux, mut tardif) = (super::Settings::default(), &octets[..], &octets[..]);
        super::poser_dossier_en_memoire(&reglages, Some(d.0.join("absent")));
        en_cours.lock().unwrap().clear(); // chaque réception s'inscrit elle-même
        let ensemble = async { tokio::join!(super::ouvrir_reception(&en_cours, 7, &reglages, "y", 3), super::recevoir_tranche(&mut flux, &en_cours)) };
        assert!(ensemble.await.0.is_err());
        super::recevoir_tranche(&mut tardif, &en_cours).await; // le cas courant : l'accord fait l'aller-retour, le disque a déjà refusé
        assert!(debut.elapsed() < std::time::Duration::from_secs(1), "l'expéditeur attend pour rien");

        super::poser_dossier_en_memoire(&reglages, Some(d.0.clone()));
        en_cours.lock().unwrap().clear();
        let mut ouverture = std::pin::pin!(super::ouvrir_reception(&en_cours, 7, &reglages, "z", 3));
        let en_creation = std::future::poll_fn(|cx| std::task::Poll::Ready(std::future::Future::poll(ouverture.as_mut(), cx).is_pending())).await;
        assert!(en_creation && en_cours.lock().unwrap().contains_key(&7), "transfert inconnu tant que son fichier n'existe pas");
        let (inb, dest, _) = ouverture.await.unwrap();
        super::recevoir_tranche(&mut &tranche(0, 3, b"abc")[..], &en_cours).await;
        assert_eq!((inb.received.load(std::sync::atomic::Ordering::SeqCst), dest), (3, d.0.join("z.incomplet")));
    }

    /// Le fichier est complet, vérifié, annoncé « reçu » : un flux de données resté ouvert ne peut plus le changer, même
    /// s'il attendait déjà la suite de ses octets.
    #[tokio::test]
    async fn un_fichier_recu_ne_change_plus() {
        use tokio::io::AsyncWriteExt;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let (mut envoi, _retour) = chez_lui.open_bi().await.unwrap();
        envoi.write_all(&[1]).await.unwrap();
        let (_w, mut controle) = chez_nous.accept_bi().await.unwrap();
        tokio::io::AsyncReadExt::read_u8(&mut controle).await.unwrap();
        donner_l_empreinte(&mut envoi, [7; 32]).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-change-plus");
        let fichier = d.0.join("x");
        let (en_cours, inb) = transfert_en_cours(&fichier, 4).await;
        // Ce flux annonce tout le fichier, et retient ses octets.
        let (mut pair, mut flux) = tokio::io::duplex(64);
        pair.write_all(&tranche(0, 4, b"")).await.unwrap();
        let en_cours2 = en_cours.clone();
        let retenue = tokio::spawn(async move { super::recevoir_tranche(&mut flux, &en_cours2).await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        super::recevoir_tranche(&mut &tranche(0, 4, b"sain")[..], &en_cours).await;
        let annulee = std::sync::atomic::AtomicBool::new(false);
        let attente = super::attendre_les_octets(&inb, &chez_nous, &mut controle, &annulee, |_| {});
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(5), attente).await, Ok(Ok([7; 32])));
        assert_eq!(std::fs::read(&fichier).unwrap(), b"sain");
        // Ce flux ne garde pas non plus le fichier ouvert, ce qu'il ferait jusqu'à ses derniers octets, plus bas : une autre
        // application peut le prendre pour elle seule.
        #[cfg(windows)]
        {
            let fichier = fichier.clone();
            tokio::task::spawn_blocking(move || crate::dossier_de_test::verrouiller(&fichier)).await.expect("tenu par un flux de données");
        }
        pair.write_all(b"MAL!").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), retenue).await.expect("ce flux ne se termine pas").unwrap();
        assert_eq!(std::fs::read(&fichier).unwrap(), b"sain", "changé après avoir été vérifié");
        a.close().await;
        b.close().await;
    }

    /// « Annuler » pendant que l'offre attend chez le pair : l'envoi s'arrête tout de suite. Avant, le bouton restait
    /// sans effet jusqu'à la réponse, 120 s au plus. Horloge simulée.
    #[tokio::test(start_paused = true)]
    async fn annuler_une_offre_n_attend_pas_la_reponse_du_pair() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let secondes = std::time::Duration::from_secs;
        let plein = "espace disque insuffisant chez le pair pour ce fichier";
        for (reponse, attendu) in [(Some(1), Ok(())), (Some(0), Err("refusé par le pair")), (Some(2), Err(plein)), (None, Err("annulé"))] {
            let ((mut pair, mut flux), annule) = (tokio::io::duplex(16), AtomicBool::new(false));
            let ensuite = async {
                tokio::time::sleep(secondes(5)).await;
                match reponse {
                    Some(octet) => tokio::io::AsyncWriteExt::write_u8(&mut pair, octet).await.unwrap(),
                    None => annule.store(true, Ordering::SeqCst),
                }
            };
            let accord = tokio::time::timeout(secondes(6), super::sauf_annulation(&annule, super::attendre_l_accord(&mut flux)));
            let (issue, ()) = tokio::join!(accord, ensuite);
            let issue = issue.unwrap_or_else(|_| panic!("{reponse:?} : attend encore le pair"));
            assert_eq!(issue.map_err(|e| e.to_string()), attendu.map_err(str::to_string));
        }
        // Les deux au même instant : annulé, aucun octet ne part.
        let (mut pair, mut flux) = tokio::io::duplex(16);
        tokio::io::AsyncWriteExt::write_u8(&mut pair, 1).await.unwrap();
        let issue = super::sauf_annulation(&AtomicBool::new(true), super::attendre_l_accord(&mut flux)).await;
        assert_eq!(issue.unwrap_err().to_string(), "annulé");
    }

    /// L'utilisateur accepte, mais l'expéditeur n'est plus au bout du flux : rien ne viendra, et il l'apprend
    /// au lieu d'attendre. Aucun fichier n'est créé.
    #[tokio::test]
    async fn un_accord_qui_ne_part_pas_se_dit() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (_chez_lui, lien) = relier(&a, &b).await;
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        let (tache, flux) = offrir(&s, &settings, &lien, "parti").await;
        let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
        drop(flux);
        super::respond_gfile(&settings, id, true);
        assert!(tokio::time::timeout(std::time::Duration::from_secs(10), tache).await.expect("attend toujours").unwrap().is_ok());
        assert_eq!(s.0.lock().unwrap()[1..], [fin_d_offre("ghost-grecv-rejected", id, "parti", false)]);
        a.close().await;
        b.close().await;
    }

    /// L'expéditeur s'en va juste après l'accord : plus rien n'arrivera, et l'utilisateur l'apprend en quelques
    /// secondes, pas après les cinq minutes laissées à une pause du réseau. Rien ne reste dans son dossier.
    #[tokio::test]
    async fn un_fichier_accepte_dont_l_expediteur_part_n_attend_pas_cinq_minutes() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-accepte-parti");
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        super::poser_dossier_en_memoire(&settings, Some(d.0.clone()));
        let (tache, _flux) = offrir(&s, &settings, &chez_nous, "parti").await;
        let id = evenements(&s, 1).await[0].1["id"].as_u64().unwrap();
        super::respond_gfile(&settings, id, true);
        evenements(&s, 2).await;
        chez_lui.close(0u32.into(), b"bye");
        let fini = tokio::time::timeout(std::time::Duration::from_secs(30), tache).await.expect("attend encore un expéditeur parti");
        assert!(fini.unwrap().is_ok());
        let dit: Vec<String> = s.0.lock().unwrap().iter().map(|(nom, _)| nom.clone()).collect();
        assert_eq!(dit, ["ghost-grecv-offer", "ghost-grecv-start", "ghost-grecv-corrupt"]);
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0, "un morceau de fichier est resté");
        a.close().await;
        b.close().await;
    }

    /// Ce que l'expéditeur lit et ce que l'interface apprend, selon la réponse. Horloge simulée : sans
    /// réponse, l'offre attend 120 s, puis se retire sans être dite refusée.
    #[tokio::test(start_paused = true)]
    async fn une_offre_sans_reponse_n_est_pas_dite_refusee() {
        use tokio::io::AsyncReadExt;
        for (reponse, octet) in [(Some(true), 1), (Some(false), 0), (None, 0)] {
            let (s, offres) = (Collecteur::default(), super::Offres::default());
            let (offre, canal) = offres.inscrire(&s, "pair", "a.txt", "ghost-recv-rejected").unwrap();
            let id = offre.id;
            let (mut chez_lui, mut chez_nous) = tokio::io::duplex(16);
            let clic = async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Some(r) = reponse {
                    offres.repondre(id, r);
                }
            };
            let debut = tokio::time::Instant::now();
            let (envoie, ()) = tokio::join!(offre.conclure(canal, std::future::pending(), &mut chez_nous), clic);
            assert_eq!(debut.elapsed().as_secs(), if reponse.is_some() { 1 } else { 120 }, "{reponse:?}");
            assert_eq!((envoie, chez_lui.read_u8().await.unwrap()), (reponse == Some(true), octet), "{reponse:?}");
            let attendu = if envoie { vec![] } else { vec![fin_d_offre("ghost-recv-rejected", id, "pair", reponse == Some(false))] };
            assert_eq!(*s.0.lock().unwrap(), attendu, "{reponse:?}");
        }
    }

    /// Un pair qui retient l'écriture du refus ne garde ni la bannière, ni une place parmi ses offres.
    #[tokio::test(start_paused = true)]
    async fn un_pair_qui_retient_le_refus_ne_retient_pas_l_offre() {
        let (s, offres) = (Collecteur::default(), super::Offres::default());
        let (offre, canal) = offres.inscrire(&s, "pair", "a.txt", "ghost-grecv-rejected").unwrap();
        let id = offre.id;
        let (_chez_lui, mut chez_nous) = tokio::io::duplex(1);
        tokio::io::AsyncWriteExt::write_all(&mut chez_nous, &[9]).await.unwrap(); // le flux est plein
        // Épinglée ici : regardée pendant qu'elle est retenue, avant que sa fin ne range tout.
        let mut attente = std::pin::pin!(offre.conclure(canal, std::future::pending(), &mut chez_nous));
        assert!(tokio::time::timeout(std::time::Duration::from_secs(300), attente.as_mut()).await.is_err(), "le banc ne retient pas l'écriture");
        assert_eq!(*s.0.lock().unwrap(), [fin_d_offre("ghost-grecv-rejected", id, "pair", false)]);
        let suivantes: Vec<_> = (0..20).map_while(|_| offres.inscrire(&s, "pair", "a.txt", "ghost-grecv-rejected")).collect();
        assert_eq!(suivantes.len(), super::MAX_OFFRES_PAR_PAIR);
    }

    /// L'accord donné à l'instant où l'expéditeur s'en va n'est jamais perdu sans un mot : arrivé avec le
    /// départ, il compte ; un rien plus tard, l'interface apprend que l'offre n'attendait plus.
    #[tokio::test]
    async fn un_accord_donne_quand_l_expediteur_s_en_va_n_est_pas_perdu() {
        let delai = std::time::Duration::from_secs(5);
        let (s, offres) = (Collecteur::default(), super::Offres::default());
        let (_chez_lui, mut chez_nous) = tokio::io::duplex(16);
        let (offre, canal) = offres.inscrire(&s, "pair", "a.txt", "ghost-grecv-rejected").unwrap();
        offres.repondre(offre.id, true);
        let ensemble = offre.conclure(canal, std::future::ready(()), &mut chez_nous);
        assert_eq!(tokio::time::timeout(delai, ensemble).await, Ok(true), "le clic est perdu");
        assert!(s.0.lock().unwrap().is_empty());

        let (offre, canal) = offres.inscrire(&s, "pair", "a.txt", "ghost-grecv-rejected").unwrap();
        let id = offre.id;
        let parti = async { offres.repondre(id, true) }; // le clic tombe pendant que le départ est constaté
        let trop_tard = offre.conclure(canal, parti, &mut chez_nous);
        assert_eq!(tokio::time::timeout(delai, trop_tard).await, Ok(false));
        assert_eq!(*s.0.lock().unwrap(), [fin_d_offre("ghost-grecv-rejected", id, "pair", false)]);
    }

    /// Une réception finie sans fichier : l'interface reçoit la raison. Tous les octets étaient là : corrompu.
    #[test]
    fn une_reception_sans_un_octet_n_est_pas_dite_annulee() {
        for raison in ["annulee", "expediteur", "inactivite", "coupure", "ecriture"] {
            assert_eq!(super::fin_sans_fichier("a.pdf", raison), ("ghost-recv-cancel", serde_json::json!({ "name": "a.pdf", "raison": raison })));
        }
        assert_eq!(super::fin_sans_fichier("a.pdf", "corrompu"), ("ghost-recv-corrupt", serde_json::json!({ "name": "a.pdf" })));
    }

    /// Une réception acceptée attend cinq minutes sans un octet, comptées depuis le dernier arrivé ; dix secondes
    /// une fois la liaison fermée, comptées depuis sa fermeture. À deux comme au groupe.
    #[test]
    fn une_reception_attend_cinq_minutes_ou_dix_secondes_apres_la_coupure() {
        let t = std::time::Instant::now();
        let a = |s: u64| t + std::time::Duration::from_secs(s);
        let mut attente = super::AttenteOctets::depuis(t);
        assert_eq!(attente.abandon(0, false, a(299)), None);
        assert_eq!(attente.abandon(7, false, a(299)), None, "un octet arrive");
        assert_eq!(attente.abandon(7, false, a(598)), None);
        assert_eq!(attente.abandon(7, false, a(599)), Some("inactivite"));
        // Fermée après quatre minutes de silence : ce qui est déjà arrivé a encore dix secondes pour s'écrire.
        let mut attente = super::AttenteOctets::depuis(t);
        assert_eq!(attente.abandon(0, true, a(240)), None);
        assert_eq!(attente.abandon(7, true, a(249)), None, "il s'écrit encore");
        assert_eq!(attente.abandon(7, true, a(258)), None);
        assert_eq!(attente.abandon(7, true, a(259)), Some("coupure"));
    }

    // ---- En-têtes laissés en plan ----

    /// Une coupure réseau plus courte que l'inactivité QUIC ne fait pas passer un flux pour muet.
    #[test]
    fn un_en_tete_s_attend_plus_longtemps_que_dure_une_coupure() {
        assert!(super::DELAI_ENTETE >= super::INACTIVITE_MAX_QUIC + std::time::Duration::from_secs(30));
    }

    /// RÉGRESSION (audit 2026-11) : un flux ouvert puis laissé muet gardait sa tâche (et sa place
    /// parmi les 100 flux de la connexion) tant que celle-ci vivait. Chaque lecteur de fil, avec le
    /// début d'un en-tête que le pair ne finit jamais. Horloge simulée.
    #[tokio::test(start_paused = true)]
    async fn po_e4_un_en_tete_laisse_en_plan_est_abandonne() {
        use tokio::io::AsyncWriteExt;
        let quota = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (mut sans_delai, mut images) = (Vec::new(), Vec::new());
        macro_rules! laisser_en_plan {
            ($nom:literal, $debut:expr, $r:ident => $lecture:expr) => {{
                let (mut w, mut $r) = tokio::io::duplex(1024);
                w.write_all($debut).await.unwrap();
                let lu = tokio::time::timeout(std::time::Duration::from_secs(600), $lecture).await;
                if lu.is_err() {
                    sans_delai.push($nom);
                }
                lu.ok()
            }};
        }
        assert!(laisser_en_plan!("type de flux", &[], r => super::lire_type(&mut r)).flatten().is_none());
        let _ = laisser_en_plan!("offre de fichier", &[0; 9], r => super::lire_entete_offre(&mut r));
        let _ = laisser_en_plan!("données de fichier", &[0; 23], r => super::lire_entete_donnees(&mut r));
        let _ = laisser_en_plan!("signal WebRTC", &[0, 0, 0, 9, b'{'], r => super::lire_message_groupe(super::GKIND_SIGNAL, &mut r));
        let nom_seul = [0, 1, b'A', 0];
        images.push(laisser_en_plan!("champs d'image", &nom_seul, r => super::lire_image_1a1(&mut r, &quota)).map(|r| r.map(|_| ())));
        let sans_taille = [&[0, 1, b'A', 0, 1, b'B', 0, 9][..], b"image/png", &[0, 0, 0]].concat();
        images.push(laisser_en_plan!("taille d'image", &sans_taille, r => super::lire_image_1a1(&mut r, &quota)).map(|r| r.map(|_| ())));
        images.push(laisser_en_plan!("groupe d'image", &[0], r => super::lire_image_groupe(&mut r, &quota)).map(|r| r.map(|_| ())));
        assert!(sans_delai.is_empty(), "lus sans délai : {sans_delai:?}");
        // L'abandon d'une image est un refus de ghost link : il se dit, comme les autres.
        for i in images {
            assert_eq!(super::extraire_refus(&i.unwrap().unwrap_err()), Some(super::RefusImage::TropLente));
        }
    }

    // ---- Refus d'image entrante : dit à l'utilisateur, sans le noyer ----

    /// Seul un refus VOLONTAIRE (limite de ghost link) mérite d'être dit à l'utilisateur ; une
    /// coupure réseau en pleine image, non. Avant : aucun refus n'était dit, nulle part.
    #[tokio::test]
    async fn un_refus_d_image_se_distingue_d_une_coupure_reseau() {
        // Budget GLOBAL partagé avec la campagne de fuzz des images : un à la fois.
        let _verrou = super::fuzz::VERROU_BUDGET_IMAGES.lock().await;
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        let quota = || -> Arc<AtomicU64> { Arc::new(AtomicU64::new(0)) };

        // Trop grande : 9 Mio annoncés (maximum 8), puis 0 octet.
        for annonce in [9u32 * 1024 * 1024, 0] {
            let (mut w, mut r) = tokio::io::duplex(64);
            w.write_all(&annonce.to_be_bytes()).await.unwrap();
            let e = super::read_img_bytes(&mut r, &quota()).await.err().expect("refusée");
            assert_eq!(super::extraire_refus(&e), Some(super::RefusImage::TropGrande), "annonce de {annonce} o");
        }

        // Trop d'images en vol : la connexion tient déjà 24 Mio (une image de 8 Mio réservée x3).
        let q = quota();
        let huit = (8u32 * 1024 * 1024).to_be_bytes();
        let (mut w1, mut r1) = tokio::io::duplex(64);
        w1.write_all(&huit).await.unwrap();
        let q1 = q.clone();
        let tenue = tokio::spawn(async move { super::read_img_bytes(&mut r1, &q1).await.map(|(b, _g)| b.len()) });
        let t = std::time::Instant::now();
        while q.load(SeqCst) < super::MAX_IMG_PAR_CONNEXION {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "réservation jamais prise");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let (mut w2, mut r2) = tokio::io::duplex(64);
        w2.write_all(&huit).await.unwrap();
        let e = super::read_img_bytes(&mut r2, &q).await.err().expect("refusée");
        assert_eq!(super::extraire_refus(&e), Some(super::RefusImage::TropEnVol));
        drop(w1);
        let _ = tenue.await;

        // Coupure réseau : 1024 octets annoncés, 10 reçus, puis le flux se ferme. Erreur, mais PAS un refus.
        let (mut w3, mut r3) = tokio::io::duplex(4096);
        w3.write_all(&1024u32.to_be_bytes()).await.unwrap();
        w3.write_all(&[1u8; 10]).await.unwrap();
        drop(w3);
        let e = super::read_img_bytes(&mut r3, &quota()).await.err().expect("coupée");
        assert_eq!(super::extraire_refus(&e), None, "une coupure n'est pas un refus : {e}");
    }

    /// Un pair qui enchaîne les images refusées ne doit pas inonder l'interface : au plus un
    /// signalement par fenêtre, et un signalement étouffé ne repousse pas la fenêtre.
    #[test]
    fn les_refus_signales_sont_espaces() {
        use std::time::{Duration, Instant};
        let (t0, dix) = (Instant::now(), Duration::from_secs(10));
        let mut dernier = None;
        assert!(super::doit_signaler(&mut dernier, t0, dix), "le premier est dit");
        assert!(!super::doit_signaler(&mut dernier, t0 + Duration::from_secs(3), dix));
        assert!(!super::doit_signaler(&mut dernier, t0 + Duration::from_millis(9_900), dix));
        assert!(super::doit_signaler(&mut dernier, t0 + dix, dix), "la fenêtre court depuis le dernier signalement DIT");
        assert!(!super::doit_signaler(&mut dernier, t0 + dix + Duration::from_secs(1), dix));
    }

    // ---- Couche 6 : les petits messages passent par les cellules ----

    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;

    /// Accueil réduit au chemin des cellules, tel que le font `run_conn` (session : `contexte`) et
    /// `run_mesh_conn` (groupe : `None`) : les événements arrivent dans le `Collecteur` rendu.
    fn accueillir_les_cellules(lien: &crate::tunnel::Lien, contexte: Option<Arc<super::ContexteSession>>) -> Arc<Collecteur> {
        let vers = Arc::new(Collecteur::default());
        accueillir_vers(lien, contexte, Arc::clone(&vers));
        vers
    }

    /// Le même accueil, vers un `Collecteur` donné (celui du masque de ce côté, par exemple).
    fn accueillir_vers(lien: &crate::tunnel::Lien, contexte: Option<Arc<super::ContexteSession>>, vers: Arc<Collecteur>) {
        let lien = lien.clone();
        tokio::spawn(async move {
            let de = lien.remote_id().to_string();
            while let Ok((send, mut recv)) = lien.accept_bi().await {
                let (lien, vers, de, contexte) = (lien.clone(), Arc::clone(&vers), de.clone(), contexte.clone());
                tokio::spawn(async move {
                    let mut kind = [0u8; 1];
                    if recv.read_exact(&mut kind).await.is_ok() && kind[0] == super::KIND_CELLULE {
                        super::accueillir_cellule(&*vers, &lien, &de, send, &mut recv, contexte.as_deref()).await;
                    }
                });
            }
        });
    }

    /// Le contexte que `run_conn` donne aux flux de cette session.
    fn contexte_de(lien: &crate::tunnel::Lien, masques: &Arc<super::Masques>) -> Arc<super::ContexteSession> {
        Arc::new(super::ContexteSession {
            masques: Arc::clone(masques),
            pair: *lien.remote_id().as_bytes(),
            identifie: lien.mode() == crate::tunnel::poignee::Mode::Identifie,
            refus_dit: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Gestionnaire jamais activé : `new` ne touche pas au disque, et un lien anonyme ne s'en sert pas.
    fn masques_inertes() -> Arc<super::Masques> {
        Arc::new(super::Masques::new(std::env::temp_dir().join("gl-net-masques")))
    }

    /// Session anonyme : le contexte d'un lien sans masque.
    fn session(lien: &crate::tunnel::Lien) -> Option<Arc<super::ContexteSession>> {
        Some(contexte_de(lien, &masques_inertes()))
    }

    /// Les événements reçus, une fois qu'il y en a au moins `n` (ou après 5 s).
    async fn evenements(c: &Collecteur, n: usize) -> Vec<(String, serde_json::Value)> {
        for _ in 0..200 {
            if c.0.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        c.0.lock().unwrap().clone()
    }

    fn cellules(c: &std::sync::atomic::AtomicU64) -> u64 {
        c.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Attend un leurre sur ce lien : un créneau passe toutes les 500 ms, mais une machine chargée peut
    /// en rater plusieurs. Faux après 10 s.
    async fn se_couvre(lien: &crate::tunnel::Lien) -> bool {
        for _ in 0..400 {
            if cellules(&lien.cadence().leurres) > 0 {
                return true;
            }
            pause(25).await;
        }
        false
    }

    /// Chat, demandes d'ami et signaux d'appel d'une session : les événements d'avant, dans l'ordre
    /// d'envoi, mais ils voyagent en cellules. Celui qui reçoit un message couvre son sens.
    #[tokio::test]
    async fn p8_les_messages_de_la_session_passent_par_les_cellules() {
        let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        let (la, lb) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
        let (chez_b, _chez_a) = (accueillir_les_cellules(&lb, session(&lb)), accueillir_les_cellules(&la, session(&la)));
        let slot: super::Slot = Arc::new(super::Mutex::new(super::ConnState { generation: 1, conn: Some(la.clone()), via_eph: false }));
        let (collecteur, masques) = (Arc::new(Collecteur::default()), masques_inertes());
        super::send_chat(&*collecteur, &slot, &masques, "Ana", "salut").await.unwrap();
        let permanent = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
        super::send_freq(&slot, "Ana", &permanent).await.unwrap();
        super::send_call_start(&slot).await.unwrap();
        super::send_call_stop(&slot).await.unwrap();
        // Enregistré, un code qui n'en est pas un ferait refuser toute la liste d'amis : il vaut un code absent.
        super::send_faccept(&slot, "Ana", &"x".repeat(200)).await.unwrap();
        let de_a = a.id().to_string();
        let attendus = vec![
            ("ghost-chat".to_string(), serde_json::json!({ "name": "Ana", "text": "salut", "masque": "sans" })),
            ("ghost-freq".to_string(), serde_json::json!({ "name": "Ana", "code": permanent, "from": de_a })),
            ("ghost-call-start".to_string(), serde_json::json!({})),
            ("ghost-call-stop".to_string(), serde_json::json!({})),
            ("ghost-faccept".to_string(), serde_json::json!({ "name": "Ana", "code": "", "from": de_a })),
        ];
        assert_eq!(evenements(&chez_b, attendus.len()).await, attendus);
        assert!(cellules(&la.cadence().parties) >= 3, "les messages ne sont pas partis en cellules");
        let (parties, leurres) = (cellules(&lb.cadence().parties), cellules(&lb.cadence().leurres));
        assert!(leurres >= 1 && parties == leurres, "celui qui reçoit doit couvrir son sens ({parties} cellules, {leurres} leurres)");
        // Ce que le pair refuserait de lire est refusé à l'envoi, où l'erreur se voit.
        assert!(super::send_chat(&*collecteur, &slot, &masques, "Ana", &"x".repeat(super::CHAT_MAX + 1)).await.is_err());
        assert!(super::send_chat(&*collecteur, &slot, &masques, &"n".repeat(70_000), "salut").await.is_err());
        // Session fermée : l'échec de l'envoi se voit aussi.
        la.close(0u32.into(), b"fin");
        tokio::time::timeout(std::time::Duration::from_secs(10), lb.closed()).await.unwrap();
        assert!(super::send_chat(&*collecteur, &slot, &masques, "Ana", "trop tard").await.is_err());
        assert!(collecteur.0.lock().unwrap().is_empty(), "un lien anonyme ne dit rien du masque");
        a.close().await;
        b.close().await;
    }

    /// Ce qu'écrit un envoi de groupe est exactement ce que relit `lire_message_groupe`, et ce que
    /// le lecteur refuserait est refusé à l'écriture.
    #[tokio::test]
    async fn p8_toute_trame_de_groupe_ecrite_se_relit() {
        use super::MessageGroupe as M;
        let s = |t: &str| t.to_string();
        for m in [
            M::Chat { gid: s("g1"), auteur: s("Ana"), texte: s("salut à tous") },
            M::Invitation { gid: s("g1"), nom: s("Projet"), membres: s("a,b,c") },
            M::Appel { gid: s("g1") },
            M::Signal { donnees: s("{\"sdp\":1}") },
            M::Membres { gid: s("g1"), nom: s("Projet"), membres: s("a,b") },
            M::Exclusion { gid: s("g1"), cible: s("c"), votant: s("a") },
            M::PresenceVocale { gid: s("g1"), en_appel: true },
            M::PresenceVocale { gid: s(""), en_appel: false },
        ] {
            let t = m.trame().unwrap();
            let mut corps = &t[1..];
            let relu = super::lire_message_groupe(t[0], &mut corps).await.expect("type connu").expect("trame lisible");
            assert_eq!(relu, m);
            assert!(corps.is_empty(), "octets en trop après {m:?}");
        }
        assert!(M::Chat { gid: s("g"), auteur: s("a"), texte: "x".repeat(super::LP32_MAX) }.trame().is_ok());
        assert!(M::Chat { gid: s("g"), auteur: s("a"), texte: "x".repeat(super::LP32_MAX + 1) }.trame().is_err());
        assert!(M::Appel { gid: "x".repeat(65_535) }.trame().is_ok());
        assert!(M::Appel { gid: "x".repeat(65_536) }.trame().is_err());
        // Une image part en une écriture : l'en-tête que relit `lire_image_1a1`, puis les octets.
        let image = super::trame_image(super::KIND_IMG, &["Ana", "chat.png", "image/png"], &[1, 2, 3]).unwrap();
        let mut corps = &image[1..];
        let (auteur, nom, mime, octets, _budget) = super::lire_image_1a1(&mut corps, &Arc::new(AtomicU64::new(0))).await.unwrap();
        assert_eq!((auteur.as_str(), nom.as_str(), mime.as_str(), &octets[..]), ("Ana", "chat.png", "image/png", &[1u8, 2, 3][..]));
        assert!(super::trame_image(super::KIND_IMG, &["a", "b", "c"], &vec![0u8; super::MAX_IMG_WIRE + 1]).is_err());
    }

    /// Un message de groupe part en cellules vers chaque membre en ligne, tous en même temps, et
    /// arrive avec l'identité authentifiée de l'émetteur. Le signal WebRTC n'y passe pas.
    #[tokio::test]
    async fn p8_les_messages_de_groupe_passent_par_les_cellules() {
        use super::MessageGroupe as M;
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let (vers_b, chez_b) = relier(&a, &b).await;
        let (vers_c, chez_c) = relier(&a, &c).await;
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
        assert!(super::mesh_admit(&mesh, &idc, &vers_c, true, &ida).is_some());
        let (recu_b, recu_c) = (accueillir_les_cellules(&chez_b, None), accueillir_les_cellules(&chez_c, None));
        let _retours = (accueillir_les_cellules(&vers_b, None), accueillir_les_cellules(&vers_c, None));
        let membres = vec![idb.clone(), format!(" {idc} "), "absent".to_string()];
        let s = |t: &str| t.to_string();
        let debut = std::time::Instant::now();
        super::diffuser(&mesh, &membres, M::Chat { gid: s("g1"), auteur: s("Ana"), texte: s("salut") }.trame().unwrap(), true).await.unwrap();
        for en_appel in [true, false, true] {
            super::diffuser(&mesh, &membres, M::PresenceVocale { gid: s("g1"), en_appel }.trame().unwrap(), false).await.unwrap();
        }
        // Sous couverture, chaque diffusion attend un créneau (500 ms) : 1,5 s si les deux liens sont
        // servis ensemble, 3 s s'ils l'étaient l'un après l'autre.
        assert!(debut.elapsed() < std::time::Duration::from_millis(2_400), "liens servis l'un après l'autre : {:?}", debut.elapsed());
        for recu in [&recu_b, &recu_c] {
            let ev = evenements(recu, 4).await;
            assert_eq!(ev.len(), 4, "{ev:?}");
            assert_eq!(ev[0], ("ghost-gchat".to_string(), serde_json::json!({ "group": "g1", "author": "Ana", "text": "salut", "from": ida })));
            assert_eq!(ev[1], ("ghost-voice-presence".to_string(), serde_json::json!({ "group": "g1", "code": ida, "inCall": true })));
            assert_eq!((&ev[2].1["inCall"], &ev[3].1["inCall"]), (&serde_json::json!(false), &serde_json::json!(true)));
        }
        // Celui qui reçoit un message de groupe couvre son sens.
        assert!(cellules(&chez_b.cadence().leurres) >= 1);
        // Un signal WebRTC glissé dans une cellule est ignoré (il a son propre flux).
        super::diffuser(&mesh, &membres, M::Signal { donnees: s("sdp") }.trame().unwrap(), false).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(recu_b.0.lock().unwrap().len(), 4);
        // Personne en ligne : rien à faire, pas une erreur.
        assert!(super::diffuser(&mesh, &[s("absent")], M::Appel { gid: s("g1") }.trame().unwrap(), true).await.is_ok());
        // Les liens sont tombés : l'échec se voit.
        vers_b.close(0u32.into(), b"fin");
        vers_c.close(0u32.into(), b"fin");
        tokio::time::timeout(std::time::Duration::from_secs(10), chez_c.closed()).await.unwrap();
        assert!(super::diffuser(&mesh, &membres, M::Appel { gid: s("g1") }.trame().unwrap(), true).await.is_err());
        a.close().await;
        b.close().await;
        c.close().await;
    }

    /// Un message reçu dans un groupe lance la couverture vers TOUS ses membres en ligne, pas
    /// seulement vers celui qui a écrit : le premier message de chacun ne se voit plus.
    #[tokio::test]
    async fn p8_un_message_de_groupe_couvre_tous_les_liens_du_groupe() {
        let (a, b, c, d) = (ep_local().await, ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc, idd) = (a.id().to_string(), b.id().to_string(), c.id().to_string(), d.id().to_string());
        let (vers_b, chez_b) = relier(&a, &b).await;
        let (vers_c, chez_c) = relier(&a, &c).await;
        let (vers_d, chez_d) = relier(&a, &d).await;
        let mesh = super::Mesh::default();
        for (id, lien) in [(&idb, &vers_b), (&idc, &vers_c), (&idd, &vers_d)] {
            assert!(super::mesh_admit(&mesh, id, lien, true, &ida).is_some());
        }
        let _accueils = [&chez_b, &chez_c, &chez_d].map(|l| accueillir_les_cellules(l, None));
        super::couvrir_le_groupe(&mesh, &[idb.clone(), idc.clone()]);
        assert!(se_couvre(&vers_b).await && se_couvre(&vers_c).await, "liens du groupe non couverts");
        pause(200).await;
        assert_eq!(cellules(&vers_d.cadence().parties), 0, "un lien hors du groupe ne doit rien émettre");
        for e in [a, b, c, d] {
            e.close().await;
        }
    }

    /// Le maillage reste « au mieux » : un membre injoignable n'empêche pas la diffusion de réussir
    /// chez les autres, et ne la fait pas passer pour un échec.
    #[tokio::test]
    async fn p8_un_membre_injoignable_ne_fait_pas_echouer_la_diffusion() {
        use super::MessageGroupe as M;
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let (vers_b, chez_b) = relier(&a, &b).await;
        let (vers_c, chez_c) = relier(&a, &c).await;
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
        assert!(super::mesh_admit(&mesh, &idc, &vers_c, true, &ida).is_some());
        let recu_b = accueillir_les_cellules(&chez_b, None);
        vers_c.close(0u32.into(), b"fin");
        tokio::time::timeout(std::time::Duration::from_secs(10), chez_c.closed()).await.unwrap();
        let remise = super::diffuser(&mesh, &[idb.clone(), idc.clone()], M::Appel { gid: "g1".to_string() }.trame().unwrap(), false).await.expect("remis à b : ce n'est pas un échec");
        assert_eq!((remise.atteints, remise.pertes), (1, super::Pertes { manques: vec![idc], incertains: vec![] }));
        assert_eq!(evenements(&recu_b, 1).await, [("ghost-gcall".to_string(), serde_json::json!({ "group": "g1", "from": ida }))]);
        for e in [a, b, c] {
            e.close().await;
        }
    }

    /// Parti chez un membre dont la liaison tombe avant qu'il ait lu : sa bulle le dira. Une trame de service n'attend pas.
    #[tokio::test]
    async fn un_message_de_groupe_perdu_en_route_se_sait() {
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let ((vers_b, chez_b), (vers_c, chez_c)) = (relier(&a, &b).await, relier(&a, &c).await);
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
        assert!(super::mesh_admit(&mesh, &idc, &vers_c, true, &ida).is_some());
        let (_accueil, membres) = (accueillir_les_cellules(&chez_b, None), [idb, idc.clone()]);
        let appel = super::MessageGroupe::Appel { gid: "g1".into() }.trame().unwrap();
        let service = super::diffuser(&mesh, &membres, appel, false);
        let service = tokio::time::timeout(std::time::Duration::from_secs(5), service).await.expect("attend une lecture").unwrap();
        assert_eq!((service.atteints, service.pertes), (2, super::Pertes::default()));
        let texte = super::MessageGroupe::Chat { gid: "g1".into(), auteur: "Ana".into(), texte: "salut".into() }.trame().unwrap();
        let coupure = async {
            let _tenu = chez_c.connexion().accept_bi().await.unwrap(); // arrivé sur son PC, jamais lu
            pause(1500).await;
            chez_c.close(0u32.into(), b"fin");
        };
        let (remise, ()) = tokio::join!(super::diffuser(&mesh, &membres, texte, true), coupure);
        let remise = remise.expect("b l'a lu : ce n'est pas un échec");
        assert_eq!((remise.atteints, remise.pertes), (2, super::Pertes { manques: vec![], incertains: vec![idc] }));
        for e in [a, b, c] {
            e.close().await;
        }
    }

    /// Un message que l'utilisateur écrit au groupe, texte ou image, est envoyé s'il est parti chez au
    /// moins un membre, et les membres reliés qui ne l'ont pas sont nommés. Parti chez personne, c'est
    /// une erreur, la même pour les deux : il s'affichait comme envoyé alors que personne ne l'avait. Elle
    /// nomme « N'accepter que mes amis appairés » si ce réglage laisse un ami du groupe non relié. Les
    /// trames de service, elles, n'attendent personne (`diffuser`).
    #[tokio::test]
    async fn un_message_de_groupe_arrive_chez_personne_n_est_pas_envoye() {
        let (a, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (ida, idb, idc) = (a.id().to_string(), b.id().to_string(), c.id().to_string());
        let ((s, _garde), r) = (coffre_avec("message", &b, &c).await, super::Settings::default());
        let ((vers_b, chez_b), (vers_c, chez_c)) = (relier(&a, &b).await, relier(&a, &c).await);
        let mesh = super::Mesh::default();
        assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
        assert!(super::mesh_admit(&mesh, &idc, &vers_c, true, &ida).is_some());
        let texte = || super::MessageGroupe::Chat { gid: "g1".into(), auteur: "Ana".into(), texte: "salut".into() }.trame().unwrap();
        let image = super::trame_image(super::GKIND_GIMG, &["g1", "Ana", "x.png", "image/png"], &[1, 2, 3]).unwrap();
        super::appliquer_amis(&r, vec![idb.clone(), idc.clone()]);
        let envoyer = async |membres: &[String]| {
            let issues = [super::diffuser_texte(&mesh, &r, &s, membres, texte()).await, super::diffuser_image(&mesh, &r, &s, membres, image.clone()).await];
            issues.map(|i| i.map_err(|e| e.to_string()))
        };
        let _accueils = [accueillir_les_cellules(&chez_b, None), accueillir_les_cellules(&chez_c, None)];

        let personne = Err("personne d'autre n'est relié à toi".to_string());
        assert_eq!(envoyer(&["absent".to_string()]).await, [personne.clone(), personne], "personne de relié");
        let membres = [idb.clone(), idc.clone()];
        assert_eq!(envoyer(&membres).await, [Ok(super::Pertes::default()), Ok(super::Pertes::default())]);
        vers_c.close(0u32.into(), b"fin");
        tokio::time::timeout(std::time::Duration::from_secs(10), chez_c.closed()).await.unwrap();
        let c_manque = Ok(super::Pertes { manques: vec![idc.clone()], incertains: vec![] });
        assert_eq!(envoyer(&membres).await, [c_manque.clone(), c_manque], "b les a reçus, c non");
        vers_b.close(0u32.into(), b"fin");
        tokio::time::timeout(std::time::Duration::from_secs(10), chez_b.closed()).await.unwrap();
        for (issue, quoi) in envoyer(&membres).await.into_iter().zip(["texte", "image"]) {
            assert!(issue.as_ref().is_err_and(|e| e.starts_with("message non remis au groupe : ")), "{quoi} : {issue:?}");
        }

        // b, seulement épinglé, est en ligne, mais le réglage l'a fait sortir du maillage.
        s.set_appaires_seulement(true).await.unwrap();
        mesh.lock().unwrap().clear();
        for issue in envoyer(&membres).await {
            assert_eq!(issue, Err("personne d'autre n'est relié à toi ; tu n'acceptes que tes amis appairés (Réglages), et un membre ne l'est pas".to_string()));
        }
        for e in [a, b, c] {
            e.close().await;
        }
    }

    /// Chaque message de l'utilisateur reçu SEUL (chat, demande d'ami, acceptation) lance la
    /// couverture de notre sens ; un signal d'appel, non. Sans cela, la ligne dirait qui écrit.
    #[tokio::test]
    async fn p8_chaque_message_recu_de_la_session_lance_la_couverture() {
        for quoi in 0..4 {
            let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
            let (la, lb) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
            let chez_b = accueillir_les_cellules(&lb, session(&lb));
            let slot: super::Slot = Arc::new(super::Mutex::new(super::ConnState { generation: 1, conn: Some(la.clone()), via_eph: false }));
            match quoi {
                0 => drop(super::send_chat(&Muet, &slot, &masques_inertes(), "Ana", "salut").await.unwrap()),
                1 => super::send_freq(&slot, "Ana", "code").await.unwrap(),
                2 => super::send_faccept(&slot, "Ana", "code").await.unwrap(),
                _ => super::send_call_start(&slot).await.unwrap(),
            }
            assert_eq!(evenements(&chez_b, 1).await.len(), 1, "message {quoi} jamais arrivé");
            if quoi < 3 {
                assert!(se_couvre(&lb).await, "message {quoi} reçu sans couvrir notre sens");
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                assert_eq!(cellules(&lb.cadence().leurres), 0, "un signal d'appel ne lance pas la couverture");
            }
            a.close().await;
            b.close().await;
        }
    }

    /// Chaque message de l'utilisateur ENVOYÉ seul (chat, demande d'ami, acceptation, image) lance
    /// la couverture de notre sens ; un signal d'appel, non (trame de service). Sans cela, le premier
    /// message partirait seul sur une ligne muette.
    #[tokio::test]
    async fn p8_chaque_message_envoye_seul_lance_la_couverture() {
        for quoi in 0..5 {
            let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
            let (la, lb) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
            let _chez_b = accueillir_les_cellules(&lb, session(&lb));
            let slot: super::Slot = Arc::new(super::Mutex::new(super::ConnState { generation: 1, conn: Some(la.clone()), via_eph: false }));
            match quoi {
                0 => drop(super::send_chat(&Muet, &slot, &masques_inertes(), "Ana", "salut").await.unwrap()),
                1 => super::send_freq(&slot, "Ana", "code").await.unwrap(),
                2 => super::send_faccept(&slot, "Ana", "code").await.unwrap(),
                3 => super::send_img(&slot, "Ana", "x.png", "image/png", &[1, 2, 3]).await.unwrap(),
                _ => super::send_call_start(&slot).await.unwrap(),
            }
            if quoi < 4 {
                assert!(se_couvre(&la).await, "message {quoi} envoyé sans couvrir notre sens");
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                assert_eq!(cellules(&la.cadence().leurres), 0, "un signal d'appel ne lance pas la couverture");
            }
            a.close().await;
            b.close().await;
        }
    }

    /// En groupe, seul un message de chat reçu lance la couverture de notre sens. Invitation, appel,
    /// liste des membres, vote et présence vocale sont des trames de service : la balise vocale d'une
    /// seconde tiendrait sinon la couverture allumée sur chaque lien pendant tout un appel.
    #[tokio::test]
    async fn p8_en_groupe_seul_un_chat_recu_lance_la_couverture() {
        use super::MessageGroupe as M;
        let g = || "g1".to_string();
        let messages = [
            M::Chat { gid: g(), auteur: "Ana".to_string(), texte: "salut".to_string() },
            M::Invitation { gid: g(), nom: "G".to_string(), membres: "x".to_string() },
            M::Appel { gid: g() },
            M::Membres { gid: g(), nom: "G".to_string(), membres: "x".to_string() },
            M::Exclusion { gid: g(), cible: "x".to_string(), votant: "y".to_string() },
            M::PresenceVocale { gid: g(), en_appel: true },
        ];
        for (i, m) in messages.into_iter().enumerate() {
            let (a, b) = (ep_local().await, ep_local().await);
            let (ida, idb) = (a.id().to_string(), b.id().to_string());
            let (vers_b, chez_b) = relier(&a, &b).await;
            let mesh = super::Mesh::default();
            assert!(super::mesh_admit(&mesh, &idb, &vers_b, true, &ida).is_some());
            let recu = accueillir_les_cellules(&chez_b, None);
            super::diffuser(&mesh, &[idb.clone()], m.trame().unwrap(), false).await.unwrap();
            assert_eq!(evenements(&recu, 1).await.len(), 1, "message {i} jamais arrivé");
            if i == 0 {
                assert!(se_couvre(&chez_b).await, "chat de groupe reçu sans couvrir notre sens");
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                assert_eq!(cellules(&chez_b.cadence().leurres), 0, "la trame de service {i} a lancé la couverture");
            }
            a.close().await;
            b.close().await;
        }
    }

    // ---- Couche 5 : le masque jetable sur de vraies connexions locales ----

    use crate::masque::format::{KIND_MASQUE, KIND_MASQUE_DEFI, KIND_MASQUE_STATUT, L_ETAT};
    use crate::masque::tests::{cote_net, CoteNet, Horloge};
    use crate::masque::{Avis, FileSortie, Protection};
    use crate::tunnel::etat::code_de;

    type Gardes = Option<(super::GardeTache, crate::masque::GardeSession)>;

    /// Deux pairs reliés en identifié, chacun avec son gestionnaire activé (sans masque) et son collecteur.
    struct Duo {
        a: iroh::Endpoint,
        b: iroh::Endpoint,
        la: crate::tunnel::Lien,
        lb: crate::tunnel::Lien,
        ca: CoteNet,
        cb: CoteNet,
        h: Horloge,
        col_a: Arc<Collecteur>,
        col_b: Arc<Collecteur>,
        slot_a: super::Slot,
        slot_b: super::Slot,
    }

    fn slot_de(lien: &crate::tunnel::Lien) -> super::Slot {
        Arc::new(super::Mutex::new(super::ConnState { generation: 1, conn: Some(lien.clone()), via_eph: false }))
    }

    fn id(e: &iroh::Endpoint) -> [u8; 32] {
        *e.id().as_bytes()
    }

    async fn duo() -> Duo {
        let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        let (la, lb) = crate::tunnel::lien::relier_identifie(&a, &b, super::ALPN).await;
        let h = Horloge::neuve();
        let (ca, cb) = (cote_net(id(&a), id(&b), 1, &h).await, cote_net(id(&b), id(&a), 2, &h).await);
        let (slot_a, slot_b) = (slot_de(&la), slot_de(&lb));
        Duo { a, b, la, lb, ca, cb, h, col_a: Arc::default(), col_b: Arc::default(), slot_a, slot_b }
    }

    impl Duo {
        /// Ce que fait `run_conn` de chaque côté : le masque, puis l'accueil des flux.
        async fn demarrer(&self) -> (Gardes, Gardes) {
            (self.demarrer_a().await, self.demarrer_b().await)
        }
        async fn demarrer_a(&self) -> Gardes {
            let g = super::demarrer_masque(self.col_a.clone(), &self.ca.m(), &self.la).await;
            accueillir_vers(&self.la, Some(contexte_de(&self.la, &self.ca.m())), self.col_a.clone());
            g
        }
        async fn demarrer_b(&self) -> Gardes {
            let g = super::demarrer_masque(self.col_b.clone(), &self.cb.m(), &self.lb).await;
            accueillir_vers(&self.lb, Some(contexte_de(&self.lb, &self.cb.m())), self.col_b.clone());
            g
        }
        async fn prets(&self) {
            assert!(attendre(&self.col_a, |e| quoi(e, "pret")).await, "A jamais prêt : {:?}", self.col_a.0.lock().unwrap());
            assert!(attendre(&self.col_b, |e| quoi(e, "pret")).await, "B jamais prêt : {:?}", self.col_b.0.lock().unwrap());
        }
        async fn fermer(self) {
            self.a.close().await;
            self.b.close().await;
        }
    }

    fn quoi(e: &(String, serde_json::Value), q: &str) -> bool {
        e.0 == "ghost-masque" && e.1["quoi"] == q
    }

    /// Vrai dès qu'un événement reçu vérifie `f` (10 s au plus).
    async fn attendre(c: &Collecteur, f: impl Fn(&(String, serde_json::Value)) -> bool) -> bool {
        for _ in 0..400 {
            if c.0.lock().unwrap().iter().any(&f) {
                return true;
            }
            pause(25).await;
        }
        false
    }

    fn compter(c: &Collecteur, f: impl Fn(&(String, serde_json::Value)) -> bool) -> usize {
        c.0.lock().unwrap().iter().filter(|e| f(e)).count()
    }

    fn nommes(c: &Collecteur, nom: &str) -> Vec<serde_json::Value> {
        c.0.lock().unwrap().iter().filter(|e| e.0 == nom).map(|e| e.1.clone()).collect()
    }

    async fn pause(ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }

    /// Un texte envoyé sous masque arrive chez l'ami comme `ghost-chat-masque`, avec les champs du contrat.
    #[tokio::test]
    async fn p9_message_sous_masque_de_bout_en_bout() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let g = d.demarrer().await;
        assert!(g.0.is_some() && g.1.is_some(), "session identifiée : le masque démarre");
        d.prets().await;
        let envoye = super::send_chat(&*d.col_a, &d.slot_a, &d.ca.m(), "Ana", "salut").await.unwrap();
        assert_eq!((envoye.protection, envoye.numero), (Protection::Masque, Some(1)));
        assert!(attendre(&d.col_b, |e| e.0 == "ghost-chat-masque").await, "{:?}", d.col_b.0.lock().unwrap());
        let v = &nommes(&d.col_b, "ghost-chat-masque")[0];
        let cles: std::collections::BTreeSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(cles, ["envoyeLe", "manquants", "marqueEcrite", "num", "peer", "text"].into_iter().collect());
        assert_eq!(v["peer"], code_de(&id(&d.a)));
        assert_eq!((&v["text"], &v["num"], &v["manquants"]), (&serde_json::json!("salut"), &serde_json::json!(1), &serde_json::json!(0)));
        assert!(v["envoyeLe"].as_u64().is_some_and(|t| t > 1_600_000_000_000) && v["marqueEcrite"].is_boolean());
        assert!(nommes(&d.col_b, "ghost-chat").is_empty(), "rien par le chemin ordinaire");
        // Sérialisé pour l'interface : « masque » et le numéro.
        assert_eq!(serde_json::to_value(&envoye).unwrap(), serde_json::json!({ "protection": "masque", "numero": 1 }));
        d.fermer().await;
    }

    /// A exige le masque : un message ordinaire de B n'est pas affiché, A le dit, et B apprend le refus.
    #[tokio::test]
    async fn p9_kind_chat_d_un_ami_qui_exige_est_refuse() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let _g = d.demarrer().await;
        d.prets().await;
        let t = super::trame(super::KIND_CHAT, &[super::Champ::Court("Bob"), super::Champ::Long("en clair")]).unwrap();
        d.lb.envoyer_trame(&t, true).await.unwrap();
        assert!(attendre(&d.col_a, |e| quoi(e, "refus")).await, "{:?}", d.col_a.0.lock().unwrap());
        assert!(attendre(&d.col_b, |e| quoi(e, "refuse-par-l-ami")).await, "statut 6 jamais reçu : {:?}", d.col_b.0.lock().unwrap());
        assert!(nommes(&d.col_a, "ghost-chat").is_empty(), "le message refusé ne s'affiche pas");
        d.fermer().await;
    }

    /// Tant que l'ami n'a pas répondu, rien ne part : il n'a pas de masque (raison 1), ou il ne dit rien.
    #[tokio::test]
    async fn p9_envoi_refuse_tant_que_l_ami_n_a_pas_annonce() {
        let d = duo().await;
        d.ca.masque_seul(true, |_| {});
        let _g = d.demarrer().await;
        assert!(attendre(&d.col_a, |e| quoi(e, "absent") && e.1["raison"] == 1).await, "{:?}", d.col_a.0.lock().unwrap());
        let e = super::send_chat(&*d.col_a, &d.slot_a, &d.ca.m(), "Ana", "salut").await.err().expect("refusé");
        assert_eq!(e.to_string(), "MASQUE_ABSENT_CHEZ_L_AMI:1");
        pause(500).await;
        assert!(nommes(&d.col_b, "ghost-chat").is_empty() && nommes(&d.col_b, "ghost-chat-masque").is_empty());
        d.fermer().await;

        // B muet : il ne lit rien.
        let d = duo().await;
        d.ca.masque_seul(true, |_| {});
        let _g = d.demarrer_a().await;
        let e = super::send_chat(&*d.col_a, &d.slot_a, &d.ca.m(), "Ana", "salut").await.err().expect("refusé");
        assert_eq!(e.to_string(), "MASQUE_ATTENTE:");
        d.fermer().await;
    }

    /// Une session anonyme ne passe jamais par le masque, même entre deux pairs qui en ont un.
    #[tokio::test]
    async fn p9_session_anonyme_jamais_sous_masque() {
        let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        let (la, lb) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
        let h = Horloge::neuve();
        let (ca, cb) = (cote_net(id(&a), id(&b), 1, &h).await, cote_net(id(&b), id(&a), 2, &h).await);
        ca.masque_avec(&cb);
        let (col_a, col_b) = (Arc::new(Collecteur::default()), Arc::new(Collecteur::default()));
        assert!(super::demarrer_masque(col_a.clone(), &ca.m(), &la).await.is_none());
        assert!(super::demarrer_masque(col_b.clone(), &cb.m(), &lb).await.is_none());
        accueillir_vers(&lb, Some(contexte_de(&lb, &cb.m())), col_b.clone());
        let envoye = super::send_chat(&*col_a, &slot_de(&la), &ca.m(), "Ana", "salut").await.unwrap();
        assert_eq!((envoye.protection, envoye.numero), (Protection::Tunnel, None));
        assert!(attendre(&col_b, |e| e.0 == "ghost-chat").await);
        assert_eq!(nommes(&col_b, "ghost-chat"), [serde_json::json!({ "name": "Ana", "text": "salut", "masque": "sans" })]);
        assert_eq!(compter(&col_a, |e| e.0 == "ghost-masque") + compter(&col_b, |e| e.0 == "ghost-masque"), 0);
        assert_eq!(ca.sessions() + cb.sessions(), 0, "aucune session de masque");
        a.close().await;
        b.close().await;
    }

    /// Des trames 13 sur un lien anonyme ne s'affichent jamais ; l'avis est dit une seule fois.
    #[tokio::test]
    async fn p9_texte_sous_masque_en_session_anonyme_refuse_une_fois() {
        let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        let (la, lb) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
        let h = Horloge::neuve();
        let cb = cote_net(id(&b), id(&a), 2, &h).await;
        let col_b = Arc::new(Collecteur::default());
        accueillir_vers(&lb, Some(contexte_de(&lb, &cb.m())), col_b.clone());
        let mut faux = vec![0x33u8; 1 + 8 + 4 + 300 + 16];
        faux[0] = KIND_MASQUE;
        la.envoyer_trame(&faux, true).await.unwrap();
        la.envoyer_trame(&faux, true).await.unwrap();
        // Témoin d'ordre : les trames d'un lien arrivent dans l'ordre.
        let t = super::trame(super::KIND_CHAT, &[super::Champ::Court("Ana"), super::Champ::Long("témoin")]).unwrap();
        la.envoyer_trame(&t, true).await.unwrap();
        assert!(attendre(&col_b, |e| e.0 == "ghost-chat").await);
        let refus = nommes(&col_b, "ghost-masque");
        assert_eq!(refus.len(), 1, "{refus:?}");
        assert_eq!(refus[0]["quoi"], "refus");
        assert!(refus[0]["texte"].as_str().unwrap().contains("ouverte coffre fermé"), "{refus:?}");
        assert!(nommes(&col_b, "ghost-chat-masque").is_empty());
        assert_eq!(nommes(&col_b, "ghost-chat"), [serde_json::json!({ "name": "Ana", "text": "témoin", "masque": "sans" })]);
        a.close().await;
        b.close().await;
    }

    /// Les trames 13, 14 et 15 n'existent que dans les cellules d'une session : sur un flux direct, dans un
    /// groupe, elles sont ignorées.
    ///
    /// L'aiguillage des flux directs (`run_conn`, `run_mesh_conn`) est vérifié sur la source : elle dit qu'aucun autre
    /// type que ceux prévus n'y est lu. Le maillage, lui, est essayé en vrai : ces trames y arrivent en cellules jusqu'au
    /// vrai traitement des trames de groupe.
    #[tokio::test]
    async fn p9_trames_de_masque_ignorees_sur_un_flux_direct() {
        // Maillage : en cellule, ignorées ; la trame qui suit passe.
        let (a, b) = (ep_local().await, ep_local().await);
        let (vers_b, chez_b) = relier(&a, &b).await;
        let recu = accueillir_les_cellules(&chez_b, None);
        for k in [KIND_MASQUE, KIND_MASQUE_DEFI, KIND_MASQUE_STATUT] {
            vers_b.envoyer_trame(&[k; 64], true).await.unwrap();
        }
        let appel = super::MessageGroupe::Appel { gid: "g1".to_string() }.trame().unwrap();
        vers_b.envoyer_trame(&appel, false).await.unwrap();
        assert_eq!(evenements(&recu, 1).await, [("ghost-gcall".to_string(), serde_json::json!({ "group": "g1", "from": a.id().to_string() }))]);
        a.close().await;
        b.close().await;

        // Le seul endroit du code de production qui nomme ces trames est la réception d'une session.
        let source = include_str!("net.rs");
        let production = &source[..source.find("\n#[cfg(test)]\nmod tests").unwrap()];
        let debut = production.find("async fn traiter_trame_session(").unwrap();
        let fin = debut + production[debut..].find("\n}\n").unwrap();
        for (i, _) in production.match_indices("KIND_MASQUE") {
            let ligne = production[..i].rsplit('\n').next().unwrap_or("");
            assert!((debut..fin).contains(&i) || ligne.starts_with("use "), "trame de masque nommée hors de traiter_trame_session (octet {i})");
        }

        // Flux directs : chaque aiguillage ne compare le premier octet qu'aux types qu'il sert ; tout autre
        // type, 13 à 15 compris, sort sans être lu.
        let aiguillages: [(&str, &[&str], &[&str]); 2] = [
            ("async fn run_conn(", &["KIND_CELLULE", "KIND_IMG", "KIND_HELLO", "KIND_FDATA"], &["KIND_FILE"]),
            ("async fn run_mesh_conn(", &["KIND_CELLULE", "GKIND_SIGNAL", "GKIND_GIMG", "GKIND_GFILE", "GKIND_GFDATA"], &[]),
        ];
        let mot = |c: char| c.is_alphanumeric() || c == '_';
        for (f, egaux, differents) in aiguillages {
            let debut = production.find(f).unwrap_or_else(|| panic!("{f} introuvable"));
            let corps = &production[debut..debut + production[debut..].find("\n}\n").unwrap()];
            let mut vus = Vec::new();
            for (i, _) in corps.match_indices("kind") {
                if corps[..i].chars().next_back().is_some_and(mot) || corps[i + 4..].chars().next().is_some_and(mot) {
                    continue;
                }
                let suite = &corps[i + 4..];
                if suite.starts_with(") = lire_type(") {
                    continue;
                }
                let (op, reste) = suite.split_at(suite.len().min(4));
                let nom: String = reste.chars().take_while(|&c| mot(c)).collect();
                let admis = match op {
                    " == " => egaux.contains(&nom.as_str()),
                    " != " => differents.contains(&nom.as_str()),
                    _ => false,
                };
                assert!(admis, "{f} : comparaison du type de flux non prévue : « kind{op}{nom} »");
                vus.push(nom);
            }
            assert_eq!(vus.len(), egaux.len() + differents.len(), "{f} : {vus:?}");
        }
    }

    // ---- Fichiers à deux : le vrai `send_file`, face à la vraie boucle de session ----

    /// Deux sessions face à face, menées par `run_conn` comme dans l'application : A envoie, B range ce qu'il accepte dans `recus`.
    struct Sessions {
        d: Duo,
        dossier: crate::dossier_de_test::DossierDeTest,
        recus: std::path::PathBuf,
        slot_a: super::Slot,
        chez_b: super::Settings,
        annule_a: Arc<std::sync::atomic::AtomicBool>,
        annule_b: Arc<std::sync::atomic::AtomicBool>,
    }

    async fn sessions(nom: &str) -> Sessions {
        let (d, dossier) = (duo().await, crate::dossier_de_test::DossierDeTest::neuf(nom));
        let (recus, chez_b) = (dossier.0.join("recus"), super::Settings::default());
        std::fs::create_dir(&recus).unwrap();
        super::poser_dossier_en_memoire(&chez_b, Some(recus.clone()));
        let s = Sessions { d, dossier, recus, slot_a: Default::default(), chez_b, annule_a: Arc::default(), annule_b: Arc::default() };
        tokio::spawn(super::run_conn(s.d.col_a.clone(), s.slot_a.clone(), Arc::default(), Default::default(), s.d.la.clone(), false, s.d.ca.m(), sans_coffre(), None));
        tokio::spawn(super::run_conn(s.d.col_b.clone(), Default::default(), s.annule_b.clone(), s.chez_b.clone(), s.d.lb.clone(), false, s.d.cb.m(), sans_coffre(), None));
        // La vraie poignée de main : B répond, donc sa boucle tourne ; `send_file` passe par la session de A.
        super::poignee_de_main(&s.d.la).await.unwrap();
        assert!(attendre(&s.d.col_a, |e| e.0 == "ghost-connected").await);
        s
    }

    impl Sessions {
        fn vus(&self, nom: &str) -> usize {
            nommes(&self.d.col_b, nom).len()
        }
        /// L'événement `nom` qui vient chez B après les `deja` premiers.
        async fn suivant(&self, nom: &str, deja: usize) -> serde_json::Value {
            for _ in 0..1200 {
                if let Some(v) = nommes(&self.d.col_b, nom).into_iter().nth(deja) {
                    return v;
                }
                pause(25).await;
            }
            panic!("« {nom} » attendu : {:?}", self.d.col_b.0.lock().unwrap());
        }
        /// A envoie ; B répond à l'offre, après `avant`.
        async fn envoyer(&self, fichier: &std::path::Path, avant: impl FnOnce(), accepte: bool) -> anyhow::Result<String> {
            let deja = self.vus("ghost-recv-offer");
            self.annule_a.store(false, std::sync::atomic::Ordering::SeqCst); // comme la commande de l'application
            let envoi = super::send_file(self.d.col_a.clone(), &self.slot_a, &self.annule_a, fichier.to_str().unwrap());
            let reponse = async {
                let offre = self.suivant("ghost-recv-offer", deja).await;
                assert_eq!(offre["dir"], self.recus.to_str().unwrap(), "l'accord doit dire où le fichier ira");
                avant();
                super::respond_file(&self.chez_b, offre["id"].as_u64().unwrap(), accepte);
            };
            tokio::time::timeout(std::time::Duration::from_secs(60), async { tokio::join!(envoi, reponse) }).await.expect("bloqué").0
        }
        /// Une offre faite à la main par A (`offrir_a_la_main`), acceptée par B.
        async fn offrir_et_accepter(&self, taille: u64, empreinte: [u8; 32]) -> (super::Envoi, super::Reception) {
            use tokio::io::AsyncReadExt;
            let deja = self.vus("ghost-recv-offer");
            let (mut w, mut r) = offrir_a_la_main(&self.d.la, super::KIND_FILE, taille).await;
            super::respond_file(&self.chez_b, self.suivant("ghost-recv-offer", deja).await["id"].as_u64().unwrap(), true);
            assert_eq!(r.read_u8().await.unwrap(), 1, "accord");
            donner_l_empreinte(&mut w, empreinte).await;
            (w, r)
        }
        fn ranges(&self) -> Vec<String> {
            let mut noms: Vec<_> = std::fs::read_dir(&self.recus).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
            noms.sort();
            noms
        }
    }

    /// Offre « a.txt », sous le numéro 7 : `taille` octets. Rend le flux qui porte l'offre.
    async fn offrir_a_la_main(lien: &crate::tunnel::Lien, genre: u8, taille: u64) -> (super::Envoi, super::Reception) {
        use tokio::io::AsyncWriteExt;
        let (mut w, r) = lien.open_bi().await.unwrap();
        w.write_all(&[&[genre][..], &7u64.to_be_bytes(), &[0, 5], b"a.txt", &taille.to_be_bytes(), &[4]].concat()).await.unwrap();
        (w, r)
    }

    /// Des octets du transfert 7.
    async fn verser(lien: &crate::tunnel::Lien, genre: u8, offset: u64, octets: &[u8]) {
        use tokio::io::AsyncWriteExt;
        let (mut w, _r) = lien.open_bi().await.unwrap();
        w.write_all(&[&[genre][..], &tranche(offset, octets.len() as u64, octets)].concat()).await.unwrap();
        w.shutdown().await.unwrap();
    }

    /// Les noms des événements qui parlent de ce fichier, sans les répétitions.
    fn suite(c: &Collecteur, fichier: &str) -> Vec<String> {
        let mut noms: Vec<_> = c.0.lock().unwrap().iter().filter(|e| e.1["name"] == fichier).map(|e| e.0.clone()).collect();
        noms.dedup();
        noms
    }

    /// Ce que l'expéditeur écrit après l'accord, sur le flux de son offre.
    async fn donner_l_empreinte(w: &mut super::Envoi, empreinte: [u8; 32]) {
        use tokio::io::AsyncWriteExt;
        w.write_all(&[&[0, 0, 1][..], &empreinte].concat()).await.unwrap();
        w.flush().await.unwrap();
    }

    fn a_envoyer(chemin: &std::path::Path, nom: &str, taille: usize) -> super::FichierDeGroupe {
        super::FichierDeGroupe { a_lire: Arc::new(super::ALire::Original(chemin.into())), nom: nom.into(), taille: taille as u64, empreinte: Default::default() }
    }

    /// Un fichier accepté arrive entier, de zéro octet aux quatre flux, et chacun des deux le suit d'un bout à l'autre. Refusé, rien
    /// n'est écrit et l'expéditeur le sait.
    #[tokio::test]
    async fn un_fichier_a_deux_arrive_entier() {
        let s = sessions("gl-a-deux").await;
        assert!(!s.d.la.conversation_notee() && !s.d.lb.conversation_notee(), "personne n'a encore rien échangé");
        for taille in [0, 1, 3, super::CHUNK, 9 * super::CHUNK + 5] {
            let octets: Vec<u8> = (0..taille).map(|i| (i % 251) as u8).collect();
            let nom = format!("recu-{taille}.bin");
            let (original, recu) = (s.dossier.0.join(&nom), s.recus.join(&nom));
            std::fs::write(&original, &octets).unwrap();
            let deja = s.vus("ghost-recv-done");
            assert_eq!(s.envoyer(&original, || {}, true).await.unwrap(), nom, "{taille} octets");
            let fin = s.suivant("ghost-recv-done", deja).await;
            assert!(std::fs::read(&recu).unwrap() == octets, "{taille} octets : contenu différent");
            assert_eq!((&fin["path"], &fin["size"]), (&recu.to_str().unwrap().into(), &taille.into()));
            assert_eq!((&fin["provisoire"], &fin["motw"]), (&false.into(), &true.into()), "il a pris son nom, et porte la marque d'Internet");
            assert_eq!(nommes(&s.d.col_b, "ghost-recv-offer").pop().unwrap()["size"], taille, "l'accord doit dire la taille");
            assert_eq!(nommes(&s.d.col_b, "ghost-recv-verifying").pop().unwrap()["done"], taille, "relu en entier");
            assert!(s.chez_b.was_received(&recu), "{taille} octets : son aperçu serait refusé");
            assert_eq!(suite(&s.d.col_a, &nom), ["ghost-send-await", "ghost-send-progress", "ghost-send-verifying"]);
            assert_eq!(suite(&s.d.col_b, &nom), ["ghost-recv-offer", "ghost-recv-start", "ghost-recv-progress", "ghost-recv-verifying", "ghost-recv-done"]);
        }
        assert!(s.d.la.conversation_notee() && s.d.lb.conversation_notee(), "la couverture démarre des deux côtés");
        let (refuse, avant) = (s.dossier.0.join("non.bin"), s.ranges());
        std::fs::write(&refuse, b"non merci").unwrap();
        assert_eq!(s.envoyer(&refuse, || {}, false).await.unwrap_err().to_string(), "refusé par le pair");
        assert_eq!(suite(&s.d.col_b, "non.bin"), ["ghost-recv-offer", "ghost-recv-rejected"]);
        assert_eq!((s.ranges(), avant.len()), (avant, 5), "un fichier refusé a laissé quelque chose");
        s.d.fermer().await;
    }

    /// « Annuler » arrête le transfert en cours des deux côtés, et le suivant passe. L'annulation de celui qui reçoit n'est levée que par
    /// son prochain accord, jamais par une offre.
    #[tokio::test]
    async fn un_transfert_annule_laisse_passer_le_suivant() {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::AsyncReadExt;
        let s = sessions("gl-annuler").await;
        let original = s.dossier.0.join("b.bin");
        std::fs::write(&original, b"neuf mots").unwrap();
        // L'expéditeur se ravise avant la réponse : l'offre disparaît de l'autre écran.
        let envoi = super::send_file(s.d.col_a.clone(), &s.slot_a, &s.annule_a, original.to_str().unwrap());
        let clic = async {
            let id = s.suivant("ghost-recv-offer", 0).await["id"].clone();
            s.annule_a.store(true, SeqCst);
            id
        };
        let (issue, id) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, clic) }).await.expect("bloqué");
        assert_eq!(issue.unwrap_err().to_string(), "annulé");
        let retrait = s.suivant("ghost-recv-rejected", 0).await;
        assert_eq!((&retrait["id"], &retrait["refusee"]), (&id, &false.into()));
        // Celui qui reçoit voit les octets arriver, puis arrête tout.
        let (_w, mut r) = s.offrir_et_accepter(6, [0; 32]).await;
        verser(&s.d.la, super::KIND_FDATA, 0, b"abc").await;
        assert!(attendre(&s.d.col_b, |e| e.0 == "ghost-recv-progress" && e.1["received"] == 3).await, "sa barre n'avance pas");
        assert_eq!(s.ranges(), ["a.txt.incomplet"]);
        s.annule_b.store(true, SeqCst);
        assert_eq!(s.suivant("ghost-recv-cancel", 0).await, serde_json::json!({ "name": "a.txt", "raison": "annulee" }));
        assert!(s.ranges().is_empty(), "un morceau est resté : {:?}", s.ranges());
        assert!(!r.read_u16().await.is_ok_and(|o| o == u16::from_be_bytes(*b"ok")), "annulé, et l'expéditeur le croit reçu");
        // Une offre que personne n'a acceptée ne lève pas cette annulation.
        let (w, _r) = offrir_a_la_main(&s.d.la, super::KIND_FILE, 6).await;
        s.suivant("ghost-recv-offer", 2).await;
        assert!(s.annule_b.load(SeqCst), "l'annulation a été levée par le pair");
        drop(w);
        assert_eq!(s.envoyer(&original, || {}, true).await.unwrap(), "b.bin");
        assert_eq!(s.ranges(), ["b.bin"]);
        s.d.fermer().await;
    }

    /// Ce qui n'est pas le fichier proposé n'est ni gardé ni annoncé reçu, et les deux l'apprennent sans attendre : contenu différent,
    /// fichier raccourci chez l'expéditeur pendant l'attente. Modifié d'ici l'accord, il part tel qu'il est alors : son empreinte n'est
    /// lue qu'à ce moment. Une place insuffisante est dite avant toute question.
    #[tokio::test]
    async fn a_deux_un_fichier_qui_n_est_pas_le_bon_n_est_pas_garde() {
        use tokio::io::AsyncReadExt;
        let s = sessions("gl-pas-le-bon").await;
        let (_w, mut r) = s.offrir_et_accepter(3, [0; 32]).await;
        verser(&s.d.la, super::KIND_FDATA, 0, b"abc").await;
        assert_eq!(s.suivant("ghost-recv-corrupt", 0).await, serde_json::json!({ "name": "a.txt" }));
        assert!(!r.read_u16().await.is_ok_and(|o| o == u16::from_be_bytes(*b"ok")), "l'expéditeur le croit reçu");

        let court = s.dossier.0.join("court.bin");
        std::fs::write(&court, vec![7; 3 * super::CHUNK]).unwrap();
        let raccourcir = || std::fs::write(&court, b"court").unwrap();
        assert!(s.envoyer(&court, raccourcir, true).await.unwrap_err().to_string().starts_with("lecture"));
        assert_eq!(s.suivant("ghost-recv-cancel", 0).await, serde_json::json!({ "name": "court.bin", "raison": "expediteur" }));

        let change = s.dossier.0.join("change.bin");
        std::fs::write(&change, b"avant").unwrap();
        s.envoyer(&change, || std::fs::write(&change, b"apres").unwrap(), true).await.unwrap();
        assert_eq!(std::fs::read(s.recus.join("change.bin")).unwrap(), b"apres");
        std::fs::remove_file(s.recus.join("change.bin")).unwrap();

        // Allongé d'ici l'accord (un journal, un téléchargement en cours) : ce qui était proposé arrive, entier et vérifié.
        let grandit = s.dossier.0.join("suivi.log");
        std::fs::write(&grandit, b"offert").unwrap();
        s.envoyer(&grandit, || std::fs::write(&grandit, b"offert, puis la suite").unwrap(), true).await.unwrap();
        assert_eq!(std::fs::read(s.recus.join("suivi.log")).unwrap(), b"offert");
        std::fs::remove_file(s.recus.join("suivi.log")).unwrap();

        // Gardé par un autre programme : dit tout de suite, sans déranger le destinataire.
        let tenu = s.dossier.0.join("tenu.bin");
        std::fs::write(&tenu, b"pris").unwrap();
        let _autre = std::os::windows::fs::OpenOptionsExt::share_mode(std::fs::OpenOptions::new().read(true), 0).open(&tenu).unwrap();
        let offres = nommes(&s.d.col_b, "ghost-recv-offer").len();
        let envoi = super::send_file(s.d.col_a.clone(), &s.slot_a, &s.annule_a, tenu.to_str().unwrap());
        let e = tokio::time::timeout(std::time::Duration::from_secs(10), envoi).await.expect("il attend l'accord").unwrap_err().to_string();
        assert!(e.starts_with("lecture du fichier impossible"), "{e}");
        assert_eq!(nommes(&s.d.col_b, "ghost-recv-offer").len(), offres, "proposé sans pouvoir être lu");

        let (_w, mut r) = offrir_a_la_main(&s.d.la, super::KIND_FILE, 1 << 60).await;
        assert_eq!(r.read_u8().await.unwrap(), 2, "place insuffisante");
        assert_eq!(s.suivant("ghost-recv-nospace", 0).await["size"], 1u64 << 60);
        assert!(s.ranges().is_empty() && s.vus("ghost-recv-done") == 2, "{:?}", s.ranges());
        s.d.fermer().await;
    }

    /// Tous les octets sont là, l'empreinte non : rien n'est encore annoncé reçu. Si l'expéditeur renonce alors, ou écrit autre chose,
    /// le fichier n'est pas gardé.
    #[tokio::test]
    async fn sans_son_empreinte_un_fichier_entier_n_est_pas_encore_recu() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let s = sessions("gl-sans-empreinte").await;
        for (deja, suite) in [(0, None), (1, Some(7u8))] {
            let (mut w, mut r) = offrir_a_la_main(&s.d.la, super::KIND_FILE, 3).await;
            super::respond_file(&s.chez_b, s.suivant("ghost-recv-offer", deja).await["id"].as_u64().unwrap(), true);
            assert_eq!(r.read_u8().await.unwrap(), 1, "accord");
            verser(&s.d.la, super::KIND_FDATA, 0, b"abc").await;
            assert!(attendre(&s.d.col_b, |e| e.0 == "ghost-recv-progress" && e.1["received"] == 3).await, "sa barre n'avance pas");
            w.write_all(&[0]).await.unwrap(); // un signe de vie n'est pas une empreinte
            pause(300).await;
            assert_eq!((s.ranges(), s.vus("ghost-recv-verifying")), (vec!["a.txt.incomplet".to_string()], 0));
            match suite {
                Some(octet) => w.write_all(&[octet]).await.unwrap(),
                None => w.reset(0u32.into()),
            }
            assert_eq!(s.suivant("ghost-recv-cancel", deja).await, serde_json::json!({ "name": "a.txt", "raison": "expediteur" }));
            assert!(s.ranges().is_empty(), "un morceau est resté : {:?}", s.ranges());
        }
        s.d.fermer().await;
    }

    /// Le calcul échoue, le destinataire renonce ou la liaison tombe pendant qu'il dure : chaque côté l'apprend tout de suite. Avant,
    /// les octets d'un envoi déjà perdu partaient jusqu'au dernier.
    #[tokio::test]
    async fn un_envoi_perdu_pendant_le_calcul_s_arrete_aussitot() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, b) = (ep_local().await, ep_local().await);
        let (la, lb) = relier(&a, &b).await;
        let essai = async |cas: &str| {
            let (dire, etat) = tokio::sync::watch::channel((0u64, None));
            let calcul = super::Empreinte { etat, _arret: Arc::new(super::ArretSiLachee(Default::default())) };
            let (mut w, _r) = la.open_bi().await.unwrap();
            w.write_all(b"offre").await.unwrap();
            w.flush().await.unwrap();
            let (_retour, mut r) = lb.accept_bi().await.unwrap();
            r.read_exact(&mut [0; 5]).await.unwrap();
            let envoi = calcul.donner(&mut w, |_| {});
            let autre = async {
                match cas {
                    "illisible" => {
                        dire.send_modify(|e| e.1 = Some(Err("lecture du fichier impossible".to_string())));
                        assert!(r.read_u8().await.is_err());
                    }
                    "renonce" => drop(r),
                    _ => lb.close(0u32.into(), b"fin"),
                }
            };
            let les_deux = async { tokio::join!(envoi, autre).0 };
            tokio::time::timeout(std::time::Duration::from_secs(5), les_deux).await.expect("l'un des deux attend la fin du calcul").unwrap_err().to_string()
        };
        assert_eq!(essai("illisible").await, "lecture du fichier impossible");
        assert_eq!(essai("renonce").await, "le pair a arrêté la réception");
        assert_eq!(essai("coupe").await, "la connexion s'est coupée");
        // L'échec du calcul passe avant celui des tranches, que le destinataire arrête à cause de lui.
        let tranche = tokio::spawn(async {
            pause(200).await;
            Err(anyhow::anyhow!("le pair a arrêté la réception"))
        });
        let e = super::tout_est_parti(vec![tranche], async { Err(anyhow::anyhow!("lecture du fichier impossible")) }).await.unwrap_err();
        assert_eq!(e.to_string(), "lecture du fichier impossible");
        for e in [a, b] {
            e.close().await;
        }
    }

    /// Un calcul qui dure donne signe de vie, mais seulement tant qu'il avance ; il s'arrête quand plus personne ne l'attend.
    #[tokio::test(start_paused = true)]
    async fn l_empreinte_d_un_gros_fichier_donne_signe_de_vie() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let (dire, etat) = tokio::sync::watch::channel((0u64, None));
        let arret = Arc::new(AtomicBool::new(false));
        let calcul = super::Empreinte { etat, _arret: Arc::new(super::ArretSiLachee(arret.clone())) };
        let autre = calcul.clone();
        let (mut ici, mut la) = tokio::io::duplex(256);
        let annonce = tokio::spawn(async move {
            let mut lus = vec![];
            let issue = calcul.annoncer(&mut ici, |n| lus.push(n)).await;
            (issue, lus)
        });
        let avancer = |secondes, lus| {
            let dire = &dire;
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(secondes)).await;
                dire.send_modify(|e| e.0 = lus);
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        avancer(5, 10).await; // trop tôt
        avancer(20, 20).await; // premier signe
        avancer(600, 20).await; // bloqué : aucun
        avancer(1, 30).await; // il repart : deuxième
        dire.send_modify(|e| e.1 = Some(Ok([7; 32])));
        let (issue, lus) = annonce.await.unwrap();
        issue.unwrap();
        assert_eq!(lus, [10, 20, 30]);
        let mut ecrit = vec![];
        tokio::io::AsyncReadExt::read_to_end(&mut la, &mut ecrit).await.unwrap();
        assert_eq!(ecrit, [&[0, 0, 1][..], &[7; 32]].concat());
        assert!(!arret.load(SeqCst), "un autre membre l'attend encore");
        drop(autre);
        assert!(arret.load(SeqCst));
        // Fichier illisible : dit, et rien n'est annoncé.
        let absent = Arc::new(super::ALire::Original("C:/gl-absent/x".into()));
        let mut rien = vec![];
        let e = super::Empreinte::calculer(absent, 1).annoncer(&mut rien, |_| {}).await.unwrap_err();
        assert!(e.to_string().starts_with("lecture du fichier impossible") && rien.is_empty(), "{e}");
    }

    /// Un autre programme tient le fichier reçu, à deux comme au groupe. Entier et tenu pour de bon, il garde son nom provisoire :
    /// l'interface reçoit son vrai chemin et sait pourquoi. Faux et tenu un instant, il est effacé quand même.
    #[cfg(windows)]
    #[tokio::test]
    async fn un_fichier_entier_ou_faux_que_tient_un_autre_programme() {
        for entier in [true, false] {
            un_fichier_tenu(entier).await;
        }
    }

    #[cfg(windows)]
    async fn un_fichier_tenu(entier: bool) {
        use sha2::Digest;
        use std::os::windows::fs::OpenOptionsExt;
        use tokio::io::AsyncReadExt;
        let s = sessions("gl-tenu").await;
        let (au_groupe, mesh) = (s.dossier.0.join("groupe"), super::Mesh::default());
        let settings = super::Settings::default();
        std::fs::create_dir(&au_groupe).unwrap();
        super::poser_dossier_en_memoire(&settings, Some(au_groupe.clone()));
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        tokio::spawn(super::run_mesh_conn(s.d.col_b.clone(), mesh, settings.clone(), Default::default(), "ami".into(), chez_nous, 0));
        let empreinte = sha2::Sha256::digest(if entier { b"abc" } else { b"xyz" }).into();
        let (_w, mut r) = s.offrir_et_accepter(3, empreinte).await;
        let (mut wg, mut rg) = offrir_a_la_main(&chez_lui, super::GKIND_GFILE, 3).await;
        super::respond_gfile(&settings, s.suivant("ghost-grecv-offer", 0).await["id"].as_u64().unwrap(), true);
        assert_eq!(rg.read_u8().await.unwrap(), 1, "accord");
        donner_l_empreinte(&mut wg, empreinte).await;
        s.suivant("ghost-recv-start", 0).await;
        s.suivant("ghost-grecv-start", 0).await;
        // Lisible et modifiable par les autres, mais ni renommable ni supprimable.
        let provisoires = [&s.recus, &au_groupe].map(|d| d.join("a.txt.incomplet"));
        let prises = provisoires.each_ref().map(|p| std::fs::OpenOptions::new().read(true).share_mode(3).open(p).unwrap());
        verser(&s.d.la, super::KIND_FDATA, 0, b"abc").await;
        verser(&chez_lui, super::GKIND_GFDATA, 0, b"abc").await;
        let verses = std::time::Instant::now();
        if entier {
            assert_eq!(r.read_u16().await.unwrap(), u16::from_be_bytes(*b"ok"), "l'expéditeur a réussi");
        } else {
            let reponse = tokio::time::timeout(std::time::Duration::from_secs(3), r.read_u16()).await;
            reponse.expect("l'expéditeur attend que le fichier soit effacé").unwrap_err();
        }
        let fins = if entier { ["ghost-recv-done", "ghost-grecv-done"] } else { ["ghost-recv-corrupt", "ghost-grecv-corrupt"] };
        for (fin, provisoire) in fins.into_iter().zip(&provisoires) {
            let dit = s.suivant(fin, 0).await;
            if entier {
                assert_eq!((&dit["path"], &dit["provisoire"]), (&provisoire.to_str().unwrap().into(), &true.into()), "{fin}");
                assert_eq!(std::fs::read(provisoire).unwrap(), b"abc");
            } else {
                assert!(provisoire.exists() && verses.elapsed().as_secs() < 3, "{fin} : dit seulement une fois le fichier effacé");
            }
        }
        drop(prises);
        let lache = std::time::Instant::now();
        while !entier && provisoires.iter().any(|p| p.exists()) {
            assert!(lache.elapsed().as_secs() < 3, "le fichier refusé est resté sur le disque");
            pause(20).await;
        }
        a.close().await;
        b.close().await;
        s.d.fermer().await;
    }

    /// Une photo part sans sa position, et chacun vérifie bien la copie nettoyée. Quand le nettoyage échoue ou n'existe pas, celui qui
    /// envoie l'apprend ; au groupe, il apprend aussi ce que chacun a fait du fichier.
    #[tokio::test]
    async fn une_photo_part_sans_sa_position() {
        let s = sessions("gl-photo").await;
        let photo = [&[0xFF, 0xD8, 0xFF, 0xE1, 0, 18][..], b"Exif\0\0SECRET-GPS", &[0xFF, 0xDA, 0, 4, 1, 2, 0x12, 0xFF, 0xD9]].concat();
        let sans_position = |recu: &serde_json::Value| {
            let octets = std::fs::read(recu["path"].as_str().unwrap()).unwrap();
            assert!(octets.starts_with(&[0xFF, 0xD8]) && !octets.windows(10).any(|f| f == b"SECRET-GPS"), "{octets:?}");
        };
        for (nom, octets, dit) in [("photo.jpg", &photo[..], "cleaned"), ("coupee.jpg", &photo[..15], "failed"), ("photo.heic", b"\0\0\0\x18ftypheic\0\0\0\0mif1heic", "skipped")] {
            let original = s.dossier.0.join(nom);
            std::fs::write(&original, octets).unwrap();
            s.envoyer(&original, || {}, true).await.unwrap();
            let avis = nommes(&s.d.col_a, "ghost-meta").pop().unwrap();
            assert_eq!((&avis["name"], &avis["status"], &avis["groupe"]), (&nom.into(), &dit.into(), &false.into()));
        }
        sans_position(&s.suivant("ghost-recv-done", 0).await);

        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        tokio::spawn(super::run_mesh_conn(s.d.col_b.clone(), Default::default(), s.chez_b.clone(), Default::default(), "ami".into(), chez_nous, 0));
        for (tour, accepte) in [true, false].into_iter().enumerate() {
            let photo = s.dossier.0.join("photo.jpg");
            let membres = vec![("b".to_string(), chez_lui.clone())];
            assert_eq!(super::envoyer_aux_membres(s.d.col_a.clone(), membres, photo.to_str().unwrap()).await.unwrap(), 1);
            super::respond_gfile(&s.chez_b, s.suivant("ghost-grecv-offer", tour).await["id"].as_u64().unwrap(), accepte);
            let erreur = (!accepte).then_some("refusé par le pair");
            let resultat = serde_json::json!({ "name": "photo.jpg", "peer": "b", "ok": accepte, "error": erreur });
            assert!(attendre(&s.d.col_a, |e| e.0 == "ghost-gsend-result" && e.1 == resultat).await, "{:?}", nommes(&s.d.col_a, "ghost-gsend-result"));
        }
        assert_eq!(nommes(&s.d.col_a, "ghost-meta").pop().unwrap(), serde_json::json!({ "name": "photo.jpg", "status": "cleaned", "reserve": null, "groupe": true }));
        assert!(chez_lui.conversation_notee(), "la couverture démarre avec l'envoi");
        sans_position(&s.suivant("ghost-grecv-done", 0).await);
        a.close().await;
        b.close().await;
        s.d.fermer().await;
    }

    /// Accepté mais impossible à enregistrer (ici, un fichier a pris la place du dossier) : dit à deux comme au groupe, et celui qui
    /// envoie n'attend pas pour rien.
    #[tokio::test]
    async fn une_reception_impossible_a_enregistrer_se_dit() {
        let s = sessions("gl-impossible").await;
        let original = s.dossier.0.join("b.bin");
        std::fs::File::create(&original).unwrap().set_len(80 << 20).unwrap(); // plus que QUIC n'en garde en route
        let accord = std::cell::Cell::new(std::time::Instant::now());
        let boucher = || {
            std::fs::remove_dir(&s.recus).unwrap();
            std::fs::write(&s.recus, b"").unwrap();
            accord.set(std::time::Instant::now());
        };
        assert_eq!(s.envoyer(&original, boucher, true).await.unwrap_err().to_string(), "le pair a arrêté la réception");
        assert!(accord.get().elapsed() < std::time::Duration::from_secs(8), "il l'apprend après {:?}", accord.get().elapsed());
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        tokio::spawn(super::run_mesh_conn(s.d.col_b.clone(), Default::default(), s.chez_b.clone(), Default::default(), "ami".into(), chez_nous, 0));
        let (_w, _r) = offrir_a_la_main(&chez_lui, super::GKIND_GFILE, 3).await;
        super::respond_gfile(&s.chez_b, s.suivant("ghost-grecv-offer", 0).await["id"].as_u64().unwrap(), true);
        for (deja, nom, de) in [(0, "b.bin", serde_json::Value::Null), (1, "a.txt", "ami".into())] {
            let dit = s.suivant("ghost-recv-failed", deja).await;
            assert_eq!((&dit["name"], &dit["from"]), (&nom.into(), &de));
            assert!(dit["error"].as_str().is_some_and(|e| !e.is_empty()), "{dit}");
        }
        a.close().await;
        b.close().await;
        s.d.fermer().await;
    }

    /// Au groupe aussi, ce qui n'est pas le fichier proposé n'est ni gardé ni annoncé reçu ; une place insuffisante est dite avant
    /// toute question.
    #[tokio::test]
    async fn au_groupe_un_fichier_qui_n_est_pas_le_bon_n_est_pas_garde() {
        use tokio::io::AsyncReadExt;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-groupe-faux");
        let (s, settings) = (Arc::new(Collecteur::default()), super::Settings::default());
        super::poser_dossier_en_memoire(&settings, Some(d.0.clone()));
        tokio::spawn(super::run_mesh_conn(s.clone(), Default::default(), settings.clone(), Default::default(), "ami".into(), chez_nous.clone(), 0));
        assert!(!chez_nous.conversation_notee(), "personne n'a encore rien échangé");
        let (_w, mut r) = offrir_a_la_main(&chez_lui, super::GKIND_GFILE, 1 << 60).await;
        assert_eq!(r.read_u8().await.unwrap(), 0, "place insuffisante");
        assert!(attendre(&s, |e| e.0 == "ghost-recv-nospace" && e.1["size"] == 1u64 << 60 && e.1["from"] == "ami").await);
        assert!(nommes(&s, "ghost-grecv-offer").is_empty(), "une question pour rien");
        let (mut w, mut r) = offrir_a_la_main(&chez_lui, super::GKIND_GFILE, 3).await;
        assert!(attendre(&s, |e| e.0 == "ghost-grecv-offer" && e.1["size"] == 3).await, "l'accord doit dire la taille");
        assert!(chez_nous.conversation_notee(), "la couverture démarre avec l'offre");
        super::respond_gfile(&settings, nommes(&s, "ghost-grecv-offer")[0]["id"].as_u64().unwrap(), true);
        assert_eq!(r.read_u8().await.unwrap(), 1, "accord");
        verser(&chez_lui, super::GKIND_GFDATA, 0, b"abc").await;
        donner_l_empreinte(&mut w, [0; 32]).await;
        assert!(attendre(&s, |e| e.0 == "ghost-grecv-corrupt" || e.0 == "ghost-grecv-done").await);
        assert_eq!(nommes(&s, "ghost-grecv-corrupt"), [serde_json::json!({ "name": "a.txt", "from": "ami", "raison": "corrompu" })]);
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0, "un morceau est resté");
        a.close().await;
        b.close().await;
    }

    /// Le prochain flux de ce genre. Les cellules de la couverture, elles, sont lues comme dans l'application.
    async fn flux_de(lien: &crate::tunnel::Lien, genre: u8) -> (super::Envoi, super::Reception) {
        loop {
            let (w, mut r) = lien.accept_bi().await.unwrap();
            match super::lire_type(&mut r).await {
                Some(g) if g == genre => return (w, r),
                Some(super::KIND_CELLULE) => super::accueillir_cellule(&Collecteur::default(), lien, "pair", w, &mut r, None).await,
                autre => panic!("flux inattendu : {autre:?}"),
            }
        }
    }

    /// Un envoi couvre le fichier sans trou, sur autant de flux que le réglage. Deux envois ne portent jamais le même numéro : leurs
    /// octets se mélangeraient chez le pair.
    #[tokio::test]
    async fn un_envoi_se_partage_entre_les_flux_du_reglage() {
        use sha2::Digest;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-flux");
        let fichier = d.0.join("x.bin");
        let octets: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        std::fs::write(&fichier, &octets).unwrap();
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let (slot, mut numeros) = (slot_de(&chez_lui), vec![]);
        super::set_streams(3); // ni un seul, ni le réglage d'usine
        for groupe in [false, false, true, true] {
            let (offre, tranche) = if groupe { (super::GKIND_GFILE, super::GKIND_GFDATA) } else { (super::KIND_FILE, super::KIND_FDATA) };
            let propose = a_envoyer(&fichier, "x.bin", 1000);
            let envoi = async {
                if groupe {
                    super::send_one_gfile(&chez_lui, &propose).await
                } else {
                    super::send_file(Arc::new(Collecteur::default()), &slot, &Arc::default(), fichier.to_str().unwrap()).await.map(|_| ())
                }
            };
            let pair = async {
                let (mut w, mut r) = flux_de(&chez_nous, offre).await;
                let id = super::lire_entete_offre(&mut r).await.unwrap().id;
                w.write_all(&[1]).await.unwrap();
                w.flush().await.unwrap();
                let mut tranches = vec![];
                for _ in 0..3 {
                    let (_w, mut r) = flux_de(&chez_nous, tranche).await;
                    let (de, debut, longueur) = super::lire_entete_donnees(&mut r).await.unwrap();
                    let mut lus = vec![];
                    r.read_to_end(&mut lus).await.unwrap();
                    assert!(de == id && lus == octets[debut as usize..][..longueur as usize], "tranche {debut} du transfert {de}");
                    tranches.push((debut, longueur));
                }
                tranches.sort_unstable();
                assert_eq!(tranches, [(0, 334), (334, 334), (668, 332)]);
                assert_eq!(super::lire_empreinte(&mut r, &Default::default()).await.unwrap(), sha2::Sha256::digest(&octets)[..]);
                if !groupe {
                    w.write_all(b"ok").await.unwrap(); // au groupe, personne n'attend cette réponse
                    w.shutdown().await.unwrap();
                }
                numeros.push(id);
            };
            tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, pair).0 }).await.expect("bloqué").unwrap();
        }
        super::set_streams(super::NSTREAMS);
        numeros.sort_unstable();
        numeros.dedup();
        assert_eq!(numeros.len(), 4, "deux envois portent le même numéro");
        a.close().await;
        b.close().await;
    }

    /// « Annuler » arrête l'envoi même si le pair n'absorbe plus rien, et coupe le flux : ce qui attendait ne part plus. La barre
    /// dit ce qui est vraiment parti.
    #[tokio::test]
    async fn un_envoi_que_le_pair_n_absorbe_plus_s_annule_quand_meme() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-absorbe");
        let (gros, taille) = (d.0.join("gros"), 24 << 20); // plus que QUIC n'en garde en route pour un flux
        std::fs::File::create(&gros).unwrap().set_len(taille).unwrap();
        for clic in [true, false] {
            let (a, b) = (ep_local().await, ep_local().await);
            let (chez_lui, chez_nous) = relier(&a, &b).await;
            let (ui, annule, partis) = (Arc::new(Collecteur::default()), Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
            let envoi = super::send_one_part(chez_lui.clone(), 7, 0, taille, gros.clone(), taille, annule.clone(), ui.clone(), "gros".into(), partis.clone());
            let pair = async {
                let (w, mut r) = chez_nous.accept_bi().await.unwrap();
                let mut avant = 0;
                while avant < 8 << 20 || partis.load(SeqCst) != avant {
                    avant = partis.load(SeqCst);
                    pause(300).await;
                }
                if clic {
                    annule.store(true, SeqCst);
                    pause(300).await; // le temps que la coupure arrive
                }
                let lus = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
                (avant, w, lus)
            };
            let (issue, (bloque_a, _w, lus)) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, pair) }).await.expect("bloqué");
            assert!((8 << 20..taille).contains(&bloque_a), "il devait se bloquer en route : {bloque_a}");
            let dits: Vec<_> = nommes(&ui, "ghost-send-progress").iter().map(|e| e["sent"].as_u64().unwrap()).collect();
            if clic {
                assert_eq!(issue.unwrap_err().to_string(), "annulé");
                assert_eq!(lus.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset, "flux coupé, pas seulement lâché");
            } else {
                issue.unwrap();
                lus.unwrap();
                assert_eq!(partis.load(SeqCst), taille);
                assert!(dits.is_sorted() && dits.last() == Some(&taille), "bloqué à {bloque_a}, dits : {dits:?}");
            }
            a.close().await;
            b.close().await;
        }
    }

    /// Un petit fichier tient entier dans les tampons de QUIC. Tant que le PC du pair ne l'a pas reçu (ici, il s'est endormi), l'envoi
    /// n'est pas fini, et « Annuler » vaut encore.
    #[tokio::test]
    async fn annuler_vaut_jusqu_a_l_arrivee_des_derniers_octets() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-en-route");
        let (fichier, taille) = (d.0.join("x"), 4 << 20);
        std::fs::File::create(&fichier).unwrap().set_len(taille).unwrap();
        let (donner, adresse) = tokio::sync::oneshot::channel();
        let (endormir, sommeil) = tokio::sync::oneshot::channel::<()>();
        let (reveiller, reveil) = std::sync::mpsc::channel::<()>();
        // Le PC du pair a son propre fil : endormi, il ne lit même plus sa carte réseau.
        let pc = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let b = ep_local().await;
                donner.send(b.clone()).unwrap();
                let _ = sommeil.await;
                let _ = reveil.recv();
                b.close().await;
            });
        });
        let (a, b) = (ep_local().await, adresse.await.unwrap());
        let (chez_lui, _chez_nous) = relier(&a, &b).await;
        endormir.send(()).unwrap();
        let (ui, annule) = (Arc::new(Collecteur::default()), Arc::new(AtomicBool::new(false)));
        let envoi = tokio::spawn(super::send_one_part(chez_lui, 7, 0, taille, fichier, taille, annule.clone(), ui.clone(), "x".into(), Arc::default()));
        assert!(attendre(&ui, |e| e.0 == "ghost-send-progress" && e.1["sent"] == taille).await, "tout est confié à QUIC");
        pause(500).await;
        assert!(!envoi.is_finished(), "envoi fini, alors que rien n'est arrivé");
        annule.store(true, SeqCst);
        let issue = tokio::time::timeout(std::time::Duration::from_secs(10), envoi).await.expect("« Annuler » attend toujours").unwrap();
        assert_eq!(issue.unwrap_err().to_string(), "annulé");
        drop(reveiller);
        a.close().await;
        // Sans bloquer ce fil : c'est lui qui fait tourner la liaison de l'autre PC, dont la fermeture attend la fin.
        tokio::task::spawn_blocking(move || pc.join()).await.unwrap().unwrap();
    }

    /// L'offre s'annule aussi quand elle ne peut pas partir : un pair figé ne laisse plus ouvrir de flux, ou n'absorbe plus un octet.
    #[tokio::test]
    async fn une_offre_qui_ne_part_pas_s_annule() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-offre-bloquee");
        let (fichier, demi_seconde, mio) = (d.0.join("x.bin"), std::time::Duration::from_millis(500), vec![0u8; 1 << 20]);
        std::fs::write(&fichier, b"neuf mots").unwrap();
        for plus_de_flux in [true, false] {
            let (a, b) = (ep_local().await, ep_local().await);
            let (chez_lui, _chez_nous) = relier(&a, &b).await;
            // Sous le tunnel : c'est QUIC qui compte les flux ouverts et les octets que personne n'a lus.
            let mut tenus = vec![];
            while let Ok(flux) = tokio::time::timeout(demi_seconde, chez_lui.connexion().open_bi()).await {
                tenus.push(flux.unwrap());
                if plus_de_flux {
                    continue;
                }
                let mut partis = 0;
                while let Ok(ecrit) = tokio::time::timeout(demi_seconde, tenus.last_mut().unwrap().0.write_all(&mio)).await {
                    ecrit.unwrap();
                    partis += 1;
                }
                if partis == 0 {
                    break; // ce flux n'a rien pu porter : c'est la liaison qui est pleine
                }
            }
            let (slot, ui, annule) = (slot_de(&chez_lui), Arc::new(Collecteur::default()), Arc::new(AtomicBool::new(false)));
            let envoi = super::send_file(ui.clone(), &slot, &annule, fichier.to_str().unwrap());
            let clic = async {
                pause(1000).await; // l'offre est prête et ne peut pas partir
                annule.store(true, SeqCst);
            };
            let issue = tokio::time::timeout(std::time::Duration::from_secs(10), async { tokio::join!(envoi, clic).0 }).await;
            assert_eq!(issue.expect("bloqué").unwrap_err().to_string(), "annulé", "{} flux tenus", tenus.len());
            assert!(nommes(&ui, "ghost-send-await").is_empty(), "rien n'est parti, et l'écran dit que le pair doit répondre");
            a.close().await;
            b.close().await;
        }
    }

    /// Un pair figé finit aussi par ne plus laisser ouvrir de flux : « Annuler » n'attend pas davantage.
    #[tokio::test]
    async fn un_envoi_s_annule_meme_sans_flux_disponible() {
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, _chez_nous) = relier(&a, &b).await;
        let (mut tenus, demi_seconde) = (vec![], std::time::Duration::from_millis(500));
        while let Ok(flux) = tokio::time::timeout(demi_seconde, chez_lui.open_bi()).await {
            tenus.push(flux.unwrap());
        }
        let annule = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let envoi = super::send_one_part(chez_lui, 7, 0, 9, "x".into(), 9, annule, Arc::new(Collecteur::default()), "x".into(), Arc::default());
        let issue = tokio::time::timeout(std::time::Duration::from_secs(10), envoi).await.expect("bloqué");
        assert_eq!(issue.unwrap_err().to_string(), "annulé", "{} flux ouverts", tenus.len());
        a.close().await;
        b.close().await;
    }

    #[test]
    fn soixante_quatre_mio_restent_libres() {
        const M: u64 = 1 << 20;
        for (taille, libre, trop) in [(0, 0, false), (1, 64 * M, true), (36 * M, 100 * M, false), (36 * M + 1, 100 * M, true), (u64::MAX, u64::MAX, true)] {
            assert_eq!(super::ne_tient_pas(taille, libre), trop, "{taille} octets, {libre} libres");
        }
    }

    /// Les vraies boucles, à deux et au groupe, servent aussi images, signaux d'appel vidéo et partages d'écran ; elles disent quel
    /// échange de clés protège la liaison, et pourquoi le tunnel l'a coupée.
    #[tokio::test]
    async fn les_boucles_servent_images_signaux_et_partages() {
        use tokio::io::AsyncWriteExt;
        let s = sessions("gl-boucles").await;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        let (video_rx, relayees) = reception_comptee();
        tokio::spawn(super::run_mesh_conn(s.d.col_b.clone(), Default::default(), s.chez_b.clone(), video_rx, "ami".into(), chez_nous, 0));
        let mut png = std::io::Cursor::new(vec![]);
        image::DynamicImage::new_rgb8(2, 2).write_to(&mut png, image::ImageFormat::Png).unwrap();
        let (a_deux, au_groupe) = (["Ana", "x.png", "image/png"], ["g1", "Ana", "x.png", "image/png"]);
        for (lien, trame) in [
            (&s.d.la, super::trame_image(super::KIND_IMG, &a_deux, png.get_ref())),
            (&chez_lui, super::trame_image(super::GKIND_GIMG, &au_groupe, png.get_ref())),
            (&chez_lui, super::MessageGroupe::Signal { donnees: "sdp".into() }.trame().map(|t| t.to_vec())),
        ] {
            super::ecrire_sur_un_flux(lien, &trame.unwrap()).await.unwrap();
        }
        let mut partage = chez_lui.open_uni().await.unwrap();
        partage.write_all(&[&[super::GKIND_VIDEO][..], &image_video(1, true, 1000)].concat()).await.unwrap();
        partage.shutdown().await.unwrap();
        for (nom, groupe, de) in [("ghost-chat-img", serde_json::Value::Null, serde_json::Value::Null), ("ghost-gchat-img", "g1".into(), "ami".into())] {
            let mut image = s.suivant(nom, 0).await;
            assert!(image["dataB64"].take().as_str().is_some_and(|o| !o.is_empty()));
            assert_eq!((&image["group"], &image["from"], &image["author"], &image["name"], &image["mime"]), (&groupe, &de, &"Ana".into(), &"x.png".into(), &"image/png".into()));
        }
        assert_eq!(s.suivant("ghost-signal", 0).await, serde_json::json!({ "from": "ami", "data": "sdp" }));
        assert_eq!(s.suivant("ghost-video-rx-end", 0).await, "ami");
        assert_eq!(*relayees.lock().unwrap(), [("ami".to_string(), 1000)]);
        for (i, portee, lien) in [(0, "session", &s.d.la), (1, "groupe", &chez_lui)] {
            let cles = s.suivant("ghost-tls", i).await;
            assert_eq!((&cles["portee"], &cles["pq"]), (&portee.into(), &true.into()));
            lien.close(0u32.into(), b"tunnel:ratchet");
            assert_eq!(s.suivant("ghost-tunnel-refus", i).await["motif"], "ratchet", "{portee}");
        }
        a.close().await;
        b.close().await;
        s.d.fermer().await;
    }

    /// Une image que l'application d'un membre refuse (ici pour son type) avant que son PC ait tout reçu n'est pas dite reçue. Un flux
    /// seulement lâché passe pour lu.
    #[tokio::test]
    async fn une_image_de_groupe_refusee_se_sait() {
        use tokio::io::AsyncWriteExt;
        let s = sessions("gl-image-refusee").await;
        let (a, b) = (ep_local().await, ep_local().await);
        let (chez_lui, chez_nous) = relier(&a, &b).await;
        tokio::spawn(super::run_mesh_conn(s.d.col_b.clone(), Default::default(), s.chez_b.clone(), Default::default(), "ami".into(), chez_nous, 0));
        let (mut flux, _retour) = chez_lui.open_bi().await.unwrap();
        flux.write_all(&super::trame_image(super::GKIND_GIMG, &["g1", "Ana", "x.svg", "image/svg+xml"], &[0]).unwrap()).await.unwrap();
        flux.flush().await.unwrap(); // sa fin n'est pas partie : son PC n'a pas tout
        let issue = tokio::time::timeout(std::time::Duration::from_secs(20), flux.recue()).await.expect("il attend encore");
        assert_eq!(issue, Err("image refusée par son application"));
        for e in [a, b] {
            e.close().await;
        }
        s.d.fermer().await;
    }

    /// Une session remplacée finit, pour l'interface, avant que la suivante commence : sinon son appel, micro ouvert, et ses messages
    /// passeraient dans la conversation du nouveau pair. La dernière, fermée, libère la place.
    #[tokio::test]
    async fn une_session_remplacee_finit_avant_que_la_suivante_commence() {
        let d = duo().await;
        let slot = super::Slot::default();
        let session = |lien: &crate::tunnel::Lien| tokio::spawn(super::run_conn(d.col_a.clone(), slot.clone(), Arc::default(), Default::default(), lien.clone(), true, d.ca.m(), sans_coffre(), None));
        let etapes = || -> Vec<String> { d.col_a.0.lock().unwrap().iter().filter(|e| e.0.ends_with("connected")).map(|e| e.0.clone()).collect() };
        let premiere = session(&d.la);
        assert!(attendre(&d.col_a, |e| e.0 == "ghost-connected").await);
        let (suivant, _chez_b) = crate::tunnel::lien::relier_identifie(&d.a, &d.b, super::ALPN).await;
        let seconde = session(&suivant);
        premiere.await.unwrap();
        for _ in 0..400 {
            if etapes().len() == 3 {
                break;
            }
            pause(25).await;
        }
        assert_eq!(etapes(), ["ghost-connected", "ghost-disconnected", "ghost-connected"]);
        assert_eq!(slot.lock().await.conn.as_ref().unwrap().stable_id(), suivant.stable_id());
        suivant.close(0u32.into(), b"bye");
        seconde.await.unwrap();
        assert_eq!(etapes()[3..], ["ghost-disconnected"]);
        let g = slot.lock().await;
        assert!(g.conn.is_none() && !g.via_eph);
        drop(g);
        d.fermer().await;
    }

    /// Un lien de groupe remplacé finit sans dire son pair parti ; le dernier, fermé, le dit. Entre les deux, la vraie boucle de groupe
    /// reçoit un fichier.
    #[tokio::test]
    async fn un_lien_de_groupe_remplace_ne_dit_pas_son_pair_parti() {
        let (a, b) = (ep_local().await, ep_local().await);
        let d = crate::dossier_de_test::DossierDeTest::neuf("gl-maillage");
        let (s, mesh, settings) = (Arc::new(Collecteur::default()), super::Mesh::default(), super::Settings::default());
        super::poser_dossier_en_memoire(&settings, Some(d.0.clone()));
        let ouvrir = |lien: &crate::tunnel::Lien| {
            let jeton = super::mesh_admit(&mesh, "ami", lien, false, "moi").unwrap();
            tokio::spawn(super::run_mesh_conn(s.clone(), mesh.clone(), settings.clone(), Default::default(), "ami".into(), lien.clone(), jeton))
        };
        let etapes = || -> Vec<String> { s.0.lock().unwrap().iter().filter(|e| e.0.starts_with("ghost-mesh")).map(|e| e.0.clone()).collect() };
        let ((_avant, premier), (chez_lui, second)) = (relier(&a, &b).await, relier(&a, &b).await);
        let boucle = ouvrir(&premier);
        assert!(attendre(&s, |e| e.0 == "ghost-mesh-up").await);
        let derniere = ouvrir(&second);
        boucle.await.unwrap();

        let original = d.0.join("original");
        std::fs::write(&original, b"neuf mots").unwrap();
        let fichier = a_envoyer(&original, "c.bin", 9);
        let envoi = super::send_one_gfile(&chez_lui, &fichier);
        let accord = async {
            assert!(attendre(&s, |e| e.0 == "ghost-grecv-offer").await);
            super::respond_gfile(&settings, nommes(&s, "ghost-grecv-offer")[0]["id"].as_u64().unwrap(), true);
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(envoi, accord) }).await.expect("bloqué").0.unwrap();
        assert!(attendre(&s, |e| e.0 == "ghost-grecv-done" && e.1["from"] == "ami").await, "{:?}", s.0.lock().unwrap());
        assert_eq!(std::fs::read(d.0.join("c.bin")).unwrap(), b"neuf mots");

        assert_eq!(etapes(), ["ghost-mesh-up", "ghost-mesh-up"]);
        chez_lui.close(0u32.into(), b"bye");
        derniere.await.unwrap();
        assert_eq!(etapes()[2..], ["ghost-mesh-down"]);
        assert!(mesh.lock().unwrap().is_empty());
        a.close().await;
        b.close().await;
    }

    /// Une file qui altère le sceau des textes sous masque avant de les déposer sur le lien.
    struct Alterer(crate::tunnel::Lien);

    impl FileSortie for Alterer {
        fn deposer(&self, trame: &[u8], conversation: bool) -> Result<tokio::sync::oneshot::Receiver<()>, &'static str> {
            let mut t = trame.to_vec();
            if trame.first() == Some(&KIND_MASQUE) && crate::masque::format::lire_trame(trame).is_ok_and(|x| x.chiffre.len() != L_ETAT) {
                *t.last_mut().unwrap() ^= 1;
            }
            self.0.deposer_trame(&t, conversation)
        }
        fn fermer(&self) {
            FileSortie::fermer(&self.0);
        }
    }

    /// Trois textes au sceau faux : A coupe le lien avec le motif `masque`, et B l'apprend avec son texte.
    #[tokio::test]
    async fn p9_sceaux_faux_coupent_le_lien_avec_le_motif_masque() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let _ga = d.demarrer_a().await;
        // B : sa session de masque dépose par une file qui altère ses textes ; sa reprise est menée ici.
        let (pair_a, id_lien) = (id(&d.a), d.lb.stable_id());
        let (_garde_b, avis) = d.cb.m().ouvrir_session(pair_a, id_lien, Arc::new(Alterer(d.lb.clone()))).await;
        crate::masque::signaler(&*d.col_b, &pair_a, avis);
        accueillir_vers(&d.lb, Some(contexte_de(&d.lb, &d.cb.m())), d.col_b.clone());
        let (m, col) = (d.cb.m(), d.col_b.clone());
        let reprise = tokio::spawn(async move {
            loop {
                pause(200).await;
                crate::masque::signaler(&*col, &pair_a, m.tic(pair_a, id_lien).await);
            }
        });
        let _reprise = super::GardeTache(reprise.abort_handle());
        d.prets().await;
        for i in 0..3 {
            // Le refus du texte précédent peut arriver avant celui-ci : B redemande alors à A ce qu'il a,
            // et rien ne part jusqu'à sa réponse. 10 s au plus.
            let limite = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let issue = loop {
                let (issue, avis) = d.cb.m().envoyer_texte(pair_a, id_lien, &format!("altéré {i}")).await;
                crate::masque::signaler(&*d.col_b, &pair_a, avis);
                if !matches!(issue, Err(crate::masque::ErreurMasque::Attente)) || std::time::Instant::now() > limite {
                    break issue;
                }
                pause(20).await;
            };
            assert!(matches!(issue, Ok(crate::masque::IssueEnvoi::SousMasque { .. })), "texte {i} non parti : {issue:?}");
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), d.lb.closed()).await.expect("A n'a pas coupé");
        assert!(super::signaler_coupure_ratchet(&*d.col_b, &d.lb), "B doit dire pourquoi");
        let refus = nommes(&d.col_b, "ghost-tunnel-refus");
        assert_eq!(refus, [serde_json::json!({ "peer": d.a.id().to_string(), "motif": "masque", "texte": crate::tunnel::etat::expliquer("masque").unwrap() })]);
        assert!(attendre(&d.col_a, |e| quoi(e, "coupure")).await, "A le dit lui-même");
        assert!(nommes(&d.col_a, "ghost-chat-masque").is_empty());
        d.fermer().await;
    }

    /// Vingt envois lancés ensemble : tous partent sous masque, et arrivent dans l'ordre de leurs numéros.
    #[tokio::test]
    async fn p9_envois_concurrents_gardent_l_ordre() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let _g = d.demarrer().await;
        d.prets().await;
        let envois: Vec<_> = (0..20)
            .map(|i| {
                let (col, slot, m) = (d.col_a.clone(), d.slot_a.clone(), d.ca.m());
                tokio::spawn(async move {
                    let texte = format!("message {i}");
                    let e = super::send_chat(&*col, &slot, &m, "Ana", &texte).await.unwrap();
                    assert_eq!(e.protection, Protection::Masque);
                    (e.numero.unwrap(), texte)
                })
            })
            .collect();
        let mut par_numero = std::collections::BTreeMap::new();
        for e in envois {
            let (n, t) = e.await.unwrap();
            assert!(par_numero.insert(n, t).is_none(), "numéro {n} donné deux fois");
        }
        assert_eq!(par_numero.keys().copied().collect::<Vec<_>>(), (1..=20).collect::<Vec<u64>>());
        assert!(attendre(&d.col_b, |_| true).await);
        for _ in 0..400 {
            if nommes(&d.col_b, "ghost-chat-masque").len() >= 20 {
                break;
            }
            pause(25).await;
        }
        let recus = nommes(&d.col_b, "ghost-chat-masque");
        let ordre: Vec<u64> = recus.iter().map(|v| v["num"].as_u64().unwrap()).collect();
        assert_eq!(ordre, (1..=20).collect::<Vec<u64>>());
        for v in &recus {
            assert_eq!(v["text"].as_str().unwrap(), par_numero[&v["num"].as_u64().unwrap()]);
        }
        for col in [&d.col_a, &d.col_b] {
            assert_eq!(compter(col, |e| quoi(e, "refus") || quoi(e, "texte-refuse") || quoi(e, "coupure")), 0, "{:?}", col.0.lock().unwrap());
        }
        d.fermer().await;
    }

    /// Le plus long message permis passe sous masque, intact.
    #[tokio::test]
    async fn p9_message_de_chat_max_sous_masque() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let _g = d.demarrer().await;
        d.prets().await;
        let texte: String = (0..super::CHAT_MAX).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let e = super::send_chat(&*d.col_a, &d.slot_a, &d.ca.m(), "Ana", &texte).await.unwrap();
        assert_eq!((e.protection, e.numero), (Protection::Masque, Some(1)));
        assert!(attendre(&d.col_b, |e| e.0 == "ghost-chat-masque").await);
        assert!(nommes(&d.col_b, "ghost-chat-masque")[0]["text"].as_str() == Some(texte.as_str()), "texte altéré");
        d.fermer().await;
    }

    /// Une moitié de masque ne part jamais : par son extension, ou par sa signature même renommée. Le refus
    /// est la première instruction des deux envois, avant toute copie ou lecture.
    #[tokio::test]
    async fn p9_fichier_de_masque_jamais_envoye() {
        let garde = crate::dossier_de_test::DossierDeTest::neuf("gl-p9-fichier");
        let dossier = &garde.0;
        let (glm, bin, ordinaire) = (dossier.join("ami.glmasque"), dossier.join("photo.bin"), dossier.join("notes.txt"));
        std::fs::write(&glm, b"peu importe").unwrap();
        std::fs::write(&bin, b"GLMASQUE et la suite").unwrap();
        std::fs::write(&ordinaire, b"GLMASQ").unwrap();
        let absent = dossier.join("disparu.GLMASQUE");
        for p in [&glm, &bin, &absent] {
            let e = super::refuser_fichier_de_masque(p.to_str().unwrap()).await.err().unwrap_or_else(|| panic!("{p:?} accepté"));
            assert_eq!(e.to_string(), "ce fichier est un masque jetable : il ne doit jamais passer par le réseau.");
        }
        super::refuser_fichier_de_masque(ordinaire.to_str().unwrap()).await.unwrap();
        // L'appel est la première ligne de chaque envoi : rien n'est copié ni offert avant lui.
        let source = include_str!("net.rs");
        for envoi in ["pub async fn send_file(", "pub async fn send_gfile("] {
            let debut = source.find(envoi).unwrap();
            let corps = &source[debut + source[debut..].find("{\n").unwrap() + 2..];
            assert!(corps.trim_start().starts_with("refuser_fichier_de_masque(path).await?;"), "{envoi} : le refus doit venir en premier");
        }
    }

    async fn attendre_retrait(c: &CoteNet) -> bool {
        for _ in 0..400 {
            if c.sessions() == 0 {
                return true;
            }
            pause(25).await;
        }
        false
    }

    fn temoin(t: &str) -> impl Fn(&(String, serde_json::Value)) -> bool {
        let t = t.to_string();
        move |e| quoi(e, "journal") && e.1["texte"] == t
    }

    /// Le coffre s'ouvre, ou « N'accepter que mes amis appairés » s'allume, pendant qu'une session se monte : la coupure qui suit
    /// ces gestes ne la trouve pas encore. Elle restait alors ouverte, sans identité vérifiée et sans masque.
    #[tokio::test]
    async fn une_session_inscrite_apres_la_coupure_est_relue() {
        let (s, dossier) = securite_de_test("session-tardive");
        let _garde = crate::dossier_de_test::DossierDeTest::garder(&dossier);
        s.creer(phrase(), [1; 32]).await.unwrap();
        let s = Arc::new(s);
        let d = duo().await;
        s.epingler_de_test(id(&d.b), &crate::tunnel::lien::pour("b", id(&d.b)), &dossier.join("paquets")).await;
        let essai = |lien: crate::tunnel::Lien, chez_lui: crate::tunnel::Lien, appel: Option<u64>| {
            let (col, slot, masques, s) = (Arc::new(Collecteur::default()), super::Slot::default(), d.ca.m(), s.clone());
            async move {
                let tache = tokio::spawn(super::run_conn(col.clone(), slot.clone(), Arc::default(), Default::default(), lien, false, masques, s, appel));
                let fin = tokio::time::timeout(std::time::Duration::from_secs(3), chez_lui.closed()).await.ok().map(|e| match e {
                    iroh::endpoint::ConnectionError::ApplicationClosed(f) => String::from_utf8(f.reason.to_vec()).unwrap(),
                    autre => panic!("{autre:?}"),
                });
                if fin.is_some() {
                    tache.await.unwrap();
                }
                let dits: Vec<String> = nommes(&col, "ghost-masque").iter().map(|v| v["quoi"].as_str().unwrap().to_string()).collect();
                (fin, dits, slot.lock().await.conn.is_some())
            }
        };
        // Anonyme, au nom d'un ami épinglé : le coffre s'est ouvert pendant la poignée de main.
        let (la, lb) = crate::tunnel::lien::relier_anonyme(&d.a, &d.b, super::ALPN).await;
        assert_eq!(essai(la, lb, None).await, (Some("tunnel:retrogradation".into()), vec!["session-tardive".into()], false));
        assert!(s.session_tardive.swap(false, std::sync::atomic::Ordering::SeqCst), "l'ouverture du coffre ne le redirait pas");
        // Identifiée : elle reste.
        let (la, lb) = crate::tunnel::lien::relier_identifie(&d.a, &d.b, super::ALPN).await;
        assert_eq!(essai(la, lb, None).await, (None, vec![], true));
        assert!(!s.session_tardive.load(std::sync::atomic::Ordering::SeqCst));
        // Le réglage s'est allumé pendant qu'elle se montait, que le pair appelle ou l'utilisateur.
        let avant = s.appaires_allumages();
        s.set_appaires_seulement(true).await.unwrap();
        for appel in [None, Some(avant)] {
            let (la, lb) = crate::tunnel::lien::relier_identifie(&d.a, &d.b, super::ALPN).await;
            assert_eq!(essai(la, lb, appel).await.0, Some("tunnel:appaires-seulement".into()), "{appel:?}");
        }
        // Il était déjà allumé quand l'utilisateur a appelé : c'est son choix, la session reste.
        let (la, lb) = crate::tunnel::lien::relier_identifie(&d.a, &d.b, super::ALPN).await;
        assert_eq!(essai(la, lb, Some(s.appaires_allumages())).await, (None, vec![], true));
        d.fermer().await;
    }

    /// La tâche de reprise s'arrête dès qu'on lâche les gardes, que la session finisse ou soit abandonnée, et
    /// la session de masque est retirée. Un avis gardé pour « la prochaine opération » sert de témoin : seul un
    /// tour de reprise le fait sortir.
    #[tokio::test]
    async fn p9_tache_de_reprise_arretee_a_la_sortie_de_run_conn() {
        let d = duo().await;
        // Tâche qui rend normalement.
        let (col, m, la) = (Arc::new(Collecteur::default()), d.ca.m(), d.la.clone());
        let (partir, signal) = tokio::sync::oneshot::channel::<()>();
        let (col2, m2) = (col.clone(), m.clone());
        let tache = tokio::spawn(async move {
            let gardes = super::demarrer_masque(col2, &m2, &la).await;
            assert!(gardes.is_some());
            let _ = signal.await;
        });
        for _ in 0..400 {
            if d.ca.sessions() == 1 {
                break;
            }
            pause(10).await;
        }
        d.ca.differer(Avis::Journal("témoin 1".into()));
        assert!(attendre(&col, temoin("témoin 1")).await, "la reprise tourne tant que la session vit");
        partir.send(()).unwrap();
        tache.await.unwrap();
        assert!(attendre_retrait(&d.ca).await, "session de masque non retirée");
        d.ca.differer(Avis::Journal("témoin 2".into()));
        d.h.avancer(std::time::Duration::from_secs(60));
        pause(2_500).await;
        assert_eq!(compter(&col, temoin("témoin 2")), 0, "un tour de reprise après la fin de la session");

        // Tâche abandonnée (routeur lâché) : `abort` en plein `.await`.
        let (col, la) = (Arc::new(Collecteur::default()), d.la.clone());
        let col2 = col.clone();
        let tache = tokio::spawn(async move {
            let _gardes = super::demarrer_masque(col2, &m, &la).await;
            std::future::pending::<()>().await;
        });
        // Le témoin 2, resté en attente, sort à la première opération de la nouvelle session.
        assert!(attendre(&col, temoin("témoin 2")).await);
        d.ca.differer(Avis::Journal("témoin 3".into()));
        assert!(attendre(&col, temoin("témoin 3")).await);
        tache.abort();
        assert!(tache.await.unwrap_err().is_cancelled());
        assert!(attendre_retrait(&d.ca).await, "session de masque non retirée après l'abandon");
        d.ca.differer(Avis::Journal("témoin 4".into()));
        d.h.avancer(std::time::Duration::from_secs(60));
        pause(2_500).await;
        assert_eq!(compter(&col, temoin("témoin 4")), 0, "un tour de reprise après l'abandon");
        d.fermer().await;
    }

    /// Masque brûlé, « exiger » coupé : rien ne repart par le tunnel seul.
    #[tokio::test]
    async fn p9_brule_ne_repart_jamais_par_le_tunnel() {
        let d = duo().await;
        d.ca.masque_seul(true, |e| (e.brule, e.exiger) = (true, false));
        d.cb.masque_seul(false, |_| {});
        let _g = d.demarrer().await;
        let e = super::send_chat(&*d.col_a, &d.slot_a, &d.ca.m(), "Ana", "salut").await.err().expect("refusé");
        assert_eq!(e.to_string(), "MASQUE_BRULE:");
        // Témoin : une demande d'ami, partie après, arrive ; le chat, jamais.
        super::send_freq(&d.slot_a, "Ana", "code").await.unwrap();
        assert!(attendre(&d.col_b, |e| e.0 == "ghost-freq").await);
        assert!(nommes(&d.col_b, "ghost-chat").is_empty() && nommes(&d.col_b, "ghost-chat-masque").is_empty());
        d.fermer().await;
    }

    /// Un texte arrivé sur un lien dont la session de masque est retirée est ignoré, sans réponse ; il compte
    /// comme manquant à l'annonce suivante.
    #[tokio::test]
    async fn p9_texte_d_une_session_retiree_ignore() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let (ga, _gb) = d.demarrer().await;
        d.prets().await;
        drop(ga);
        assert!(attendre_retrait(&d.ca).await);
        let e = super::send_chat(&*d.col_b, &d.slot_b, &d.cb.m(), "Bob", "perdu").await.unwrap();
        assert_eq!((e.protection, e.numero), (Protection::Masque, Some(1)));
        // Témoin d'ordre : une demande d'ami de B, partie après, arrive chez A.
        super::send_freq(&d.slot_b, "Bob", "code").await.unwrap();
        assert!(attendre(&d.col_a, |e| e.0 == "ghost-freq").await);
        pause(1_500).await;
        assert!(nommes(&d.col_a, "ghost-chat-masque").is_empty(), "texte affiché sans session");
        assert_eq!(compter(&d.col_b, |e| quoi(e, "texte-refuse")), 0, "aucun statut 8 déposé");
        // Nouvelle session : le texte compte comme manquant.
        let (la2, lb2) = crate::tunnel::lien::relier_identifie(&d.a, &d.b, super::ALPN).await;
        let col_a2 = Arc::new(Collecteur::default());
        let _ga2 = super::demarrer_masque(col_a2.clone(), &d.ca.m(), &la2).await;
        accueillir_vers(&la2, Some(contexte_de(&la2, &d.ca.m())), col_a2.clone());
        let col_b2 = Arc::new(Collecteur::default());
        let _gb2 = super::demarrer_masque(col_b2.clone(), &d.cb.m(), &lb2).await;
        accueillir_vers(&lb2, Some(contexte_de(&lb2, &d.cb.m())), col_b2.clone());
        assert!(attendre(&col_a2, |e| quoi(e, "manquants") && e.1["n"] == 1).await, "{:?}", col_a2.0.lock().unwrap());
        d.fermer().await;
    }

    /// Un texte porte le pair du lien qui l'a reçu, même quand une session avec un autre ami s'est ouverte depuis.
    #[tokio::test]
    async fn p9_message_d_une_session_remplacee_porte_son_pair() {
        let d = duo().await;
        d.ca.masque_avec(&d.cb);
        let _g = d.demarrer().await;
        d.prets().await;
        let c = ep_local_alpn(super::ALPN).await;
        let (la_c, _lc) = crate::tunnel::lien::relier_identifie(&d.a, &c, super::ALPN).await;
        let gc = super::demarrer_masque(d.col_a.clone(), &d.ca.m(), &la_c).await;
        assert!(gc.is_some());
        super::send_chat(&*d.col_b, &d.slot_b, &d.cb.m(), "Bob", "de B").await.unwrap();
        assert!(attendre(&d.col_a, |e| e.0 == "ghost-chat-masque").await);
        let v = &nommes(&d.col_a, "ghost-chat-masque")[0];
        assert_eq!(v["peer"], code_de(&id(&d.b)));
        assert_ne!(v["peer"], code_de(&id(&c)));
        drop(gc);
        c.close().await;
        d.fermer().await;
    }

    /// Ouverture du coffre : seule la session ANONYME d'un ami déjà épinglé est fermée.
    #[tokio::test]
    async fn p9_fermer_session_anonyme_d_un_ami_epingle() {
        let (s, dossier) = securite_de_test("p9-anonyme");
        let _garde = crate::dossier_de_test::DossierDeTest::garder(&dossier);
        s.creer(phrase(), [1; 32]).await.unwrap();
        let (a, b, c) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        s.epingler_de_test(id(&b), &crate::tunnel::lien::pour("b", id(&b)), &dossier.join("paquets")).await;
        let raison = |e: iroh::endpoint::ConnectionError| match e {
            iroh::endpoint::ConnectionError::ApplicationClosed(f) => f.reason.to_vec(),
            autre => panic!("{autre:?}"),
        };
        // Anonyme, ami épinglé : fermée.
        let (la, lb) = crate::tunnel::lien::relier_anonyme(&a, &b, super::ALPN).await;
        assert_eq!(super::fermer_session_anonyme(&slot_de(&la), &s).await, Some(id(&b)));
        let fin = tokio::time::timeout(std::time::Duration::from_secs(10), lb.closed()).await.expect("non fermée");
        assert_eq!(raison(fin), b"tunnel:retrogradation");
        // Anonyme, inconnu : laissée.
        let (lc, _lcc) = crate::tunnel::lien::relier_anonyme(&a, &c, super::ALPN).await;
        assert_eq!(super::fermer_session_anonyme(&slot_de(&lc), &s).await, None);
        // Identifiée, ami épinglé : laissée.
        let (li, _lib) = crate::tunnel::lien::relier_identifie(&a, &b, super::ALPN).await;
        assert_eq!(super::fermer_session_anonyme(&slot_de(&li), &s).await, None);
        // Aucune session : rien.
        let vide: super::Slot = Arc::new(super::Mutex::new(super::ConnState::default()));
        assert_eq!(super::fermer_session_anonyme(&vide, &s).await, None);
        pause(300).await;
        assert!(lc.close_reason().is_none() && li.close_reason().is_none(), "une session légitime a été fermée");
        for e in [a, b, c] {
            e.close().await;
        }
    }

    /// Deux pairs SANS masque échangent comme avant : aucune trame 13, 14 ou 15 sur le fil, des deux côtés,
    /// et le chat passe par le tunnel seul.
    #[tokio::test]
    async fn p9_un_pair_sans_masque_echange_comme_avant() {
        let d = duo().await;
        let ga = super::demarrer_masque(d.col_a.clone(), &d.ca.m(), &d.la).await;
        let gb = super::demarrer_masque(d.col_b.clone(), &d.cb.m(), &d.lb).await;
        assert!(ga.is_some() && gb.is_some(), "une session pour tout lien identifié");
        let types = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        for (lien, cote, col) in [(&d.la, &d.ca, &d.col_a), (&d.lb, &d.cb, &d.col_b)] {
            let (lien, contexte, col, types) = (lien.clone(), contexte_de(lien, &cote.m()), col.clone(), types.clone());
            tokio::spawn(async move {
                let de = lien.remote_id().to_string();
                while let Ok((send, mut recv)) = lien.accept_bi().await {
                    let (lien, contexte, col, types, de) = (lien.clone(), contexte.clone(), col.clone(), types.clone(), de.clone());
                    tokio::spawn(async move {
                        let mut kind = [0u8; 1];
                        if recv.read_exact(&mut kind).await.is_ok() && kind[0] == super::KIND_CELLULE {
                            if let Some((trames, _ordre)) = lien.recevoir_cellule(send, &mut recv).await {
                                for t in trames {
                                    types.lock().unwrap().push(t[0]);
                                    super::traiter_trame_session(&*col, &lien, &de, &t, &contexte).await;
                                }
                            }
                        }
                    });
                }
            });
        }
        let ea = super::send_chat(&*d.col_a, &d.slot_a, &d.ca.m(), "Ana", "salut").await.unwrap();
        let eb = super::send_chat(&*d.col_b, &d.slot_b, &d.cb.m(), "Bob", "bonjour").await.unwrap();
        assert_eq!((ea.protection, ea.numero, eb.protection, eb.numero), (Protection::Tunnel, None, Protection::Tunnel, None));
        assert!(attendre(&d.col_b, |e| e.0 == "ghost-chat").await && attendre(&d.col_a, |e| e.0 == "ghost-chat").await);
        // Le temps de plusieurs tours de reprise : toujours rien du masque.
        pause(2_500).await;
        assert_eq!(nommes(&d.col_b, "ghost-chat"), [serde_json::json!({ "name": "Ana", "text": "salut", "masque": "sans" })]);
        assert_eq!(nommes(&d.col_a, "ghost-chat"), [serde_json::json!({ "name": "Bob", "text": "bonjour", "masque": "sans" })]);
        assert_eq!(*types.lock().unwrap(), [super::KIND_CHAT, super::KIND_CHAT], "seules les trames d'avant passent");
        for col in [&d.col_a, &d.col_b] {
            assert_eq!(compter(col, |e| e.0 == "ghost-masque" || e.0 == "ghost-chat-masque"), 0, "{:?}", col.0.lock().unwrap());
        }
        drop((ga, gb));
        d.fermer().await;
    }
}
