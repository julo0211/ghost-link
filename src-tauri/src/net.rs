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
use zeroize::Zeroize;

pub const ALPN: &[u8] = b"ghost-link/file/0";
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
pub const GROUP_ALPN: &[u8] = b"ghost-link/group/0";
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
    conn: Option<Connection>,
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
    pub conn: Connection,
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
fn mesh_admit(mesh: &Mesh, peer: &str, conn: &Connection, outgoing: bool, me: &str) -> Option<u64> {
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

/// Canal binaire vers la WebView pour la vidéo native reçue (video_receive_attach).
/// Un seul récepteur : le dernier attach (rechargement de page) remplace le précédent.
pub type VideoRx = Arc<StdMutex<Option<tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>>>>;

/// Codes dont une connexion de maillage est EN COURS d'établissement.
/// Évite que deux appels concurrents (invitation + open_group, ou deux groupes
/// partageant un membre au démarrage) ne composent le même pair en parallèle —
/// la 2ᵉ connexion fermait alors la 1ʳᵉ, faisant parfois perdre l'invitation.
pub type Connecting = Arc<StdMutex<HashSet<String>>>;

pub async fn current(slot: &Slot) -> Option<Connection> {
    slot.lock().await.conn.clone()
}

/// Réglages partagés, modifiables à chaud depuis l'UI.
#[derive(Clone, Default)]
pub struct Settings {
    pub download_dir: Arc<StdMutex<Option<PathBuf>>>,
    pub only_friends: Arc<AtomicBool>,
    pub friends: Arc<StdMutex<HashSet<String>>>,
    pub file_pending: Arc<StdMutex<HashMap<u64, tokio::sync::oneshot::Sender<bool>>>>,
    pub file_counter: Arc<AtomicU64>,
    // Offres de fichiers de GROUPE en attente d'autorisation (comme le 1-à-1).
    pub gfile_pending: Arc<StdMutex<HashMap<u64, tokio::sync::oneshot::Sender<bool>>>>,
    pub gfile_counter: Arc<AtomicU64>,
    // F5 : horodatage de la derniere demande de connexion par pair (anti-spam de la banniere).
    pub rate: Arc<StdMutex<HashMap<String, std::time::Instant>>>,
    /// Fichiers EFFECTIVEMENT reçus pendant cette session (chemins canoniques, bornés) : seule
    /// autorisation de lecture de `read_image_bytes` pour l'aperçu d'une image reçue. Même
    /// motif que `DroppedPaths` (main.rs) : alimenté uniquement par le code réseau, jamais par
    /// une commande. Remplace l'ancien confinement « tout ce qui est sous le dossier de
    /// réception », contournable en deux appels : `set_download_dir("C:\\")` puis lecture.
    pub received: Arc<StdMutex<std::collections::VecDeque<PathBuf>>>,
}

/// Borne du registre des fichiers reçus (les plus anciens sortent en premier).
const MAX_RECEIVED: usize = 64;

impl Settings {
    /// Mémorise un fichier que NOUS venons d'écrire et de vérifier (intégrité OK).
    pub fn note_received(&self, p: &Path) {
        if let Ok(c) = p.canonicalize() {
            let mut r = self.received.lock().unwrap_or_else(|e| e.into_inner());
            r.retain(|x| x != &c);
            r.push_back(c);
            while r.len() > MAX_RECEIVED {
                r.pop_front();
            }
        }
    }
    /// `p` (déjà canonique) est-il un fichier reçu pendant cette session ?
    pub fn was_received(&self, p: &Path) -> bool {
        self.received.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|x| x == p)
    }
    /// Dossier de réception courant (configuré, sinon Téléchargements, sinon temp).
    fn recv_dir(&self) -> PathBuf {
        self.download_dir
            .lock()
            // Anti-poison, comme partout ailleurs dans le fichier : un `unwrap()` nu ici
            // ferait paniquer TOUTE réception ultérieure si un thread panique un jour en
            // tenant ce verrou. C'était le seul site du module à ne pas le faire.
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| dirs::download_dir().unwrap_or_else(std::env::temp_dir))
    }
    /// Un pair entrant est-il autorisé ? (toujours oui si le filtre amis est désactivé)
    fn allows(&self, peer_id: &str) -> bool {
        if !self.only_friends.load(Ordering::SeqCst) {
            return true;
        }
        self.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(peer_id)
    }
}

/// Connexions entrantes en attente d'autorisation (id → canal de réponse Accepter/Refuser).
#[derive(Clone, Default)]
pub struct Incoming {
    pending: Arc<StdMutex<HashMap<u64, tokio::sync::oneshot::Sender<bool>>>>,
    counter: Arc<AtomicU64>,
}

/// Place retenue par UNE demande de connexion entrante en attente de réponse. Elle est rendue à
/// la destruction de la garde, QUEL QUE SOIT le chemin de sortie : réponse, délai, ou abandon du
/// futur. Ce dernier cas est celui qu'un `remove` placé après l'attente manquait : iroh abandonne
/// les tâches d'un routeur arrêté (`rotate_eph` remplace le routeur éphémère), et chaque entrée
/// orpheline comptait pour toujours dans le plafond — huit abandons, et toute connexion entrante
/// était refusée « busy » jusqu'au redémarrage (audit 2026-11).
struct DemandeEnAttente {
    incoming: Incoming,
    id: u64,
}

impl Drop for DemandeEnAttente {
    fn drop(&mut self) {
        self.incoming.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
    }
}

impl Incoming {
    /// Enregistre une demande SI le plafond n'est pas atteint. Contrôle ET insertion se font sous le
    /// même verrou : avant, deux demandes simultanées passaient toutes deux le contrôle avant que
    /// l'une n'insère. Renvoie la garde (qui libère la place) et le canal de la réponse.
    fn enregistrer(&self) -> Option<(DemandeEnAttente, tokio::sync::oneshot::Receiver<bool>)> {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if p.len() >= MAX_PENDING_INCOMING {
            return None;
        }
        let id = self.counter.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
        p.insert(id, tx);
        Some((DemandeEnAttente { incoming: self.clone(), id }, rx))
    }
}

/// Réponse de l'utilisateur à une demande de connexion entrante.
pub fn respond_incoming(incoming: &Incoming, id: u64, accept: bool) {
    if let Some(tx) = incoming.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
        let _ = tx.send(accept);
    }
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
}

impl std::fmt::Debug for Ghost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ghost")
    }
}

impl ProtocolHandler for Ghost {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let peer = connection.remote_id().to_string();
        // F5 : anti-spam — ignorer les connexions repetees d'un meme pair trop rapprochees.
        {
            let mut r = self.settings.rate.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            if let Some(t) = r.get(&peer) {
                if now.duration_since(*t) < std::time::Duration::from_secs(2) {
                    connection.close(0u32.into(), b"rate-limited");
                    return Ok(());
                }
            }
            // Borner la HashMap : purger les entrées hors fenêtre (2 s) à l'insertion,
            // sinon un pair changeant d'identité éphémère la fait croître sans limite.
            r.retain(|_, t| now.duration_since(*t) < std::time::Duration::from_secs(2));
            r.insert(peer.clone(), now);
        }
        // Filtre « amis uniquement » : on refuse les pairs inconnus avant tout.
        if !self.settings.allows(&peer) {
            connection.close(0u32.into(), b"not-a-friend");
            let _ = self.app.emit("ghost-refused", &peer);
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
        let Some((demande, rx)) = self.incoming.enregistrer() else {
            connection.close(0u32.into(), b"busy");
            return Ok(());
        };
        let id = demande.id;
        let _ = self
            .app
            .emit("ghost-incoming", serde_json::json!({ "id": id, "peer": peer }));
        let accepted = matches!(
            tokio::time::timeout(std::time::Duration::from_secs(45), rx).await,
            Ok(Ok(true))
        );
        drop(demande); // rend la place tout de suite, avant la suite de la session
        if !accepted {
            connection.close(0u32.into(), b"refused");
            let _ = self
                .app
                .emit("ghost-incoming-cancel", serde_json::json!({ "id": id }));
            return Ok(());
        }
        run_conn(
            self.app.clone(),
            self.slot.clone(),
            self.recv_cancel.clone(),
            self.settings.clone(),
            connection,
            self.eph,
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
    /// Avis à montrer à l'utilisateur au démarrage (identité recréée ou temporaire, dossier de
    /// réception écarté…), décidés AVANT que la WebView existe : l'UI les lit par la commande
    /// `startup_notices` (un événement émis ici serait parti dans le vide).
    pub startup_notices: Vec<String>,
}

/// Identité éphémère : clé aléatoire en mémoire, remplaçable à chaud (rotation).
pub struct Eph {
    endpoint: Endpoint,
    _router: Router,
}

/// Emplacement du fichier d'identité (clé secrète ed25519), dans le dossier de données de l'app.
fn identity_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(std::env::temp_dir);
    base.join("ghost-link").join("identity.key")
}

/// Ancien emplacement (Roaming) — pour migrer une identite creee avant le passage en Local.
fn legacy_identity_path() -> PathBuf {
    let base = dirs::data_dir().unwrap_or_else(std::env::temp_dir);
    base.join("ghost-link").join("identity.key")
}

/// Espace disque disponible (octets) pour ce dossier, si mesurable.
fn free_space(dir: &Path) -> Option<u64> {
    fs2::available_space(dir).ok()
}

/// Identité permanente chargée, avec l'éventuel avis à montrer à l'utilisateur.
pub struct IdentiteChargee {
    pub cle: SecretKey,
    /// `Some` dès que l'identité n'est PAS celle que l'utilisateur avait, ou n'a pas pu être
    /// enregistrée : l'UI doit le dire (jamais de changement d'identité silencieux).
    pub avis: Option<String>,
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

fn lire_identite(path: &Path) -> LectureIdentite {
    let mut dernier = None;
    for essai in 0..ESSAIS_LECTURE_IDENTITE {
        if essai > 0 {
            std::thread::sleep(PAUSE_LECTURE_IDENTITE);
        }
        match std::fs::read(path) {
            Ok(mut bytes) => {
                // Priorité au format chiffré (DPAPI) ; sinon ancien format clair (32 octets).
                let res = if let Some(mut arr) = decrypt_key(&bytes) {
                    let sk = SecretKey::from_bytes(&arr);
                    // Effacer la copie déchiffrée : `SecretKey` garde la sienne pour la vie du
                    // processus (rien à y faire ici), mais ce tampon-ci, lui, part au recyclage
                    // du tas et peut finir dans le fichier d'échange, l'hibernation ou un
                    // vidage mémoire. Gain modeste et honnête : sous Windows un processus du
                    // même utilisateur peut déjà lire notre mémoire — ce n'est pas ce modèle
                    // d'attaquant que l'on vise, mais les traces qui SURVIVENT au processus.
                    arr.zeroize();
                    LectureIdentite::Chiffree(sk)
                } else if bytes.len() == 32 {
                    // Chemin de MIGRATION : ici `bytes` contient la clé EN CLAIR.
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    let sk = SecretKey::from_bytes(&arr);
                    arr.zeroize();
                    LectureIdentite::Claire(sk)
                } else {
                    LectureIdentite::Indechiffrable
                };
                bytes.zeroize();
                return res;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LectureIdentite::Absente,
            Err(e) => dernier = Some(e),
        }
    }
    LectureIdentite::Inaccessible(dernier.expect("au moins un essai de lecture"))
}

/// Migration : si une clé existe à l'ancien emplacement (Roaming) mais pas dans Local, la déplacer.
fn migrer_ancien_emplacement(path: &Path, legacy: &Path) {
    if path.exists() || legacy == path || !legacy.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::rename(legacy, path).is_err() {
        if let Ok(mut b) = std::fs::read(legacy) {
            if ecrire_atomiquement(path, &b).is_ok() {
                let _ = std::fs::remove_file(legacy);
            }
            b.zeroize();
        }
    }
}

/// Ouvre `path` en écriture, en CRÉATION EXCLUSIVE : ne tronque rien et ne suit pas un lien
/// préexistant (physique ou symbolique) placé à cet emplacement. Unix : mode 0600 dès la
/// création, sans fenêtre pendant laquelle la clé serait lisible par d'autres.
fn creer_exclusif(path: &Path) -> std::io::Result<std::fs::File> {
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
fn mettre_de_cote(path: &Path) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let nom = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "identity.key".into());
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for n in 0u32..1000 {
        let suffixe = if n == 0 { String::new() } else { format!("-{n}") };
        let cible = path.with_file_name(format!("{nom}.illisible-{secs}{suffixe}"));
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
                std::fs::remove_file(path)?;
                return Ok(cible);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "trop de copies d'identité déjà mises de côté"))
}

/// Génère une identité, l'enregistre, et complète l'avis si l'enregistrement échoue.
fn nouvelle_identite(path: &Path, avis: Option<String>) -> IdentiteChargee {
    let cle = SecretKey::generate();
    let avis = match save_secret(path, &cle) {
        Ok(()) => avis,
        Err(e) => {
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
    IdentiteChargee { cle, avis }
}

/// Identité TEMPORAIRE, jamais écrite : le fichier existant n'est ni remplacé ni déplacé.
fn identite_temporaire(avis: String) -> IdentiteChargee {
    IdentiteChargee { cle: SecretKey::generate(), avis: Some(avis) }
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
fn charger_identite(path: &Path, legacy: &Path) -> IdentiteChargee {
    migrer_ancien_emplacement(path, legacy);
    match lire_identite(path) {
        LectureIdentite::Chiffree(cle) => IdentiteChargee { cle, avis: None },
        LectureIdentite::Claire(cle) => {
            // Rechiffre. Si l'écriture échoue, le fichier clair reste en place et sera relu tel quel.
            let _ = save_secret(path, &cle);
            IdentiteChargee { cle, avis: None }
        }
        LectureIdentite::Absente => nouvelle_identite(path, None),
        LectureIdentite::Indechiffrable => match mettre_de_cote(path) {
            Ok(copie) => nouvelle_identite(
                path,
                Some(format!(
                    "Ton fichier d'identité n'a pas pu être déchiffré (lié à un autre compte Windows, ou abîmé). Une NOUVELLE identité a été créée : ton code permanent a changé et tes amis devront t'ajouter à nouveau. L'ancien fichier est conservé, intact : {}",
                    copie.display()
                )),
            ),
            Err(e) => identite_temporaire(format!(
                "Ton fichier d'identité est illisible et n'a pas pu être mis de côté ({e}). Cette session utilise une identité TEMPORAIRE : rien n'a été modifié sur le disque. Ferme ghost link, répare l'accès à {} puis relance-le.",
                path.display()
            )),
        },
        LectureIdentite::Inaccessible(e) => identite_temporaire(format!(
            "Impossible de lire ton fichier d'identité ({e}). Cette session utilise une identité TEMPORAIRE : rien n'a été modifié sur le disque. Ferme ghost link, répare l'accès à {} puis relance-le.",
            path.display()
        )),
    }
}

/// Écrit la clé d'identité, chiffrée au repos. Sous Windows via DPAPI : déchiffrable
/// uniquement par la même session Windows (illisible via une copie du fichier ou un autre compte).
fn save_secret(path: &Path, sk: &SecretKey) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut clair = sk.to_bytes();
    let mut data = encrypt_key(&clair);
    clair.zeroize();
    // Si DPAPI a échoué, `data` EST la clé en clair (repli assumé plus bas) : dans ce cas
    // l'effacer après écriture évite au moins d'en laisser une copie sur le tas.
    let res = ecrire_atomiquement(path, &data);
    data.zeroize();
    res
}

/// Écrit `data` dans un fichier voisin puis le fait passer sur `path` d'un seul `rename` : une
/// coupure de courant ou un plantage en plein milieu laisse l'ANCIEN fichier intact au lieu d'un
/// fichier tronqué — et un fichier d'identité tronqué, c'est une identité perdue.
fn ecrire_atomiquement(path: &Path, data: &[u8]) -> std::io::Result<()> {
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

#[cfg(windows)]
fn encrypt_key(plain: &[u8]) -> Vec<u8> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &in_blob as *const CRYPT_INTEGER_BLOB,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob as *mut CRYPT_INTEGER_BLOB,
        );
        if ok != 0 && !out_blob.pbData.is_null() {
            let v = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
            let _ = LocalFree(out_blob.pbData as *mut core::ffi::c_void);
            v
        } else {
            // Échec DPAPI : on ne bloque pas l'app (retombe sur le format clair).
            plain.to_vec()
        }
    }
}

#[cfg(windows)]
fn decrypt_key(stored: &[u8]) -> Option<[u8; 32]> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: stored.len() as u32,
            pbData: stored.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &in_blob as *const CRYPT_INTEGER_BLOB,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob as *mut CRYPT_INTEGER_BLOB,
        );
        if ok == 0 || out_blob.pbData.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let res = if slice.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(slice);
            Some(arr)
        } else {
            None
        };
        // Le tampon LocalAlloc rendu par CryptUnprotectData contient la clé EN CLAIR.
        // LocalFree ne l'écrase pas : sans ce write_bytes, ces 32 octets restent tels
        // quels dans le tas recyclé par le processus.
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        let _ = LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        res
    }
}

#[cfg(not(windows))]
fn encrypt_key(plain: &[u8]) -> Vec<u8> {
    plain.to_vec()
}

#[cfg(not(windows))]
fn decrypt_key(stored: &[u8]) -> Option<[u8; 32]> {
    if stored.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(stored);
        Some(arr)
    } else {
        None
    }
}

/// Fichier mémorisant le dossier de réception choisi.
fn download_dir_path() -> PathBuf {
    let base = dirs::data_dir().unwrap_or_else(std::env::temp_dir);
    base.join("ghost-link").join("download_dir.txt")
}
fn load_download_dir() -> Option<PathBuf> {
    let raw = std::fs::read_to_string(download_dir_path()).ok()?;
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(PathBuf::from(t))
    }
}
fn save_download_dir(dir: &str) {
    let path = download_dir_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, dir.trim());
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

/// Définit (et mémorise) le dossier de réception. Chaîne vide = défaut (Téléchargements).
pub fn set_download_dir(settings: &Settings, path: &str) {
    let p = path.trim();
    *settings.download_dir.lock().unwrap_or_else(|e| e.into_inner()) = if p.is_empty() { None } else { Some(PathBuf::from(p)) };
    save_download_dir(p);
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
    let base = dirs::data_dir().unwrap_or_else(std::env::temp_dir);
    base.join("ghost-link").join("access.json")
}

/// Relit le contrôle d'accès. Fichier absent = première exécution : on garde le
/// comportement historique (ouvert). Fichier présent mais ILLISIBLE = l'utilisateur a
/// configuré quelque chose que l'on n'arrive pas à relire : on échoue du côté FERMÉ
/// (filtre actif, carnet vide) le temps que la WebView repousse ses réglages. Échouer
/// ouvert dans ce cas rouvrirait exactement le trou que l'on ferme.
fn load_access() -> (bool, HashSet<String>) {
    let raw = match std::fs::read_to_string(access_path()) {
        Ok(r) => r,
        Err(_) => return (false, HashSet::new()),
    };
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return (true, HashSet::new()),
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
    (only, friends)
}

/// Écrit l'état courant du contrôle d'accès. Best-effort : un échec d'écriture ne doit
/// jamais empêcher le réglage de prendre effet EN MÉMOIRE pour la session en cours.
fn save_access(settings: &Settings) {
    let path = access_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let friends: Vec<String> = settings
        .friends
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    let v = serde_json::json!({
        "only_friends": settings.only_friends.load(Ordering::SeqCst),
        "friends": friends,
    });
    let _ = std::fs::write(&path, v.to_string());
}

pub fn set_only_friends(settings: &Settings, on: bool) {
    settings.only_friends.store(on, Ordering::SeqCst);
    save_access(settings);
}
pub fn set_friends(settings: &Settings, codes: Vec<String>) {
    {
        let mut s = settings.friends.lock().unwrap_or_else(|e| e.into_inner());
        s.clear();
        for c in codes {
            let c = c.trim();
            if !c.is_empty() {
                s.insert(c.to_string());
            }
        }
    }
    save_access(settings);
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

/// Réponse de l'utilisateur à une offre de fichier entrante (true = accepter, false = refuser).
pub fn respond_file(settings: &Settings, id: u64, accept: bool) {
    if let Some(tx) = settings.file_pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
        let _ = tx.send(accept);
    }
}

/// Réponse de l'utilisateur à une offre de fichier de GROUPE entrante.
pub fn respond_gfile(settings: &Settings, id: u64, accept: bool) {
    if let Some(tx) = settings.gfile_pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
        let _ = tx.send(accept);
    }
}

/// Construit un endpoint iroh (fenêtres QUIC élargies pour viser ~1 Gbps).
async fn build_endpoint(secret: SecretKey) -> anyhow::Result<Endpoint> {
    let transport = iroh::endpoint::QuicTransportConfig::builder()
        .stream_receive_window(iroh::endpoint::VarInt::from_u32(16 * 1024 * 1024))
        .receive_window(iroh::endpoint::VarInt::from_u32(64 * 1024 * 1024))
        .send_window(64 * 1024 * 1024)
        // Gros transferts : un fichier de 30 Go+ est haché (SHA-256) en entier AVANT
        // d'ouvrir le moindre flux ; sans keep-alive, la connexion reste inactive
        // pendant ce calcul et l'idle-timeout par défaut la coupe → l'envoi échoue.
        // Keep-alive 10 s + idle-timeout généreux (3 min) gardent la connexion vivante.
        .keep_alive_interval(std::time::Duration::from_secs(10))
        .max_idle_timeout(Some(std::time::Duration::from_secs(180).try_into().unwrap()))
        .build();
    Endpoint::builder(presets::N0)
        .secret_key(secret)
        .transport_config(transport)
        .bind()
        .await
        .map_err(|e| anyhow::anyhow!("bind iroh: {e}"))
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
) -> Router {
    Router::builder(endpoint.clone())
        .accept(
            ALPN,
            Ghost {
                app: app.clone(),
                slot: slot.clone(),
                recv_cancel: recv_cancel.clone(),
                settings: settings.clone(),
                incoming: incoming.clone(),
                eph,
            },
        )
        .accept(
            GROUP_ALPN,
            GroupHandler {
                app: app.clone(),
                mesh: mesh.clone(),
                settings: settings.clone(),
                video_rx: video_rx.clone(),
                me: me.to_string(),
            },
        )
        .accept(
            PRESENCE_ALPN,
            Presence {
                settings: settings.clone(),
            },
        )
        .spawn()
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
        let is_friend = self.settings.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(&peer);
        if !is_friend {
            connection.close(0u32.into(), b"not-a-friend");
            return Ok(());
        }
        match mesh_admit(&self.mesh, &peer, &connection, false, &self.me) {
            Some(token) => {
                run_mesh_conn(self.app.clone(), self.mesh.clone(), self.settings.clone(), self.video_rx.clone(), peer, connection, token).await
            }
            // Numérotation croisée perdue au départage : l'autre sens est la connexion gardée.
            None => connection.close(0u32.into(), b"duplicate"),
        }
        Ok(())
    }
}

async fn read_lp16<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<String> {
    let mut l = [0u8; 2];
    recv.read_exact(&mut l).await?;
    let n = u16::from_be_bytes(l) as usize;
    let mut b = vec![0u8; n];
    recv.read_exact(&mut b).await?;
    Ok(String::from_utf8_lossy(&b).to_string())
}
async fn read_lp32<R: AsyncReadExt + Unpin>(recv: &mut R) -> anyhow::Result<String> {
    let mut l = [0u8; 4];
    recv.read_exact(&mut l).await?;
    let n = u32::from_be_bytes(l) as usize;
    if n > 512 * 1024 {
        anyhow::bail!("message trop long");
    }
    let mut b = vec![0u8; n];
    recv.read_exact(&mut b).await?;
    Ok(String::from_utf8_lossy(&b).to_string())
}
async fn write_lp16<W: AsyncWriteExt + Unpin>(send: &mut W, s: &str) -> anyhow::Result<()> {
    let b = s.as_bytes();
    send.write_all(&(b.len() as u16).to_be_bytes()).await?;
    send.write_all(b).await?;
    Ok(())
}
async fn write_lp32<W: AsyncWriteExt + Unpin>(send: &mut W, s: &str) -> anyhow::Result<()> {
    let b = s.as_bytes();
    send.write_all(&(b.len() as u32).to_be_bytes()).await?;
    send.write_all(b).await?;
    Ok(())
}
async fn write_lp32_bytes<W: AsyncWriteExt + Unpin>(send: &mut W, b: &[u8]) -> anyhow::Result<()> {
    send.write_all(&(b.len() as u32).to_be_bytes()).await?;
    send.write_all(b).await?;
    Ok(())
}
/// Budget d'images inline EN VOL, pour tout le processus.
///
/// La borne unitaire (MAX_IMG_WIRE) était correcte mais ne bornait QUE l'image courante :
/// chaque flux bidi est traité dans son propre `tokio::spawn`, et quinn autorise 100 flux
/// bidi concurrents par défaut (iroh ne réduit pas ce réglage). Un pair pouvait donc faire
/// allouer ~100 × 8 Mio d'un coup. 96 Mio ≈ 4 images de 8 Mio avec leur amplification
/// (octets bruts + base64 ≈ ×1,33 + sérialisation JSON de l'événement, soit ~×3) : très
/// au-dessus de tout usage légitime — deux personnes qui collent une image en même temps
/// passent sans s'en apercevoir — et très en dessous du pic actuel.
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
    recv.read_exact(&mut l).await?;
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
/// Refus VOLONTAIRE d'une image entrante (une limite de ghost link), à distinguer d'une coupure
/// réseau : seul le premier mérite d'être dit à l'utilisateur. Le texte (`Display`) est celui que
/// l'UI affiche entre parenthèses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusImage {
    TropGrande,
    TropEnVol,
    TropLente,
    Mime,
}

impl std::fmt::Display for RefusImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RefusImage::TropGrande => "image trop grande",
            RefusImage::TropEnVol => "trop d'images en vol",
            RefusImage::TropLente => "image trop lente",
            RefusImage::Mime => "mime refusé",
        })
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
fn signaler_refus_image(app: &AppHandle, limiteur: &StdMutex<Option<std::time::Instant>>, from: &str, e: &anyhow::Error) {
    let Some(refus) = extraire_refus(e) else { return };
    let dit = doit_signaler(&mut limiteur.lock().unwrap_or_else(|e| e.into_inner()), std::time::Instant::now(), FENETRE_REFUS_IMAGE);
    if dit {
        let _ = app.emit("ghost-img-refused", serde_json::json!({ "from": from, "reason": refus.to_string() }));
    }
}

pub fn mime_ok(m: &str) -> bool {
    matches!(m, "image/png" | "image/jpeg" | "image/gif" | "image/webp")
}

/// Seau à jetons du relais vidéo d'UN pair (partagé entre ses flux) : (budget, dernier refill).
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
async fn recv_video_frames(
    from: &str,
    recv: &mut iroh::endpoint::RecvStream,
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
            let now = std::time::Instant::now();
            b.0 = (b.0 + (now - b.1).as_micros() as i64 * RELAY_RATE / 1_000_000).min(RELAY_BURST);
            b.1 = now;
            if b.0 < len as i64 {
                false
            } else {
                b.0 -= len as i64;
                true
            }
        };
        if !allowed {
            wait_key = true; // image jetée (flood ou WebView à la traîne)
            continue;
        }
        wait_key = false;
        let ch = video_rx.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(ch) = ch {
            let _ = ch.send(tauri::ipc::InvokeResponseBody::Raw(msg));
        }
    }
}

/// Boucle de réception d'une connexion de maillage (un pair du groupe). `token` = celui
/// rendu par `mesh_admit` : la connexion est DÉJÀ inscrite au maillage.
async fn run_mesh_conn(app: AppHandle, mesh: Mesh, settings: Settings, video_rx: VideoRx, peer: String, connection: Connection, token: u64) {
    let _ = app.emit("ghost-mesh-up", &peer);
    let inbounds: Inbounds = Arc::new(StdMutex::new(HashMap::new()));
    let quota_img: Arc<AtomicU64> = Arc::new(AtomicU64::new(0)); // images en vol de CETTE connexion
    let refus_img: Arc<StdMutex<Option<std::time::Instant>>> = Arc::new(StdMutex::new(None)); // rythme des signalements de refus

    // Flux UNI-directionnels entrants : vidéo native (GKIND_VIDEO). Tâche sœur de la
    // boucle bi ci-dessous, abandonnée quand la connexion tombe (uni_task.abort()).
    let uni_task = {
        let conn = connection.clone();
        let from = peer.clone();
        let video_rx = video_rx.clone();
        let app = app.clone();
        tokio::spawn(async move {
            // Au plus 2 flux vidéo décodés en même temps par pair : le cas légitime
            // en vaut 1 (+1 pour le chevauchement stop/relance) — au-delà, c'est un
            // pair hostile qui cherche à saturer CPU/mémoire : flux ignorés. Le seau
            // à jetons du relais est LUI AUSSI par pair (partagé entre ses flux).
            let active = Arc::new(AtomicU64::new(0));
            let relay_budget: RelayBudget =
                Arc::new(StdMutex::new((RELAY_BURST, std::time::Instant::now())));
            while let Ok(mut recv) = conn.accept_uni().await {
                let from = from.clone();
                let video_rx = video_rx.clone();
                let app = app.clone();
                let active = active.clone();
                let relay_budget = relay_budget.clone();
                tokio::spawn(async move {
                    let mut kind = [0u8; 1];
                    if AsyncReadExt::read_exact(&mut recv, &mut kind).await.is_err() {
                        return;
                    }
                    if kind[0] == GKIND_VIDEO {
                        if active.fetch_add(1, Ordering::SeqCst) >= 2 {
                            active.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                        recv_video_frames(&from, &mut recv, &video_rx, &relay_budget).await;
                        active.fetch_sub(1, Ordering::SeqCst);
                        // Le flux est fini (arrêt, erreur, connexion) : le dire à l'UI,
                        // sinon la vignette resterait figée en ayant l'air vivante.
                        let _ = app.emit("ghost-video-rx-end", &from);
                    }
                    // Autre type : ignoré (compat ascendante + sécurité).
                });
            }
        })
    };

    #[allow(clippy::while_let_loop)]
    loop {
        match connection.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let a = app.clone();
                let from = peer.clone();
                let settings = settings.clone();
                let inbounds = inbounds.clone();
                let quota_img = quota_img.clone();
                let refus_img = refus_img.clone();
                tokio::spawn(async move {
                    let mut kind = [0u8; 1];
                    if recv.read_exact(&mut kind).await.is_err() {
                        return;
                    }
                    if kind[0] == GKIND_CHAT {
                        if let (Ok(gid), Ok(author), Ok(text)) = (
                            read_lp16(&mut recv).await,
                            read_lp16(&mut recv).await,
                            read_lp32(&mut recv).await,
                        ) {
                            let _ = a.emit("ghost-gchat", serde_json::json!({ "group": gid, "author": author, "text": text, "from": from }));
                        }
                    } else if kind[0] == GKIND_INVITE {
                        if let (Ok(gid), Ok(name), Ok(members)) = (
                            read_lp16(&mut recv).await,
                            read_lp16(&mut recv).await,
                            read_lp32(&mut recv).await,
                        ) {
                            let _ = a.emit("ghost-ginvite", serde_json::json!({ "id": gid, "name": name, "members": members, "from": from }));
                        }
                    } else if kind[0] == GKIND_CALL {
                        if let Ok(gid) = read_lp16(&mut recv).await {
                            let _ = a.emit("ghost-gcall", serde_json::json!({ "group": gid, "from": from }));
                        }
                    } else if kind[0] == GKIND_SIGNAL {
                        if let Ok(data) = read_lp32(&mut recv).await {
                            let _ = a.emit("ghost-signal", serde_json::json!({ "from": from, "data": data }));
                        }
                    } else if kind[0] == GKIND_GMEMBERS {
                        // Sync de roster : un membre a ajouté des gens → l'UI fait l'union.
                        if let (Ok(gid), Ok(name), Ok(members)) = (
                            read_lp16(&mut recv).await,
                            read_lp16(&mut recv).await,
                            read_lp32(&mut recv).await,
                        ) {
                            let _ = a.emit("ghost-gmembers", serde_json::json!({ "group": gid, "name": name, "members": members, "from": from }));
                        }
                    } else if kind[0] == GKIND_KICK {
                        // Un vote d'exclusion : [gid][cible][votant]. L'UI tallie et applique.
                        if let (Ok(gid), Ok(target), Ok(voter)) = (
                            read_lp16(&mut recv).await,
                            read_lp16(&mut recv).await,
                            read_lp16(&mut recv).await,
                        ) {
                            let _ = a.emit("ghost-kick", serde_json::json!({ "group": gid, "target": target, "voter": voter, "from": from }));
                        }
                    } else if kind[0] == GKIND_VOICE {
                        // [u16 gid][u8 inCall] — présence dans le vocal du groupe.
                        if let Ok(gid) = read_lp16(&mut recv).await {
                            let mut f = [0u8; 1];
                            if AsyncReadExt::read_exact(&mut recv, &mut f).await.is_ok() {
                                let _ = a.emit("ghost-voice-presence", serde_json::json!({ "group": gid, "code": from, "inCall": f[0] == 1 }));
                            }
                        }
                    } else if kind[0] == GKIND_GIMG {
                        let parsed: anyhow::Result<(String, String, String, String, Vec<u8>, ImgBudget)> = async {
                            let gid = read_lp16(&mut recv).await?;
                            let author = read_lp16(&mut recv).await?;
                            let name = read_lp16(&mut recv).await?;
                            let mime = read_lp16(&mut recv).await?;
                            if !mime_ok(&mime) {
                                anyhow::bail!(RefusImage::Mime);
                            }
                            let (data, budget) = read_img_bytes(&mut recv, &quota_img).await?;
                            Ok((gid, author, name, mime, data, budget))
                        }
                        .await;
                        // `_budget` est nommé pour vivre jusqu'à la fin du bloc : c'est
                        // l'emit (base64 + sérialisation) qui coûte le plus de mémoire, le
                        // rendre avant serait compter faux. `_b` le libérerait aussitôt.
                        match parsed {
                            Ok((gid, author, name, mime, data, _budget)) => {
                                use base64::Engine;
                                let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                                let _ = a.emit("ghost-gchat-img", serde_json::json!({ "group": gid, "author": author, "name": name, "mime": mime, "dataB64": b64, "from": from }));
                            }
                            // Refus volontaire : le dire (sinon l'image n'arrive jamais, sans trace).
                            Err(e) => signaler_refus_image(&a, &refus_img, &from, &e),
                        }
                    } else if kind[0] == GKIND_GFILE {
                        let _ = recv_gfile(&a, &settings, &from, &mut send, &mut recv, &inbounds).await;
                    } else if kind[0] == GKIND_GFDATA {
                        // Flux de données d'un fichier de groupe : [u64 id][u64 offset][u64 len] puis octets.
                        let hdr: anyhow::Result<(u64, u64, u64)> = async {
                            let mut b = [0u8; 8];
                            AsyncReadExt::read_exact(&mut recv, &mut b).await?;
                            let id = u64::from_be_bytes(b);
                            AsyncReadExt::read_exact(&mut recv, &mut b).await?;
                            let offset = u64::from_be_bytes(b);
                            AsyncReadExt::read_exact(&mut recv, &mut b).await?;
                            let len = u64::from_be_bytes(b);
                            anyhow::Ok((id, offset, len))
                        }
                        .await;
                        let (id, offset, len) = match hdr { Ok(v) => v, Err(_) => return };
                        let mut inb = None;
                        for _ in 0..200 {
                            if let Some(x) = inbounds.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
                                inb = Some(x.clone());
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        let inb = match inb { Some(x) => x, None => return };
                        // GL-1 : borne le flux contre la taille acceptée (cf. chemin 1-à-1).
                        match offset.checked_add(len) {
                            Some(end) if end <= inb.size => {}
                            _ => return,
                        }
                        let mut buf = vec![0u8; CHUNK];
                        let mut pos = offset;
                        let mut remaining = len;
                        while remaining > 0 {
                            if inb.cancelled.load(Ordering::SeqCst) { return; }
                            let want = std::cmp::min(CHUNK as u64, remaining) as usize;
                            if AsyncReadExt::read_exact(&mut recv, &mut buf[..want]).await.is_err() { return; }
                            {
                                use tokio::io::AsyncSeekExt;
                                let mut f = inb.file.lock().await;
                                if f.seek(std::io::SeekFrom::Start(pos)).await.is_err()
                                    || AsyncWriteExt::write_all(&mut *f, &buf[..want]).await.is_err() { return; }
                            }
                            pos += want as u64;
                            remaining -= want as u64;
                            inb.received.fetch_add(want as u64, Ordering::SeqCst);
                        }
                    }
                });
            }
            Err(_) => break,
        }
    }
    uni_task.abort();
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
        let _ = app.emit("ghost-mesh-down", &peer);
    }
}

/// Renvoie la connexion de maillage vers `code`, en l'ouvrant si besoin (ALPN groupe).
/// Garde anti-course : si un autre appel compose déjà ce pair, on patiente que sa
/// connexion apparaisse plutôt que d'en ouvrir une 2ᵉ (qui fermerait la 1ʳᵉ et
/// pouvait faire perdre l'invitation portée par cette connexion).
async fn ensure_mesh(net: &Net, code: &str) -> anyhow::Result<Connection> {
    // Même règle que `GroupHandler::accept` : le maillage est réservé aux amis, dans les DEUX
    // sens. Les invitations en attente (`pinv`) relançaient ce dial vers un ex-ami.
    if !net.settings.friends.lock().unwrap_or_else(|e| e.into_inner()).contains(code.trim()) {
        anyhow::bail!("ce pair n'est pas dans tes amis : maillage de groupe refusé");
    }
    if let Some(e) = net.mesh.lock().unwrap_or_else(|e| e.into_inner()).get(code) {
        return Ok(e.conn.clone());
    }
    // Réserver le dial, ou attendre brièvement qu'un dial concurrent aboutisse.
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
        if waited >= 8000 {
            anyhow::bail!("connexion de groupe déjà en cours");
        }
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        waited += 80;
    }
    let dialed = async {
        let id: EndpointId = code.trim().parse().map_err(|_| anyhow::anyhow!("code invalide"))?;
        let addr = EndpointAddr::from(id);
        tokio::time::timeout(
            std::time::Duration::from_secs(8),
            net.perm.connect(addr, GROUP_ALPN),
        )
        .await
        .map_err(|_| anyhow::anyhow!("délai dépassé"))?
        .map_err(|e| anyhow::anyhow!("connexion groupe: {e}"))
    }
    .await;
    net.connecting.lock().unwrap_or_else(|e| e.into_inner()).remove(code);
    let conn = dialed?;
    let me = net.perm.id().to_string();
    let Some(token) = mesh_admit(&net.mesh, code, &conn, true, &me) else {
        // Le pair nous a composés au même instant et SA connexion a gagné le départage :
        // c'est elle qu'on utilise (fermer la nôtre sans rien rendre ferait perdre
        // l'invitation que l'appelant s'apprête à envoyer).
        conn.close(0u32.into(), b"duplicate");
        return net
            .mesh
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(code)
            .map(|e| e.conn.clone())
            .ok_or_else(|| anyhow::anyhow!("connexion de groupe perdue pendant l'ouverture"));
    };
    let app = net.app.clone();
    let mesh = net.mesh.clone();
    let settings = net.settings.clone();
    let video_rx = net.video_rx.clone();
    let peer = code.to_string();
    let c2 = conn.clone();
    tokio::spawn(async move { run_mesh_conn(app, mesh, settings, video_rx, peer, c2, token).await });
    Ok(conn)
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
        let perm = net.perm.clone();
        let mesh = net.mesh.clone();
        let app = net.app.clone();
        let settings = net.settings.clone();
        let video_rx = net.video_rx.clone();
        let connecting = net.connecting.clone();
        let me = net.perm.id().to_string();
        tokio::spawn(async move {
            let id: EndpointId = match code.parse() {
                Ok(i) => i,
                Err(_) => {
                    connecting.lock().unwrap_or_else(|e| e.into_inner()).remove(&code);
                    return;
                }
            };
            let addr = EndpointAddr::from(id);
            let conn = match tokio::time::timeout(
                std::time::Duration::from_secs(8),
                perm.connect(addr, GROUP_ALPN),
            )
            .await
            {
                Ok(Ok(c)) => c,
                _ => {
                    connecting.lock().unwrap_or_else(|e| e.into_inner()).remove(&code);
                    return; // membre hors ligne / échec
                }
            };
            connecting.lock().unwrap_or_else(|e| e.into_inner()).remove(&code);
            match mesh_admit(&mesh, &code, &conn, true, &me) {
                Some(token) => run_mesh_conn(app, mesh, settings, video_rx, code, conn, token).await,
                // Numérotation croisée perdue au départage : la connexion du pair est gardée.
                None => conn.close(0u32.into(), b"duplicate"),
            }
        });
    }
}

/// Diffuse un message de channel aux membres du groupe présents dans le maillage.
pub async fn send_gchat(
    net: &Net,
    members: Vec<String>,
    gid: &str,
    author: &str,
    text: &str,
) -> anyhow::Result<()> {
    let targets: Vec<Connection> = {
        let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
        members
            .iter()
            .filter_map(|code| m.get(code.trim()).map(|e| e.conn.clone()))
            .collect()
    };
    for conn in targets {
        if let Ok((mut send, _recv)) = conn.open_bi().await {
            let _ = send.write_all(&[GKIND_CHAT]).await;
            let _ = write_lp16(&mut send, gid).await;
            let _ = write_lp16(&mut send, author).await;
            let _ = write_lp32(&mut send, text).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

/// Diffuse une image inline (octets) aux membres du groupe présents.
pub async fn send_gimg(net: &Net, members: Vec<String>, gid: &str, author: &str, name: &str, mime: &str, data: &[u8]) -> anyhow::Result<()> {
    let targets: Vec<Connection> = {
        let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
        members.iter().filter_map(|c| m.get(c.trim()).map(|e| e.conn.clone())).collect()
    };
    for conn in targets {
        if let Ok((mut send, _r)) = conn.open_bi().await {
            let _ = send.write_all(&[GKIND_GIMG]).await;
            let _ = write_lp16(&mut send, gid).await;
            let _ = write_lp16(&mut send, author).await;
            let _ = write_lp16(&mut send, name).await;
            let _ = write_lp16(&mut send, mime).await;
            let _ = write_lp32_bytes(&mut send, data).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

/// Diffuse le roster à jour d'un groupe aux membres présents (ajout de membres → ils
/// font l'union). `roster` = CSV de TOUS les membres (le nouvel état). Best-effort :
/// un membre hors ligne rattrapera à une rediffusion ultérieure.
pub async fn send_gmembers(
    net: &Net,
    members: Vec<String>,
    gid: &str,
    name: &str,
    roster: &str,
) -> anyhow::Result<()> {
    let targets: Vec<Connection> = {
        let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
        members
            .iter()
            .filter_map(|code| m.get(code.trim()).map(|e| e.conn.clone()))
            .collect()
    };
    for conn in targets {
        if let Ok((mut send, _recv)) = conn.open_bi().await {
            let _ = send.write_all(&[GKIND_GMEMBERS]).await;
            let _ = write_lp16(&mut send, gid).await;
            let _ = write_lp16(&mut send, name).await;
            let _ = write_lp32(&mut send, roster).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

/// Diffuse MON vote d'exclusion de `target` aux membres du groupe en ligne. Chaque
/// client tallie de son côté ; le quorum (60 % des en-ligne) déclenche le retrait.
pub async fn send_kick(
    net: &Net,
    members: Vec<String>,
    gid: &str,
    target: &str,
    voter: &str,
) -> anyhow::Result<()> {
    let targets: Vec<Connection> = {
        let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
        members
            .iter()
            .filter_map(|code| m.get(code.trim()).map(|e| e.conn.clone()))
            .collect()
    };
    for conn in targets {
        if let Ok((mut send, _recv)) = conn.open_bi().await {
            let _ = send.write_all(&[GKIND_KICK]).await;
            let _ = write_lp16(&mut send, gid).await;
            let _ = write_lp16(&mut send, target).await;
            let _ = write_lp16(&mut send, voter).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

/// Envoie une invitation de groupe à un membre (le connecte au maillage si besoin).
pub async fn send_ginvite(
    net: &Net,
    member: &str,
    gid: &str,
    name: &str,
    members_csv: &str,
) -> anyhow::Result<()> {
    let conn = ensure_mesh(net, member).await?;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    send.write_all(&[GKIND_INVITE])
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    write_lp16(&mut send, gid).await?;
    write_lp16(&mut send, name).await?;
    write_lp32(&mut send, members_csv).await?;
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
}

/// Renvoie les connexions du maillage vers les membres donnés (ceux présents en ligne).
pub fn group_conns(net: &Net, members: &[String]) -> Vec<(String, Connection)> {
    let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
    members
        .iter()
        .filter_map(|code| {
            let code = code.trim();
            m.get(code).map(|e| (code.to_string(), e.conn.clone()))
        })
        .collect()
}

/// Annonce le début d'un appel de groupe aux membres (ils proposeront de rejoindre).
pub async fn send_gcall(net: &Net, members: Vec<String>, gid: &str) -> anyhow::Result<()> {
    let targets: Vec<Connection> = {
        let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
        members
            .iter()
            .filter_map(|code| m.get(code.trim()).map(|e| e.conn.clone()))
            .collect()
    };
    for conn in targets {
        if let Ok((mut send, _recv)) = conn.open_bi().await {
            let _ = send.write_all(&[GKIND_CALL]).await;
            let _ = write_lp16(&mut send, gid).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

/// Diffuse ma présence (ou absence) dans le vocal du groupe aux membres en ligne.
pub async fn send_voice_presence(net: &Net, members: Vec<String>, gid: &str, in_call: bool) -> anyhow::Result<()> {
    let targets: Vec<Connection> = {
        let m = net.mesh.lock().unwrap_or_else(|e| e.into_inner());
        members.iter().filter_map(|c| m.get(c.trim()).map(|e| e.conn.clone())).collect()
    };
    for conn in targets {
        if let Ok((mut send, _r)) = conn.open_bi().await {
            let _ = send.write_all(&[GKIND_VOICE]).await;
            let _ = write_lp16(&mut send, gid).await;
            let _ = send.write_all(&[if in_call { 1 } else { 0 }]).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

/// Envoie un message de signalisation WebRTC (vidéo) à UN pair précis du maillage.
pub async fn send_signal(net: &Net, peer: &str, data: &str) -> anyhow::Result<()> {
    let conn = net.mesh.lock().unwrap_or_else(|e| e.into_inner()).get(peer.trim()).map(|e| e.conn.clone());
    let conn = conn.ok_or_else(|| anyhow::anyhow!("pair non connecté"))?;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    send.write_all(&[GKIND_SIGNAL])
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    write_lp32(&mut send, data).await?;
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
}

/// Reçoit un fichier de groupe : entête → DEMANDE D'AUTORISATION (comme le 1-à-1) → octets.
async fn recv_gfile<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    app: &AppHandle,
    settings: &Settings,
    from: &str,
    send: &mut W,
    recv: &mut R,
    inbounds: &Inbounds,
) -> anyhow::Result<()> {
    // En-tête (flux de contrôle) : [u64 id][u16 nom_len][nom][u64 taille][32 hash][u8 nflux]
    let mut b8 = [0u8; 8];
    recv.read_exact(&mut b8).await?;
    let id = u64::from_be_bytes(b8);
    let mut l2 = [0u8; 2];
    recv.read_exact(&mut l2).await?;
    let nlen = u16::from_be_bytes(l2) as usize;
    let mut nbuf = vec![0u8; nlen];
    recv.read_exact(&mut nbuf).await?;
    let name = sanitize(&String::from_utf8_lossy(&nbuf));
    recv.read_exact(&mut b8).await?;
    let size = u64::from_be_bytes(b8);
    let mut hash = [0u8; 32];
    recv.read_exact(&mut hash).await?;
    let mut nflux = [0u8; 1];
    recv.read_exact(&mut nflux).await?;

    // SEC-2 : refuser si l'espace disque libre est insuffisant (marge 64 Mo).
    if let Some(free) = free_space(&settings.recv_dir()) {
        if size > free.saturating_sub(64 * 1024 * 1024) {
            let _ = send.write_all(&[0u8]).await;
            let _ = send.flush().await;
            let _ = app.emit(
                "ghost-recv-nospace",
                serde_json::json!({ "name": name, "size": size, "free": free, "from": from, "dir": settings.recv_dir().to_string_lossy() }),
            );
            return Ok(());
        }
    }

    // Demander l'autorisation AVANT de recevoir (plus de téléchargement silencieux).
    let offer_id = settings.gfile_counter.fetch_add(1, Ordering::SeqCst);
    let (otx, orx) = tokio::sync::oneshot::channel::<bool>();
    settings.gfile_pending.lock().unwrap_or_else(|e| e.into_inner()).insert(offer_id, otx);
    // `dir` : le consentement doit dire OÙ le fichier va atterrir (la racine d'écriture est
    // un réglage modifiable, pas une constante — recommandation #29 du 25/07).
    let _ = app.emit(
        "ghost-grecv-offer",
        serde_json::json!({ "id": offer_id, "name": name, "size": size, "from": from, "dir": settings.recv_dir().to_string_lossy() }),
    );
    let accepted = matches!(
        tokio::time::timeout(std::time::Duration::from_secs(120), orx).await,
        Ok(Ok(true))
    );
    settings.gfile_pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&offer_id);
    if !accepted {
        let _ = send.write_all(&[0u8]).await; // refus
        let _ = send.flush().await;
        let _ = app.emit("ghost-grecv-rejected", serde_json::json!({ "id": offer_id, "name": name, "from": from }));
        return Ok(());
    }
    send.write_all(&[1u8]).await?; // accepté
    send.flush().await?;

    // Pré-allouer le fichier + enregistrer le transfert (les flux GKIND_GFDATA le rempliront).
    let dir = settings.recv_dir();
    let (dest, file) = match create_recv_file(&dir, &name, size).await {
        Ok(v) => v,
        Err(e) => {
            // L'utilisateur vient de cliquer « Accepter » : un `return` muet ici (dossier de
            // réception sur un disque débranché, droits, disque plein) le laissait sans rien.
            let _ = app.emit("ghost-recv-failed", serde_json::json!({ "name": name, "from": from, "error": e.to_string() }));
            return Ok(());
        }
    };
    let inb = Arc::new(Inbound {
        file: tokio::sync::Mutex::new(file),
        received: AtomicU64::new(0),
        cancelled: AtomicBool::new(false),
        size,
    });
    inbounds.lock().unwrap_or_else(|e| e.into_inner()).insert(id, inb.clone());
    let _ = app.emit("ghost-grecv-start", serde_json::json!({ "name": name, "size": size, "from": from }));

    // Attendre le réassemblage complet (GL-LF-1 : inactivité 5 min mesurée en temps réel,
    // pour ne pas abandonner un gros fichier de groupe sur une pause réseau passagère).
    let mut last_got = 0u64;
    let mut last_progress = std::time::Instant::now();
    let mut done = false;
    loop {
        let got = inb.received.load(Ordering::SeqCst);
        if got >= size { done = true; break; }
        if got != last_got { last_got = got; last_progress = std::time::Instant::now(); }
        if last_progress.elapsed().as_secs() >= 300 { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    inbounds.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    {
        let mut f = inb.file.lock().await;
        let _ = AsyncWriteExt::flush(&mut *f).await;
    }
    let ok_hash = done && sha256_file(&dest, None).await.map(|h| h == hash).unwrap_or(false);
    if ok_hash {
        settings.note_received(&dest); // autorise son aperçu par read_image_bytes
        let _ = app.emit("ghost-grecv-done", serde_json::json!({ "name": name, "from": from, "path": dest.to_string_lossy() }));
    } else {
        let _ = tokio::fs::remove_file(&dest).await;
        let _ = app.emit("ghost-grecv-corrupt", serde_json::json!({ "name": name, "from": from }));
    }
    Ok(())
}

/// Envoie un fichier à tous les membres en ligne du groupe (un flux par membre, sans accusé).
/// Renvoie le nombre de membres à qui le fichier est PROPOSÉ ; le résultat de chacun
/// (accepté et envoyé, refusé, échec) arrive ensuite par `ghost-gsend-result`.
pub async fn send_gfile(net: &Net, members: Vec<String>, path: &str) -> anyhow::Result<usize> {
    let conns = group_conns(net, &members);
    if conns.is_empty() {
        anyhow::bail!("aucun membre du groupe en ligne");
    }
    let p = Path::new(path);
    // Le NOM affiché vient toujours du fichier original ; les octets lus viennent de
    // la copie NETTOYÉE de ses métadonnées (voir meta.rs) quand il y en a une.
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fichier")
        .to_string();
    let read_path = prepare_meta(&net.app, path, &name).await;
    let size = tokio::fs::metadata(Path::new(&read_path))
        .await
        .map_err(|e| anyhow::anyhow!("fichier introuvable: {e}"))?
        .len();
    // Le hash est identique pour tous les destinataires : le calculer UNE fois ici
    // (une seule lecture du fichier) plutôt qu'une fois par tâche send_one_gfile.
    let hash = sha256_file(Path::new(&read_path), None)
        .await
        .map_err(|e| anyhow::anyhow!("hash: {e}"))?;
    let n = conns.len();
    for (peer, conn) in conns {
        let name = name.clone();
        let path = read_path.clone();
        let app = net.app.clone();
        tokio::spawn(async move {
            // Le résultat était jeté (`let _ =`) : si tout le monde refusait, l'expéditeur
            // lisait quand même « 📎 Fichier envoyé au groupe ».
            let r = send_one_gfile(&conn, &path, &name, size, hash).await;
            let _ = app.emit(
                "ghost-gsend-result",
                serde_json::json!({ "name": name, "peer": peer, "ok": r.is_ok(), "error": r.err().map(|e| e.to_string()) }),
            );
        });
    }
    Ok(n)
}

/// Nettoie les métadonnées du fichier avant envoi (meta.rs) et prévient l'UI du
/// résultat. Renvoie le chemin à LIRE : la copie nettoyée, ou l'original si rien à
/// changer / nettoyage impossible (dans ce dernier cas l'UI est avertie — on n'échoue
/// jamais l'envoi pour ça, mais on ne se tait jamais non plus).
async fn prepare_meta(app: &AppHandle, path: &str, name: &str) -> String {
    let owned = path.to_string();
    let prep = tokio::task::spawn_blocking(move || crate::meta::prepare(Path::new(&owned)))
        .await
        .unwrap_or_else(|e| crate::meta::Prep::Failed(format!("préparation interrompue: {e}")));
    match &prep {
        crate::meta::Prep::Cleaned(_) => {
            let _ = app.emit("ghost-meta", serde_json::json!({ "name": name, "status": "cleaned" }));
        }
        crate::meta::Prep::Skipped(info) => {
            let _ = app.emit("ghost-meta", serde_json::json!({ "name": name, "status": "skipped", "info": info }));
        }
        crate::meta::Prep::Failed(info) => {
            let _ = app.emit("ghost-meta", serde_json::json!({ "name": name, "status": "failed", "info": info }));
        }
        crate::meta::Prep::Untouched => {}
    }
    match prep {
        crate::meta::Prep::Cleaned(tmp) => tmp.to_string_lossy().to_string(),
        _ => path.to_string(),
    }
}

async fn send_one_gfile(conn: &Connection, path: &str, name: &str, size: u64, hash: [u8; 32]) -> anyhow::Result<()> {
    // Flux de CONTRÔLE : entête + accord. Les octets passent par N flux GKIND_GFDATA parallèles.
    // Le hash est calculé une seule fois par l'appelant (send_gfile) et partagé.
    let id = FILE_SEQ.fetch_add(1, Ordering::SeqCst);
    let nstreams = STREAMS.load(Ordering::SeqCst).clamp(1, 8);
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    let mut head = Vec::with_capacity(1 + 8 + 2 + name.len() + 8 + 32 + 1);
    head.push(GKIND_GFILE);
    head.extend_from_slice(&id.to_be_bytes());
    let nb = name.as_bytes();
    head.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    head.extend_from_slice(nb);
    head.extend_from_slice(&size.to_be_bytes());
    head.extend_from_slice(&hash);
    head.push(nstreams as u8);
    send.write_all(&head).await?;
    // Attendre la décision du destinataire (accepté / refusé) avant d'envoyer les octets.
    let mut decision = [0u8; 1];
    AsyncReadExt::read_exact(&mut recv, &mut decision)
        .await
        .map_err(|e| anyhow::anyhow!("le pair n'a pas répondu: {e}"))?;
    if decision[0] != 1 {
        anyhow::bail!("refusé par le pair");
    }
    // Découper en NSTREAMS tranches contiguës, une par flux parallèle.
    let part = size.div_ceil(nstreams);
    let mut tasks = Vec::new();
    for i in 0..nstreams {
        let offset = i * part;
        if offset >= size {
            break;
        }
        let len = std::cmp::min(part, size - offset);
        tasks.push(tokio::spawn(send_one_gpart(conn.clone(), id, offset, len, path.to_string())));
    }
    let mut first_err: Option<anyhow::Error> = None;
    for t in tasks {
        match t.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(anyhow::anyhow!("tâche d'envoi: {e}"));
                }
            }
        }
    }
    if let Some(e) = first_err {
        let _ = send.reset(0u32.into());
        return Err(e);
    }
    let _ = send.finish();
    Ok(())
}

/// Envoie une tranche [offset, offset+len) d'un fichier de groupe sur son propre flux.
/// En-tête : [GKIND_GFDATA][u64 id][u64 offset][u64 len] puis les octets.
async fn send_one_gpart(conn: Connection, id: u64, offset: u64, len: u64, path: String) -> anyhow::Result<()> {
    use tokio::io::AsyncSeekExt;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    let mut hdr = Vec::with_capacity(25);
    hdr.push(GKIND_GFDATA);
    hdr.extend_from_slice(&id.to_be_bytes());
    hdr.extend_from_slice(&offset.to_be_bytes());
    hdr.extend_from_slice(&len.to_be_bytes());
    send.write_all(&hdr).await?;
    let mut file = tokio::fs::File::open(&path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut buf = vec![0u8; CHUNK];
    let mut remaining = len;
    while remaining > 0 {
        let want = std::cmp::min(CHUNK as u64, remaining) as usize;
        AsyncReadExt::read_exact(&mut file, &mut buf[..want]).await?;
        send.write_all(&buf[..want]).await?;
        remaining -= want as u64;
    }
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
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
    let (dossier, avis_dossier) = dossier_de_reception_au_demarrage(load_download_dir());
    if let Some(a) = avis_dossier {
        save_download_dir(""); // ne pas le reprendre (ni le re-signaler) au prochain lancement
        startup_notices.push(a);
    }
    if let Some(dir) = dossier {
        *settings.download_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir);
    }
    // Contrôle d'accès relu AVANT la construction des routeurs (ligne ~1459) : ceux-ci
    // acceptent des connexions dès qu'ils existent, bien avant que la WebView ait pu
    // pousser quoi que ce soit. Sans ceci, « amis uniquement » restait inactif pendant
    // toute la fenêtre de démarrage.
    {
        let (only, friends) = load_access();
        settings.only_friends.store(only, Ordering::SeqCst);
        *settings.friends.lock().unwrap_or_else(|e| e.into_inner()) = friends;
    }
    let incoming = Incoming::default();
    let mesh: Mesh = Arc::new(StdMutex::new(HashMap::new()));
    let connecting: Connecting = Arc::new(StdMutex::new(HashSet::new()));
    let video_rx: VideoRx = Arc::new(StdMutex::new(None));

    // Identité PERMANENTE : clé persistante = code ami stable.
    let IdentiteChargee { cle, avis } = charger_identite(&identity_path(), &legacy_identity_path());
    startup_notices.extend(avis);
    let perm = build_endpoint(cle).await?;
    // Le départage du maillage compare TOUJOURS le code permanent (c'est lui que les pairs
    // composent pour le groupe), y compris dans le routeur éphémère.
    let me = perm.id().to_string();
    let _perm_router = build_router(&perm, &app, &slot, &recv_cancel, &settings, &incoming, &mesh, &video_rx, &me, false);

    // Identité ÉPHÉMÈRE : clé aléatoire en mémoire, régénérée à chaque lancement.
    let eph_ep = build_endpoint(SecretKey::generate()).await?;
    let eph_router = build_router(&eph_ep, &app, &slot, &recv_cancel, &settings, &incoming, &mesh, &video_rx, &me, true);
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
        startup_notices,
    })
}

/// Attache (ou remplace) le canal binaire WebView qui recevra la vidéo native.
pub fn video_attach(net: &Net, channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>) {
    *net.video_rx.lock().unwrap_or_else(|e| e.into_inner()) = Some(channel);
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
async fn poignee_de_main(conn: &Connection) -> anyhow::Result<()> {
    let essai = async {
        let (mut s, mut r) = conn.open_bi().await?;
        AsyncWriteExt::write_all(&mut s, &[KIND_HELLO]).await?;
        let _ = s.finish();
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

/// Motifs de fermeture posés par `Ghost::accept` : c'est un CONTRAT avec `poignee_de_main`,
/// qui les traduit ici pour l'utilisateur. En ajouter un là-bas = l'ajouter ici.
fn motif_de_refus(e: &iroh::endpoint::ConnectionError) -> Option<&'static str> {
    let iroh::endpoint::ConnectionError::ApplicationClosed(c) = e else {
        return None;
    };
    Some(match c.reason.as_ref() {
        b"not-a-friend" => {
            "ce pair n'accepte que les connexions de ses amis. Ajoutez-vous MUTUELLEMENT en amis \
             (codes permanents) puis reconnecte-toi — ou demande-lui de décocher « N'accepter que \
             les connexions de mes amis » dans ses Réglages."
        }
        b"refused" => "le pair a refusé la connexion (ou n'a pas répondu dans les 45 s).",
        b"busy" => "le pair a déjà trop de demandes de connexion en attente : réessaie dans un moment.",
        b"rate-limited" => "tentative trop rapprochée de la précédente : réessaie dans 2 s.",
        _ => return None,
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
    let conn = if is_friend {
        net.perm.connect(addr, ALPN).await
    } else {
        let ep = net.eph.lock().await.endpoint.clone();
        ep.connect(addr, ALPN).await
    }
    .map_err(|e| {
        anyhow::anyhow!(
            "pair injoignable : il est hors ligne, ou ce code n'est plus valable (un code du \
             moment change à chaque lancement de son appli et quand il clique « Changer »). ({e})"
        )
    })?;

    poignee_de_main(&conn).await?;

    let peer = conn.remote_id().to_string();
    let app2 = net.app.clone();
    let slot2 = net.slot.clone();
    let rc = net.recv_cancel.clone();
    let st = net.settings.clone();
    // Un non-ami a été composé depuis l'identité ÉPHÉMÈRE (cf. plus haut) : la session vit
    // avec cet endpoint, rotate_eph devra la fermer proprement.
    let via_eph = !is_friend;
    tokio::spawn(async move { run_conn(app2, slot2, rc, st, conn, via_eph).await });
    Ok(peer)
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
    file: tokio::sync::Mutex<tokio::fs::File>,
    received: AtomicU64,
    cancelled: AtomicBool,
    size: u64, // GL-1 : taille déclarée/acceptée — borne les écritures des flux de données.
}
type Inbounds = Arc<StdMutex<HashMap<u64, Arc<Inbound>>>>;

/// SHA-256 d'un fichier (vérification d'intégrité après réassemblage multi-flux).
async fn sha256_file(path: &Path, cancel: Option<&Arc<AtomicBool>>) -> anyhow::Result<[u8; 32]> {
    sha256_file_prog(path, cancel, |_| {}).await
}

/// Comme `sha256_file`, et rapporte les octets déjà hachés (~4 fois par seconde).
///
/// Sur un fichier de 200 Go ce calcul dure des minutes (mesuré : 1,2 Go/s sur un i7-14700K
/// avec le fichier en cache, donc ≥ 2,8 min ; un disque ordinaire est bien plus lent) et le
/// pair n'est PAS prévenu avant sa fin (l'empreinte est dans l'entête de l'offre). L'envoyeur
/// affichait « en attente d'acceptation » pendant tout ce temps : le receveur ne voyait rien,
/// l'envoyeur croyait à une attente de réponse. Sans progression, impossible de savoir.
async fn sha256_file_prog(
    path: &Path,
    cancel: Option<&Arc<AtomicBool>>,
    on_progress: impl FnMut(u64) + Send + 'static,
) -> anyhow::Result<[u8; 32]> {
    let path = path.to_path_buf();
    let cancel = cancel.cloned();
    tokio::task::spawn_blocking(move || sha256_blocking(&path, cancel.as_ref(), on_progress))
        .await
        .map_err(|e| anyhow::anyhow!("calcul d'empreinte interrompu: {e}"))?
}

/// Cœur BLOQUANT du hachage. Un fil lit par blocs de 4 Mio pendant que celui-ci hache : le
/// disque n'attend plus la fin du calcul de chaque bloc (avant : lecture 1 Mio, calcul,
/// lecture suivante — le disque restait inactif pendant tout le calcul).
fn sha256_blocking(
    path: &Path,
    cancel: Option<&Arc<AtomicBool>>,
    mut on_progress: impl FnMut(u64),
) -> anyhow::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    const BLOC: usize = 4 << 20;
    let mut f = std::fs::File::open(path)?;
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
            Ok(Err(e)) => break Err(e.into()),
            Err(_) => break Err(anyhow::anyhow!("lecture interrompue")),
        }
    };
    drop(rx); // débloque le lecteur s'il attend de la place dans le canal
    let _ = lecteur.join();
    res?;
    on_progress(fait);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

async fn run_conn(app: AppHandle, slot: Slot, recv_cancel: Arc<AtomicBool>, settings: Settings, connection: Connection, via_eph: bool) {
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
        let _ = app.emit("ghost-disconnected", &ancien);
    }
    let _ = app.emit("ghost-connected", &peer);
    let inbounds: Inbounds = Arc::new(StdMutex::new(HashMap::new()));
    let quota_img: Arc<AtomicU64> = Arc::new(AtomicU64::new(0)); // images en vol de CETTE session
    let refus_img: Arc<StdMutex<Option<std::time::Instant>>> = Arc::new(StdMutex::new(None)); // rythme des signalements de refus

    #[allow(clippy::while_let_loop)]
    loop {
        match connection.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let a = app.clone();
                let cancel = recv_cancel.clone();
                let quota_img = quota_img.clone();
                let refus_img = refus_img.clone();
                let settings = settings.clone();
                let inbounds = inbounds.clone();
                // Identité AUTHENTIFIÉE du pair (remote_id, garantie par le TLS d'iroh).
                // Les demandes d'ami portent un code PERMANENT auto-déclaré : l'UI doit
                // pouvoir comparer les deux, sinon elle enregistre un code arbitraire.
                let from = peer.clone();
                tokio::spawn(async move {
                    // Premier octet : type de flux (1 = fichier, 2 = chat).
                    let mut kind = [0u8; 1];
                    if AsyncReadExt::read_exact(&mut recv, &mut kind).await.is_err() {
                        return;
                    }
                    if kind[0] == KIND_CHAT {
                        // [u16 nom_len][nom][u32 texte_len][texte]
                        let parsed: anyhow::Result<(String, String)> = async {
                            let mut l2 = [0u8; 2];
                            AsyncReadExt::read_exact(&mut recv, &mut l2).await?;
                            let nlen = u16::from_be_bytes(l2) as usize;
                            let mut nbuf = vec![0u8; nlen];
                            AsyncReadExt::read_exact(&mut recv, &mut nbuf).await?;
                            let mut l4 = [0u8; 4];
                            AsyncReadExt::read_exact(&mut recv, &mut l4).await?;
                            let len = u32::from_be_bytes(l4) as usize;
                            if len > 256 * 1024 {
                                anyhow::bail!("message trop long");
                            }
                            let mut tbuf = vec![0u8; len];
                            AsyncReadExt::read_exact(&mut recv, &mut tbuf).await?;
                            Ok((
                                String::from_utf8_lossy(&nbuf).to_string(),
                                String::from_utf8_lossy(&tbuf).to_string(),
                            ))
                        }
                        .await;
                        if let Ok((name, text)) = parsed {
                            let _ = a.emit("ghost-chat", serde_json::json!({ "name": name, "text": text }));
                        }
                        return;
                    }
                    if kind[0] == KIND_IMG {
                        // [u16 author][u16 name][u16 mime][u32 data]
                        let parsed: anyhow::Result<(String, String, String, Vec<u8>, ImgBudget)> = async {
                            let author = read_lp16(&mut recv).await?;
                            let name = read_lp16(&mut recv).await?;
                            let mime = read_lp16(&mut recv).await?;
                            if !mime_ok(&mime) {
                                anyhow::bail!(RefusImage::Mime);
                            }
                            let (data, budget) = read_img_bytes(&mut recv, &quota_img).await?;
                            Ok((author, name, mime, data, budget))
                        }
                        .await;
                        // Voir la note du chemin de groupe : la garde doit survivre à l'emit.
                        match parsed {
                            Ok((author, name, mime, data, _budget)) => {
                                use base64::Engine;
                                let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                                let _ = a.emit("ghost-chat-img", serde_json::json!({ "author": author, "name": name, "mime": mime, "dataB64": b64 }));
                            }
                            Err(e) => signaler_refus_image(&a, &refus_img, &from, &e),
                        }
                        return;
                    }
                    if kind[0] == KIND_FREQ || kind[0] == KIND_FACCEPT {
                        // [u16 nom_len][nom] puis (depuis 0.14.1) [u16 code_len][code permanent]
                        let (name, code) = async {
                            let mut l2 = [0u8; 2];
                            AsyncReadExt::read_exact(&mut recv, &mut l2).await?;
                            let nlen = u16::from_be_bytes(l2) as usize;
                            let mut nbuf = vec![0u8; nlen];
                            AsyncReadExt::read_exact(&mut recv, &mut nbuf).await?;
                            let name = String::from_utf8_lossy(&nbuf).to_string();
                            // Code permanent — best-effort (compat avec un ancien pair sans code).
                            let mut code = String::new();
                            let mut c2 = [0u8; 2];
                            if AsyncReadExt::read_exact(&mut recv, &mut c2).await.is_ok() {
                                let clen = u16::from_be_bytes(c2) as usize;
                                let mut cbuf = vec![0u8; clen];
                                if AsyncReadExt::read_exact(&mut recv, &mut cbuf).await.is_ok() {
                                    code = String::from_utf8_lossy(&cbuf).to_string();
                                }
                            }
                            anyhow::Ok::<(String, String)>((name, code))
                        }
                        .await
                        .unwrap_or_default();
                        let ev = if kind[0] == KIND_FREQ { "ghost-freq" } else { "ghost-faccept" };
                        // `from` = remote_id : la SEULE identité authentifiée par le TLS.
                        // `code` reste auto-déclaré par l'émetteur — il n'est PAS une preuve.
                        // TOUS les messages de groupe (GKIND_*) portent déjà `from` ; les
                        // demandes d'ami étaient les seules à ne pas le faire, alors que ce
                        // sont elles qui alimentent la liste blanche pilotant `allows()` et
                        // `GroupHandler::accept`. Ajout PUR : aucun octet du protocole ne
                        // change, donc un pair v0.36.x reste parfaitement interopérable.
                        let _ = a.emit(ev, serde_json::json!({ "name": name, "code": code, "from": from }));
                        return;
                    }
                    if kind[0] == KIND_CALL_START || kind[0] == KIND_CALL_STOP {
                        let ev = if kind[0] == KIND_CALL_START { "ghost-call-start" } else { "ghost-call-stop" };
                        let _ = a.emit(ev, serde_json::json!({}));
                        return;
                    }
                    if kind[0] == KIND_HELLO {
                        // Poignée de main : on a accepté la connexion → on confirme à l'initiateur.
                        let _ = AsyncWriteExt::write_all(&mut send, &[1u8]).await;
                        let _ = send.finish();
                        return;
                    }
                    if kind[0] == KIND_FDATA {
                        // Flux de données d'un transfert : [u64 id][u64 offset][u64 len] puis les octets.
                        let hdr: anyhow::Result<(u64, u64, u64)> = async {
                            let mut b = [0u8; 8];
                            AsyncReadExt::read_exact(&mut recv, &mut b).await?;
                            let id = u64::from_be_bytes(b);
                            AsyncReadExt::read_exact(&mut recv, &mut b).await?;
                            let offset = u64::from_be_bytes(b);
                            AsyncReadExt::read_exact(&mut recv, &mut b).await?;
                            let len = u64::from_be_bytes(b);
                            Ok((id, offset, len))
                        }
                        .await;
                        let (id, offset, len) = match hdr {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        // Attendre que le flux de contrôle ait enregistré ce transfert (course réseau).
                        let mut inb = None;
                        for _ in 0..200 {
                            if let Some(x) = inbounds.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
                                inb = Some(x.clone());
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        let inb = match inb {
                            Some(x) => x,
                            None => return,
                        };
                        // GL-1 : refuser tout flux dont la plage [offset, offset+len) sort de la
                        // taille acceptée — évite l'écriture non bornée (DoS disque) et l'offset arbitraire.
                        match offset.checked_add(len) {
                            Some(end) if end <= inb.size => {}
                            _ => return,
                        }
                        let mut buf = vec![0u8; CHUNK];
                        let mut pos = offset;
                        let mut remaining = len;
                        while remaining > 0 {
                            if inb.cancelled.load(Ordering::SeqCst) {
                                return;
                            }
                            let want = std::cmp::min(CHUNK as u64, remaining) as usize;
                            if AsyncReadExt::read_exact(&mut recv, &mut buf[..want]).await.is_err() {
                                return;
                            }
                            {
                                use tokio::io::AsyncSeekExt;
                                let mut f = inb.file.lock().await;
                                if f.seek(std::io::SeekFrom::Start(pos)).await.is_err()
                                    || AsyncWriteExt::write_all(&mut *f, &buf[..want]).await.is_err()
                                {
                                    return;
                                }
                            }
                            pos += want as u64;
                            remaining -= want as u64;
                            inb.received.fetch_add(want as u64, Ordering::SeqCst);
                        }
                        return;
                    }
                    if kind[0] != KIND_FILE {
                        return; // type de flux inconnu : on ignore (compat ascendante + sécurité)
                    }

                    // KIND_FILE (flux de contrôle d'un transfert multi-flux) :
                    // [u64 id][u16 nom_len][nom][u64 taille][32 hash][u8 nflux]
                    // NE PAS effacer ici l'annulation de l'utilisateur : ce code s'exécute pour
                    // CHAQUE flux KIND_FILE du pair, avant l'analyse de l'entête et avant tout
                    // consentement. Un pair qui ouvrait des flux d'un octet (0x01) pendant un
                    // transfert annulé effaçait l'annulation avant que la boucle de réception
                    // (60 ms) ne la lise : le fichier arrivait quand même (audit 2026-11). Elle
                    // n'est remise à zéro qu'APRÈS l'acceptation d'une offre, plus bas.
                    let header: anyhow::Result<(u64, String, u64, [u8; 32])> = async {
                        let mut b8 = [0u8; 8];
                        AsyncReadExt::read_exact(&mut recv, &mut b8).await?;
                        let id = u64::from_be_bytes(b8);
                        let mut l2 = [0u8; 2];
                        AsyncReadExt::read_exact(&mut recv, &mut l2).await?;
                        let nlen = u16::from_be_bytes(l2) as usize;
                        let mut nbuf = vec![0u8; nlen];
                        AsyncReadExt::read_exact(&mut recv, &mut nbuf).await?;
                        AsyncReadExt::read_exact(&mut recv, &mut b8).await?;
                        let size = u64::from_be_bytes(b8);
                        let mut hash = [0u8; 32];
                        AsyncReadExt::read_exact(&mut recv, &mut hash).await?;
                        let mut nflux = [0u8; 1];
                        AsyncReadExt::read_exact(&mut recv, &mut nflux).await?;
                        Ok((id, sanitize(&String::from_utf8_lossy(&nbuf)), size, hash))
                    }
                    .await;
                    let (id, name, size, hash) = match header {
                        Ok(v) => v,
                        Err(_) => return,
                    };

                    // SEC-2 : refuser d'emblee si l'espace disque libre est insuffisant (marge 64 Mo).
                    // On répond [2] (et non [0]) pour que l'émetteur affiche la VRAIE raison
                    // (« espace disque insuffisant ») au lieu d'un « refusé » générique. Rétro-compatible :
                    // un ancien émetteur traite [2] comme « != 1 » = refus.
                    if let Some(free) = free_space(&settings.recv_dir()) {
                        if size > free.saturating_sub(64 * 1024 * 1024) {
                            let _ = AsyncWriteExt::write_all(&mut send, &[2u8]).await;
                            let _ = send.finish();
                            let _ = a.emit(
                                "ghost-recv-nospace",
                                serde_json::json!({ "name": name, "size": size, "free": free, "dir": settings.recv_dir().to_string_lossy() }),
                            );
                            return;
                        }
                    }

                    // Demander l'autorisation AVANT de recevoir.
                    let offer_id = settings.file_counter.fetch_add(1, Ordering::SeqCst);
                    let (otx, orx) = tokio::sync::oneshot::channel::<bool>();
                    settings.file_pending.lock().unwrap_or_else(|e| e.into_inner()).insert(offer_id, otx);
                    // `dir` : le consentement dit OÙ le fichier va atterrir (cf. groupe).
                    let _ = a.emit(
                        "ghost-recv-offer",
                        serde_json::json!({ "id": offer_id, "name": name, "size": size, "dir": settings.recv_dir().to_string_lossy() }),
                    );
                    let accepted = matches!(
                        tokio::time::timeout(std::time::Duration::from_secs(120), orx).await,
                        Ok(Ok(true))
                    );
                    settings.file_pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&offer_id);
                    if !accepted {
                        let _ = AsyncWriteExt::write_all(&mut send, &[0u8]).await;
                        let _ = send.finish();
                        let _ = a.emit("ghost-recv-rejected", serde_json::json!({ "id": offer_id, "name": name }));
                        return;
                    }
                    let _ = AsyncWriteExt::write_all(&mut send, &[1u8]).await;
                    // L'utilisateur vient d'ACCEPTER cette offre : une annulation d'un transfert
                    // précédent ne doit pas tuer celui-ci (voir plus haut).
                    cancel.store(false, Ordering::SeqCst);

                    let dir = settings.recv_dir();
                    // Pré-allouer : les flux écrivent à leur offset. Jamais d'écrasement.
                    let (dest, file) = match create_recv_file(&dir, &name, size).await {
                        Ok(v) => v,
                        Err(e) => {
                            // Acceptation déjà envoyée : un `return` muet laissait l'utilisateur
                            // (qui vient de cliquer « Accepter ») et l'émetteur sans rien. Le
                            // reset fait échouer l'émetteur tout de suite au lieu d'attendre.
                            let _ = send.reset(0u32.into());
                            let _ = a.emit("ghost-recv-failed", serde_json::json!({ "name": name, "error": e.to_string() }));
                            return;
                        }
                    };
                    let inb = Arc::new(Inbound {
                        file: tokio::sync::Mutex::new(file),
                        received: AtomicU64::new(0),
                        cancelled: AtomicBool::new(false),
                        size,
                    });
                    inbounds.lock().unwrap_or_else(|e| e.into_inner()).insert(id, inb.clone());
                    let _ = a.emit("ghost-recv-start", serde_json::json!({ "name": name, "size": size }));
                    let _ = a.emit("ghost-recv-progress", serde_json::json!({ "name": name, "received": 0u64, "size": size }));

                    // Attendre le réassemblage complet (les flux KIND_FDATA remplissent `received`).
                    let mut last_emit = std::time::Instant::now();
                    let mut last_got = 0u64;
                    let mut last_progress = std::time::Instant::now();
                    let mut done = false;
                    loop {
                        if cancel.load(Ordering::SeqCst) {
                            inb.cancelled.store(true, Ordering::SeqCst);
                            break;
                        }
                        let got = inb.received.load(Ordering::SeqCst);
                        if got >= size {
                            done = true;
                            break;
                        }
                        if got != last_got {
                            last_got = got;
                            last_progress = std::time::Instant::now();
                        }
                        // GL-LF-1 : seuil large (5 min) mesuré en temps réel (Instant), pour ne pas
                        // abandonner un gros transfert (100 Go+) sur une pause réseau passagère.
                        if last_progress.elapsed().as_secs() >= 300 {
                            break; // 5 min sans le moindre octet → abandon
                        }
                        if last_emit.elapsed().as_millis() >= 100 {
                            let _ = a.emit("ghost-recv-progress", serde_json::json!({ "name": name, "received": got, "size": size }));
                            last_emit = std::time::Instant::now();
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    }
                    inbounds.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                    {
                        let mut f = inb.file.lock().await;
                        let _ = AsyncWriteExt::flush(&mut *f).await;
                    }
                    // Relecture complète du fichier reçu : des minutes sur 200 Go, avec la barre
                    // restée à 100 %. On rapporte la progression pour que l'UI le dise.
                    let ok_hash = done
                        && {
                            let (a_v, n_v) = (a.clone(), name.clone());
                            sha256_file_prog(&dest, None, move |fait| {
                                let _ = a_v.emit("ghost-recv-verifying", serde_json::json!({ "name": n_v, "done": fait, "size": size }));
                            })
                            .await
                            .map(|h| h == hash)
                            .unwrap_or(false)
                        };
                    if ok_hash {
                        let _ = AsyncWriteExt::write_all(&mut send, b"ok").await;
                        let _ = send.finish();
                        settings.note_received(&dest); // autorise son aperçu par read_image_bytes
                        let _ = a.emit("ghost-recv-done", serde_json::json!({ "name": name, "size": size, "path": dest.to_string_lossy() }));
                    } else {
                        let _ = tokio::fs::remove_file(&dest).await;
                        let ev = if done { "ghost-recv-corrupt" } else { "ghost-recv-cancel" };
                        let _ = a.emit(ev, serde_json::json!({ "name": name }));
                    }
                });
            }
            Err(_) => break,
        }
    }

    let mut g = slot.lock().await;
    if g.generation == mygen {
        g.conn = None;
        g.via_eph = false;
        drop(g);
        let _ = app.emit("ghost-disconnected", &peer);
    }
}

/// Envoie un fichier sur la connexion ouverte. Annulable via `send_cancel`.
pub async fn send_file(
    app: &AppHandle,
    slot: &Slot,
    send_cancel: &Arc<AtomicBool>,
    path: &str,
) -> anyhow::Result<String> {
    send_cancel.store(false, Ordering::SeqCst);
    let conn = current(slot)
        .await
        .ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    // Le NOM affiché vient du fichier original ; les octets lus (taille, hash,
    // tranches) viennent de la copie NETTOYÉE de ses métadonnées (meta.rs).
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fichier")
        .to_string();
    let read_path = prepare_meta(app, path, &name).await;
    let p = Path::new(&read_path);
    let size = tokio::fs::metadata(p)
        .await
        .map_err(|e| anyhow::anyhow!("fichier introuvable: {e}"))?
        .len();

    // Empreinte SHA-256 du fichier : le pair vérifiera l'intégrité après réassemblage.
    // Elle voyage dans l'entête de l'offre : le pair n'est donc prévenu QU'APRÈS ce calcul.
    // On rapporte sa progression (`ghost-send-hashing`) au lieu d'annoncer « en attente
    // d'acceptation » — ce que l'UI affichait pendant tout le calcul, soit des minutes sur un
    // gros fichier, alors que personne n'avait encore rien reçu. L'annulation reste réactive.
    let hash = {
        let (app_h, name_h) = (app.clone(), name.clone());
        sha256_file_prog(p, Some(send_cancel), move |fait| {
            let _ = app_h.emit("ghost-send-hashing", serde_json::json!({ "name": name_h, "done": fait, "size": size }));
        })
        .await
        .map_err(|e| anyhow::anyhow!("lecture (hash): {e}"))?
    };
    let id = FILE_SEQ.fetch_add(1, Ordering::SeqCst);
    let nstreams = STREAMS.load(Ordering::SeqCst).clamp(1, 8);

    // Flux de CONTRÔLE : entête + accord du pair. Les octets passent par les flux de données.
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("ouverture du flux: {e}"))?;

    let mut head = Vec::with_capacity(1 + 8 + 2 + name.len() + 8 + 32 + 1);
    head.push(KIND_FILE);
    head.extend_from_slice(&id.to_be_bytes());
    let nb = name.as_bytes();
    head.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    head.extend_from_slice(nb);
    head.extend_from_slice(&size.to_be_bytes());
    head.extend_from_slice(&hash);
    head.push(nstreams as u8);
    AsyncWriteExt::write_all(&mut send, &head)
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    // C'est seulement maintenant que le pair VOIT la proposition.
    let _ = app.emit("ghost-send-await", serde_json::json!({ "name": name, "size": size }));

    // Attendre que le pair accepte (ou refuse) le fichier avant d'envoyer les octets.
    let mut decision = [0u8; 1];
    AsyncReadExt::read_exact(&mut recv, &mut decision)
        .await
        .map_err(|e| anyhow::anyhow!("le pair n'a pas répondu: {e}"))?;
    if decision[0] != 1 {
        // [2] = SEC-2 espace disque insuffisant chez le pair ; sinon refus simple.
        return Err(if decision[0] == 2 {
            anyhow::anyhow!("espace disque insuffisant chez le pair pour ce fichier")
        } else {
            anyhow::anyhow!("refusé par le pair")
        });
    }

    let _ = app.emit("ghost-send-progress", serde_json::json!({ "name": name, "sent": 0u64, "size": size }));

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
            app.clone(),
            name.clone(),
            sent.clone(),
        );
        tasks.push(tokio::spawn(task));
    }
    // Attendre tous les flux ; la première erreur fait échouer l'envoi.
    let mut first_err: Option<anyhow::Error> = None;
    for t in tasks {
        match t.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(anyhow::anyhow!("tâche d'envoi: {e}"));
                }
            }
        }
    }
    if let Some(e) = first_err {
        let _ = send.reset(0u32.into());
        return Err(e);
    }
    let _ = send.finish();

    // Tous les octets sont partis, mais le pair doit relire le fichier entier pour vérifier
    // son empreinte avant de répondre : sur 200 Go c'est de nouveau des minutes, pendant
    // lesquelles la barre affichait 100 % sans rien dire.
    let _ = app.emit("ghost-send-verifying", serde_json::json!({ "name": name }));
    // Accusé final du pair : "ok" si l'intégrité est vérifiée.
    let mut ack = [0u8; 2];
    match AsyncReadExt::read_exact(&mut recv, &mut ack).await {
        Ok(_) if &ack == b"ok" => Ok(name),
        _ => Err(anyhow::anyhow!(
            "le pair a rejeté le fichier (intégrité non vérifiée ou transfert interrompu)"
        )),
    }
}

/// Envoie une tranche [offset, offset+len) du fichier sur son propre flux QUIC.
/// En-tête du flux : [KIND_FDATA][u64 id][u64 offset][u64 len] puis les octets.
#[allow(clippy::too_many_arguments)]
async fn send_one_part(
    conn: Connection,
    id: u64,
    offset: u64,
    len: u64,
    path: PathBuf,
    total: u64,
    send_cancel: Arc<AtomicBool>,
    app: AppHandle,
    name: String,
    sent: Arc<AtomicU64>,
) -> anyhow::Result<()> {
    use tokio::io::AsyncSeekExt;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("ouverture du flux: {e}"))?;
    let mut hdr = Vec::with_capacity(25);
    hdr.push(KIND_FDATA);
    hdr.extend_from_slice(&id.to_be_bytes());
    hdr.extend_from_slice(&offset.to_be_bytes());
    hdr.extend_from_slice(&len.to_be_bytes());
    AsyncWriteExt::write_all(&mut send, &hdr)
        .await
        .map_err(|e| anyhow::anyhow!("envoi entête: {e}"))?;

    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|e| anyhow::anyhow!("ouverture: {e}"))?;
    file.seek(std::io::SeekFrom::Start(offset))
        .await
        .map_err(|e| anyhow::anyhow!("seek: {e}"))?;

    let mut buf = vec![0u8; CHUNK];
    let mut remaining = len;
    let mut last_emit = std::time::Instant::now();
    while remaining > 0 {
        if send_cancel.load(Ordering::SeqCst) {
            let _ = send.reset(0u32.into());
            return Err(anyhow::anyhow!("annulé"));
        }
        let want = std::cmp::min(CHUNK as u64, remaining) as usize;
        AsyncReadExt::read_exact(&mut file, &mut buf[..want])
            .await
            .map_err(|e| anyhow::anyhow!("lecture: {e}"))?;
        AsyncWriteExt::write_all(&mut send, &buf[..want])
            .await
            .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
        remaining -= want as u64;
        let s = sent.fetch_add(want as u64, Ordering::SeqCst) + want as u64;
        if last_emit.elapsed().as_millis() >= 100 {
            let _ = app.emit("ghost-send-progress", serde_json::json!({ "name": name, "sent": s, "size": total }));
            last_emit = std::time::Instant::now();
        }
    }
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
}

/// Envoie un message de chat (avec le nom d'affichage) sur la connexion ouverte.
pub async fn send_chat(slot: &Slot, name: &str, text: &str) -> anyhow::Result<()> {
    let conn = current(slot)
        .await
        .ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("ouverture du flux: {e}"))?;
    AsyncWriteExt::write_all(&mut send, &[KIND_CHAT])
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    let nb = name.as_bytes();
    AsyncWriteExt::write_all(&mut send, &(nb.len() as u16).to_be_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    AsyncWriteExt::write_all(&mut send, nb)
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    let tb = text.as_bytes();
    AsyncWriteExt::write_all(&mut send, &(tb.len() as u32).to_be_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    AsyncWriteExt::write_all(&mut send, tb)
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
}

/// Envoie une image inline (octets) sur la connexion 1-à-1 ouverte.
pub async fn send_img(slot: &Slot, author: &str, name: &str, mime: &str, data: &[u8]) -> anyhow::Result<()> {
    let conn = current(slot).await.ok_or_else(|| anyhow::anyhow!("pas connecté"))?;
    let (mut send, _r) = conn.open_bi().await.map_err(|e| anyhow::anyhow!("flux: {e}"))?;
    send.write_all(&[KIND_IMG]).await?;
    write_lp16(&mut send, author).await?;
    write_lp16(&mut send, name).await?;
    write_lp16(&mut send, mime).await?;
    write_lp32_bytes(&mut send, data).await?;
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
}

/// Envoie un message « type + nom d'affichage » (demandes d'ami) sur la connexion ouverte.
async fn send_named(slot: &Slot, kind: u8, name: &str, code: &str) -> anyhow::Result<()> {
    let conn = current(slot)
        .await
        .ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("ouverture du flux: {e}"))?;
    AsyncWriteExt::write_all(&mut send, &[kind])
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    let nb = name.as_bytes();
    AsyncWriteExt::write_all(&mut send, &(nb.len() as u16).to_be_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    AsyncWriteExt::write_all(&mut send, nb)
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    // Code PERMANENT de l'expéditeur : l'ami enregistre ce code (stable), pas l'éphémère.
    let cb = code.as_bytes();
    AsyncWriteExt::write_all(&mut send, &(cb.len() as u16).to_be_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    AsyncWriteExt::write_all(&mut send, cb)
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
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
    let conn = current(slot)
        .await
        .ok_or_else(|| anyhow::anyhow!("pas connecté à un pair"))?;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("ouverture du flux: {e}"))?;
    AsyncWriteExt::write_all(&mut send, &[kind])
        .await
        .map_err(|e| anyhow::anyhow!("envoi: {e}"))?;
    send.finish().map_err(|e| anyhow::anyhow!("finish: {e}"))?;
    Ok(())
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
/// C'est le SEUL mécanisme de vérification d'identité hors bande du produit (« compare-la
/// de vive voix »). À 8 octets, une SECONDE PRÉIMAGE — fabriquer une identité dont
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

/// Caractères Unicode de FORMATAGE ou invisibles que `char::is_control()` ne couvre pas.
///
/// `is_control()` ne teste que la catégorie Cc (C0/C1). La catégorie Cf passe donc
/// entière — dont U+202E RIGHT-TO-LEFT OVERRIDE, qui INVERSE le rendu de la fin du nom :
/// `facture\u{202E}cod.exe` s'affiche « facturexe.doc » dans la bannière d'acceptation.
/// Or cette bannière EST le contrôle de sécurité : c'est le seul moment où l'utilisateur
/// décide qu'un fichier venu du réseau touche son disque. Les invisibles (ZWSP, BOM,
/// soft hyphen) servent, eux, à fabriquer deux noms visuellement identiques.
fn est_trompeur(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                // SOFT HYPHEN
        | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
        | '\u{2060}'..='\u{2064}' // WORD JOINER et opérateurs invisibles
        | '\u{2066}'..='\u{2069}' // isolates LRI/RLI/FSI/PDI
        | '\u{FEFF}'              // BOM / ZWNBSP
    )
}

/// Noms de périphériques DOS : sous Windows ils désignent un périphérique dans N'IMPORTE
/// quel dossier, y compris suffixés (`NUL.txt`, `COM3.jpg`). Ils ne contiennent aucun
/// caractère interdit, donc aucun filtre par caractère ne les attrape.
const PERIPHERIQUES_DOS: [&str; 24] = [
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5",
    "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
    "LPT8", "LPT9",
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
    // 200 octets laissent la place au suffixe « (9999) » d'unique_path sous la limite
    // NTFS de 255. Tronquer AVANT le test de vacuité, et re-retirer les points/espaces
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

/// Crée le fichier de réception SANS JAMAIS écraser : `create_new` échoue si le nom est
/// pris, on essaie alors le suivant (« nom (1).ext »…). Renvoie le chemin retenu.
///
/// Remplace `unique_path` + `File::create` : entre le test `exists()` et la création (qui
/// TRONQUE), il y avait des `await` — deux réceptions simultanées du même nom visaient le
/// même chemin, la seconde tronquait la première, et la suppression après un échec
/// d'intégrité pouvait effacer le fichier de l'autre. Après 9 999 homonymes, l'ancien code
/// retombait même sur le nom d'origine, c'est-à-dire sur l'écrasement d'un fichier existant.
async fn create_unique(dir: &Path, name: &str) -> std::io::Result<(PathBuf, tokio::fs::File)> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fichier")
        .to_string();
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();
    for i in 0..10000u32 {
        let cand = if i == 0 { dir.join(name) } else { dir.join(format!("{stem} ({i}){ext}")) };
        match tokio::fs::OpenOptions::new().write(true).create_new(true).open(&cand).await {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "trop de fichiers homonymes"))
}

/// Crée puis pré-alloue le fichier de réception ; en cas d'échec de la pré-allocation (disque
/// plein), ne laisse pas de fichier vide derrière soi.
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

async fn create_recv_file(dir: &Path, name: &str, size: u64) -> anyhow::Result<(PathBuf, tokio::fs::File)> {
    let (dest, f) = create_unique(dir, name).await?;
    marquer_creux(&f);
    if let Err(e) = f.set_len(size).await {
        drop(f);
        let _ = tokio::fs::remove_file(&dest).await;
        return Err(e.into());
    }
    Ok((dest, f))
}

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

    async fn ep_local_alpn(alpn: &[u8]) -> iroh::Endpoint {
        iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .alpns(vec![alpn.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    // ---- Connexion 1-à-1 : le composeur apprend POURQUOI il est refusé ----
    // Vécu sur la v0.38.0 : un non-ami composait un pair réglé sur « amis uniquement » →
    // `Ghost::accept` fermait avec « not-a-friend », mais le composeur n'affichait qu'un
    // « connexion refusée ou pair injoignable » dans le Journal (caché dans les Réglages).
    // Côté utilisateur : « rien ne se passe ».

    #[tokio::test]
    async fn le_composeur_apprend_pourquoi_il_est_refuse() {
        let cas: [(&[u8], &str); 4] = [
            (b"not-a-friend", "amis"),
            (b"refused", "refusé"),
            (b"busy", "trop de demandes"),
            (b"rate-limited", "2 s"),
        ];
        for (motif, attendu) in cas {
            let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
            let composer = async {
                let c = a.connect(b.addr(), super::ALPN).await.unwrap();
                let t = std::time::Instant::now();
                let r = super::poignee_de_main(&c).await;
                // Le motif doit arriver en un aller-retour, pas au bout du délai de 50 s.
                assert!(t.elapsed() < std::time::Duration::from_secs(5), "refus lu en {:?}", t.elapsed());
                r
            };
            // Exactement ce que fait `Ghost::accept` : fermeture motivée juste après la
            // poignée de main QUIC, avant tout échange applicatif.
            let accepter = async {
                let c = b.accept().await.unwrap().await.unwrap();
                c.close(0u32.into(), motif);
                c
            };
            let (res, _c) = tokio::join!(composer, accepter);
            let err = res.expect_err("un refus ne doit pas passer pour une connexion").to_string();
            assert!(err.contains(attendu), "motif {:?} → « {err} »", String::from_utf8_lossy(motif));
            a.close().await;
            b.close().await;
        }
    }

    #[tokio::test]
    async fn la_poignee_de_main_aboutit_quand_le_pair_accepte() {
        let (a, b) = (ep_local_alpn(super::ALPN).await, ep_local_alpn(super::ALPN).await);
        let composer = async {
            let c = a.connect(b.addr(), super::ALPN).await.unwrap();
            super::poignee_de_main(&c).await
        };
        // Même réponse que `run_conn` à un KIND_HELLO.
        let accepter = async {
            let c = b.accept().await.unwrap().await.unwrap();
            let (mut s, mut r) = c.accept_bi().await.unwrap();
            let mut k = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut r, &mut k).await.unwrap();
            assert_eq!(k[0], super::KIND_HELLO);
            tokio::io::AsyncWriteExt::write_all(&mut s, &[1u8]).await.unwrap();
            let _ = s.finish();
            c
        };
        let (res, _c) = tokio::join!(composer, accepter);
        assert!(res.is_ok(), "poignée de main acceptée : {res:?}");
        a.close().await;
        b.close().await;
    }

    /// Ouvre une connexion `de` → `vers` ; renvoie (vue du composeur, vue de l'accepteur).
    async fn relier(de: &iroh::Endpoint, vers: &iroh::Endpoint) -> (iroh::endpoint::Connection, iroh::endpoint::Connection) {
        let composer = async { de.connect(vers.addr(), super::GROUP_ALPN).await.unwrap() };
        let accepter = async { vers.accept().await.unwrap().await.unwrap() };
        tokio::join!(composer, accepter)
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
        let h = super::sha256_blocking(&p, None, |fait| {
            assert!(fait >= dernier, "la progression ne recule jamais");
            dernier = fait;
        })
        .unwrap();
        assert_eq!(h.as_slice(), Sha256::digest(&data).as_slice(), "même empreinte que sha2 d'un bloc");
        assert_eq!(dernier, data.len() as u64, "le dernier rapport couvre tout le fichier");
        // Fichier vide : empreinte de la chaîne vide, pas d'erreur.
        let vide = d.join("vide.bin");
        std::fs::write(&vide, b"").unwrap();
        assert_eq!(super::sha256_blocking(&vide, None, |_| {}).unwrap().as_slice(), Sha256::digest(b"").as_slice());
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
        let e = super::sha256_blocking(&p, Some(&stop), |_| {}).unwrap_err().to_string();
        assert_eq!(e, "annulé");
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "l'annulation ne doit pas attendre la fin du fichier");
        // Fichier introuvable : une erreur, pas un blocage ni une panique du lecteur.
        assert!(super::sha256_blocking(&d.join("absent"), None, |_| {}).is_err());
        let _ = std::fs::remove_dir_all(&d);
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
        let taille: u64 = 512 * 1024 * 1024;
        let (_dest, mut f) = super::create_recv_file(&d, "gros.bin", taille).await.unwrap();
        // Comme un flux de données qui démarre loin dans le fichier.
        f.seek(std::io::SeekFrom::Start(taille - 4096)).await.unwrap();
        f.write_all(&[1u8; 4096]).await.unwrap();
        f.flush().await.unwrap();
        let std_f = f.into_std().await;
        assert_eq!(std_f.metadata().unwrap().len(), taille, "la taille logique est bien celle de l'offre");
        let alloue = std_f.allocated_size().unwrap();
        // Hors NTFS/ReFS (clé FAT/exFAT), le marquage échoue : on ne peut rien affirmer.
        if alloue >= taille {
            eprintln!("volume sans fichiers creux : test non concluant ({alloue} octets alloués)");
        } else {
            assert!(alloue < taille / 2, "fichier creux attendu, {alloue} octets alloués sur {taille}");
        }
        drop(std_f);
        let _ = std::fs::remove_dir_all(&d);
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
        let d = std::env::temp_dir().join(format!("gl-identite-{nom}"));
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
        let a = super::charger_identite(&chemin, &absent);
        assert!(a.avis.is_none(), "un premier lancement n'a rien à signaler : {:?}", a.avis);
        let b = super::charger_identite(&chemin, &absent);
        assert_eq!(a.cle.to_bytes(), b.cle.to_bytes(), "même identité au lancement suivant");
        assert!(b.avis.is_none());
        // Rien d'autre que le fichier d'identité : ni temporaire oublié, ni copie.
        assert_eq!(entrees_commencant_par(&d, ""), vec!["identity.key".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn identite_une_cle_claire_est_migree_sans_changer_d_identite() {
        let d = dossier_identite("migration");
        let chemin = d.join("identity.key");
        std::fs::write(&chemin, [7u8; 32]).unwrap();
        let i = super::charger_identite(&chemin, &d.join("absent"));
        assert_eq!(i.cle.to_bytes(), [7u8; 32], "la clé en clair doit rester LA clé de l'utilisateur");
        assert!(i.avis.is_none());
        if cfg!(windows) {
            assert_ne!(std::fs::read(&chemin).unwrap(), vec![7u8; 32], "désormais chiffrée au repos");
        }
        let encore = super::charger_identite(&chemin, &d.join("absent"));
        assert_eq!(encore.cle.to_bytes(), [7u8; 32]);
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

        let i = super::charger_identite(&chemin, &d.join("absent"));

        let gardes = entrees_commencant_par(&d, "identity.key.illisible-");
        assert_eq!(gardes.len(), 1, "l'ancien fichier doit être conservé : {gardes:?}");
        assert_eq!(std::fs::read(d.join(&gardes[0])).unwrap(), abime, "conservé octet pour octet");
        let avis = i.avis.expect("changer d'identité doit se voir");
        assert!(avis.contains(&gardes[0]), "l'avis doit dire où est l'ancien fichier : {avis}");

        // La nouvelle identité est enregistrée : au lancement suivant, rien à signaler.
        let suivante = super::charger_identite(&chemin, &d.join("absent"));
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
        let _ = super::charger_identite(&chemin, &d.join("absent"));
        std::fs::write(&chemin, vec![0x5Au8; 40]).unwrap(); // second dégât
        let _ = super::charger_identite(&chemin, &d.join("absent"));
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

        let i = super::charger_identite(&chemin, &d.join("absent"));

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
        use std::os::windows::fs::OpenOptionsExt;
        let d = dossier_identite("verrou");
        let chemin = d.join("identity.key");
        let absent = d.join("absent");
        let origine = super::charger_identite(&chemin, &absent); // crée le fichier
        // Un autre processus l'ouvre en exclusivité 300 ms, puis le relâche.
        let verrou = std::fs::OpenOptions::new().read(true).share_mode(0).open(&chemin).unwrap();
        let liberation = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(verrou);
        });
        let relue = super::charger_identite(&chemin, &absent);
        liberation.join().unwrap();
        assert_eq!(relue.cle.to_bytes(), origine.cle.to_bytes(), "même identité après le verrou");
        assert!(relue.avis.is_none());
        assert_eq!(entrees_commencant_par(&d, ""), vec!["identity.key".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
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
        let i = super::charger_identite(&chemin, &d.join("absent"));
        assert_eq!(
            std::fs::read(&victime).unwrap(),
            b"CONTENU A NE PAS TOUCHER",
            "le fichier visé par le lien doit rester intact"
        );
        let relue = super::charger_identite(&chemin, &d.join("absent"));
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
        let i = super::charger_identite(&chemin, &d.join("absent"));
        assert!(i.avis.is_none(), "{:?}", i.avis);
        let relue = super::charger_identite(&chemin, &d.join("absent"));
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
                let (_demande, rx) = inc.enregistrer().expect("sous le plafond");
                let _ = tokio::time::timeout(std::time::Duration::from_secs(45), rx).await;
            }));
        }
        let t = std::time::Instant::now();
        while incoming.pending.lock().unwrap().len() < super::MAX_PENDING_INCOMING {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "les demandes ne se sont jamais inscrites");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(incoming.enregistrer().is_none(), "plafond atteint : la 9e est refusée");
        // Le routeur est arrêté : toutes les tâches sont abandonnées en pleine attente.
        for t in &taches {
            t.abort();
        }
        for t in taches {
            let _ = t.await;
        }
        assert_eq!(incoming.pending.lock().unwrap().len(), 0, "les demandes abandonnées doivent libérer leur place");
        assert!(incoming.enregistrer().is_some(), "une nouvelle demande légitime doit pouvoir passer");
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
                    inc.enregistrer()
                })
            })
            .collect();
        let obtenues: Vec<_> = fils.into_iter().filter_map(|f| f.join().unwrap()).collect();
        assert_eq!(obtenues.len(), super::MAX_PENDING_INCOMING, "exactement le plafond, ni plus ni moins");
    }

    // ---- Refus d'image entrante : dit à l'utilisateur, sans le noyer ----

    /// Seul un refus VOLONTAIRE (limite de ghost link) mérite d'être dit à l'utilisateur ; une
    /// coupure réseau en pleine image, non. Avant : aucun refus n'était dit, nulle part.
    #[tokio::test]
    async fn un_refus_d_image_se_distingue_d_une_coupure_reseau() {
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
}
