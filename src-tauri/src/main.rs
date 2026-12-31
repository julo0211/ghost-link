// ghost link — application native (Tauri 2 + iroh).
// Session : se connecter à un pair, puis envoyer/recevoir des fichiers librement,
// avec débit, annulation et déconnexion propagée.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audio;
mod captures;
mod crypto;
mod datagramme_audio;
mod tunnel;
// Harness de fuzzing déterministe (couche 9) : binaire de TEST uniquement.
#[cfg(test)]
mod fuzz;
// Garde de chaîne d'approvisionnement sur Cargo.lock (couche 9) : binaire de TEST uniquement.
#[cfg(test)]
mod dossier_de_test;
#[cfg(test)]
mod lecteurs;
#[cfg(test)]
mod garde_cablage;
#[cfg(test)]
mod garde_dependances;
#[cfg(test)]
mod garde_unsafe;
mod fermeture;
mod machine;
mod masque;
mod meta;
mod net;
mod plantage;
mod profil;
mod reencodage;
mod reglages;
mod selecteur;
mod surface;
#[cfg(windows)]
mod sysaudio;
mod video;
mod webview;
mod zip_neutre;

use net::Net;
use std::sync::atomic::Ordering;
use tauri::{Emitter, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};

/// Mise à jour téléchargée en attente d'installation.
struct PendingUpdate(std::sync::Mutex<Option<Update>>);

/// Chemins que l'utilisateur a désignés par un GESTE : déposés sur la fenêtre, ou choisis dans le
/// sélecteur de fichier natif (`choisir_fichier`).
///
/// C'est l'autorisation de lecture de `read_image_bytes` (aperçu d'une image glissée) et
/// d'ENVOI de `send_file` / `send_gfile`. La WebView n'a aucun accès disque (capabilities
/// réduites à `core:`, aucun plugin) : sans ce registre, il faudrait accepter un chemin fourni
/// par la vue, donc laisser une interface compromise lire ou envoyer n'importe quel fichier.
///
/// Il n'est alimenté QUE par l'événement de glisser-déposer du système et par le sélecteur
/// natif, que seul l'utilisateur manipule (et, en build de développement seulement,
/// `GHOSTLINK_DEV_FICHIERS`). Aucune commande n'y écrit un chemin venu de la vue — la
/// distinction tient précisément à cela. C'est le motif que Tauri applique lui-même à son
/// `Scopes` (tauri-2.11.2/src/manager/window.rs:232-240), reproduit ici en local plutôt
/// qu'en important tout `tauri-plugin-fs`.
#[derive(Default)]
struct DroppedPaths(std::sync::Mutex<Registre>);

/// Une autorisation : le chemin tel que l'OS l'a donné (et tel que l'UI le renverra), et sa forme
/// canonique, celle qui est comparée et lue.
struct Entree {
    brut: std::path::PathBuf,
    canon: std::path::PathBuf,
}

#[derive(Default)]
struct Registre {
    /// Du plus ancien au plus récent.
    entrees: std::collections::VecDeque<Entree>,
    /// Formes canoniques des fichiers affichés dans `#filePath` et `#groupFilePath` : jamais purgés.
    affiches: Vec<std::path::PathBuf>,
}

/// Au-delà, on purge le plus ancien : un utilisateur qui glisse en boucle ne doit pas faire enfler
/// l'état. Les fichiers AFFICHÉS (`MAX_AFFICHES` au plus, un par champ) ne sont jamais purgés : un
/// fichier choisi il y a longtemps doit encore partir quand on clique « Envoyer ».
///
/// LIMITE ASSUMÉE : une désignation vaut pour la SESSION, pas pour un seul envoi. Une vue compromise
/// peut renvoyer, sans nouveau geste, l'un des fichiers déjà glissés ou choisis (32 au plus) ou reçus
/// (64 au plus) ; jamais un autre fichier du disque. La consommer au premier envoi casserait le
/// renvoi du fichier affiché à un autre pair, qui est voulu.
const MAX_DROPPED: usize = 32;
const MAX_AFFICHES: usize = 2;

impl Registre {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entrees.len()
    }
    fn inserer(&mut self, brut: std::path::PathBuf, canon: std::path::PathBuf) {
        self.entrees.retain(|e| e.brut != brut || e.canon != canon);
        self.entrees.push_back(Entree { brut, canon });
        while self.entrees.len() > MAX_DROPPED {
            let Some(i) = self.entrees.iter().position(|e| !self.affiches.contains(&e.canon)) else { break };
            self.entrees.remove(i);
        }
    }
}

impl DroppedPaths {
    fn remember(&self, paths: &[std::path::PathBuf]) {
        // L'UI n'utilise que le PREMIER fichier d'un dépôt : on garde les MAX_DROPPED premiers,
        // insérés du dernier au premier pour que le premier soit le plus récent. Canonicaliser
        // HORS du verrou (un chemin réseau peut prendre du temps), à l'enregistrement ET à la
        // consultation : les deux côtés comparent la même forme.
        let formes: Vec<_> = paths[..paths.len().min(MAX_DROPPED)]
            .iter()
            .rev()
            .filter_map(|p| p.canonicalize().ok().map(|c| (p.clone(), c)))
            .collect();
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for (brut, canon) in formes {
            r.inserer(brut, canon);
        }
    }
    /// Un fichier choisi dans le sélecteur natif (forme canonique déjà calculée).
    fn noter(&self, brut: std::path::PathBuf, canon: std::path::PathBuf) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).inserer(brut, canon);
    }
    #[cfg(test)]
    fn noter_choisi(&self, p: &std::path::Path) -> Result<(), String> {
        let canon = p.canonicalize().map_err(|e| format!("fichier choisi illisible : {e}"))?;
        self.noter(p.to_path_buf(), canon);
        Ok(())
    }
    fn contains(&self, canon: &std::path::Path) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).entrees.iter().any(|e| e.canon == canon)
    }
    /// Ce chemin, tel quel (à la casse et à « / » près), a-t-il été déposé ou choisi ? Comparaison de
    /// texte : aucune lecture du disque.
    fn contient_brut(&self, brut: &std::path::Path) -> bool {
        let cle = net::cle_de_chemin(&brut.to_string_lossy());
        self.0.lock().unwrap_or_else(|e| e.into_inner()).entrees.iter().any(|e| net::cle_de_chemin(&e.brut.to_string_lossy()) == cle)
    }
    /// Retient les fichiers affichés dans les champs de l'UI. Ne compare que les chemins déjà
    /// présents : rien ne s'ajoute au registre par ici.
    fn epingler(&self, chemins: &[String]) {
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let affiches: Vec<_> = chemins
            .iter()
            .filter_map(|c| r.entrees.iter().find(|e| e.brut == std::path::Path::new(c)).map(|e| e.canon.clone()))
            .take(MAX_AFFICHES)
            .collect();
        r.affiches = affiches;
    }
}

/// Fichiers « déposés » par le crochet de développement `masque_deposer_dev` (scénarios de bout en
/// bout) : lus par `masque_importer` seulement, jamais par `read_image_bytes` ni par un envoi.
#[derive(Default)]
struct DepotsDev(std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>);

impl DepotsDev {
    fn contient(&self, p: &std::path::Path) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).contains(p)
    }
}

/// Inscrit `chemin` dans `DepotsDev` si les crochets de développement sont actifs. Le chemin est gardé tel
/// qu'écrit ET sous sa forme canonique : `chemin_autorise` compare d'abord le texte reçu, sans rien résoudre,
/// puis la forme canonique.
fn deposer_dev(depots: &DepotsDev, autorise: bool, chemin: &str) -> Result<(), String> {
    if !autorise {
        return Err("commande réservée aux tests de développement".into());
    }
    let brut = std::path::PathBuf::from(chemin);
    let canon = brut.canonicalize().map_err(|e| format!("fichier introuvable : {e}"))?;
    let mut d = depots.0.lock().unwrap_or_else(|e| e.into_inner());
    d.insert(brut);
    d.insert(canon);
    Ok(())
}

/// Build de DÉVELOPPEMENT seulement (comme `GHOSTLINK_PROFIL_DEV`, profil.rs) : la variable
/// `GHOSTLINK_DEV_FICHIERS` (chemins séparés par « ; ») préremplit le registre, pour les scénarios
/// de bout en bout qui ne peuvent pas manipuler le sélecteur natif. Absente d'un binaire de
/// production (test `po_g_le_crochet_de_dev_est_absent_d_une_build_de_production`).
#[cfg(debug_assertions)]
fn fichiers_de_dev() -> Vec<std::path::PathBuf> {
    std::env::var("GHOSTLINK_DEV_FICHIERS").map(|v| chemins_dev(&v)).unwrap_or_default()
}

#[cfg(debug_assertions)]
fn chemins_dev(valeur: &str) -> Vec<std::path::PathBuf> {
    valeur.split(';').map(str::trim).filter(|s| !s.is_empty()).map(std::path::PathBuf::from).collect()
}

#[tauri::command]
fn perm_code(state: State<'_, Net>) -> String {
    net::perm_code(state.inner())
}

#[tauri::command]
async fn eph_code(state: State<'_, Net>) -> Result<String, String> {
    Ok(net::eph_code(state.inner()).await)
}

#[tauri::command]
async fn rotate_eph_code(state: State<'_, Net>) -> Result<String, String> {
    net::rotate_eph(state.inner()).await.map_err(|e| e.to_string())
}

/// Vrai si la session en cours passe par l'identité éphémère : changer de code la coupera
/// (l'UI demande confirmation avant).
#[tauri::command]
async fn session_is_ephemeral(state: State<'_, Net>) -> Result<bool, String> {
    Ok(net::session_is_ephemeral(state.inner()).await)
}

#[tauri::command]
async fn probe(state: State<'_, Net>, id: String) -> Result<bool, String> {
    Ok(net::probe(state.inner(), &id).await)
}

#[tauri::command]
async fn connect(state: State<'_, Net>, addr: String) -> Result<String, String> {
    net::connect(state.inner(), &addr).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_file(app: tauri::AppHandle, state: State<'_, Net>, deposes: State<'_, DroppedPaths>, path: String) -> Result<String, String> {
    // Avant de toucher au disque : un « Annuler » cliqué pendant qu'il se réveille serait effacé.
    state.send_cancel.store(false, Ordering::SeqCst);
    let settings = state.settings.clone();
    let cible = fichier_a_envoyer(&path, deposes.inner(), |p| settings.was_received(p))?;
    let slot = state.slot.clone();
    let sc = state.send_cancel.clone();
    net::send_file(std::sync::Arc::new(app), &slot, &sc, en_texte(&cible)?).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_chat(app: tauri::AppHandle, state: State<'_, Net>, text: String, name: String) -> Result<net::Envoye, String> {
    let (slot, masques) = (state.slot.clone(), std::sync::Arc::clone(&state.masques));
    net::send_chat(&app, &slot, &masques, &name, &text).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_freq(state: State<'_, Net>, name: String) -> Result<(), String> {
    let slot = state.slot.clone();
    let code = net::perm_code(state.inner());
    net::send_freq(&slot, &name, &code).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_faccept(state: State<'_, Net>, name: String) -> Result<(), String> {
    let slot = state.slot.clone();
    let code = net::perm_code(state.inner());
    net::send_faccept(&slot, &name, &code).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_group(state: State<'_, Net>, members: Vec<String>) -> Result<(), String> {
    net::open_group(state.inner(), members).await;
    Ok(())
}

#[tauri::command]
async fn send_gchat(state: State<'_, Net>, members: Vec<String>, gid: String, name: String, text: String) -> Result<net::Pertes, String> {
    net::send_gchat(state.inner(), members, &gid, &name, &text).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_ginvite(state: State<'_, Net>, member: String, gid: String, name: String, members: String) -> Result<(), String> {
    net::send_ginvite(state.inner(), &member, &gid, &name, &members).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_gmembers(state: State<'_, Net>, members: Vec<String>, gid: String, name: String, roster: String) -> Result<(), String> {
    net::send_gmembers(state.inner(), members, &gid, &name, &roster).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_kick(state: State<'_, Net>, members: Vec<String>, gid: String, target: String, voter: String) -> Result<(), String> {
    net::send_kick(state.inner(), members, &gid, &target, &voter).await.map_err(|e| e.to_string())
}

/// Nettoie les métadonnées d'une image de chat AVANT envoi, et rend le résultat visible.
///
/// Sans ceci, coller une photo dans le chat transmettait son EXIF/GPS intact alors que
/// la MÊME photo glissée sur la fenêtre partait nettoyée — et le Journal restait muet,
/// donc l'utilisateur lisait l'absence de message comme « rien à nettoyer ». C'était
/// exactement l'échec silencieux que l'en-tête de meta.rs s'interdit.
///
/// Même contrat que `net::prepare_meta` côté fichier : on n'échoue JAMAIS l'envoi pour
/// un nettoyage raté, mais on ne se tait jamais non plus. L'événement émis est celui que
/// le listener `ghost-meta` de transfer.ts affiche déjà. `groupe` : même contrat que les
/// fichiers (`net::prepare_meta`) ; un envoi de groupe ne s'annule pas, l'avis le dit autrement.
async fn clean_inline_img(app: &tauri::AppHandle, name: &str, data: Vec<u8>, groupe: bool) -> Vec<u8> {
    let src = data.clone();
    let prep = tokio::task::spawn_blocking(move || meta::prepare_bytes(&src))
        .await
        .unwrap_or_else(|e| meta::BytesPrep::Failed(format!("préparation interrompue: {e}")));
    if let Some(avis) = avis_meta_image(name, &prep, groupe) {
        let _ = app.emit("ghost-meta", avis);
    }
    match prep {
        meta::BytesPrep::Cleaned(v) => v,
        _ => data,
    }
}

/// Charge utile de `ghost-meta` pour une image de chat ; `None` quand il n'y avait rien à dire.
/// `image` : elle part aussitôt, sans offre à accepter ni bouton « Annuler » (`ui/src/avis-meta.ts`).
fn avis_meta_image(name: &str, prep: &meta::BytesPrep, groupe: bool) -> Option<serde_json::Value> {
    match prep {
        meta::BytesPrep::Cleaned(_) => Some(serde_json::json!({ "name": name, "status": "cleaned", "groupe": groupe, "image": true })),
        meta::BytesPrep::Untouched => None,
        meta::BytesPrep::Skipped(info) => {
            Some(serde_json::json!({ "name": name, "status": "skipped", "info": info, "groupe": groupe, "image": true }))
        }
        meta::BytesPrep::Failed(info) => {
            Some(serde_json::json!({ "name": name, "status": "failed", "info": info, "groupe": groupe, "image": true }))
        }
    }
}

/// Refuse à l'ENVOI un type d'image que le destinataire jetterait (`net::mime_ok`). Sans ce
/// contrôle, coller un .bmp/.svg/.avif copié depuis l'Explorateur affichait ma bulle, l'envoi
/// réussissait, et l'image disparaissait sans un mot chez l'autre.
fn mime_image_accepte(mime: &str) -> Result<(), String> {
    if net::mime_ok(mime) {
        Ok(())
    } else {
        Err(format!("format d'image non pris en charge ({mime}) — PNG, JPEG, GIF ou WebP uniquement"))
    }
}

#[tauri::command]
async fn send_img(app: tauri::AppHandle, state: State<'_, Net>, author: String, name: String, mime: String, data: Vec<u8>) -> Result<(), String> {
    mime_image_accepte(&mime)?;
    let slot = state.slot.clone();
    let data = clean_inline_img(&app, &name, data, false).await;
    net::send_img(&slot, &author, &name, &mime, &data).await.map_err(|e| e.to_string())
}

// Arguments nombreux mais imposés par le contrat UI (Tauri mappe chaque champ JSON sur un
// paramètre) : les regrouper dans une struct changerait la forme de l'appel côté TypeScript.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn send_gimg(app: tauri::AppHandle, state: State<'_, Net>, members: Vec<String>, gid: String, author: String, name: String, mime: String, data: Vec<u8>) -> Result<net::Pertes, String> {
    mime_image_accepte(&mime)?;
    let data = clean_inline_img(&app, &name, data, true).await;
    net::send_gimg(state.inner(), members, &gid, &author, &name, &mime, &data).await.map_err(|e| e.to_string())
}

/// Résout `path` et vérifie qu'il est autorisé à la lecture. Deux voies, une seule règle :
/// l'utilisateur doit avoir désigné CE fichier, d'une façon ou d'une autre.
///
/// 1. Il l'a **déposé** sur la fenêtre (registre `DroppedPaths`, alimenté par l'OS) ;
/// 2. ou c'est un fichier **reçu pendant cette session** (`Settings::note_received`,
///    alimenté par net.rs quand il écrit et vérifie un fichier).
///
/// Pourquoi pas « tout ce qui est sous le dossier de réception », comme en v0.37 : ce
/// dossier était alors un RÉGLAGE que la vue pouvait changer (`set_download_dir`, retiré depuis :
/// le dossier se choisit dans une boîte native). Un script dans la vue pouvait donc le pointer sur
/// `C:\` puis lire n'importe quel fichier — la primitive de
/// lecture arbitraire fermée à l'audit du 25/07 (#22) se rouvrait en deux appels.
///
/// Les capabilities de l'app sont volontairement minimales (ni plugin `fs`, ni `shell`, ni
/// `dialog`) : la WebView n'a AUCUN accès disque générique, cette commande ne doit pas en
/// redonner un. `canonicalize()` résout liens, jonctions, « .. » et casse : la comparaison
/// porte sur le chemin RÉEL, jamais sur la chaîne fournie par le JS. Extrait de la commande
/// pour être TESTABLE — c'est un contrôle de sécurité dont l'échec est invisible côté UI.
///
/// La décision « désigné ou non » est une recherche PURE dans les registres, par comparaison de
/// texte (`net::cle_de_chemin` : casse et « / » seulement) avec la forme brute d'un fichier glissé ou
/// choisi, ou la forme écrite d'un fichier reçu. Un chemin non désigné n'est JAMAIS résolu, quelle
/// que soit sa forme : résoudre `\\hôte\…`, `\??\UNC\hôte\…` ou un lecteur réseau mappé contacte
/// l'hôte (SMB, empreinte NTLM du compte Windows), et partout le temps de réponse dirait si le
/// fichier existe. Après une correspondance seulement, le chemin est résolu et la forme canonique
/// contrôlée à nouveau (un lien posé après coup reste refusé). L'UI renvoie toujours la chaîne exacte
/// reçue de l'OS ou de l'événement de réception. Un chemin refusé reçoit le même texte qu'il existe
/// ou non.
fn chemin_autorise(
    path: &str,
    deposes: &DroppedPaths,
    recu: impl Fn(&std::path::Path) -> bool,
) -> Result<std::path::PathBuf, String> {
    let brut = std::path::Path::new(path);
    if !deposes.contient_brut(brut) && !recu(brut) {
        return Err(if forme_reseau(path) { REFUS_RESEAU } else { REFUS_NON_DESIGNE }.into());
    }
    // Désigné ou reçu : dire qu'il a disparu n'apprend rien à la vue, qui tient ce chemin de nous.
    let cible = resoudre(brut).map_err(|e| format!("fichier introuvable ou illisible (déplacé, supprimé ?) : {e}"))?;
    if deposes.contains(&cible) || recu(&cible) {
        return Ok(cible);
    }
    Err(REFUS_NON_DESIGNE.into())
}

/// Seule résolution d'un chemin venu de la vue. Comptée en test : une résolution avant la décision
/// « désigné ou non » ferait échouer `po_k_un_chemin_non_designe_n_est_jamais_resolu`.
fn resoudre(p: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    #[cfg(test)]
    RESOLUTIONS.with(|n| n.set(n.get() + 1));
    p.canonicalize()
}

#[cfg(test)]
thread_local! {
    static RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const REFUS_NON_DESIGNE: &str = "fichier refusé : il n'a été ni choisi avec « Choisir un fichier », ni glissé sur la fenêtre, \
     ni reçu pendant cette session. Un chemin tapé ou collé n'est pas accepté.";
const REFUS_RESEAU: &str = "chemin réseau refusé : un fichier d'un partage ou d'un autre ordinateur doit être choisi avec \
     « Choisir un fichier » ou glissé sur la fenêtre.";

/// Partage réseau (`\\hôte\…`) ou forme spéciale (`\\?\…`, `\\.\…`, `\??\…`) : choisit seulement le
/// texte du refus.
fn forme_reseau(path: &str) -> bool {
    let s = path.replace('/', "\\");
    s.starts_with(r"\\") || s.starts_with(r"\??\")
}

/// Le fichier qu'un envoi lira : désigné par l'utilisateur (`chemin_autorise`) et fichier régulier.
/// Rend le chemin CANONIQUE, que l'envoi utilise tel quel : le fichier vérifié est celui qui part,
/// pas la chaîne fournie par la vue (dont un composant pourrait changer entre-temps).
fn fichier_a_envoyer(
    path: &str,
    deposes: &DroppedPaths,
    recu: impl Fn(&std::path::Path) -> bool,
) -> Result<std::path::PathBuf, String> {
    let cible = chemin_autorise(path, deposes, recu)?;
    let meta = std::fs::metadata(&cible).map_err(|e| format!("fichier illisible : {e}"))?;
    if !meta.is_file() {
        return Err("c'est un dossier, pas un fichier : un dossier ne s'envoie pas, choisis un fichier".into());
    }
    Ok(cible)
}

fn en_texte(p: &std::path::Path) -> Result<&str, String> {
    p.to_str().ok_or_else(|| "nom de fichier illisible (caractères non Unicode) : renomme-le avant de l'envoyer".to_string())
}

/// Plafond absolu d'une lecture d'image (aperçu d'une grosse image reçue).
const MAX_IMAGE_LUE: u64 = 32 * 1024 * 1024;

/// Octets d'une image déposée ou reçue, pour l'afficher (et, déposée, l'envoyer inline).
///
/// `max` : plafond demandé par l'appelant. Au-delà, erreur préfixée « TROP_GRANDE: » — un
/// préfixe STABLE, que l'UI distingue de toute autre erreur (elle ne propose le repli en
/// fichier QUE dans ce cas, et affiche la vraie cause sinon). La taille est vérifiée AVANT de
/// lire : la v0.37.2 lisait jusqu'à 32 Mio pour découvrir ensuite qu'une photo dépassait 5 Mo.
///
/// Octets rendus BRUTS (`ArrayBuffer` côté JS) et non en `Vec<u8>` sérialisé en tableau JSON
/// de nombres (~3,5 octets de JSON par octet d'image, décodés sur le thread de l'UI : une
/// photo de 20 Mo figeait la fenêtre plusieurs secondes).
#[tauri::command]
async fn read_image_bytes(
    state: State<'_, Net>,
    deposes: State<'_, DroppedPaths>,
    path: String,
    max: Option<u64>,
) -> Result<tauri::ipc::Response, String> {
    let settings = state.settings.clone();
    let cible = chemin_autorise(&path, deposes.inner(), |p| settings.was_received(p))?;
    let meta = std::fs::metadata(&cible).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("pas un fichier régulier".into());
    }
    let plafond = max.unwrap_or(MAX_IMAGE_LUE).min(MAX_IMAGE_LUE);
    if meta.len() > plafond {
        return Err(format!("TROP_GRANDE: {} octets, plafond {plafond}", meta.len()));
    }
    let octets = tokio::fs::read(&cible).await.map_err(|e| e.to_string())?;
    // Couche 9 : la WebView ne reçoit que des octets ré-encodés par nos soins, que l'image vienne
    // d'un pair (fichier reçu) ou du disque (dépôt) : voir reencodage.rs.
    let propre = reencodage::reencoder(octets).await.map_err(|r| erreur_reencodage(&r))?;
    Ok(tauri::ipc::Response::new(propre.octets))
}

/// Refus de ré-encodage, sous un préfixe STABLE que l'UI peut distinguer (comme « TROP_GRANDE: »).
fn erreur_reencodage(r: &reencodage::Refus) -> String {
    match r {
        reencodage::Refus::FormatInconnu => format!("FORMAT_INCONNU: {r}"),
        reencodage::Refus::Demesuree(_) => format!("DEMESUREE: {r}"),
        reencodage::Refus::Illisible(_) => format!("ILLISIBLE: {r}"),
    }
}

/// Plafond d'une image locale à ré-encoder : celui du fil pour une image inline (8 Mio).
const MAX_IMAGE_LOCALE: usize = 8 * 1024 * 1024;

/// Couche 9 : ré-encode une image COLLÉE ou CHOISIE (un `File` que le JS lit lui-même) avant de
/// l'afficher ou de l'envoyer. Corps binaire brut (pas de JSON), réponse brute. Fonction pure :
/// elle ne lit ni n'écrit rien sur le disque.
#[tauri::command]
async fn reencoder_image(requete: tauri::ipc::Request<'_>) -> Result<tauri::ipc::Response, String> {
    let tauri::ipc::InvokeBody::Raw(octets) = requete.body() else {
        return Err("corps binaire attendu".into());
    };
    if octets.len() > MAX_IMAGE_LOCALE {
        return Err(format!("TROP_GRANDE: {} octets, plafond {MAX_IMAGE_LOCALE}", octets.len()));
    }
    let propre = reencodage::reencoder(octets.clone()).await.map_err(|r| erreur_reencodage(&r))?;
    Ok(tauri::ipc::Response::new(propre.octets))
}

/// Vers quelle machine pointe un chemin ? (voir `classer_unc`)
enum CibleUnc {
    /// Pas un chemin UNC : lecteur local ordinaire (préfixes `\\?\` et `\\.\` compris).
    NonUnc,
    /// UNC vers UNE AUTRE machine (NAS, redirection de dossiers d'entreprise…).
    Distant,
    /// UNC vers CETTE machine, sur le partage administratif d'un lecteur (`C$`) : le chemin local
    /// équivalent.
    LocalLecteur(String),
    /// UNC vers CETTE machine, sur un partage dont on ne retrouve pas le dossier.
    LocalInconnu,
}

/// L'hôte d'un chemin UNC désigne-t-il CETTE machine ? Boucle locale, nom de la machine, nom
/// qualifié. LIMITE ASSUMÉE : les autres adresses IP de la machine et ses alias DNS ne sont pas
/// reconnus (il faudrait interroger les cartes réseau).
fn hote_est_local(hote: &str, nom_machine: &str) -> bool {
    let h = hote.to_lowercase();
    let m = nom_machine.to_lowercase();
    h == "localhost"
        || h == "."
        || h.starts_with("127.")
        || h == "0--1.ipv6-literal.net"
        || (!m.is_empty() && (h == m || h.starts_with(&format!("{m}."))))
}

/// `\\localhost\C$\Windows` est un autre NOM du dossier local `C:\Windows` : une liste de dossiers
/// interdits comparée sur les chemins canoniques ne le voit pas. On reconnaît ici ces formes.
fn classer_unc(chemin: &str, nom_machine: &str) -> CibleUnc {
    let s = chemin.replace('/', "\\");
    let reste = if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
        r
    } else if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        return CibleUnc::NonUnc;
    } else if let Some(r) = s.strip_prefix(r"\\") {
        r
    } else {
        return CibleUnc::NonUnc;
    };
    let mut parts = reste.splitn(3, '\\');
    let hote = parts.next().unwrap_or("");
    let partage = parts.next().unwrap_or("");
    let suite = parts.next().unwrap_or("");
    if !hote_est_local(hote, nom_machine) {
        return CibleUnc::Distant;
    }
    let p = partage.as_bytes();
    if p.len() == 2 && p[0].is_ascii_alphabetic() && p[1] == b'$' {
        return CibleUnc::LocalLecteur(format!("{}:\\{}", p[0] as char, suite));
    }
    CibleUnc::LocalInconnu
}

/// Chemin sous une forme comparable : séparateurs `\`, sans préfixe `\\?\` / `\\.\`, sans `\` final,
/// casse ignorée (NTFS l'ignore).
fn forme_comparable(s: &str) -> String {
    let t = s.replace('/', "\\");
    let t = t.strip_prefix(r"\\?\").or_else(|| t.strip_prefix(r"\\.\")).unwrap_or(t.as_str()).to_lowercase();
    t.trim_end_matches('\\').to_string()
}

/// `cible` est-il `dossier` ou se trouve-t-il dessous ? Un dossier VOISIN (`C:\Windows2`) n'est
/// pas sous `C:\Windows`. Un dossier vide n'interdit rien.
fn est_sous(cible: &str, dossier: &str) -> bool {
    let (c, d) = (forme_comparable(cible), forme_comparable(dossier));
    !d.is_empty() && (c == d || c.starts_with(&format!("{d}\\")))
}

/// Dossiers où un fichier reçu s'exécuterait tout seul (Démarrage), ou qui hébergent
/// l'identité de l'app. ATTÉNUATION, pas clôture : une liste ne couvre ni les dossiers
/// d'auto-démarrage des autres applis, ni le dépôt d'une DLL à côté d'un exe inscriptible.
/// La vraie protection reste le consentement, qui affiche désormais la destination.
///
/// Échoue FERMÉ : un chemin qui existe mais que l'on ne sait pas résoudre est refusé, et un
/// chemin qui n'existe pas encore est jugé sur sa forme écrite (il pourrait y être créé plus
/// tard) — sans pour autant refuser un dossier ordinaire simplement absent (clé USB débranchée).
/// Les formes UNC de CETTE machine (`\\localhost\C$\…`) sont ramenées au lecteur local.
fn dossier_interdit(p: &std::path::Path) -> bool {
    let mut interdits: Vec<std::path::PathBuf> = Vec::new();
    if let Some(d) = profil::roaming_reel() {
        interdits.push(d.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        interdits.push(d.join("ghost-link"));
    }
    if let Some(d) = profil::local_reel() {
        interdits.push(d.join("ghost-link"));
    }
    // Le dossier de données EFFECTIF (différent en build de dev avec un profil, voir profil.rs).
    interdits.push(crate::profil::donnees_roaming().join("ghost-link"));
    interdits.push(crate::profil::donnees_locales().join("ghost-link"));
    if let Ok(pd) = std::env::var("ProgramData") {
        interdits.push(std::path::PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    if let Ok(sr) = std::env::var("SystemRoot") {
        interdits.push(std::path::PathBuf::from(sr));
    }
    // Chaque dossier sensible sous sa forme écrite ET sa forme canonique : l'une peut ne pas exister
    // sur cette machine, l'autre peut diverger de la première (liens, jonctions, casse).
    let mut formes: Vec<String> = Vec::new();
    for d in &interdits {
        formes.push(d.to_string_lossy().to_string());
        if let Ok(c) = d.canonicalize() {
            formes.push(c.to_string_lossy().to_string());
        }
    }
    let (cible, resolu) = match p.canonicalize() {
        Ok(c) => (c.to_string_lossy().to_string(), true),
        Err(_) => (p.to_string_lossy().to_string(), false),
    };
    let machine = std::env::var("COMPUTERNAME").unwrap_or_default();
    let cible = match classer_unc(&cible, &machine) {
        CibleUnc::LocalInconnu => return true,
        CibleUnc::LocalLecteur(local) => local,
        CibleUnc::NonUnc | CibleUnc::Distant => cible,
    };
    if formes.iter().any(|f| est_sous(&cible, f)) {
        return true;
    }
    // Un dossier qui EXISTE mais que l'on n'arrive pas à résoudre ne peut pas être déclaré sûr.
    !resolu && p.exists()
}

const REFUS_DOSSIER_INTERDIT: &str =
    "dossier refusé : un fichier reçu pourrait s'y exécuter tout seul (Démarrage, Windows) ou toucher à l'identité de ghost link";

/// Juge un dossier de réception DÉSIGNÉ par l'utilisateur (boîte native, ou crochet de développement)
/// et rend le texte à enregistrer.
///
/// Il devient la RACINE d'écriture de tous les fichiers reçus. `sanitize()` protège le NOM du
/// fichier, pas la racine : pointer le dossier Démarrage transformerait le prochain fichier reçu en
/// exécution à l'ouverture de session. « Absolu + existant » ne l'empêche pas (Démarrage est les
/// deux) : d'où `dossier_interdit`, et la destination affichée dans chaque offre de fichier.
///
/// Ce jugement touche le disque, et le réseau pour un `\\hôte\partage` (SMB, empreinte NTLM
/// du compte). Il ne s'applique donc QU'À un dossier que l'utilisateur a désigné lui-même : aucune
/// commande n'accepte plus un chemin de dossier venu de la vue (`set_download_dir` a disparu).
fn juger_dossier_choisi(chemin: &std::path::Path) -> Result<String, String> {
    let texte = chemin
        .to_str()
        .ok_or("nom de dossier illisible (caractères non Unicode) : choisis-en un autre")?
        .to_string();
    if !chemin.is_absolute() {
        return Err("le dossier doit être un chemin absolu".into());
    }
    if !chemin.is_dir() {
        return Err("ce dossier n'existe pas".into());
    }
    if dossier_interdit(chemin) {
        return Err(REFUS_DOSSIER_INTERDIT.into());
    }
    Ok(texte)
}

/// Poignée de la fenêtre principale, propriétaire des boîtes natives (0 = sans propriétaire).
fn proprietaire_des_boites(app: &tauri::AppHandle) -> isize {
    #[cfg(windows)]
    return app.get_webview_window("main").and_then(|w| w.hwnd().ok()).map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    {
        let _ = app;
        0
    }
}

/// Choix du dossier de réception dans la boîte NATIVE de choix de dossier (`selecteur.rs`), modale
/// sur la fenêtre. `None` : annulé, rien ne change. Sinon le dossier est jugé
/// (`juger_dossier_choisi`), enregistré, et rendu à l'UI qui l'affiche.
#[tauri::command]
async fn choisir_dossier_reception(app: tauri::AppHandle, state: State<'_, Net>) -> Result<Option<String>, String> {
    let Some(choisi) = selecteur::choisir_dossier(proprietaire_des_boites(&app)).await? else {
        return Ok(None);
    };
    let settings = state.settings.clone();
    tokio::task::spawn_blocking(move || {
        let texte = juger_dossier_choisi(&choisi)?;
        net::set_download_dir(&settings, &texte)?;
        Ok(Some(net::get_download_dir(&settings)))
    })
    .await
    .map_err(|e| format!("choix du dossier interrompu : {e}"))?
}

/// Retour au dossier par défaut (Téléchargements). Sans argument : la vue ne fournit aucun chemin.
#[tauri::command]
fn reinitialiser_dossier_reception(state: State<'_, Net>) -> Result<String, String> {
    net::set_download_dir(&state.settings, "")?;
    Ok(net::get_download_dir(&state.settings))
}

/// Build de DÉVELOPPEMENT seulement, sur le modèle de `GHOSTLINK_DEV_FICHIERS` : la variable
/// `GHOSTLINK_DEV_DOSSIER_RECEPTION` pose le dossier de réception au démarrage, pour les scénarios de
/// bout en bout qui ne peuvent pas manipuler la boîte native. Même jugement que la boîte ; un refus
/// devient un avis de démarrage. Le dossier n'est posé qu'EN MÉMOIRE, pour ce lancement :
/// `download_dir.txt` n'est pas écrit, comme `GHOSTLINK_DEV_FICHIERS` ne remplit qu'un registre. Absente d'un binaire de production (test
/// `po_k_le_crochet_dossier_de_dev_est_absent_d_une_build_de_production`).
#[cfg(debug_assertions)]
fn dossier_reception_de_dev(settings: &net::Settings) -> Option<String> {
    appliquer_dossier_de_dev(settings, &std::env::var("GHOSTLINK_DEV_DOSSIER_RECEPTION").ok()?)
}

#[cfg(debug_assertions)]
fn appliquer_dossier_de_dev(settings: &net::Settings, valeur: &str) -> Option<String> {
    match dossier_de_dev_juge(valeur)? {
        Ok(texte) => {
            net::poser_dossier_en_memoire(settings, Some(std::path::PathBuf::from(texte)));
            None
        }
        Err(e) => Some(format!("Dossier de réception de développement écarté : {e}")),
    }
}

/// Valeur du crochet : vide = rien à faire ; sinon le jugement de `juger_dossier_choisi`.
#[cfg(debug_assertions)]
fn dossier_de_dev_juge(valeur: &str) -> Option<Result<String, String>> {
    let v = valeur.trim();
    (!v.is_empty()).then(|| juger_dossier_choisi(std::path::Path::new(v)))
}

#[tauri::command]
fn get_download_dir(state: State<'_, Net>) -> String {
    net::get_download_dir(&state.settings)
}

/// Couche 7 : enregistré dans le coffre s'il existe (refusé s'il est verrouillé), sinon access.json.
#[tauri::command]
async fn set_only_friends(state: State<'_, Net>, on: bool) -> Result<(), String> {
    net::regler_acces(&state.settings, &state.securite, &net::chemin_acces(), Some(on), None).await
}

/// Réglage « amis uniquement » tel que Rust l'applique : gardé dans access.json, ou dans le coffre s'il
/// y en a un (`acces_vers_le_coffre`). L'UI le relit au démarrage
/// quand son stockage local est vide, au lieu d'écraser Rust avec « désactivé ».
#[tauri::command]
fn get_only_friends(state: State<'_, Net>) -> bool {
    state.settings.only_friends.load(std::sync::atomic::Ordering::SeqCst)
}

// ---- Coffre, appairage et empreintes (couches 2 et 8, `docs/securite/tunnel-v1.md`) ----
// La phrase de passe arrive en `String` (sérialisation de l'IPC) : elle est aussitôt déplacée,
// sans copie, dans un tampon effacé à la libération. L'UI la normalise en NFC avant l'envoi, pour
// qu'un même texte saisi sur deux claviers donne les mêmes octets.

#[tauri::command]
async fn coffre_etat(state: State<'_, Net>) -> Result<String, String> {
    Ok(state.securite.etat().await)
}

/// Phrase d'un coffre NEUF : 12 caractères au moins (en caractères, pas en octets : six lettres
/// accentuées font douze octets).
fn phrase_neuve(phrase: String) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let longueur = phrase.chars().count();
    let phrase = zeroize::Zeroizing::new(phrase.into_bytes());
    if longueur < 12 {
        return Err("phrase de passe trop courte : 12 caractères au moins (plusieurs mots, c'est mieux).".into());
    }
    Ok(phrase)
}

/// Issue d'une ouverture ou d'une création de coffre, pour l'UI.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ApresCoffre {
    /// La puce TPM vient d'être ajoutée : le coffre ne s'ouvre plus que sur ce PC.
    tpm_ajoute: bool,
    /// Le coffre est ouvert, mais le contrôle d'accès n'a pas pu y entrer ou en sortir, ou le
    /// carnet de secours n'a pas pu s'écrire ; ou il vient d'être créé ou restauré sans la puce TPM.
    avis: Option<String>,
}

#[tauri::command]
async fn coffre_creer(app: tauri::AppHandle, state: State<'_, Net>, phrase: String) -> Result<ApresCoffre, String> {
    let phrase = phrase_neuve(phrase)?;
    state.securite.creer(phrase, *state.perm.id().as_bytes()).await?;
    let mut avis = activer_masques(&app, state.inner()).await;
    avis.extend(net::acces_vers_le_coffre(&state.settings, &state.securite, &net::chemin_acces()).await.err());
    avis.extend(avis_sans_puce(state.securite.protection().await.as_deref()));
    Ok(ApresCoffre { tpm_ajoute: false, avis: (!avis.is_empty()).then(|| avis.join("  ")) })
}

/// Un coffre créé sans la puce TPM a un facteur de moins. `protection` : voir `coffre_protection`.
fn avis_sans_puce(protection: Option<&str>) -> Option<String> {
    let raison = protection?.strip_prefix("sans-tpm:")?;
    Some(format!(
        "Ton coffre n'est pas scellé par une puce TPM ({raison}) : il a deux facteurs au lieu de trois, ta phrase de passe et ta \
         session Windows. Si ce PC a une puce (TPM, Intel PTT, AMD fTPM), active-la dans le micrologiciel (UEFI/BIOS) : ghost link \
         l'ajoute à l'ouverture suivante du coffre."
    ))
}

/// Protection du coffre ouvert (couche 7) : `tpm` ou `sans-tpm:<raison>` ; `None` s'il est fermé.
#[tauri::command]
async fn coffre_protection(state: State<'_, Net>) -> Result<Option<String>, String> {
    Ok(state.securite.protection().await)
}

/// Sauvegarde de secours (couche 7) : 3 parts à recopier à la main, 2 suffisent à tout
/// restaurer. La fenêtre est exclue des captures AVANT de calculer les parts, quel que soit le
/// réglage anti-capture ; `secours_fermer` rétablit le réglage. Si Windows le refuse, rien n'est
/// calculé sans `capture_acceptee` (`captures.rs`).
#[tauri::command]
async fn secours_creer(app: tauri::AppHandle, state: State<'_, Net>, phrase: String, capture_acceptee: Option<bool>) -> Result<Vec<String>, String> {
    let phrase = zeroize::Zeroizing::new(phrase.into_bytes());
    if state.identite_temporaire {
        return Err("ton identité de ce lancement est temporaire (fichier d'identité inaccessible) : relance l'app avant de faire une sauvegarde.".into());
    }
    let w = app.get_webview_window("main").ok_or("fenêtre principale introuvable")?;
    captures::avant_un_secret(&w, capture_acceptee)?;
    let mut octets = zeroize::Zeroizing::new(state.perm.secret_key().to_bytes());
    let cle = crypto::Secret::<32>::depuis(&octets[..]).ok_or("clé permanente illisible")?;
    zeroize::Zeroize::zeroize(&mut *octets);
    state.securite.sauvegarde_de_secours(phrase, cle).await
}

/// Fin de l'affichage des parts : la protection contre les captures revient au réglage enregistré.
#[tauri::command]
fn secours_fermer(app: tauri::AppHandle, state: State<'_, Reglages>) -> Result<(), String> {
    protection_selon_reglage(&app, state.inner())
}

/// Remet la protection contre les captures d'écran au réglage enregistré.
fn protection_selon_reglage(app: &tauri::AppHandle, reglages: &Reglages) -> Result<(), String> {
    let actif = reglages.0.lock().unwrap_or_else(|e| e.into_inner()).anti_capture;
    let w = app.get_webview_window("main").ok_or("fenêtre principale introuvable")?;
    captures::regler(&w, actif)
}

/// Restauration depuis 2 parts (`net::restaurer`), puis l'app redémarre sur l'identité restaurée.
///
/// Le carnet de secours de cette identité (amis, groupes), s'il est sur ce PC, est repris. Présent
/// mais illisible : erreur `CARNET_ILLISIBLE:` AVANT toute étape, l'utilisateur tranche ;
/// `sans_carnet` = continuer sans lui (il est mis de côté, pas effacé).
#[tauri::command]
async fn secours_restaurer(app: tauri::AppHandle, state: State<'_, Net>, part_a: String, part_b: String, phrase: String, sans_carnet: Option<bool>) -> Result<(), String> {
    let (part_a, part_b) = (zeroize::Zeroizing::new(part_a), zeroize::Zeroizing::new(part_b));
    let phrase = phrase_neuve(phrase)?;
    let m = crypto::secours::recomposer(&part_a, &part_b).map_err(|e| e.to_string())?;
    let reprendre = match state.securite.carnet_de_secours(&m.graine_identite) {
        Ok(_) => true,
        Err(_) if sans_carnet == Some(true) => false,
        Err(e) => return Err(e),
    };
    net::restaurer(&state.settings, &state.securite, &m, phrase, reprendre).await?;
    // Par la boucle d'événements : la fermeture propre des connexions (`ExitRequested`) s'exécute.
    app.request_restart();
    Ok(())
}

#[tauri::command]
async fn coffre_ouvrir(app: tauri::AppHandle, state: State<'_, Net>, phrase: String) -> Result<ApresCoffre, String> {
    let phrase = zeroize::Zeroizing::new(phrase.into_bytes());
    state.securite.session_tardive.store(false, Ordering::SeqCst);
    let tpm_ajoute = state.securite.ouvrir(phrase, *state.perm.id().as_bytes()).await?;
    let mut avis = activer_masques(&app, state.inner()).await;
    avis.extend(net::acces_apres_ouverture(&state.settings, &state.securite, &net::chemin_acces()).await.err());
    avis.extend(state.securite.rafraichir_secours().await.err());
    // Restauré, il n'a rien pu dire à sa création : l'app a redémarré aussitôt.
    if net::premiere_ouverture_restauree() {
        avis.extend(avis_sans_puce(state.securite.protection().await.as_deref()));
    }
    // Montée pendant l'ouverture, une session a pu se fermer sans `activer_masques` : son avis disparaît si la page se recharge.
    if state.securite.session_tardive.swap(false, Ordering::SeqCst) && !avis.iter().any(|a| a == SESSION_ANONYME_FERMEE) {
        avis.push(SESSION_ANONYME_FERMEE.into());
    }
    Ok(ApresCoffre { tpm_ajoute, avis: (!avis.is_empty()).then(|| avis.join("  ")) })
}

/// Cette phrase survit au rechargement de la page (et s'écrit sur le disque) : ni nom ni code d'ami.
const SESSION_ANONYME_FERMEE: &str = "La session en cours avait été ouverte coffre fermé, sans vérifier l'identité de l'ami : elle est fermée. Reconnectez-vous.";

/// Juste après le coffre, avant tout le reste : d'ici là, tout message d'une session identifiée est refusé.
/// Rend les avis. Le coffre reste ouvert quoi qu'il arrive ici.
async fn activer_masques(app: &tauri::AppHandle, net: &Net) -> Vec<String> {
    let mut dits = Vec::new();
    let issue = match net.securite.cle_masques().await {
        Ok(cle) => {
            let (issue, par_ami) = net.masques.activer(cle, *net.perm.id().as_bytes()).await;
            for (pair, avis) in par_ami {
                masque::signaler(app, &pair, avis);
            }
            issue
        }
        Err(e) => Err(e),
    };
    dits.extend(issue.err().map(|e| format!("Masques jetables indisponibles : {}.", e.trim_end_matches('.'))));
    // Fermée même si l'activation a échoué : la règle protège l'identité, pas le masque.
    if let Some(pair) = net::fermer_session_anonyme(&net.slot, &net.securite).await {
        net::dire_session_anonyme(app, &pair, "session-anonyme");
        dits.push(SESSION_ANONYME_FERMEE.into());
    }
    dits
}

/// Carnet de l'UI (amis, groupes, surnoms… en JSON), gardé dans le coffre (couche 7). Erreur si
/// le coffre n'est pas ouvert.
#[tauri::command]
async fn carnet_lire(state: State<'_, Net>) -> Result<String, String> {
    state.securite.carnet().await
}

#[tauri::command]
async fn carnet_ecrire(state: State<'_, Net>, carnet: String) -> Result<(), String> {
    state.securite.enregistrer_carnet(carnet).await
}

/// Coffre illisible ou phrase perdue : copie conservée, puis un nouveau coffre pourra être créé.
#[tauri::command]
async fn coffre_mettre_de_cote(state: State<'_, Net>) -> Result<String, String> {
    net::mettre_coffre_de_cote(&state.settings, &state.securite, &net::chemin_acces()).await
}

#[tauri::command]
async fn mon_empreinte(state: State<'_, Net>) -> Result<Option<String>, String> {
    Ok(state.securite.mon_empreinte().await)
}

/// Statut de sécurité de chaque ami : `inconnu` | `epingle` | `appaire` | `cle-changee` | `verrouille`.
#[tauri::command]
async fn amis_securite(state: State<'_, Net>, codes: Vec<String>) -> Result<Vec<serde_json::Value>, String> {
    Ok(state.securite.statuts(&codes).await)
}

/// Code d'appairage à montrer à l'ami `code` (10 minutes, une fois).
#[tauri::command]
async fn appairage_afficher(state: State<'_, Net>, code: String) -> Result<String, String> {
    state.securite.afficher_code(&code).await
}

/// Saisie du code que l'ami `code` affiche : renvoie son empreinte, épinglée.
#[tauri::command]
async fn appairage_saisir(state: State<'_, Net>, code: String, saisie: String) -> Result<String, String> {
    net::appairer(state.inner(), &code, &saisie).await
}

/// Nouvelle clé d'un ami acceptée après comparaison des empreintes en personne. `empreinte` : la
/// nouvelle, telle qu'affichée ; refusé si la clé en attente n'est plus celle-là.
#[tauri::command]
async fn accepter_nouvelle_cle(state: State<'_, Net>, code: String, empreinte: String) -> Result<(), String> {
    state.securite.accepter_cle(&code, &empreinte).await
}

/// Changement de clé écarté : la connexion reste refusée. L'alerte reviendra si l'utilisateur appelle ce pair, ou
/// s'il présente une autre clé ; les essais d'un groupe ne la rouvrent pas.
#[tauri::command]
fn ignorer_nouvelle_cle(state: State<'_, Net>, code: String) {
    state.securite.oublier_cle_changee(&code);
}

#[tauri::command]
async fn get_appaires_seulement(state: State<'_, Net>) -> Result<bool, String> {
    Ok(state.securite.appaires_seulement().await)
}

/// Rend les codes des pairs non appairés dont les liens ouverts viennent d'être fermés (réglage allumé).
#[tauri::command]
async fn set_appaires_seulement(state: State<'_, Net>, on: bool) -> Result<Vec<String>, String> {
    state.securite.set_appaires_seulement(on).await?;
    Ok(net::couper_les_non_appaires(&state.mesh, &state.slot, &state.securite).await)
}

// ---- Couche 5 : masque jetable du chat à deux ----
// Chaque commande, sauf `masque_code_ferme` et `masque_deposer_dev`, commence par `actif()` : avant
// l'ouverture du coffre, un masque existe peut-être, on ne le sait pas encore. Les avis rendus par le
// gestionnaire sont signalés AVANT de rendre le résultat, réussi ou non.

/// Code permanent d'un ami → ses 32 octets.
fn lire_ami(code: &str) -> Result<[u8; 32], String> {
    code.trim().parse::<iroh::EndpointId>().map(|id| *id.as_bytes()).map_err(|_| "code d'ami invalide".to_string())
}

/// Création et import : seulement avec un ami appairé en personne.
async fn ami_appaire(net: &Net, code: &str) -> Result<[u8; 32], String> {
    let pair = lire_ami(code)?;
    if net.securite.statut_de(&pair).await == Some(tunnel::trousseau::Statut::Appaire) {
        Ok(pair)
    } else {
        Err("Appairez-vous d'abord en personne (🤝) : le masque ne s'échange qu'entre amis qui se sont vus.".into())
    }
}

#[tauri::command]
async fn masque_etat(app: tauri::AppHandle, state: State<'_, Net>, code: String) -> Result<masque::EtatUi, String> {
    state.masques.actif()?;
    let pair = lire_ami(&code)?;
    let (mut etat, avis) = state.masques.etat_ui(pair).await;
    masque::signaler(&app, &pair, avis);
    etat.tpm = state.securite.protege_par_tpm().await;
    Ok(etat)
}

/// Statut de chaque ami, dans l'ordre reçu ; un code invalide est sauté.
#[tauri::command]
async fn masque_etats(app: tauri::AppHandle, state: State<'_, Net>, codes: Vec<String>) -> Result<Vec<serde_json::Value>, String> {
    state.masques.actif()?;
    let mut sortie = Vec::with_capacity(codes.len());
    for code in codes {
        let Ok(pair) = lire_ami(&code) else { continue };
        let (etat, avis) = state.masques.etat_ui(pair).await;
        masque::signaler(&app, &pair, avis);
        sortie.push(serde_json::json!({ "code": code, "statut": etat.statut, "exiger": etat.exiger }));
    }
    Ok(sortie)
}

/// Dit d'avance si l'accord « système seul » sera demandé. N'autorise rien : la création refait tout.
#[tauri::command]
async fn masque_tirage(state: State<'_, Net>) -> Result<serde_json::Value, String> {
    state.masques.actif()?;
    let r = tokio::task::spawn_blocking(|| {
        // Octets aussitôt effacés (`Zeroizing`) ; la source du système n'est pas tirée.
        masque::tirage::tirer(masque::format::MOITIES[0], &mut masque::tirage::Rdseed, &mut |_| (), false).map(drop).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "test du générateur interrompu".to_string())?;
    Ok(match r {
        Ok(()) => serde_json::json!({ "rdseed": true, "raison": null }),
        Err(raison) => serde_json::json!({ "rdseed": false, "raison": raison }),
    })
}

#[tauri::command]
async fn masque_supports(state: State<'_, Net>) -> Result<Vec<masque::transfert::SupportAmovible>, String> {
    state.masques.actif()?;
    tokio::task::spawn_blocking(masque::transfert::supports_amovibles).await.map_err(|_| "recherche des clés USB interrompue".to_string())
}

/// Création de ma moitié sur une clé USB. Le code de transfert n'est rendu qu'ici, une fois ; la fenêtre
/// reste exclue des captures jusqu'à `masque_code_ferme`. Si Windows le refuse, rien n'est créé sans
/// `capture_acceptee` (`captures.rs`).
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn masque_creer(
    app: tauri::AppHandle,
    state: State<'_, Net>,
    reglages: State<'_, Reglages>,
    code: String,
    taille: u64,
    support: String,
    serie: u32,
    systeme_seul: bool,
    capture_acceptee: Option<bool>,
) -> Result<serde_json::Value, String> {
    state.masques.actif()?;
    let pair = ami_appaire(state.inner(), &code).await?;
    if !masque::format::MOITIES.contains(&taille) {
        return Err("taille de masque inconnue".into());
    }
    // Avant que le code existe, quel que soit le réglage.
    let w = app.get_webview_window("main").ok_or("fenêtre principale introuvable")?;
    captures::avant_un_secret(&w, capture_acceptee)?;
    let (issue, avis) = state
        .masques
        .creer_moitie(pair, taille, std::path::Path::new(&support), serie, systeme_seul, Box::new(masque::tirage::Rdseed))
        .await;
    masque::signaler(&app, &pair, avis);
    match issue {
        Ok(cree) => Ok(serde_json::json!({ "codeTransfert": cree.code.as_str(), "fichier": cree.fichier, "qualite": cree.qualite as u8 })),
        // Aucun code n'a été montré : la protection revient au réglage. Si elle ne le peut pas, on le dit.
        Err(erreur) => Err(match protection_selon_reglage(&app, reglages.inner()) {
            Ok(()) => erreur,
            Err(e) => format!("{erreur} {e}"),
        }),
    }
}

/// Appelée à chaque fermeture de la modale du masque, code affiché ou non, coffre ouvert ou non.
#[tauri::command]
fn masque_code_ferme(app: tauri::AppHandle, reglages: State<'_, Reglages>) -> Result<(), String> {
    protection_selon_reglage(&app, reglages.inner())
}

/// Le chemin d'un import de masque : déposé sur la fenêtre (ou choisi), ou inscrit par le crochet de
/// développement. Jamais un fichier reçu pendant la session : un masque ne passe jamais par le réseau.
fn chemin_d_import(chemin: &str, deposes: &DroppedPaths, dev: &DepotsDev) -> Result<std::path::PathBuf, String> {
    chemin_autorise(chemin, deposes, |p| dev.contient(p))
}

/// Import de la moitié de l'ami, depuis un fichier DÉPOSÉ sur la fenêtre : un fichier reçu pendant la
/// session est refusé, un masque ne passe jamais par le réseau.
#[tauri::command]
async fn masque_importer(
    app: tauri::AppHandle,
    state: State<'_, Net>,
    code: String,
    chemin: String,
    code_transfert: String,
    effacer_source: bool,
) -> Result<serde_json::Value, String> {
    let code_transfert = zeroize::Zeroizing::new(code_transfert);
    state.masques.actif()?;
    let pair = ami_appaire(state.inner(), &code).await?;
    // Avant de toucher au fichier : une faute de frappe se voit tout de suite.
    let canonique = masque::transfert::lire_code(&code_transfert)?;
    let a = app.clone();
    let chemin = tokio::task::spawn_blocking(move || {
        let (deposes, dev) = (a.state::<DroppedPaths>(), a.state::<DepotsDev>());
        chemin_d_import(&chemin, deposes.inner(), dev.inner())
    })
    .await
    .map_err(|_| "import interrompu".to_string())?
    .map_err(|_| "fichier non autorisé : dépose-le sur la fenêtre".to_string())?;
    if !chemin.extension().is_some_and(|e| e.eq_ignore_ascii_case("glmasque")) {
        return Err("fichier refusé : ce n'est pas un fichier de masque ghost link".into());
    }
    let (issue, avis) = state.masques.importer(pair, &chemin, canonique, effacer_source).await;
    masque::signaler(&app, &pair, avis);
    let importe = issue?;
    let (etat, avis) = state.masques.etat_ui(pair).await;
    masque::signaler(&app, &pair, avis);
    let effacement = match importe.effacement {
        masque::Effacement::Fait => "fait".to_string(),
        masque::Effacement::NonDemande => "non-demande".to_string(),
        masque::Effacement::Impossible(raison) => format!("impossible:{raison}"),
    };
    Ok(serde_json::json!({ "statut": etat.statut, "effacement": effacement, "avis": importe.avis }))
}

/// « Exiger » est un choix local : l'ami n'en sait rien.
#[tauri::command]
async fn masque_exiger(app: tauri::AppHandle, state: State<'_, Net>, code: String, actif: bool) -> Result<(), String> {
    state.masques.actif()?;
    let pair = lire_ami(&code)?;
    let (issue, avis) = state.masques.regler_exiger(pair, actif).await;
    masque::signaler(&app, &pair, avis);
    issue
}

/// `Ok` : phrases à montrer (échecs partiels, avis), vide si tout est effacé.
#[tauri::command]
async fn masque_supprimer(app: tauri::AppHandle, state: State<'_, Net>, code: String) -> Result<Vec<String>, String> {
    state.masques.actif()?;
    let pair = lire_ami(&code)?;
    let (issue, avis) = state.masques.supprimer(pair).await;
    masque::signaler(&app, &pair, avis);
    issue
}

/// Scénarios de bout en bout seulement : simule le dépôt d'un fichier, hors de tout registre que lisent
/// l'aperçu d'image ou les envois.
#[tauri::command]
fn masque_deposer_dev(depots: State<'_, DepotsDev>, chemin: String) -> Result<(), String> {
    deposer_dev(depots.inner(), masque::transfert::crochets_dev(cfg!(debug_assertions), profil::profil_jetable()), &chemin)
}

/// Réglages de sécurité persistés côté Rust (`reglages.rs`), appliqués avant la WebView.
struct Reglages(std::sync::Mutex<reglages::ReglagesSecurite>);

/// Les réglages enregistrés. L'anti-capture n'est dite active que si la fenêtre est vraiment cachée.
#[tauri::command]
fn reglages_securite(app: tauri::AppHandle, state: State<'_, Reglages>) -> reglages::ReglagesSecurite {
    let mut r = state.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    r.anti_capture = r.anti_capture && app.get_webview_window("main").is_some_and(|w| captures::cachee(&w));
    r
}

/// Couche 9 : exclure (ou non) la fenêtre des captures d'écran. Appliqué tout de suite, puis
/// enregistré ; une erreur d'enregistrement est remontée (le réglage reviendrait au démarrage). Refusé
/// par Windows, il n'est pas enregistré.
#[tauri::command]
fn regler_anti_capture(app: tauri::AppHandle, state: State<'_, Reglages>, actif: bool) -> Result<(), String> {
    let w = app.get_webview_window("main").ok_or("fenêtre principale introuvable")?;
    captures::regler(&w, actif)?;
    regler_et_enregistrer(&state, |r| r.anti_capture = actif)
}

/// Change un réglage de sécurité : en mémoire tout de suite, puis sur le disque (`reglages::changer`). Une
/// erreur d'enregistrement est remontée (le réglage reviendrait au démarrage suivant).
fn regler_et_enregistrer(state: &State<'_, Reglages>, changement: impl Fn(&mut reglages::ReglagesSecurite)) -> Result<(), String> {
    let mut r = state.0.lock().unwrap_or_else(|e| e.into_inner());
    reglages::changer(&reglages::chemin(), &mut r, changement).map_err(|e| format!("réglage appliqué mais non enregistré : {e}"))
}

/// Couche 6 : trafic de couverture du chat. S'applique aussi aux liens déjà ouverts (ils relisent
/// le réglage à chaque créneau).
#[tauri::command]
fn regler_couverture(state: State<'_, Reglages>, actif: bool) -> Result<(), String> {
    tunnel::cadence::regler_couverture(actif);
    regler_et_enregistrer(&state, |r| r.couverture = actif)
}

/// Couche 6 : sondes de présence automatiques. Rust ne fait que retenir le choix : c'est l'UI qui
/// sonde (`friends.ts`), et elle le relit par `reglages_securite`.
#[tauri::command]
fn regler_sondes_presence(state: State<'_, Reglages>, actif: bool) -> Result<(), String> {
    regler_et_enregistrer(&state, |r| r.sondes_presence = actif)
}

/// Couche 6 : mode « sans relais ». Seulement enregistré : les points d'accès sont construits au
/// démarrage, le choix vaut donc au prochain lancement (`sans_relais_actif` dit le mode en cours).
#[tauri::command]
fn regler_sans_relais(state: State<'_, Reglages>, actif: bool) -> Result<(), String> {
    regler_et_enregistrer(&state, |r| r.sans_relais = actif)
}

/// Couche 0 : vérifier (ou non) le PC à chaque démarrage ; c'est l'UI qui lance la vérification.
/// Répondre à la proposition du premier lancement passe aussi par ici : elle ne revient plus.
#[tauri::command]
fn regler_verification_machine(state: State<'_, Reglages>, actif: bool) -> Result<(), String> {
    regler_et_enregistrer(&state, |r| r.verification_machine = Some(actif))
}

/// Couche 0 : relève l'état du PC en lecture seule (`machine.rs`) et l'évalue. L'état du coffre et
/// de la puce viennent de ce que l'application sait déjà ; la puce n'est interrogée que si le coffre
/// ouvert ne dit pas déjà qu'il s'en sert. La protection du coffre ouvert (scellé par la puce ou non,
/// et pourquoi) est passée telle quelle au constat « coffre ».
#[tauri::command]
async fn verifier_machine(state: State<'_, Net>) -> Result<Vec<machine::Constat>, String> {
    let coffre = state.securite.etat().await;
    let protection = state.securite.protection().await;
    let par_le_coffre = (protection.as_deref() == Some("tpm")).then_some(true);
    tauri::async_runtime::spawn_blocking(move || {
        let puce = par_le_coffre.or_else(puce_utilisable);
        let releve = machine::relever(&profil::donnees_locales().join("ghost-link"));
        machine::evaluer(&releve, &coffre, protection.as_deref(), puce)
    })
    .await
    .map_err(|e| format!("vérification du PC interrompue : {e}"))
}

/// Une puce TPM 2.0 est-elle utilisable par le coffre ? Même test que le coffre avant de sceller
/// (`tpm::disponible` : lecture publique de la clé racine, sans autorisation, donc sans compter
/// d'échec dans l'anti-martelage de la puce). Même exception que le coffre pour les tests de bout
/// en bout « sans puce ». `None` : puce occupée, ou réponse illisible.
fn puce_utilisable() -> Option<bool> {
    if profil::profil_jetable() && std::env::var_os("GHOSTLINK_SANS_TPM").is_some_and(|v| v == "1") {
        return Some(false);
    }
    match crypto::tpm::disponible() {
        Ok(()) => Some(true),
        Err(crypto::tpm::ErreurTpm::Occupee(..) | crypto::tpm::ErreurTpm::Reponse(_)) => None,
        Err(_) => Some(false),
    }
}

/// Vrai si ce lancement tourne sans relais.
#[tauri::command]
fn sans_relais_actif() -> bool {
    net::sans_relais()
}

/// Couche 6 : un message d'un groupe vient d'arriver ; la couverture démarre ou se prolonge sur les
/// liens vers TOUS ses membres en ligne (`net::couvrir_le_groupe`). Seule l'UI connaît les membres.
#[tauri::command]
fn couvrir_groupe(state: State<'_, Net>, members: Vec<String>) {
    net::couvrir_le_groupe(&state.mesh, &members);
}

/// Couche 7 : purge du profil de la WebView (`webview.rs`), et préférences que l'UI doit reprendre.
#[tauri::command]
fn webview_purge() -> Result<webview::Purge, String> {
    webview::etat_purge(&webview::dossier_donnees()).map_err(|e| e.to_string())
}

#[tauri::command]
fn webview_purger_au_lancement(preferences: String) -> Result<(), String> {
    webview::demander_purge(&webview::dossier_donnees(), &preferences).map_err(|e| e.to_string())
}

#[tauri::command]
fn webview_preferences_reprises() -> Result<(), String> {
    webview::preferences_reprises(&webview::dossier_donnees()).map_err(|e| e.to_string())
}

/// L'UI n'a pas pu écrire les derniers changements et pose la question à l'utilisateur.
#[tauri::command]
fn fermeture_retenir(etat: State<'_, fermeture::Fermeture>) {
    etat.retenir();
}

/// Les derniers changements sont écrits, ou l'utilisateur accepte de les perdre.
#[tauri::command]
fn fermeture_confirmer(fenetre: tauri::WebviewWindow) -> Result<(), String> {
    fenetre.destroy().map_err(|e| e.to_string())
}

/// Clic sur la croix : l'UI écrit d'abord ses derniers changements dans le coffre.
fn fermer_fenetre(fenetre: &tauri::Window, api: &tauri::CloseRequestApi) {
    let Some(etat) = fenetre.try_state::<fermeture::Fermeture>() else { return };
    let Some(demande) = etat.demander() else { return };
    if fenetre.emit("ghost-fermeture", ()).is_err() {
        return;
    }
    api.prevent_close();
    let fenetre = fenetre.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(fermeture::DELAI).await;
        if fenetre.state::<fermeture::Fermeture>().sans_reponse(demande) {
            let _ = fenetre.destroy();
        }
    });
}

/// La page se recharge (coffre ouvert, F5) : elle oublie la session et l'appel, qui continueraient
/// micro ouvert sans plus aucun bouton pour les arrêter.
fn couper_session(app: &tauri::AppHandle) {
    let Some(net) = app.try_state::<Net>() else { return }; // premier chargement, rien n'est ouvert
    app.state::<audio::Voice>().stop();
    app.state::<audio::Call>().stop();
    app.state::<audio::GroupCall>().stop();
    app.state::<audio::ScreenAudio>().stop();
    app.state::<video::VideoShare>().stop();
    let (app, slot) = (app.clone(), net.slot.clone());
    tauri::async_runtime::spawn(async move { net::disconnect(&app, &slot).await });
}

/// Avis à montrer au démarrage (identité recréée ou temporaire, dossier de réception écarté…).
/// L'UI les lit une fois chargée : décidés avant elle, un événement serait perdu.
#[tauri::command]
fn startup_notices(state: State<'_, Net>, page: State<'_, PagePrete>) -> Vec<String> {
    page.0.notify_one();
    state.securite.page_neuve();
    state.startup_notices.clone()
}

/// Prévenue à chaque page chargée, une fois qu'elle écoute « ghost-avis-memoire » (`startup_notices`).
#[derive(Default)]
struct PagePrete(tokio::sync::Notify);

/// Couche 7 : des clés vivent hors des pages verrouillées (`crypto::memoire`), que ce soit arrivé avant ou
/// après l'ouverture de la page. Dit une fois à chacune : rechargée, son Journal est vide.
async fn dire_le_refus_de_verrou(refus: impl std::future::Future<Output = &'static str>, page: &tokio::sync::Notify, dire: impl Fn(&str)) {
    let refus = refus.await;
    loop {
        page.notified().await;
        dire(refus);
    }
}

#[tauri::command]
async fn set_friends(state: State<'_, Net>, codes: Vec<String>) -> Result<(), String> {
    let enregistre = net::regler_acces(&state.settings, &state.securite, &net::chemin_acces(), None, Some(codes)).await;
    // Retirer un ami doit aussi couper sa connexion de groupe déjà ouverte (même si
    // l'enregistrement a échoué : la liste en mémoire, elle, a changé).
    net::couper_maillage_non_amis(state.inner());
    enregistre
}

#[tauri::command]
fn set_streams(n: u64) {
    net::set_streams(n);
}

#[tauri::command]
async fn voice_test_start(
    voice: State<'_, audio::Voice>,
    cfg: State<'_, audio::AudioCfg>,
) -> Result<(), String> {
    let v = voice.inner().clone();
    let c = cfg.inner().clone();
    tokio::task::spawn_blocking(move || v.start(c))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn voice_test_stop(voice: State<'_, audio::Voice>) {
    voice.stop();
}

/// Prévient le pair d'un appel déjà lancé, micro ouvert. Un échec arrête l'appel : l'interface, qui
/// reçoit une erreur, le croit absent et n'offre pas de raccrocher.
async fn annoncer_l_appel(call: &audio::Call, annonce: impl std::future::Future<Output = anyhow::Result<()>>) -> Result<(), String> {
    annonce.await.map_err(|e| {
        call.stop();
        e.to_string()
    })
}

#[tauri::command]
async fn call_start(
    app: tauri::AppHandle,
    net: State<'_, Net>,
    call: State<'_, audio::Call>,
    cfg: State<'_, audio::AudioCfg>,
    signal: bool,
) -> Result<(), String> {
    let conn = net::current(&net.slot)
        .await
        .ok_or_else(|| "pas connecté à un pair".to_string())?;
    let c = call.inner().clone();
    let acfg = cfg.inner().clone();
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || c.start(app, conn, rt, acfg))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    if signal {
        let slot = net.slot.clone();
        annoncer_l_appel(&call, net::send_call_start(&slot)).await?;
    }
    Ok(())
}

#[tauri::command]
async fn call_stop(
    net: State<'_, Net>,
    call: State<'_, audio::Call>,
    signal: bool,
) -> Result<(), String> {
    call.stop();
    if signal {
        let slot = net.slot.clone();
        let _ = net::send_call_stop(&slot).await;
    }
    Ok(())
}

#[tauri::command]
fn call_set_mute(call: State<'_, audio::Call>, on: bool) {
    call.set_mute(on);
}

/// Lance (`announce`) ou rejoint l'appel de groupe. Rend un avis si l'appel est lancé mais que son
/// annonce n'est arrivée chez personne. Un avis et non une erreur : le micro est déjà ouvert, et
/// l'interface, croyant l'appel absent, n'offrirait plus de raccrocher.
#[tauri::command]
async fn group_call_start(
    app: tauri::AppHandle,
    net: State<'_, Net>,
    call: State<'_, audio::GroupCall>,
    cfg: State<'_, audio::AudioCfg>,
    members: Vec<String>,
    gid: String,
    announce: bool,
) -> Result<Option<String>, String> {
    // Les exclusions valent pour l'appel en cours : le suivant repart d'une liste vide.
    net.video_rx.exclus.vider();
    let conns = net::group_conns(net.inner(), &members);
    if conns.is_empty() {
        return Err(net::personne_reliee(&net.settings, &net.securite, &members).await);
    }
    let c = call.inner().clone();
    let acfg = cfg.inner().clone();
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || c.start(app, conns, rt, acfg))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    if announce {
        return Ok(net::send_gcall(net.inner(), members, &gid).await.err().map(|e| e.to_string()));
    }
    Ok(None)
}

#[tauri::command]
fn group_call_stop(
    call: State<'_, audio::GroupCall>,
    sa: State<'_, audio::ScreenAudio>,
    vs: State<'_, video::VideoShare>,
) {
    call.stop();
    // Filet : le partage d'écran ne vit que DANS l'appel — si un chemin d'arrêt côté
    // front a raté screen_audio_stop / video_share_stop (course UI), ni la capture du
    // son système ni celle de l'écran ne doivent survivre au raccrochage. Idempotent.
    sa.stop();
    vs.stop();
}

#[tauri::command]
fn group_call_mute(call: State<'_, audio::GroupCall>, on: bool) {
    call.set_mute(on);
}

/// Rattache à l'appel de groupe EN COURS (voix + son du partage d'écran) les membres
/// arrivés ou reconnectés depuis son démarrage — appelé par l'UI sur `ghost-mesh-up`.
/// Renvoie le nombre de pairs (re)rattachés. Sans appel en cours : ne fait rien.
#[tauri::command]
fn group_call_sync(
    net: State<'_, Net>,
    call: State<'_, audio::GroupCall>,
    sa: State<'_, audio::ScreenAudio>,
    members: Vec<String>,
) -> usize {
    // Un pair exclu de l'appel n'y est pas rattaché, même s'il est encore dans `members`.
    let conns = net.video_rx.exclus.filtrer(net::group_conns(net.inner(), &members));
    sa.sync_targets(conns.iter().map(|(_, c)| c.clone()).collect());
    call.sync_peers(conns)
}

/// Retire `peer` de l'appel de groupe EN COURS (`excluded = true`) ou l'y réadmet (`false`).
/// Retiré : plus de voix ni de son d'écran vers lui, son flux du partage natif en cours se ferme,
/// et plus rien de lui n'est entendu ni affiché (voix, son d'écran, vidéo native). Les autres
/// membres et sa connexion du maillage ne sont pas touchés (il peut être dans un autre groupe).
/// Réadmis : c'est le `group_call_sync` suivant qui le rattache ; un partage natif déjà lancé ne
/// le reprend pas (destinataires figés au départ). Les exclusions s'oublient à `group_call_start`.
#[tauri::command]
fn group_call_exclude(
    net: State<'_, Net>,
    call: State<'_, audio::GroupCall>,
    sa: State<'_, audio::ScreenAudio>,
    peer: String,
    excluded: bool,
) -> Result<(), String> {
    let pair = net::code_du_pair(&peer)?;
    // La liste d'abord : la réception vidéo et le partage natif la lisent eux-mêmes.
    net.video_rx.exclus.regler(pair, excluded);
    if excluded {
        call.retirer(pair);
        sa.retirer(pair);
    }
    Ok(())
}

#[tauri::command]
fn group_call_volume(call: State<'_, audio::GroupCall>, peer: String, vol: f64) {
    call.set_gain(&peer, vol as f32);
}

// Beacon de présence vocale de groupe (~1 Hz, piloté par la TS) : diffuse à tous les
// membres du groupe (reliés, même hors appel) que je suis (ou ne suis plus) dans le
// vocal, pour afficher une pastille "en appel" sans que chacun rejoigne l'appel.
#[tauri::command]
async fn voice_presence(state: State<'_, Net>, members: Vec<String>, gid: String, in_call: bool) -> Result<(), String> {
    net::send_voice_presence(state.inner(), members, &gid, in_call).await.map_err(|e| e.to_string())
}

// Son système du partage d'écran (repli natif quand WebView2 ne fournit pas de piste
// audio — partage d'une fenêtre) : loopback WASAPI → Opus → datagrammes du maillage.
#[tauri::command]
async fn screen_audio_start(
    net: State<'_, Net>,
    sa: State<'_, audio::ScreenAudio>,
    members: Vec<String>,
    pid: Option<u32>,
) -> Result<(), String> {
    let conns: Vec<_> = net
        .video_rx
        .exclus
        .filtrer(net::group_conns(net.inner(), &members))
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    if conns.is_empty() {
        return Err(net::personne_reliee(&net.settings, &net.securite, &members).await);
    }
    let s = sa.inner().clone();
    tokio::task::spawn_blocking(move || s.start(conns, pid))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn screen_audio_stop(sa: State<'_, audio::ScreenAudio>) {
    sa.stop();
}

// Volume LOCAL du son d'écran d'un pair (le « stream qu'on regarde ») : 0.0..=2.0.
#[tauri::command]
fn screen_audio_gain(call: State<'_, audio::GroupCall>, peer: String, vol: f64) {
    call.set_screen_gain(&peer, vol as f32);
}

#[tauri::command]
async fn send_signal(state: State<'_, Net>, peer: String, data: String) -> Result<(), String> {
    net::send_signal(state.inner(), &peer, &data).await.map_err(|e| e.to_string())
}

// Partage d'écran NATIF (video.rs) : capture WGC + H.264 matériel + flux QUIC du
// maillage — aucun WebRTC/STUN, rien de plus exposé que par ce lien. Renvoie { w, h, fps }
// pour que l'UI l'annonce aux membres via la signalisation existante.
// Arguments nombreux mais imposés par le contrat UI (Tauri mappe chaque champ JSON sur un
// paramètre) : les regrouper dans une struct changerait la forme de l'appel côté TypeScript.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn video_share_start(
    net: State<'_, Net>,
    vs: State<'_, video::VideoShare>,
    app: tauri::AppHandle,
    members: Vec<String>,
    monitor: Option<String>,
    window: Option<String>,
    max_fps: Option<u32>,
    max_w: Option<u32>,
    max_h: Option<u32>,
) -> Result<serde_json::Value, String> {
    let conns = net.video_rx.exclus.filtrer(net::group_conns(net.inner(), &members));
    if conns.is_empty() {
        return Err(net::personne_reliee(&net.settings, &net.securite, &members).await);
    }
    // Fenêtre choisie (HWND décimal) → capture de fenêtre ; sinon moniteur (szDevice).
    let target = match window.as_deref() {
        Some(w) if !w.is_empty() => {
            let hwnd = w.parse::<isize>().map_err(|_| "fenêtre invalide".to_string())?;
            video::ShareTarget::Window(hwnd)
        }
        _ => video::ShareTarget::Monitor(monitor),
    };
    let v = vs.inner().clone();
    let exclus = net.video_rx.exclus.clone();
    let rt = tokio::runtime::Handle::current();
    // 0 (ou absent) = illimité → résolution native. Le clamp côté video.rs ne
    // sur-échantillonne jamais : une cible plus grande que l'écran reste au natif.
    let quality = video::Quality {
        fps: max_fps.filter(|f| *f > 0).unwrap_or(60),
        max_w: max_w.unwrap_or(0),
        max_h: max_h.unwrap_or(0),
    };
    let info = tokio::task::spawn_blocking(move || v.start(app, conns, rt, target, quality, exclus))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "w": info.w,
        "h": info.h,
        "fps": info.fps,
        "monitor": info.monitor,
        "monitorFound": info.monitor_found,
    }))
}

#[tauri::command]
fn video_share_stop(vs: State<'_, video::VideoShare>) {
    vs.stop();
}

/// Moniteurs disponibles pour le partage natif (picker au clic sur 🖥️).
#[tauri::command]
fn video_list_monitors() -> Vec<serde_json::Value> {
    video::list_monitors()
}

/// Fenêtres partageables (picker) : { id (HWND), name, pid }.
#[tauri::command]
fn video_list_windows() -> Vec<serde_json::Value> {
    video::list_windows()
}

/// La WebView s'abonne au flux vidéo natif entrant (un canal binaire par page).
#[tauri::command]
fn video_receive_attach(
    net: State<'_, Net>,
    vs: State<'_, video::VideoShare>,
    sa: State<'_, audio::ScreenAudio>,
    channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
) {
    // Une (ré)attache = page (re)chargée : un partage émetteur encore actif serait
    // invisible et incontrôlable depuis la nouvelle page — on le coupe, ET son
    // demi-frère audio (loopback système) avec : le laisser diffuser TOUT le son du
    // PC sans indication serait une fuite de confidentialité. Sans effet au premier
    // chargement (les deux stop() sont idempotents).
    vs.stop();
    sa.stop();
    net::video_attach(net.inner(), channel);
}

#[tauri::command]
async fn send_gfile(state: State<'_, Net>, deposes: State<'_, DroppedPaths>, members: Vec<String>, path: String) -> Result<usize, String> {
    let settings = state.settings.clone();
    let cible = fichier_a_envoyer(&path, deposes.inner(), |p| settings.was_received(p))?;
    net::send_gfile(state.inner(), members, en_texte(&cible)?).await.map_err(|e| e.to_string())
}

/// Sélecteur de fichier NATIF (`selecteur.rs`), modal sur la fenêtre principale. Le chemin choisi
/// entre dans le registre des fichiers désignés (`DroppedPaths`), puis il est rendu à l'UI qui
/// l'affiche. `None` : l'utilisateur a annulé (ce n'est pas une erreur).
#[tauri::command]
async fn choisir_fichier(app: tauri::AppHandle, deposes: State<'_, DroppedPaths>) -> Result<Option<String>, String> {
    let Some(choisi) = selecteur::choisir(proprietaire_des_boites(&app)).await? else {
        return Ok(None);
    };
    let texte = choisi
        .to_str()
        .ok_or("nom de fichier illisible (caractères non Unicode) : renomme-le, ou glisse-le sur la fenêtre")?
        .to_string();
    let p = choisi.clone();
    let canon = tokio::task::spawn_blocking(move || p.canonicalize())
        .await
        .map_err(|e| format!("fichier choisi illisible : {e}"))?
        .map_err(|e| format!("fichier choisi illisible : {e}"))?;
    deposes.noter(choisi, canon);
    Ok(Some(texte))
}

/// Chemins affichés dans `#filePath` et `#groupFilePath` : tant qu'ils y sont, le registre ne les
/// purge pas. N'autorise rien de neuf (seuls les chemins déjà déposés ou choisis comptent).
#[tauri::command]
fn fichiers_affiches(deposes: State<'_, DroppedPaths>, paths: Vec<String>) {
    deposes.epingler(&paths);
}

#[tauri::command]
fn list_audio_devices() -> (Vec<String>, Vec<String>) {
    audio::list_devices()
}

#[tauri::command]
fn set_audio_input(cfg: State<'_, audio::AudioCfg>, name: Option<String>) {
    cfg.set_input(name);
}

#[tauri::command]
fn set_audio_output(cfg: State<'_, audio::AudioCfg>, name: Option<String>) {
    cfg.set_output(name);
}

/// Faux : la demande n'attendait plus (délai écoulé, composeur parti), la réponse n'a servi à rien.
#[tauri::command]
fn respond_incoming(net: State<'_, Net>, id: u64, accept: bool) -> bool {
    net::respond_incoming(&net.incoming, id, accept)
}

#[tauri::command]
fn respond_file(net: State<'_, Net>, id: u64, accept: bool) {
    net::respond_file(&net.settings, id, accept);
}

#[tauri::command]
fn respond_gfile(net: State<'_, Net>, id: u64, accept: bool) {
    net::respond_gfile(&net.settings, id, accept);
}

#[tauri::command]
fn fingerprint(code: String) -> String {
    net::fingerprint(&code)
}

#[tauri::command]
fn app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

/// Nom de fichier annoncé dans le « trusted comment » de la signature minisign.
///
/// Ce commentaire est couvert par la signature GLOBALE (minisign signe
/// `signature || trusted_comment`) : il est AUTHENTIFIÉ, donc infalsifiable sans la clé
/// privée. Format produit par tauri :
///   `trusted comment: timestamp:1784937538\tfile:ghost-link_0.36.1_x64-setup.exe`
///
/// ⚠️ On lit ce commentaire avec `minisign_verify::Signature::decode`, c'est-à-dire EXACTEMENT
/// comme le vérificateur du plugin. Jusqu'en v0.38.2 on prenait « la première ligne qui
/// commence par `trusted comment:` » : or la ligne 1 d'une signature minisign (le « untrusted
/// comment ») est acceptée telle quelle par le vérificateur et n'est PAS couverte par la
/// signature. Quiconque pouvait publier un `latest.json` y plaçait un faux nom
/// (`…_99.0.0_…`) sur la vraie signature d'un ancien installeur : le contrôle anti-rejeu
/// passait, et la signature restait valide (reproduit en sandbox, voir AUDIT 2026-11).
fn signed_file_name(signature_b64: &str) -> Option<String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .ok()?;
    let txt = String::from_utf8(raw).ok()?;
    // Illisible pour le vérificateur => le plugin refusera aussi l'installation : rien à lier.
    let sig = minisign_verify::Signature::decode(&txt).ok()?;
    sig.trusted_comment()
        .split('\t')
        .find_map(|f| f.trim().strip_prefix("file:"))
        .map(|s| s.trim().to_string())
}

/// Le nom de fichier signé porte-t-il EXACTEMENT cette version ? Tauri nomme l'installeur
/// `<produit>_<version>_<arch>-setup.exe` : on exige `_<version>_`. Une simple sous-chaîne
/// aurait accepté « 0.37.1 » dans « ghost-link_0.37.10_x64-setup.exe ».
fn nom_signe_correspond(fichier: &str, version: &str) -> bool {
    fichier.contains(&format!("_{version}_"))
}

/// Cherche une mise à jour. Renvoie la version disponible (ou null), et la garde en attente.
///
/// SÉCURITÉ — liaison version ↔ binaire. La signature minisign prouve seulement que ces
/// octets ont été signés UN JOUR par nous ; elle ne dit RIEN du numéro de version annoncé,
/// qui est un champ libre de `latest.json`. Quiconque obtient un droit d'écriture sur les
/// releases GitHub (compte compromis, jeton `gh` volé) — SANS posséder la clé de signature
/// — pouvait donc republier un ancien installeur légitimement signé sous un numéro élevé,
/// et faire redescendre tout le parc sur une version vulnérable, en `installMode: passive`,
/// c'est-à-dire sans interaction. Le nom de fichier du « trusted comment », lui, est
/// authentifié : on exige qu'il corresponde à la version annoncée.
///
/// FAIL-OPEN DÉLIBÉRÉ si le commentaire est illisible : un futur changement de format
/// minisign ne doit pas figer les mises à jour de tout le parc (le correctif passerait
/// lui-même par une mise à jour...). Ce n'est pas une brèche : la vraie vérification de
/// signature du plugin s'exécute de toute façon au téléchargement et rejette les octets.
#[tauri::command]
async fn check_update(
    app: tauri::AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<Option<String>, String> {
    let update = app
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| e.to_string())?;
    if let Some(u) = update.as_ref() {
        if let Some(fichier) = signed_file_name(&u.signature) {
            if !nom_signe_correspond(&fichier, &u.version) {
                return Err(format!(
                    "mise à jour refusée : le binaire signé est « {fichier} », qui ne correspond pas \
                     à la version annoncée {}. Signale-le — cela ressemble à un rejeu d'un ancien \
                     installeur sous un faux numéro de version.",
                    u.version
                ));
            }
        }
    }
    let version = update.as_ref().map(|u| u.version.clone());
    *pending.0.lock().unwrap_or_else(|e| e.into_inner()) = update;
    Ok(version)
}

/// Télécharge et installe la mise à jour en attente, puis redémarre l'app.
#[tauri::command]
async fn install_update(
    app: tauri::AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<(), String> {
    let update = pending.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    let update = update.ok_or_else(|| "aucune mise à jour en attente".to_string())?;
    let app2 = app.clone();
    if let Err(e) = update
        .download_and_install(
            move |chunk, total| {
                let _ = app2.emit(
                    "update-progress",
                    serde_json::json!({ "chunk": chunk, "total": total }),
                );
            },
            || {},
        )
        .await
    {
        // Échec (ex. coupure réseau) : remettre la mise à jour en attente pour qu'un
        // second clic « installer » la retrouve, au lieu d'un « aucune mise à jour ».
        *pending.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(update);
        return Err(e.to_string());
    }
    app.restart();
    #[allow(unreachable_code)]
    Ok(())
}

#[tauri::command]
async fn disconnect(app: tauri::AppHandle, state: State<'_, Net>) -> Result<(), String> {
    let slot = state.slot.clone();
    net::disconnect(&app, &slot).await;
    Ok(())
}

#[tauri::command]
fn cancel_send(state: State<'_, Net>) {
    state.send_cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn cancel_recv(state: State<'_, Net>) {
    state.recv_cancel.store(true, Ordering::SeqCst);
}

fn main() {
    // Couche 7 : avant tout secret, et aussi dans le sous-processus PDF ci-dessous (il lit les
    // fichiers de l'utilisateur). Un échec devient un avis de démarrage (`plantage::avis`).
    let _ = plantage::exclure_le_tas_des_rapports();
    // #12 : mode interne « nettoyer un PDF dans un SOUS-PROCESSUS ISOLÉ ». Un PDF hostile
    // (deflate-bomb) qui provoque un OOM n'abort QUE ce sous-processus — l'app parente
    // survit et traite le fichier comme Skipped. DOIT rester la toute première chose de
    // main() (avant l'init Tauri). Voir meta::clean_pdf_file / clean_pdf_worker.
    {
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 4 && args[1] == "--gl-clean-pdf" {
            std::process::exit(meta::clean_pdf_worker(&args[2], &args[3]));
        }
    }
    // Couche 7 : avant Tauri, qui cherche WebView2 dès sa construction.
    webview::ecarter_l_environnement();
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        // Mémoriser les chemins réellement déposés par l'utilisateur. Observateur PUR :
        // Tauri émet `tauri://drag-drop` vers la WebView depuis son propre gestionnaire
        // (manager/window.rs:248), indépendamment de ce hook — le glisser-déposer de l'UI
        // n'est donc pas affecté.
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                if let Some(d) = window.try_state::<DroppedPaths>() {
                    d.remember(paths);
                }
            }
            tauri::WindowEvent::CloseRequested { api, .. } => fermer_fenetre(window, api),
            _ => {}
        })
        .on_page_load(|webview, chargement| {
            if chargement.event() == tauri::webview::PageLoadEvent::Started {
                couper_session(webview.app_handle());
            }
        })
        .setup(|app| {
            let avis_webview = webview::creer_fenetre(app)?;
            // Réglages de sécurité lus AVANT le réseau (couche 6) : le mode « sans relais » décide de
            // la construction des points d'accès, et la couverture doit valoir dès le premier lien.
            let (reglages, avis_reglages) = reglages::au_demarrage(&reglages::chemin());
            tunnel::cadence::regler_couverture(reglages.couverture);
            net::regler_sans_relais(reglages.sans_relais);
            let handle = app.handle().clone();
            let mut net = tauri::async_runtime::block_on(net::start(handle))
                .expect("démarrage du réseau iroh impossible");
            net.startup_notices.extend(avis_webview);
            net.startup_notices.extend(avis_reglages);
            // Couche 9 : la fenêtre naît exclue des captures (`contentProtected` dans
            // tauri.conf.json) ; on ne retire la protection que sur un choix explicite enregistré.
            // Windows peut refuser l'un ou l'autre : c'est relu, et dit.
            if let Some(w) = app.get_webview_window("main") {
                net.startup_notices.extend(captures::regler(&w, reglages.anti_capture).err());
            }
            #[cfg(debug_assertions)]
            net.startup_notices.extend(dossier_reception_de_dev(&net.settings));
            app.manage(net);
            app.manage(fermeture::Fermeture::default());
            app.manage(PagePrete::default());
            let poignee = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let page = poignee.state::<PagePrete>();
                let dire = |avis: &str| drop(poignee.emit("ghost-avis-memoire", avis));
                dire_le_refus_de_verrou(crypto::memoire::premier_refus(), &page.0, dire).await;
            });
            app.manage(PendingUpdate(std::sync::Mutex::new(None)));
            let registre = DroppedPaths::default();
            #[cfg(debug_assertions)]
            registre.remember(&fichiers_de_dev());
            app.manage(registre);
            app.manage(DepotsDev::default());
            app.manage(audio::Voice::default());
            app.manage(audio::Call::default());
            app.manage(audio::GroupCall::default());
            app.manage(audio::ScreenAudio::default());
            app.manage(audio::AudioCfg::default());
            app.manage(video::VideoShare::default());
            app.manage(Reglages(std::sync::Mutex::new(reglages)));
            // Purge des copies nettoyées (métadonnées) laissées par la session
            // précédente — sinon elles ne partiraient qu'au prochain envoi.
            std::thread::spawn(meta::gc_temp);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            perm_code, eph_code, rotate_eph_code, session_is_ephemeral, probe, connect, send_file, send_chat, send_freq, send_faccept, open_group, send_gchat, send_ginvite, send_gmembers, send_kick, send_img, send_gimg, read_image_bytes, reencoder_image, choisir_fichier, fichiers_affiches,
            group_call_start, group_call_stop, group_call_mute, group_call_sync, group_call_exclude, group_call_volume, voice_presence, screen_audio_start, screen_audio_stop, screen_audio_gain, send_signal, send_gfile,
            video_share_start, video_share_stop, video_receive_attach, video_list_monitors, video_list_windows,
            fingerprint, app_version, check_update, install_update, choisir_dossier_reception, reinitialiser_dossier_reception,
            get_download_dir, set_only_friends, get_only_friends, startup_notices, reglages_securite, regler_anti_capture, regler_couverture, regler_sondes_presence, regler_sans_relais, sans_relais_actif, verifier_machine, regler_verification_machine, couvrir_groupe, set_friends, voice_test_start, voice_test_stop,
            call_start, call_stop, call_set_mute, list_audio_devices, set_audio_input,
            set_audio_output, respond_incoming, respond_file, respond_gfile, disconnect, cancel_send, cancel_recv, set_streams,
            coffre_etat, coffre_creer, coffre_ouvrir, coffre_mettre_de_cote, coffre_protection, webview_purge, webview_purger_au_lancement, webview_preferences_reprises, fermeture_retenir, fermeture_confirmer, carnet_lire, carnet_ecrire, secours_creer, secours_fermer, secours_restaurer, mon_empreinte, amis_securite, appairage_afficher,
            appairage_saisir, accepter_nouvelle_cle, ignorer_nouvelle_cle, get_appaires_seulement, set_appaires_seulement,
            masque_etat, masque_etats, masque_tirage, masque_supports, masque_creer, masque_code_ferme, masque_importer, masque_exiger, masque_supprimer, masque_deposer_dev
        ])
        .build(tauri::generate_context!())
        .expect("erreur au lancement de ghost link")
        .run(|app_handle, event| {
            // À la fermeture de l'app, prévenir le pair : fermeture propre de la connexion
            // pour qu'il passe en « déconnecté » immédiatement (au lieu d'attendre un timeout).
            if let tauri::RunEvent::ExitRequested { .. } = event {
                if let Some(net) = app_handle.try_state::<Net>() {
                    let slot = net.slot.clone();
                    // Cloner (hors du lock) les connexions du mesh de groupe pour les
                    // fermer aussi : sinon les pairs de groupe voient l'utilisateur
                    // « en ligne » / « en appel » jusqu'au timeout QUIC/CALL_PING.
                    let group_conns: Vec<_> = net
                        .mesh
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .values()
                        .map(|e| e.conn.clone())
                        .collect();
                    tauri::async_runtime::block_on(async move {
                        if let Some(c) = net::current(&slot).await {
                            c.close(0u32.into(), b"bye");
                        }
                        for c in &group_conns {
                            c.close(0u32.into(), b"bye");
                        }
                        // laisser le temps aux trames de fermeture de partir avant l'arrêt
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    });
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{chemin_autorise, classer_unc, dossier_interdit, est_sous, fichier_a_envoyer, signed_file_name, CibleUnc, DroppedPaths, MAX_DROPPED};
    /// Registre des fichiers reçus : ici, aucun.
    fn rien_recu(_: &std::path::Path) -> bool {
        false
    }

    // ---- Autorisation de lecture pour l'affichage d'images ----
    // Le cas NOMINAL compte autant que le refus : côté UI un échec de lecture ne produit
    // qu'une ligne de Journal, donc une régression ici serait quasi invisible.

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(nom);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn fichier(d: &std::path::Path, nom: &str) -> std::path::PathBuf {
        let f = d.join(nom);
        std::fs::write(&f, b"x").unwrap();
        f
    }

    #[test]
    fn autorise_un_fichier_recu_pendant_la_session() {
        // Le registre est alimenté par net.rs à la réception (intégrité vérifiée).
        let d = dossier("gl-auth-recv");
        let f = fichier(&d, "photo reçue.jpg");
        let settings = crate::net::Settings::default();
        settings.note_received(&f);
        let vide = DroppedPaths::default();
        let r = chemin_autorise(&f.to_string_lossy(), &vide, |p| settings.was_received(p));
        assert!(r.is_ok(), "un fichier REÇU doit passer, or : {r:?}");
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn refuse_un_fichier_du_dossier_de_reception_jamais_recu() {
        // M9 (audit 2026-09-22) : « sous le dossier de réception » ne suffit plus. Ce dossier
        // est un RÉGLAGE : un script dans la vue le pointait sur C:\ puis lisait n'importe quoi.
        let d = dossier("gl-auth-recv-jamais");
        let f = fichier(&d, "document.pdf");
        let vide = DroppedPaths::default();
        assert!(chemin_autorise(&f.to_string_lossy(), &vide, rien_recu).is_err());
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn autorise_un_fichier_depose_hors_du_dossier() {
        // C'est TOUTE la raison d'être du registre : afficher inline une image glissée
        // depuis n'importe où, sans rouvrir une lecture arbitraire.
        let ailleurs = dossier("gl-auth-ailleurs");
        let f = fichier(&ailleurs, "glissee.gif");
        let deposes = DroppedPaths::default();
        deposes.remember(std::slice::from_ref(&f));
        let r = chemin_autorise(&f.to_string_lossy(), &deposes, rien_recu);
        assert!(r.is_ok(), "un fichier DÉPOSÉ doit passer, or : {r:?}");
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn refuse_un_fichier_ni_depose_ni_recu() {
        let recv = dossier("gl-auth-recv3");
        let ailleurs = dossier("gl-auth-ailleurs3");
        let secret = fichier(&ailleurs, "identity.key");
        let vide = DroppedPaths::default();
        assert!(
            chemin_autorise(&secret.to_string_lossy(), &vide, rien_recu).is_err(),
            "un chemin ni déposé ni reçu ne doit JAMAIS être lisible"
        );
        // La traversée explicite reste refusée elle aussi.
        let traverse = format!("{}\\..\\gl-auth-ailleurs3\\identity.key", recv.to_string_lossy());
        assert!(chemin_autorise(&traverse, &vide, rien_recu).is_err());
        let _ = std::fs::remove_file(&secret);
    }

    #[test]
    fn le_dossier_demarrage_est_refuse_comme_dossier_de_reception() {
        // Le PoC du finding #29 (25/07) : « absolu + existant » ne l'arrêtait pas.
        if let Some(d) = crate::profil::roaming_reel() {
            let demarrage = d.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if demarrage.is_dir() {
                assert!(dossier_interdit(&demarrage));
            }
            // L'identité de l'app non plus ne doit pas pouvoir recevoir de fichiers.
            let _ = std::fs::create_dir_all(d.join("ghost-link"));
            assert!(dossier_interdit(&d.join("ghost-link")));
        }
        // Ni le dossier Démarrage de tous les comptes, ni celui de la clé et du coffre.
        let commun = std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap()).join(r"Microsoft\Windows\Start Menu\Programs\StartUp");
        assert!(dossier_interdit(&commun), "{commun:?}");
        assert!(dossier_interdit(&crate::profil::donnees_locales().join("ghost-link")));
        // Un dossier ordinaire reste accepté.
        assert!(!dossier_interdit(&dossier("gl-dossier-ordinaire")));
    }

    /// Profil déplacé sur un autre disque et atteint par une jonction : le dossier choisi se résout ailleurs que la forme écrite des
    /// dossiers interdits ; seule leur forme résolue le reconnaît. Et un raccourci vers l'un d'eux est l'un d'eux.
    #[cfg(windows)]
    #[test]
    fn un_profil_derriere_une_jonction_garde_ses_dossiers_interdits() {
        use crate::dossier_de_test::{dans_le_profil, jonction, DossierDeTest};
        const DEDANS: [&str; 2] = [r"AppData\Local\ghost-link", r"AppData\Roaming\ghost-link"];
        let d = DossierDeTest::neuf("gl-profil-jonction");
        let (vrai, lien) = (d.0.join("vrai"), d.0.join("lien"));
        DEDANS.iter().for_each(|sous| std::fs::create_dir_all(vrai.join(sous)).unwrap());
        jonction(&lien, &vrai);
        jonction(&vrai.join("raccourci"), &vrai.join(DEDANS[0]));
        let Some(profil) = dans_le_profil(module_path!(), "un_profil_derriere_une_jonction_garde_ses_dossiers_interdits", &lien) else { return };
        let vrai = profil.with_file_name("vrai");
        for sous in DEDANS.iter().chain(&["raccourci"]) {
            assert!(dossier_interdit(&vrai.join(sous)), "{sous}");
        }
    }

    #[test]
    fn le_registre_reste_borne() {
        let d = dossier("gl-auth-borne");
        let deposes = DroppedPaths::default();
        let mut tous = Vec::new();
        for i in 0..(MAX_DROPPED + 5) {
            let f = fichier(&d, &format!("f{i}.png"));
            deposes.remember(std::slice::from_ref(&f));
            tous.push(f);
        }
        let n = deposes.0.lock().unwrap().len();
        assert!(n <= MAX_DROPPED, "registre non borné : {n} entrées");
        // Et le dernier déposé reste autorisé — purger ne doit pas casser le geste en cours.
        let dernier = tous.last().unwrap();
        assert!(deposes.contains(&dernier.canonicalize().unwrap()));
        for f in tous {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn un_depot_massif_d_un_coup_reste_borne() {
        // Avant : le registre était vidé puis TOUS les chemins insérés — 40 fichiers déposés
        // d'un seul geste en laissaient 40.
        let d = dossier("gl-auth-massif");
        let tous: Vec<_> = (0..(MAX_DROPPED + 8)).map(|i| fichier(&d, &format!("m{i}.png"))).collect();
        let deposes = DroppedPaths::default();
        deposes.remember(&tous);
        assert!(deposes.0.lock().unwrap().len() <= MAX_DROPPED);
        for f in tous {
            let _ = std::fs::remove_file(f);
        }
    }

    // ---- Envoi de fichier : seulement ce que l'utilisateur a désigné par un geste (po_g) ----
    // send_file / send_gfile lisaient n'importe quel chemin fourni par la vue : une interface
    // compromise pouvait envoyer n'importe quel fichier du disque à un pair.

    #[test]
    fn po_g_un_chemin_tape_est_refuse_a_l_envoi() {
        let d = dossier("gl-po-g-tape");
        let f = fichier(&d, "secret.txt");
        let vide = DroppedPaths::default();
        let e = fichier_a_envoyer(&f.to_string_lossy(), &vide, rien_recu).expect_err("un chemin tapé ou collé ne doit jamais partir");
        assert!(e.contains("Choisir un fichier"), "refus sans consigne claire : {e}");
        // Même texte pour un chemin absent : pas d'oracle d'existence pour un script de la vue.
        let absent = d.join("n-existe-pas.txt");
        assert_eq!(fichier_a_envoyer(&absent.to_string_lossy(), &vide, rien_recu).unwrap_err(), e);
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn po_g_un_fichier_depose_part_sous_son_chemin_canonique() {
        let d = dossier("gl-po-g-depose");
        let f = fichier(&d, "glisse.bin");
        let reg = DroppedPaths::default();
        reg.remember(std::slice::from_ref(&f));
        // Le fichier vérifié est celui qui part : le chemin canonique, pas la chaîne de la vue.
        assert_eq!(fichier_a_envoyer(&f.to_string_lossy(), &reg, rien_recu), Ok(f.canonicalize().unwrap()));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn po_g_un_fichier_choisi_part() {
        let d = dossier("gl-po-g-choisi");
        let f = fichier(&d, "choisi.pdf");
        let reg = DroppedPaths::default();
        reg.noter_choisi(&f).unwrap();
        assert_eq!(fichier_a_envoyer(&f.to_string_lossy(), &reg, rien_recu), Ok(f.canonicalize().unwrap()));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn po_g_un_fichier_recu_peut_repartir() {
        let d = dossier("gl-po-g-recu");
        let f = fichier(&d, "recu.txt");
        let settings = crate::net::Settings::default();
        settings.note_received(&f);
        let vide = DroppedPaths::default();
        assert_eq!(fichier_a_envoyer(&f.to_string_lossy(), &vide, |p| settings.was_received(p)), Ok(f.canonicalize().unwrap()));
        let _ = std::fs::remove_file(&f);
    }

    /// Un fichier reçu puis déplacé ou supprimé : c'est ce qu'il faut dire, pas « ni reçu ».
    #[test]
    fn un_fichier_recu_puis_supprime_est_dit_introuvable() {
        let f = fichier(&dossier("gl-recu-supprime"), "photo.jpg");
        let settings = crate::net::Settings::default();
        settings.note_received(&f);
        std::fs::remove_file(&f).unwrap();
        let e = fichier_a_envoyer(&f.to_string_lossy(), &DroppedPaths::default(), |p| settings.was_received(p)).unwrap_err();
        assert!(e.contains("fichier introuvable ou illisible (déplacé, supprimé ?)"), "{e}");
    }

    #[test]
    fn po_g_un_dossier_depose_ne_part_pas() {
        let d = dossier("gl-po-g-dossier");
        let reg = DroppedPaths::default();
        reg.remember(std::slice::from_ref(&d));
        let e = fichier_a_envoyer(&d.to_string_lossy(), &reg, rien_recu).expect_err("un dossier n'est pas un fichier");
        assert!(e.contains("dossier"), "{e}");
    }

    #[test]
    fn po_g_point_point_et_lien_restent_refuses() {
        let d = dossier("gl-po-g-trav");
        let autorise = fichier(&d, "autorise.txt");
        let secret = fichier(&dossier("gl-po-g-trav-secret"), "identity.key");
        let reg = DroppedPaths::default();
        reg.noter_choisi(&autorise).unwrap();
        let traverse = format!("{}\\..\\gl-po-g-trav-secret\\identity.key", d.to_string_lossy());
        assert!(fichier_a_envoyer(&traverse, &reg, rien_recu).is_err(), "« .. » vers un fichier non choisi");
        // Un lien posé APRÈS COUP à la place d'un fichier choisi : le texte du chemin reste celui du
        // choix, seul le chemin RÉEL (celui de la cible) montre qu'un autre fichier partirait.
        #[cfg(windows)]
        {
            let refus = Err(super::REFUS_NON_DESIGNE.to_string());
            let t = crate::dossier_de_test::DossierDeTest::neuf("gl-po-g-lien");
            let (sous, ailleurs) = (t.0.join("sous"), t.0.join("ailleurs"));
            std::fs::create_dir(&sous).unwrap();
            std::fs::create_dir(&ailleurs).unwrap();
            fichier(&ailleurs, "choisi.txt");
            let choisi = fichier(&sous, "choisi.txt");
            reg.noter_choisi(&choisi).unwrap();
            assert_eq!(fichier_a_envoyer(&choisi.to_string_lossy(), &reg, rien_recu), Ok(choisi.canonicalize().unwrap()));
            // Son dossier devient une jonction : aucun droit particulier n'est nécessaire.
            std::fs::remove_dir_all(&sous).unwrap();
            let o = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&sous).arg(&ailleurs).output().unwrap();
            assert!(o.status.success() && choisi.is_file(), "jonction non créée");
            assert_eq!(fichier_a_envoyer(&choisi.to_string_lossy(), &reg, rien_recu), refus, "jonction");
            // Lui-même devient un lien : il faut le mode développeur ou un compte administrateur.
            let lien = fichier(&t.0, "lien.txt");
            reg.noter_choisi(&lien).unwrap();
            std::fs::remove_file(&lien).unwrap();
            match std::os::windows::fs::symlink_file(&secret, &lien) {
                Ok(()) => assert_eq!(fichier_a_envoyer(&lien.to_string_lossy(), &reg, rien_recu), refus, "lien symbolique"),
                Err(e) => eprintln!("lien symbolique non contrôlé sur ce poste ({e}) ; la jonction l'a été"),
            }
        }
        let _ = std::fs::remove_file(&secret);
    }

    /// Un chemin réseau tapé par la vue ne doit même pas être ouvert : résoudre `\\hôte\partage`
    /// contacte l'hôte (SMB) et peut lui livrer l'empreinte NTLM du compte Windows.
    #[test]
    fn po_g_un_chemin_reseau_non_choisi_est_refuse_sans_toucher_au_reseau() {
        let vide = DroppedPaths::default();
        let debut = std::time::Instant::now();
        for p in [r"\\192.0.2.1\partage\f.txt", "//192.0.2.1/partage/f.txt", r"\\?\UNC\192.0.2.1\partage\f.txt"] {
            let e = chemin_autorise(p, &vide, rien_recu).expect_err(p);
            assert!(e.contains("réseau"), "{p} : {e}");
            let e = fichier_a_envoyer(p, &vide, rien_recu).expect_err(p);
            assert!(e.contains("réseau"), "{p} : {e}");
        }
        assert!(debut.elapsed() < std::time::Duration::from_secs(2), "le refus doit précéder tout accès au réseau");
    }

    /// Un chemin de cette forme (`\\?\C:\…`, ou un vrai `\\nas\…`) passe s'il a été choisi ou déposé SOUS
    /// cette forme : on compare alors la chaîne, sans résoudre quoi que ce soit avant.
    #[test]
    fn po_g_une_forme_reseau_choisie_passe() {
        let d = dossier("gl-po-g-verbatim");
        let f = fichier(&d, "choisi.txt");
        let brut = format!(r"\\?\{}", f.to_string_lossy());
        let reg = DroppedPaths::default();
        reg.noter_choisi(std::path::Path::new(&brut)).unwrap();
        assert_eq!(fichier_a_envoyer(&brut, &reg, rien_recu), Ok(f.canonicalize().unwrap()));
        let autre = fichier(&d, "non-choisi.txt");
        let brut_autre = format!(r"\\?\{}", autre.to_string_lossy());
        assert!(fichier_a_envoyer(&brut_autre, &reg, rien_recu).unwrap_err().contains("réseau"));
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&autre);
    }

    /// La forme NT `\??\…` ne commence que par UN séparateur ; Windows la résout pourtant (SMB
    /// vers l'hôte, client de tube nommé). Seul `<lettre>:\…` est résolu sans désignation.
    /// Tout reste local : `localhost` et des noms inexistants, aucun paquet ne sort.
    #[test]
    fn po_b1_la_forme_nt_n_est_jamais_resolue_sans_designation() {
        let vide = DroppedPaths::default();
        let debut = std::time::Instant::now();
        for p in [
            r"\??\UNC\localhost\gl-po-b1-inexistant$\f.txt",
            "/??/UNC/localhost/gl-po-b1-inexistant$/f.txt",
            r"\??\C:\Windows\win.ini",
            r"\??\pipe\gl-po-b1-inexistant",
        ] {
            let e = chemin_autorise(p, &vide, rien_recu).expect_err(p);
            assert!(e.contains("réseau"), "{p} : refus attendu AVANT toute résolution, obtenu : {e}");
            let e = fichier_a_envoyer(p, &vide, rien_recu).expect_err(p);
            assert!(e.contains("réseau"), "{p} : {e}");
        }
        // Relatif à la racine ou au lecteur courant : refusé aussi, sans « réseau » dans le texte.
        for p in [r"\Windows\win.ini", r"C:Windows\win.ini", "win.ini"] {
            let e = chemin_autorise(p, &vide, rien_recu).expect_err(p);
            assert!(e.contains("Choisir un fichier"), "{p} : {e}");
        }
        assert!(debut.elapsed() < std::time::Duration::from_secs(2), "le refus doit précéder tout accès");
    }

    /// L'UI demande l'aperçu d'un fichier reçu sous le chemin ÉCRIT par net.rs (`dest`), pas sous
    /// sa forme canonique. Un dossier de réception dont la forme écrite n'a pas la forme canonique
    /// (DFS, casse d'un NAS ; ici `\\.\C:\…`, local) doit garder l'aperçu, sans rien résoudre avant.
    #[test]
    fn po_r2_un_fichier_recu_sous_une_forme_reseau_reste_lisible() {
        let d = dossier("gl-po-r2");
        let f = fichier(&d, "photo.png");
        let ecrit = format!(r"\\.\{}", f.to_string_lossy());
        let settings = crate::net::Settings::default();
        settings.note_received(std::path::Path::new(&ecrit));
        let vide = DroppedPaths::default();
        assert_eq!(chemin_autorise(&ecrit, &vide, |p| settings.was_received(p)), Ok(f.canonicalize().unwrap()));
        // Un autre fichier du même dossier, jamais reçu, reste refusé.
        let autre = fichier(&d, "autre.png");
        let brut_autre = format!(r"\\.\{}", autre.to_string_lossy());
        assert!(chemin_autorise(&brut_autre, &vide, |p| settings.was_received(p)).is_err());
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&autre);
    }

    /// 32 entrées au plus, mais le fichier AFFICHÉ dans un champ n'en sort jamais ; au-delà, seul le
    /// plus ancien non affiché sort (avant : tout le registre était vidé d'un coup).
    #[test]
    fn po_g_le_registre_plein_garde_le_fichier_affiche() {
        let d = dossier("gl-po-g-plein");
        let a = fichier(&d, "affiche.txt");
        let reg = DroppedPaths::default();
        reg.noter_choisi(&a).unwrap();
        reg.epingler(&[a.to_string_lossy().into_owned()]);
        let b = fichier(&d, "deuxieme.txt");
        reg.remember(std::slice::from_ref(&b));
        let mut tous = vec![a.clone(), b.clone()];
        for i in 0..(MAX_DROPPED - 2) {
            let f = fichier(&d, &format!("p{i}.txt"));
            reg.remember(std::slice::from_ref(&f));
            tous.push(f);
        }
        assert_eq!(reg.0.lock().unwrap().len(), MAX_DROPPED);
        assert!(chemin_autorise(&b.to_string_lossy(), &reg, rien_recu).is_ok(), "plein n'est pas débordé");
        let un_de_plus = fichier(&d, "un-de-plus.txt");
        reg.remember(std::slice::from_ref(&un_de_plus));
        tous.push(un_de_plus.clone());
        assert!(chemin_autorise(&a.to_string_lossy(), &reg, rien_recu).is_ok(), "le fichier affiché a été perdu");
        assert!(chemin_autorise(&b.to_string_lossy(), &reg, rien_recu).is_err(), "le plus ancien non affiché doit sortir");
        assert!(chemin_autorise(&tous[2].to_string_lossy(), &reg, rien_recu).is_ok(), "un seul doit sortir, pas tout le registre");
        for i in 0..40 {
            let f = fichier(&d, &format!("q{i}.txt"));
            reg.remember(std::slice::from_ref(&f));
            tous.push(f);
        }
        assert!(reg.0.lock().unwrap().len() <= MAX_DROPPED);
        assert!(chemin_autorise(&a.to_string_lossy(), &reg, rien_recu).is_ok(), "le fichier affiché a été perdu");
        // Plus affiché : il redevient un fichier comme les autres, le plus ancien, et sort au suivant.
        reg.epingler(&[]);
        let r = fichier(&d, "r.txt");
        reg.remember(std::slice::from_ref(&r));
        tous.push(r);
        assert!(chemin_autorise(&a.to_string_lossy(), &reg, rien_recu).is_err());
        for f in tous {
            let _ = std::fs::remove_file(f);
        }
    }

    /// Épingler ne fait que retenir ce qui est DÉJÀ autorisé : la vue ne peut rien y ajouter.
    #[test]
    fn po_g_epingler_n_autorise_rien_de_neuf() {
        let d = dossier("gl-po-g-epingle");
        let f = fichier(&d, "jamais-choisi.txt");
        let reg = DroppedPaths::default();
        reg.epingler(&[f.to_string_lossy().into_owned()]);
        assert!(chemin_autorise(&f.to_string_lossy(), &reg, rien_recu).is_err());
        assert_eq!(reg.0.lock().unwrap().len(), 0);
        let _ = std::fs::remove_file(&f);
    }

    /// Plusieurs fichiers déposés d'un coup : l'UI montre le PREMIER, c'est donc lui qui doit
    /// rester autorisé (avant : on gardait les 32 derniers, et le premier d'un dépôt de 40 était
    /// affiché mais refusé).
    #[test]
    fn po_g_un_depot_massif_garde_le_fichier_que_l_ui_montre() {
        let d = dossier("gl-po-g-massif");
        let tous: Vec<_> = (0..(MAX_DROPPED + 8)).map(|i| fichier(&d, &format!("m{i}.bin"))).collect();
        let reg = DroppedPaths::default();
        reg.remember(&tous);
        assert!(reg.0.lock().unwrap().len() <= MAX_DROPPED);
        assert!(chemin_autorise(&tous[0].to_string_lossy(), &reg, rien_recu).is_ok(), "le fichier affiché n'est pas autorisé");
        for f in tous {
            let _ = std::fs::remove_file(f);
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn po_g_la_variable_de_dev_preremplit_le_registre() {
        let d = dossier("gl-po-g-dev");
        let (a, b) = (fichier(&d, "a.txt"), fichier(&d, "b.txt"));
        let valeur = format!("{} ; ;{};", a.to_string_lossy(), b.to_string_lossy());
        let reg = DroppedPaths::default();
        reg.remember(&super::chemins_dev(&valeur));
        assert!(chemin_autorise(&a.to_string_lossy(), &reg, rien_recu).is_ok());
        assert!(chemin_autorise(&b.to_string_lossy(), &reg, rien_recu).is_ok());
    }

    /// Comme `GHOSTLINK_PROFIL_DEV` (profil.rs) : la variable n'est lue que dans une build de
    /// développement. La fonction qui la lit, et chacun de ses appels, sont sous `debug_assertions`,
    /// et le nom n'apparaît nulle part ailleurs dans le code : il est absent d'un binaire de production.
    #[test]
    fn po_g_le_crochet_de_dev_est_absent_d_une_build_de_production() {
        verifier_crochet_de_dev("GHOSTLINK_DEV_FICHIERS", "fichiers_de_dev");
    }

    /// `variable` n'est lue que dans `fonction`, elle-même sous `debug_assertions` comme chacun de
    /// ses appels : le nom est absent d'un binaire de production.
    fn verifier_crochet_de_dev(variable: &str, fonction: &str) {
        let src = include_str!("main.rs");
        let fin = src.find("#[cfg(test)]\r\nmod tests").or_else(|| src.find("#[cfg(test)]\nmod tests")).expect("module de tests");
        let lignes: Vec<&str> = src[..fin].lines().collect();
        let motif = format!("fn {fonction}(");
        let appel = format!("{fonction}(");
        let def = lignes.iter().position(|l| l.contains(&motif)).unwrap_or_else(|| panic!("fonction {fonction} introuvable"));
        assert_eq!(lignes[def - 1].trim(), "#[cfg(debug_assertions)]", "{fonction} hors debug_assertions");
        let fin_def = def + lignes[def..].iter().position(|l| *l == "}").expect("fin de la fonction");
        let mut lue = false;
        for (i, l) in lignes.iter().enumerate() {
            let code = !l.trim_start().starts_with("//");
            if code && l.contains(variable) {
                assert!(i > def && i < fin_def, "{variable} lue hors de {fonction}, ligne {}", i + 1);
                lue = true;
            }
            if code && i != def && l.contains(&appel) {
                assert_eq!(lignes[i - 1].trim(), "#[cfg(debug_assertions)]", "appel de {fonction} hors debug_assertions, ligne {}", i + 1);
            }
        }
        assert!(lue, "{variable} n'est plus lue par {fonction}");
    }

    /// Crochet de développement du dossier de réception : même garde que `GHOSTLINK_DEV_FICHIERS`.
    #[test]
    fn po_k_le_crochet_dossier_de_dev_est_absent_d_une_build_de_production() {
        verifier_crochet_de_dev("GHOSTLINK_DEV_DOSSIER_RECEPTION", "dossier_reception_de_dev");
    }

    /// Valeur du crochet : vide = rien ; dossier interdit = refus (même texte que la boîte) ;
    /// dossier ordinaire = accepté tel quel.
    #[cfg(debug_assertions)]
    #[test]
    fn po_k_le_crochet_dossier_de_dev_passe_par_le_meme_jugement() {
        assert_eq!(super::dossier_de_dev_juge("   "), None);
        let ordinaire = dossier("gl-po-k-dev-ordinaire");
        let texte = ordinaire.to_str().unwrap().to_string();
        assert_eq!(super::dossier_de_dev_juge(&format!(" {texte} ")), Some(Ok(texte)));
        let windows = std::env::var("SystemRoot").expect("SystemRoot");
        assert_eq!(super::dossier_de_dev_juge(&windows), Some(Err(super::REFUS_DOSSIER_INTERDIT.to_string())));
    }

    /// Le crochet pose le dossier pour CE lancement seulement ; le fichier de réglage ne change pas.
    #[cfg(debug_assertions)]
    #[test]
    fn po_k_le_crochet_dossier_de_dev_ne_persiste_rien() {
        let d = dossier("gl-po-k-dev-memoire");
        let reglage = d.join("download_dir.txt");
        std::fs::write(&reglage, "avant").unwrap();
        crate::net::fichier_dossier_pour_ce_test(Some(reglage.clone()));
        let settings = crate::net::Settings::default();
        assert_eq!(super::appliquer_dossier_de_dev(&settings, d.to_str().unwrap()), None);
        assert_eq!(crate::net::get_download_dir(&settings), d.to_str().unwrap());
        assert_eq!(std::fs::read_to_string(&reglage).unwrap(), "avant", "le crochet a écrit le réglage");
        // Refusé : avis, et rien ne change.
        let windows = std::env::var("SystemRoot").expect("SystemRoot");
        let avis = super::appliquer_dossier_de_dev(&settings, &windows).expect("un avis");
        assert!(avis.contains(super::REFUS_DOSSIER_INTERDIT), "{avis}");
        assert_eq!(crate::net::get_download_dir(&settings), d.to_str().unwrap());
        assert_eq!(std::fs::read_to_string(&reglage).unwrap(), "avant");
        crate::net::fichier_dossier_pour_ce_test(None);
    }

    /// Les tests qui appellent une fonction de développement portent la même garde qu'elle,
    /// sinon `cargo test --release` ne compile plus.
    #[test]
    fn po_k_les_tests_des_crochets_de_dev_ont_la_garde_de_dev() {
        let src = include_str!("main.rs");
        let debut = src.find("#[cfg(test)]\r\nmod tests").or_else(|| src.find("#[cfg(test)]\nmod tests")).expect("module de tests");
        let lignes: Vec<&str> = src[..debut].lines().collect();
        let mut fonctions_dev = Vec::new();
        for (i, l) in lignes.iter().enumerate() {
            if i > 0 && lignes[i - 1].trim() == "#[cfg(debug_assertions)]" {
                if let Some(reste) = l.trim_start().strip_prefix("fn ") {
                    fonctions_dev.push(reste.split('(').next().unwrap().to_string());
                }
            }
        }
        assert!(fonctions_dev.len() >= 4, "fonctions de dev introuvables : {fonctions_dev:?}");
        let tests: Vec<&str> = src[debut..].lines().collect();
        let mut garde = false;
        let mut dans_test = false;
        for (i, l) in tests.iter().enumerate() {
            let t = l.trim();
            if t.starts_with("fn ") || t.starts_with("async fn ") {
                garde = (1..=3).any(|k| i >= k && tests[i - k].trim() == "#[cfg(debug_assertions)]");
                dans_test = true;
            }
            if !dans_test || garde || t.starts_with("//") {
                continue;
            }
            for f in &fonctions_dev {
                let appel = format!("super::{f}(");
                assert!(!l.contains(&appel), "{appel} appelé sans #[cfg(debug_assertions)] (ligne {} du module de tests)", i + 1);
            }
        }
    }

    /// Un chemin que l'utilisateur n'a ni glissé, ni choisi, ni reçu n'est jamais résolu, qu'il
    /// existe ou non : aucun accès disque (ni réseau, sur un lecteur mappé), aucun oracle par le temps.
    #[test]
    fn po_k_un_chemin_non_designe_n_est_jamais_resolu() {
        let d = dossier("gl-po-k-d1");
        let f = fichier(&d, "existe.txt");
        let absent = d.join("absent.txt");
        let _ = std::fs::remove_file(&absent);
        let vide = DroppedPaths::default();
        for p in [f.to_string_lossy().to_string(), absent.to_string_lossy().to_string(), r"C:\Windows\win.ini".to_string()] {
            super::RESOLUTIONS.with(|n| n.set(0));
            assert_eq!(chemin_autorise(&p, &vide, rien_recu), Err(super::REFUS_NON_DESIGNE.to_string()), "{p}");
            assert_eq!(fichier_a_envoyer(&p, &vide, rien_recu), Err(super::REFUS_NON_DESIGNE.to_string()), "{p}");
            assert_eq!(super::RESOLUTIONS.with(|n| n.get()), 0, "{p} a été résolu avant la décision");
        }
    }

    /// La correspondance est une comparaison de TEXTE, à la casse et à « / » près ; une autre
    /// écriture du même fichier (« .. ») n'est pas une désignation. Après correspondance seulement, le
    /// chemin est résolu une fois.
    #[test]
    fn po_k_un_chemin_designe_se_compare_au_texte_casse_et_barres_pres() {
        let d = dossier("gl-po-k-d1-texte");
        let f = fichier(&d, "Choisi.txt");
        let reg = DroppedPaths::default();
        reg.noter_choisi(&f).unwrap();
        let canon = f.canonicalize().unwrap();
        let autre_casse = f.to_string_lossy().to_uppercase().replace('\\', "/");
        super::RESOLUTIONS.with(|n| n.set(0));
        assert_eq!(chemin_autorise(&autre_casse, &reg, rien_recu), Ok(canon.clone()));
        assert_eq!(super::RESOLUTIONS.with(|n| n.get()), 1);
        let nom_dossier = d.file_name().unwrap().to_string_lossy().to_string();
        let detour = format!("{}\\..\\{nom_dossier}\\Choisi.txt", d.to_string_lossy());
        super::RESOLUTIONS.with(|n| n.set(0));
        assert_eq!(chemin_autorise(&detour, &reg, rien_recu), Err(super::REFUS_NON_DESIGNE.to_string()));
        assert_eq!(super::RESOLUTIONS.with(|n| n.get()), 0, "une autre écriture a été résolue");
        // Fichier reçu : sa forme écrite, à la casse près.
        let g = fichier(&d, "Recu.png");
        let settings = crate::net::Settings::default();
        settings.note_received(&g);
        let vide = DroppedPaths::default();
        let ecrit = g.to_string_lossy().to_lowercase();
        assert_eq!(chemin_autorise(&ecrit, &vide, |p| settings.was_received(p)), Ok(g.canonicalize().unwrap()));
    }

    /// Le dossier rendu par la boîte native est jugé avant d'être enregistré.
    #[test]
    fn po_k_un_dossier_choisi_ordinaire_est_accepte() {
        let d = dossier("gl-po-k-dossier-ordinaire");
        assert_eq!(super::juger_dossier_choisi(&d), Ok(d.to_str().unwrap().to_string()));
    }

    #[test]
    fn po_k_un_dossier_choisi_interdit_est_refuse_avec_le_texte_d_aujourd_hui() {
        let windows = std::path::PathBuf::from(std::env::var("SystemRoot").expect("SystemRoot"));
        assert_eq!(super::juger_dossier_choisi(&windows), Err(super::REFUS_DOSSIER_INTERDIT.to_string()));
        assert_eq!(
            super::REFUS_DOSSIER_INTERDIT,
            "dossier refusé : un fichier reçu pourrait s'y exécuter tout seul (Démarrage, Windows) ou toucher à l'identité de ghost link"
        );
        if let Some(d) = crate::profil::roaming_reel() {
            let demarrage = d.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if demarrage.is_dir() {
                assert_eq!(super::juger_dossier_choisi(&demarrage), Err(super::REFUS_DOSSIER_INTERDIT.to_string()));
            }
        }
    }

    #[test]
    fn po_k_un_dossier_choisi_inexistant_ou_qui_est_un_fichier_est_refuse() {
        let d = dossier("gl-po-k-dossier-absent");
        let absent = d.join("n-existe-pas");
        let _ = std::fs::remove_dir_all(&absent);
        assert_eq!(super::juger_dossier_choisi(&absent), Err("ce dossier n'existe pas".to_string()));
        let f = fichier(&d, "pas-un-dossier.txt");
        assert_eq!(super::juger_dossier_choisi(&f), Err("ce dossier n'existe pas".to_string()));
        assert_eq!(super::juger_dossier_choisi(std::path::Path::new("relatif")), Err("le dossier doit être un chemin absolu".to_string()));
    }

    /// Plus aucune commande n'accepte un chemin de dossier venu de la vue. `set_download_dir`
    /// n'est plus offert ; le choix passe par la boîte native, la remise à zéro n'a pas d'argument.
    #[test]
    fn po_k_aucune_commande_n_accepte_un_chemin_de_dossier() {
        let src = include_str!("main.rs");
        let d = src.find("generate_handler![").expect("generate_handler!") + "generate_handler![".len();
        let f = d + src[d..].find(']').unwrap();
        let rust: Vec<&str> = src[d..f].split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).collect();
        assert!(!rust.contains(&"set_download_dir"), "set_download_dir est encore offert à la vue");
        for c in ["choisir_dossier_reception", "reinitialiser_dossier_reception", "get_download_dir"] {
            assert!(rust.contains(&c), "commande {c} absente");
        }
        // Signatures : aucun argument venu de la vue (seulement des états et la poignée d'app).
        for c in ["choisir_dossier_reception", "reinitialiser_dossier_reception"] {
            let i = src.find(&format!("fn {c}(")).unwrap_or_else(|| panic!("fn {c} introuvable"));
            let sig = &src[i..i + src[i..].find(')').unwrap()];
            // Virgules de premier niveau seulement (`State<'_, Net>` en contient une).
            let mut args = vec![String::new()];
            let mut prof = 0i32;
            for c in sig.split_once('(').unwrap().1.chars() {
                match c {
                    '<' => prof += 1,
                    '>' => prof -= 1,
                    ',' if prof == 0 => {
                        args.push(String::new());
                        continue;
                    }
                    _ => {}
                }
                args.last_mut().unwrap().push(c);
            }
            for arg in args.iter().map(|a| a.trim()).filter(|a| !a.is_empty()) {
                let ty = arg.split_once(':').map(|(_, t)| t.trim()).unwrap_or("");
                assert!(ty.starts_with("State<") || ty == "tauri::AppHandle", "{c} reçoit un argument de la vue : {arg}");
            }
        }
    }

    /// Appel à deux dont l'annonce échoue : l'interface reçoit une erreur et n'offre pas de raccrocher,
    /// le micro déjà ouvert doit donc se fermer. Une annonce partie laisse l'appel en cours.
    #[tokio::test]
    async fn un_appel_a_deux_non_annonce_referme_le_micro() {
        use std::sync::atomic::Ordering::SeqCst;
        for echec in [true, false] {
            let (appel, micro_ferme) = crate::audio::Call::en_cours_de_test();
            let annonce = async { if echec { Err(anyhow::anyhow!("lien tombé")) } else { Ok(()) } };
            let issue = super::annoncer_l_appel(&appel, annonce).await;
            assert_eq!(issue, if echec { Err("lien tombé".to_string()) } else { Ok(()) });
            assert_eq!(micro_ferme.load(SeqCst), echec, "annonce {}", if echec { "ratée, micro resté ouvert" } else { "partie, appel coupé" });
        }
        let src = include_str!("main.rs");
        let i = src.find("async fn call_start(").expect("call_start");
        let corps = &src[i..i + src[i..].find("\n}").unwrap()];
        assert!(corps.contains("annoncer_l_appel(&call, net::send_call_start("), "l'annonce ne passe plus par annoncer_l_appel");
    }

    /// Un appel ou un partage sans personne de relié dit la même chose qu'un message, cause comprise.
    #[test]
    fn un_appel_ou_un_partage_sans_personne_de_relie_dit_pourquoi() {
        let src = include_str!("main.rs");
        for commande in ["group_call_start", "screen_audio_start", "video_share_start"] {
            let i = src.find(&format!("async fn {commande}(")).expect(commande);
            let corps = &src[i..i + src[i..].find("\n}").unwrap()];
            let refus = &corps[corps.find("if conns.is_empty() {").expect(commande)..];
            let refus = &refus[..refus.find('}').unwrap()];
            assert!(refus.contains("return Err(net::personne_reliee("), "{commande} : {refus}");
        }
    }

    /// `group_call_start` rend à l'interface l'échec de l'annonce : personne n'est prévenu, et
    /// l'appelant attendrait sans le savoir. Un avis, jamais une erreur : le micro est ouvert.
    #[test]
    fn l_annonce_d_appel_non_remise_remonte_a_l_interface() {
        let src = include_str!("main.rs");
        let i = src.find("async fn group_call_start(").expect("group_call_start");
        let corps = &src[i..i + src[i..].find("\n}").unwrap()];
        let annonce = &corps[corps.find("net::send_gcall(").expect("l'appel n'est plus annoncé")..];
        assert!(!corps.contains("let _ ="), "l'échec de l'annonce est jeté");
        assert!(!annonce.contains('?'), "l'interface, croyant l'appel absent, n'offrirait plus de raccrocher");
    }

    /// Surface IPC : chaque commande enregistrée dans `generate_handler!` est déclarée dans
    /// `ui/src/tauri.ts` (`Commands`), et inversement ; le sélecteur natif en fait partie.
    #[test]
    fn po_g_la_surface_ipc_de_rust_et_de_tauri_ts_concorde() {
        use std::collections::BTreeSet;
        let src = include_str!("main.rs");
        let d = src.find("generate_handler![").expect("generate_handler!") + "generate_handler![".len();
        let f = d + src[d..].find(']').unwrap();
        let rust: BTreeSet<&str> = src[d..f].split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).collect();
        let ts = include_str!("../../ui/src/tauri.ts");
        let d = ts.find("export interface Commands {").expect("interface Commands");
        let f = d + ts[d..].find("\n}").unwrap();
        let declarees: BTreeSet<&str> = ts[d..f]
            .lines()
            .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
            .filter_map(|l| {
                let (nom, reste) = l.trim().split_once(':')?;
                (reste.trim_start().starts_with('{') && nom.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(nom)
            })
            .collect();
        // Seule exception : le crochet des scénarios de bout en bout, que l'interface n'appelle jamais et qui
        // n'est donc pas typé pour elle.
        let mut rust = rust;
        assert!(rust.remove("masque_deposer_dev"), "commande masque_deposer_dev absente");
        assert!(!declarees.contains("masque_deposer_dev"), "masque_deposer_dev ne doit pas être offerte à l'interface");
        assert_eq!(rust, declarees, "commandes Rust et tauri.ts désaccordées");
        for c in ["choisir_fichier", "fichiers_affiches", "send_file", "send_gfile"] {
            assert!(rust.contains(c), "commande {c} absente");
        }
    }

    /// Signature RÉELLE publiée dans latest.json pour v0.36.1 (clé publique du dépôt).
    /// Sert de référence de format : si tauri change la forme du « trusted comment »,
    /// ce test échoue et signale que le contrôle anti-rejeu est devenu inopérant.
    const SIG_REELLE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVTdjd2dnU1RlBNRWJES21OamFxR2xJWjRpelkrTFlUZ1JydEJhUHFpU1NYMlZ1R3h6bndWaVR2Qko4SzVpdkRVUWVsSDBmZGlNbWtsd0Q5aUhNSGJpNDVFRlhpeDJlS3cwPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzg0OTM3NTM4CWZpbGU6Z2hvc3QtbGlua18wLjM2LjFfeDY0LXNldHVwLmV4ZQpZMXJVeUtOR3hzYlcyRUVJOG9jMi9MZERrc2xsYUdkakJISDB4VTVPMzNjUXBNa25xKzF4UkhTa1Y2WTVWQ2FybmJUQ0F6b2lDWmErcU1lNHJrbHRCQT09";

    #[test]
    fn extrait_le_nom_de_fichier_signe() {
        assert_eq!(
            signed_file_name(SIG_REELLE).as_deref(),
            Some("ghost-link_0.36.1_x64-setup.exe")
        );
    }

    #[test]
    fn la_version_signee_doit_correspondre_exactement() {
        use super::nom_signe_correspond;
        assert!(nom_signe_correspond("ghost-link_0.36.1_x64-setup.exe", "0.36.1"));
        // Sous-chaîne d'une AUTRE version : refusé (la v0.37 acceptait).
        assert!(!nom_signe_correspond("ghost-link_0.37.10_x64-setup.exe", "0.37.1"));
        assert!(!nom_signe_correspond("ghost-link_10.37.1_x64-setup.exe", "0.37.1"));
        assert!(!nom_signe_correspond("ghost-link_0.36.1_x64-setup.exe", "99.0.0"));
    }

    #[test]
    fn le_rejeu_d_un_ancien_binaire_est_detectable() {
        // C'est TOUT le contrôle : le nom de fichier signé porte 0.36.1, donc annoncer
        // « 99.0.0 » dans latest.json avec cette signature-là ne peut pas passer.
        let fichier = signed_file_name(SIG_REELLE).unwrap();
        assert!(!fichier.contains("99.0.0"), "le rejeu doit être refusé");
        assert!(fichier.contains("0.36.1"), "la version légitime doit passer");
    }

    /// RÉGRESSION (audit 2026-11) : la ligne 1 d'une signature minisign n'est pas signée.
    /// Y placer « trusted comment: …_99.0.0_… » ne doit ni faire lire ce nom, ni faire sauter
    /// le contrôle : seule la ligne 3, authentifiée, compte.
    #[test]
    fn une_ligne1_falsifiee_ne_change_ni_le_nom_lu_ni_le_controle() {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD;
        let brut = String::from_utf8(b.decode(SIG_REELLE).unwrap()).unwrap();
        let l: Vec<&str> = brut.lines().collect();
        assert_eq!(l.len(), 4);
        for ligne1 in [
            "trusted comment: timestamp:1\tfile:ghost-link_99.0.0_x64-setup.exe",
            "trusted comment: x", // variante qui faisait SAUTER le contrôle (aucun champ file:)
        ] {
            let forgee = format!("{ligne1}\n{}\n{}\n{}", l[1], l[2], l[3]);
            let nom = signed_file_name(&b.encode(forgee.as_bytes()));
            assert_eq!(nom.as_deref(), Some("ghost-link_0.36.1_x64-setup.exe"), "ligne 1 : {ligne1}");
            assert!(!super::nom_signe_correspond(nom.as_deref().unwrap(), "99.0.0"));
        }
    }

    #[test]
    fn signature_illisible_ne_bloque_pas_les_mises_a_jour() {
        // Fail-open délibéré : un format inattendu ne doit pas figer le parc, la vraie
        // vérification de signature s'exécutant de toute façon au téléchargement.
        assert!(signed_file_name("pas du base64 !!").is_none());
        assert!(signed_file_name("").is_none());
        // Base64 valide mais sans « trusted comment » : pas de nom → pas de blocage.
        assert!(signed_file_name("aGVsbG8gd29ybGQ=").is_none());
    }

    // ---- Avis de nettoyage d'une image de chat ----

    /// Une image collée dans un GROUPE le dit à l'avis, comme un fichier de groupe : un envoi
    /// de groupe ne s'annule pas, l'avis ne doit pas proposer « Annuler ». En 1-à-1, `false`.
    /// `image` : une image de chat part aussitôt, sans offre ; l'avis ne propose pas non plus aux
    /// membres de la refuser (`ui/src/avis-meta.ts`).
    #[test]
    fn l_avis_d_une_image_dit_si_elle_part_dans_un_groupe() {
        use crate::meta::BytesPrep;
        for groupe in [true, false] {
            for prep in [BytesPrep::Cleaned(vec![1]), BytesPrep::Skipped("format"), BytesPrep::Failed("échec".into())] {
                let avis = super::avis_meta_image("photo.jpg", &prep, groupe).expect("un avis");
                assert_eq!(avis["name"], "photo.jpg");
                assert_eq!(avis["groupe"], serde_json::Value::Bool(groupe), "{avis}");
                assert_eq!(avis["image"], serde_json::Value::Bool(true), "{avis}");
            }
            assert!(super::avis_meta_image("photo.jpg", &BytesPrep::Untouched, groupe).is_none());
        }
    }

    // ---- Surface IPC de la WebView ----

    /// GARDE DE CONTRAT : la WebView ne doit détenir que les permissions du NOYAU (`core:`),
    /// jamais celles d'un plugin. Le plugin de mise à jour est piloté par les commandes Rust
    /// (`check_update`, `install_update`, via `UpdaterExt`) ; lui accorder `updater:default` laissait
    /// n'importe quel script de la vue appeler directement `plugin:updater|…`. Un `cargo tauri add
    /// <plugin>` ajoute ce genre de ligne tout seul : ce test fait remarquer l'élargissement.
    #[test]
    fn la_webview_n_a_que_des_permissions_du_noyau() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).expect("capacité lisible");
        let ids: Vec<String> = v["permissions"]
            .as_array()
            .expect("liste de permissions")
            .iter()
            .map(|p| {
                // Une permission peut aussi s'écrire en objet { "identifier": "...", ... }.
                p.as_str()
                    .or_else(|| p["identifier"].as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("illisible : {p}"))
            })
            .collect();
        assert!(!ids.is_empty(), "la vue doit au moins avoir core:default");
        let hors_noyau: Vec<&String> = ids.iter().filter(|i| !i.starts_with("core:")).collect();
        assert!(hors_noyau.is_empty(), "permissions de plugin accordées à la WebView : {hors_noyau:?}");
    }

    /// Ensemble EFFECTIF des permissions accordées à la WebView, selon la règle de l'ACL
    /// Tauri : le refus l'emporte. Développe `default`, les `permission_sets` et les feuilles
    /// de `gen/schemas/acl-manifests.json` ; un espace ou un nom inconnu fait paniquer.
    fn permissions_effectives(manifestes: &serde_json::Value, capacite: &serde_json::Value) -> Vec<String> {
        use std::collections::BTreeSet;
        fn couper(id: &str) -> (&str, &str) {
            let i = id.rfind(':').unwrap_or_else(|| panic!("identifiant sans espace : {id}"));
            (&id[..i], &id[i + 1..])
        }
        fn developper(manifestes: &serde_json::Value, id: &str, sortie: &mut BTreeSet<String>) {
            let (espace, nom) = couper(id);
            let m = manifestes.get(espace).unwrap_or_else(|| panic!("espace inconnu : {espace}"));
            let enfants = if nom == "default" {
                m["default_permission"]["permissions"].as_array()
            } else if let Some(set) = m["permission_sets"].get(nom) {
                set["permissions"].as_array()
            } else if m["permissions"].get(nom).is_some() {
                sortie.insert(format!("{espace}:{nom}"));
                return;
            } else {
                panic!("permission inconnue : {id}");
            };
            for e in enfants.unwrap_or_else(|| panic!("liste illisible : {id}")) {
                let e = e.as_str().unwrap_or_else(|| panic!("entrée illisible dans {id}"));
                let complet = if e.contains(':') { e.to_string() } else { format!("{espace}:{e}") };
                developper(manifestes, &complet, sortie);
            }
        }
        let (mut autorise, mut refuse) = (BTreeSet::new(), BTreeSet::new());
        for p in capacite["permissions"].as_array().expect("liste de permissions") {
            let id = p.as_str().or_else(|| p["identifier"].as_str()).expect("identifiant de permission");
            if couper(id).1.starts_with("deny-") {
                developper(manifestes, id, &mut refuse);
            } else {
                developper(manifestes, id, &mut autorise);
            }
        }
        autorise
            .into_iter()
            .filter(|a| {
                let (espace, nom) = couper(a);
                match nom.strip_prefix("allow-") {
                    Some(cmd) => !refuse.contains(&format!("{espace}:deny-{cmd}")),
                    None => true,
                }
            })
            .collect()
    }

    /// Couche 9 : la fenêtre principale naît exclue des captures d'écran. setup() ne retire la
    /// protection que sur un choix explicite enregistré (`reglages.rs`).
    #[test]
    fn c9_la_fenetre_principale_nait_exclue_des_captures() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let fenetres = conf["app"]["windows"].as_array().expect("app.windows");
        let main = fenetres.iter().find(|w| w["label"] == "main").expect("fenêtre main");
        assert_eq!(main["contentProtected"], serde_json::Value::Bool(true));
        assert!(crate::reglages::ReglagesSecurite::default().anti_capture);
    }

    /// Couche 7 : un coffre créé sans la puce a deux facteurs au lieu de trois. L'écran de création le dit,
    /// avec la raison ; avec la puce, ou sans rien savoir d'elle, il n'en dit rien.
    #[test]
    fn un_coffre_cree_sans_la_puce_le_dit() {
        use super::avis_sans_puce;
        let a = avis_sans_puce(Some("sans-tpm:pas de TPM 2.0 utilisable sur ce PC")).expect("coffre sans puce : rien n'est dit");
        for dit in ["deux facteurs au lieu de trois", "phrase de passe", "session Windows", "pas de TPM 2.0 utilisable sur ce PC"] {
            assert!(a.contains(dit), "« {dit} » absent : {a}");
        }
        assert!(!a.contains("sans-tpm"), "le préfixe interne n'est pas montré : {a}");
        assert_eq!((avis_sans_puce(Some("tpm")), avis_sans_puce(None)), (None, None));
        let src = include_str!("main.rs");
        let creation = &src[src.find("async fn coffre_creer(").unwrap()..];
        let creation = &creation[..creation.find("\n}").unwrap()];
        assert!(creation.contains("avis_sans_puce(state.securite.protection()"), "la création ne le demande pas");
        // Restauré, il redémarre l'application avant d'avoir pu le dire : sa première ouverture s'en charge,
        // et elle seule.
        let ouverture = &src[src.find("async fn coffre_ouvrir(").unwrap()..];
        let ouverture = &ouverture[..ouverture.find("\n}").unwrap()];
        assert!(ouverture.find("session_tardive.store(false").unwrap() < ouverture.find(".ouvrir(").unwrap(), "un vieux signal parlerait à tort");
        assert!(ouverture.rfind("session_tardive.swap(false").unwrap() > ouverture.rfind(".await").unwrap(), "une session fermée après la question serait oubliée");
        let avis = ouverture.find("avis_sans_puce(state.securite.protection()").expect("la première ouverture ne le demande pas");
        assert!(ouverture[..avis].contains("if net::premiere_ouverture_restauree() {"), "demandé à chaque ouverture");
    }

    /// Ce que le démarrage a à dire (profil de la WebView et stratégie Windows, réglages abîmés ou
    /// illisibles) va jusqu'à l'interface, qui le lit par `startup_notices`.
    #[test]
    fn les_avis_du_demarrage_vont_a_l_interface() {
        let src = include_str!("main.rs");
        let demarrage = &src[src.find("\nfn main() {").unwrap()..];
        for (source, avis) in [("webview::creer_fenetre(app)?", "avis_webview"), ("reglages::au_demarrage(&reglages::chemin())", "avis_reglages")] {
            let lecture = demarrage.lines().find(|l| l.contains(source)).unwrap_or_else(|| panic!("{source} absent"));
            assert!(lecture.contains(avis), "{lecture}");
            assert!(demarrage.contains(&format!("net.startup_notices.extend({avis});")), "{avis} n'est montré nulle part");
        }
    }

    /// Couche 7 : créée par Tauri, la fenêtre ouvrirait son profil avant la purge (`webview.rs`) ;
    /// la saisie automatique de WebView2 garde en clair ce qui est tapé dans l'app.
    #[test]
    fn p7_la_fenetre_principale_attend_la_purge_et_ne_retient_pas_la_saisie() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let fenetres = conf["app"]["windows"].as_array().expect("app.windows");
        assert_eq!(fenetres.len(), 1);
        assert_eq!(fenetres[0]["create"], serde_json::Value::Bool(false));
        assert_eq!(fenetres[0]["generalAutofillEnabled"], serde_json::Value::Bool(false));
    }

    /// T2 (design v0.39 §2.3) : la surface IPC effective ne dépasse jamais celle de la 0.38.4.
    /// Depuis l'audit 2026-11 elle en est un petit sous-ensemble (voir `po_e6_…`) ; une permission
    /// qui n'existait pas alors fait échouer ce test.
    #[test]
    fn t2_la_surface_ipc_reste_celle_de_la_0_38_4() {
        let manifestes: serde_json::Value =
            serde_json::from_str(include_str!("../gen/schemas/acl-manifests.json")).unwrap();
        let capacite: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let attendu: Vec<String> =
            serde_json::from_str(include_str!("../tests/fixtures/surface-ipc-0.38.4.json")).unwrap();
        let effectif = permissions_effectives(&manifestes, &capacite);
        let en_plus: Vec<&String> = effectif.iter().filter(|p| !attendu.contains(p)).collect();
        assert!(
            en_plus.is_empty(),
            "surface IPC élargie au-delà de la 0.38.4 : {en_plus:?} ; ensemble actuel :\n{}",
            serde_json::to_string_pretty(&effectif).unwrap()
        );
    }

    /// Audit 2026-11 : `core:default` accordait à la vue 92 commandes du noyau (menus, icône de la
    /// zone de notification, images, fenêtres, chemins, émission d'événements…) dont elle n'appelle
    /// aucune. Elle n'en utilise qu'une famille : `event.listen` (et son `unlisten`). `core.invoke`
    /// (nos commandes) et `core.Channel` (vidéo native) ne passent pas par ces permissions. Ce test
    /// lit le JS LIVRÉ : un nouvel usage d'une API du noyau doit être accordé ici, en connaissance
    /// de cause, au lieu de revenir en bloc avec `core:default`.
    #[test]
    fn po_e6_la_webview_n_a_que_les_permissions_du_noyau_qu_elle_utilise() {
        let manifestes: serde_json::Value =
            serde_json::from_str(include_str!("../gen/schemas/acl-manifests.json")).unwrap();
        let capacite: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        assert_eq!(
            permissions_effectives(&manifestes, &capacite),
            ["core:event:allow-listen", "core:event:allow-unlisten"],
            "la vue n'appelle que event.listen"
        );
        // Ce que le JS livré appelle de `window.__TAURI__` : rien d'autre que ces trois-là.
        let permis = ["core.invoke", "core.Channel", "event.listen"];
        let dossier = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui/js");
        let mut vus = std::collections::BTreeSet::new();
        for f in std::fs::read_dir(&dossier).expect("ui/js").map(|e| e.unwrap().path()) {
            let texte = std::fs::read_to_string(&f).unwrap();
            assert!(!texte.contains("__TAURI_INTERNALS__"), "{} appelle le noyau sans passer par __TAURI__", f.display());
            for (i, _) in texte.match_indices("__TAURI__.") {
                let suite: String = texte[i + "__TAURI__.".len()..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '.' || *c == '_')
                    .collect();
                vus.insert(suite.trim_end_matches('.').to_string());
            }
        }
        assert!(vus.contains("event.listen"), "le motif ne trouve plus rien : {vus:?}");
        let hors_liste: Vec<_> = vus.iter().filter(|u| !permis.contains(&u.as_str())).collect();
        assert!(hors_liste.is_empty(), "API du noyau appelée sans permission accordée : {hors_liste:?}");
    }

    /// GARDE DE CONTRAT : les arguments de WebView2 de la fenêtre principale. Avec wry 0.55, une
    /// chaîne fournie REMPLACE les arguments par défaut : les trois valeurs de Tauri et la lecture
    /// automatique doivent donc y être reprises. Les deux derniers coupent le trafic que la
    /// WebView fait d'elle-même au repos (configuration, mise à jour des composants). Aucun
    /// argument qui ouvre la vue ou affaiblit son isolement (débogage distant, sécurité web, bac
    /// à sable, certificats, contenu mixte, isolation des sites). Voir `docs/securite/trafic-v1.md`.
    #[test]
    fn la_webview_garde_ses_arguments_sans_rien_qui_l_affaiblisse() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let fenetres = conf["app"]["windows"].as_array().expect("app.windows");
        let main = fenetres.iter().find(|w| w["label"] == "main").expect("fenêtre main");
        let args: Vec<&str> =
            main["additionalBrowserArgs"].as_str().expect("additionalBrowserArgs sur la fenêtre main").split_whitespace().collect();
        let fonctions: Vec<&str> = args.iter().filter_map(|a| a.strip_prefix("--disable-features=")).collect();
        assert_eq!(fonctions.len(), 1, "une seule liste --disable-features (la dernière gagnerait) : {args:?}");
        for f in ["msWebOOUI", "msPdfOOUI", "msSmartScreenProtection"] {
            assert!(fonctions[0].split(',').any(|x| x == f), "valeur de Tauri {f} perdue : {args:?}");
        }
        for a in ["--autoplay-policy=no-user-gesture-required", "--disable-component-update", "--disable-background-networking"] {
            assert!(args.contains(&a), "{a} manquant : {args:?}");
        }
        let interdits = [
            "--remote-debugging-port",
            "--remote-debugging-pipe",
            "--remote-allow-origins",
            "--disable-web-security",
            "--no-sandbox",
            "--ignore-certificate-errors",
            "--allow-running-insecure-content",
            "--disable-site-isolation-trials",
            "--proxy-server",
            "--proxy-pac-url",
            "--load-extension",
            "--remote-debugging-address",
            "--disable-gpu-sandbox",
        ];
        // Préfixe : attrape aussi les variantes (`--ignore-certificate-errors-spki-list`…).
        let affaiblissants: Vec<&&str> = args.iter().filter(|a| interdits.iter().any(|i| a.starts_with(i))).collect();
        assert!(affaiblissants.is_empty(), "argument qui affaiblit la WebView : {affaiblissants:?}");
    }

    // ---- Dossier de réception : formes UNC de cette machine, chemins illisibles ----

    #[test]
    fn un_chemin_unc_vers_cette_machine_est_ramene_au_lecteur_local() {
        let machine = "PC-JEAN";
        // (chemin saisi ou canonique, chemin local équivalent) — attendus écrits à la main.
        for (unc, local) in [
            (r"\\?\UNC\localhost\C$\Users\jean\Startup", r"C:\Users\jean\Startup"),
            (r"\\localhost\c$\Windows", r"c:\Windows"),
            (r"\\127.0.0.1\D$\Temp", r"D:\Temp"),
            (r"\\127.12.0.9\D$", r"D:\"),
            (r"\\pc-jean\E$\x", r"E:\x"),               // nom de la machine, casse ignorée
            (r"\\PC-JEAN.corp.local\C$\x", r"C:\x"),    // nom qualifié
            (r"\\0--1.ipv6-literal.net\C$\x", r"C:\x"), // ::1
        ] {
            match classer_unc(unc, machine) {
                CibleUnc::LocalLecteur(l) => assert_eq!(l, local, "{unc}"),
                _ => panic!("{unc} doit être reconnu comme un partage de CETTE machine"),
            }
        }
        // Partage local qui n'est pas un lecteur administratif : on ne sait pas où il mène.
        assert!(matches!(classer_unc(r"\\localhost\docs\recus", machine), CibleUnc::LocalInconnu));
    }

    #[test]
    fn un_chemin_ordinaire_ou_vers_une_autre_machine_n_est_pas_local() {
        let machine = "PC1";
        for chemin in [
            r"\\nas01\partage\recus",
            r"\\?\UNC\nas01\users$\jean\Downloads", // redirection de dossiers d'entreprise : légitime
            r"\\pc10\C$\x", // commence comme le nom de la machine, mais c'est UNE AUTRE machine
            r"\\pc1x.corp\C$\x",
        ] {
            assert!(matches!(classer_unc(chemin, machine), CibleUnc::Distant), "{chemin}");
        }
        for chemin in [r"C:\Users\jean", r"\\?\C:\Users\jean", r"D:\recus", r"\\.\C:\x"] {
            assert!(matches!(classer_unc(chemin, machine), CibleUnc::NonUnc), "{chemin}");
        }
    }

    #[test]
    fn la_comparaison_de_dossiers_ignore_la_casse_et_respecte_les_frontieres() {
        assert!(est_sous(r"C:\Windows", r"C:\Windows"));
        assert!(est_sous(r"c:\WINDOWS\System32", r"C:\Windows"));
        assert!(est_sous(r"\\?\C:\Windows\Temp", r"C:\Windows\"));
        assert!(est_sous(r"\\.\C:\Windows\x", r"C:\Windows"));
        assert!(est_sous("C:/Windows/x", r"C:\Windows"));
        assert!(!est_sous(r"C:\Windows2", r"C:\Windows"), "un dossier VOISIN n'est pas sous le dossier");
        assert!(!est_sous(r"C:\Users\jean", r"C:\Windows"));
        assert!(!est_sous(r"C:\Windows", ""), "un dossier interdit vide n'interdit rien");
    }

    /// RÉGRESSION : `\\localhost\C$\Windows` se canonicalisait en `\\?\UNC\localhost\C$\Windows` (ou
    /// échouait, ce qui valait « autorisé »), jamais « sous » `\\?\C:\Windows` : la liste des dossiers
    /// interdits se contournait par le partage administratif de la machine elle-même.
    #[test]
    fn un_partage_administratif_local_ne_contourne_pas_les_dossiers_interdits() {
        let Ok(sr) = std::env::var("SystemRoot") else { return };
        if sr.len() < 4 || sr.as_bytes()[1] != b':' {
            return;
        }
        let alias = format!(r"\\localhost\{}$\{}\System32", &sr[..1], &sr[3..]);
        assert!(dossier_interdit(std::path::Path::new(&alias)), "{alias}");
    }

    /// RÉGRESSION : un chemin qui ne se canonicalisait pas valait « autorisé » (échec ouvert).
    /// Un dossier encore inexistant mais situé sous un dossier interdit y serait créé plus tard.
    #[test]
    fn un_dossier_inexistant_sous_un_dossier_interdit_est_refuse() {
        let Ok(sr) = std::env::var("SystemRoot") else { return };
        let futur = std::path::Path::new(&sr).join("gl-dossier-qui-n-existe-pas");
        assert!(!futur.exists());
        assert!(dossier_interdit(&futur), "créé plus tard, il serait sous Windows");
    }

    /// Garde contre l'excès inverse : une clé USB débranchée (dossier absent, mais ordinaire) ne
    /// doit pas être traitée comme interdite — sinon son dossier de réception serait perdu.
    #[test]
    fn un_dossier_inexistant_ordinaire_reste_accepte() {
        let absent = std::env::temp_dir().join("gl-cle-usb-debranchee");
        let _ = std::fs::remove_dir_all(&absent);
        assert!(!dossier_interdit(&absent));
    }

    // ---- Couche 5 : commandes du masque jetable ----

    use crate::dossier_de_test::DossierDeTest;

    /// L'import ne lit qu'un fichier DÉPOSÉ (ou inscrit par le crochet de développement) : jamais un
    /// fichier reçu, jamais un chemin inconnu.
    #[test]
    fn p9_import_exige_un_fichier_depose() {
        let d = DossierDeTest::neuf("gl-p9-import-depose");
        let depose = fichier(&d.0, "depose.glmasque");
        let inscrit = fichier(&d.0, "inscrit.glmasque");
        let recu = fichier(&d.0, "recu.glmasque");
        let inconnu = fichier(&d.0, "inconnu.glmasque");
        let deposes = DroppedPaths::default();
        deposes.remember(std::slice::from_ref(&depose));
        let dev = super::DepotsDev::default();
        super::deposer_dev(&dev, true, inscrit.to_str().unwrap()).unwrap();
        let settings = crate::net::Settings::default();
        settings.note_received(&recu);
        // Témoin : la règle des autres commandes (fichiers reçus admis) accepte bien ce fichier reçu.
        let par_recus = |p: &std::path::Path| settings.was_received(p);
        assert_eq!(chemin_autorise(recu.to_str().unwrap(), &deposes, par_recus), Ok(recu.canonicalize().unwrap()));
        // La règle de l'import, celle que la commande appelle : le même fichier est refusé.
        assert_eq!(super::chemin_d_import(depose.to_str().unwrap(), &deposes, &dev), Ok(depose.canonicalize().unwrap()));
        assert_eq!(super::chemin_d_import(inscrit.to_str().unwrap(), &deposes, &dev), Ok(inscrit.canonicalize().unwrap()));
        assert!(super::chemin_d_import(recu.to_str().unwrap(), &deposes, &dev).is_err(), "fichier reçu accepté pour l'import");
        assert!(super::chemin_d_import(inconnu.to_str().unwrap(), &deposes, &dev).is_err(), "fichier inconnu accepté pour l'import");
        // La commande juge le chemin par cette règle, et ne consulte pas les fichiers reçus.
        let src = include_str!("main.rs");
        let i = src.find("async fn masque_importer(").expect("masque_importer");
        let corps = &src[i..i + src[i..].find("\n}").unwrap()];
        assert!(corps.contains("chemin_d_import(&chemin, deposes.inner(), dev.inner())"), "masque_importer doit juger le chemin par chemin_d_import");
        assert!(!corps.contains("was_received") && !corps.contains("chemin_autorise("), "masque_importer contourne chemin_d_import");
    }

    /// Hors crochets : refus, rien d'inscrit. Avec : chemin canonique inscrit dans DepotsDev, jamais dans
    /// DroppedPaths. Fichier absent : « fichier introuvable : ».
    #[test]
    fn p9_deposer_dev_refuse_hors_crochets() {
        let d = DossierDeTest::neuf("gl-p9-deposer-dev");
        let f = fichier(&d.0, "moitie.glmasque");
        let dev = super::DepotsDev::default();
        assert_eq!(super::deposer_dev(&dev, false, f.to_str().unwrap()), Err("commande réservée aux tests de développement".to_string()));
        assert!(dev.0.lock().unwrap().is_empty(), "inscrit hors crochets");
        assert_eq!(super::deposer_dev(&dev, true, f.to_str().unwrap()), Ok(()));
        assert!(dev.0.lock().unwrap().contains(&f.canonicalize().unwrap()), "chemin canonique absent");
        let absent = d.0.join("absent.glmasque");
        let e = super::deposer_dev(&dev, true, absent.to_str().unwrap()).unwrap_err();
        assert!(e.starts_with("fichier introuvable : "), "{e}");
        // Ni la fonction ni la commande ne touchent au registre des dépôts réels.
        let src = include_str!("main.rs");
        for f in ["fn deposer_dev(", "fn masque_deposer_dev("] {
            let i = src.find(f).unwrap_or_else(|| panic!("{f} introuvable"));
            let corps = &src[i..i + src[i..].find("\n}").unwrap()];
            assert!(!corps.contains("DroppedPaths"), "{f} touche à DroppedPaths");
        }
    }

    #[test]
    fn p9_lire_ami_refuse_un_code_invalide() {
        let id = iroh::SecretKey::from_bytes(&[7u8; 32]).public();
        for code in ["", "abc", &id.to_string()[..20]] {
            assert_eq!(super::lire_ami(code), Err("code d'ami invalide".to_string()), "{code:?}");
        }
        assert_eq!(super::lire_ami(&format!("  {id}\t")), Ok(*id.as_bytes()));
    }

    /// Clés camelCase du contrat avec l'interface, exactement.
    #[test]
    fn p9_etat_ui_serialise_au_contrat() {
        use std::collections::BTreeSet;
        fn cles(v: serde_json::Value) -> BTreeSet<String> {
            v.as_object().expect("objet").keys().cloned().collect()
        }
        let etat = crate::masque::EtatUi {
            statut: "complet",
            raison: None,
            exiger: true,
            reste_envoi: 1,
            messages: 2,
            annonces: 3,
            qualite: 1,
            role: Some("createur"),
            tpm: Some(true),
        };
        let attendu: BTreeSet<String> =
            ["statut", "raison", "exiger", "resteEnvoi", "messages", "annonces", "qualite", "role", "tpm"].map(String::from).into();
        assert_eq!(cles(serde_json::to_value(&etat).unwrap()), attendu);
        let s = crate::masque::transfert::SupportAmovible { racine: "E:\\".into(), nom: "CLÉ".into(), libre: 9, serie: 7 };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(cles(v.clone()), ["racine", "nom", "libre", "serie"].map(String::from).into());
        assert_eq!(v["racine"], "E:\\");
        assert_eq!(v["serie"], 7);
    }

    // ---- Couche 7 : clés hors des pages verrouillées ----

    /// Une ligne par page, ni perdue ni répétée, que le refus ait précédé la page ou non.
    #[test]
    fn un_refus_de_verrou_se_dit_une_fois_a_chaque_page() {
        use std::future::Future;
        for avant_la_page in [true, false] {
            let (refus, page, dits) = (tokio::sync::SetOnce::new(), tokio::sync::Notify::new(), std::cell::Cell::new(0));
            let mut tache = std::pin::pin!(super::dire_le_refus_de_verrou(async { *refus.wait().await }, &page, |_| dits.set(dits.get() + 1)));
            let mut avancer = || {
                let _ = tache.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
                dits.get()
            };
            if avant_la_page {
                refus.set("avis").unwrap();
                assert_eq!(avancer(), 0, "dit avant que la page écoute : perdu");
                page.notify_one();
            } else {
                page.notify_one();
                assert_eq!(avancer(), 0);
                refus.set("avis").unwrap();
            }
            assert_eq!((avancer(), avancer()), (1, 1));
            page.notify_one(); // page rechargée
            assert_eq!((avancer(), avancer()), (2, 2));
        }
    }
}
