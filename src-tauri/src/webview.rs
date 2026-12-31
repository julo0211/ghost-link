//! Couche 7 : ce que la WebView laisse sur le disque, en dehors du coffre.
//!
//! - Quand un processus de Chromium plante, il écrit un vidage mémoire dans
//!   `EBWebView\Crashpad\reports`. Mesuré (WebView2 159) : ce vidage peut contenir le texte
//!   affiché, et aucune option de ligne de commande ne l'empêche. Un fichier vide à la place du
//!   dossier `Crashpad` l'empêche : plus aucun vidage, donc rien à envoyer à Microsoft.
//! - Une clé supprimée du stockage local reste dans ses fichiers (LevelDB), et la saisie automatique
//!   gardait le nom d'affichage (`Web Data`). Quand le carnet entre au coffre, l'UI demande donc une
//!   purge : au lancement suivant, avant que la WebView existe, tout son profil est effacé. Les
//!   préférences d'affichage, sans rien de sensible, sont mises à l'abri puis rendues à l'UI.

use crate::net::{ecrire_atomiquement, effacer_fichier};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Purge demandée : le fichier contient les préférences à rendre après.
const A_PURGER: &str = "webview-a-purger.json";
/// Purge faite : préférences que l'UI n'a pas encore reprises.
const PREFERENCES: &str = "webview-preferences.json";
/// Thème, périphériques audio, serveur ICE : moins de 1 Ko en pratique.
const MAX_PREFERENCES: usize = 64 * 1024;
/// Après un redémarrage de l'app, les processus de l'ancienne WebView tiennent encore son profil.
const ATTENTE_PROFIL: Duration = Duration::from_secs(5);

/// Début du nom des variables par lesquelles WebView2 laisse l'environnement passer devant l'app :
/// dossier du profil, arguments, exécutable et canal du navigateur…
const VARIABLES_WEBVIEW2: &str = "WEBVIEW2_";
/// Où une stratégie Windows impose les mêmes réglages : une clé par réglage, une valeur par application
/// (nom de l'exécutable) ou pour toutes (« * »). WebView2 la lit elle-même, et elle passe devant l'app.
const STRATEGIES_WEBVIEW2: &str = r"Software\Policies\Microsoft\Edge\WebView2";

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Purge {
    pub en_attente: bool,
    pub preferences: Option<String>,
}

/// À appeler avant toute WebView. En build de production, l'environnement ne décide pas de la sienne : un
/// dossier posé pour une autre application est SON profil, que la purge effacerait ; un autre
/// exécutable de navigateur verrait tout ce que l'app affiche. Une stratégie Windows posée par un
/// administrateur, elle, ne s'écarte pas : elle est dite (`avis_de_strategie`).
pub fn ecarter_l_environnement() {
    for nom in variables_a_retirer(std::env::vars_os().map(|(nom, _)| nom), cfg!(debug_assertions)) {
        std::env::remove_var(nom);
    }
}

/// Windows ignore la casse des noms. En développement, rien n'est retiré : le banc d'essai s'en sert.
fn variables_a_retirer(noms: impl Iterator<Item = OsString>, dev: bool) -> Vec<OsString> {
    noms.filter(|nom| !dev && nom.to_string_lossy().to_uppercase().starts_with(VARIABLES_WEBVIEW2)).collect()
}

/// Une stratégie Windows impose-t-elle ce réglage de WebView2 à ghost link ?
pub(crate) fn imposee(reglage: &str) -> bool {
    let cle = format!(r"{STRATEGIES_WEBVIEW2}\{reglage}");
    let posee = |application: &str| crate::machine::strategie_posee(&cle, application);
    let exe = std::env::current_exe().unwrap_or_default();
    posee("*") || exe.file_name().is_some_and(|nom| posee(&nom.to_string_lossy()))
}

/// L'avis à montrer quand une stratégie passe devant l'app : ce qu'elle change pour la vie privée. Le choix du
/// canal du navigateur n'y change rien, il n'est pas dit.
fn avis_de_strategie(imposee: impl Fn(&str) -> bool) -> Option<String> {
    let effets: Vec<&str> = [
        (
            "UserDataFolder",
            "ses données vont dans un dossier où ghost link n'efface pas l'ancienne copie en clair de tes amis et de tes groupes, \
             et n'empêche pas l'écriture de sa mémoire, messages affichés compris, s'il plante",
        ),
        ("AdditionalBrowserArguments", "des options lui sont ajoutées, et certaines peuvent laisser un autre programme lire ce qui est affiché"),
        ("BrowserExecutableFolder", "il est remplacé par celui d'un autre dossier, qui voit tout ce que tu lis et écris"),
    ]
    .into_iter()
    .filter(|(reglage, _)| imposee(reglage))
    .map(|(_, effet)| effet)
    .collect();
    (!effets.is_empty()).then(|| {
        format!(
            "⚠️ Un administrateur de ce PC a changé par une stratégie Windows le navigateur intégré qui affiche ghost link (WebView2) : {}. \
             Si tu ne sais pas pourquoi, demande-le-lui (registre : {STRATEGIES_WEBVIEW2}).",
            effets.join(" ; ")
        )
    })
}

/// Le dossier que Tauri choisirait. En développement seulement, la variable passe devant, comme dans
/// WebView2 : un profil jetable ne doit jamais toucher au stockage local de l'utilisateur.
fn choisir_dossier(propre: PathBuf, variable: Option<OsString>, dev: bool) -> PathBuf {
    variable.filter(|v| dev && !v.is_empty()).map(PathBuf::from).unwrap_or(propre)
}

/// Crée la fenêtre principale décrite par `tauri.conf.json` (`create: false` : Tauri la créerait
/// avant `setup`, donc avant le nettoyage). Rend les avis à montrer.
pub fn creer_fenetre(app: &tauri::App) -> tauri::Result<Vec<String>> {
    let propre = crate::profil::donnees_locales().join(&app.config().identifier);
    let dossier = choisir_dossier(propre, std::env::var_os("WEBVIEW2_USER_DATA_FOLDER"), cfg!(debug_assertions));
    if let Some(texte) = profil_injoignable(&dossier) {
        crate::selecteur::avertir(&texte);
        std::process::exit(1);
    }
    let mut avis = preparer(&dossier_donnees(), &dossier.join("EBWebView"), ATTENTE_PROFIL);
    if !cfg!(debug_assertions) {
        avis.extend(avis_de_strategie(imposee));
    }
    tauri::WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?.data_directory(dossier).build()?;
    Ok(avis)
}

/// Sans son dossier, WebView2 n'ouvre aucune fenêtre : les avis du démarrage n'auraient pas de lecteur, et l'app s'arrêterait
/// sans un mot. Rien n'est repris dans un dossier temporaire : identité, coffre et amis sont sur ce même disque.
fn profil_injoignable(dossier: &Path) -> Option<String> {
    let e = fs::create_dir_all(dossier).err()?;
    Some(format!(
        "ghost link ne peut pas s'ouvrir : son dossier est inaccessible.\n\n{}\n{e}\n\nRebranche le disque, rétablis le réseau ou tes droits sur ce dossier, puis relance ghost link. Rien n'a été modifié.",
        dossier.display()
    ))
}

fn preparer(donnees: &Path, profil: &Path, attente: Duration) -> Vec<String> {
    let mut avis = Vec::new();
    let ecarte = profil.with_extension("purge");
    if donnees.join(A_PURGER).exists() {
        // Le renommage échoue tant qu'un processus tient le profil : jamais d'effacement partiel
        // d'un profil en service. Les préférences sont rendues dès que l'ancien est écarté.
        let r = effacer(&ecarte)
            .and_then(|()| insister(attente, || ignorer_absent(fs::rename(profil, &ecarte))))
            .and_then(|()| insister(attente, || fs::rename(donnees.join(A_PURGER), donnees.join(PREFERENCES))));
        if let Err(e) = r {
            avis.push(format!(
                "L'ancienne copie en clair de tes amis et de tes groupes n'a pas encore pu être effacée ({e}). Ferme toutes les fenêtres de ghost link, puis relance-le : nouvel essai à chaque lancement."
            ));
        }
    }
    if let Err(e) = effacer(&ecarte) {
        avis.push(format!(
            "L'ancien profil de l'interface, qui contient une copie en clair de tes amis et de tes groupes, n'a pas pu être effacé entièrement ({e}). Nouvel essai au prochain lancement. Dossier : {}",
            ecarte.display()
        ));
    }
    if let Err(e) = barrer_les_vidages(profil) {
        avis.push(format!(
            "Si l'interface plante, une copie de sa mémoire, messages affichés compris, peut être écrite sur ce PC et envoyée à Microsoft ({e}). Ferme toutes les fenêtres de ghost link, puis relance-le."
        ));
    }
    avis
}

/// Met un fichier vide là où Crashpad crée son dossier, et efface les vidages déjà écrits.
fn barrer_les_vidages(profil: &Path) -> io::Result<()> {
    let crashpad = profil.join("Crashpad");
    if fs::symlink_metadata(&crashpad).is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    effacer(&crashpad)?;
    fs::create_dir_all(profil)?;
    fs::write(&crashpad, b"")
}

fn insister(attente: Duration, f: impl Fn() -> io::Result<()>) -> io::Result<()> {
    let fin = Instant::now() + attente;
    loop {
        match f() {
            Err(_) if Instant::now() < fin => std::thread::sleep(Duration::from_millis(100)),
            r => return r,
        }
    }
}

fn ignorer_absent(r: io::Result<()>) -> io::Result<()> {
    r.or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
}

/// Écrase et supprime un fichier ou un dossier entier ; absent : rien à faire. Continue après un
/// échec et rend le premier. Un lien ou une jonction est supprimé, jamais suivi.
fn effacer(chemin: &Path) -> io::Result<()> {
    let nature = match fs::symlink_metadata(chemin) {
        Ok(m) => m.file_type(),
        Err(e) => return ignorer_absent(Err(e)),
    };
    if nature.is_symlink() {
        return fs::remove_file(chemin).or_else(|_| fs::remove_dir(chemin));
    }
    if !nature.is_dir() {
        return effacer_fichier(chemin);
    }
    let mut resultat = Ok(());
    for entree in fs::read_dir(chemin)? {
        resultat = resultat.and(entree.and_then(|e| effacer(&e.path())));
    }
    resultat.and_then(|()| fs::remove_dir(chemin))
}

pub fn dossier_donnees() -> PathBuf {
    crate::profil::donnees_locales().join("ghost-link")
}

/// L'UI a mis son carnet au coffre : efface le profil au prochain lancement. Un nouvel appel
/// remplace les préférences gardées.
pub fn demander_purge(donnees: &Path, preferences: &str) -> io::Result<()> {
    if preferences.len() > MAX_PREFERENCES {
        return Err(io::Error::other("préférences trop volumineuses"));
    }
    fs::create_dir_all(donnees)?;
    ecrire_atomiquement(&donnees.join(A_PURGER), preferences.as_bytes())
}

pub fn etat_purge(donnees: &Path) -> io::Result<Purge> {
    let preferences = match fs::read_to_string(donnees.join(PREFERENCES)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        r => Some(r?),
    };
    Ok(Purge { en_attente: donnees.join(A_PURGER).exists(), preferences })
}

/// L'UI a lu ses préférences : elles ne lui seront plus rendues.
pub fn preferences_reprises(donnees: &Path) -> io::Result<()> {
    ignorer_absent(fs::remove_file(donnees.join(PREFERENCES)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un dossier de données et un profil de WebView jetables, avec un ancien carnet en clair.
    struct Banc {
        racine: PathBuf,
        donnees: PathBuf,
        profil: PathBuf,
        ancien: PathBuf,
    }

    impl Banc {
        fn nouveau(nom: &str) -> Self {
            let racine = std::env::temp_dir().join(format!("gl-webview-{nom}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&racine);
            let profil = racine.join("webview").join("EBWebView");
            let ldb = profil.join("Default").join("Local Storage").join("leveldb");
            fs::create_dir_all(&ldb).unwrap();
            fs::write(ldb.join("000003.log"), b"ghostlink_friends=ALICE").unwrap();
            Self { donnees: racine.join("donnees"), ancien: ldb.join("000003.log"), profil, racine }
        }

        fn lancer(&self) -> Vec<String> {
            preparer(&self.donnees, &self.profil, Duration::ZERO)
        }

        /// Tout ce que contient le dossier de la WebView, profil écarté compris.
        fn restes(&self) -> Vec<PathBuf> {
            fn lister(d: &Path) -> Vec<PathBuf> {
                let mut v = Vec::new();
                for e in fs::read_dir(d).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        v.extend(lister(&p));
                    } else {
                        v.push(p);
                    }
                }
                v
            }
            lister(self.profil.parent().unwrap())
        }
    }

    impl Drop for Banc {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.racine);
        }
    }

    /// En production, aucune variable de WebView2 n'atteint la WebView ; en développement, toutes.
    #[test]
    fn en_production_les_variables_de_webview2_sont_retirees() {
        let noms = || {
            ["PATH", "WEBVIEW2_USER_DATA_FOLDER", "webview2_additional_browser_arguments", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_RELEASE_CHANNELS", "MA_WEBVIEW2_", "WEBVIEW2"]
                .map(OsString::from)
                .into_iter()
        };
        assert_eq!(
            variables_a_retirer(noms(), false),
            ["WEBVIEW2_USER_DATA_FOLDER", "webview2_additional_browser_arguments", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_RELEASE_CHANNELS"],
            "Windows ignore la casse des noms de variables"
        );
        assert_eq!(variables_a_retirer(noms(), true), Vec::<OsString>::new());
    }

    /// Une variable posée pour une autre application désigne SON profil : ghost link l'effacerait à
    /// la purge et y bloquerait les vidages. En développement, le banc d'essai s'en sert.
    #[test]
    fn en_production_le_profil_est_toujours_celui_de_l_app() {
        let (propre, autre) = (PathBuf::from(r"C:\Local\ghost link"), PathBuf::from(r"D:\profil d'une autre application"));
        assert_eq!(choisir_dossier(propre.clone(), Some(autre.clone().into()), false), propre);
        assert_eq!(choisir_dossier(propre.clone(), Some(autre.clone().into()), true), autre);
        for absente in [None, Some(OsString::new())] {
            assert_eq!(choisir_dossier(propre.clone(), absente, true), propre);
        }
    }

    /// Une stratégie Windows passe devant l'application, qui ne peut pas l'écarter comme une variable : elle dit
    /// ce que chacune change pour la vie privée, et rien de ce qui n'est pas posé.
    #[test]
    fn une_strategie_windows_imposee_a_la_webview_est_dite() {
        let avis = |posees: &[&str]| avis_de_strategie(|reglage| posees.contains(&reglage));
        assert_eq!(avis(&[]), None, "aucune stratégie, aucun avis");
        let effets = [
            ("UserDataFolder", "copie en clair de tes amis et de tes groupes"),
            ("AdditionalBrowserArguments", "laisser un autre programme lire"),
            ("BrowserExecutableFolder", "voit tout ce que tu lis et écris"),
        ];
        for (reglage, effet) in effets {
            let a = avis(&[reglage]).unwrap_or_else(|| panic!("{reglage} : rien n'est dit"));
            assert!(a.contains("administrateur") && a.contains(effet), "{reglage} : {a}");
            for (autre, son_effet) in effets.iter().filter(|(r, _)| *r != reglage) {
                assert!(!a.contains(son_effet), "{autre} n'est pas posé : {a}");
            }
        }
        let tout = avis(&effets.map(|(reglage, _)| reglage)).unwrap();
        assert!(effets.iter().all(|(_, effet)| tout.contains(effet)), "{tout}");
        // Lue au démarrage d'une version de production ; en développement, le banc d'essai règle sa WebView.
        let source = include_str!("webview.rs");
        let creation = &source[source.find("pub fn creer_fenetre(").unwrap()..];
        let creation = &creation[..creation.find("\n}").unwrap()];
        let lecture = creation.find("avis.extend(avis_de_strategie(imposee))").expect("la stratégie n'est pas lue");
        assert!(creation[..lecture].trim_end().ends_with("if !cfg!(debug_assertions) {"), "lue aussi en développement");
    }

    /// Sans son dossier, WebView2 n'ouvre aucune fenêtre : le lancement s'arrête en le disant, sans rien écrire ailleurs.
    #[cfg(windows)]
    #[test]
    fn un_profil_injoignable_se_dit_au_lancement() {
        let b = Banc::nouveau("injoignable");
        let neuf = b.racine.join("Local").join("computer.ghostlink.app");
        assert_eq!(profil_injoignable(&neuf), None);
        assert!(neuf.is_dir(), "premier lancement : le dossier est créé");
        let absent = crate::dossier_de_test::lecteur_absent().join("computer.ghostlink.app");
        let dit = profil_injoignable(&absent).expect("un arrêt muet");
        assert!(dit.contains(&absent.display().to_string()) && dit.contains("relance"), "{dit}");
        // `creer_fenetre` demande l'application lancée : on lit qu'elle le demande, et avant de toucher au profil.
        let source = include_str!("webview.rs");
        let creation = &source[source.find("pub fn creer_fenetre(").unwrap()..];
        let arret = creation.find("crate::selecteur::avertir(&texte);\n        std::process::exit(1);").expect("l'arrêt est redevenu muet");
        assert!(creation[..arret].trim_end().ends_with("if let Some(texte) = profil_injoignable(&dossier) {"), "arrêté sans raison");
        assert!(arret < creation.find("preparer(").unwrap(), "le profil est purgé avant");
    }

    #[test]
    fn p7_la_purge_efface_le_profil_et_rend_les_preferences() {
        let b = Banc::nouveau("purge");
        assert_eq!(b.lancer(), Vec::<String>::new());
        assert!(b.ancien.exists(), "rien n'est purgé sans demande");

        demander_purge(&b.donnees, r#"{"ghostlink_theme":"dark"}"#).unwrap();
        demander_purge(&b.donnees, r#"{"ghostlink_theme":"light"}"#).unwrap();
        let e = etat_purge(&b.donnees).unwrap();
        assert!(e.en_attente && e.preferences.is_none(), "pas avant le prochain lancement");
        assert!(b.ancien.exists());

        assert_eq!(b.lancer(), Vec::<String>::new());
        assert_eq!(b.restes(), [b.profil.join("Crashpad")], "ni profil, ni profil écarté");
        let e = etat_purge(&b.donnees).unwrap();
        assert!(!e.en_attente);
        assert_eq!(e.preferences.as_deref(), Some(r#"{"ghostlink_theme":"light"}"#));
        // Rendues à chaque lancement tant que l'UI ne les a pas reprises, puis plus jamais.
        assert_eq!(b.lancer(), Vec::<String>::new());
        assert!(etat_purge(&b.donnees).unwrap().preferences.is_some());
        preferences_reprises(&b.donnees).unwrap();
        preferences_reprises(&b.donnees).unwrap();
        assert!(etat_purge(&b.donnees).unwrap().preferences.is_none());
    }

    /// Une autre fenêtre de ghost link tient le profil : rien n'est effacé à moitié, la demande reste.
    #[cfg(windows)]
    #[test]
    fn p7_un_profil_en_service_n_est_pas_purge() {
        use std::os::windows::fs::OpenOptionsExt;
        let b = Banc::nouveau("service");
        demander_purge(&b.donnees, "{}").unwrap();
        let tenu = fs::OpenOptions::new().read(true).share_mode(1).open(&b.ancien).unwrap();
        let avis = b.lancer();
        assert!(avis.len() == 1 && avis[0].contains("nouvel essai à chaque lancement"), "{avis:?}");
        assert_eq!(fs::read(&b.ancien).unwrap(), b"ghostlink_friends=ALICE");
        assert!(etat_purge(&b.donnees).unwrap().en_attente);
        drop(tenu);
        assert_eq!(b.lancer(), Vec::<String>::new());
        assert!(!b.ancien.exists() && !etat_purge(&b.donnees).unwrap().en_attente);
    }

    /// Redémarrage de l'app : les processus de l'ancienne WebView lâchent le profil un peu après.
    #[cfg(windows)]
    #[test]
    fn p7_la_purge_attend_la_fin_de_l_ancienne_webview() {
        use std::os::windows::fs::OpenOptionsExt;
        let b = Banc::nouveau("attente");
        demander_purge(&b.donnees, "{}").unwrap();
        let tenu = fs::OpenOptions::new().read(true).share_mode(1).open(&b.ancien).unwrap();
        let fin = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(tenu);
        });
        assert_eq!(preparer(&b.donnees, &b.profil, Duration::from_secs(30)), Vec::<String>::new());
        assert!(!b.ancien.exists());
        fin.join().unwrap();
    }

    #[test]
    fn p7_un_effacement_interrompu_reprend_au_lancement_suivant() {
        let b = Banc::nouveau("reprise");
        fs::rename(&b.profil, b.profil.with_extension("purge")).unwrap();
        assert_eq!(b.lancer(), Vec::<String>::new());
        assert_eq!(b.restes(), [b.profil.join("Crashpad")]);
    }

    /// Crashpad ne peut plus créer son dossier ; les vidages déjà écrits sont effacés.
    #[test]
    fn p7_un_plantage_de_l_interface_n_ecrit_plus_de_vidage() {
        let b = Banc::nouveau("vidages");
        let reports = b.profil.join("Crashpad").join("reports");
        fs::create_dir_all(&reports).unwrap();
        fs::write(reports.join("a.dmp"), b"message affiche").unwrap();
        for _ in 0..2 {
            assert_eq!(b.lancer(), Vec::<String>::new());
            assert!(b.profil.join("Crashpad").is_file());
            assert!(fs::create_dir_all(&reports).is_err());
        }
        assert!(b.ancien.exists(), "le reste du profil n'est pas touché");
    }

    /// Un lien planté dans le profil ne fait effacer ni le dossier qu'il désigne, ni son contenu.
    #[cfg(windows)]
    #[test]
    fn p7_l_effacement_ne_suit_pas_les_jonctions() {
        let b = Banc::nouveau("jonction");
        let ailleurs = b.racine.join("ailleurs");
        fs::create_dir_all(&ailleurs).unwrap();
        fs::write(ailleurs.join("photo.jpg"), b"intact").unwrap();
        for lien in [b.profil.join("Default").join("lien"), b.profil.join("Crashpad")] {
            let o = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&lien).arg(&ailleurs).output().unwrap();
            assert!(o.status.success() && lien.join("photo.jpg").exists(), "jonction non créée");
        }
        demander_purge(&b.donnees, "{}").unwrap();
        assert_eq!(b.lancer(), Vec::<String>::new());
        assert_eq!(b.restes(), [b.profil.join("Crashpad")]);
        assert_eq!(fs::read(ailleurs.join("photo.jpg")).unwrap(), b"intact");
    }

    /// Une entrée qui ne s'efface pas n'arrête pas l'effacement des autres, et l'erreur rendue est
    /// la sienne (le premier échec, montré à l'utilisateur), pas un « dossier non vide ».
    #[cfg(windows)]
    #[test]
    fn p7_un_echec_d_effacement_n_epargne_pas_le_reste_et_se_dit() {
        use std::os::windows::fs::OpenOptionsExt;
        let b = Banc::nouveau("echec");
        let d = b.racine.join("a-effacer");
        fs::create_dir_all(d.join("c")).unwrap();
        // NTFS énumère dans l'ordre des noms : l'entrée tenue vient en premier.
        for f in [d.join("a.log"), d.join("b.log"), d.join("c").join("d.log")] {
            fs::write(&f, b"ghostlink_friends=ALICE").unwrap();
        }
        let tenu = fs::OpenOptions::new().read(true).share_mode(1).open(d.join("a.log")).unwrap();
        let e = effacer(&d).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(32), "l'erreur rendue est celle de l'entrée tenue : {e}");
        assert!(!d.join("b.log").exists() && !d.join("c").exists(), "les autres entrées sont effacées");
        assert_eq!(fs::read(d.join("a.log")).unwrap(), b"ghostlink_friends=ALICE");
        drop(tenu);
        effacer(&d).unwrap();
        assert!(!d.exists());
    }

    #[test]
    fn p7_des_preferences_demesurees_sont_refusees() {
        let b = Banc::nouveau("taille");
        assert!(demander_purge(&b.donnees, &"x".repeat(MAX_PREFERENCES + 1)).is_err());
        assert!(!etat_purge(&b.donnees).unwrap().en_attente);
    }
}
