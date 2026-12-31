//! Dossier temporaire propre à un test, supprimé à la fin même si le test échoue : la garde tombe
//! aussi pendant le déroulement d'une panique.

use std::path::{Path, PathBuf};

pub(crate) struct DossierDeTest(pub(crate) PathBuf);

impl DossierDeTest {
    /// Dossier neuf et vide sous le dossier temporaire, au nom suivi d'un tirage.
    pub(crate) fn neuf(nom: &str) -> Self {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let d = std::env::temp_dir().join(format!("{nom}-{}", u64::from_le_bytes(n)));
        std::fs::create_dir_all(&d).unwrap();
        DossierDeTest(d)
    }

    /// Prend en charge un dossier déjà créé par une aide de test.
    pub(crate) fn garder(d: &Path) -> Self {
        DossierDeTest(d.to_path_buf())
    }
}

impl Drop for DossierDeTest {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Rejoue un test dans un processus enfant dont le profil Windows est `profil` : Windows déplie les dossiers de l'utilisateur à
/// partir d'USERPROFILE. Rend ce profil dans l'enfant ; dans le parent, rien, une fois l'enfant sorti sans échec.
#[cfg(windows)]
pub(crate) fn dans_le_profil(module: &str, test: &str, profil: &Path) -> Option<PathBuf> {
    const ENFANT: &str = "GL_ESSAI_DANS_LE_PROFIL";
    if let Some(p) = std::env::var_os(ENFANT) {
        return Some(p.into());
    }
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args([&format!("{}::{test}", module.split_once("::").unwrap().1), "--exact"])
        .env(ENFANT, profil)
        .env("USERPROFILE", profil)
        .env_remove("GHOSTLINK_PROFIL_DEV")
        .output()
        .unwrap();
    let dit = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success() && dit.contains("1 passed"), "{dit}");
    None
}

/// Une jonction (un raccourci de dossier que Windows suit) de `chemin` vers `cible`.
#[cfg(windows)]
pub(crate) fn jonction(chemin: &Path, cible: &Path) {
    let o = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(chemin).arg(cible).output().unwrap();
    assert!(o.status.success(), "jonction non créée");
}

/// Une jonction dont la cible n'existe plus : l'entrée est là, ce qu'elle désigne non.
#[cfg(windows)]
pub(crate) fn lien_rompu(chemin: &Path) {
    let cible = chemin.with_extension("cible");
    std::fs::create_dir_all(&cible).unwrap();
    jonction(chemin, &cible);
    std::fs::remove_dir(&cible).unwrap();
    assert!(!chemin.exists() && std::fs::symlink_metadata(chemin).is_ok());
}

/// La racine d'un lecteur qui n'existe pas sur ce PC, comme celle d'un disque débranché ou d'un partage pas encore
/// remonté.
#[cfg(windows)]
pub(crate) fn lecteur_absent() -> PathBuf {
    let mut racines = ('D'..='Z').rev().map(|l| PathBuf::from(format!("{l}:\\")));
    racines.find(|r| std::fs::symlink_metadata(r).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)).expect("aucune lettre de lecteur libre")
}

/// Tient `chemin` ouvert sans rien partager, comme un antivirus ou une sauvegarde : tant que le fichier
/// rendu vit, personne d'autre ne peut le lire. Trois secondes de patience : un vrai programme peut le tenir un instant.
#[cfg(windows)]
pub(crate) fn verrouiller(chemin: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    let mut essais = 0;
    loop {
        match std::fs::OpenOptions::new().read(true).share_mode(0).open(chemin) {
            Ok(f) => return f,
            Err(e) => assert!(essais < 30, "{chemin:?} : {e}"),
        }
        essais += 1;
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// `lire` aboutit-elle alors que `chemin` est tenu, comme par un antivirus, pendant 250 ms ? Trois chances : sur un PC très
/// chargé, le fil qui relâche le fichier peut se réveiller trop tard pour les quelques essais de l'application.
#[cfg(windows)]
pub(crate) fn malgre_un_verrou_bref(chemin: &Path, lire: impl Fn() -> bool) -> bool {
    (0..3).any(|_| {
        let tenu = verrouiller(chemin);
        let relache = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(250));
            drop(tenu);
        });
        let lu = lire();
        relache.join().unwrap();
        lu
    })
}

#[test]
fn dossier_de_test_supprime_meme_apres_un_echec() {
    let mut chemins = Vec::new();
    let issue = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let d = DossierDeTest::neuf("gl-garde-dossier");
        std::fs::write(d.0.join("f"), b"x").unwrap();
        chemins.push(d.0.clone());
        let pris = std::env::temp_dir().join(format!("gl-garde-dossier-pris-{}", std::process::id()));
        std::fs::create_dir_all(&pris).unwrap();
        let _g = DossierDeTest::garder(&pris);
        chemins.push(pris);
        panic!("échec simulé");
    }));
    assert!(issue.is_err());
    assert_eq!(chemins.len(), 2);
    for c in &chemins {
        assert!(!c.exists(), "{c:?} laissé après l'échec");
    }
}
