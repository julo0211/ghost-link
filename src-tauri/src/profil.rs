//! Emplacement des données de l'app (identité, réglages, contrôle d'accès).
//!
//! En build de DÉVELOPPEMENT seulement, la variable `GHOSTLINK_PROFIL_DEV=<dossier>` redirige
//! toutes ces données sous `<dossier>` : deux instances locales ont alors deux identités jetables,
//! et les tests de bout en bout ne touchent jamais l'identité de l'utilisateur. Le code est absent
//! d'une build de production (`debug_assertions`).

use std::path::PathBuf;

/// Les dossiers de l'utilisateur, même s'ils ne répondent pas (partage coupé, disque débranché). `dirs` vérifie qu'ils sont là et
/// n'en rendrait alors aucun : l'app se croirait à son premier lancement, sans ami ni filtre, dans le dossier temporaire.
#[cfg(windows)]
mod systeme {
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_RoamingAppData, SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY};

    fn dossier(id: windows::core::GUID) -> Option<PathBuf> {
        // SAFETY : `id` vit pendant l'appel ; le texte rendu, fini par un zéro, est copié avant d'être libéré.
        unsafe {
            let nom = SHGetKnownFolderPath(&id, KF_FLAG_DONT_VERIFY, HANDLE::default()).ok()?;
            let chemin = PathBuf::from(std::ffi::OsString::from_wide(nom.as_wide()));
            CoTaskMemFree(Some(nom.0 as *const core::ffi::c_void));
            Some(chemin)
        }
    }
    pub fn roaming() -> Option<PathBuf> {
        dossier(FOLDERID_RoamingAppData)
    }
    pub fn local() -> Option<PathBuf> {
        dossier(FOLDERID_LocalAppData)
    }
    pub fn telechargements() -> Option<PathBuf> {
        dossier(FOLDERID_Downloads)
    }
}
#[cfg(not(windows))]
mod systeme {
    pub use dirs::{data_dir as roaming, data_local_dir as local, download_dir as telechargements};
}
pub use systeme::{local as local_reel, roaming as roaming_reel, telechargements};

#[cfg(debug_assertions)]
fn profil_dev() -> Option<PathBuf> {
    std::env::var_os("GHOSTLINK_PROFIL_DEV")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Données de l'app dans Roaming (réglages, contrôle d'accès).
pub fn donnees_roaming() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(p) = profil_dev() {
        return p.join("roaming");
    }
    roaming_reel().unwrap_or_else(std::env::temp_dir)
}

/// Données de l'app dans Local (identité, coffre, masques, WebView).
pub fn donnees_locales() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(p) = profil_dev() {
        return p.join("local");
    }
    local_reel().unwrap_or_else(std::env::temp_dir)
}

/// Vrai seulement dans une build de développement lancée avec `GHOSTLINK_PROFIL_DEV` : sert à
/// alléger ce qui n'a de sens qu'avec de vraies données (Argon2id du coffre).
pub fn profil_jetable() -> bool {
    #[cfg(debug_assertions)]
    {
        profil_dev().is_some()
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

#[cfg(all(test, windows))]
mod tests {
    use crate::dossier_de_test::{dans_le_profil, lecteur_absent};

    /// Profil sur un disque débranché ou un partage coupé : l'app s'y croyait à son premier lancement, sans ami ni filtre, dans le
    /// dossier temporaire.
    #[test]
    fn un_profil_injoignable_n_est_pas_un_premier_lancement() {
        let absent = lecteur_absent().join("gl");
        let Some(la) = dans_le_profil(module_path!(), "un_profil_injoignable_n_est_pas_un_premier_lancement", &absent) else { return };
        let (roaming, local) = (la.join(r"AppData\Roaming\ghost-link"), la.join(r"AppData\Local\ghost-link"));
        for (p, attendu) in [
            (crate::net::identity_path(), local.join("identity.key")),
            (crate::net::legacy_identity_path(), roaming.join("identity.key")),
            (crate::net::chemin_acces(), roaming.join("access.json")),
            (crate::reglages::chemin(), roaming.join("securite.json")),
        ] {
            assert!(p == attendu && !crate::crypto::coffre::rien_ici(&p), "{p:?}, attendu {attendu:?}");
        }
        // Pas de chemin attendu ici : l'utilisateur de ce PC a pu déplacer Téléchargements.
        let recus = super::telechargements().expect("dossier Téléchargements perdu");
        assert_eq!(crate::net::get_download_dir(&Default::default()), recus.to_string_lossy());
    }
}
