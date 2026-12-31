//! Sélecteur de fichier NATIF (`IFileOpenDialog`), ouvert par Rust.
//!
//! Un fichier n'est envoyé que si l'utilisateur l'a désigné par un geste (main.rs, `DroppedPaths`) :
//! glissé sur la fenêtre, ou choisi ici. La boîte vit sur un fil à elle, en appartement COM STA
//! (exigé par le shell), modale sur la fenêtre principale : ni un fil tokio ni la boucle
//! d'événements ne sont bloqués pendant que l'utilisateur choisit. Une seule boîte à la fois.
//!
//! La même boîte, en mode DOSSIER, choisit le dossier de réception (`choisir_dossier`) : la vue
//! n'envoie plus aucun chemin de dossier (juger un `\\hôte\partage` tapé dans la vue contactait
//! l'hôte en SMB avant toute décision). Les deux modes partagent la même garde.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static OUVERTE: AtomicBool = AtomicBool::new(false);

pub const DEJA_OUVERTE: &str = "une fenêtre de choix de fichier est déjà ouverte : termine-la d'abord";

/// Place de LA boîte ouverte, rendue quand le fil se termine, panique comprise.
///
/// Pas de cadence entre deux boîtes : une vue compromise maîtrise déjà toute
/// l'interface, et une boîte ne lui donne aucun chemin ; seul l'utilisateur en choisit un.
struct BoiteOuverte;

impl BoiteOuverte {
    fn prendre() -> Option<Self> {
        OUVERTE.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).ok().map(|_| BoiteOuverte)
    }
}

impl Drop for BoiteOuverte {
    fn drop(&mut self) {
        OUVERTE.store(false, Ordering::SeqCst);
    }
}

/// Ce que la boîte fait choisir.
#[derive(Clone, Copy)]
enum Mode {
    Fichier,
    Dossier,
}

/// Ouvre la boîte de choix de FICHIER, modale sur la fenêtre `proprietaire` (HWND brut ; 0 = sans
/// propriétaire). `Ok(None)` : l'utilisateur a annulé.
pub async fn choisir(proprietaire: isize) -> Result<Option<PathBuf>, String> {
    ouvrir(Mode::Fichier, proprietaire).await
}

/// Ouvre la boîte de choix de DOSSIER (dossier de réception). Même garde, mêmes règles.
pub async fn choisir_dossier(proprietaire: isize) -> Result<Option<PathBuf>, String> {
    ouvrir(Mode::Dossier, proprietaire).await
}

async fn ouvrir(mode: Mode, proprietaire: isize) -> Result<Option<PathBuf>, String> {
    let garde = BoiteOuverte::prendre().ok_or(DEJA_OUVERTE)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("choix-fichier".into())
        .spawn(move || {
            let _garde = garde;
            let _ = tx.send(boite(mode, proprietaire));
        })
        .map_err(|e| format!("fenêtre de choix de fichier impossible : {e}"))?;
    rx.await.map_err(|_| "fenêtre de choix de fichier interrompue".to_string())?
}

#[cfg(windows)]
fn boite(mode: Mode, proprietaire: isize) -> Result<Option<PathBuf>, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows::core::{HRESULT, HSTRING};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FILEOPENDIALOGOPTIONS, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST,
        FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };

    /// COM ouvert sur ce fil, refermé à la sortie (après les objets COM, déclarés plus bas).
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }

    let echec = |etape: &str, e: windows::core::Error| format!("fenêtre de choix de fichier : {etape} ({e})");
    unsafe {
        CoInitializeEx(None, COINIT(COINIT_APARTMENTTHREADED.0 | COINIT_DISABLE_OLE1DDE.0))
            .ok()
            .map_err(|e| echec("COM", e))?;
        let _com = Com;
        let boite: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).map_err(|e| echec("création", e))?;
        let options = boite.GetOptions().map_err(|e| echec("options", e))?;
        let communes = FOS_FORCEFILESYSTEM.0 | FOS_PATHMUSTEXIST.0 | FOS_NOCHANGEDIR.0 | FOS_DONTADDTORECENT.0;
        let (voulues, titre) = match mode {
            Mode::Fichier => (communes | FOS_FILEMUSTEXIST.0, "Choisir un fichier à envoyer"),
            Mode::Dossier => (communes | FOS_PICKFOLDERS.0, "Choisir le dossier de réception"),
        };
        boite.SetOptions(FILEOPENDIALOGOPTIONS(options.0 | voulues)).map_err(|e| echec("options", e))?;
        boite.SetTitle(&HSTRING::from(titre)).map_err(|e| echec("titre", e))?;
        if let Err(e) = boite.Show(HWND(proprietaire as *mut core::ffi::c_void)) {
            if e.code() == HRESULT::from_win32(ERROR_CANCELLED.0) {
                return Ok(None);
            }
            return Err(echec("affichage", e));
        }
        let element = boite.GetResult().map_err(|e| echec("résultat", e))?;
        let nom = element.GetDisplayName(SIGDN_FILESYSPATH).map_err(|e| echec("chemin", e))?;
        let chemin = PathBuf::from(std::ffi::OsString::from_wide(nom.as_wide()));
        CoTaskMemFree(Some(nom.0 as *const core::ffi::c_void));
        Ok(Some(chemin))
    }
}

/// Un message de Windows, pour ce qui empêche la fenêtre de l'app de s'ouvrir. Rend la main quand il est fermé.
pub fn avertir(texte: &str) {
    #[cfg(windows)]
    unsafe {
        use windows::core::{w, HSTRING};
        use windows::Win32::{Foundation::HWND, UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK}};
        MessageBoxW(HWND::default(), &HSTRING::from(texte), w!("ghost link"), MB_OK | MB_ICONERROR);
    }
    #[cfg(not(windows))]
    eprintln!("{texte}");
}

#[cfg(not(windows))]
fn boite(mode: Mode, _proprietaire: isize) -> Result<Option<PathBuf>, String> {
    match mode {
        Mode::Fichier => Err("le choix de fichier n'existe que sous Windows : glisse le fichier sur la fenêtre".into()),
        Mode::Dossier => Err("le choix du dossier de réception n'existe que sous Windows".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La place de LA boîte est un état global : les tests qui la prennent passent un par un.
    static UN_A_LA_FOIS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Une seule boîte à la fois, et la place se libère même si le fil s'arrête en route.
    #[test]
    fn po_g_une_seule_boite_a_la_fois() {
        let _tour = UN_A_LA_FOIS.lock().unwrap_or_else(|e| e.into_inner());
        let g = BoiteOuverte::prendre().expect("première boîte");
        assert!(BoiteOuverte::prendre().is_none(), "deux boîtes ouvertes en même temps");
        let r = tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(choisir(0));
        assert_eq!(r, Err(DEJA_OUVERTE.to_string()));
        drop(g);
        let fil = std::thread::spawn(|| {
            let _g = BoiteOuverte::prendre().expect("libérée");
            panic!("fil arrêté en route");
        });
        assert!(fil.join().is_err());
        assert!(BoiteOuverte::prendre().is_some(), "place non rendue après une panique");
    }

    /// La boîte de choix de DOSSIER partage la garde du sélecteur de fichier : pendant qu'une boîte
    /// (l'une ou l'autre) est ouverte, la seconde est refusée avec le même texte visible.
    #[test]
    fn po_k_la_boite_de_dossier_partage_la_garde_du_selecteur_de_fichier() {
        let _tour = UN_A_LA_FOIS.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let g = BoiteOuverte::prendre().expect("boîte de fichier ouverte");
        assert_eq!(rt.block_on(choisir_dossier(0)), Err(DEJA_OUVERTE.to_string()));
        assert_eq!(rt.block_on(choisir(0)), Err(DEJA_OUVERTE.to_string()));
        drop(g);
        assert!(BoiteOuverte::prendre().is_some(), "place non rendue");
    }
}
