//! Fenêtre exclue des captures d'écran (couche 9) : l'état réel, relu après chaque réglage.
//!
//! Windows peut refuser `SetWindowDisplayAffinity`, et la bibliothèque de fenêtre (tao) jette ce refus :
//! `set_content_protected` répond Ok. La fenêtre passait donc pour cachée sans l'être.

/// Contrat avec l'interface (`captures-logique.ts`) : la fenêtre reste visible et rien n'a été affiché.
const PREFIXE: &str = "CAPTURE_VISIBLE:";
/// Affinités d'une fenêtre cachée : absente des captures, ou en noir (Windows 10 d'avant la version 2004).
const CACHEE: [u32; 2] = [0x11, 0x01];

/// Cache la fenêtre aux captures (ou l'y remontre), puis relit ce que Windows en a fait. Erreur : ce que
/// l'utilisateur doit lire.
pub(crate) fn regler(w: &tauri::WebviewWindow, cacher: bool) -> Result<(), String> {
    let lue = w.set_content_protected(cacher).and_then(|()| affinite(w));
    juger(cacher, lue.map_err(|e| e.to_string()))
}

/// Avant d'afficher un secret (parts de secours, code du masque) : la fenêtre est cachée, quel que soit le
/// réglage. Refusé : une erreur `CAPTURE_VISIBLE:`, sauf si l'utilisateur, prévenu, l'a `accepte`.
pub(crate) fn avant_un_secret(w: &tauri::WebviewWindow, accepte: Option<bool>) -> Result<(), String> {
    trancher(regler(w, true), accepte)
}

/// La fenêtre est-elle vraiment cachée aux captures en ce moment ?
pub(crate) fn cachee(w: &tauri::WebviewWindow) -> bool {
    juger(true, affinite(w).map_err(|e| e.to_string())).is_ok()
}

/// Ailleurs que sous Windows, rien ne la relit : elle reste inconnue.
#[cfg(not(windows))]
fn affinite(_: &tauri::WebviewWindow) -> tauri::Result<u32> {
    Err(tauri::Error::Io(std::io::Error::other("non lisible sur ce système")))
}

/// L'affinité d'affichage de la fenêtre.
#[cfg(windows)]
fn affinite(w: &tauri::WebviewWindow) -> tauri::Result<u32> {
    // Hors du fil principal, `set_content_protected` met seulement son ordre en file. Demander la poignée
    // passe par la même file et attend la réponse : l'ordre est appliqué quand on relit.
    lire(windows::Win32::Foundation::HWND(w.hwnd()?.0))
}

#[cfg(windows)]
fn lire(fenetre: windows::Win32::Foundation::HWND) -> tauri::Result<u32> {
    let mut lue = 0;
    // SAFETY : `lue` vit pendant l'appel ; une poignée périmée donne une erreur.
    unsafe { windows::Win32::UI::WindowsAndMessaging::GetWindowDisplayAffinity(fenetre, &mut lue) }
        .map_err(|e| tauri::Error::Io(std::io::Error::other(e)))?;
    Ok(lue)
}

/// La fenêtre est-elle comme demandé ? `lue` : son affinité, ou pourquoi elle ne se lit pas.
fn juger(cacher: bool, lue: Result<u32, String>) -> Result<(), String> {
    const RISQUE: &str = "un logiciel de capture, d'enregistrement ou de partage d'écran peut la voir";
    match (cacher, lue) {
        (true, Ok(a)) if CACHEE.contains(&a) => Ok(()),
        (true, Ok(_)) => Err(format!("Windows a refusé de cacher la fenêtre aux captures d'écran : {RISQUE}.")),
        (true, Err(e)) => Err(format!("Impossible de vérifier que la fenêtre est cachée aux captures d'écran ({e}) : {RISQUE}.")),
        (false, Ok(0) | Err(_)) => Ok(()),
        (false, Ok(_)) => Err("Windows n'a pas remontré la fenêtre : elle reste exclue des captures d'écran.".into()),
    }
}

fn trancher(cachee: Result<(), String>, accepte: Option<bool>) -> Result<(), String> {
    match cachee {
        Err(e) if accepte != Some(true) => Err(format!("{PREFIXE}{e}")),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le refus se lit dans l'affinité, jamais dans la réponse de la bibliothèque de fenêtre. Une lecture
    /// impossible ou une valeur inconnue ne disent pas que la fenêtre est cachée.
    #[test]
    fn c9_une_fenetre_que_windows_laisse_visible_est_dite_visible() {
        // Absente des captures ; ou noire, avant Windows 10 2004.
        for cachee in [0x11, 0x01] {
            assert_eq!(juger(true, Ok(cachee)), Ok(()), "{cachee:#x}");
        }
        for (lue, dit) in [(Ok(0), "Windows a refusé"), (Ok(0x42), "Windows a refusé"), (Err("poignée perdue".to_string()), "poignée perdue")] {
            let e = juger(true, lue.clone()).expect_err(&format!("{lue:?} : dite cachée"));
            assert!(e.contains(dit) && e.contains("captures d'écran") && e.contains("peut la voir"), "{e}");
        }
        assert_eq!(juger(false, Ok(0)), Ok(()));
        assert!(juger(false, Ok(0x11)).expect_err("dite visible").contains("reste exclue"));
        assert_eq!(juger(false, Err("poignée perdue".into())), Ok(()), "rien à craindre d'une fenêtre qu'on veut visible");
    }

    /// Les parts de secours et le code du masque ne s'affichent dans une fenêtre visible des captures que
    /// si l'utilisateur, prévenu, l'a accepté.
    #[test]
    fn c9_un_secret_attend_l_accord_quand_la_fenetre_reste_visible() {
        let refus = || Err("Windows a refusé.".to_string());
        for sans_accord in [None, Some(false)] {
            assert_eq!(trancher(refus(), sans_accord), Err("CAPTURE_VISIBLE:Windows a refusé.".to_string()));
        }
        assert_eq!(trancher(refus(), Some(true)), Ok(()));
        for accord in [None, Some(false), Some(true)] {
            assert_eq!(trancher(Ok(()), accord), Ok(()));
        }
    }

    /// Une vraie fenêtre, jamais montrée : ce que Windows a accepté se relit, et une poignée qui n'est
    /// pas une fenêtre donne une erreur.
    #[cfg(windows)]
    #[test]
    fn c9_l_affinite_se_relit_sur_une_vraie_fenetre() {
        use windows::core::w;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WINDOW_EX_STYLE, WS_POPUP};
        // SAFETY : une fenêtre à nous, sans WS_VISIBLE, détruite par le fil qui l'a créée.
        unsafe {
            let f = CreateWindowExW(WINDOW_EX_STYLE(0), w!("STATIC"), w!(""), WS_POPUP, 0, 0, 0, 0, None, None, None, None).expect("fenêtre de test");
            assert_eq!(lire(f).unwrap(), 0);
            let acceptee = SetWindowDisplayAffinity(f, WDA_EXCLUDEFROMCAPTURE).is_ok();
            assert_eq!(lire(f).unwrap(), if acceptee { 0x11 } else { 0 }, "acceptée par Windows : {acceptee}");
            DestroyWindow(f).unwrap();
        }
        assert!(lire(HWND(std::ptr::null_mut())).is_err());
    }

    /// Aucun réglage de la fenêtre ne se fait sans être relu.
    #[test]
    fn c9_la_fenetre_ne_se_regle_qu_ici() {
        for (nom, source) in [("main.rs", include_str!("main.rs")), ("webview.rs", include_str!("webview.rs"))] {
            assert!(!source.contains("set_content_protected"), "{nom} règle la fenêtre sans relire son état");
        }
    }
}
