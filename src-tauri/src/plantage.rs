//! Couche 7 : un plantage ne doit pas recopier nos secrets sur le disque. Par défaut, Windows
//! Error Reporting peut joindre le tas du processus à ses rapports (`%LOCALAPPDATA%\CrashDumps`,
//! file d'envoi) : clés de session, identité post-quantique, messages en clair. On l'exclut dès
//! le début de `main`, avant tout secret, y compris dans le sous-processus de nettoyage des PDF.
//! Ce n'est pas la protection des clés au repos (le coffre) : c'est la fermeture d'une copie
//! accidentelle. `crypto::memoire` tient une partie des clés hors du fichier d'échange ; le reste de
//! la mémoire et l'hibernation relèvent de la couche 0 (BitLocker).

use std::sync::OnceLock;

static ECHEC: OnceLock<String> = OnceLock::new();

/// Exclut le tas de ce processus des rapports d'erreurs Windows. En cas d'échec, l'app démarre
/// quand même et `avis` le dira à l'utilisateur.
pub(crate) fn exclure_le_tas_des_rapports() -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
        // SAFETY : pas de pointeur, un simple drapeau pour le processus courant.
        let hr = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
        if hr < 0 {
            let e = format!("WerSetFlags : 0x{:08X}", hr as u32);
            let _ = ECHEC.set(e.clone());
            return Err(e);
        }
    }
    Ok(())
}

/// Avis de démarrage si l'exclusion a échoué.
pub(crate) fn avis() -> Option<String> {
    ECHEC.get().map(|e| format!("Les rapports de plantage de Windows pourraient contenir une copie de la mémoire de ghost link ({e}). Désactive l'envoi des rapports d'erreurs si tu veux l'éviter."))
}

#[cfg(all(test, windows))]
mod tests {
    /// Après l'appel, Windows lit pour CE processus le drapeau « pas de tas dans les rapports ».
    #[test]
    fn p7_le_tas_est_exclu_des_rapports_de_plantage() {
        use windows_sys::Win32::System::ErrorReporting::{WerGetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        super::exclure_le_tas_des_rapports().unwrap();
        let mut drapeaux = 0u32;
        let hr = unsafe { WerGetFlags(GetCurrentProcess(), &mut drapeaux) };
        assert!(hr >= 0, "WerGetFlags : 0x{:08X}", hr as u32);
        assert_ne!(drapeaux & WER_FAULT_REPORTING_FLAG_NOHEAP, 0, "drapeaux : {drapeaux:#x}");
        assert!(super::avis().is_none());
    }
}
