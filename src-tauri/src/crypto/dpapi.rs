//! DPAPI (Windows) : chiffre un blob pour le compte Windows courant. Sert de couche externe au
//! coffre : un fichier copié vers une autre machine ou un autre compte reste illisible, même avec
//! la phrase de passe.
//!
//! Hors Windows, il n'existe pas d'équivalent sans dépendance native : `proteger` rend le blob tel
//! quel. Le coffre ne repose alors que sur la phrase de passe, et `identity.key` est en clair, dans
//! un fichier réservé au compte (0600).

use zeroize::Zeroizing;

/// `entropie` lie le blob à un usage ; vide = aucune (identity.key, format d'origine).
#[cfg(windows)]
pub(crate) fn proteger(clair: &[u8], entropie: &[u8]) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let entree = CRYPT_INTEGER_BLOB { cbData: u32::try_from(clair.len()).map_err(std::io::Error::other)?, pbData: clair.as_ptr() as *mut u8 };
    let ent = CRYPT_INTEGER_BLOB { cbData: entropie.len() as u32, pbData: entropie.as_ptr() as *mut u8 };
    let ent = if entropie.is_empty() { std::ptr::null() } else { std::ptr::from_ref(&ent) };
    let mut sortie = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY : les blobs d'entrée pointent vers des tranches vivantes pendant l'appel ; la sortie,
    // allouée par DPAPI (LocalAlloc), est copiée puis libérée une seule fois.
    unsafe {
        let ok = CryptProtectData(&entree, std::ptr::null(), ent, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut sortie);
        if ok == 0 || sortie.pbData.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let v = std::slice::from_raw_parts(sortie.pbData, sortie.cbData as usize).to_vec();
        let _ = LocalFree(sortie.pbData as *mut core::ffi::c_void);
        Ok(v)
    }
}

/// L'erreur porte le code de Windows, que `blob_abime` sait lire.
#[cfg(windows)]
pub(crate) fn deproteger(blob: &[u8], entropie: &[u8]) -> std::io::Result<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let entree = CRYPT_INTEGER_BLOB { cbData: u32::try_from(blob.len()).map_err(std::io::Error::other)?, pbData: blob.as_ptr() as *mut u8 };
    let ent = CRYPT_INTEGER_BLOB { cbData: entropie.len() as u32, pbData: entropie.as_ptr() as *mut u8 };
    let ent = if entropie.is_empty() { std::ptr::null() } else { std::ptr::from_ref(&ent) };
    let mut sortie = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY : comme `proteger` ; le clair rendu par DPAPI est effacé avant LocalFree, qui ne le
    // fait pas lui-même.
    unsafe {
        let ok = CryptUnprotectData(&entree, std::ptr::null_mut(), ent, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut sortie);
        if ok == 0 || sortie.pbData.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let v = Zeroizing::new(std::slice::from_raw_parts(sortie.pbData, sortie.cbData as usize).to_vec());
        std::ptr::write_bytes(sortie.pbData, 0, sortie.cbData as usize);
        let _ = LocalFree(sortie.pbData as *mut core::ffi::c_void);
        Ok(v)
    }
}

/// Ce refus dit-il que le blob est mal formé, donc que réessayer ne sert à rien ? Codes mesurés sur
/// des blobs tronqués et modifiés octet par octet : `ERROR_INVALID_DATA`, `ERROR_INVALID_PARAMETER`
/// (moins de 52 octets), `STATUS_INVALID_PARAMETER`. Un identifiant de clé maîtresse modifié rend
/// `NTE_BAD_KEY_STATE`, comme un autre compte Windows : ce n'est pas tranché ici.
pub(crate) fn blob_abime(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error().map(|c| c as u32), Some(13 | 87 | 0xD000_000D))
}

#[cfg(not(windows))]
pub(crate) fn proteger(clair: &[u8], _entropie: &[u8]) -> std::io::Result<Vec<u8>> {
    Ok(clair.to_vec())
}

#[cfg(not(windows))]
pub(crate) fn deproteger(blob: &[u8], _entropie: &[u8]) -> std::io::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(blob.to_vec()))
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn p5_dpapi_aller_retour_lie_a_l_entropie() {
        let blob = super::proteger(b"secret du coffre", b"ghost-link/test").unwrap();
        assert!(!blob.windows(16).any(|w| w == b"secret du coffre"), "le clair n'apparaît pas dans le blob");
        assert_eq!(&super::deproteger(&blob, b"ghost-link/test").unwrap()[..], b"secret du coffre");
        assert!(super::blob_abime(&super::deproteger(&blob, b"autre usage").unwrap_err()), "autre entropie : refusé");
        let mut abime = blob.clone();
        let n = abime.len();
        abime[n - 5] ^= 1;
        assert!(super::blob_abime(&super::deproteger(&abime, b"ghost-link/test").unwrap_err()), "blob altéré : refusé");
    }

    /// Sans entropie, c'est le format d'identity.key depuis l'origine (pointeur nul, aucun drapeau) :
    /// une ancienne version relit le nouveau fichier, et inversement.
    #[test]
    fn p7_sans_entropie_c_est_le_format_d_origine() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};
        use std::ptr::{null, null_mut};
        let blob_de = |o: &[u8]| CRYPT_INTEGER_BLOB { cbData: o.len() as u32, pbData: o.as_ptr() as *mut u8 };
        let copier = |b: CRYPT_INTEGER_BLOB| unsafe {
            let v = std::slice::from_raw_parts(b.pbData, b.cbData as usize).to_vec();
            LocalFree(b.pbData as *mut core::ffi::c_void);
            v
        };
        let cle = [7u8; 32];
        let mut sortie = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        assert_ne!(unsafe { CryptProtectData(&blob_de(&cle), null(), null(), null(), null(), 0, &mut sortie) }, 0);
        assert_eq!(&super::deproteger(&copier(sortie), b"").unwrap()[..], cle);
        let nouveau = super::proteger(&cle, b"").unwrap();
        let mut sortie = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        assert_ne!(unsafe { CryptUnprotectData(&blob_de(&nouveau), null_mut(), null(), null(), null(), 0, &mut sortie) }, 0);
        assert_eq!(copier(sortie), cle);
    }

    /// Les codes que Windows rend vraiment : un blob tronqué est toujours « abîmé » ; une clé
    /// maîtresse inconnue (autre compte) ne l'est jamais.
    #[test]
    fn p7_les_refus_de_dpapi_sont_distingues() {
        let blob = super::proteger(b"secret du coffre", b"ghost-link/test").unwrap();
        for n in 0..blob.len() {
            assert!(super::blob_abime(&super::deproteger(&blob[..n], b"ghost-link/test").unwrap_err()), "tronqué à {n}");
        }
        let mut autre_compte = blob.clone();
        autre_compte[24..40].copy_from_slice(&[0x5A; 16]); // GUID de la clé maîtresse
        let e = super::deproteger(&autre_compte, b"ghost-link/test").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(0x8009_000B_u32 as i32), "{e}");
        assert!(!super::blob_abime(&e));
        assert!(!super::blob_abime(&std::io::Error::other("sans code")));
    }
}
