//! Couche 9 : réduction de la surface d'attaque locale.
//!
//! Ce module regroupe les protections qui ne touchent pas au protocole : elles agissent sur ce
//! que Windows et la WebView font des données reçues.

use std::path::Path;

/// Contenu du flux `Zone.Identifier` : zone 3 = Internet, comme pour un téléchargement du
/// navigateur. `HostUrl=about:internet` est la valeur conventionnelle quand il n'y a pas d'URL.
#[cfg(windows)]
const MARQUE_INTERNET: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n";

/// Pose la marque « venu d'Internet » (Mark of the Web) sur un fichier reçu.
///
/// Avec elle, Windows et les applications traitent le fichier comme un téléchargement :
/// SmartScreen à l'ouverture d'un exécutable, Office en mode protégé et macros bloquées,
/// avertissement avant de lancer un script. Sans elle, un `.docm` ou un `.lnk` reçu d'un pair
/// s'ouvrirait comme un fichier créé localement.
///
/// Renvoie `false` si la marque n'a pas pu être posée (FAT32/exFAT, partage réseau sans flux
/// alternatifs) : l'appelant doit alors le dire à l'utilisateur, la protection manque. Ne crée
/// jamais le fichier principal : ouvrir `absent:Zone.Identifier` le créerait vide.
pub(crate) fn marquer_venu_d_internet(chemin: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::io::Write;
        if !chemin.is_file() {
            return false;
        }
        let mut flux = chemin.as_os_str().to_owned();
        flux.push(":Zone.Identifier");
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&flux)
            .and_then(|mut f| f.write_all(MARQUE_INTERNET))
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        // Pas d'équivalent implémenté hors Windows (macOS : xattr com.apple.quarantine).
        let _ = chemin;
        true
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("gl-c9").join(nom);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn c9_un_fichier_recu_porte_la_marque_venu_d_internet() {
        let p = dossier("motw").join("recu.docm");
        std::fs::write(&p, b"contenu").unwrap();
        assert!(marquer_venu_d_internet(&p));
        let mut flux = p.as_os_str().to_owned();
        flux.push(":Zone.Identifier");
        let marque = std::fs::read_to_string(&flux).unwrap();
        assert!(marque.starts_with("[ZoneTransfer]"), "{marque}");
        assert!(marque.contains("ZoneId=3"), "{marque}");
        // Le contenu du fichier lui-même n'est pas touché.
        assert_eq!(std::fs::read(&p).unwrap(), b"contenu");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn c9_la_marque_ne_cree_jamais_un_fichier_absent() {
        let p = dossier("motw-absent").join("absent.txt");
        let _ = std::fs::remove_file(&p);
        assert!(!marquer_venu_d_internet(&p));
        assert!(!p.exists(), "ouvrir le flux aurait créé un fichier vide");
    }
}
