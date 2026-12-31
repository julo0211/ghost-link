//! Garde du code `unsafe` de `crypto/`, `tunnel/` et `masque/`, exécutée à chaque `cargo test`.
//!
//! `#![forbid(unsafe_code)]` fait refuser `unsafe` par le compilateur, sans exception possible plus bas. Ce
//! test lit les sources : chaque module doit le porter, sauf ceux d'`ADMIS`, qui parlent à Windows ou au
//! processeur. `forbid` vaut aussi pour les sous-modules : une racine dont un enfant est admis porte donc
//! `deny`, et lève l'interdit enfant par enfant.

use std::collections::BTreeMap;
use std::path::Path;

/// Les seuls modules qui ont de l'`unsafe` dans le binaire livré, et pourquoi. Un de plus est un choix relu.
const ADMIS: &[(&str, &str)] = &[
    ("crypto/coffre.rs", "renommer sans jamais remplacer (MoveFileExW)"),
    ("crypto/dpapi.rs", "DPAPI (CryptProtectData, CryptUnprotectData)"),
    ("crypto/memoire.rs", "pages verrouillées (VirtualAlloc, VirtualLock) et cases qu'on y découpe"),
    ("crypto/tpm.rs", "puce TPM (service TBS de Windows)"),
    ("masque/stockage.rs", "renommage durable, dossier hors de l'index (MoveFileExW, SetFileAttributesW)"),
    ("masque/tirage.rs", "aléa du processeur (RDSEED)"),
    ("masque/transfert.rs", "clés USB branchées (GetLogicalDrives, GetVolumeInformationW)"),
];

/// Modules dont seuls les tests (ou ceux d'un enfant) ont de l'`unsafe`.
const TESTS_SEULEMENT: &[&str] = &["crypto/kem.rs", "tunnel/mod.rs", "tunnel/poignee.rs"];

/// Sources de ces dossiers, par chemin relatif à `src/`.
fn sources() -> BTreeMap<String, String> {
    fn lire(racine: &Path, dossier: &Path, v: &mut BTreeMap<String, String>) {
        for entree in std::fs::read_dir(dossier).unwrap() {
            let chemin = entree.unwrap().path();
            if chemin.is_dir() {
                lire(racine, &chemin, v);
            } else {
                let nom = chemin.strip_prefix(racine).unwrap().to_str().unwrap().replace('\\', "/");
                v.insert(nom, std::fs::read_to_string(&chemin).unwrap());
            }
        }
    }
    let racine = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut v = BTreeMap::new();
    for d in ["crypto", "tunnel", "masque"] {
        lire(&racine, &racine.join(d), &mut v);
    }
    v
}

#[test]
fn l_unsafe_reste_dans_les_modules_admis() {
    let sources = sources();
    let mut ecarts = Vec::new();
    for (nom, _) in ADMIS {
        // Avant le module de tests : ce qui est livré.
        let livre = sources.get(*nom).map_or("", |s| s.split("mod tests {").next().unwrap());
        if !livre.lines().any(|l| l.split("//").next().unwrap().contains("unsafe ")) {
            ecarts.push(format!("{nom} : plus d'`unsafe`, donc plus sa place dans `ADMIS`"));
        }
    }
    let admis = |nom: &str| ADMIS.iter().any(|(a, _)| *a == nom);
    // `tests.rs` : jamais compilé dans le binaire livré.
    for (nom, source) in sources.iter().filter(|(nom, _)| !admis(nom) && !nom.ends_with("/tests.rs")) {
        let attribut = if TESTS_SEULEMENT.contains(&nom.as_str()) {
            "#![cfg_attr(not(test), forbid(unsafe_code))]"
        } else if nom.strip_suffix("mod.rs").is_some_and(|dossier| ADMIS.iter().any(|(a, _)| a.starts_with(dossier))) {
            "#![deny(unsafe_code)]"
        } else {
            "#![forbid(unsafe_code)]"
        };
        if !source.lines().any(|l| l == attribut) {
            ecarts.push(format!("{nom} : il manque {attribut}"));
        }
    }
    assert!(ecarts.is_empty(), "{}", ecarts.join("\n"));
}
