//! Garde de chaîne d'approvisionnement (couche 9), exécutée à chaque `cargo test`. Elle vérifie :
//! - la provenance (`Cargo.lock`) : crates.io seulement, avec somme de contrôle ; chaque fork de
//!   `LOCAUX_ADMIS` est le SEUL paquet de son nom, à sa version, sans source, rattaché à son
//!   dossier par `[patch.crates-io]` (Cargo.toml), sans binaire, et son arbre a l'empreinte prévue ;
//!   sous Windows/MSVC, la bibliothèque Opus réellement liée est celle du fork ;
//! - les crates bannies par `deny.toml` ;
//! - l'inventaire du code natif (`NATIFS_CONNUS`), exact pour la règle `est_natif` : nom en
//!   `-sys`, `_sys`, `-sys-rs` ou `windows_<arch>_<abi>`, ou dépendance directe à un outil de
//!   compilation native (`OUTILS_NATIFS`). Une crate native qui ne porte aucun de ces signes n'y
//!   figure pas ;
//! - les fichiers binaires précompilés (`BINAIRES_CONNUS`) : recherche par NOM de fichier (.lib,
//!   .a, .o, .obj, .dll, .so) dans les sources des crates du lockfile présentes dans le registre
//!   local de cargo. Exacte pour ces crates et ces extensions seulement : les contenus ne sont pas
//!   lus (un binaire renommé passe) et une crate absente du registre local n'est pas lue.
//!
//! Le code natif est la partie du binaire que ni le compilateur Rust ni sa sûreté mémoire ne
//! couvrent : une nouvelle crate de ce genre doit être un choix relu, pas un effet de bord d'un
//! `cargo update`. Les avis de sécurité (RUSTSEC) restent l'affaire de `cargo audit`.

use std::collections::{BTreeMap, BTreeSet};

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

struct Paquet {
    nom: String,
    version: String,
    source: Option<String>,
    somme: Option<String>,
    deps: Vec<String>,
}

fn valeur(bloc: &str, cle: &str) -> Option<String> {
    let debut = format!("{cle} = \"");
    bloc.lines().find_map(|l| l.strip_prefix(&debut)).map(|r| r.trim_end_matches('"').to_string())
}

fn paquets_de(lock: &str) -> Vec<Paquet> {
    lock
        .split("[[package]]")
        .skip(1)
        .map(|b| {
            let debut = b.find("dependencies = [");
            let fin = debut.and_then(|i| b[i..].find(']').map(|j| i + j));
            let deps = match (debut, fin) {
                (Some(i), Some(j)) => b[i..j]
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.trim().trim_matches(|c| c == '"' || c == ',').split(' ').next().map(str::to_string))
                    .filter(|d| !d.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            Paquet { nom: valeur(b, "name").expect("name"), version: valeur(b, "version").expect("version"), source: valeur(b, "source"), somme: valeur(b, "checksum"), deps }
        })
        .collect()
}

fn paquets() -> Vec<Paquet> {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).expect("Cargo.lock lisible");
    let v = paquets_de(&lock);
    assert!(v.len() > 300, "Cargo.lock mal lu : {} paquets", v.len());
    v
}

/// Paquets locaux admis en plus du nôtre : (nom, version exacte, dossier sous src-tauri/,
/// empreinte de l'arbre par `empreinte_arbre`). Chacun remplace une crate de crates.io par
/// `[patch.crates-io]` dans Cargo.toml. L'empreinte change à chaque modification voulue du fork :
/// la recalculer comme le dit docs/securite/dependances-v1.md.
const LOCAUX_ADMIS: &[(&str, &str, &str, &str)] = &[
    // Fork d'audiopus_sys 0.1.8 : sous Windows/MSVC, libopus est compilée depuis les sources C
    // embarquées (cc) au lieu de lier msvc/x64/opus.lib, binaire de provenance inconnue.
    ("audiopus_sys", "0.1.8", "vendor/audiopus_sys", "cc183f74a5cc833dfa7cd6dff7bf1f5886c1660d8dd095d134f9a3d6ecd4e9c4"),
];

/// Écarts de provenance : source autre que crates.io, somme absente ou invalide, paquet local
/// autre que le nôtre et ceux de `LOCAUX_ADMIS` (nom ET version), fork qui n'est pas le seul
/// paquet de son nom (sans `[patch.crates-io]`, cargo reprend la crate de crates.io sans erreur).
fn ecarts_de_provenance(v: &[Paquet]) -> Vec<String> {
    let mut e = Vec::new();
    for p in v {
        match &p.source {
            None if p.nom == "ghost-link" => {}
            None if LOCAUX_ADMIS.iter().any(|(n, ver, _, _)| *n == p.nom && *ver == p.version) => {}
            None => e.push(format!("{} {} : paquet local (chemin ?)", p.nom, p.version)),
            Some(s) if s != CRATES_IO => e.push(format!("{} {} : source étrangère {s}", p.nom, p.version)),
            Some(_) => {
                if !p.somme.as_deref().is_some_and(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit())) {
                    e.push(format!("{} {} : somme de contrôle absente ou invalide", p.nom, p.version));
                }
            }
        }
    }
    for (nom, version, dossier, _) in LOCAUX_ADMIS {
        let trouves: Vec<String> = v.iter().filter(|p| p.nom == *nom).map(|p| format!("{} {}", p.version, p.source.as_deref().unwrap_or("local"))).collect();
        if trouves != [format!("{version} local")] {
            e.push(format!("{nom} : attendu le seul fork local {version} ({dossier}), trouvé {trouves:?} ; [patch.crates-io] absent ou ignoré ?"));
        }
    }
    e
}

/// (crates natives absentes de l'inventaire, entrées d'inventaire disparues du lockfile)
fn ecarts_de_natifs(v: &[Paquet]) -> (Vec<String>, Vec<String>) {
    let connus: BTreeMap<&str, &str> = NATIFS_CONNUS.iter().copied().collect();
    let natifs: BTreeSet<String> = v.iter().filter(|p| est_natif(p)).map(|p| p.nom.clone()).collect();
    let nouveaux = natifs.iter().filter(|n| !connus.contains_key(n.as_str())).cloned().collect();
    let disparus = connus.keys().filter(|n| !natifs.contains(**n)).map(|n| n.to_string()).collect();
    (nouveaux, disparus)
}

/// Crates bannies, lues dans `deny.toml` (source unique de la liste).
fn bannies() -> Vec<String> {
    bannies_de(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/deny.toml")).expect("deny.toml lisible"))
}

fn bannies_de(deny: &str) -> Vec<String> {
    let deny = deny.replace('\r', "");
    // En-tête de section en DÉBUT de ligne : « [bans] » apparaît aussi dans les commentaires.
    let section = deny.split("\n[bans]\n").nth(1).expect("section [bans]").split("\n[").next().unwrap();
    section.lines().filter_map(|l| l.split("crate = \"").nth(1)).map(|r| r.split('"').next().unwrap().to_string()).collect()
}

/// Crates qui compilent du C/C++/asm ou embarquent des binaires, toutes plateformes confondues
/// (le lockfile couvre Linux et macOS aussi). Ce qui finit dans l'exécutable WINDOWS est marqué.
const NATIFS_CONNUS: &[(&str, &str)] = &[
    // --- Lié dans l'exécutable Windows ---
    ("ring", "WINDOWS : cryptographie de rustls ; C et objets asm prégénérés par ses mainteneurs"),
    ("blake3", "WINDOWS : hachage d'iroh ; C/asm SIMD compilé par cc"),
    ("audiopus_sys", "WINDOWS : libopus 1.3 compilée DEPUIS LES SOURCES par cc (fork local vendor/audiopus_sys, sans binaire), décode l'audio des pairs"),
    ("webview2-com-sys", "WINDOWS : liaisons WebView2 ; WebView2LoaderStatic.lib du paquet Microsoft"),
    ("windows-sys", "WINDOWS : liaisons Win32 ; bibliothèques d'import seulement"),
    ("dirs-sys", "WINDOWS : liaisons (dossiers connus)"),
    ("windows_x86_64_msvc", "WINDOWS : bibliothèque d'import windows.lib de windows-targets (noms des fonctions système, aucun code), précompilée"),
    // --- Outils de compilation Windows (pas dans l'exécutable) ---
    ("embed-resource", "compilation : ressources .rc de l'exécutable"),
    ("vswhom-sys", "compilation : localise Visual Studio pour embed-resource"),
    ("clang-sys", "compilation : bindgen, pour coreaudio-sys (macOS) uniquement"),
    // --- Autres cibles Windows (32 bits, ARM64, MinGW) : bibliothèques d'import, pas dans notre exécutable ---
    ("windows_aarch64_gnullvm", "Windows ARM64 (LLVM MinGW) : bibliothèque d'import précompilée"),
    ("windows_aarch64_msvc", "Windows ARM64 : bibliothèque d'import précompilée"),
    ("windows_i686_gnu", "Windows 32 bits (MinGW) : bibliothèque d'import précompilée"),
    ("windows_i686_gnullvm", "Windows 32 bits (LLVM MinGW) : bibliothèque d'import précompilée"),
    ("windows_i686_msvc", "Windows 32 bits : bibliothèque d'import précompilée"),
    ("windows_x86_64_gnu", "Windows 64 bits (MinGW) : bibliothèque d'import précompilée"),
    ("windows_x86_64_gnullvm", "Windows 64 bits (LLVM MinGW) : bibliothèque d'import précompilée"),
    // --- Autres plateformes (Linux, macOS, Android, Haiku, wasm) ---
    ("alsa-sys", "Linux : audio"),
    ("atk-sys", "Linux : GTK"),
    ("cairo-sys-rs", "Linux : GTK (cairo)"),
    ("gtk", "Linux : GTK (vérifie sa version par system-deps à la compilation)"),
    ("system-deps", "compilation, Linux : trouve les bibliothèques système des crates GTK (pkg-config)"),
    ("x11", "Linux : X11 (pkg-config)"),
    ("x11-dl", "Linux : X11 chargé à l'exécution (pkg-config à la compilation)"),
    ("gdk-pixbuf-sys", "Linux : GTK"),
    ("gdk-sys", "Linux : GTK"),
    ("gdkwayland-sys", "Linux : GTK"),
    ("gdkx11-sys", "Linux : GTK"),
    ("gio-sys", "Linux : GTK"),
    ("glib-sys", "Linux : GTK"),
    ("gobject-sys", "Linux : GTK"),
    ("gtk-sys", "Linux : GTK"),
    ("javascriptcore-rs-sys", "Linux : WebKitGTK"),
    ("libappindicator-sys", "Linux : zone de notification"),
    ("libdbus-sys", "Linux : D-Bus"),
    ("linux-raw-sys", "Linux : appels système"),
    ("netlink-sys", "Linux : interfaces réseau"),
    ("pango-sys", "Linux : GTK"),
    ("soup3-sys", "Linux : WebKitGTK"),
    ("webkit2gtk-sys", "Linux : WebKitGTK"),
    ("core-foundation-sys", "macOS"),
    ("coreaudio-sys", "macOS : audio"),
    ("security-framework-sys", "macOS"),
    ("system-configuration-sys", "macOS : réseau"),
    ("objc2-exception-helper", "macOS"),
    ("jni-sys", "Android"),
    ("ndk-sys", "Android"),
    ("oboe-sys", "Android : audio"),
    ("iana-time-zone-haiku", "Haiku"),
    ("js-sys", "wasm : liaisons JavaScript"),
    ("web-sys", "wasm : liaisons du navigateur"),
];

/// Outils de compilation native : une crate qui en dépend directement compile ou lie du natif.
const OUTILS_NATIFS: &[&str] = &["cc", "cmake", "bindgen", "nasm-rs", "pkg-config", "vcpkg", "system-deps", "cxx-build", "autotools"];

fn est_natif(p: &Paquet) -> bool {
    let n = p.nom.as_str();
    // windows_<arch>_<abi> (windows-targets) : bibliothèques d'import précompilées, sans suffixe -sys.
    let import_windows = n.strip_prefix("windows_").is_some_and(|r| {
        ["x86_64_", "i686_", "aarch64_"].iter().any(|a| r.strip_prefix(a).is_some_and(|abi| matches!(abi, "msvc" | "gnu" | "gnullvm")))
    });
    n.ends_with("-sys") || n.ends_with("_sys") || n.ends_with("-sys-rs") || import_windows || p.deps.iter().any(|d| OUTILS_NATIFS.contains(&d.as_str()))
}

#[test]
fn c9_toutes_les_dependances_viennent_de_crates_io_avec_somme() {
    let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).expect("Cargo.toml lisible");
    let mut e = ecarts_de_provenance(&paquets());
    e.extend(ecarts_du_patch(&toml));
    assert!(e.is_empty(), "{e:#?}");
}

/// Les forks locaux n'embarquent aucun binaire : c'est la raison d'être de celui d'audiopus_sys.
/// Un `cp -r` depuis le registre ramènerait msvc/x64/opus.lib sans bruit ; ce test le verrait.
#[test]
fn c9_les_forks_locaux_n_embarquent_aucun_binaire() {
    fn parcourir(d: &std::path::Path, trouves: &mut Vec<String>, vus: &mut usize) {
        for entree in std::fs::read_dir(d).expect("dossier lisible") {
            let chemin = entree.expect("entrée").path();
            if chemin.is_dir() {
                parcourir(&chemin, trouves, vus);
                continue;
            }
            *vus += 1;
            let ext = chemin.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            let octets = std::fs::read(&chemin).expect("fichier lisible");
            // Extensions de binaires, ou en-tête PE (« MZ »), ELF, Mach-O, archive ar ; et, pour un
            // objet COFF renommé (aucun en-tête textuel) ou tout autre binaire : un octet nul.
            // Le fork n'a que du texte (0 fichier avec un octet nul, vérifié le 2026-12-18).
            let binaire = matches!(ext.as_str(), "lib" | "dll" | "exe" | "obj" | "o" | "a" | "so" | "dylib" | "pdb" | "exp")
                || octets.starts_with(b"MZ")
                || octets.starts_with(b"\x7fELF")
                || octets.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
                || octets.starts_with(b"!<arch>")
                || octets.contains(&0);
            if binaire {
                trouves.push(chemin.display().to_string());
            }
        }
    }
    for (nom, _, dossier, _) in LOCAUX_ADMIS {
        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dossier);
        let (mut trouves, mut vus) = (Vec::new(), 0usize);
        parcourir(&racine, &mut trouves, &mut vus);
        assert!(vus > 100, "{nom} : {} mal lu ({vus} fichiers)", racine.display());
        assert!(trouves.is_empty(), "{nom} : binaires embarqués {trouves:#?}");
    }
}

#[test]
fn c9_aucune_crate_bannie_par_deny_toml() {
    let b = bannies();
    assert!(b.len() >= 8 && b.contains(&"aws-lc-rs".to_string()), "liste de deny.toml mal lue : {b:?}");
    let presentes: Vec<String> = paquets().into_iter().filter(|p| b.contains(&p.nom)).map(|p| format!("{} {}", p.nom, p.version)).collect();
    assert!(presentes.is_empty(), "crates bannies présentes : {presentes:?}");
}

/// Un clone en CRLF a la même liste : seul l'en-tête `[bans]` était cherché avec ses fins de ligne.
#[test]
fn c9_deny_toml_se_lit_quelles_que_soient_les_fins_de_ligne() {
    let lf = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/deny.toml")).expect("deny.toml lisible").replace('\r', "");
    let attendu = bannies_de(&lf);
    assert!(attendu.contains(&"aws-lc-rs".to_string()), "{attendu:?}");
    assert_eq!(bannies_de(&lf.replace('\n', "\r\n")), attendu);
}

#[test]
fn c9_le_code_natif_est_inventorie() {
    let (nouveaux, disparus) = ecarts_de_natifs(&paquets());
    assert!(
        nouveaux.is_empty(),
        "NOUVEAU code natif : {nouveaux:?}. Relire la crate (build.rs, binaires embarqués, plateformes), puis l'ajouter à NATIFS_CONNUS avec sa raison."
    );
    assert!(disparus.is_empty(), "absentes du lockfile ou plus vues comme natives par est_natif : {disparus:?}. Les retirer de NATIFS_CONNUS (l'inventaire reste exact).");
}

/// Chaque vérification VOIT son écart : sans ce test, une garde muette passerait pour un succès.
#[test]
fn c9_la_garde_detecte_chaque_ecart() {
    let somme = "a".repeat(64);
    let lock = format!(
        r#"version = 4

[[package]]
name = "ghost-link"
version = "0.39.0"
dependencies = [
 "evil-sys",
 "ring",
]

[[package]]
name = "depuis-git"
version = "1.0.0"
source = "git+https://example.invalid/x.git#abc"

[[package]]
name = "sans-somme"
version = "1.0.0"
source = "{CRATES_IO}"

[[package]]
name = "local"
version = "0.1.0"

[[package]]
name = "audiopus_sys"
version = "9.9.9"

[[package]]
name = "openssl"
version = "0.10.0"
source = "{CRATES_IO}"
checksum = "{somme}"

[[package]]
name = "evil-sys"
version = "0.1.0"
source = "{CRATES_IO}"
checksum = "{somme}"

[[package]]
name = "compile-du-c"
version = "0.1.0"
source = "{CRATES_IO}"
checksum = "{somme}"
dependencies = [
 "cc",
 "libc 0.2.0",
]
"#
    );
    let v = paquets_de(&lock);
    assert_eq!(v.len(), 8);
    assert_eq!(v[0].deps, ["evil-sys", "ring"]);
    assert_eq!(v[7].deps, ["cc", "libc"]);
    let e = ecarts_de_provenance(&v).join("\n");
    // Un fork admis ne l'est qu'à SA version : audiopus_sys 9.9.9 local reste un écart.
    for attendu in ["depuis-git 1.0.0 : source étrangère", "sans-somme 1.0.0 : somme", "local 0.1.0 : paquet local", "audiopus_sys 9.9.9 : paquet local"] {
        assert!(e.contains(attendu), "manque « {attendu} » dans :\n{e}");
    }
    assert!(!e.contains("ghost-link"), "notre crate est le seul local admis");
    assert!(bannies().iter().any(|b| v.iter().any(|p| &p.nom == b)), "openssl doit être vu comme banni");
    let (nouveaux, disparus) = ecarts_de_natifs(&v);
    assert_eq!(nouveaux, ["compile-du-c", "evil-sys"]); // audiopus_sys est inventorié
    assert!(disparus.contains(&"ring".to_string()), "ring n'est pas un paquet ici : inventaire à jour exigé");
}

/// Écarts entre `[patch.crates-io]` de Cargo.toml et `LOCAUX_ADMIS` : chaque fork doit y être
/// rattaché à SON dossier, sinon cargo prend la crate de crates.io (ou un autre dossier).
fn ecarts_du_patch(cargo_toml: &str) -> Vec<String> {
    let texte = cargo_toml.replace('\r', "");
    let section = texte.split("\n[patch.crates-io]\n").nth(1).map(|s| s.split("\n[").next().unwrap_or(""));
    LOCAUX_ADMIS
        .iter()
        .filter_map(|(nom, _, dossier, _)| {
            let attendu = format!("{nom} = {{ path = \"{dossier}\" }}");
            match section {
                None => Some(format!("{nom} : pas de section [patch.crates-io] dans Cargo.toml")),
                Some(s) if !s.lines().any(|l| l.trim() == attendu) => Some(format!("{nom} : [patch.crates-io] ne le prend pas dans {dossier}")),
                Some(_) => None,
            }
        })
        .collect()
}

/// Empreinte SHA-256 d'un arbre de fichiers : pour chaque fichier, dans l'ordre des chemins
/// relatifs (séparateur « / »), le chemin, un octet nul, la longueur puis le contenu, octets
/// `\r` retirés (un clone en CRLF a la même empreinte). Rend aussi le nombre de fichiers.
fn empreinte_arbre(racine: &std::path::Path) -> (String, usize) {
    use sha2::{Digest, Sha256};
    fn lister(racine: &std::path::Path, d: &std::path::Path, v: &mut Vec<String>) {
        for entree in std::fs::read_dir(d).expect("dossier lisible") {
            let chemin = entree.expect("entrée").path();
            if chemin.is_dir() {
                lister(racine, &chemin, v);
            } else {
                let rel = chemin.strip_prefix(racine).expect("sous la racine");
                v.push(rel.components().map(|c| c.as_os_str().to_str().expect("chemin UTF-8")).collect::<Vec<_>>().join("/"));
            }
        }
    }
    let mut fichiers = Vec::new();
    lister(racine, racine, &mut fichiers);
    fichiers.sort();
    let mut h = Sha256::new();
    for rel in &fichiers {
        let contenu: Vec<u8> = std::fs::read(racine.join(rel)).expect("fichier lisible").into_iter().filter(|&b| b != b'\r').collect();
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update((contenu.len() as u64).to_le_bytes());
        h.update(&contenu);
    }
    (h.finalize().iter().map(|b| format!("{b:02x}")).collect(), fichiers.len())
}

/// Fichiers binaires précompilés admis dans les sources des crates : (crate, dossier relatif dans
/// la crate, raison). Toutes versions de la crate confondues.
const BINAIRES_CONNUS: &[(&str, &str, &str)] = &[
    // --- Lié dans l'exécutable Windows ---
    ("ring", "pregenerated/", "WINDOWS : objets assembleur prégénérés (nasm) par les mainteneurs de ring"),
    ("webview2-com-sys", "x64/", "WINDOWS : WebView2LoaderStatic.lib du paquet Microsoft (liée) ; WebView2Loader.dll et sa bibliothèque d'import (non liées)"),
    ("windows_x86_64_msvc", "lib/", "WINDOWS : bibliothèque d'import windows.lib (noms des fonctions système, aucun code)"),
    // --- Autres cibles : jamais liés dans l'exécutable Windows 64 bits (MSVC) ---
    ("webview2-com-sys", "x86/", "Windows 32 bits : chargeur WebView2 du paquet Microsoft"),
    ("webview2-com-sys", "arm64/", "Windows ARM64 : chargeur WebView2 du paquet Microsoft"),
    ("windows_aarch64_gnullvm", "lib/", "Windows ARM64 (LLVM MinGW) : bibliothèque d'import"),
    ("windows_aarch64_msvc", "lib/", "Windows ARM64 : bibliothèque d'import"),
    ("windows_i686_gnu", "lib/", "Windows 32 bits (MinGW) : bibliothèque d'import"),
    ("windows_i686_gnullvm", "lib/", "Windows 32 bits (LLVM MinGW) : bibliothèque d'import"),
    ("windows_i686_msvc", "lib/", "Windows 32 bits : bibliothèque d'import"),
    ("windows_x86_64_gnu", "lib/", "Windows 64 bits (MinGW) : bibliothèque d'import"),
    ("windows_x86_64_gnullvm", "lib/", "Windows 64 bits (LLVM MinGW) : bibliothèque d'import"),
    ("winapi-i686-pc-windows-gnu", "lib/", "Windows 32 bits (MinGW) : bibliothèques d'import de winapi 0.3"),
    ("winapi-x86_64-pc-windows-gnu", "lib/", "Windows 64 bits (MinGW) : bibliothèques d'import de winapi 0.3"),
    ("wit-bindgen", "src/rt/", "wasm : objets précompilés du runtime du modèle de composants"),
    // --- Fichiers de test ou d'exemple des crates, jamais compilés ni liés ---
    ("libloading", "tests/", "DLL d'essai des tests de la crate"),
    ("system-deps", "src/tests/", "bibliothèque d'essai des tests de la crate"),
    ("simple-dns", "samples/", "fichier de zone DNS d'exemple (texte) nommé « .A », pris pour une archive par son nom"),
];

/// Extensions cherchées dans les sources des crates (nom de fichier seulement, casse ignorée).
const EXTENSIONS_BINAIRES: &[&str] = &["lib", "a", "o", "obj", "dll", "so"];

/// Dossiers `registry/src/<index>` du registre local de cargo.
fn index_du_registre() -> Vec<std::path::PathBuf> {
    let maison = std::env::var_os("CARGO_HOME").map(std::path::PathBuf::from).or_else(|| dirs::home_dir().map(|h| h.join(".cargo")));
    let Some(src) = maison.map(|m| m.join("registry").join("src")) else { return Vec::new() };
    let Ok(lecture) = std::fs::read_dir(&src) else { return Vec::new() };
    lecture.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect()
}

/// (crates du lockfile trouvées dans le registre local, fichiers binaires non inscrits « crate
/// version : chemin », entrées de `BINAIRES_CONNUS` dont la crate n'est plus dans le lockfile)
fn binaires_des_sources(v: &[Paquet], index: &[std::path::PathBuf], connus: &[(&str, &str, &str)]) -> (usize, Vec<String>, Vec<String>) {
    fn parcourir(racine: &std::path::Path, d: &std::path::Path, v: &mut Vec<String>) {
        let Ok(lecture) = std::fs::read_dir(d) else { return };
        for entree in lecture.filter_map(|e| e.ok()) {
            let chemin = entree.path();
            if chemin.is_dir() {
                parcourir(racine, &chemin, v);
                continue;
            }
            let ext = chemin.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if EXTENSIONS_BINAIRES.contains(&ext.as_str()) {
                let rel = chemin.strip_prefix(racine).expect("sous la racine");
                v.push(rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"));
            }
        }
    }
    let (mut presentes, mut non_inscrits) = (0usize, Vec::new());
    for p in v.iter().filter(|p| p.source.as_deref() == Some(CRATES_IO)) {
        let Some(racine) = index.iter().map(|i| i.join(format!("{}-{}", p.nom, p.version))).find(|r| r.is_dir()) else { continue };
        presentes += 1;
        let mut fichiers = Vec::new();
        parcourir(&racine, &racine, &mut fichiers);
        for f in fichiers {
            if !connus.iter().any(|(n, dossier, _)| *n == p.nom && f.starts_with(dossier)) {
                non_inscrits.push(format!("{} {} : {f}", p.nom, p.version));
            }
        }
    }
    let disparus = connus.iter().filter(|(n, _, _)| !v.iter().any(|p| p.nom == *n)).map(|(n, d, _)| format!("{n} {d}")).collect();
    (presentes, non_inscrits, disparus)
}

/// Le fork d'Opus est le SEUL paquet audiopus_sys, à sa version, sans source ; et Cargo.toml l'y
/// rattache. Sans `[patch.crates-io]`, cargo reprend sans erreur la crate de crates.io et son
/// opus.lib précompilée.
#[test]
fn t19_le_fork_d_opus_est_celui_que_cargo_prend() {
    let somme = "a".repeat(64);
    let entete = "version = 4\n\n[[package]]\nname = \"ghost-link\"\nversion = \"0.39.0\"\n";
    let registre = format!("\n[[package]]\nname = \"audiopus_sys\"\nversion = \"0.1.8\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{somme}\"\n");
    let local = "\n[[package]]\nname = \"audiopus_sys\"\nversion = \"0.1.8\"\n";
    for (cas, lock) in [
        ("crate de crates.io à la place du fork", format!("{entete}{registre}")),
        ("fork ET crate de crates.io", format!("{entete}{local}{registre}")),
        ("aucun audiopus_sys", entete.to_string()),
    ] {
        let e = ecarts_de_provenance(&paquets_de(&lock)).join("\n");
        assert!(e.contains("audiopus_sys") && e.contains("[patch.crates-io]"), "{cas} : écart non vu :\n{e}");
    }
    let e = ecarts_de_provenance(&paquets_de(&format!("{entete}{local}")));
    assert!(e.is_empty(), "fork seul : {e:?}");

    let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).expect("Cargo.toml lisible");
    assert!(ecarts_du_patch(&toml).is_empty(), "{:?}", ecarts_du_patch(&toml));
    let sans_patch: String = toml.lines().filter(|l| !l.starts_with("audiopus_sys")).map(|l| format!("{l}\n")).collect();
    assert!(!ecarts_du_patch(&sans_patch).is_empty(), "[patch.crates-io] sans le fork : écart non vu");
    let detourne = toml.replace("path = \"vendor/audiopus_sys\"", "path = \"ailleurs/audiopus_sys\"");
    assert!(!ecarts_du_patch(&detourne).is_empty(), "fork pris dans un autre dossier : écart non vu");
}

/// La bibliothèque Opus réellement liée est le fork compilé depuis les sources. Seul ce test voit
/// un `[patch.crates-io]` ignoré parce que src-tauri serait devenu membre d'un workspace parent :
/// le lockfile lu par la garde serait alors celui de la racine, pas celui-ci.
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn t19_l_opus_lie_est_le_fork() {
    // SAFETY : opus_get_version_string rend une chaîne C statique, terminée par un octet nul.
    let v = unsafe { std::ffi::CStr::from_ptr(audiopus::ffi::opus_get_version_string()) }.to_string_lossy().into_owned();
    assert!(v.contains("-src-audiopus_sys-"), "Opus lié : « {v} ». [patch.crates-io] absent ou ignoré ?");
}

/// Empreinte du fork d'Opus : sources C et build.rs. Une modification (durcissement retiré, test
/// de bornes supprimé) doit faire rougir la garde ; une mise à jour voulue change la constante
/// (procédure : docs/securite/dependances-v1.md).
#[test]
fn t19_le_fork_d_opus_a_l_empreinte_prevue() {
    for (nom, _, dossier, attendue) in LOCAUX_ADMIS {
        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dossier);
        let (empreinte, n) = empreinte_arbre(&racine);
        assert!(n > 100, "{nom} : {} mal lu ({n} fichiers)", racine.display());
        assert_eq!(&empreinte, attendue, "{nom} : le contenu de {dossier} a changé ({n} fichiers)");
    }
}

/// L'empreinte ignore les fins de ligne mais voit un octet changé, un fichier ajouté ou renommé.
#[test]
fn t19_l_empreinte_d_arbre_voit_chaque_changement() {
    let base = std::env::temp_dir().join(format!("ghost-link-t19-empreinte-{}", std::process::id()));
    let ecrire = |d: &str, fichiers: &[(&str, &[u8])]| {
        let r = base.join(d);
        for (chemin, contenu) in fichiers {
            let f = r.join(chemin);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, contenu).unwrap();
        }
        empreinte_arbre(&r).0
    };
    let reference = ecrire("a", &[("build.rs", b"fn main() {}\n"), ("opus/x.c", b"int x;\nint y;\n")]);
    assert_eq!(reference, ecrire("crlf", &[("build.rs", b"fn main() {}\r\n"), ("opus/x.c", b"int x;\r\nint y;\r\n")]));
    assert_ne!(reference, ecrire("octet", &[("build.rs", b"fn main() {}\n"), ("opus/x.c", b"int x;\nint z;\n")]));
    assert_ne!(reference, ecrire("ajout", &[("build.rs", b"fn main() {}\n"), ("opus/x.c", b"int x;\nint y;\n"), ("opus/y.c", b"")]));
    assert_ne!(reference, ecrire("renomme", &[("build.rs", b"fn main() {}\n"), ("opus/w.c", b"int x;\nint y;\n")]));
    let _ = std::fs::remove_dir_all(&base);
}

/// Le binaire ne contient pas l'emplacement du projet : ENABLE_HARDENING inscrit `__FILE__` de
/// chaque fichier C d'Opus (celt_assert), qui doit donc être un chemin relatif.
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn t19_l_exe_ne_contient_pas_l_emplacement_du_projet() {
    let exe = std::fs::read(std::env::current_exe().expect("exécutable")).expect("exécutable lisible");
    let compter = |aiguille: &[u8]| exe.windows(aiguille.len()).filter(|w| *w == aiguille).count();
    // Témoin : les chemins des assertions d'Opus sont bien dans le binaire.
    let relatifs = compter(b"opus\\celt/");
    assert!(relatifs > 10, "chemins des assertions d'Opus introuvables ({relatifs}) : test aveugle");
    let absolu = format!("{}\\vendor\\audiopus_sys", env!("CARGO_MANIFEST_DIR").replace('/', "\\"));
    let n = compter(absolu.as_bytes());
    assert_eq!(n, 0, "{n} chemins « {absolu}… » dans le binaire");
}

/// L'exécutable porte les deux protections de `.cargo/config.toml` : CFG dans les drapeaux de son en-tête, CET dans l'entrée de
/// type 20 de son répertoire de débogage.
#[cfg(all(windows, target_env = "msvc", target_arch = "x86_64"))]
#[test]
fn l_exe_porte_les_protections_de_windows() {
    let exe = std::fs::read(std::env::current_exe().expect("exécutable")).expect("exécutable lisible");
    let court = |p: usize| u16::from_le_bytes([exe[p], exe[p + 1]]) as usize;
    let long = |p: usize| court(p) | court(p + 2) << 16;
    let pe = long(0x3C);
    let facultatif = pe + 24;
    assert_ne!(court(facultatif + 70) & 0x4000, 0, "CFG absent");
    // Avec « nochecks », l'en-tête l'annonce aussi, mais aucun appel n'est contrôlé.
    assert!(include_str!("../.cargo/config.toml").contains("\"control-flow-guard=checks\""), "CFG annoncé, appels non contrôlés");
    // Ce test ne lit que son propre binaire : c'est build.rs qui refuse une version à publier sans elles.
    assert!(include_str!("../build.rs").lines().any(|l| l == "    exiger_les_protections();"), "build.rs ne les exige plus");
    let (rva, taille) = (long(facultatif + 160), long(facultatif + 164));
    let sections = facultatif + court(pe + 20);
    let debogage = (0..court(pe + 6))
        .map(|i| sections + 40 * i)
        .find(|s| (long(s + 12)..long(s + 12) + long(s + 16)).contains(&rva))
        .map(|s| rva - long(s + 12) + long(s + 20))
        .expect("répertoire de débogage");
    let cet = (0..taille / 28).map(|i| debogage + 28 * i).any(|e| long(e + 12) == 20 && long(long(e + 24)) & 1 == 1);
    assert!(cet, "CET absent");
}

/// Les macros et le générateur de code de tauri sont bornés avec lui : tauri 2.11 accepte toute
/// version 2.x de tauri-macros et tauri-codegen, et leur 2.8 ne compile pas avec lui.
#[test]
fn t19_les_macros_de_tauri_sont_bornees_avec_tauri() {
    let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).expect("Cargo.toml lisible");
    let v = paquets();
    for nom in ["tauri", "tauri-macros", "tauri-codegen"] {
        let borne = toml
            .lines()
            .find(|l| l.starts_with(&format!("{nom} = ")))
            .and_then(|l| l.split("version = \"~").nth(1))
            .and_then(|r| r.split('"').next())
            .unwrap_or_else(|| panic!("{nom} : pas de borne « ~x.y.z » dans Cargo.toml"));
        let prefixe = borne.rsplit_once('.').map(|(xy, _)| format!("{xy}.")).expect("borne x.y.z");
        let versions: Vec<&str> = v.iter().filter(|p| p.nom == nom).map(|p| p.version.as_str()).collect();
        assert!(!versions.is_empty() && versions.iter().all(|ver| ver.starts_with(&prefixe)), "{nom} : borne ~{borne}, lockfile {versions:?}");
    }
}

/// La cible de fuzzing `nettoyage_images` inclut meta.rs tel quel : chaque module du crate qu'il
/// emploie doit y être inclus aussi, et chaque crate qu'emploient ces modules être déclarée dans
/// fuzz/Cargo.toml (crate séparé, que `cargo test` ne compile pas).
#[test]
fn t19_la_cible_de_fuzzing_suit_meta() {
    let lire = |r: &str| std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(r)).unwrap_or_else(|e| panic!("{r} : {e}"));
    let production = |module: &str| lire(&format!("src/{module}.rs")).split("\nmod tests {").next().unwrap().to_string();
    // Racines des chemins `x::` d'un texte (pas après un identifiant ni après `::`).
    let racines = |texte: &str| -> BTreeSet<String> {
        let o = texte.as_bytes();
        let mut r = BTreeSet::new();
        for (i, _) in texte.match_indices("::") {
            let debut = o[..i].iter().rposition(|c| !(c.is_ascii_alphanumeric() || *c == b'_')).map_or(0, |p| p + 1);
            if debut < i && !(debut >= 1 && o[debut - 1] == b':') {
                r.insert(texte[debut..i].to_string());
            }
        }
        r
    };
    let cible = lire("fuzz/fuzz_targets/nettoyage_images.rs");
    let fuzz_toml = lire("fuzz/Cargo.toml");
    let app_toml = lire("Cargo.toml");
    // Crates déclarées par l'application (hors dev-dependencies), sous leur nom de chemin.
    let crates_app: BTreeSet<String> = app_toml
        .split("\n[")
        .filter(|s| s.starts_with("dependencies]") || s.starts_with("target.") && s.contains("'.dependencies]"))
        .flat_map(|s| s.lines().skip(1).filter_map(|l| l.split_once(" = ").map(|(n, _)| n.trim().replace('-', "_"))).collect::<Vec<_>>())
        .filter(|n| !n.starts_with('#') && !n.starts_with('"'))
        .collect();
    assert!(crates_app.contains("serde") && crates_app.contains("windows_sys"), "Cargo.toml mal lu : {crates_app:?}");
    let declare = |c: &str| fuzz_toml.lines().any(|l| l.split_once(" = ").is_some_and(|(n, _)| n.trim().replace('-', "_") == c));
    let (mut modules, mut a_lire, mut manques) = (BTreeSet::new(), vec!["meta".to_string()], Vec::new());
    while let Some(m) = a_lire.pop() {
        let texte = production(&m);
        for r in racines(&texte) {
            if crates_app.contains(&r) && !declare(&r) {
                manques.push(format!("crate {r} (employée par {m}.rs) absente de fuzz/Cargo.toml"));
            }
        }
        for (i, _) in texte.match_indices("crate::") {
            let nom: String = texte[i + 7..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            if !nom.is_empty() && modules.insert(nom.clone()) {
                if !(cible.contains(&format!("#[path = \"../../src/{nom}.rs\"]")) && cible.contains(&format!("mod {nom};"))) {
                    manques.push(format!("module {nom} (employé par {m}.rs) non inclus par nettoyage_images.rs"));
                }
                a_lire.push(nom);
            }
        }
    }
    assert!(modules.contains("zip_neutre"), "meta.rs mal lu : {modules:?}");
    manques.sort();
    manques.dedup();
    assert!(manques.is_empty(), "{manques:#?}");
}

/// La cible de fuzzing `reseau` est un crate séparé, que `cargo test` ne compile pas : elle n'exerce le code
/// livré que si chaque crate de l'application qu'elle emploie y a la même version et les mêmes options, et
/// si ce qu'elle remplace a la même valeur qu'en production.
#[test]
fn c9_la_cible_reseau_suit_l_application() {
    let lire = |r: &str| std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(r)).unwrap_or_else(|e| panic!("{r} : {e}")).replace('\r', "");
    let versions = |lock: &str| -> BTreeSet<(String, String)> { paquets_de(lock).into_iter().map(|p| (p.nom, p.version)).collect() };
    let (app, fuzz) = (versions(&lire("Cargo.lock")), versions(&lire("fuzz/Cargo.lock")));
    let propres = ["ghost-link-fuzz", "libfuzzer-sys"];
    let etrangeres: Vec<_> = fuzz.iter().filter(|p| !app.contains(p) && !propres.contains(&p.0.as_str())).collect();
    assert!(fuzz.len() > 100 && etrangeres.is_empty(), "versions que l'application n'a pas : {etrangeres:?}");

    // Une déclaration de l'application, ou celle de la cible : son nom, sa version et ses options.
    let declaration = |toml: &str, nom: &str| -> Option<(String, BTreeSet<String>)> {
        let l = toml.lines().find_map(|l| l.strip_prefix(nom)?.strip_prefix(" = "))?;
        let entre = |debut: &str, fin: char| l.split_once(debut).and_then(|(_, r)| r.split_once(fin)).map(|(v, _)| v.to_string());
        let options = entre("features = [", ']').unwrap_or_default();
        let mut options: BTreeSet<String> = options.split(',').map(|o| o.trim().trim_matches('"').to_string()).filter(|o| !o.is_empty()).collect();
        if !l.contains("default-features = false") {
            options.insert("default".into());
        }
        Some((entre("version = \"", '"').or_else(|| entre("\"", '"'))?, options))
    };
    let (app, fuzz) = (lire("Cargo.toml"), lire("fuzz/Cargo.toml"));
    let mut manques = Vec::new();
    for nom in [
        "audiopus", "ml-kem", "ml-dsa", "slh-dsa", "frodo-kem", "classic-mceliece-rust", "x25519-dalek", "ed25519-dalek", "chacha20poly1305", "hkdf", "hmac",
        "sha2-011", "sha3", "shake", "subtle", "getrandom", "rand_core", "rand_core-06", "zeroize",
    ] {
        let (a, f) = (declaration(&app, nom).unwrap_or_else(|| panic!("{nom} : absente de Cargo.toml")), declaration(&fuzz, nom));
        if !f.as_ref().is_some_and(|f| f.0 == a.0 && f.1.is_superset(&a.1)) {
            manques.push(format!("{nom} : application {a:?}, cible {f:?}"));
        }
    }
    assert!(manques.is_empty(), "{manques:#?}");
    assert!(fuzz.contains("audiopus_sys = { path = \"../vendor/audiopus_sys\" }"), "la cible n'emploie plus le fork d'Opus");

    let cible = lire("fuzz/fuzz_targets/reseau.rs");
    for (production, ligne) in [
        ("src/net.rs", "pub(crate) const INACTIVITE_MAX_QUIC: std::time::Duration = std::time::Duration::from_secs(180);"),
        ("src/tunnel/etat.rs", "pub const APPAIRAGE_ALPN: &[u8] = b\"ghost-link/appairage/1\";"),
    ] {
        assert!(lire(production).contains(ligne) && cible.contains(ligne), "{production} et la cible n'ont plus la même ligne : {ligne}");
    }
}

/// L'inventaire du code natif voit les autres chaînes de compilation que cc, cmake, bindgen et nasm.
#[test]
fn t19_est_natif_voit_les_autres_chaines_de_compilation() {
    let somme = "a".repeat(64);
    let mut lock = String::from("version = 4\n");
    let cas = [
        ("par-pkg-config", "pkg-config"),
        ("par-vcpkg", "vcpkg"),
        ("par-system-deps", "system-deps"),
        ("par-cxx-build", "cxx-build"),
        ("par-autotools", "autotools"),
        ("liaisons-sys-rs", ""),
        ("windows_x86_64_msvc", ""),
        ("windows_aarch64_gnullvm", ""),
        ("windows_i686_gnu", ""),
    ];
    for (nom, outil) in cas {
        lock += &format!("\n[[package]]\nname = \"{nom}\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{somme}\"\n");
        if !outil.is_empty() {
            lock += &format!("dependencies = [\n \"{outil}\",\n]\n");
        }
    }
    let v = paquets_de(&lock);
    assert_eq!(v.len(), cas.len());
    let non_vus: Vec<&str> = v.iter().filter(|p| !est_natif(p)).map(|p| p.nom.as_str()).collect();
    assert!(non_vus.is_empty(), "pas vus comme natifs : {non_vus:?}");
    // Une crate native inconnue de l'inventaire y est signalée.
    let (nouveaux, _) = ecarts_de_natifs(&v);
    assert!(nouveaux.contains(&"par-pkg-config".to_string()), "{nouveaux:?}");
}

/// Les fichiers binaires (.lib, .a, .o, .obj, .dll, .so) des sources des crates du lockfile sont
/// tous inscrits. Seules les crates présentes dans le registre local de cargo sont lues (une crate
/// absente n'a pas été compilée ici) ; si AUCUNE ne l'est, le test est aveugle et échoue.
#[test]
fn t19_les_binaires_des_crates_sont_inventories() {
    let v = paquets();
    let index = index_du_registre();
    let (presentes, non_inscrits, disparus) = binaires_des_sources(&v, &index, BINAIRES_CONNUS);
    assert!(presentes > 100, "registre local de cargo introuvable ou presque vide ({presentes} crates lues dans {index:?}) : test aveugle");
    assert!(non_inscrits.is_empty(), "binaires non inscrits dans BINAIRES_CONNUS ({}) : {:#?}", non_inscrits.len(), &non_inscrits[..non_inscrits.len().min(40)]);
    assert!(disparus.is_empty(), "crates plus dans le lockfile : {disparus:?}. Les retirer de BINAIRES_CONNUS.");
}

/// La recherche de binaires voit un fichier non inscrit et ignore une crate absente du registre.
#[test]
fn t19_la_recherche_de_binaires_voit_chaque_ecart() {
    let base = std::env::temp_dir().join(format!("ghost-link-t19-registre-{}", std::process::id()));
    let index = base.join("index.exemple");
    for (chemin, contenu) in [("piege-1.0.0/src/lib.rs", ""), ("piege-1.0.0/lib/x.LIB", "x"), ("admise-2.0.0/bin/y.dll", "y"), ("admise-2.0.0/z.txt", "")] {
        let f = index.join(chemin);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, contenu).unwrap();
    }
    let somme = "a".repeat(64);
    let lock: String = ["piege 1.0.0", "admise 2.0.0", "absente 3.0.0"]
        .iter()
        .map(|nv| {
            let (n, ver) = nv.split_once(' ').unwrap();
            format!("\n[[package]]\nname = \"{n}\"\nversion = \"{ver}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{somme}\"\n")
        })
        .collect();
    let v = paquets_de(&format!("version = 4\n{lock}"));
    let connus = [("admise", "bin/", "essai"), ("partie", "lib/", "essai")];
    let (presentes, non_inscrits, disparus) = binaires_des_sources(&v, &[index], &connus);
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(presentes, 2);
    assert_eq!(non_inscrits, ["piege 1.0.0 : lib/x.LIB"]);
    assert_eq!(disparus, ["partie lib/"]);
}

/// Le sceau du masque jetable emploie `poly1305` directement. La crate était déjà là (par
/// `chacha20poly1305`) : la déclarer n'ajoute aucune crate, ne change ni version ni somme de
/// contrôle ; seule l'option `zeroize` s'ajoute à ses dépendances.
#[test]
fn p9_poly1305_dependance_directe_sans_crate_neuve() {
    let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).expect("Cargo.toml lisible");
    let ligne = r#"poly1305 = { version = "=0.9.1", default-features = false, features = ["zeroize"] }"#;
    assert_eq!(toml.lines().filter(|l| *l == ligne).count(), 1, "Cargo.toml doit déclarer exactement : {ligne}");
    assert_eq!(toml.lines().filter(|l| l.starts_with("poly1305 ")).count(), 1, "une seule déclaration de poly1305");
    let v = paquets();
    let p: Vec<&Paquet> = v.iter().filter(|p| p.nom == "poly1305").collect();
    assert_eq!(p.len(), 1, "un seul paquet poly1305");
    assert_eq!(p[0].version, "0.9.1");
    assert_eq!(p[0].source.as_deref(), Some(CRATES_IO));
    assert_eq!(p[0].somme.as_deref(), Some("6e2d0073b297041425c7c3df6eb4792d598a15323fe63346852b092eca02904c"), "même somme de contrôle qu'avant");
    assert!(p[0].deps.iter().any(|d| d == "zeroize"), "option zeroize active : {:?}", p[0].deps);
    let nous: Vec<&Paquet> = v.iter().filter(|p| p.nom == "ghost-link").collect();
    assert_eq!(nous.len(), 1);
    assert!(nous[0].deps.iter().any(|d| d == "poly1305"), "ghost-link cite poly1305");
}
