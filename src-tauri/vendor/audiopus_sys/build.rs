#![deny(rust_2018_idioms)]

// Fork local de audiopus_sys 0.1.8 (ghost link, 2026-12).
//
// Seule la branche Windows/MSVC change : au lieu de lier la bibliotheque precompilee livree
// dans la crate d'origine (dossier `msvc/`, supprime de ce fork), on compile les sources C
// d'Opus embarquees (dossier `opus/`) avec la crate `cc`. La liste des fichiers est lue dans
// les fichiers `opus/*_sources.mk` (ceux du systeme de construction d'Opus), pas recopiee ici.
//
// Les autres plates-formes (Unix, MinGW) gardent le comportement d'origine a l'identique :
// les fonctions `build_opus` (cfg unix/gnu), `find_via_pkg_config`, `default_library_linking`,
// `find_installed_opus`, `is_static_build` et `main` sont celles de la 0.1.8.
//
// Garanties de la branche MSVC :
// - aucun binaire precompile n'est lie : la seule bibliotheque annoncee a rustc est celle que
//   `cc` vient de produire dans OUT_DIR ;
// - LIBOPUS_LIB_DIR / OPUS_LIB_DIR (qui faisaient lier une bibliotheque externe) sont REFUSES ;
// - la feature `dynamic` (opus.dll precompilee) est remplacee par une liaison statique, avec un
//   avertissement visible.
//
// Variante SIMD (variable d'environnement AUDIOPUS_SYS_SIMD, lue a la compilation) :
// - `sse2` (defaut sur x86_64) : noyaux SSE/SSE2 d'Opus appeles directement, sans detection
//   a l'execution (SSE2 fait partie de l'ABI x86_64, toute machine x86_64 l'a) ;
// - `c` (defaut sur les autres architectures) : C pur, aucun intrinseque ;
// - `rtcd` : comme opus/win32/config.h, SSE/SSE2 presumes + SSE4.1 choisi a l'execution par
//   CPUID. Dans une version flottante de CETTE version d'Opus, SSE4.1 ne sert qu'a l'analyse
//   VAD de l'encodeur (NSQ et VQ_WMat SSE4.1 sont desactives par `#if 0` dans les sources) ;
//   la variante n'est gardee que pour comparer au binaire precompile.

#[cfg(any(all(windows, target_env = "msvc"), all(feature = "generate_binding")))]
use std::path::PathBuf;
use std::{env, path::Path};

#[cfg(any(unix, target_env = "gnu"))]
use std::process::Command;

/// Outputs the library-file's prefix as word usable for actual arguments on
/// commands or paths.
// Fork : plus appelee dans la branche MSVC (aucune bibliotheque externe n'y est liee).
#[cfg_attr(all(windows, target_env = "msvc"), allow(dead_code))]
fn rustc_linking_word(is_static_link: bool) -> &'static str {
    if is_static_link {
        "static"
    } else {
        "dylib"
    }
}

/// Generates a new binding at `src/lib.rs` using `src/wrapper.h`.
#[cfg(feature = "generate_binding")]
fn generate_binding() {
    const ALLOW_UNCONVENTIONALS: &'static str = "#![allow(non_upper_case_globals)]\n\
                                                 #![allow(non_camel_case_types)]\n\
                                                 #![allow(non_snake_case)]\n";

    let bindings = bindgen::Builder::default()
        .header("src/wrapper.h")
        .raw_line(ALLOW_UNCONVENTIONALS)
        .generate()
        .expect("Unable to generate binding.");

    let binding_target_path = PathBuf::new().join("src").join("lib.rs");

    bindings
        .write_to_file(binding_target_path)
        .expect("Could not write binding to the file at `src/lib.rs`");

    println!("cargo:info=Successfully generated binding.");
}

/// Builds Opus on Unix or GNU.
/// If we want to build for Window's GNU-toolchain, we need to build in MSYS2.
///
/// Building Opus consists of four steps:
/// 1. Run `autogen.sh`.
/// 2. Configure the generated file to prepare building.
/// 3. Building Opus.
/// 4. Installing the built Opus in `OUT_DIR`.
#[cfg(any(unix, target_env = "gnu"))]
fn build_opus(build_directory: &Path, is_static: bool, installed_lib_directory: &Option<String>) {
    let is_static_text = rustc_linking_word(is_static);

    if let Some(prebuilt_directory) = installed_lib_directory {
        println!(
            "{}",
            format!("cargo:rustc-link-lib={}=opus", is_static_text)
        );
        println!("cargo:rustc-link-search=native={}", prebuilt_directory);

        return;
    }

    let opus_path = Path::new("opus")
        .canonicalize()
        .expect("Could not canonicalise.");

    println!(
        "cargo:info=Opus source path: {:?}.",
        &opus_path.to_string_lossy()
    );
    println!(
        "cargo:info=Opus will be built as {}-library.",
        is_static_text
    );

    let copy_command_result = Command::new("cp")
        .arg("-r")
        .arg(&opus_path)
        .arg(&build_directory)
        .status()
        .expect(&format!(
            "Failed to copy Opus files to: {}",
            &build_directory
                .to_str()
                .expect("Build Path contains invalid characters.")
        ));

    if !copy_command_result.success() {
        panic!("Failed to copy Opus files.");
    }

    let opus_path = build_directory.join("opus");

    let sh_command_result = Command::new("sh")
        .arg("autogen.sh")
        .current_dir(&opus_path)
        .status()
        .expect("Failed to run `sh autogen.sh`.");

    if !sh_command_result.success() {
        panic!("Failed to autogen Opus.");
    }

    let mut command_builder = Command::new("sh");
    command_builder.arg("configure");

    if is_static {
        command_builder
            .arg("--enable-static")
            .arg("--disable-shared");
    } else {
        command_builder
            .arg("--disable-static")
            .arg("--enable-shared");
    }

    let command_result = command_builder
        .arg("--disable-doc")
        .arg("--disable-extra-programs")
        .arg("--with-pic")
        .arg("--prefix")
        .arg(
            build_directory
                .to_str()
                .expect("Build Path contains invalid characters.")
                .replace("\\", "/"),
        )
        .current_dir(&opus_path)
        .status()
        .expect("Failed to run `configure` Opus.");

    if !command_result.success() {
        panic!("Failed to configure Opus.");
    }

    let make_command_result = Command::new("make")
        .current_dir(&opus_path)
        .status()
        .expect("Failed to run `make`.");

    if !make_command_result.success() {
        panic!("Failed to build Opus via `make`.");
    }

    let make_install_command_result = Command::new("make")
        .arg("install")
        .current_dir(&opus_path)
        .status()
        .expect("Failed to run `make install`.");

    if !make_install_command_result.success() {
        panic!("Failed to install Opus via `make install`.");
    }

    println!("cargo:rustc-link-lib={}=opus", is_static_text);
    println!(
        "cargo:rustc-link-search=native={}/lib",
        build_directory.display()
    );
}

/// Windows/MSVC : compile Opus depuis les sources embarquees, ne lie aucun binaire precompile.
#[cfg(all(windows, target_env = "msvc"))]
fn build_opus(_build_directory: &Path, is_static: bool, installed_lib_directory: &Option<String>) {
    if let Some(dir) = installed_lib_directory {
        panic!(
            "audiopus_sys (fork ghost link) : LIBOPUS_LIB_DIR / OPUS_LIB_DIR = `{}` est refuse. \
             Ce fork compile Opus depuis les sources et ne lie aucune bibliotheque externe ; \
             retirez la variable d'environnement.",
            dir
        );
    }

    if !is_static {
        println!(
            "cargo:warning=audiopus_sys (fork ghost link) : liaison dynamique demandee, mais \
             l'opus.dll precompilee a ete retiree ; Opus est compile depuis les sources et lie \
             statiquement."
        );
    }

    compile_opus_from_source();
}

/// Lit un fichier `.mk` d'Opus et rend la liste de fichiers de la variable `name`.
///
/// Format attendu (celui des fichiers d'Opus) : `NOM = a.c \` puis une valeur par ligne,
/// les lignes se terminant par `\` continuant la variable.
#[cfg(all(windows, target_env = "msvc"))]
fn mk_variable(mk_path: &Path, name: &str) -> Vec<String> {
    let text = std::fs::read_to_string(mk_path)
        .unwrap_or_else(|e| panic!("lecture de {} impossible : {}", mk_path.display(), e));

    let mut values = Vec::new();
    let mut inside = false;
    let mut found = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();

        if !inside {
            let mut parts = line.splitn(2, '=');
            let key = parts.next().unwrap_or("").trim();
            if key != name {
                continue;
            }
            let rest = match parts.next() {
                Some(rest) => rest,
                None => continue,
            };
            found = true;
            inside = true;
            let continues = rest.trim_end().ends_with('\\');
            values.extend(
                rest.trim_end_matches('\\')
                    .split_whitespace()
                    .map(str::to_owned),
            );
            if !continues {
                break;
            }
        } else {
            let continues = line.ends_with('\\');
            values.extend(
                line.trim_end_matches('\\')
                    .split_whitespace()
                    .map(str::to_owned),
            );
            if !continues {
                break;
            }
        }
    }

    if !found || values.is_empty() {
        panic!(
            "variable `{}` absente ou vide dans {}",
            name,
            mk_path.display()
        );
    }

    values
}

#[cfg(all(windows, target_env = "msvc"))]
fn compile_opus_from_source() {
    // Chemin RELATIF : cargo lance build.rs depuis le dossier de la crate. ENABLE_HARDENING inscrit
    // __FILE__ dans le binaire (celt_assert) ; un chemin absolu y laisserait l'emplacement du projet
    // et rendrait le binaire dependant du dossier de construction.
    let opus = PathBuf::from("opus");
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH manquant");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=opus");
    println!("cargo:rerun-if-env-changed=AUDIOPUS_SYS_SIMD");
    println!("cargo:rerun-if-env-changed=LIBOPUS_LIB_DIR");
    println!("cargo:rerun-if-env-changed=OPUS_LIB_DIR");
    println!("cargo:rerun-if-env-changed=LIBOPUS_STATIC");
    println!("cargo:rerun-if-env-changed=OPUS_STATIC");

    let is_x86 = target_arch == "x86_64" || target_arch == "x86";
    let default_simd = if target_arch == "x86_64" { "sse2" } else { "c" };
    let simd = env::var("AUDIOPUS_SYS_SIMD").unwrap_or_else(|_| default_simd.to_owned());
    match simd.as_str() {
        "c" => {}
        "sse2" | "rtcd" if is_x86 => {}
        other => panic!(
            "AUDIOPUS_SYS_SIMD=`{}` non pris en charge pour l'architecture `{}` \
             (valeurs : c, sse2, rtcd ; sse2/rtcd seulement sur x86/x86_64)",
            other, target_arch
        ),
    }

    let celt_mk = opus.join("celt_sources.mk");
    let silk_mk = opus.join("silk_sources.mk");
    let opus_mk = opus.join("opus_sources.mk");

    // Version flottante (pas de FIXED_POINT) : CELT + SILK commun + SILK flottant + couche
    // Opus + analyse (OPUS_SOURCES_FLOAT, utilisee par l'encodeur en mode flottant).
    let mut sources: Vec<String> = Vec::new();
    sources.extend(mk_variable(&celt_mk, "CELT_SOURCES"));
    sources.extend(mk_variable(&silk_mk, "SILK_SOURCES"));
    sources.extend(mk_variable(&silk_mk, "SILK_SOURCES_FLOAT"));
    sources.extend(mk_variable(&opus_mk, "OPUS_SOURCES"));
    sources.extend(mk_variable(&opus_mk, "OPUS_SOURCES_FLOAT"));

    if simd == "sse2" || simd == "rtcd" {
        sources.extend(mk_variable(&celt_mk, "CELT_SOURCES_SSE"));
        sources.extend(mk_variable(&celt_mk, "CELT_SOURCES_SSE2"));
    }
    if simd == "rtcd" {
        sources.extend(mk_variable(&celt_mk, "CELT_SOURCES_SSE4_1"));
        sources.extend(mk_variable(&silk_mk, "SILK_SOURCES_SSE4_1"));
    }

    let mut build = cc::Build::new();

    for source in &sources {
        let path = opus.join(source);
        if !path.is_file() {
            panic!("fichier source Opus introuvable : {}", path.display());
        }
        build.file(path);
    }

    build
        // En-tetes : publics (include/), CELT, SILK, SILK flottant, et la racine d'opus/
        // (certains fichiers incluent "celt/..." ou "silk/..."). Pas opus/win32 : on ne
        // definit pas HAVE_CONFIG_H, toutes les options sont passees ci-dessous.
        .include(opus.join("include"))
        .include(opus.join("celt"))
        .include(opus.join("silk"))
        .include(opus.join("silk").join("float"))
        .include(&opus)
        // Compilation de la bibliotheque elle-meme (en-tetes internes, visibilite).
        .define("OPUS_BUILD", None)
        // MSVC ne connait pas les tableaux a taille variable du C99 ; stack_alloc.h exige
        // VAR_ARRAYS, USE_ALLOCA ou NONTHREADSAFE_PSEUDOSTACK. Le dernier n'est pas sur en
        // multi-thread (l'application a plusieurs encodeurs/decodeurs en parallele).
        // USE_ALLOCA est le choix de opus/win32/config.h.
        .define("USE_ALLOCA", None)
        // Verifications d'etat bon marche d'Opus (configure.ac les active par defaut :
        // --disable-hardening pour les couper). celt_assert() devient actif et les etats
        // decodeur sont valides a chaque appel : une incoherence interne termine le
        // processus (abort) au lieu de laisser ecrire hors limites.
        .define("ENABLE_HARDENING", None)
        // Chaine rendue par opus_get_version_string() ("libopus " + PACKAGE_VERSION).
        // Distincte de celle du binaire precompile ("libopus 1.3") pour qu'on sache, a
        // l'execution, quelle bibliotheque est liee.
        .define("PACKAGE_VERSION", "\"1.3-src-audiopus_sys-0.1.8\"")
        // Avertissements : `cc` passe /W4 (sauf si CFLAGS est defini). Mesure du 2026-12-18
        // (MSVC 14.52) : 0 avertissement en /W3, 171 en /W4, tous dans trois categories
        // retirees ci-dessous ; toute AUTRE categorie de niveau 1 a 4 reste affichee.
        // C4244 : conversion pouvant perdre des donnees (101, arithmetique DSP voulue).
        .flag("/wd4244")
        // C4310 : un cast tronque une constante (65, macros de constantes en virgule fixe).
        .flag("/wd4310")
        // C4701 : variable locale peut-etre non initialisee (5 : silk/dec_API.c 302,
        // src/opus_decoder.c 610, silk/enc_API.c 220, silk/float/encode_frame_FLP.c 251,
        // src/opus_encoder.c 1182). Les deux sites du decodeur relus : faux positifs
        // (variable toujours ecrite par une branche correlee). Les trois de l'encodeur
        // (donnees locales du micro, pas du reseau) : gardes correlees du meme type, non prouves.
        .flag("/wd4701");

    if simd == "sse2" || simd == "rtcd" {
        // Les intrinseques SSE/SSE2 se compilent sans option particuliere sous MSVC.
        // PRESUME : appel direct des noyaux SSE, sans table de dispatch (SSE2 est garanti par
        // l'ABI x86_64 ; sur x86 32 bits la cible Rust i686 exige aussi SSE2).
        build
            .define("OPUS_X86_MAY_HAVE_SSE", None)
            .define("OPUS_X86_MAY_HAVE_SSE2", None)
            .define("OPUS_X86_PRESUME_SSE", None)
            .define("OPUS_X86_PRESUME_SSE2", None);
    }
    if simd == "rtcd" {
        // Comme opus/win32/config.h : SSE4.1 compile, choisi a l'execution (CPUID).
        build
            .define("OPUS_X86_MAY_HAVE_SSE4_1", None)
            .define("OPUS_HAVE_RTCD", None);
    }

    println!(
        "cargo:info=Opus compile depuis les sources ({} fichiers C, variante SIMD `{}`).",
        sources.len(),
        simd
    );

    // Produit OUT_DIR/libopus.a (nom choisi par `cc`, archive au format .lib de MSVC) et annonce
    // a rustc `static=opus` + `native=OUT_DIR`.
    build.compile("opus");
}

#[cfg(any(unix, target_env = "gnu"))]
fn find_via_pkg_config(is_static: bool) -> bool {
    pkg_config::Config::new()
        .statik(is_static)
        .probe("opus")
        .is_ok()
}

/// Based on the OS or target environment we are building for,
/// this function will return an expected default library linking method.
///
/// If we build for Windows, MacOS, or Linux with musl, we will link statically.
/// However, if you build for Linux without musl, we will link dynamically.
///
/// **Info**:
/// This is a helper-function and may not be called if
/// if the `static`-feature is enabled, the environment variable
/// `LIBOPUS_STATIC` or `OPUS_STATIC` is set.
fn default_library_linking() -> bool {
    #[cfg(any(windows, target_os = "macos", target_env = "musl"))]
    {
        true
    }
    #[cfg(any(target_os = "freebsd", all(unix, target_env = "gnu")))]
    {
        false
    }
}

fn find_installed_opus() -> Option<String> {
    if let Ok(lib_directory) = env::var("LIBOPUS_LIB_DIR") {
        Some(lib_directory)
    } else if let Ok(lib_directory) = env::var("OPUS_LIB_DIR") {
        Some(lib_directory)
    } else {
        None
    }
}

fn is_static_build() -> bool {
    if cfg!(feature = "static") && cfg!(feature = "dynamic") {
        default_library_linking()
    } else if cfg!(feature = "static")
        || env::var("LIBOPUS_STATIC").is_ok()
        || env::var("OPUS_STATIC").is_ok()
    {
        println!("cargo:info=Static feature or environment variable found.");

        true
    } else if cfg!(feature = "dynamic") {
        println!("cargo:info=Dynamic feature enabled.");

        false
    } else {
        println!("cargo:info=No feature or environment variable found, linking by default.");

        default_library_linking()
    }
}

fn main() {
    #[cfg(feature = "generate_binding")]
    generate_binding();

    let installed_lib_directory = find_installed_opus();

    let is_static = is_static_build();

    #[cfg(any(unix, target_env = "gnu"))]
    {
        if env::var("LIBOPUS_NO_PKG").is_ok() || env::var("OPUS_NO_PKG").is_ok() {
            println!("cargo:info=Bypassed `pkg-config`.");
        } else if find_via_pkg_config(is_static) {
            println!("cargo:info=Found `Opus` via `pkg_config`.");

            return;
        } else {
            println!("cargo:info=`pkg_config` could not find `Opus`.");
        }
    }

    let build_variable =
        std::env::var("OUT_DIR").expect("Environment variable `OUT_DIR` is missing.");

    let build_path = Path::new(&build_variable);

    build_opus(&build_path, is_static, &installed_lib_directory);
}
