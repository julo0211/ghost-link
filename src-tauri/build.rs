fn main() {
    exiger_les_protections();
    tauri_build::build()
}

/// `.cargo/config.toml` demande deux protections de Windows contre une mémoire corrompue. Une variable RUSTFLAGS le remplace, et
/// cargo lancé d'un autre dossier ne le lit pas : l'exécutable les perdrait sans un mot. Une version à publier ne se fait pas sans.
fn exiger_les_protections() {
    let lire = |nom: &str| std::env::var(nom).unwrap_or_default();
    let drapeaux = lire("CARGO_ENCODED_RUSTFLAGS");
    let demandees = drapeaux.contains("control-flow-guard=checks") && drapeaux.contains("/CETCOMPAT");
    if demandees || lire("CARGO_CFG_TARGET_ENV") != "msvc" || lire("CARGO_CFG_TARGET_ARCH") != "x86_64" {
        return;
    }
    let dit = "CFG et CET absents : une variable RUSTFLAGS remplace .cargo/config.toml, ou cargo n'est pas lancé depuis src-tauri";
    assert!(lire("PROFILE") != "release", "{dit}");
    println!("cargo:warning={dit}");
}
