//! libFuzzer joue les entrées sur le fil principal : 1 Mio de pile sous Windows, trop peu pour une poignée de
//! main dont AddressSanitizer gonfle les cadres.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:67108864");
    }
}
