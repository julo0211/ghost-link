#![no_main]
//! Nettoyage des métadonnées des images inline avant envoi (meta.rs, JPEG/PNG/WebP/GIF) : le
//! module de PRODUCTION, inclus tel quel.

#[allow(dead_code)]
#[path = "../../src/meta.rs"]
mod meta;

// Module employé par meta.rs (`crate::zip_neutre`) : sans lui, la cible ne compile pas.
#[allow(dead_code)]
#[path = "../../src/zip_neutre.rs"]
mod zip_neutre;

libfuzzer_sys::fuzz_target!(|o: &[u8]| {
    let _ = meta::prepare_bytes(o);
});
