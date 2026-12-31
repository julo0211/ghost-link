#![no_main]
//! Ré-encodage des images reçues des pairs (couche 9) : le module de PRODUCTION, inclus tel quel.
//! Sous libFuzzer, une panique fait avorter le processus avant le `catch_unwind` de
//! `reencoder_sync` : chaque panique d'un décodeur ressort donc comme un crash à examiner, même
//! si l'application la rattrape (elle refuse alors l'image).

#[allow(dead_code)]
#[path = "../../src/reencodage.rs"]
mod reencodage;

libfuzzer_sys::fuzz_target!(|o: &[u8]| {
    let _ = reencodage::reencoder_sync(o);
});
