#![no_main]
//! Tout ce qui lit des octets choisis par un pair, hors net.rs : datagrammes audio (libopus), poignée de
//! main, renouvellement des clés, enregistrements et cellules. Les modules de PRODUCTION, inclus tels quels.
//! Le premier octet choisit le lecteur (`LECTEURS`, src/lecteurs.rs, partagé avec `cargo test`), la suite
//! est son entrée.
//!
//! Corpus de départ, de vrais messages : `GL_GRAINES_FUZZ=<dossier> cargo test --locked -- c9_fuzz_`, le
//! dossier existant déjà (`fuzz/corpus/reseau`).

#[allow(dead_code)]
#[path = "../../src/datagramme_audio.rs"]
mod datagramme_audio;
#[allow(dead_code)]
#[path = "../../src/fuzz.rs"]
mod fuzz;
#[allow(dead_code)]
#[path = "../../src/lecteurs.rs"]
mod lecteurs;

#[allow(dead_code)]
#[path = "../../src/crypto"]
mod crypto {
    pub(crate) mod aead;
    pub(crate) mod alea;
    pub(crate) mod codec;
    pub(crate) mod identite;
    pub(crate) mod kdf;
    pub(crate) mod kem;
    pub(crate) mod memoire;
    pub(crate) mod secret;
    pub(crate) mod sig;

    pub(crate) use secret::Secret;
}

#[allow(dead_code)]
#[path = "../../src/tunnel"]
mod tunnel {
    pub(crate) mod appairage;
    pub(crate) mod cadence;
    pub(crate) mod datagramme;
    pub(crate) mod enregistrement;
    pub(crate) mod poignee;
    pub(crate) mod ratchet;

    // etat.rs demande iroh et l'état de l'application ; les modules ci-dessus n'en lisent que ceci.
    pub(crate) mod etat {
        pub const APPAIRAGE_ALPN: &[u8] = b"ghost-link/appairage/1";
    }
}

// Ce qu'ils lisent du reste de l'application (mêmes valeurs qu'en production : garde de `cargo test`).
mod net {
    pub(crate) const INACTIVITE_MAX_QUIC: std::time::Duration = std::time::Duration::from_secs(180);
}
mod profil {
    pub fn profil_jetable() -> bool {
        false
    }
}

extern "C" {
    fn abort() -> !;
}

/// Sous Windows, l'abandon de Rust (`__fastfail`) échappe à libFuzzer, qui n'écrirait pas l'entrée fautive.
/// Celui du C passe par SIGABRT, qu'il intercepte.
fn abandonner_par_le_c() {
    std::panic::set_hook(Box::new(|panique| {
        eprintln!("{panique}");
        // SAFETY : `abort` ne prend rien et ne rend jamais la main.
        unsafe { abort() }
    }));
}

libfuzzer_sys::fuzz_target!(init: { abandonner_par_le_c(); lecteurs::moi(); }, |o: &[u8]| {
    let Some((&choix, entree)) = o.split_first() else { return };
    let l = &lecteurs::LECTEURS[usize::from(choix) % lecteurs::LECTEURS.len()];
    let (r, pic) = fuzz::plus_grande_allocation(|| (l.lire)(entree));
    if let Err(e) = r {
        panic!("{} : {e}", l.nom);
    }
    assert!(pic <= l.plafond, "{} : {pic} octets réservés d'un coup, plafond {}", l.nom, l.plafond);
});
