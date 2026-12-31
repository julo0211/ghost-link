//! Tunnel appairé (couches 2, 4 et 8) : voir `docs/securite/tunnel-v1.md`.

#![cfg_attr(not(test), forbid(unsafe_code))]

pub(crate) mod appairage;
pub(crate) mod cadence;
pub(crate) mod datagramme;
pub(crate) mod enregistrement;
pub(crate) mod etat;
pub(crate) mod lien;
pub(crate) mod poignee;
pub(crate) mod ratchet;
pub(crate) mod trousseau;

pub use etat::{Securite, APPAIRAGE_ALPN};
pub use lien::Lien;
