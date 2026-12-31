//! Noyau cryptographique des couches 2 à 8.
//!
//! Ce module ASSEMBLE des primitives publiées et testées
//! (RustCrypto : ML-KEM, ML-DSA, SLH-DSA, FrodoKEM, HKDF, XChaCha20-Poly1305 ; dalek : X25519,
//! Ed25519 ; classic-mceliece-rust). Une seule est écrite ici, le partage de la sauvegarde de secours
//! en trois parts (`shamir`) : il est comparé à une référence indépendante, et son arithmétique est
//! essayée sur toutes ses entrées. Les combinateurs sont choisis pour tenir tant qu'UNE de leurs
//! entrées tient :
//! - `kdf` : HKDF-SHA-512 ⊕ HKDF-SHA3-512 (deux familles de hachage) ;
//! - `kem` : X25519 + ML-KEM-1024 + FrodoKEM-1344 + Classic McEliece, le secret étant lié à tout
//!   ce qui a circulé (clés publiques et chiffrés) ;
//! - `sig` : Ed25519 ET ML-DSA-87, sous une racine d'identité SLH-DSA-SHA2-256s.
//!
//! Les secrets vivent dans des `Secret<N>` : déplacés sans être recopiés, effacés à la destruction.
//! Une copie est toujours voulue ; elle a sa propre place et s'efface pareil.

// `forbid` vaudrait aussi pour les sous-modules : ceux qui ont droit à l'`unsafe` sont autorisés un par un.
// Liste et raisons : `garde_unsafe`.
#![deny(unsafe_code)]

pub(crate) mod aead;
pub(crate) mod codec;
#[allow(unsafe_code)]
pub(crate) mod coffre;
#[allow(unsafe_code)]
pub(crate) mod dpapi;
pub(crate) mod identite;
pub(crate) mod alea;
pub(crate) mod kdf;
pub(crate) mod kem;
#[allow(unsafe_code)]
pub(crate) mod memoire;
pub(crate) mod secours;
pub(crate) mod secret;
pub(crate) mod shamir;
pub(crate) mod sig;
#[allow(unsafe_code)]
pub(crate) mod tpm;

pub(crate) use secret::Secret;

#[cfg(test)]
mod tests {
    use super::{aead, kem, sig, Secret};

    /// Générateur déterministe (xorshift64*) : entrées hostiles reproductibles.
    struct Xorshift(u64);
    impl Xorshift {
        fn octets(&mut self, n: usize) -> Vec<u8> {
            (0..n)
                .map(|_| {
                    self.0 ^= self.0 >> 12;
                    self.0 ^= self.0 << 25;
                    self.0 ^= self.0 >> 27;
                    (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
                })
                .collect()
        }
    }

    /// Tout ce qu'un pair peut envoyer (clés publiques, chiffrés, signatures, boîtes) passe par
    /// ces décodeurs : aucune entrée, de n'importe quelle longueur, ne doit les faire paniquer, et
    /// aucune entrée aléatoire ne doit passer pour une signature valide.
    #[test]
    fn p4_les_decodeurs_ne_paniquent_jamais_sur_des_octets_hostiles() {
        let mut r = Xorshift(0x9e37_79b9_7f4a_7c15);
        let (dk_m, _) = kem::mlkem::generer();
        let (dk_f, _) = kem::frodo::generer();
        let (e, _) = kem::x25519::Ephemere::generer();
        let vk = sig::CleSignature::generer().publique();
        let racine = sig::Racine::generer().publique();
        let boite = aead::Boite::new(&Secret::aleatoire());
        let longueurs = |exacte: usize| [0, 1, exacte - 1, exacte, exacte + 1];
        for _ in 0..8 {
            for n in longueurs(kem::mlkem::TAILLE_PUBLIQUE) {
                let _ = kem::mlkem::encapsuler(&r.octets(n));
                let _ = dk_m.decapsuler(&r.octets(n));
            }
            for n in longueurs(21_696) {
                let _ = kem::frodo::encapsuler(&r.octets(n.min(21_520 + 1)));
                let _ = dk_f.decapsuler(&r.octets(n));
            }
            let _ = e.partager(&r.octets(32).try_into().unwrap());
            for n in longueurs(sig::TAILLE_VERIFICATION) {
                if let Some(v) = sig::CleVerification::depuis(&r.octets(n)) {
                    assert!(!v.verifier("e", b"m", &r.octets(sig::TAILLE_SIGNATURE)));
                }
            }
            for n in longueurs(sig::TAILLE_SIGNATURE) {
                assert!(!vk.verifier("e", b"m", &r.octets(n)));
            }
            for n in longueurs(sig::TAILLE_RACINE_PUBLIQUE) {
                let _ = sig::RacinePublique::depuis(&r.octets(n));
            }
            assert!(!racine.verifier("e", b"m", &r.octets(sig::TAILLE_SIGNATURE_RACINE)));
            for n in [0, 23, 24, 39, 40, 41, 1000] {
                assert!(boite.ouvrir(b"", &r.octets(n)).is_none());
            }
        }
        // McEliece : toute suite de 1 044 992 octets est une matrice, donc une clé « valide ».
        let (dk_c, _) = kem::mceliece::generer();
        let _ = kem::mceliece::encapsuler(&r.octets(kem::mceliece::TAILLE_PUBLIQUE));
        for n in longueurs(kem::mceliece::TAILLE_CHIFFRE) {
            let _ = dk_c.decapsuler(&r.octets(n));
        }
    }
}
