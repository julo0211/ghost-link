//! AEAD de l'intérieur du tunnel (couche 4) : XChaCha20-Poly1305.
//!
//! L'extérieur est l'AES-256-GCM de QUIC (couche 1) ; ici une autre famille (ChaCha), avec des clés
//! indépendantes de celles de TLS. Le nonce de 192 bits peut être tiré au hasard à chaque message :
//! la probabilité d'une collision reste négligeable bien au-delà de ce qu'une clé de session verra.

#![forbid(unsafe_code)]

use super::Secret;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

pub(crate) const TAILLE_NONCE: usize = 24;
pub(crate) const TAILLE_TAG: usize = 16;

/// Une clé XChaCha20-Poly1305 prête à l'emploi (effacée à la destruction).
pub(crate) struct Boite {
    chiffreur: chacha20poly1305::XChaCha20Poly1305,
}

impl Boite {
    pub(crate) fn new(cle: &Secret<32>) -> Self {
        Self { chiffreur: chacha20poly1305::XChaCha20Poly1305::new(cle.octets().into()) }
    }

    /// Chiffre `clair` lié à `ad` ; `nonce` ne doit JAMAIS resservir avec la même clé.
    pub(crate) fn sceller_avec(&self, nonce: &[u8; TAILLE_NONCE], ad: &[u8], clair: &[u8]) -> Vec<u8> {
        self.chiffreur
            .encrypt(nonce.into(), Payload { msg: clair, aad: ad })
            .expect("XChaCha20-Poly1305 : message trop long")
    }

    /// Déchiffre ; `None` si la clé, le nonce, `ad` ou le chiffré ne correspondent pas.
    pub(crate) fn ouvrir_avec(&self, nonce: &[u8; TAILLE_NONCE], ad: &[u8], chiffre: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.chiffreur.decrypt(nonce.into(), Payload { msg: chiffre, aad: ad }).ok().map(Zeroizing::new)
    }

    /// Nonce aléatoire, placé en tête : nonce ‖ chiffré ‖ tag.
    pub(crate) fn sceller(&self, ad: &[u8], clair: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; TAILLE_NONCE];
        super::alea::remplir(&mut nonce);
        let chiffre = self.sceller_avec(&nonce, ad, clair);
        let mut sortie = Vec::with_capacity(TAILLE_NONCE + chiffre.len());
        sortie.extend_from_slice(&nonce);
        sortie.extend_from_slice(&chiffre);
        sortie
    }

    /// Inverse de `sceller`.
    pub(crate) fn ouvrir(&self, ad: &[u8], boite: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if boite.len() < TAILLE_NONCE + TAILLE_TAG {
            return None;
        }
        let (nonce, chiffre) = boite.split_at(TAILLE_NONCE);
        self.ouvrir_avec(nonce.try_into().ok()?, ad, chiffre)
    }
}

#[cfg(test)]
mod tests {
    use super::{Boite, Secret, TAILLE_NONCE, TAILLE_TAG};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    const CLAIR: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    /// Vecteur A.3.1 de draft-irtf-cfrg-xchacha-03, recalculé par une implémentation Python
    /// indépendante, hors dépôt (elle-même vérifiée sur le vecteur AEAD de la RFC 8439 §2.8.2).
    #[test]
    fn p4_xchacha20poly1305_conforme_au_vecteur_du_draft_cfrg() {
        let cle = Secret::<32>::depuis(&(0x80u8..0xa0).collect::<Vec<_>>()).unwrap();
        let nonce: [u8; 24] = (0x40u8..0x58).collect::<Vec<_>>().try_into().unwrap();
        let ad = hex("50515253c0c1c2c3c4c5c6c7");
        let attendu = hex(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39",
            "ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49"
        ));
        let b = Boite::new(&cle);
        assert_eq!(b.sceller_avec(&nonce, &ad, CLAIR), attendu);
        assert_eq!(b.ouvrir_avec(&nonce, &ad, &attendu).unwrap().as_slice(), CLAIR);
    }

    #[test]
    fn p4_toute_alteration_est_refusee() {
        let b = Boite::new(&Secret::aleatoire());
        let scelle = b.sceller(b"contexte", b"message");
        assert_eq!(scelle.len(), TAILLE_NONCE + 7 + TAILLE_TAG);
        assert_eq!(b.ouvrir(b"contexte", &scelle).unwrap().as_slice(), b"message");
        for i in 0..scelle.len() {
            let mut abime = scelle.clone();
            abime[i] ^= 0x01;
            assert!(b.ouvrir(b"contexte", &abime).is_none(), "octet {i} altéré accepté");
        }
        assert!(b.ouvrir(b"autre contexte", &scelle).is_none());
        assert!(Boite::new(&Secret::aleatoire()).ouvrir(b"contexte", &scelle).is_none(), "autre clé");
        assert!(b.ouvrir(b"contexte", &scelle[..TAILLE_NONCE + TAILLE_TAG - 1]).is_none(), "trop court");
        assert!(b.ouvrir(b"contexte", &scelle[..scelle.len() - 1]).is_none(), "tronqué");
    }

    #[test]
    fn p4_deux_scellements_du_meme_message_different() {
        let b = Boite::new(&Secret::aleatoire());
        let (x, y) = (b.sceller(b"", b"m"), b.sceller(b"", b"m"));
        assert_ne!(x[..TAILLE_NONCE], y[..TAILLE_NONCE], "nonce tiré à chaque fois");
        assert_ne!(x, y);
    }
}
