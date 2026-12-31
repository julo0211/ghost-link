//! Signatures hybrides (couches 2 et 8).
//!
//! `CleSignature` signe avec Ed25519 ET ML-DSA-87 (FIPS 204) ; une signature n'est valide que si
//! les DEUX le sont : la contrefaire demande de casser les deux (courbes ET réseaux euclidiens).
//! `Racine` (SLH-DSA-SHA2-256s, FIPS 205 : hachage seul, SHA-2 et non Keccak comme les autres
//! composants post-quantiques) certifie l'ensemble des clés d'une identité ; elle sert rarement
//! (création d'identité, rotation), d'où le choix de la variante « s » : petite signature,
//! signature lente.
//!
//! Le message réellement signé est `encoder([PREFIXE, etiquette, message])` : séparation des
//! usages, aucune signature d'un usage ne vaut pour un autre.
//!
//! ML-DSA et SLH-DSA signent en mode « hedged » (aléa frais à chaque signature, le mode par défaut
//! de FIPS 204 et 205) : le mode déterministe, testé contre la référence, exécute le même code
//! avec un aléa nul.

#![forbid(unsafe_code)]

use super::{kdf, Secret};
use super::alea::alea;
use ml_dsa::signature::{Keypair, RandomizedSigner, SignatureEncoding, Signer, Verifier};
use ml_dsa::{KeyExport, KeyInit};

pub(crate) const TAILLE_ED25519_SIG: usize = 64;
pub(crate) const TAILLE_MLDSA_PUBLIQUE: usize = 2592;
pub(crate) const TAILLE_MLDSA_SIG: usize = 4627;
pub(crate) const TAILLE_VERIFICATION: usize = 32 + TAILLE_MLDSA_PUBLIQUE;
pub(crate) const TAILLE_SIGNATURE: usize = TAILLE_ED25519_SIG + TAILLE_MLDSA_SIG;
pub(crate) const TAILLE_RACINE_PUBLIQUE: usize = 64;
pub(crate) const TAILLE_RACINE_SECRETE: usize = 128;
pub(crate) const TAILLE_SIGNATURE_RACINE: usize = 29_792;

/// Message effectivement signé : préfixe de version, étiquette d'usage, message.
fn a_signer(etiquette: &str, message: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    kdf::encoder(&[kdf::PREFIXE, etiquette.as_bytes(), message])
}

pub(crate) struct CleSignature {
    ed: ed25519_dalek::SigningKey,
    ml: Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>,
}

impl CleSignature {
    /// Tests seulement (voir `Racine::generer`).
    #[cfg(test)]
    pub(crate) fn generer() -> Self {
        Self::depuis_graines(&Secret::aleatoire(), &Secret::aleatoire())
    }

    /// Reconstruit la clé depuis ses deux graines de 32 octets (ce que le coffre conserve).
    pub(crate) fn depuis_graines(ed: &Secret<32>, ml: &Secret<32>) -> Self {
        Self {
            ed: ed25519_dalek::SigningKey::from_bytes(ed.octets()),
            ml: Box::new(ml_dsa::SigningKey::<ml_dsa::MlDsa87>::new_from_slice(ml.octets()).expect("graine de 32 octets")),
        }
    }

    pub(crate) fn graines(&self) -> (Secret<32>, Secret<32>) {
        let ed = Secret::depuis(self.ed.as_bytes()).expect("32 octets");
        let ml = Secret::depuis(&self.ml.to_bytes()).expect("graine de 32 octets");
        (ed, ml)
    }

    pub(crate) fn publique(&self) -> CleVerification {
        CleVerification { ed: self.ed.verifying_key(), ml: Box::new(self.ml.verifying_key()) }
    }

    /// Signature hybride : Ed25519 (64 o) ‖ ML-DSA-87 (4627 o).
    pub(crate) fn signer(&self, etiquette: &str, message: &[u8]) -> Vec<u8> {
        let m = a_signer(etiquette, message);
        let ed: ed25519_dalek::Signature = self.ed.sign(&m);
        let ml = self.ml.expanded_key().sign_randomized(&m, &[], &mut alea()).expect("ML-DSA : rejet jusqu'à la borne (probabilité négligeable)");
        let mut v = Vec::with_capacity(TAILLE_SIGNATURE);
        v.extend_from_slice(&ed.to_bytes());
        v.extend_from_slice(&ml.to_bytes());
        v
    }
}

/// La clé ML-DSA-87 garde sa matrice A précalculée : 74 Kio en ligne. En `Box`, sans quoi chaque
/// structure qui la contient (paquet, identité, connaissance d'un pair) pèse autant et chaque
/// déplacement en build de développement pose un temporaire de cette taille sur la pile (une
/// poignée de main montait à 2,8 Mio, au-delà des 2 Mio d'un thread tokio).
#[derive(Clone)]
pub(crate) struct CleVerification {
    ed: ed25519_dalek::VerifyingKey,
    ml: Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>,
}

impl CleVerification {
    /// Ed25519 (32 o) ‖ ML-DSA-87 (2592 o).
    pub(crate) fn octets(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(TAILLE_VERIFICATION);
        v.extend_from_slice(self.ed.as_bytes());
        v.extend_from_slice(&self.ml.to_bytes());
        v
    }

    pub(crate) fn depuis(octets: &[u8]) -> Option<Self> {
        if octets.len() != TAILLE_VERIFICATION {
            return None;
        }
        let (ed, ml) = octets.split_at(32);
        Some(Self {
            ed: ed25519_dalek::VerifyingKey::from_bytes(ed.try_into().ok()?).ok()?,
            ml: Box::new(ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::new_from_slice(ml).ok()?),
        })
    }

    /// Vrai seulement si les DEUX signatures sont valides (Ed25519 en mode strict).
    pub(crate) fn verifier(&self, etiquette: &str, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != TAILLE_SIGNATURE {
            return false;
        }
        let m = a_signer(etiquette, message);
        let (ed, ml) = signature.split_at(TAILLE_ED25519_SIG);
        let Ok(ed) = <[u8; TAILLE_ED25519_SIG]>::try_from(ed) else { return false };
        let ed_ok = self.ed.verify_strict(&m, &ed25519_dalek::Signature::from_bytes(&ed)).is_ok();
        let ml_ok = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(ml).is_ok_and(|s| self.ml.verify(&m, &s).is_ok());
        ed_ok && ml_ok
    }
}

pub(crate) struct Racine(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>);

impl Racine {
    /// Tests seulement : en production, une racine naît d'une graine (`depuis_graines`), donc
    /// toute identité peut être régénérée depuis la sauvegarde de secours.
    #[cfg(test)]
    pub(crate) fn generer() -> Self {
        Self(Box::new(slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::new(&mut alea())))
    }

    pub(crate) fn octets(&self) -> Secret<TAILLE_RACINE_SECRETE> {
        Secret::depuis(&self.0.to_bytes()).expect("128 octets")
    }

    /// FIPS 205 slh_keygen_internal : SK.seed, SK.prf, PK.seed (32 octets chacun) → la racine.
    /// Déterministe : c'est ce qui permet de la regénérer depuis la sauvegarde de secours.
    pub(crate) fn depuis_graines(graines: &Secret<96>) -> Self {
        let g = graines.octets();
        Self(Box::new(slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(&g[..32], &g[32..64], &g[64..])))
    }

    /// Relit SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root et refuse une clé dont la racine stockée n'est pas
    /// celle que les graines redonnent (corruption) : elle produirait des signatures invalides.
    /// SK.prf n'entre pas dans la racine : son altération passe, mais ne rend aucune signature
    /// invalide (il ne sert qu'à tirer l'aléa R, transmis dans la signature).
    pub(crate) fn depuis(octets: &Secret<TAILLE_RACINE_SECRETE>) -> Option<Self> {
        let o = octets.octets();
        let lue = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(&o[..]).ok()?;
        let refaite = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(&o[..32], &o[32..64], &o[64..96]);
        let (a, b): (&slh_dsa::VerifyingKey<_>, &slh_dsa::VerifyingKey<_>) = (lue.as_ref(), refaite.as_ref());
        (a == b).then(|| Self(Box::new(lue)))
    }

    pub(crate) fn publique(&self) -> RacinePublique {
        let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256s> = (*self.0).as_ref();
        RacinePublique(vk.clone())
    }

    pub(crate) fn certifier(&self, etiquette: &str, message: &[u8]) -> Vec<u8> {
        let s: slh_dsa::Signature<slh_dsa::Sha2_256s> = self.0.sign_with_rng(&mut alea(), &a_signer(etiquette, message));
        s.to_vec()
    }
}

pub(crate) struct RacinePublique(slh_dsa::VerifyingKey<slh_dsa::Sha2_256s>);

impl RacinePublique {
    pub(crate) fn octets(&self) -> [u8; TAILLE_RACINE_PUBLIQUE] {
        self.0.to_bytes().into()
    }

    pub(crate) fn depuis(octets: &[u8]) -> Option<Self> {
        slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(octets).ok().map(Self)
    }

    pub(crate) fn verifier(&self, etiquette: &str, message: &[u8], signature: &[u8]) -> bool {
        slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(signature)
            .is_ok_and(|s| self.0.verify(&a_signer(etiquette, message), &s).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 8032 §7.1, TEST 1 : la crate Ed25519 liée (la même qu'iroh) est conforme.
    #[test]
    fn p4_ed25519_conforme_a_la_rfc_8032() {
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(
            &hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().unwrap(),
        );
        assert_eq!(sk.verifying_key().to_bytes().to_vec(), hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        assert_eq!(
            sk.sign(b"").to_bytes().to_vec(),
            hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        );
    }

    /// Clé d'exemple de l'IETF (lamps-wg/dilithium-certificates) : graine 00..1f → clé publique.
    #[test]
    fn p4_mldsa87_conforme_a_la_cle_d_exemple_de_l_ietf() {
        let graine = Secret::<32>::depuis(&(0u8..32).collect::<Vec<_>>()).unwrap();
        let cle = CleSignature::depuis_graines(&Secret::aleatoire(), &graine);
        let ml = &cle.publique().octets()[32..];
        assert_eq!(ml.len(), TAILLE_MLDSA_PUBLIQUE);
        use sha3::Digest;
        assert_eq!(sha3::Sha3_256::digest(ml).to_vec(), hex("e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e"));
    }

    fn sha3_256(octets: &[u8]) -> Vec<u8> {
        use sha3::Digest;
        sha3::Sha3_256::digest(octets).to_vec()
    }

    /// FIPS 204, variante déterministe (rnd = 0, contexte vide) : même signature, octet pour octet,
    /// qu'une implémentation Python indépendante écrite depuis la norme (bibliothèque standard
    /// seule ; elle retrouve aussi la clé d'exemple de l'IETF du test précédent).
    #[test]
    fn p4_mldsa87_signature_conforme_a_la_reference_python() {
        let graine = Secret::<32>::depuis(&(0u8..32).collect::<Vec<_>>()).unwrap();
        let cle = CleSignature::depuis_graines(&Secret::aleatoire(), &graine);
        let sig = cle.ml.expanded_key().sign_deterministic(b"ghost link", &[]).unwrap();
        assert_eq!(sha3_256(&sig.to_bytes()), hex("5cd392ee641e316a2914bfb99d1cb4f52676b2ac78f80e1f07e906982dc7747c"));
        let vk = cle.ml.verifying_key();
        assert!(vk.verify(b"ghost link", &sig).is_ok(), "le vérificateur standard (contexte vide) l'accepte");
        assert!(!vk.verify_with_context(b"ghost link", b"x", &sig), "un autre contexte FIPS 204 la refuse");
    }

    /// FIPS 205, slh_keygen_internal puis signature déterministe (opt_rand = PK.seed, contexte vide),
    /// comparées à la même référence Python indépendante.
    #[test]
    fn p4_slh_dsa_sha2_256s_conforme_a_la_reference_python() {
        let o: Vec<u8> = (0u8..96).collect();
        let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(&o[..32], &o[32..64], &o[64..96]);
        let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256s> = sk.as_ref();
        assert_eq!(vk.to_bytes()[32..].to_vec(), hex("da7163e601352515bc0f06f9f4f44be71a5a65ee9dca5575cf4a7b6d4a87d6e2"));
        let sig: slh_dsa::Signature<slh_dsa::Sha2_256s> = sk.sign(b"ghost link");
        assert_eq!(sha3_256(&sig.to_vec()), hex("94a2ef2cd483973dab92ce3a2c7fe9000385fd0f1db43f028098cd930b173e88"));
    }

    #[test]
    fn p4_une_racine_corrompue_est_refusee() {
        let racine = Racine::generer();
        let octets = racine.octets();
        for i in [0, 31, 64, 95, 96, 127] {
            let mut abime = Secret::<TAILLE_RACINE_SECRETE>::depuis(octets.octets()).unwrap();
            abime.octets_mut()[i] ^= 1;
            assert!(Racine::depuis(&abime).is_none(), "octet {i} altéré accepté");
        }
        assert!(Racine::depuis(&octets).is_some());
        // SK.prf (octets 32..64) : indétectable, et sans effet sur la validité.
        let mut prf = Secret::<TAILLE_RACINE_SECRETE>::depuis(octets.octets()).unwrap();
        prf.octets_mut()[40] ^= 1;
        let sig = Racine::depuis(&prf).expect("SK.prf ne fait pas partie de la racine").certifier("test/r", b"m");
        assert!(racine.publique().verifier("test/r", b"m", &sig));
    }

    #[test]
    fn p4_deux_signatures_du_meme_message_different() {
        let cle = CleSignature::generer();
        let (a, b) = (cle.signer("test/usage", b"m"), cle.signer("test/usage", b"m"));
        assert_eq!(a[..TAILLE_ED25519_SIG], b[..TAILLE_ED25519_SIG], "Ed25519 est déterministe (RFC 8032)");
        assert_ne!(a[TAILLE_ED25519_SIG..], b[TAILLE_ED25519_SIG..], "ML-DSA hedged : aléa frais");
        let racine = Racine::generer();
        assert_ne!(racine.certifier("test/r", b"m"), racine.certifier("test/r", b"m"), "SLH-DSA hedged");
    }

    #[test]
    fn p4_signature_hybride_aller_retour_et_encodage() {
        let cle = CleSignature::generer();
        let vk = cle.publique();
        let sig = cle.signer("test/usage", b"message");
        assert_eq!(sig.len(), TAILLE_SIGNATURE);
        assert!(vk.verifier("test/usage", b"message", &sig));
        let octets = vk.octets();
        assert_eq!(octets.len(), TAILLE_VERIFICATION);
        assert!(CleVerification::depuis(&octets).unwrap().verifier("test/usage", b"message", &sig));
        assert!(CleVerification::depuis(&octets[1..]).is_none());
        let (g_ed, g_ml) = cle.graines();
        let refaite = CleSignature::depuis_graines(&g_ed, &g_ml);
        assert_eq!(refaite.publique().octets(), octets, "les graines suffisent à refaire la clé");
    }

    /// Les DEUX composants sont exigés : une partie altérée, ou valide mais pour un autre
    /// message, suffit à refuser.
    #[test]
    fn p4_la_signature_hybride_exige_les_deux_composants() {
        let cle = CleSignature::generer();
        let vk = cle.publique();
        let sig = cle.signer("test/usage", b"message");
        let autre = cle.signer("test/usage", b"autre message");
        assert!(!vk.verifier("test/usage", b"autre", &sig), "autre message");
        assert!(!vk.verifier("test/autre-usage", b"message", &sig), "autre usage");
        assert!(!CleSignature::generer().publique().verifier("test/usage", b"message", &sig), "autre clé");
        let mut ed_d_ailleurs = sig.clone();
        ed_d_ailleurs[..TAILLE_ED25519_SIG].copy_from_slice(&autre[..TAILLE_ED25519_SIG]);
        assert!(!vk.verifier("test/usage", b"message", &ed_d_ailleurs), "Ed25519 d'un autre message");
        let mut ml_d_ailleurs = sig.clone();
        ml_d_ailleurs[TAILLE_ED25519_SIG..].copy_from_slice(&autre[TAILLE_ED25519_SIG..]);
        assert!(!vk.verifier("test/usage", b"message", &ml_d_ailleurs), "ML-DSA d'un autre message");
        for i in [0, 63, 64, 1000, TAILLE_SIGNATURE - 1] {
            let mut abime = sig.clone();
            abime[i] ^= 1;
            assert!(!vk.verifier("test/usage", b"message", &abime), "octet {i} altéré accepté");
        }
        assert!(!vk.verifier("test/usage", b"message", &sig[..TAILLE_SIGNATURE - 1]), "tronquée");
    }

    #[test]
    fn p4_racine_slh_dsa_certifie_et_refuse_les_alterations() {
        let racine = Racine::generer();
        let publique = racine.publique();
        let debut = std::time::Instant::now();
        let sig = racine.certifier("test/racine", b"paquet de cles");
        eprintln!("SLH-DSA-SHA2-256s : signature en {:?}", debut.elapsed());
        assert_eq!(sig.len(), TAILLE_SIGNATURE_RACINE);
        assert!(publique.verifier("test/racine", b"paquet de cles", &sig));
        assert!(!publique.verifier("test/racine", b"autre paquet", &sig));
        assert!(!publique.verifier("test/autre", b"paquet de cles", &sig));
        let mut abime = sig.clone();
        abime[1234] ^= 1;
        assert!(!publique.verifier("test/racine", b"paquet de cles", &abime));
        let p2 = RacinePublique::depuis(&publique.octets()).unwrap();
        assert!(p2.verifier("test/racine", b"paquet de cles", &sig));
        assert!(RacinePublique::depuis(&publique.octets()[1..]).is_none());
        let refaite = Racine::depuis(&racine.octets()).unwrap();
        assert_eq!(refaite.publique().octets(), publique.octets());
    }
}
