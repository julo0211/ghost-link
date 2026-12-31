//! KEM hybride du tunnel (couche 2) : quatre composants, un combinateur.
//!
//! - X25519 (courbes elliptiques) : la sécurité classique d'aujourd'hui ;
//! - ML-KEM-1024 (réseaux euclidiens structurés, FIPS 203) ;
//! - FrodoKEM-1344-SHAKE (réseaux NON structurés, LWE simple) : tient si une attaque exploite la
//!   structure de module d'ML-KEM sans casser LWE ;
//! - Classic McEliece 6688128 (codes de Goppa, étudiés depuis 1978) : une autre famille de maths.
//!   Sa clé publique (~1 Mo) part avec le paquet d'identité : au premier contact identifié, et quand
//!   l'autre ne l'a plus. Ensuite, 208 octets par chiffré.
//!
//! `combiner` dérive UN secret de tous les secrets partagés, lié à tout ce qui a circulé (clés
//! publiques, chiffrés) : modèle des combinateurs de KEM de Giacon-Heuer-Poettering (2018) et
//! d'X-Wing. Le secret tient tant qu'UN composant tient.

#![cfg_attr(not(test), forbid(unsafe_code))]

use super::{kdf, Secret};

/// X25519 éphémère.
pub(crate) mod x25519 {
    use super::Secret;

    pub(crate) const TAILLE: usize = 32;

    pub(crate) struct Ephemere(x25519_dalek::StaticSecret);

    impl Ephemere {
        /// Nouvelle clé éphémère et sa clé publique.
        pub(crate) fn generer() -> (Self, [u8; TAILLE]) {
            let s = x25519_dalek::StaticSecret::random_from_rng(&mut crate::crypto::alea::alea());
            let p = x25519_dalek::PublicKey::from(&s).to_bytes();
            (Self(s), p)
        }

        #[cfg(test)]
        pub(crate) fn depuis(octets: [u8; TAILLE]) -> (Self, [u8; TAILLE]) {
            let s = x25519_dalek::StaticSecret::from(octets);
            let p = x25519_dalek::PublicKey::from(&s).to_bytes();
            (Self(s), p)
        }

        /// Secret partagé avec `publique_du_pair` ; `None` si le résultat est nul (clé publique
        /// de petit ordre : le pair n'a pas contribué).
        pub(crate) fn partager(&self, publique_du_pair: &[u8; TAILLE]) -> Option<Secret<32>> {
            let partage = self.0.diffie_hellman(&x25519_dalek::PublicKey::from(*publique_du_pair));
            if !partage.was_contributory() {
                return None;
            }
            Secret::depuis(partage.as_bytes())
        }
    }
}

/// ML-KEM-1024 (FIPS 203).
pub(crate) mod mlkem {
    use super::Secret;
    use crate::crypto::alea::alea;
    use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};

    pub(crate) const TAILLE_PUBLIQUE: usize = 1568;
    pub(crate) const TAILLE_CHIFFRE: usize = 1568;

    pub(crate) struct Dechiffreur(Box<ml_kem::ml_kem_1024::DecapsulationKey>);

    /// Nouvelle paire : le déchiffreur et la clé publique encodée.
    pub(crate) fn generer() -> (Dechiffreur, Vec<u8>) {
        let (dk, ek) = ml_kem::MlKem1024::generate_keypair_from_rng(&mut alea());
        (Dechiffreur(Box::new(dk)), ek.to_bytes().to_vec())
    }

    /// Encapsule vers `publique` ; `None` si la clé publique est mal formée (longueur, ou
    /// coefficient hors de Z_q : contrôle d'entrée de FIPS 203 §7.2).
    pub(crate) fn encapsuler(publique: &[u8]) -> Option<(Vec<u8>, Secret<32>)> {
        let ek = ml_kem::ml_kem_1024::EncapsulationKey::new_from_slice(publique).ok()?;
        let (ct, k) = ek.encapsulate_with_rng(&mut alea());
        Some((ct.to_vec(), Secret::depuis(&k)?))
    }

    impl Dechiffreur {
        /// `None` seulement si la longueur est fausse ; un chiffré altéré donne un secret
        /// pseudo-aléatoire différent (rejet implicite), jamais une erreur observable.
        pub(crate) fn decapsuler(&self, chiffre: &[u8]) -> Option<Secret<32>> {
            let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(chiffre).ok()?;
            Secret::depuis(&self.0.decapsulate(&ct))
        }
    }
}

/// FrodoKEM-1344-SHAKE (version ISO, avec sel).
pub(crate) mod frodo {
    use super::Secret;
    use crate::crypto::alea::alea;
    use frodo_kem::dynamic::{self, Algorithm::FrodoKem1344Shake as ALGO};

    pub(crate) const TAILLE_PUBLIQUE: usize = ALGO.params().encryption_key_length;
    pub(crate) const TAILLE_CHIFFRE: usize = ALGO.params().ciphertext_length;

    pub(crate) struct Dechiffreur(dynamic::DecryptionKey);

    pub(crate) fn generer() -> (Dechiffreur, Vec<u8>) {
        let (dk, ek) = ALGO.generate_keypair_from_rng(&mut alea());
        (Dechiffreur(dk), ek.value().to_vec())
    }

    pub(crate) fn encapsuler(publique: &[u8]) -> Option<(Vec<u8>, Secret<32>)> {
        let ek = dynamic::EncryptionKey::from_bytes(ALGO, publique).ok()?;
        let (ct, k) = ALGO.encapsulate_with_rng(&ek, &mut alea()).ok()?;
        Some((ct.value().to_vec(), Secret::depuis(k.value())?))
    }

    impl Dechiffreur {
        pub(crate) fn decapsuler(&self, chiffre: &[u8]) -> Option<Secret<32>> {
            let ct = dynamic::Ciphertext::from_bytes(ALGO, chiffre).ok()?;
            Secret::depuis(ALGO.decapsulate(&self.0, &ct).ok()?.value())
        }
    }
}

/// Classic McEliece 6688128 (clé publique statique, envoyée à qui ne l'a pas encore, ou plus).
pub(crate) mod mceliece {
    use super::Secret;
    use crate::crypto::alea::Alea06;

    pub(crate) const TAILLE_PUBLIQUE: usize = classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES;
    pub(crate) const TAILLE_CHIFFRE: usize = classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES;

    pub(crate) struct Dechiffreur(classic_mceliece_rust::SecretKey<'static>);

    /// Pile du thread de génération. La matrice de clé publique fait 1,4 Mo et la caisse l'alloue
    /// par `Box::new([[0u8; ..]; ..])`, qui la construit d'abord SUR LA PILE quand le compilateur
    /// n'élide pas la copie (builds de développement) : sur un thread tokio (2 Mio), la pile
    /// déborde et le processus est tué (STATUS_STACK_OVERFLOW, pas une panique rattrapable).
    const PILE_GENERATION: usize = 32 * 1024 * 1024;

    /// Lent (génération de la matrice de Goppa) : une fois par identité, jamais par session.
    /// Tourne sur un thread dédié à grande pile, quel que soit l'appelant. Tests seulement : en
    /// production, la paire naît de la graine de l'identité (`depuis_graine`).
    #[cfg(test)]
    pub(crate) fn generer() -> (Dechiffreur, Box<[u8]>) {
        generer_avec(Alea06)
    }

    /// Même clé pour la même graine (sauvegarde de secours, couche 7) : la génération ne tire que
    /// de ce flux. Aussi lent que `generer`.
    pub(crate) fn depuis_graine(graine: &Secret<32>) -> (Dechiffreur, Box<[u8]>) {
        generer_avec(crate::crypto::alea::FluxDeGraine::new(graine))
    }

    fn generer_avec<R: rand_core_06::RngCore + rand_core_06::CryptoRng + Send + 'static>(mut alea: R) -> (Dechiffreur, Box<[u8]>) {
        let generation = move || {
            let (pk, sk) = classic_mceliece_rust::keypair_boxed(&mut alea);
            (Dechiffreur(sk), pk.as_array().to_vec().into_boxed_slice())
        };
        std::thread::Builder::new()
            .name("mceliece-generation".into())
            .stack_size(PILE_GENERATION)
            .spawn(generation)
            .expect("thread de génération McEliece")
            .join()
            .expect("génération McEliece")
    }

    /// Atténuation au mieux, pas une garantie : classic-mceliece-rust laisse des copies du secret
    /// partagé dans la pile qu'il libère, hors de portée de son option `zeroize`. Les fonctions
    /// publiques sont donc minces : le calcul tourne dans une fonction jamais inlinée, puis
    /// `laver_pile` écrase 64 Kio de pile à la même profondeur. L'effet dépend du code machine
    /// produit ; mesure en release : test `t19_mceliece_pile_apres_le_calcul`.
    #[inline(never)]
    fn laver_pile() {
        let mut z = [0u8; 64 << 10];
        zeroize::Zeroize::zeroize(&mut z[..]);
        std::hint::black_box(&z);
    }

    pub(crate) fn encapsuler(publique: &[u8]) -> Option<(Vec<u8>, Secret<32>)> {
        let r = encapsuler_interne(publique);
        laver_pile();
        r
    }

    #[inline(never)]
    fn encapsuler_interne(publique: &[u8]) -> Option<(Vec<u8>, Secret<32>)> {
        // Copie sur le tas : un tableau de 1 Mo sur la pile la ferait déborder.
        let cle: Box<[u8; TAILLE_PUBLIQUE]> = publique.to_vec().into_boxed_slice().try_into().ok()?;
        let pk = classic_mceliece_rust::PublicKey::from(cle);
        let (ct, k) = classic_mceliece_rust::encapsulate_boxed(&pk, &mut Alea06);
        Some((ct.as_array().to_vec(), Secret::depuis(k.as_array())?))
    }

    pub(crate) const TAILLE_SECRETE: usize = classic_mceliece_rust::CRYPTO_SECRETKEYBYTES;

    impl Dechiffreur {
        /// Relit une clé secrète (13 932 octets) sortie du coffre.
        pub(crate) fn depuis(octets: &[u8]) -> Option<Self> {
            let cle: Box<[u8; TAILLE_SECRETE]> = octets.to_vec().into_boxed_slice().try_into().ok()?;
            Some(Self(classic_mceliece_rust::SecretKey::from(cle)))
        }

        pub(crate) fn octets(&self) -> zeroize::Zeroizing<Vec<u8>> {
            zeroize::Zeroizing::new(self.0.as_array().to_vec())
        }

        pub(crate) fn decapsuler(&self, chiffre: &[u8]) -> Option<Secret<32>> {
            let r = decapsuler_interne(&self.0, chiffre);
            laver_pile();
            r
        }
    }

    #[inline(never)]
    fn decapsuler_interne(cle: &classic_mceliece_rust::SecretKey<'static>, chiffre: &[u8]) -> Option<Secret<32>> {
        let ct: [u8; TAILLE_CHIFFRE] = chiffre.try_into().ok()?;
        let k = classic_mceliece_rust::decapsulate_boxed(&classic_mceliece_rust::Ciphertext::from(ct), cle);
        Secret::depuis(k.as_array())
    }
}

/// Combinateur : sel = empreinte (SHA-512 ‖ SHA3-512) de tout ce qui a circulé, IKM = tous les
/// secrets, chacun précédé de sa longueur, KDF double. L'ordre des entrées fait partie du contrat.
pub(crate) fn combiner(etiquette: &str, liaison: &[&[u8]], secrets: &[&[u8]]) -> Secret<64> {
    let sel = kdf::empreinte(liaison);
    let mut s = Secret::<64>::zero();
    kdf::deriver(etiquette, &sel, secrets, s.octets_mut());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn h32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }
    fn sha3_256(m: &[u8]) -> Vec<u8> {
        use sha3::Digest;
        sha3::Sha3_256::digest(m).to_vec()
    }

    /// RFC 7748 §6.1 (échange de Diffie-Hellman d'Alice et Bob).
    #[test]
    fn p4_x25519_conforme_a_la_rfc_7748() {
        let (alice, pub_a) = x25519::Ephemere::depuis(h32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        let (bob, pub_b) = x25519::Ephemere::depuis(h32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
        assert_eq!(pub_a, h32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert_eq!(pub_b, h32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
        let attendu = h32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(alice.partager(&pub_b).unwrap().octets(), &attendu);
        assert_eq!(bob.partager(&pub_a).unwrap().octets(), &attendu);
    }

    #[test]
    fn p4_x25519_refuse_une_cle_publique_de_petit_ordre() {
        let (e, _) = x25519::Ephemere::generer();
        assert!(e.partager(&[0u8; 32]).is_none(), "point nul");
        let mut un = [0u8; 32];
        un[0] = 1;
        assert!(e.partager(&un).is_none(), "point d'ordre 1 (u = 1)");
    }

    /// Vecteurs « accumulés » C2SP/CCTV : 100 générations, encapsulations et décapsulations (dont
    /// de chiffrés aléatoires) hachées ensemble ; empreinte calculée avec libcrux-ml-kem (code
    /// vérifié formellement), reprise des tests d'ml-kem 0.3.7. Garde contre toute dérive de
    /// version de la crate qui part dans l'exécutable.
    #[test]
    #[allow(deprecated)]
    fn p4_mlkem1024_conforme_aux_vecteurs_accumules_de_libcrux() {
        use ml_kem::kem::{Decapsulate, KeyExport, KeyInit};
        use ml_kem::ExpandedKeyEncoding;
        use shake::{ExtendableOutput, Shake128, Update, XofReader};
        let mut alea = Shake128::default().finalize_xof();
        let mut cumul = Shake128::default();
        for _ in 0..100 {
            let mut graine = ml_kem::Seed::default();
            alea.read(&mut graine);
            let dk = ml_kem::ml_kem_1024::DecapsulationKey::new(&graine);
            let ek = dk.encapsulation_key();
            cumul.update(&ek.to_bytes());
            cumul.update(&dk.to_expanded_bytes());
            let mut m = ml_kem::B32::default();
            alea.read(&mut m);
            let (ct, k) = ek.encapsulate_deterministic(&m);
            assert_eq!(dk.decapsulate(&ct), k);
            cumul.update(&ct);
            cumul.update(&k);
            let mut ct_aleatoire = ml_kem::ml_kem_1024::Ciphertext::default();
            alea.read(&mut ct_aleatoire);
            cumul.update(&dk.decapsulate(&ct_aleatoire));
        }
        let mut empreinte = [0u8; 32];
        cumul.finalize_xof().read(&mut empreinte);
        assert_eq!(empreinte, h32("c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df"));
    }

    /// Clé d'exemple de l'IETF (lamps-wg/kyber-certificates) : graine 00..3f → clé publique.
    #[test]
    fn p4_mlkem1024_conforme_a_la_cle_d_exemple_de_l_ietf() {
        use ml_kem::kem::{KeyExport, KeyInit};
        let graine: Vec<u8> = (0u8..64).collect();
        let dk = ml_kem::ml_kem_1024::DecapsulationKey::new(graine.as_slice().try_into().unwrap());
        let ek = dk.encapsulation_key().to_bytes();
        assert_eq!(ek.len(), mlkem::TAILLE_PUBLIQUE);
        assert_eq!(sha3_256(&ek), hex("61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535"));
    }

    #[test]
    fn p4_mlkem1024_aller_retour_et_rejet_implicite() {
        let (dk, ek) = mlkem::generer();
        assert_eq!(ek.len(), mlkem::TAILLE_PUBLIQUE);
        let (ct, k) = mlkem::encapsuler(&ek).unwrap();
        assert_eq!(ct.len(), mlkem::TAILLE_CHIFFRE);
        assert!(dk.decapsuler(&ct).unwrap().egal(&k));
        let mut abime = ct.clone();
        abime[0] ^= 1;
        assert!(!dk.decapsuler(&abime).unwrap().egal(&k), "rejet implicite : autre secret");
        assert!(dk.decapsuler(&ct[1..]).is_none(), "longueur fausse");
        assert!(mlkem::encapsuler(&ek[1..]).is_none(), "clé publique tronquée");
    }

    /// FIPS 203 §7.2 : une clé publique dont un coefficient vaut q ou plus est refusée.
    #[test]
    fn p4_mlkem1024_refuse_un_coefficient_hors_de_zq() {
        let (_, mut ek) = mlkem::generer();
        ek[0] = 0xff;
        ek[1] |= 0x0f; // premier coefficient de 12 bits = 4095 ≥ 3329
        assert!(mlkem::encapsuler(&ek).is_none());
    }

    /// Aléa déterministe des vecteurs : flux SHAKE-128 d'une étiquette et d'un numéro.
    struct Flux(shake::Shake128Reader);
    impl Flux {
        fn new(quoi: &str, i: u32) -> Self {
            use shake::{ExtendableOutput, Update};
            let mut h = shake::Shake128::default();
            h.update(quoi.as_bytes());
            h.update(&i.to_be_bytes());
            Flux(h.finalize_xof())
        }
        fn lire(&mut self, d: &mut [u8]) {
            shake::XofReader::read(&mut self.0, d);
        }
    }
    impl rand_core::TryRng for Flux {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.lire(&mut b);
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.lire(&mut b);
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
            self.lire(d);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Flux {}

    /// Dix générations, encapsulations et décapsulations, dont dix chiffrés abîmés d'un bit, hachées
    /// ensemble. Empreinte calculée hors du projet avec frodo-kem 0.1.0 ET 0.2.0 sur le même aléa :
    /// mêmes octets partout. La 0.2.0 est vérifiée par ses auteurs sur les 1 200 vecteurs officiels de
    /// l'équipe FrodoKEM (CONFORMANCE.md de la crate). Garde contre toute dérive de format.
    #[test]
    fn p4_frodo1344_conforme_a_l_empreinte_de_reference() {
        use frodo_kem::dynamic::{Algorithm::FrodoKem1344Shake as ALGO, Ciphertext, EncryptionKey};
        use shake::{ExtendableOutput, Update, XofReader};
        let mut cumul = shake::Shake128::default();
        for i in 0..10u32 {
            let (dk, ek) = ALGO.generate_keypair_from_rng(&mut Flux::new("cle", i));
            cumul.update(ek.value());
            cumul.update(dk.value());
            let ek = EncryptionKey::from_bytes(ALGO, ek.value()).unwrap();
            let (ct, k) = ALGO.encapsulate_with_rng(&ek, &mut Flux::new("chiffre", i)).unwrap();
            cumul.update(ct.value());
            cumul.update(k.value());
            assert_eq!(ALGO.decapsulate(&dk, &ct).unwrap().value(), k.value());
            let mut abime = ct.value().to_vec();
            let p = (i as usize * 7919) % abime.len();
            abime[p] ^= 1 << (i % 8);
            let repli = ALGO.decapsulate(&dk, &Ciphertext::from_bytes(ALGO, &abime).unwrap()).unwrap();
            assert_ne!(repli.value(), k.value(), "rejet implicite");
            cumul.update(repli.value());
        }
        let mut empreinte = [0u8; 32];
        cumul.finalize_xof().read(&mut empreinte);
        assert_eq!(empreinte, h32("c4d51ef1666e94cf708f9866e68d7bbc5e012224bfbc6aa747ef7f0bee28c311"));
    }

    #[test]
    fn p4_frodo1344_aller_retour_et_rejet_implicite() {
        let (dk, ek) = frodo::generer();
        assert_eq!(ek.len(), 21_520);
        let (ct, k) = frodo::encapsuler(&ek).unwrap();
        assert_eq!(ct.len(), 21_696, "chiffré ISO avec sel");
        assert!(dk.decapsuler(&ct).unwrap().egal(&k));
        let mut abime = ct.clone();
        abime[100] ^= 1;
        assert!(!dk.decapsuler(&abime).unwrap().egal(&k), "rejet implicite : autre secret");
        assert!(dk.decapsuler(&ct[1..]).is_none(), "longueur fausse");
        assert!(frodo::encapsuler(&ek[1..]).is_none(), "clé publique tronquée");
    }

    #[test]
    fn p4_mceliece6688128_aller_retour_et_rejet_implicite() {
        let debut = std::time::Instant::now();
        let (dk, ek) = mceliece::generer();
        eprintln!("McEliece 6688128 : génération en {:?}", debut.elapsed());
        assert_eq!((ek.len(), mceliece::TAILLE_PUBLIQUE), (1_044_992, 1_044_992));
        let (ct, k) = mceliece::encapsuler(&ek).unwrap();
        assert_eq!(ct.len(), 208);
        assert!(dk.decapsuler(&ct).unwrap().egal(&k));
        let mut abime = ct.clone();
        abime[0] ^= 1;
        assert!(!dk.decapsuler(&abime).unwrap().egal(&k), "rejet implicite : autre secret");
        assert!(dk.decapsuler(&ct[1..]).is_none(), "longueur fausse");
        assert!(mceliece::encapsuler(&ek[1..]).is_none(), "clé publique tronquée");
    }

    /// Le secret combiné dépend de CHAQUE secret et de CHAQUE élément lié, et de leur ordre.
    #[test]
    fn p4_le_combinateur_depend_de_chaque_entree() {
        let c = |l: &[&[u8]], s: &[&[u8]]| *combiner("test/combinateur", l, s).octets();
        let base = c(&[b"pk1", b"ct1"], &[b"s1", b"s2", b"s3"]);
        assert_eq!(base, c(&[b"pk1", b"ct1"], &[b"s1", b"s2", b"s3"]), "déterministe");
        for autre in [
            c(&[b"pk1", b"ct2"], &[b"s1", b"s2", b"s3"]),
            c(&[b"pk2", b"ct1"], &[b"s1", b"s2", b"s3"]),
            c(&[b"ct1", b"pk1"], &[b"s1", b"s2", b"s3"]),
            c(&[b"pk1", b"ct1"], &[b"s1", b"s2", b"s4"]),
            c(&[b"pk1", b"ct1"], &[b"s2", b"s1", b"s3"]),
            c(&[b"pk1", b"ct1"], &[b"s1", b"s2"]),
            c(&[b"pk1ct1"], &[b"s1", b"s2", b"s3"]),
        ] {
            assert_ne!(base, autre);
        }
        assert_ne!(base, *combiner("test/autre", &[b"pk1", b"ct1"], &[b"s1", b"s2", b"s3"]).octets());
    }

    /// Les quatre composants réels, de bout en bout : les deux côtés obtiennent le même secret.
    #[test]
    fn p4_kem_hybride_de_bout_en_bout() {
        let (xa, pub_xa) = x25519::Ephemere::generer();
        let (xb, pub_xb) = x25519::Ephemere::generer();
        let (dk_m, ek_m) = mlkem::generer();
        let (dk_f, ek_f) = frodo::generer();
        let (dk_c, ek_c) = mceliece::generer();
        // B encapsule vers les clés de A.
        let (ct_m, k_m) = mlkem::encapsuler(&ek_m).unwrap();
        let (ct_f, k_f) = frodo::encapsuler(&ek_f).unwrap();
        let (ct_c, k_c) = mceliece::encapsuler(&ek_c).unwrap();
        let x_b = xb.partager(&pub_xa).unwrap();
        let empreinte_ek_c = kdf::empreinte(&[&ek_c]);
        let liaison: [&[u8]; 8] = [&pub_xa, &pub_xb, &ek_m, &ct_m, &ek_f, &ct_f, &empreinte_ek_c, &ct_c];
        let chez_b = combiner("test/hybride", &liaison, &[x_b.octets(), k_m.octets(), k_f.octets(), k_c.octets()]);
        // A décapsule.
        let x_a = xa.partager(&pub_xb).unwrap();
        let (m, f, mc) = (dk_m.decapsuler(&ct_m).unwrap(), dk_f.decapsuler(&ct_f).unwrap(), dk_c.decapsuler(&ct_c).unwrap());
        let chez_a = combiner("test/hybride", &liaison, &[x_a.octets(), m.octets(), f.octets(), mc.octets()]);
        assert!(chez_a.egal(&chez_b));
    }

    /// MESURE, pas une porte : copies entières du secret partagé McEliece (32 octets) laissées
    /// dans la pile libérée après `mceliece::encapsuler` et `Dechiffreur::decapsuler`. Le lavage
    /// de pile est une atténuation au mieux, dont l'effet dépend du code machine : la mesure n'a
    /// de sens qu'EN RELEASE (la pile de production n'est pas celle du développement) :
    ///   cargo test --release -- --ignored t19_mceliece_pile --nocapture
    #[test]
    #[ignore = "mesure de pile (lancer en --release)"]
    fn t19_mceliece_pile_apres_le_calcul() {
        const ZONE: usize = 1 << 20;
        /// Remet à zéro la zone de pile mesurée, pour ne compter que ce que l'appel suivant y laisse.
        #[inline(never)]
        fn nettoyer() {
            let mut z = [0u8; ZONE];
            std::hint::black_box(&mut z);
        }
        /// Témoin : laisse une copie de `k` dans la pile, puis rend la main.
        #[inline(never)]
        fn deposer(k: &[u8; 32]) {
            let mut z = [0u8; 4096];
            z[1000..1032].copy_from_slice(k);
            std::hint::black_box(&mut z);
        }
        #[inline(never)]
        #[allow(unsafe_code)]
        fn compter(k: &[u8; 32]) -> usize {
            let z = std::mem::MaybeUninit::<[u8; ZONE]>::uninit();
            let p = std::hint::black_box(z.as_ptr() as *const u8);
            // SAFETY : lecture d'octets de la zone réservée par `z`, dans notre propre pile ; leur
            // valeur est ce qu'ont laissé les appels précédents, et c'est elle qu'on mesure.
            (0..ZONE - 32).filter(|&i| (0..32).all(|j| unsafe { p.add(i + j).read_volatile() } == k[j])).count()
        }
        let tours = std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(|| {
                let (dk, pk) = mceliece::generer();
                let mut tours = Vec::new();
                for _ in 0..3 {
                    nettoyer();
                    let (ct, s) = mceliece::encapsuler(&pk).expect("encapsulation");
                    let k = *s.octets();
                    drop(s);
                    let apres_enc = compter(&k);
                    nettoyer();
                    let s = dk.decapsuler(&ct).expect("décapsulation");
                    assert_eq!(s.octets(), &k);
                    drop(s);
                    let apres_dec = compter(&k);
                    nettoyer();
                    let temoin_vide = compter(&k);
                    deposer(&k);
                    let temoin_plein = compter(&k);
                    tours.push((apres_enc, apres_dec, temoin_vide, temoin_plein));
                }
                tours
            })
            .expect("thread de mesure")
            .join()
            .expect("mesure");
        for (i, (e, d, vide, plein)) in tours.iter().enumerate() {
            eprintln!("tour {i} : copies de K dans la pile libérée : après encapsuler {e}, après decapsuler {d} (témoins : {vide} sans calcul, {plein} après dépôt)");
        }
        assert!(tours.iter().all(|t| t.2 == 0 && t.3 >= 1), "témoins faux, mesure aveugle : {tours:?}");
        assert!(tours.iter().all(|t| t.0 == 0 && t.1 == 0), "secret McEliece resté dans la pile : {tours:?}");
    }
}
