//! Identité post-quantique (couches 2 et 8).
//!
//! Racine SLH-DSA-SHA2-256s → certifie le **paquet** : identifiant iroh permanent, racine
//! publique, clé de vérification (Ed25519 + ML-DSA-87), empreinte de la clé McEliece statique,
//! date. La clé publique McEliece (1 Mo) voyage à côté du paquet, vérifiée par son empreinte.

#![forbid(unsafe_code)]

use super::codec::{Ecrivain, Lecteur};
use super::kem::mceliece;
use super::sig::{self, CleSignature, CleVerification, Racine, RacinePublique};
use super::{kdf, Secret};
use zeroize::Zeroizing;

const MAGIE_PAQUET: &[u8; 8] = b"GLPAQUET";
const VERSION_PAQUET: u8 = 1;
/// La version 1 (sans graine) n'a existé que pendant le développement.
const VERSION_SECRET: u8 = 2;
/// Borne de lecture d'un paquet (≈ 32,5 Kio en v1).
pub(crate) const TAILLE_MAX_PAQUET: usize = 64 * 1024;

/// Empreinte de 32 octets (les 32 premiers de SHA-512 ‖ SHA3-512) sous une étiquette.
fn h32(etiquette: &[u8], donnees: &[u8]) -> [u8; 32] {
    let e = kdf::empreinte(&[etiquette, donnees]);
    e[..32].try_into().expect("128 octets")
}

/// Empreinte d'une clé publique McEliece telle que le paquet l'engage.
pub(crate) fn h_mceliece(pk: &[u8]) -> [u8; 32] {
    h32(b"mceliece/v1", pk)
}

/// Empreinte d'identité (couche 8, 256 bits) : ne dépend que de la racine.
pub(crate) fn empreinte_identite(racine: &[u8; sig::TAILLE_RACINE_PUBLIQUE]) -> [u8; 32] {
    h32(b"identite/v1", racine)
}

/// Présentation humaine : 64 chiffres hexadécimaux en 16 groupes de 4.
pub(crate) fn afficher_empreinte(e: &[u8; 32]) -> String {
    let hex: String = e.iter().map(|b| format!("{b:02X}")).collect();
    hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).expect("ascii")).collect::<Vec<_>>().join(" ")
}

/// Paquet public d'un pair, signature de la racine vérifiée.
#[derive(Clone)]
pub(crate) struct Paquet {
    pub(crate) id_iroh: [u8; 32],
    pub(crate) racine: [u8; sig::TAILLE_RACINE_PUBLIQUE],
    verification: CleVerification,
    pub(crate) h_mceliece: [u8; 32],
    octets: Vec<u8>,
}

impl Paquet {
    /// Décode ET vérifie la signature de la racine ; `None` au moindre écart.
    pub(crate) fn decoder(octets: &[u8]) -> Option<Self> {
        if octets.len() > TAILLE_MAX_PAQUET {
            return None;
        }
        let mut l = Lecteur::new(octets);
        if l.octets(MAGIE_PAQUET.len())? != MAGIE_PAQUET || l.u8()? != VERSION_PAQUET {
            return None;
        }
        let id_iroh = l.tableau::<32>()?;
        let racine = l.tableau::<{ sig::TAILLE_RACINE_PUBLIQUE }>()?;
        let verification = CleVerification::depuis(l.lp32(sig::TAILLE_VERIFICATION)?)?;
        let h_mceliece = l.tableau::<32>()?;
        // Date de création : déclarée et signée par la racine du pair LUI-MÊME, donc sans valeur
        // pour juger un changement de clé. Lue pour valider le format, jamais pour décider.
        let _cree_le = l.u64()?;
        let signe = &octets[..octets.len() - l.reste()];
        let signature = l.lp32(sig::TAILLE_SIGNATURE_RACINE)?;
        if !l.fini() || !RacinePublique::depuis(&racine)?.verifier("paquet/v1", signe, signature) {
            return None;
        }
        Some(Self { id_iroh, racine, verification, h_mceliece, octets: octets.to_vec() })
    }

    /// Construit et signe un paquet.
    fn emettre(racine: &Racine, verification: &CleVerification, h_mceliece: [u8; 32], id_iroh: [u8; 32]) -> Self {
        let cree_le = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut e = Ecrivain::new();
        e.octets(MAGIE_PAQUET).u8(VERSION_PAQUET).octets(&id_iroh).octets(&racine.publique().octets());
        e.lp32(&verification.octets()).octets(&h_mceliece).u64(cree_le);
        let mut octets = e.fin().to_vec();
        let signature = racine.certifier("paquet/v1", &octets);
        let mut e = Ecrivain::new();
        e.lp32(&signature);
        octets.extend_from_slice(&e.fin());
        Self::decoder(&octets).expect("paquet émis valide")
    }

    pub(crate) fn octets(&self) -> &[u8] {
        &self.octets
    }

    /// Identifiant du paquet (« as-tu déjà mon paquet ? » dans la poignée de main).
    pub(crate) fn h(&self) -> [u8; 32] {
        h32(b"paquet/v1", &self.octets)
    }

    pub(crate) fn empreinte(&self) -> [u8; 32] {
        empreinte_identite(&self.racine)
    }

    pub(crate) fn verification(&self) -> &CleVerification {
        &self.verification
    }
}

/// Clés dérivées d'une graine d'identité (sans la génération McEliece, lente).
struct Derivees {
    racine: Racine,
    ed: Secret<32>,
    ml: Secret<32>,
    mceliece: Secret<32>,
}

impl Derivees {
    /// Étiquettes FIGÉES : en changer rendrait toutes les sauvegardes de secours inutilisables.
    /// Vecteurs croisés avec une référence Python indépendante, hors dépôt.
    fn depuis(graine: &Secret<32>) -> Self {
        fn d<const N: usize>(etiquette: &str, graine: &Secret<32>) -> Secret<N> {
            let mut s = Secret::<N>::zero();
            kdf::deriver(etiquette, b"", &[&graine.octets()[..]], s.octets_mut());
            s
        }
        Self {
            racine: Racine::depuis_graines(&d::<96>("identite/v2/racine", graine)),
            ed: d("identite/v2/ed25519", graine),
            ml: d("identite/v2/ml-dsa", graine),
            mceliece: d("identite/v2/mceliece", graine),
        }
    }
}

/// Identité post-quantique complète (secrets compris) de l'utilisateur.
pub(crate) struct IdentitePq {
    /// Toutes les clés en découlent (`Derivees`) : c'est elle que garde la sauvegarde de secours.
    graine: Secret<32>,
    racine: Racine,
    signature: CleSignature,
    mceliece: mceliece::Dechiffreur,
    mceliece_pk: Box<[u8]>,
    paquet: Paquet,
}

impl IdentitePq {
    /// Lent : génère une clé McEliece (≈ 4 s en debug).
    pub(crate) fn generer(id_iroh: [u8; 32]) -> Self {
        Self::depuis_graine(&Secret::aleatoire(), id_iroh)
    }

    /// Toute l'identité depuis sa graine (création, et restauration de la sauvegarde de secours) :
    /// la même graine redonne les mêmes clés, donc la même empreinte. Aussi lent que `generer`.
    pub(crate) fn depuis_graine(graine: &Secret<32>, id_iroh: [u8; 32]) -> Self {
        let d = Derivees::depuis(graine);
        let signature = CleSignature::depuis_graines(&d.ed, &d.ml);
        let (mceliece, mceliece_pk) = mceliece::depuis_graine(&d.mceliece);
        let paquet = Paquet::emettre(&d.racine, &signature.publique(), h_mceliece(&mceliece_pk), id_iroh);
        let graine = Secret::depuis(graine.octets()).expect("32 octets");
        Self { graine, racine: d.racine, signature, mceliece, mceliece_pk, paquet }
    }

    pub(crate) fn graine(&self) -> &Secret<32> {
        &self.graine
    }

    /// La graine redonne-t-elle la racine (donc l'empreinte) de cette identité ? Une sauvegarde de
    /// secours n'est faite que si oui : sinon elle restaurerait une AUTRE identité.
    pub(crate) fn graine_concorde(&self) -> bool {
        Derivees::depuis(&self.graine).racine.publique().octets() == self.racine.publique().octets()
    }

    /// Clé du cache des pairs (`tunnel::trousseau`) : tirée de la racine secrète, donc la même après
    /// une ouverture, un changement d'identifiant iroh ou une restauration, et hors de portée sans
    /// le coffre.
    pub(crate) fn cle_cache(&self) -> Secret<32> {
        let mut k = Secret::zero();
        kdf::deriver("identite/cache-pairs", b"", &[&self.racine.octets().octets()[..]], k.octets_mut());
        k
    }

    /// Clé maîtresse des fichiers de masques, dérivée de la racine d'identité.
    pub(crate) fn cle_masques(&self) -> Secret<32> {
        let mut k = Secret::zero();
        kdf::deriver("identite/masques", b"", &[&self.racine.octets().octets()[..]], k.octets_mut());
        k
    }

    /// Nouveau paquet pour un autre identifiant iroh (même racine, donc même empreinte).
    pub(crate) fn reemettre(&mut self, id_iroh: [u8; 32]) {
        self.paquet = Paquet::emettre(&self.racine, &self.signature.publique(), h_mceliece(&self.mceliece_pk), id_iroh);
    }

    /// Forme stockée dans le coffre.
    pub(crate) fn encoder_secret(&self) -> Zeroizing<Vec<u8>> {
        let (g_ed, g_ml) = self.signature.graines();
        let mut e = Ecrivain::new();
        e.u8(VERSION_SECRET).octets(self.racine.octets().octets()).octets(g_ed.octets()).octets(g_ml.octets());
        e.lp32(&self.mceliece.octets()).lp32(&self.mceliece_pk).lp32(self.paquet.octets()).octets(self.graine.octets());
        e.fin()
    }

    /// Relit la forme du coffre et vérifie la cohérence de TOUT (racine, paquet, clés).
    pub(crate) fn decoder_secret(octets: &[u8]) -> Option<Self> {
        let mut l = Lecteur::new(octets);
        if l.u8()? != VERSION_SECRET {
            return None;
        }
        let racine = Racine::depuis(&Secret::depuis(l.octets(sig::TAILLE_RACINE_SECRETE)?)?)?;
        let g_ed = Secret::<32>::depuis(l.octets(32)?)?;
        let g_ml = Secret::<32>::depuis(l.octets(32)?)?;
        let signature = CleSignature::depuis_graines(&g_ed, &g_ml);
        let mc = mceliece::Dechiffreur::depuis(l.lp32(mceliece::TAILLE_SECRETE)?)?;
        let mceliece_pk: Box<[u8]> = l.lp32(mceliece::TAILLE_PUBLIQUE)?.into();
        let paquet = Paquet::decoder(l.lp32(TAILLE_MAX_PAQUET)?)?;
        let graine = Secret::<32>::depuis(l.octets(32)?)?;
        let coherent = l.fini()
            && mceliece_pk.len() == mceliece::TAILLE_PUBLIQUE
            && paquet.racine == racine.publique().octets()
            && paquet.verification.octets() == signature.publique().octets()
            && paquet.h_mceliece == h_mceliece(&mceliece_pk);
        coherent.then_some(Self { graine, racine, signature, mceliece: mc, mceliece_pk, paquet })
    }

    pub(crate) fn paquet(&self) -> &Paquet {
        &self.paquet
    }

    pub(crate) fn mceliece_pk(&self) -> &[u8] {
        &self.mceliece_pk
    }

    pub(crate) fn signer(&self, etiquette: &str, message: &[u8]) -> Vec<u8> {
        self.signature.signer(etiquette, message)
    }

    pub(crate) fn decapsuler_mceliece(&self, chiffre: &[u8]) -> Option<Secret<32>> {
        self.mceliece.decapsuler(chiffre)
    }

    /// Tests : même paquet, même McEliece, mais une clé de signature qui n'est PAS celle que le
    /// paquet certifie (seule la vérification des signatures peut alors faire échouer).
    #[cfg(test)]
    pub(crate) fn avec_cle_de_signature_etrangere(&self) -> Self {
        let mut i = Self::decoder_secret(&self.encoder_secret()).expect("relue");
        i.signature = CleSignature::generer();
        i
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    /// Graine de test : octets 0..31 (celle de la référence Python, hors dépôt).
    fn graine_test() -> Secret<32> {
        Secret::depuis(&(0u8..32).collect::<Vec<u8>>()).expect("32 octets")
    }

    fn hex(o: &[u8]) -> String {
        o.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Une seule génération McEliece pour tous les tests du module (≈ 4 s en debug).
    fn identite() -> &'static IdentitePq {
        static I: OnceLock<IdentitePq> = OnceLock::new();
        I.get_or_init(|| IdentitePq::depuis_graine(&graine_test(), [7; 32]))
    }

    /// Vecteurs calculés par la référence Python indépendante (KDF double, SLH-DSA et ML-DSA-87
    /// écrits depuis les FIPS) : la chaîne graine → clés ne dépend pas que de ce code.
    #[test]
    fn p7_derivation_de_la_graine_croisee_avec_la_reference() {
        let d = Derivees::depuis(&graine_test());
        let racine = d.racine.publique().octets();
        assert_eq!(hex(&racine), "ea3133d689c20929b52708fa4bab174d1bd096e5886aef13fba0bb39040d4fc1146c9ab77ace17808f334a13a2ac23e37b96923ce35056ea0bb70f5f2b807189");
        assert_eq!(hex(&empreinte_identite(&racine)), "81e21040d9238ac1dd4cf33987acefede119c39f66de6c8866cdb91b4033d164");
        assert_eq!(hex(d.ed.octets()), "d49e04fab868767633b1b03679b0344ed58460cc1ce6c2bf4a1d201cb5fe1f83");
        assert_eq!(hex(d.ml.octets()), "0c0d017086d22887b433dd5de236eded9d1ef38925c1a67b97be70d336bfb938");
        use sha2::Digest;
        let pk_ml = CleSignature::depuis_graines(&d.ed, &d.ml).publique().octets();
        // La clé de vérification = Ed25519 (32) ‖ ML-DSA-87 (2592) : on compare la partie ML-DSA.
        assert_eq!(hex(&sha2::Sha256::digest(&pk_ml[pk_ml.len() - 2592..])), "6f02a37b502f2ffb9954c85960d62fd8689b144cb6246a7b670dd58e6cb8bb5d");
        assert_eq!(hex(d.mceliece.octets()), "41e89ff01a27e9950a03e5df532f0392456a981554d14cdaf0cdc75cca790a9f");
        use rand_core_06::RngCore;
        let mut flux = crate::crypto::alea::FluxDeGraine::new(&d.mceliece);
        let mut b = [0u8; 100];
        flux.fill_bytes(&mut b[..10]);
        flux.fill_bytes(&mut b[10..]);
        assert_eq!(hex(&b), concat!(
            "acb1bd39c4a5513fbc8207bfae57e8ba613cf2d20ce01567c74542adfe817be182b82079a64948d6dc0f305263fad9e811660953022f377ed5c91a9518bad8e4",
            "ed881702664fe0c1bb327f56e641e23f02454b88b42de5b30ddf866c9da914c537e34a03"));
    }

    #[test]
    fn p7_l_identite_se_regenere_depuis_sa_graine() {
        let id = identite();
        let bis = IdentitePq::depuis_graine(&graine_test(), [7; 32]);
        assert_eq!(bis.paquet().racine, id.paquet().racine);
        assert_eq!(bis.paquet().empreinte(), id.paquet().empreinte());
        assert_eq!(bis.paquet().verification().octets(), id.paquet().verification().octets());
        assert_eq!(bis.mceliece_pk(), id.mceliece_pk(), "même clé McEliece");
        let (ct, k) = mceliece::encapsuler(id.mceliece_pk()).unwrap();
        assert!(bis.decapsuler_mceliece(&ct).unwrap().egal(&k));
        assert!(id.graine_concorde() && bis.graine_concorde());
        // Une autre graine : une autre racine (donc une autre empreinte).
        let mut autre = graine_test();
        autre.octets_mut()[31] ^= 1;
        assert_ne!(Derivees::depuis(&autre).racine.publique().octets(), id.paquet().racine);
    }

    #[test]
    fn p7_la_graine_traverse_le_coffre() {
        let id = identite();
        let octets = id.encoder_secret();
        let relue = IdentitePq::decoder_secret(&octets).expect("relue");
        assert!(relue.graine().egal(id.graine()));
        assert_eq!(relue.paquet().octets(), id.paquet().octets());
        for version in [1, 3] {
            let mut autre = octets.to_vec();
            autre[0] = version;
            assert!(IdentitePq::decoder_secret(&autre).is_none(), "version {version}");
        }
        assert!(IdentitePq::decoder_secret(&octets[..octets.len() - 1]).is_none(), "graine tronquée");
        assert!(IdentitePq::decoder_secret(&octets[..octets.len() - 32]).is_none(), "graine absente");
    }

    #[test]
    fn p7_une_graine_qui_ne_concorde_pas_est_detectee() {
        let mut i = IdentitePq::decoder_secret(&identite().encoder_secret()).unwrap();
        i.graine = Secret::aleatoire();
        assert!(!i.graine_concorde());
    }

    #[test]
    fn p5_le_paquet_se_verifie_et_engage_toutes_les_cles() {
        let id = identite();
        let p = Paquet::decoder(id.paquet().octets()).expect("paquet valide");
        assert_eq!(p.id_iroh, [7; 32]);
        assert_eq!(p.h(), id.paquet().h());
        assert_eq!(p.h_mceliece, h_mceliece(id.mceliece_pk()));
        assert!(p.verification().verifier("test/x", b"m", &id.signer("test/x", b"m")));
        assert!(p.octets().len() <= TAILLE_MAX_PAQUET);
        assert_eq!(afficher_empreinte(&p.empreinte()).len(), 64 + 15);
    }

    #[test]
    fn p5_un_paquet_altere_ou_tronque_est_refuse() {
        let octets = identite().paquet().octets().to_vec();
        for i in [0, 8, 9, 20, 41, 100, 2000, 2700, octets.len() - 40, octets.len() - 1] {
            let mut v = octets.clone();
            v[i] ^= 1;
            assert!(Paquet::decoder(&v).is_none(), "octet {i} altéré accepté");
        }
        assert!(Paquet::decoder(&octets[..octets.len() - 1]).is_none());
        let mut plus = octets.clone();
        plus.push(0);
        assert!(Paquet::decoder(&plus).is_none(), "octet en trop");
    }

    #[test]
    fn p5_l_identite_sort_du_coffre_a_l_identique() {
        let id = identite();
        let s = id.encoder_secret();
        let relue = IdentitePq::decoder_secret(&s).expect("relue");
        assert_eq!(relue.paquet().octets(), id.paquet().octets());
        let (ct, k) = mceliece::encapsuler(id.mceliece_pk()).unwrap();
        assert!(relue.decapsuler_mceliece(&ct).unwrap().egal(&k));
        assert!(id.paquet().verification().verifier("t", b"m", &relue.signer("t", b"m")));
        // Disposition : version (1) | racine (128 : SK.seed, SK.prf, PK.seed, PK.root) | graine Ed25519
        // (32) | graine ML-DSA (32) | … SK.prf (octets 33..65) n'est pas vérifiable : voir sig.rs.
        for (i, quoi) in [(1 + 3, "SK.seed de la racine"), (1 + 100, "PK.root"), (129 + 5, "graine Ed25519"), (161 + 5, "graine ML-DSA")] {
            let mut abime = Zeroizing::new(s.to_vec());
            abime[i] ^= 1;
            assert!(IdentitePq::decoder_secret(&abime).is_none(), "{quoi} altéré(e) accepté(e)");
        }
        assert!(IdentitePq::decoder_secret(&s[..s.len() - 1]).is_none());
    }

    #[test]
    fn p5_reemettre_garde_la_racine_et_l_empreinte() {
        let mut id = IdentitePq::decoder_secret(&identite().encoder_secret()).unwrap();
        let avant = id.paquet().empreinte();
        id.reemettre([9; 32]);
        assert_eq!(id.paquet().id_iroh, [9; 32]);
        assert_eq!(id.paquet().empreinte(), avant);
        assert!(Paquet::decoder(id.paquet().octets()).is_some());
        assert_ne!(id.paquet().h(), identite().paquet().h());
    }

    /// La clé des masques vient de la racine secrète : stable pour une identité, propre à elle,
    /// distincte de la clé du cache des pairs.
    #[test]
    fn p9_cle_masques_derivee_de_la_racine() {
        use crate::tunnel::poignee::tests_communs::identite_de_test;
        let (a, b) = (identite_de_test("a"), identite_de_test("b"));
        assert!(a.cle_masques().egal(&a.cle_masques()), "stable pour une identité");
        assert!(!a.cle_masques().egal(&b.cle_masques()), "propre à chaque identité");
        assert!(!a.cle_masques().egal(&a.cle_cache()), "distincte de la clé du cache");
        let mut attendu = Secret::<32>::zero();
        kdf::deriver("identite/masques", b"", &[&a.racine.octets().octets()[..]], attendu.octets_mut());
        assert!(a.cle_masques().egal(&attendu), "recalculée à la main");
        assert_ne!(attendu.octets(), &[0u8; 32]);
    }
}
