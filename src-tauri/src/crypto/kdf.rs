//! KDF double : HKDF-SHA-512 ⊕ HKDF-SHA3-512 sur les mêmes entrées (couche 4).
//!
//! SHA-2 (Merkle-Damgård) et SHA-3 (éponge Keccak) sont deux constructions sans rien en commun :
//! tant que l'une des deux reste une bonne fonction pseudo-aléatoire, le XOR des deux sorties
//! reste imprévisible. L'hypothèse restante, nommée : pas de cassure CORRÉLÉE des deux familles.
//! Les entrées sont encodées sans ambiguïté (chaque morceau précédé de sa longueur) et chaque
//! usage porte une étiquette distincte, préfixée par la version du protocole.

#![forbid(unsafe_code)]

use hkdf::{Hkdf, SimpleHkdf};
use sha2_011::{Digest, Sha512};
use sha3::Sha3_512;
use zeroize::Zeroizing;

/// Préfixe de toutes les étiquettes : change avec toute rupture de format.
pub(crate) const PREFIXE: &[u8] = b"ghost-link/v1/";

/// Sortie maximale d'un HKDF à 64 octets par bloc (RFC 5869 : 255 blocs).
pub(crate) const SORTIE_MAX: usize = 255 * 64;

/// Concaténation sans ambiguïté : chaque morceau précédé de sa longueur (u32, petit-boutiste).
pub(crate) fn encoder(morceaux: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let taille = morceaux.iter().map(|m| 4 + m.len()).sum();
    let mut v = Zeroizing::new(Vec::with_capacity(taille));
    for m in morceaux {
        let n = u32::try_from(m.len()).expect("morceau de plus de 4 Gio");
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(m);
    }
    v
}

/// Dérive `sortie.len()` octets (1 à `SORTIE_MAX`) de `ikm`, salés par `sel`, pour l'usage
/// `etiquette`.
pub(crate) fn deriver(etiquette: &str, sel: &[u8], ikm: &[&[u8]], sortie: &mut [u8]) {
    assert!(!sortie.is_empty() && sortie.len() <= SORTIE_MAX, "longueur de sortie du KDF");
    let ikm = encoder(ikm);
    let info = encoder(&[PREFIXE, etiquette.as_bytes()]);
    let mut sha2 = Zeroizing::new(vec![0u8; sortie.len()]);
    Hkdf::<Sha512>::new(Some(sel), &ikm).expand(&info, &mut sha2).expect("longueur vérifiée");
    // sha3 0.12 n'expose pas l'API par blocs qu'attend `Hmac` : `SimpleHmac`, même HMAC (RFC 2104).
    SimpleHkdf::<Sha3_512>::new(Some(sel), &ikm).expand(&info, sortie).expect("longueur vérifiée");
    for (s, x) in sortie.iter_mut().zip(sha2.iter()) {
        *s ^= *x;
    }
}

/// MAC de 32 octets : HMAC sous `cle` (en position de clé HMAC : le sel de HKDF-Extract), avec
/// SHA-512 ET SHA3-512 combinés comme `deriver`. `cle` doit être secrète et uniforme.
pub(crate) fn mac(etiquette: &str, cle: &[u8], message: &[&[u8]]) -> [u8; 32] {
    let mut t = [0u8; 32];
    deriver(etiquette, cle, message, &mut t);
    t
}

/// Comparaison à temps constant de deux MAC.
pub(crate) fn mac_egal(a: &[u8; 32], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    b.len() == 32 && bool::from(a.ct_eq(b))
}

/// Empreinte de liaison : SHA-512(m) ‖ SHA3-512(m), m = `encoder(morceaux)`. Une collision
/// demande une collision SIMULTANÉE dans les deux familles.
pub(crate) fn empreinte(morceaux: &[&[u8]]) -> [u8; 128] {
    let m = encoder(morceaux);
    let mut e = [0u8; 128];
    e[..64].copy_from_slice(&Sha512::digest(&*m));
    e[64..].copy_from_slice(&Sha3_512::digest(&*m));
    e
}

#[cfg(test)]
mod tests {
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// L'état d'un hachage en cours porte des secrets : il est effacé à la fin. Ne COMPILE pas si
    /// l'option `zeroize` de sha2, sha3 ou shake disparaît de Cargo.toml.
    #[test]
    fn p4_les_hachages_effacent_leur_etat() {
        fn exige<T: zeroize::ZeroizeOnDrop>() {}
        exige::<sha2_011::Sha512>();
        exige::<sha3::Sha3_512>();
        exige::<shake::Shake128>();
        exige::<shake::Shake256>();
    }

    /// Valeurs calculées par une implémentation INDÉPENDANTE : `hmac` + `hashlib` de Python
    /// (HKDF de la RFC 5869 écrit à la main), hors dépôt.
    #[test]
    fn p4_kdf_double_conforme_a_la_reference_python() {
        let mut sortie = [0u8; 80];
        let sel: Vec<u8> = (0u8..16).collect();
        super::deriver("test/kat", &sel, &[b"secret partage", b"", &[0xAB; 32]], &mut sortie);
        assert_eq!(
            sortie.to_vec(),
            hex("a44ce17e979a6304c6d13f65932f66d817f97586859e2bcf7612c61b664f5cc133033a1834d614f7541a2233ba9d3c615523cc3b39188446856a74c2809ee0f8c9571cba01e4a8edb762128c46fa185b")
        );
    }

    #[test]
    fn p4_empreinte_conforme_a_la_reference_python() {
        assert_eq!(
            super::empreinte(&[b"cle publique", b"chiffre"]).to_vec(),
            hex("153c49ddcb5cead62cc4d06fa5078f3ae3e1a334fb1ff701ca78b23ef1741f4b6dfa44c2aad73b6bbde8bb226e58ff3f2054b1220dc98f6b237420d72f80e75900723aaf834fc05a23c095f2a2bac599dd172c74359c4046dbed0531cf3f23da65cc21e777a2cf7fe646e154c1c463930a15fde41f703bda4817fc999fd3ffca")
        );
    }

    #[test]
    fn p4_l_encodage_separe_les_morceaux_sans_ambiguite() {
        assert_eq!(&*super::encoder(&[b"ab", b""]), &[2, 0, 0, 0, b'a', b'b', 0, 0, 0, 0]);
        assert_ne!(super::encoder(&[b"ab", b"c"]), super::encoder(&[b"a", b"bc"]));
        assert_ne!(super::empreinte(&[b"ab", b"c"]), super::empreinte(&[b"a", b"bc"]));
    }

    /// Chaque entrée compte : étiquette, sel, chaque morceau, leur ordre.
    #[test]
    fn p4_la_sortie_depend_de_chaque_entree() {
        let d = |e: &str, s: &[u8], ikm: &[&[u8]]| {
            let mut o = [0u8; 64];
            super::deriver(e, s, ikm, &mut o);
            o
        };
        let base = d("e", b"sel", &[b"a", b"b"]);
        for autre in [
            d("f", b"sel", &[b"a", b"b"]),
            d("e", b"seL", &[b"a", b"b"]),
            d("e", b"sel", &[b"a", b"c"]),
            d("e", b"sel", &[b"b", b"a"]),
            d("e", b"sel", &[b"ab"]),
            d("e", b"sel", &[b"a", b"b", b""]),
        ] {
            assert_ne!(base, autre);
        }
        assert_eq!(base, d("e", b"sel", &[b"a", b"b"]), "déterministe");
    }

    #[test]
    #[should_panic(expected = "longueur de sortie du KDF")]
    fn p4_le_kdf_refuse_une_sortie_trop_longue() {
        let mut o = vec![0u8; super::SORTIE_MAX + 1];
        super::deriver("e", b"", &[b"x"], &mut o);
    }
}
