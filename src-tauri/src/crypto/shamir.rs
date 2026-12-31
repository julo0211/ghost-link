//! Partage de secret de Shamir, t parmi n, octet par octet sur GF(2^8) (couche 7 : sauvegarde de
//! secours 2 parmi 3).
//!
//! Corps de l'AES (polynôme x^8 + x^4 + x^3 + x + 1). La multiplication est faite bit à bit avec des
//! masques, sans table ni branche qui dépende d'un octet secret (une table de logarithmes indexée
//! par un secret fuit par le cache). Le secret est le coefficient constant d'un polynôme aléatoire
//! de degré t - 1 ; une part est sa valeur en x = indice (1..=n). Avec des coefficients uniformes,
//! moins de t parts ne disent RIEN du secret, sans hypothèse de calcul ; avec des coefficients
//! dérivés du secret (`crypto::secours`), elles le cachent derrière le KDF. t parts le redonnent par
//! interpolation de Lagrange en 0.
//!
//! Vérifié contre une référence indépendante, hors dépôt (Python, tables log/exp) : mêmes parts pour
//! les mêmes coefficients, même secret pour chaque paire.

#![forbid(unsafe_code)]

use zeroize::Zeroizing;

/// Une part : son indice (abscisse, jamais 0) et ses octets (un par octet du secret).
pub(crate) struct Part {
    pub(crate) indice: u8,
    pub(crate) octets: Zeroizing<Vec<u8>>,
}

/// Produit dans GF(2^8), en temps constant.
fn mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut p) = (a, b, 0u8);
    for _ in 0..8 {
        p ^= a & (b & 1).wrapping_neg();
        let retenue = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & retenue);
        b >>= 1;
    }
    p
}

/// Inverse dans GF(2^8) : a^254 (a^255 = 1). `inv(0)` vaut 0, jamais utilisé (indices non nuls).
fn inv(a: u8) -> u8 {
    let mut carre = mul(a, a); // a^2
    let mut r = carre;
    for _ in 0..6 {
        carre = mul(carre, carre); // a^4, a^8, …, a^128
        r = mul(r, carre);
    }
    r
}

/// Valeur en `x` du polynôme de coefficients `c` (c[0] = terme constant), méthode de Horner.
fn evaluer(c: &[u8], x: u8) -> u8 {
    c.iter().rev().fold(0u8, |acc, &k| mul(acc, x) ^ k)
}

/// Découpe `secret` en `nombre` parts dont `seuil` suffisent ; `coefficients` remplit ceux du
/// polynôme de chaque octet (`seuil` - 1 octets, imprévisibles). `None` si `seuil` < 2, `nombre` <
/// `seuil`, ou `secret` vide.
pub(crate) fn partager(secret: &[u8], seuil: u8, nombre: u8, mut coefficients: impl FnMut(&mut [u8])) -> Option<Vec<Part>> {
    if seuil < 2 || nombre < seuil || secret.is_empty() {
        return None;
    }
    let mut parts: Vec<Part> = (1..=nombre).map(|indice| Part { indice, octets: Zeroizing::new(Vec::with_capacity(secret.len())) }).collect();
    let mut c = Zeroizing::new(vec![0u8; usize::from(seuil)]);
    for &s in secret {
        c[0] = s;
        coefficients(&mut c[1..]);
        for p in &mut parts {
            p.octets.push(evaluer(&c, p.indice));
        }
    }
    Some(parts)
}

/// Reconstitue le secret à partir d'AU MOINS `seuil` parts (toutes celles données sont utilisées).
/// `None` si une part a l'indice 0, si deux parts ont le même indice, ou si leurs longueurs
/// diffèrent. Avec trop peu de parts, ou des parts de deux découpages différents, le résultat est
/// un octet quelconque : c'est au format de la sauvegarde de le détecter (`crypto::secours`).
pub(crate) fn reconstituer(parts: &[&Part]) -> Option<Zeroizing<Vec<u8>>> {
    let n = parts.first()?.octets.len();
    for (i, p) in parts.iter().enumerate() {
        if p.indice == 0 || p.octets.len() != n || parts[..i].iter().any(|q| q.indice == p.indice) {
            return None;
        }
    }
    // Coefficients de Lagrange en 0 : ne dépendent que des indices (publics).
    let lagrange: Vec<u8> = parts
        .iter()
        .map(|p| parts.iter().filter(|q| q.indice != p.indice).fold(1u8, |acc, q| mul(acc, mul(q.indice, inv(q.indice ^ p.indice)))))
        .collect();
    let mut secret = Zeroizing::new(vec![0u8; n]);
    for (p, &l) in parts.iter().zip(&lagrange) {
        for (s, &y) in secret.iter_mut().zip(p.octets.iter()) {
            *s ^= mul(y, l);
        }
    }
    Some(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hasard(c: &mut [u8]) {
        crate::crypto::alea::remplir(c)
    }

    /// Référence lente et évidente : produit « à l'école » puis réduction modulo 0x11B.
    fn mul_ecole(a: u8, b: u8) -> u8 {
        let mut p: u16 = 0;
        for i in 0..8 {
            if b >> i & 1 == 1 {
                p ^= u16::from(a) << i;
            }
        }
        for i in (8..16).rev() {
            if p >> i & 1 == 1 {
                p ^= 0x11b << (i - 8);
            }
        }
        p as u8
    }

    #[test]
    fn p7_le_corps_est_celui_de_l_aes() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), mul_ecole(a, b), "{a} × {b}");
            }
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1, "inverse de {a}");
            }
        }
        // FIPS 197 §4.2 : {57} • {83} = {c1}.
        assert_eq!(mul(0x57, 0x83), 0xc1);
    }

    /// Mêmes vecteurs que la référence Python, hors dépôt (tables log/exp, méthode indépendante).
    #[test]
    fn p7_vecteurs_croises_avec_la_reference() {
        let secret: Vec<u8> = (0..16u8).collect();
        let mut k = 0u8;
        let parts = partager(&secret, 2, 3, |c| {
            for x in c.iter_mut() {
                k = k.wrapping_mul(29).wrapping_add(7);
                *x = k;
            }
        })
        .unwrap();
        let hex = |p: &Part| p.octets.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&parts[0]), "07d3d3b76f2353af07b313d7ff83135f");
        assert_eq!(hex(&parts[1]), "0ebebb70d249ac4c166638a8f10a34af");
        assert_eq!(hex(&parts[2]), "096c6ac4b96ff9e419dc2174028429ff");
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            assert_eq!(&reconstituer(&[&parts[i], &parts[j]]).unwrap()[..], &secret[..]);
        }
    }

    #[test]
    fn p7_toute_paire_redonne_le_secret_et_une_part_seule_ne_dit_rien() {
        let secret: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
        let parts = partager(&secret, 2, 3, hasard).unwrap();
        for (i, j) in [(0, 1), (0, 2), (1, 2), (2, 0), (1, 0)] {
            assert_eq!(&reconstituer(&[&parts[i], &parts[j]]).unwrap()[..], &secret[..]);
        }
        assert_eq!(&reconstituer(&[&parts[0], &parts[1], &parts[2]]).unwrap()[..], &secret[..]);
        // Une part seule : pour CHAQUE secret possible d'un octet il existe un polynôme qui passe
        // par elle, avec exactement un coefficient chacun. On le vérifie sur l'octet 0.
        let (x, y) = (parts[0].indice, parts[0].octets[0]);
        let mut vus = [0u32; 256];
        for a1 in 0..=255u8 {
            let s = y ^ mul(a1, x);
            vus[usize::from(s)] += 1;
        }
        assert!(vus.iter().all(|&n| n == 1));
    }

    #[test]
    fn p7_seuils_quelconques() {
        let secret = b"ghost link : secours".to_vec();
        for (t, n) in [(2u8, 2u8), (3, 5), (5, 5), (4, 9)] {
            let parts = partager(&secret, t, n, hasard).unwrap();
            assert_eq!(parts.len(), usize::from(n));
            let choix: Vec<&Part> = parts.iter().rev().take(usize::from(t)).collect();
            assert_eq!(&reconstituer(&choix).unwrap()[..], &secret[..], "{t} parmi {n}");
            if t > 2 {
                // t - 1 parts : un résultat quelconque, pas le secret (sauf hasard, 2^-160 ici).
                assert_ne!(&reconstituer(&choix[..usize::from(t) - 1]).unwrap()[..], &secret[..]);
            }
        }
    }

    #[test]
    fn p7_entrees_refusees() {
        assert!(partager(b"x", 1, 3, hasard).is_none());
        assert!(partager(b"x", 3, 2, hasard).is_none());
        assert!(partager(b"", 2, 3, hasard).is_none());
        let parts = partager(b"secret", 2, 3, hasard).unwrap();
        assert!(reconstituer(&[]).is_none());
        assert!(reconstituer(&[&parts[0], &parts[0]]).is_none(), "même indice deux fois");
        let courte = Part { indice: 9, octets: Zeroizing::new(vec![1, 2]) };
        assert!(reconstituer(&[&parts[0], &courte]).is_none(), "longueurs différentes");
        let zero = Part { indice: 0, octets: Zeroizing::new(parts[1].octets.to_vec()) };
        assert!(reconstituer(&[&parts[0], &zero]).is_none(), "indice 0 = le secret lui-même");
    }

    #[test]
    fn p7_deux_decoupages_donnent_des_parts_differentes() {
        let secret = [7u8; 32];
        let a = partager(&secret, 2, 3, hasard).unwrap();
        let b = partager(&secret, 2, 3, hasard).unwrap();
        assert_ne!(&a[0].octets[..], &b[0].octets[..]);
        // Mélanger deux découpages ne redonne pas le secret (le format de sauvegarde le détecte).
        assert_ne!(&reconstituer(&[&a[0], &b[1]]).unwrap()[..], &secret[..]);
    }
}
