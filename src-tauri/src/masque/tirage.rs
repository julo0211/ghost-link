//! Tirage d'une moitié de masque : le générateur du processeur et celui du système, mélangés par XOR.
//! Le résultat est au moins aussi imprévisible que la meilleure des deux sources, si elle est
//! indépendante de l'autre ; l'application ne peut pas le prouver. Système seul, il n'est que calculatoire.

use super::format::MOITIES;
use zeroize::Zeroizing;

/// Essais avant de dire RDSEED muet, soit moins de 0,1 s : la puce se recharge entre deux mots. Mesuré
/// sur un i7-14700K : 36 échecs de suite au repos, 670 quand tous les fils en tirent en même temps.
const ESSAIS_RDSEED: u32 = 100_000;
/// Chaque Mio est jugé seul : une panne en cours de route ne se noie pas dans le reste.
const TRANCHE: usize = 1_048_576 / 8;

/// D'où vient une moitié ; écrit dans le fichier de transfert. 3 et 4 y sont réservés à une source
/// externe, qu'aucune version ne propose.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Qualite {
    DeuxSources = 1,
    SystemeSeul = 2,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EchecTirage {
    RdseedAbsent,
    RdseedMalade(&'static str),
}

impl std::fmt::Display for EchecTirage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RdseedAbsent => "RDSEED absent",
            Self::RdseedMalade(raison) => raison,
        })
    }
}

/// Générateur matériel : le vrai, ou un simulé dans les tests.
pub(crate) trait Materiel: Send {
    fn disponible(&self) -> bool;
    fn mot(&mut self) -> Option<u64>;
}

/// RDSEED, et pas RDRAND : RDRAND étire une graine, il n'est que calculatoire.
pub(crate) struct Rdseed;

impl Materiel for Rdseed {
    #[cfg(target_arch = "x86_64")]
    fn disponible(&self) -> bool {
        std::arch::is_x86_feature_detected!("rdseed")
    }

    #[cfg(target_arch = "x86_64")]
    fn mot(&mut self) -> Option<u64> {
        essayer(self.disponible(), || {
            let mut v = 0;
            // SAFETY : l'instruction existe, `essayer` n'appelle pas sans elle. Forme 64 bits seulement : des
            // processeurs Zen 5 rendent trop de zéros sur 16 et 32 bits (AMD-SB-7055).
            (unsafe { core::arch::x86_64::_rdseed64_step(&mut v) } == 1).then_some(v)
        })
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn disponible(&self) -> bool {
        false
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn mot(&mut self) -> Option<u64> {
        None
    }
}

/// Jusqu'à `ESSAIS_RDSEED` appels de `pas` ; aucun si l'instruction manque : une fonction sûre ne doit pas
/// pouvoir l'exécuter sur un processeur qui ne l'a pas.
fn essayer(disponible: bool, mut pas: impl FnMut() -> Option<u64>) -> Option<u64> {
    if !disponible {
        return None;
    }
    for _ in 0..ESSAIS_RDSEED {
        if let Some(v) = pas() {
            return Some(v);
        }
        std::hint::spin_loop();
    }
    None
}

/// `taille` octets neufs. `systeme_seul_accepte` : l'utilisateur a dit oui à un masque seulement
/// calculatoire ; sans cet accord, une source matérielle absente ou en panne arrête tout.
pub(crate) fn tirer(
    taille: u64,
    materiel: &mut dyn Materiel,
    systeme: &mut dyn FnMut(&mut [u8]),
    systeme_seul_accepte: bool,
) -> Result<(Zeroizing<Vec<u8>>, Qualite), EchecTirage> {
    assert!(MOITIES.contains(&taille), "taille de moitié inconnue");
    let mots = match mots_sains(taille as usize / 8, materiel) {
        Ok(m) => Some(m),
        Err(_) if systeme_seul_accepte => None, // jamais mélangés, même à moitié bons
        Err(e) => return Err(e),
    };
    // Le système après, sur la moitié entière : la source tirée en second ne s'adapte pas à la première.
    let mut octets = Zeroizing::new(vec![0u8; taille as usize]);
    systeme(&mut octets);
    let Some(mots) = mots else { return Ok((octets, Qualite::SystemeSeul)) };
    for (huit, mot) in octets.chunks_exact_mut(8).zip(mots.iter()) {
        for (o, m) in huit.iter_mut().zip(mot.to_le_bytes()) {
            *o ^= m;
        }
    }
    Ok((octets, Qualite::DeuxSources))
}

fn mots_sains(n: usize, materiel: &mut dyn Materiel) -> Result<Zeroizing<Vec<u64>>, EchecTirage> {
    if !materiel.disponible() {
        return Err(EchecTirage::RdseedAbsent);
    }
    let mut mots = Zeroizing::new(Vec::with_capacity(n)); // capacité exacte : une réallocation laisserait une copie
    for _ in 0..n {
        mots.push(materiel.mot().ok_or(EchecTirage::RdseedMalade("RDSEED ne répond plus"))?);
    }
    sante(&mots).map_err(EchecTirage::RdseedMalade)?;
    Ok(mots)
}

/// Panne franche du générateur matériel. Une bonne source n'échoue pour ainsi dire jamais (moins d'une fois
/// sur 2^40) ; une source piégée mais bien répartie passe : « testé » n'est pas « prouvé ».
pub(crate) fn sante(mots: &[u64]) -> Result<(), &'static str> {
    if mots.iter().any(|m| *m == 0 || *m == u64::MAX) {
        return Err("mot nul ou plein");
    }
    if mots.windows(2).any(|p| p[0] == p[1]) {
        return Err("deux mots de suite identiques");
    }
    for tranche in mots.chunks(TRANCHE) {
        let (mut uns, mut compte) = (0u64, [0u64; 256]);
        for m in tranche {
            uns += u64::from(m.count_ones());
            for o in m.to_le_bytes() {
                compte[usize::from(o)] += 1;
            }
        }
        let octets = tranche.len() as u64 * 8;
        // 49 à 51 % de uns.
        if !(49 * 8 * octets..=51 * 8 * octets).contains(&(100 * uns)) {
            return Err("trop de zéros ou de uns");
        }
        // Chaque valeur d'octet : de 0,75 à 1,25 fois le compte attendu.
        if compte.iter().any(|n| !(3 * octets..=5 * octets).contains(&(1_024 * n))) {
            return Err("octets mal répartis");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Source simulée : rend ses mots dans l'ordre, puis plus rien.
    struct Faux<'a> {
        la: bool,
        mots: std::vec::IntoIter<u64>,
        journal: &'a Mutex<Vec<&'static str>>,
    }

    impl Materiel for Faux<'_> {
        fn disponible(&self) -> bool {
            self.la
        }
        fn mot(&mut self) -> Option<u64> {
            let m = self.mots.next();
            let mut j = self.journal.lock().unwrap();
            if j.last() != Some(&"mot") {
                j.push("mot");
            }
            m
        }
    }

    /// splitmix64 : bien réparti, reproductible.
    fn mots(n: usize, graine: u64) -> Vec<u64> {
        (1..=n as u64)
            .map(|i| {
                let mut z = graine.wrapping_add(i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            })
            .collect()
    }

    const T: u64 = MOITIES[0];
    const N: usize = (T / 8) as usize;

    type Rendu = Result<(Zeroizing<Vec<u8>>, Qualite), EchecTirage>;

    /// Un tirage avec ces mots ; le système simulé écrit 0, 1, 2… ; rend aussi l'ordre des appels.
    fn essai(la: bool, mots: Vec<u64>, systeme_seul: bool) -> (Rendu, Vec<&'static str>) {
        let journal = Mutex::new(Vec::new());
        let mut systeme = |b: &mut [u8]| {
            assert_eq!(b.len() as u64, T, "un seul appel, toute la moitié");
            assert!(b.iter().all(|o| *o == 0), "rien n'est mélangé avant le système");
            b.iter_mut().enumerate().for_each(|(i, o)| *o = suite(i));
            journal.lock().unwrap().push("système");
        };
        let mut materiel = Faux { la, mots: mots.into_iter(), journal: &journal };
        let r = tirer(T, &mut materiel, &mut systeme, systeme_seul);
        (r, journal.into_inner().unwrap())
    }

    fn suite(i: usize) -> u8 {
        (i * 7 % 251) as u8
    }

    #[test]
    fn p9_tirage_melange_les_deux_sources() {
        let m = mots(N, 1);
        let (r, ordre) = essai(true, m.clone(), false);
        let (octets, qualite) = r.unwrap();
        assert_eq!((octets.len() as u64, octets.capacity() as u64, qualite), (T, T, Qualite::DeuxSources));
        for (i, o) in octets.iter().enumerate() {
            let du_processeur = (m[i / 8] >> (8 * (i % 8))) as u8; // petit-boutiste
            assert_eq!(*o, suite(i) ^ du_processeur, "octet {i}");
        }
        assert_eq!(ordre, ["mot", "système"], "tout le processeur d'abord");
    }

    /// Une source absente, muette ou malade n'est JAMAIS mélangée, et il faut un accord pour s'en passer.
    #[test]
    fn p9_tirage_sans_processeur_seulement_sur_accord() {
        let (bons, mut pannes) = (mots(N, 2), mots(N, 2));
        pannes[N - 1] = 0;
        for (la, m, echec) in [
            (false, bons.clone(), EchecTirage::RdseedAbsent),
            (true, bons[..N - 1].to_vec(), EchecTirage::RdseedMalade("RDSEED ne répond plus")),
            (true, pannes, EchecTirage::RdseedMalade("mot nul ou plein")),
        ] {
            let (r, ordre) = essai(la, m.clone(), false);
            assert_eq!(r.unwrap_err(), echec);
            assert!(!ordre.contains(&"système"), "refusé : rien d'autre n'est tiré");
            let (r, _) = essai(la, m, true);
            let (octets, qualite) = r.unwrap();
            assert_eq!(qualite, Qualite::SystemeSeul, "{echec}");
            assert!(octets.iter().enumerate().all(|(i, o)| *o == suite(i)), "le système SEUL : {echec}");
        }
        assert_eq!((Qualite::DeuxSources as u8, Qualite::SystemeSeul as u8), (1, 2), "écrits dans le fichier de transfert");
        assert_eq!(EchecTirage::RdseedAbsent.to_string(), "RDSEED absent");
        assert_eq!(EchecTirage::RdseedMalade("octets mal répartis").to_string(), "octets mal répartis");
    }

    #[test]
    #[should_panic(expected = "taille de moitié inconnue")]
    fn p9_tirage_refuse_une_taille_inconnue() {
        let _ = tirer(T + 8, &mut Rdseed, &mut |_| (), true);
    }

    #[test]
    fn p9_sante_accepte_une_bonne_source() {
        for (n, graine) in [(N, 3), (131_072, 4), (4 * 131_072, 5)] {
            assert_eq!(sante(&mots(n, graine)), Ok(()), "{n} mots");
        }
    }

    #[test]
    fn p9_sante_attrape_les_pannes_franches() {
        let bons = mots(2 * 131_072, 6);
        let abime = |i: usize, v: u64| {
            let mut m = bons.clone();
            m[i] = v;
            sante(&m)
        };
        for i in [0, 131_071, 131_072, bons.len() - 1] {
            assert_eq!(abime(i, 0), Err("mot nul ou plein"));
            assert_eq!(abime(i, u64::MAX), Err("mot nul ou plein"));
        }
        for i in [0, 131_071, bons.len() - 2] {
            assert_eq!(abime(i, bons[i + 1]), Err("deux mots de suite identiques"), "de {i} à {}", i + 1);
        }
        assert_eq!(abime(0, bons[2]), Ok(()), "deux mots égaux mais pas voisins");
        // Une panne au milieu du tirage ne se noie pas dans le reste : chaque Mio est jugé seul.
        let colle = |m: u64| m | 0x0101_0101_0101_0101;
        let confond = |m: u64| u64::from_le_bytes(m.to_le_bytes().map(|o| if o == 0x0f { 0xf0 } else { o }));
        let pannes: [(&dyn Fn(u64) -> u64, &str); 2] = [(&colle, "trop de zéros ou de uns"), (&confond, "octets mal répartis")];
        for (panne, raison) in pannes {
            for debut in [0, 131_072] {
                let mut m = bons.clone();
                m[debut..debut + 131_072].iter_mut().for_each(|x| *x = panne(*x));
                assert_eq!(sante(&m[debut..debut + 131_072]), Err(raison));
                assert_eq!(sante(&m), Err(raison), "tranche de {debut}");
            }
        }
    }

    /// Une panne d'un seul Mio parmi huit : jugée sur l'ensemble, elle passerait.
    #[test]
    fn p9_sante_juge_chaque_mio_seul() {
        let mut m = mots(8 * 131_072, 7);
        assert_eq!(sante(&m), Ok(()), "jeu d'essai");
        // Dans le quatrième Mio, 30 % des mots perdent leurs octets 0x0f : là, il en manque 30 % ; sur l'ensemble, 4 %.
        for (i, x) in m[3 * 131_072..4 * 131_072].iter_mut().enumerate() {
            if i % 10 < 3 {
                *x = u64::from_le_bytes(x.to_le_bytes().map(|o| if o == 0x0f { 0xf0 } else { o }));
            }
        }
        assert_eq!(sante(&m), Err("octets mal répartis"));
    }

    /// L'instruction n'est jamais exécutée sur un processeur qui ne l'a pas, et les essais sont bornés.
    #[test]
    fn p9_rdseed_essais_bornes_et_jamais_sans_l_instruction() {
        let mut appels = 0u32;
        let r = essayer(false, || {
            appels += 1;
            Some(7)
        });
        assert_eq!((r, appels), (None, 0));
        let r = essayer(true, || {
            appels += 1;
            (appels == ESSAIS_RDSEED).then_some(9)
        });
        assert_eq!(r, Some(9), "le dernier essai compte");
        appels = 0;
        let r = essayer(true, || {
            appels += 1;
            None
        });
        assert_eq!((r, appels), (None, ESSAIS_RDSEED));
        assert_eq!(essayer(true, || Some(3)), Some(3));
        // Mesuré : jusqu'à 670 échecs de suite quand tous les fils tirent en même temps. Dix essais,
        // comme on le lit partout, feraient échouer chaque création.
        assert_eq!(ESSAIS_RDSEED, 100_000);
    }

    /// Les bornes exactes : 49 et 51 % de uns, 0,75 et 1,25 fois le compte attendu, comprises.
    #[test]
    fn p9_sante_bornes_exactes() {
        // 100 mots de 64 bits : 6 400 bits, donc de 3 136 à 3 264 uns. Si peu d'octets que le test suivant
        // refuse toujours : sa raison dit que celui des bits est passé.
        let avec = |uns: usize| {
            let mut m: Vec<u64> = (0..100).map(|i| if i % 2 == 0 { 0x5555_5555_5555_5555 } else { 0xaaaa_aaaa_aaaa_aaaa }).collect();
            let mut reste = uns as i64 - 3_200;
            for (i, x) in m.iter_mut().enumerate() {
                let bit = 1u64 << (i % 2); // éteint dans ce mot si i est impair… sinon allumé
                if reste > 0 && *x & (bit << 1) == 0 {
                    *x |= bit << 1;
                    reste -= 1;
                }
                if reste < 0 && *x & bit != 0 {
                    *x &= !bit;
                    reste += 1;
                }
            }
            assert_eq!((m.iter().map(|x| x.count_ones() as usize).sum::<usize>(), reste), (uns, 0), "jeu d'essai");
            sante(&m)
        };
        assert_eq!(avec(3_136), Err("octets mal répartis"));
        assert_eq!(avec(3_264), Err("octets mal répartis"));
        assert_eq!(avec(3_135), Err("trop de zéros ou de uns"));
        assert_eq!(avec(3_265), Err("trop de zéros ou de uns"));
        // 128 mots : chaque valeur d'octet attendue 4 fois, acceptée de 3 à 5.
        let avec = |en_plus: u8, en_moins: u8, n: usize| {
            let mut o: Vec<u8> = (0..1_024usize).map(|i| (i * 37 % 256) as u8).collect();
            for _ in 0..n {
                let i = o.iter().position(|x| *x == en_moins).expect("jeu d'essai");
                o[i] = en_plus;
            }
            sante(&o.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>())
        };
        assert_eq!(avec(0x0f, 0xf0, 0), Ok(()));
        assert_eq!(avec(0x0f, 0xf0, 1), Ok(()), "5 et 3");
        assert_eq!(avec(0x0f, 0xf0, 2), Err("octets mal répartis"), "6 et 2");
        // Un seul côté à la fois : une valeur 6 fois et deux autres 3 fois, puis l'inverse.
        let melange = |de: &[(u8, u8)]| {
            let mut o: Vec<u8> = (0..1_024usize).map(|i| (i * 37 % 256) as u8).collect();
            for (moins, plus) in de {
                let i = o.iter().position(|x| x == moins).expect("jeu d'essai");
                o[i] = *plus;
            }
            sante(&o.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>())
        };
        assert_eq!(melange(&[(0x11, 0x0f), (0x22, 0x0f)]), Err("octets mal répartis"), "6 fois la même");
        assert_eq!(melange(&[(0x0f, 0x11), (0x0f, 0x22)]), Err("octets mal répartis"), "2 fois seulement");
    }

    /// Le vrai générateur, s'il est là. Sur cette machine, il échoue jusqu'à 36 fois de suite au repos :
    /// abandonner trop tôt refuserait toutes les créations.
    #[test]
    fn p9_rdseed_reel_si_present() {
        let debut = std::time::Instant::now();
        if !Rdseed.disponible() {
            assert_eq!(Rdseed.mot(), None, "jamais d'instruction absente");
            eprintln!("RDSEED absent : test sans objet");
            return;
        }
        let m: Vec<u64> = (0..131_072).map(|_| Rdseed.mot().expect("RDSEED muet")).collect();
        assert_eq!(sante(&m), Ok(()));
        println!("1 Mio de RDSEED en {} ms", debut.elapsed().as_millis());
    }
}
