//! Encodage binaire borné des formats du noyau (coffre, paquet, poignée de main).
//!
//! Lecture : chaque accès vérifie la longueur restante ; une longueur annoncée est bornée AVANT
//! toute allocation. Aucune panique sur une entrée hostile : tout échec rend `None`.

#![forbid(unsafe_code)]

use zeroize::Zeroizing;

/// Tampon d'écriture effacé à sa libération (il porte souvent des secrets).
#[derive(Default)]
pub(crate) struct Ecrivain(Zeroizing<Vec<u8>>);

impl Ecrivain {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.octets(&[v])
    }
    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.octets(&v.to_be_bytes())
    }
    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.octets(&v.to_be_bytes())
    }
    /// Seul point d'écriture. Un `Vec` qui grandit recopie ses octets et rend l'ancien tampon tel
    /// quel, secrets compris : ici, l'ancien est effacé par sa libération.
    pub(crate) fn octets(&mut self, b: &[u8]) -> &mut Self {
        let taille = self.0.len() + b.len();
        if taille > self.0.capacity() {
            let mut neuf = Zeroizing::new(Vec::with_capacity(taille.max(2 * self.0.capacity())));
            neuf.extend_from_slice(&self.0);
            self.0 = neuf;
        }
        self.0.extend_from_slice(b);
        self
    }
    /// Longueur u32 BE puis octets.
    pub(crate) fn lp32(&mut self, b: &[u8]) -> &mut Self {
        self.u32(u32::try_from(b.len()).expect("champ de plus de 4 Gio")).octets(b)
    }
    pub(crate) fn fin(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

/// Plus petit clair bourré.
pub(crate) const PALIER_MIN: usize = 4096;

/// Taille d'un corps de `n` octets une fois bourré : une puissance de deux, 4 Kio au moins.
pub(crate) fn taille_bourree(n: usize) -> usize {
    (4 + n).next_power_of_two().max(PALIER_MIN)
}

/// `u32 LE longueur ‖ corps ‖ zéros` jusqu'au palier : la taille du chiffré ne donne qu'un ordre de
/// grandeur, pas le nombre d'amis ni l'ampleur d'un changement.
pub(crate) fn bourrer(corps: &[u8]) -> Zeroizing<Vec<u8>> {
    let taille = taille_bourree(corps.len());
    let mut clair = Zeroizing::new(Vec::with_capacity(taille));
    clair.extend_from_slice(&u32::try_from(corps.len()).expect("moins de 4 Gio").to_le_bytes());
    clair.extend_from_slice(corps);
    clair.resize(taille, 0);
    clair
}

/// Inverse de `bourrer`, vérifié en entier : un clair authentique mais non canonique est refusé.
pub(crate) fn debourrer(clair: &[u8]) -> Option<&[u8]> {
    let (n, reste) = clair.split_first_chunk::<4>()?;
    let n = u32::from_le_bytes(*n) as usize;
    if n > reste.len() || clair.len() != taille_bourree(n) || reste[n..].iter().any(|&o| o != 0) {
        return None;
    }
    Some(&reste[..n])
}

pub(crate) struct Lecteur<'a>(&'a [u8]);

impl<'a> Lecteur<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self(b)
    }
    pub(crate) fn octets(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub(crate) fn tableau<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.octets(N)?.try_into().ok()
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.tableau::<1>()?[0])
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.tableau()?))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.tableau()?))
    }
    /// Longueur u32 BE (au plus `max`) puis octets.
    pub(crate) fn lp32(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return None;
        }
        self.octets(n)
    }
    pub(crate) fn reste(&self) -> usize {
        self.0.len()
    }
    /// Vrai si tout a été consommé : un format exact refuse les octets en trop.
    pub(crate) fn fini(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p7_bourrage_canonique_et_aller_retour() {
        for n in [0usize, 1, 4091, 4092, 4093, 8188, 8189, 100_000] {
            let corps = vec![0xA5u8; n];
            let b = bourrer(&corps);
            assert_eq!(b.len(), taille_bourree(n));
            assert!(b.len().is_power_of_two() && b.len() >= PALIER_MIN);
            assert_eq!(debourrer(&b), Some(&corps[..]), "{n} octets");
        }
        assert_eq!((taille_bourree(4092), taille_bourree(4093)), (4096, 8192));
        // Un clair authentique mais mal formé : longueur trop grande, zéros entamés, palier trop haut
        // ou tronqué.
        let bon = bourrer(b"abc");
        let mut v = bon.to_vec();
        v[..4].copy_from_slice(&4093u32.to_le_bytes());
        assert!(debourrer(&v).is_none(), "longueur au-delà du tampon");
        v[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(debourrer(&v).is_none());
        let mut v = bon.to_vec();
        *v.last_mut().unwrap() = 1;
        assert!(debourrer(&v).is_none(), "bourrage non nul");
        let mut v = bon.to_vec();
        v.resize(8192, 0);
        assert!(debourrer(&v).is_none(), "palier plus haut que nécessaire");
        assert!(debourrer(&bon[..2048]).is_none() && debourrer(&bon[..3]).is_none() && debourrer(&[]).is_none());
    }

    /// Grandir recopie le tampon : l'ancien, qui porte déjà des secrets, est effacé avant d'être rendu.
    #[test]
    fn un_ecrivain_qui_grandit_efface_son_ancien_tampon() {
        const SECRET: [u8; 8] = *b"\xC7secret\xC7";
        // Témoin : l'espion voit bien ce qu'un `Vec` ordinaire laisse derrière lui.
        let (_, temoin) = crate::fuzz::blocs_rendus_avec(SECRET, || {
            let mut v = SECRET.to_vec();
            v.extend_from_slice(&[0; 1000]);
            zeroize::Zeroize::zeroize(&mut v);
        });
        assert_eq!(temoin, 1);
        let (v, laisses) = crate::fuzz::blocs_rendus_avec(SECRET, || {
            let mut e = Ecrivain::new();
            e.octets(&SECRET);
            for _ in 0..500 {
                e.u8(1).u32(2).u64(3).lp32(&[4; 40]);
            }
            e.fin()
        });
        assert_eq!(laisses, 0, "ancien tampon rendu avec ses secrets");
        assert_eq!((&v[..8], v.len()), (&SECRET[..], 8 + 500 * (1 + 4 + 8 + 4 + 40)));
    }

    #[test]
    fn p5_le_codec_fait_l_aller_retour_et_refuse_les_debordements() {
        let mut e = Ecrivain::new();
        e.u8(7).u32(0xdead_beef).u64(42).lp32(b"abc").octets(&[1, 2]);
        let v = e.fin();
        let mut l = Lecteur::new(&v);
        assert_eq!(l.u8(), Some(7));
        assert_eq!(l.u32(), Some(0xdead_beef));
        assert_eq!(l.u64(), Some(42));
        assert_eq!(l.lp32(3), Some(&b"abc"[..]));
        assert_eq!(l.tableau::<2>(), Some([1, 2]));
        assert!(l.fini());
        assert_eq!(l.u8(), None, "plus rien à lire");
        let mut l = Lecteur::new(&v[13..]);
        assert_eq!(l.lp32(2), None, "longueur annoncée au-delà du maximum");
        let mut l = Lecteur::new(&[0, 0, 0, 9, 1]);
        assert_eq!(l.lp32(100), None, "longueur annoncée au-delà des octets présents");
    }
}
