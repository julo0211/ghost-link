//! Secrets de taille fixe.
//!
//! Les octets d'un `Secret<N>` ont une seule place, une case de mémoire verrouillée (à défaut, la mémoire
//! ordinaire : voir `memoire`), et y restent jusqu'à leur effacement à la destruction. Déplacer un
//! `Secret` ne déplace que son adresse ; en Rust, un déplacement est une copie qui n'efface pas la
//! source : un tableau de clé sur la pile laisserait des copies derrière lui.
//!
//! Pas de `Clone` ici : une copie est toujours voulue et passe par `depuis` (secrets d'appairage gardés,
//! racine du ratchet le temps d'un pas…). Chacune a sa propre place, effacée elle aussi. `Debug`
//! n'affiche jamais le contenu.

#![forbid(unsafe_code)]

use super::memoire::Octets;
use subtle::ConstantTimeEq;

pub(crate) struct Secret<const N: usize>(Octets<N>);

impl<const N: usize> Secret<N> {
    /// Secret nul, à remplir en place (`octets_mut`).
    pub(crate) fn zero() -> Self {
        Self(Octets::neufs())
    }

    /// Secret tiré du hasard du système.
    pub(crate) fn aleatoire() -> Self {
        let mut s = Self::zero();
        super::alea::remplir(s.octets_mut());
        s
    }

    /// Copie `octets` dans un nouveau secret ; `None` si la longueur n'est pas exactement N.
    pub(crate) fn depuis(octets: &[u8]) -> Option<Self> {
        if octets.len() != N {
            return None;
        }
        let mut s = Self::zero();
        s.octets_mut().copy_from_slice(octets);
        Some(s)
    }

    pub(crate) fn octets(&self) -> &[u8; N] {
        self.0.lire()
    }

    pub(crate) fn octets_mut(&mut self) -> &mut [u8; N] {
        self.0.ecrire()
    }

    /// Égalité en temps constant.
    pub(crate) fn egal(&self, autre: &Self) -> bool {
        self.octets().ct_eq(autre.octets()).into()
    }
}

impl<const N: usize> std::fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret<{N}>(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::Secret;

    #[test]
    fn p4_un_secret_refuse_une_mauvaise_longueur() {
        assert!(Secret::<32>::depuis(&[1u8; 31]).is_none());
        assert!(Secret::<32>::depuis(&[1u8; 33]).is_none());
        assert_eq!(Secret::<32>::depuis(&[7u8; 32]).unwrap().octets(), &[7u8; 32]);
    }

    #[test]
    fn p4_l_egalite_des_secrets_compare_tout_le_contenu() {
        let a = Secret::<32>::depuis(&[9u8; 32]).unwrap();
        let mut b = Secret::<32>::depuis(&[9u8; 32]).unwrap();
        assert!(a.egal(&b));
        b.octets_mut()[31] ^= 1;
        assert!(!a.egal(&b));
        assert!(!Secret::<32>::aleatoire().egal(&Secret::<32>::aleatoire()));
    }

    #[test]
    fn deplacer_un_secret_ne_recopie_pas_ses_octets() {
        let s = Secret::<32>::aleatoire();
        let place = s.octets().as_ptr();
        let ailleurs = Box::new(s);
        assert_eq!(ailleurs.octets().as_ptr(), place);
    }

    #[test]
    fn p4_debug_n_affiche_jamais_le_contenu() {
        let s = Secret::<4>::depuis(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
        let texte = format!("{s:?}");
        assert_eq!(texte, "Secret<4>(…)");
    }
}
