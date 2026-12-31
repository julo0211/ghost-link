//! Formats du masque, octet par octet. Pur : ni disque, ni réseau, ni horloge.
//!
//! Une trame 13 porte un clair bourré, masqué par XOR avec des octets du masque jamais employés, et
//! un sceau Poly1305 sous une clé de 32 octets prise juste avant, elle aussi à usage unique
//! (Wegman-Carter). Le sceau couvre tout ce qui situe le message : type, sens, position, longueur,
//! identité du masque. Il se vérifie AVANT tout déchiffrement. Les trames 14 (défi) et 15 (statut) ne
//! portent pas de masque : elles ne font jamais reculer une position et n'ouvrent aucun droit.

#![forbid(unsafe_code)]

use crate::crypto::codec::Lecteur;
use crate::crypto::kdf;
use crate::tunnel::cadence::Trame;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Premier octet des trois trames. `net.rs` occupe 1 à 9, `tunnel::cadence::KIND_CELLULE` vaut 12.
pub(crate) const KIND_MASQUE: u8 = 13;
pub(crate) const KIND_MASQUE_DEFI: u8 = 14;
pub(crate) const KIND_MASQUE_STATUT: u8 = 15;

/// Tête de l'entrée du sceau, et entropie DPAPI des fichiers d'état.
pub(crate) const ETIQUETTE: &[u8; 20] = b"ghost-link/masque/v1";

/// Octets de masque pris pour la clé du sceau, juste avant ceux du chiffrement.
pub(crate) const CLE: usize = 32;
pub(crate) const SCEAU: usize = 16;
pub(crate) const ENTETE_TRAME: usize = 1 + 8 + 4;
pub(crate) const SURCOUT_TRAME: usize = ENTETE_TRAME + SCEAU;

/// Bourrage d'un texte : tous les messages courts ont la même longueur.
pub(crate) const PALIER: usize = 256;
/// Clair d'une annonce. Jamais un multiple de `PALIER` : la longueur dit s'il s'agit d'un texte.
pub(crate) const L_ETAT: usize = 64;
/// Sous-type, numéro, horodatage, longueur.
pub(crate) const ENTETE_TEXTE: usize = 1 + 8 + 8 + 4;
/// Plus grand clair bourré d'un texte : `longueur_texte(net::CHAT_MAX)` (vérifié par un test).
pub(crate) const L_TEXTE_MAX: usize = 262_400;
/// Octets de masque pris par une annonce, et par le plus petit texte.
pub(crate) const ANNONCE: u64 = (CLE + L_ETAT) as u64;
pub(crate) const TEXTE_MIN: u64 = (CLE + PALIER) as u64;

pub(crate) const DEFI: usize = 16;
pub(crate) const L_DEFI: usize = 1 + DEFI + 8 + 8 + 16;
pub(crate) const L_STATUT: usize = 1 + 1 + DEFI;

/// Raisons d'une trame 15 : pourquoi l'ami ne répond pas à un défi, ou refuse un message.
pub(crate) const R_SANS_MASQUE: u8 = 1;
pub(crate) const R_AUTRE_MASQUE: u8 = 2;
pub(crate) const R_INUTILISABLE: u8 = 3;
pub(crate) const R_ANNONCES_EPUISEES: u8 = 4;
pub(crate) const R_INCOMPLET: u8 = 5;
/// Message hors masque refusé : ne répond à aucun défi, son champ est nul.
pub(crate) const R_CHAT_REFUSE: u8 = 6;
pub(crate) const R_ETAT_NON_ECRIT: u8 = 7;
pub(crate) const R_TEXTE_REFUSE: u8 = 8;
pub(crate) const R_RESTAURE: u8 = 9;

/// Tailles permises d'une moitié : 512 Kio, 4 Mio, 32 Mio.
pub(crate) const MOITIES: [u64; 3] = [512 * 1024, 4 * 1024 * 1024, 32 * 1024 * 1024];
/// Bloc de stockage, octets de clair.
pub(crate) const BLOC: u64 = 64 * 1024;

const ZONE_ETAT_MIN: u64 = 32 * 1024;

/// Fin d'une moitié de `t` octets réservée aux annonces, consommée à rebours : un seizième, 32 Kio au
/// moins. Les textes ne l'entament jamais : il reste de quoi se parler même masque épuisé.
pub(crate) const fn zone_etat(t: u64) -> u64 {
    let seizieme = t / 16;
    if seizieme > ZONE_ETAT_MIN {
        seizieme
    } else {
        ZONE_ETAT_MIN
    }
}

/// Pourquoi une trame est refusée, ou pourquoi rien ne part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refus {
    /// Longueur, type ou champ interdits.
    Format,
    /// Plage hors de la moitié de réception, ou masque incomplet.
    HorsZone,
    /// Position déjà consommée, ou aucune annonce de l'ami encore appliquée.
    SousLaMarque,
    /// Bloc effacé ou altéré, moitié absente.
    MasqueIllisible,
    /// Sceau faux : compte pour la coupure du lien.
    Sceau,
    /// Clair mal formé ou bornes d'annonce fausses, sous un sceau vrai.
    ClairMalForme,
    /// Texte de numéro déjà dépassé.
    Desordre,
    /// Annonce pour un autre défi que le mien. Le gestionnaire l'ignore sans la construire.
    #[allow(dead_code)]
    DefiPerime,
    /// Moitié brûlée : rien ne part plus.
    Brule,
    /// Il reste de la place, mais pas assez pour ce texte.
    TropLong,
    /// Plus assez de masque pour un texte, même court.
    Epuise,
    /// Plus aucune annonce possible.
    ZoneEtatEpuisee,
}

/// Trame 13 au format vérifié. `chiffre` et `sceau` viennent de l'ami : rien n'y est encore vrai.
#[derive(Debug)]
pub(crate) struct TrameMasque<'a> {
    pub(crate) position: u64,
    pub(crate) chiffre: &'a [u8],
    pub(crate) sceau: [u8; SCEAU],
}

/// Ce qu'un ami annonce sous le sceau, une fois par session : il prouve qu'il a le masque et dit où
/// il en est. `defi` est celui auquel il répond.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Annonce {
    pub(crate) defi: [u8; DEFI],
    pub(crate) marque: u64,
    pub(crate) num_recu: u64,
    pub(crate) num_envoi: u64,
    pub(crate) reserve_texte: u64,
    pub(crate) plancher_etat: u64,
}

#[cfg_attr(test, derive(Debug))]
pub(crate) enum Clair {
    Texte { numero: u64, horodatage_ms: u64, texte: Zeroizing<String> },
    Annonce(Annonce),
}

/// Trame 14. L'indice n'est que calculatoire (il dit « nous avons le même masque ») : un défi ne
/// change jamais l'état du masque.
#[derive(Debug)]
pub(crate) struct Defi {
    pub(crate) valeur: [u8; DEFI],
    pub(crate) plancher: u64,
    pub(crate) marque: u64,
    pub(crate) indice: [u8; 16],
}

impl Defi {
    pub(crate) fn indice_juste(&self, id: &[u8; 16]) -> bool {
        indice(id, &self.valeur, self.plancher, self.marque).ct_eq(&self.indice).into()
    }
}

/// Longueur du clair bourré d'un texte de `n` octets : un multiple de `PALIER`.
pub(crate) fn longueur_texte(n: usize) -> usize {
    (ENTETE_TEXTE + n).next_multiple_of(PALIER)
}

pub(crate) fn clair_texte(numero: u64, horodatage_ms: u64, texte: &str) -> Zeroizing<Vec<u8>> {
    let l = longueur_texte(texte.len());
    let mut p = Zeroizing::new(Vec::with_capacity(l));
    p.push(0);
    p.extend_from_slice(&numero.to_be_bytes());
    p.extend_from_slice(&horodatage_ms.to_be_bytes());
    p.extend_from_slice(&u32::try_from(texte.len()).expect("texte de moins de 4 Gio").to_be_bytes());
    p.extend_from_slice(texte.as_bytes());
    p.resize(l, 0);
    p
}

pub(crate) fn clair_annonce(a: &Annonce) -> Zeroizing<Vec<u8>> {
    let mut p = Zeroizing::new(Vec::with_capacity(L_ETAT));
    p.push(1);
    p.extend_from_slice(&a.defi);
    for v in [a.marque, a.num_recu, a.num_envoi, a.reserve_texte, a.plancher_etat] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p.resize(L_ETAT, 0);
    p
}

/// Lecture STRICTE d'un clair dont le sceau est vrai. Une seule erreur pour tous les écarts.
pub(crate) fn lire_clair(p: &[u8]) -> Result<Clair, Refus> {
    let lire = || -> Option<Clair> {
        let mut l = Lecteur::new(p);
        let sous_type = l.u8()?;
        let clair = if p.len() == L_ETAT {
            if sous_type != 1 {
                return None;
            }
            let defi = l.tableau()?;
            let (marque, num_recu, num_envoi) = (l.u64()?, l.u64()?, l.u64()?);
            Clair::Annonce(Annonce { defi, marque, num_recu, num_envoi, reserve_texte: l.u64()?, plancher_etat: l.u64()? })
        } else {
            if sous_type != 0 {
                return None;
            }
            let (numero, horodatage_ms) = (l.u64()?, l.u64()?);
            let n = l.u32()? as usize;
            let texte = Zeroizing::new(std::str::from_utf8(l.octets(n)?).ok()?.to_owned());
            Clair::Texte { numero, horodatage_ms, texte }
        };
        let bourrage = l.octets(l.reste())?;
        bourrage.iter().all(|&o| o == 0).then_some(clair)
    };
    lire().ok_or(Refus::ClairMalForme)
}

/// Poly1305 à usage unique, sans bourrage implicite (RFC 8439 §2.5). `cle` : 32 octets.
fn poly1305(cle: &[u8], entree: &[u8]) -> [u8; SCEAU] {
    use poly1305::{universal_hash::KeyInit, Poly1305};
    Poly1305::new_from_slice(cle).expect("clé de 32 octets").compute_unpadded(entree).into()
}

/// Le sceau couvre tout ce qui situe le message : deux trames de même position, de sens ou de masques
/// différents n'ont jamais la même entrée.
fn sceller(cle: &[u8], sens: u8, position: u64, id: &[u8; 16], chiffre: &[u8]) -> [u8; SCEAU] {
    let l = u32::try_from(chiffre.len()).expect("trame de moins de 4 Gio").to_be_bytes();
    // `concat` alloue d'un coup à la taille finale : aucune copie de l'identifiant ne reste derrière.
    let entree = Zeroizing::new([&ETIQUETTE[..], &[KIND_MASQUE, sens], &position.to_be_bytes(), &l, id, chiffre].concat());
    poly1305(cle, &entree)
}

/// Trame 13 complète. `morceau` = masque[position .. position + 32 + clair.len()] : la clé du sceau,
/// puis le flux. L'appelant garantit que ces octets n'ont JAMAIS servi.
pub(crate) fn chiffrer(morceau: &[u8], sens: u8, position: u64, id: &[u8; 16], clair: &[u8]) -> Trame {
    assert_eq!(morceau.len(), CLE + clair.len(), "un octet de masque par octet de clair, plus la clé du sceau");
    let (cle, flux) = morceau.split_at(CLE);
    let mut t = Zeroizing::new(Vec::with_capacity(SURCOUT_TRAME + clair.len()));
    t.push(KIND_MASQUE);
    t.extend_from_slice(&position.to_be_bytes());
    t.extend_from_slice(&u32::try_from(clair.len()).expect("clair de moins de 4 Gio").to_be_bytes());
    t.extend(clair.iter().zip(flux).map(|(c, f)| c ^ f));
    let sceau = sceller(cle, sens, position, id, &t[ENTETE_TRAME..]);
    t.extend_from_slice(&sceau);
    t
}

/// Format d'une trame 13 : type, longueurs. Aucune allocation, rien n'est lu du masque.
pub(crate) fn lire_trame(t: &[u8]) -> Result<TrameMasque<'_>, Refus> {
    let lire = || -> Option<TrameMasque<'_>> {
        let mut l = Lecteur::new(t);
        if l.u8()? != KIND_MASQUE {
            return None;
        }
        let position = l.u64()?;
        let n = l.u32()? as usize;
        let texte = n % PALIER == 0 && (PALIER..=L_TEXTE_MAX).contains(&n);
        if n != L_ETAT && !texte {
            return None;
        }
        let (chiffre, sceau) = (l.octets(n)?, l.tableau()?);
        l.fini().then_some(TrameMasque { position, chiffre, sceau })
    };
    lire().ok_or(Refus::Format)
}

/// Vérifie le sceau, en temps constant, puis rend le clair bourré. Sceau faux : rien n'est déchiffré.
pub(crate) fn dechiffrer(morceau: &[u8], sens: u8, id: &[u8; 16], t: &TrameMasque<'_>) -> Result<Zeroizing<Vec<u8>>, Refus> {
    if morceau.len() != CLE + t.chiffre.len() {
        return Err(Refus::MasqueIllisible);
    }
    let (cle, flux) = morceau.split_at(CLE);
    let attendu = sceller(cle, sens, t.position, id, t.chiffre);
    if !bool::from(attendu.ct_eq(&t.sceau)) {
        return Err(Refus::Sceau);
    }
    let mut clair = Zeroizing::new(Vec::with_capacity(t.chiffre.len()));
    clair.extend(t.chiffre.iter().zip(flux).map(|(c, f)| c ^ f));
    Ok(clair)
}

/// Il couvre les trois champs du défi, sous l'identifiant du masque (jamais transmis) : deux sessions
/// ne se relient pas entre elles pour qui ne l'a pas.
fn indice(id: &[u8; 16], defi: &[u8; DEFI], plancher: u64, marque: u64) -> [u8; 16] {
    let m = kdf::mac("masque/v1/indice", id, &[defi, &plancher.to_be_bytes(), &marque.to_be_bytes()]);
    *m.first_chunk().expect("32 octets")
}

pub(crate) fn trame_defi(defi: &[u8; DEFI], plancher: u64, marque: u64, id: &[u8; 16]) -> [u8; L_DEFI] {
    let mut t = [0u8; L_DEFI];
    t[0] = KIND_MASQUE_DEFI;
    t[1..17].copy_from_slice(defi);
    t[17..25].copy_from_slice(&plancher.to_be_bytes());
    t[25..33].copy_from_slice(&marque.to_be_bytes());
    t[33..].copy_from_slice(&indice(id, defi, plancher, marque));
    t
}

pub(crate) fn lire_defi(t: &[u8]) -> Result<Defi, Refus> {
    let lire = || -> Option<Defi> {
        let mut l = Lecteur::new(t);
        if l.u8()? != KIND_MASQUE_DEFI {
            return None;
        }
        let d = Defi { valeur: l.tableau()?, plancher: l.u64()?, marque: l.u64()?, indice: l.tableau()? };
        l.fini().then_some(d)
    };
    lire().ok_or(Refus::Format)
}

pub(crate) fn trame_statut(raison: u8, champ: &[u8; DEFI]) -> [u8; L_STATUT] {
    let mut t = [0u8; L_STATUT];
    t[0] = KIND_MASQUE_STATUT;
    t[1] = raison;
    t[2..].copy_from_slice(champ);
    t
}

/// `(raison, champ)`. Une raison inconnue est refusée.
pub(crate) fn lire_statut(t: &[u8]) -> Result<(u8, [u8; DEFI]), Refus> {
    let lire = || -> Option<(u8, [u8; DEFI])> {
        let mut l = Lecteur::new(t);
        if l.u8()? != KIND_MASQUE_STATUT {
            return None;
        }
        let (raison, champ) = (l.u8()?, l.tableau::<DEFI>()?);
        let juste = (R_SANS_MASQUE..=R_RESTAURE).contains(&raison) && (raison != R_CHAT_REFUSE || champ == [0; DEFI]);
        (juste && l.fini()).then_some((raison, champ))
    };
    lire().ok_or(Refus::Format)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{alea, kdf};
    use sha2_011::{Digest, Sha256};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Le même masque que la référence Python, hors dépôt : SHAKE-256(« masque de test »), 4 096 octets.
    fn masque_de_test() -> Vec<u8> {
        use shake::digest::{ExtendableOutput, Update, XofReader};
        let mut h = shake::Shake256::default();
        h.update(b"masque de test");
        let mut m = vec![0u8; 4096];
        h.finalize_xof().read(&mut m);
        m
    }

    const ID: [u8; 16] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f];
    const DEFI_A: [u8; 16] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf];

    fn annonce_de_test() -> Annonce {
        Annonce { defi: DEFI_A, marque: 576, num_recu: 3, num_envoi: 9, reserve_texte: 1152, plancher_etat: 864 }
    }

    /// Morceau de masque pour un clair de `l` octets, à `position`.
    fn morceau(position: usize, l: usize) -> Vec<u8> {
        let m = masque_de_test();
        (0..CLE + l).map(|i| m[(position + i) % m.len()] ^ (i / m.len()) as u8).collect()
    }

    /// RFC 8439 §2.5.2, par l'appel exact de `sceller` : sans bourrage implicite.
    #[test]
    fn p9_poly1305_conforme_au_vecteur_rfc8439() {
        let cle = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        assert_eq!(poly1305(&cle, b"Cryptographic Forum Research Group").to_vec(), hex("a8061dc1305136c6c22b8baf0c0127a9"));
    }

    /// Trames complètes calculées par une implémentation INDÉPENDANTE (Python pur, hors dépôt, écrite
    /// depuis la spécification) : décalages, boutisme, entrée du sceau, indice.
    #[test]
    fn p9_trames_conformes_a_la_reference_python() {
        let m = masque_de_test();
        assert_eq!(m[256..272].to_vec(), hex("a639c2d75562543acb861ed9269d40d8"), "même masque que la référence");
        let clair = clair_texte(7, 1_700_000_000_123, "Salut, ça va ? 👋");
        let t = chiffrer(&m[256..256 + CLE + clair.len()], 1, 256, &ID, &clair);
        assert_eq!(t.len(), 285);
        assert_eq!(t[..29].to_vec(), hex("0d000000000000010000000100b7c70162763da86a26d76bcc63c4befb"));
        assert_eq!(t[t.len() - 16..].to_vec(), hex("7484acaa169d7a3e6663a5badc17da7d"));
        assert_eq!(Sha256::digest(&t[..]).to_vec(), hex("0a1d190a3ef959738b6555c9ea130d66ef8b4c34b4b5b4368678f80306212156"));

        let clair = clair_annonce(&annonce_de_test());
        let t = chiffrer(&m[960..960 + CLE + clair.len()], 0, 960, &ID, &clair);
        assert_eq!(
            t.to_vec(),
            hex("0d00000000000003c000000040cd3ce06343c21c6ba9b77bde9958d4c1879acd15e4270f806ad5595c185b211ae00d85de06b359bdd7abb70cf89250ca111cde4306d4a10cf6bdd6cea5b414cbf6cf927c67323144932eb50e8a7d97f0")
        );
        assert_eq!(
            trame_defi(&DEFI_A, 491_616, 1_152, &ID).to_vec(),
            hex("0ea0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000780600000000000000480bbce778349dd89ce09a4b121ca41fdf7")
        );
    }

    #[test]
    fn p9_trame_texte_aller_retour() {
        for texte in ["", "a", "Salut, ça va ? 👋", &"é".repeat(5_000), &"x".repeat(crate::net::CHAT_MAX)] {
            let clair = clair_texte(42, 1_234_567_890_123, texte);
            let m = morceau(96, clair.len());
            let t = chiffrer(&m, 0, 96, &ID, &clair);
            assert_eq!(t.len(), SURCOUT_TRAME + clair.len());
            assert_eq!(t[0], KIND_MASQUE);
            let lue = lire_trame(&t).unwrap();
            assert_eq!((lue.position, lue.chiffre.len()), (96, clair.len()));
            assert_ne!(lue.chiffre, &clair[..], "le clair ne part jamais tel quel");
            let p = dechiffrer(&m, 0, &ID, &lue).unwrap();
            assert_eq!(*p, *clair);
            let Clair::Texte { numero, horodatage_ms, texte: rendu } = lire_clair(&p).unwrap() else { panic!("un texte") };
            assert_eq!((numero, horodatage_ms, rendu.as_str()), (42, 1_234_567_890_123, texte));
        }
    }

    #[test]
    fn p9_trame_annonce_aller_retour() {
        let a = annonce_de_test();
        let clair = clair_annonce(&a);
        assert_eq!(clair.len(), L_ETAT);
        let m = morceau(960, L_ETAT);
        let t = chiffrer(&m, 1, 960, &ID, &clair);
        let lue = lire_trame(&t).unwrap();
        let Clair::Annonce(rendue) = lire_clair(&dechiffrer(&m, 1, &ID, &lue).unwrap()).unwrap() else { panic!("une annonce") };
        assert_eq!(rendue, a);
    }

    /// Seules longueurs admises : 64 (annonce), et les multiples de 256 jusqu'à `L_TEXTE_MAX` (texte),
    /// la trame faisant exactement 29 octets de plus.
    #[test]
    fn p9_longueurs_hors_paliers_refusees() {
        let trame = |annonce: u32, corps: usize| {
            let mut t = vec![KIND_MASQUE];
            t.extend_from_slice(&0u64.to_be_bytes());
            t.extend_from_slice(&annonce.to_be_bytes());
            t.resize(SURCOUT_TRAME + corps, 0);
            t
        };
        for l in [64usize, 256, 512, L_TEXTE_MAX] {
            assert!(lire_trame(&trame(l as u32, l)).is_ok(), "L = {l}");
            assert_eq!(lire_trame(&trame(l as u32, l + 1)).err(), Some(Refus::Format), "L = {l}, un octet de trop");
            assert_eq!(lire_trame(&trame(l as u32, l - 1)).err(), Some(Refus::Format), "L = {l}, un octet de moins");
        }
        for l in [0usize, 1, 63, 65, 128, 255, 257, 320, L_TEXTE_MAX + 1, L_TEXTE_MAX + 256] {
            assert_eq!(lire_trame(&trame(l as u32, l)).err(), Some(Refus::Format), "L = {l}");
        }
        assert_eq!(lire_trame(&trame(u32::MAX, 256)).err(), Some(Refus::Format), "longueur annoncée démesurée");
        assert_eq!(lire_trame(&[]).err(), Some(Refus::Format));
        assert_eq!(lire_trame(&[KIND_MASQUE; SURCOUT_TRAME - 1]).err(), Some(Refus::Format));
        let mut autre = trame(64, 64);
        autre[0] = KIND_MASQUE_DEFI;
        assert_eq!(lire_trame(&autre).err(), Some(Refus::Format), "un autre type n'est pas une trame 13");
    }

    /// Chaque BIT de la trame est couvert : changer l'un d'eux fait refuser la trame, au format ou au sceau.
    #[test]
    fn p9_le_sceau_couvre_chaque_octet() {
        let clair = clair_texte(1, 2, "bonjour");
        let m = morceau(256, clair.len());
        let t = chiffrer(&m, 0, 256, &ID, &clair);
        for i in 0..t.len() {
            for bit in 0..8 {
                let mut x = t.to_vec();
                x[i] ^= 1 << bit;
                let refus = lire_trame(&x).and_then(|lue| dechiffrer(&m, 0, &ID, &lue).map(|_| ())).err();
                let attendu = if (1..9).contains(&i) || i >= ENTETE_TRAME { Refus::Sceau } else { Refus::Format };
                assert_eq!(refus, Some(attendu), "octet {i}, bit {bit}");
            }
        }
    }

    /// Le sens, l'identité du masque et l'étiquette entrent dans le sceau : la même trame ne vaut ni
    /// dans l'autre sens, ni sous un autre masque.
    #[test]
    fn p9_le_sceau_lie_sens_identifiant_et_etiquette() {
        let clair = clair_texte(1, 2, "bonjour");
        let m = morceau(256, clair.len());
        let t = chiffrer(&m, 0, 256, &ID, &clair);
        let lue = lire_trame(&t).unwrap();
        assert!(dechiffrer(&m, 0, &ID, &lue).is_ok());
        assert_eq!(dechiffrer(&m, 1, &ID, &lue).err(), Some(Refus::Sceau), "autre sens");
        for i in 0..16 {
            let mut id = ID;
            id[i] ^= 1;
            assert_eq!(dechiffrer(&m, 0, &id, &lue).err(), Some(Refus::Sceau), "autre masque, octet {i}");
        }
        // Sans l'étiquette de tête, le sceau est un autre : l'entrée est bien celle de la spécification.
        let mut entree = vec![KIND_MASQUE, 0];
        entree.extend_from_slice(&256u64.to_be_bytes());
        entree.extend_from_slice(&(clair.len() as u32).to_be_bytes());
        entree.extend_from_slice(&ID);
        entree.extend_from_slice(lue.chiffre);
        assert_ne!(poly1305(&m[..CLE], &entree), lue.sceau);
        assert_eq!(poly1305(&m[..CLE], &[ETIQUETTE.as_slice(), &entree].concat()), lue.sceau);
        assert_eq!(ETIQUETTE.len() + entree.len(), 50 + clair.len());
    }

    /// Un morceau de masque de mauvaise longueur ne fait pas paniquer la réception : refus.
    #[test]
    fn p9_dechiffrer_refuse_un_morceau_de_mauvaise_longueur() {
        let clair = clair_texte(1, 2, "bonjour");
        let m = morceau(256, clair.len());
        let t = chiffrer(&m, 0, 256, &ID, &clair);
        let lue = lire_trame(&t).unwrap();
        for court in [0, 1, CLE - 1, CLE, m.len() - 1] {
            assert_eq!(dechiffrer(&m[..court], 0, &ID, &lue).err(), Some(Refus::MasqueIllisible), "{court} octets");
        }
        let long = [&m[..], &[0]].concat();
        assert_eq!(dechiffrer(&long, 0, &ID, &lue).err(), Some(Refus::MasqueIllisible));
    }

    /// À l'émission, une longueur fausse est une faute du programme : on s'arrête avant d'émettre un clair
    /// à moitié masqué.
    #[test]
    #[should_panic(expected = "un octet de masque par octet de clair")]
    fn p9_chiffrer_exige_un_octet_de_masque_par_octet_de_clair() {
        let clair = clair_texte(1, 2, "bonjour");
        chiffrer(&morceau(0, clair.len())[1..], 0, 0, &ID, &clair);
    }

    /// Une seule erreur pour tous les clairs mal formés : celui qui les fabrique n'apprend rien.
    #[test]
    fn p9_clair_mal_forme_refuse() {
        let texte = clair_texte(1, 2, "bonjour");
        let annonce = clair_annonce(&annonce_de_test());
        let change = |p: &[u8], i: usize, v: u8| {
            let mut x = p.to_vec();
            x[i] = v;
            x
        };
        let mauvais: Vec<(&str, Vec<u8>)> = vec![
            ("sous-type d'annonce dans un texte", change(&texte, 0, 1)),
            ("sous-type de texte dans une annonce", change(&annonce, 0, 0)),
            ("sous-type inconnu, texte", change(&texte, 0, 2)),
            ("sous-type inconnu, annonce", change(&annonce, 0, 2)),
            ("longueur au-delà du clair", change(&texte, 20, 236)),
            ("longueur démesurée", change(&texte, 17, 0xff)),
            ("bourrage non nul, premier octet", change(&texte, 28, 1)),
            ("bourrage non nul, dernier octet", change(&texte, 255, 1)),
            ("bourrage non nul, annonce", change(&annonce, 57, 1)),
            ("bourrage non nul, annonce, dernier octet", change(&annonce, 63, 1)),
            ("UTF-8 invalide", change(&texte, 21, 0xff)),
            ("UTF-8 tronqué : la longueur coupe un caractère", {
                let mut x = clair_texte(1, 2, "é").to_vec();
                x[20] = 1;
                x[22] = 0;
                x
            }),
            ("vide", vec![]),
            ("trop court pour un texte", vec![0; 20]),
            ("63 octets", annonce[..63].to_vec()),
        ];
        for (quoi, p) in mauvais {
            assert_eq!(lire_clair(&p).err(), Some(Refus::ClairMalForme), "{quoi}");
        }
        // Le clair le plus plein qui tient dans un palier reste valide.
        let plein = clair_texte(1, 2, &"x".repeat(235));
        assert_eq!(plein.len(), 256);
        assert!(lire_clair(&plein).is_ok());
    }

    /// 256 octets au moins, par paliers de 256 : la longueur d'un message court ne se voit pas.
    #[test]
    fn p9_bourrage_par_paliers_de_256() {
        for (n, l) in [(0, 256), (1, 256), (235, 256), (236, 512), (491, 512), (492, 768), (262_144, 262_400)] {
            assert_eq!(longueur_texte(n), l, "n = {n}");
            assert_eq!(clair_texte(1, 2, &"x".repeat(n)).len(), l, "n = {n}");
        }
    }

    /// Un clair ne laisse pas de copie derrière lui : le tampon est alloué à sa taille finale.
    #[test]
    fn p9_les_tampons_sont_alloues_a_leur_taille_finale() {
        let clair = clair_texte(1, 2, "bonjour");
        assert_eq!(clair.capacity(), clair.len());
        let t = chiffrer(&morceau(0, clair.len()), 0, 0, &ID, &clair);
        assert_eq!(t.capacity(), t.len());
        assert_eq!(clair_annonce(&annonce_de_test()).capacity(), L_ETAT);
    }

    /// Le plus long message accepté par l'app tient dans une trame, et la trame dans une file de cellules.
    #[test]
    fn p9_contrat_l_texte_max_chat_max_trame_max() {
        assert_eq!(L_TEXTE_MAX, longueur_texte(crate::net::CHAT_MAX));
        assert_eq!(SURCOUT_TRAME + L_TEXTE_MAX, 262_429);
        assert!(SURCOUT_TRAME + L_TEXTE_MAX <= crate::tunnel::cadence::TRAME_MAX);
        assert_eq!(TEXTE_MIN, (CLE + longueur_texte(0)) as u64);
        assert_eq!(ANNONCE, (CLE + L_ETAT) as u64);
    }

    /// Le bas de la zone texte n'est jamais une position d'annonce (la zone d'état n'est pas un multiple
    /// de 96), et la zone d'état laisse la moitié au moins au texte.
    #[test]
    fn p9_zone_d_etat_des_trois_tailles() {
        assert_eq!(MOITIES.map(zone_etat), [32_768, 262_144, 2_097_152]);
        for t in MOITIES {
            assert!(zone_etat(t) <= t / 2 && zone_etat(t) % ANNONCE != 0 && t % BLOC == 0);
        }
        assert_eq!(MOITIES.map(|t| zone_etat(t) / ANNONCE), [341, 2_730, 21_845]);
    }

    /// L'indice couvre le défi, le plancher et la marque, sous l'identifiant du masque : un seul bit
    /// changé, et il ne correspond plus.
    #[test]
    fn p9_defi_aller_retour_et_indice() {
        let t = trame_defi(&DEFI_A, 491_616, 1_152, &ID);
        assert_eq!((t.len(), t[0]), (L_DEFI, KIND_MASQUE_DEFI));
        let d = lire_defi(&t).unwrap();
        assert_eq!((d.valeur, d.plancher, d.marque), (DEFI_A, 491_616, 1_152));
        assert!(d.indice_juste(&ID));
        let mut autre = ID;
        autre[15] ^= 1;
        assert!(!d.indice_juste(&autre), "l'ami a un autre masque");
        for i in 1..L_DEFI {
            let mut x = t.to_vec();
            x[i] ^= 0x80;
            assert!(!lire_defi(&x).unwrap().indice_juste(&ID), "octet {i}");
        }
        let attendu = kdf::mac("masque/v1/indice", &ID, &[&DEFI_A, &491_616u64.to_be_bytes(), &1_152u64.to_be_bytes()]);
        assert_eq!(d.indice, attendu[..16]);
    }

    #[test]
    fn p9_defi_et_statut_de_longueur_exacte() {
        let t = trame_defi(&DEFI_A, 0, 0, &ID);
        assert_eq!(lire_defi(&t[..48]).err(), Some(Refus::Format));
        assert_eq!(lire_defi(&[&t[..], &[0]].concat()).err(), Some(Refus::Format));
        assert_eq!(lire_defi(&[&[KIND_MASQUE], &t[1..]].concat()).err(), Some(Refus::Format), "autre type");
        assert_eq!(lire_defi(&[]).err(), Some(Refus::Format));
        let s = trame_statut(1, &DEFI_A);
        assert_eq!(s.to_vec(), hex("0f01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
        assert_eq!(lire_statut(&s), Ok((1, DEFI_A)));
        assert_eq!(lire_statut(&s[..17]).err(), Some(Refus::Format));
        assert_eq!(lire_statut(&[&s[..], &[0]].concat()).err(), Some(Refus::Format));
        assert_eq!(lire_statut(&[&[KIND_MASQUE_DEFI], &s[1..]].concat()).err(), Some(Refus::Format), "autre type");
        assert_eq!(lire_statut(&[]).err(), Some(Refus::Format));
    }

    /// Raisons 1 à 9 seulement ; la raison 6 ne répond à aucun défi, son champ est nul.
    #[test]
    fn p9_statut_raisons_et_champ_nul() {
        // Les numéros circulent entre deux versions de l'appli : ils ne changent jamais.
        let noms = [
            R_SANS_MASQUE,
            R_AUTRE_MASQUE,
            R_INUTILISABLE,
            R_ANNONCES_EPUISEES,
            R_INCOMPLET,
            R_CHAT_REFUSE,
            R_ETAT_NON_ECRIT,
            R_TEXTE_REFUSE,
            R_RESTAURE,
        ];
        assert_eq!(noms, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        for raison in 0..=255u8 {
            let mut s = [0u8; L_STATUT];
            s[0] = KIND_MASQUE_STATUT;
            s[1] = raison;
            assert_eq!(lire_statut(&s).is_ok(), (1..=9).contains(&raison), "raison {raison}, champ nul");
            s[17] = 1;
            assert_eq!(lire_statut(&s).is_ok(), (1..=9).contains(&raison) && raison != 6, "raison {raison}, champ non nul");
        }
    }

    /// Octets aléatoires de toute longueur, et trames valides abîmées : jamais de panique.
    #[test]
    fn p9_les_lecteurs_de_trames_ne_paniquent_jamais() {
        let clair = clair_texte(1, 2, "bonjour");
        let m = morceau(0, clair.len());
        let bonne = chiffrer(&m, 0, 0, &ID, &clair);
        for tour in 0..4_000usize {
            let mut b = vec![0u8; tour % 700];
            alea::remplir(&mut b);
            if tour % 3 == 0 && !b.is_empty() {
                b[0] = KIND_MASQUE + (tour % 4) as u8;
            }
            let _ = (lire_clair(&b), lire_defi(&b), lire_statut(&b));
            if let Ok(t) = lire_trame(&b) {
                let _ = dechiffrer(&m, 0, &ID, &t);
            }
            let mut x = bonne.to_vec();
            let i = tour % x.len();
            x[i] = x[i].wrapping_add(1 + (tour % 255) as u8);
            x.truncate(x.len() - tour % 5);
            if let Ok(t) = lire_trame(&x) {
                assert!(dechiffrer(&m, 0, &ID, &t).is_err(), "une trame abîmée n'ouvre jamais");
            }
        }
    }
}
