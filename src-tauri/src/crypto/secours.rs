//! Sauvegarde de secours (couche 7) : trois parts, deux suffisent (Shamir sur GF(2^8)).
//!
//! Ce qui est sauvegardé tient en 64 octets : la graine de l'identité post-quantique (toutes ses clés
//! en dérivent, `IdentitePq::depuis_graine`) et la clé secrète iroh permanente (le code permanent).
//! Restaurer redonne donc le MÊME code et la MÊME empreinte : les amis ne voient aucun changement de
//! clé. Les secrets d'appairage ne sont jamais sauvegardés : un instantané ancien serait de toute
//! façon désynchronisé (ils avancent à chaque session), et ils ne doivent pas suivre deux parts
//! volées. Le reste du coffre (amis, groupes, épingles publiques, contrôle d'accès) suit par le
//! carnet de secours, plus bas.
//!
//! Une part s'écrit en 116 caractères (29 groupes de 4, alphabet du code d'appairage) :
//! version (1 o) ‖ seuil et indice (1 o) ‖ lot (2 o) ‖ 64 o de part ‖ 36 bits de contrôle.
//! Le contrôle détecte une faute de frappe dans UNE part, et dit laquelle.
//!
//! Les parts sont DÉRIVÉES du secret (coefficients et lot) : refaire la sauvegarde redonne les trois
//! mêmes, une ancienne part et une neuve se complètent donc, et `recomposer` revérifie tout. Deux
//! parts de deux identités différentes sont refusées à coup sûr, au lieu de restaurer une identité au
//! hasard quand leurs lots coïncident (une fois sur 65 536). Prix : une part seule ne cache plus le
//! secret que derrière le KDF (512 bits inconnus) ; la clé publique de l'identité fixait déjà sa
//! graine de la même façon.

#![forbid(unsafe_code)]

use super::aead::Boite;
use super::shamir::{self, Part};
use super::{codec, kdf, Secret};
use zeroize::Zeroizing;

pub(crate) const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const VERSION: u8 = 1;
pub(crate) const PARTS: u8 = 3;
pub(crate) const SEUIL: u8 = 2;
const DONNEES: usize = 64;
const ENTETE: usize = 4;
const BITS_CONTROLE: usize = 36;
pub(crate) const SYMBOLES: usize = 116;
const OCTETS: usize = (SYMBOLES * 5).div_ceil(8);

/// Ce que la sauvegarde rend.
pub(crate) struct Materiel {
    pub(crate) graine_identite: Secret<32>,
    pub(crate) cle_iroh: Secret<32>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ErreurSecours {
    /// Une part n'a pas 116 caractères utiles (numéro de la part : 1 ou 2, et le compte).
    Longueur(u8, usize),
    /// Caractère hors alphabet dans la part donnée.
    Caractere(u8, char),
    /// Faute de frappe dans la part donnée.
    Controle(u8),
    /// Part d'une version inconnue.
    Version(u8),
    /// Les deux parts ne viennent pas de la même identité.
    Lots,
    /// Deux fois la même part.
    MemePart,
}

impl std::fmt::Display for ErreurSecours {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Longueur(p, n) => write!(f, "la part {p} doit compter {SYMBOLES} caractères ({n} saisis)"),
            Self::Caractere(p, c) => write!(f, "la part {p} contient « {c} », impossible dans une part"),
            Self::Controle(p) => write!(f, "la part {p} contient une faute de frappe : vérifie chaque groupe de 4"),
            Self::Version(p) => write!(f, "la part {p} vient d'une version de ghost link plus récente"),
            Self::Lots => write!(f, "ces deux parts ne vont pas ensemble : elles viennent de deux identités différentes"),
            Self::MemePart => write!(f, "c'est deux fois la même part : il en faut deux différentes"),
        }
    }
}

fn controle(octets: &[u8]) -> u64 {
    let e = kdf::empreinte(&[b"secours/v1/controle", octets]);
    u64::from_be_bytes(e[..8].try_into().expect("8 octets")) >> (64 - BITS_CONTROLE)
}

fn lire5(b: &[u8], pos: usize) -> u8 {
    let (o, d) = (pos / 8, pos % 8);
    let deux = (u16::from(b[o]) << 8) | u16::from(b.get(o + 1).copied().unwrap_or(0));
    ((deux >> (11 - d)) & 0x1f) as u8
}

fn ecrire5(b: &mut [u8], pos: usize, v: u8) {
    let (o, d) = (pos / 8, pos % 8);
    let deux = u16::from(v & 0x1f) << (11 - d);
    b[o] |= (deux >> 8) as u8;
    if o + 1 < b.len() {
        b[o + 1] |= deux as u8;
    }
}

fn encoder_part(lot: [u8; 2], p: &Part) -> String {
    encoder(lot, (SEUIL << 4) | p.indice, &p.octets)
}

/// Encode une part dont l'octet « seuil, indice » est donné tel quel : les tests forgent ainsi des
/// parts bien formées (contrôle juste) mais hors du schéma 2 parmi 3.
fn encoder(lot: [u8; 2], seuil_indice: u8, octets: &[u8]) -> String {
    let mut bits = Zeroizing::new([0u8; OCTETS]);
    bits[0] = VERSION;
    bits[1] = seuil_indice;
    bits[2..4].copy_from_slice(&lot);
    bits[ENTETE..ENTETE + DONNEES].copy_from_slice(octets);
    let c = controle(&bits[..ENTETE + DONNEES]);
    for i in 0..BITS_CONTROLE {
        let bit = ((c >> (BITS_CONTROLE - 1 - i)) & 1) as u8;
        let pos = (ENTETE + DONNEES) * 8 + i;
        bits[pos / 8] |= bit << (7 - pos % 8);
    }
    let mut s = String::with_capacity(SYMBOLES + SYMBOLES / 4);
    for i in 0..SYMBOLES {
        if i > 0 && i % 4 == 0 {
            s.push('-');
        }
        s.push(char::from(ALPHABET[usize::from(lire5(&bits[..], i * 5))]));
    }
    s
}

/// Une part relue : (lot, part).
fn decoder_part(texte: &str, numero: u8) -> Result<([u8; 2], Part), ErreurSecours> {
    let mut v = Zeroizing::new(Vec::with_capacity(SYMBOLES));
    let mut utiles = 0usize;
    for c in texte.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        utiles += 1;
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let i = ALPHABET.iter().position(|&a| char::from(a) == c).ok_or(ErreurSecours::Caractere(numero, c))?;
        if v.len() < SYMBOLES {
            v.push(i as u8);
        }
    }
    if utiles != SYMBOLES {
        return Err(ErreurSecours::Longueur(numero, utiles));
    }
    let mut bits = Zeroizing::new([0u8; OCTETS]);
    for (i, &x) in v.iter().enumerate() {
        ecrire5(&mut bits[..], i * 5, x);
    }
    let mut c = 0u64;
    for i in 0..BITS_CONTROLE {
        let pos = (ENTETE + DONNEES) * 8 + i;
        c = (c << 1) | u64::from((bits[pos / 8] >> (7 - pos % 8)) & 1);
    }
    // Les bits de bourrage (au-delà du contrôle) doivent être nuls.
    let bourrage = (ENTETE + DONNEES) * 8 + BITS_CONTROLE..SYMBOLES * 5;
    let bourrage_nul = bourrage.clone().all(|pos| (bits[pos / 8] >> (7 - pos % 8)) & 1 == 0);
    if c != controle(&bits[..ENTETE + DONNEES]) || !bourrage_nul {
        return Err(ErreurSecours::Controle(numero));
    }
    if bits[0] != VERSION {
        return Err(ErreurSecours::Version(numero));
    }
    let (seuil, indice) = (bits[1] >> 4, bits[1] & 0x0f);
    if seuil != SEUIL || indice == 0 || indice > PARTS {
        return Err(ErreurSecours::Controle(numero));
    }
    let lot = [bits[2], bits[3]];
    Ok((lot, Part { indice, octets: Zeroizing::new(bits[ENTETE..ENTETE + DONNEES].to_vec()) }))
}

/// Le lot et les trois parts de ce secret, toujours les mêmes.
fn parts_de(secret: &[u8]) -> ([u8; 2], Vec<Part>) {
    let mut coefficients = Zeroizing::new([0u8; DONNEES * (SEUIL as usize - 1)]);
    kdf::deriver("secours/v1/coefficients", b"", &[secret], &mut coefficients[..]);
    let mut lot = [0u8; 2];
    kdf::deriver("secours/v1/lot", b"", &[secret], &mut lot);
    let mut pris = 0;
    let parts = shamir::partager(secret, SEUIL, PARTS, |c| {
        c.copy_from_slice(&coefficients[pris..pris + c.len()]);
        pris += c.len();
    });
    (lot, parts.expect("2 parmi 3"))
}

/// Trois parts (textes à écrire), dont deux suffisent.
pub(crate) fn decouper(m: &Materiel) -> Vec<String> {
    let mut secret = Zeroizing::new([0u8; DONNEES]);
    secret[..32].copy_from_slice(m.graine_identite.octets());
    secret[32..].copy_from_slice(m.cle_iroh.octets());
    let (lot, parts) = parts_de(&secret[..]);
    parts.iter().map(|p| encoder_part(lot, p)).collect()
}

/// Recompose le matériel à partir de deux parts (dans n'importe quel ordre).
pub(crate) fn recomposer(a: &str, b: &str) -> Result<Materiel, ErreurSecours> {
    let (lot_a, pa) = decoder_part(a, 1)?;
    let (lot_b, pb) = decoder_part(b, 2)?;
    if lot_a != lot_b {
        return Err(ErreurSecours::Lots);
    }
    if pa.indice == pb.indice {
        return Err(ErreurSecours::MemePart);
    }
    let s = shamir::reconstituer(&[&pa, &pb]).expect("deux parts valides et distinctes");
    // Le secret obtenu redonne-t-il bien CES deux parts ?
    let (lot, parts) = parts_de(&s);
    if lot != lot_a || [&pa, &pb].iter().any(|p| !parts.iter().any(|q| q.indice == p.indice && q.octets == p.octets)) {
        return Err(ErreurSecours::Lots);
    }
    Ok(Materiel { graine_identite: Secret::depuis(&s[..32]).expect("32 o"), cle_iroh: Secret::depuis(&s[32..]).expect("32 o") })
}

// ---- Carnet de secours ----
//
// Les parts rendent l'identité ; le carnet de secours rend ce qui vit dans le coffre à côté d'elle :
// amis, groupes, surnoms (carnet de l'UI), contrôle d'accès, épingles PUBLIQUES des amis, option
// « appairés seulement ». Sans lui, un coffre devenu illisible (phrase perdue, puce TPM
// réinitialisée par une mise à jour du BIOS) emporte tout cela, même avec la sauvegarde en main.
// Chiffré sous une clé dérivée de la GRAINE : il se lit avec le coffre ouvert ou deux parts, comme
// l'identité elle-même, jamais avec moins. Ni DPAPI ni puce autour, exprès : il doit survivre à ce
// qui rend le coffre illisible, et se copier vers un autre PC. Aucun secret dedans.

const MAGIE_CARNET: &[u8; 8] = b"GLCARNET";
const VERSION_CARNET: u8 = 1;

/// Au-delà, refus de lire : une taille pilotée par le fichier ne pilote pas une allocation.
pub(crate) const TAILLE_MAX_CARNET: u64 = 128 * 1024 * 1024 + 64;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ErreurCarnet {
    /// Pas un carnet de secours de ghost link.
    Format,
    /// Format plus récent que cette version.
    Version(u8),
    /// Abîmé, ou chiffré pour une autre identité.
    Illisible,
}

impl std::fmt::Display for ErreurCarnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format => write!(f, "ce fichier n'est pas un carnet de secours de ghost link"),
            Self::Version(v) => write!(f, "carnet de secours d'un format plus récent (version {v}) : mets ghost link à jour"),
            Self::Illisible => write!(f, "carnet de secours abîmé"),
        }
    }
}

/// En clair en tête du fichier, et lié au chiffré (données associées).
fn entete_carnet() -> [u8; 9] {
    let mut e = [0u8; 9];
    e[..8].copy_from_slice(MAGIE_CARNET);
    e[8] = VERSION_CARNET;
    e
}

fn cle_carnet(graine: &Secret<32>) -> Secret<32> {
    let mut k = Secret::zero();
    kdf::deriver("secours/carnet/cle", b"", &[graine.octets()], k.octets_mut());
    k
}

/// Nom du fichier du carnet de secours de cette identité : un identifiant tiré de la graine par une
/// fonction à sens unique. Plusieurs identités cohabitent sans s'écraser (un coffre recréé sans
/// restauration ne détruit pas le carnet de l'ancienne, encore restaurable avec ses parts).
pub(crate) fn nom_carnet(graine: &Secret<32>) -> String {
    let mut id = [0u8; 8];
    kdf::deriver("secours/carnet/nom", b"", &[graine.octets()], &mut id);
    let hex: String = id.iter().map(|o| format!("{o:02x}")).collect();
    format!("carnet-secours-{hex}.bin")
}

/// Taille du fichier pour un corps de `n` octets : en-tête, nonce, clair bourré, sceau.
#[cfg(test)]
pub(crate) fn taille_scellee(n: usize) -> usize {
    entete_carnet().len() + 24 + codec::taille_bourree(n) + 16
}

/// `en-tête ‖ nonce ‖ XChaCha20-Poly1305(corps bourré)`. Nonce neuf à chaque appel.
pub(crate) fn sceller_carnet(graine: &Secret<32>, corps: &[u8]) -> Vec<u8> {
    let entete = entete_carnet();
    let mut sortie = entete.to_vec();
    sortie.extend_from_slice(&Boite::new(&cle_carnet(graine)).sceller(&entete, &codec::bourrer(corps)));
    sortie
}

/// Inverse de `sceller_carnet`.
pub(crate) fn ouvrir_carnet(graine: &Secret<32>, octets: &[u8]) -> Result<Zeroizing<Vec<u8>>, ErreurCarnet> {
    let entete = entete_carnet();
    if octets.len() < entete.len() || octets[..8] != entete[..8] {
        return Err(ErreurCarnet::Format);
    }
    if octets[8] != VERSION_CARNET {
        return Err(ErreurCarnet::Version(octets[8]));
    }
    let clair = Boite::new(&cle_carnet(graine)).ouvrir(&entete, &octets[entete.len()..]).ok_or(ErreurCarnet::Illisible)?;
    codec::debourrer(&clair).map(|corps| Zeroizing::new(corps.to_vec())).ok_or(ErreurCarnet::Illisible)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::codec::PALIER_MIN as CARNET_MIN;

    fn materiel() -> Materiel {
        Materiel { graine_identite: Secret::aleatoire(), cle_iroh: Secret::aleatoire() }
    }

    #[test]
    fn p7_deux_parts_quelconques_redonnent_tout() {
        let m = materiel();
        let parts = decouper(&m);
        assert_eq!(parts.len(), 3);
        for p in &parts {
            assert_eq!(p.chars().filter(|c| *c != '-').count(), SYMBOLES);
            assert_eq!(p.len(), SYMBOLES + SYMBOLES / 4 - 1, "29 groupes de 4");
        }
        for (i, j) in [(0, 1), (0, 2), (1, 2), (2, 1)] {
            let r = recomposer(&parts[i], &parts[j]).unwrap();
            assert!(r.graine_identite.egal(&m.graine_identite) && r.cle_iroh.egal(&m.cle_iroh));
        }
        // Saisie tolérante : minuscules, espaces au lieu des tirets, O et I à la place de 0 et 1.
        let molle = parts[0].to_lowercase().replace('-', " ").replace('0', "o").replace('1', "i");
        assert!(recomposer(&molle, &parts[2]).unwrap().cle_iroh.egal(&m.cle_iroh));
    }

    /// Trois parts calculées par une référence Python indépendante, hors dépôt : coefficients, lot,
    /// contrôle et écriture ne dépendent pas que de ce code, et une sauvegarde recopiée aujourd'hui se
    /// relira toujours.
    #[test]
    fn p7_parts_croisees_avec_la_reference() {
        let octets = |debut: u8| std::array::from_fn::<u8, 32, _>(|i| debut + i as u8);
        let m = Materiel { graine_identite: Secret::depuis(&octets(0)).unwrap(), cle_iroh: Secret::depuis(&octets(0x80)).unwrap() };
        assert_eq!(decouper(&m), [
            "04GV-VGC4-WBWW-HPVZ-5TXX-BHB2-KWN7-3GK0-B8AK-6475-DK36-89JK-VX8Y-32YM-GAJH-YTW1-WN08-G5MA-YM4J-S29Z-7DR1-C1MJ-3ZR5-23XR-SZQC-M33B-0JDJ-8CPC-5PT3",
            "04HB-VG8K-VKQR-X8FH-ASJA-K2PT-710F-B3EH-GGCN-05FD-WYPZ-2S4D-HE7Z-TAMH-7V5A-CJW7-8RA9-NFMC-E6BX-X1QJ-ZXN8-F94J-J1E0-DFY9-6SVK-NBK9-PJAF-5BD8-XXQK",
            "04HV-VGCQ-7WA4-AZMB-FVC7-8HNJ-NHK8-JGDY-SREQ-25GW-KSYR-4PP7-9V2G-1F2V-MFQK-H8M5-4Z8S-8BWE-1MA7-K0T0-9AAG-2CWJ-3GWC-49Q6-C406-MECY-5P8M-JSRP-6K5Z",
        ]);
    }

    #[test]
    fn p7_fautes_melanges_et_doublons_sont_nommes() {
        let m = materiel();
        let parts = decouper(&m);
        // Une faute de frappe dans un symbole quelconque, de chaque part : nommée, jamais acceptée.
        for (numero, k) in [(1u8, 0usize), (2, 0), (1, 1), (2, 2)] {
            for pos in [0usize, 7, 40, 100, 139] {
                let mut abimee: Vec<char> = parts[k].chars().collect();
                if abimee[pos] == '-' {
                    continue;
                }
                abimee[pos] = if abimee[pos] == 'Z' { 'Y' } else { 'Z' };
                let abimee: String = abimee.into_iter().collect();
                let r = if numero == 1 { recomposer(&abimee, &parts[(k + 1) % 3]) } else { recomposer(&parts[(k + 1) % 3], &abimee) };
                assert_eq!(r.err(), Some(ErreurSecours::Controle(numero)), "faute en {pos} de la part {numero}");
            }
        }
        assert_eq!(recomposer(&parts[0], &parts[0]).err(), Some(ErreurSecours::MemePart));
        // Refaire la sauvegarde donne les mêmes parts : une ancienne et une neuve se complètent.
        assert_eq!(decouper(&m), parts);
        // Deux identités : refusé, même quand les lots coïncident par hasard (1 fois sur 65 536).
        let autre = decouper(&materiel());
        assert_eq!(recomposer(&parts[0], &autre[1]).err(), Some(ErreurSecours::Lots));
        let (lot, _) = decoder_part(&parts[0], 1).unwrap();
        let (_, etrangere) = decoder_part(&autre[1], 2).unwrap();
        assert_eq!(recomposer(&parts[0], &encoder_part(lot, &etrangere)).err(), Some(ErreurSecours::Lots), "même lot, autre identité");
        assert_eq!(recomposer(&parts[0][..40], &parts[1]).err(), Some(ErreurSecours::Longueur(1, 32)));
        assert_eq!(recomposer(&parts[0], &(parts[1].clone() + "A")).err(), Some(ErreurSecours::Longueur(2, SYMBOLES + 1)));
        let mut u: Vec<char> = parts[1].chars().collect();
        u[5] = 'U'; // pas dans l'alphabet (ni I, L, O, U)
        assert_eq!(recomposer(&parts[0], &u.into_iter().collect::<String>()).err(), Some(ErreurSecours::Caractere(2, 'U')));
    }

    /// Une part BIEN FORMÉE (contrôle juste) mais hors du schéma 2 parmi 3 est refusée. Sans ce
    /// refus, deux parts d'un autre seuil se recombineraient en un secret FAUX, sans erreur, et la
    /// restauration créerait une identité au hasard.
    #[test]
    fn p7_une_part_hors_du_schema_est_refusee() {
        let m = materiel();
        let parts = decouper(&m);
        let (lot, p) = decoder_part(&parts[0], 1).unwrap();
        // Témoin : la même part réencodée avec son propre en-tête est acceptée.
        assert!(decoder_part(&encoder(lot, (SEUIL << 4) | p.indice, &p.octets), 1).is_ok());
        for (seuil_indice, quoi) in [
            ((3u8 << 4) | p.indice, "seuil 3"),
            ((1 << 4) | p.indice, "seuil 1"),
            (SEUIL << 4, "indice 0"),
            ((SEUIL << 4) | (PARTS + 1), "indice 4"),
        ] {
            let forgee = encoder(lot, seuil_indice, &p.octets);
            assert_eq!(decoder_part(&forgee, 2).err(), Some(ErreurSecours::Controle(2)), "{quoi}");
        }
    }

    /// Carnet de secours : aller-retour, rien en clair, nonce neuf, autre identité et octet changé
    /// refusés, bourrage par paliers, nom stable par identité et sans rien de la graine.
    #[test]
    fn p7_carnet_de_secours_aller_retour_et_refus() {
        let (g, autre) = (Secret::aleatoire(), Secret::aleatoire());
        let corps = b"{\"ghostlink_friends\":\"[{\\\"name\\\":\\\"Bob\\\"}]\"}".repeat(3);
        let blob = sceller_carnet(&g, &corps);
        assert_eq!(&ouvrir_carnet(&g, &blob).unwrap()[..], &corps[..]);
        assert_eq!(blob.len(), 9 + 24 + CARNET_MIN + 16, "en-tête, nonce, clair bourré, tag");
        assert!(!blob.windows(3).any(|w| w == b"Bob"), "le carnet n'apparaît pas en clair");
        assert_ne!(sceller_carnet(&g, &corps), blob, "nonce neuf à chaque scellement");
        assert_eq!(ouvrir_carnet(&autre, &blob).err(), Some(ErreurCarnet::Illisible));
        let mut abime = blob.clone();
        abime[40] ^= 1;
        assert_eq!(ouvrir_carnet(&g, &abime).err(), Some(ErreurCarnet::Illisible));
        let mut v = blob.clone();
        v[8] = 9;
        assert_eq!(ouvrir_carnet(&g, &v).err(), Some(ErreurCarnet::Version(9)));
        assert_eq!(ouvrir_carnet(&g, b"pas un carnet").err(), Some(ErreurCarnet::Format));
        assert_eq!(sceller_carnet(&g, &[7u8; 5000]).len(), 9 + 24 + 8192 + 16, "palier suivant");
        assert_eq!(&ouvrir_carnet(&g, &sceller_carnet(&g, b"")).unwrap()[..], b"");
        assert_eq!(nom_carnet(&g), nom_carnet(&Secret::depuis(g.octets()).unwrap()));
        assert_ne!(nom_carnet(&g), nom_carnet(&autre));
        assert!(nom_carnet(&g).starts_with("carnet-secours-") && nom_carnet(&g).ends_with(".bin"), "{}", nom_carnet(&g));
        let hex: String = g.octets()[..4].iter().map(|o| format!("{o:02x}")).collect();
        assert!(!nom_carnet(&g).contains(&hex), "le nom ne montre pas la graine");
    }

    /// Un clair bien chiffré mais mal bourré (longueur annoncée trop grande, octets non nuls après
    /// le corps, taille hors palier) est refusé : jamais un carnet tronqué ou rallongé.
    #[test]
    fn p7_carnet_de_secours_bourrage_strict() {
        let g = Secret::aleatoire();
        let forger = |clair: &[u8]| {
            let e = entete_carnet();
            let mut s = e.to_vec();
            s.extend_from_slice(&Boite::new(&cle_carnet(&g)).sceller(&e, clair));
            s
        };
        let mut bon = vec![0u8; CARNET_MIN];
        bon[..4].copy_from_slice(&3u32.to_le_bytes());
        bon[4..7].copy_from_slice(b"abc");
        assert_eq!(&ouvrir_carnet(&g, &forger(&bon)).unwrap()[..], b"abc");
        let mut trop = bon.clone();
        trop[..4].copy_from_slice(&(CARNET_MIN as u32).to_le_bytes());
        assert_eq!(ouvrir_carnet(&g, &forger(&trop)).err(), Some(ErreurCarnet::Illisible));
        let mut sale = bon.clone();
        sale[100] = 1;
        assert_eq!(ouvrir_carnet(&g, &forger(&sale)).err(), Some(ErreurCarnet::Illisible));
        assert_eq!(ouvrir_carnet(&g, &forger(&bon[..CARNET_MIN - 1])).err(), Some(ErreurCarnet::Illisible));
    }

    #[test]
    fn p7_une_part_ne_contient_pas_le_materiel_en_clair() {
        // La propriété forte (une part seule ne dit rien) est prouvée dans `shamir` ; ici, le format :
        // aucune fenêtre de 16 octets de la graine ne se retrouve dans la part.
        let m = materiel();
        let parts = decouper(&m);
        let (_, p) = decoder_part(&parts[0], 1).unwrap();
        assert!(!p.octets.windows(16).any(|w| m.graine_identite.octets().windows(16).any(|g| g == w)));
    }
}
