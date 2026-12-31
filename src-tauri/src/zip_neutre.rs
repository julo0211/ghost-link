//! Écrivain ZIP où chaque octet d'en-tête est choisi ICI. La copie brute de la crate `zip` (9.x)
//! emporte tout ce que porte une entrée : date, commentaire, identifiants Unix, dates NTFS ; ces
//! métadonnées partaient dans un document annoncé « nettoyé ». Ne passent que le nom, la méthode, la
//! somme de contrôle, les tailles et les données compressées, recopiées sans être décompressées :
//! la méthode de compression (Deflate64, bzip2…) n'a donc pas besoin d'être connue de la crate.
//!
//! Pas de ZIP64 : 65 535 entrées ou une taille de 4 Gio est une ERREUR, jamais un document tronqué.

use std::io::{Read, Write};

/// Drapeau « nom en UTF-8 » d'un en-tête ZIP ; sans lui, un lecteur décode le nom en CP437.
const UTF8: u16 = 0x0800;

pub(crate) struct ZipNeutre<W: Write> {
    sortie: W,
    position: u64,
    centre: Vec<u8>,
    entrees: u16,
}

impl<W: Write> ZipNeutre<W> {
    pub(crate) fn new(sortie: W) -> Self {
        Self { sortie, position: 0, centre: Vec::new(), entrees: 0 }
    }

    /// Copie une entrée (ouverte par `by_index_raw`) telle qu'elle est stockée, sous des en-têtes neutres.
    pub(crate) fn recopier<R: Read>(&mut self, mut e: zip::read::ZipFile<'_, R>) -> Result<(), String> {
        if e.encrypted() {
            return Err("entrée chiffrée".into());
        }
        #[allow(deprecated)] // numéro brut de la méthode, connue de la crate ou non
        let methode = e.compression().to_u16();
        // Bits 1 et 2 : options propres à la méthode (marque de fin d'un flux LZMA, par exemple),
        // nécessaires au décodage hors Stored et Deflate.
        let options = if matches!(methode, 0 | 8) { 0 } else { 0x0006 };
        let (nom, drapeaux) = (e.name_raw().to_vec(), e.flags().as_u16() & (UTF8 | options));
        let (crc, compresse, taille) = (e.crc32(), e.compressed_size(), e.size());
        self.entree(&nom, drapeaux, methode, [crc.into(), compresse, taille], &mut e)
    }

    /// Ajoute une entrée non compressée, sous le nom et le drapeau de l'entrée qu'elle remplace.
    pub(crate) fn stocker(&mut self, nom: &[u8], drapeaux: u16, donnees: &[u8]) -> Result<(), String> {
        let n = donnees.len() as u64;
        self.entree(nom, drapeaux & UTF8, 0, [crc32(donnees).into(), n, n], &mut &*donnees)
    }

    /// `mesures` : somme de contrôle, taille compressée, taille réelle (l'ordre des en-têtes).
    fn entree(&mut self, nom: &[u8], drapeaux: u16, methode: u16, mesures: [u64; 3], donnees: &mut dyn Read) -> Result<(), String> {
        let debut = champ32(self.position)?;
        let longueur = u16::try_from(nom.len()).map_err(|_| "nom d'entrée trop long")?;
        self.entrees = self.entrees.checked_add(1).filter(|n| *n < u16::MAX).ok_or("trop d'entrées dans le document")?;
        // Partie commune aux deux en-têtes, de « version requise » (2.0) à « longueur des champs extra ».
        let mut commun = Vec::with_capacity(26);
        for v in [20, drapeaux, methode, 0, 0x0021] {
            commun.extend_from_slice(&u16::to_le_bytes(v)); // date : 1er janvier 1980, 0 h
        }
        commun.extend_from_slice(&(mesures[0] as u32).to_le_bytes());
        for v in &mesures[1..] {
            commun.extend_from_slice(&champ32(*v)?.to_le_bytes());
        }
        commun.extend_from_slice(&longueur.to_le_bytes());
        commun.extend_from_slice(&[0, 0]); // aucun champ extra
        for morceau in [b"PK\x03\x04".as_slice(), &commun, nom] {
            self.sortie.write_all(morceau).map_err(|e| e.to_string())?;
            self.position += morceau.len() as u64;
        }
        let copie = std::io::copy(donnees, &mut self.sortie).map_err(|e| e.to_string())?;
        if copie != mesures[1] {
            return Err("taille d'entrée incohérente".into());
        }
        self.position += copie;
        self.centre.extend_from_slice(b"PK\x01\x02\x14\x00"); // écrit « par » MS-DOS, version 2.0
        self.centre.extend_from_slice(&commun);
        self.centre.extend_from_slice(&[0; 10]); // commentaire, disque, attributs : rien
        self.centre.extend_from_slice(&debut.to_le_bytes());
        self.centre.extend_from_slice(nom);
        Ok(())
    }

    /// Écrit le répertoire central et rend la sortie.
    pub(crate) fn finir(mut self) -> Result<W, String> {
        let n = self.entrees.to_le_bytes();
        let (taille, debut) = (champ32(self.centre.len() as u64)?.to_le_bytes(), champ32(self.position)?.to_le_bytes());
        // Deux fois le nombre d'entrées (ce disque, total) ; aucun commentaire d'archive.
        for morceau in [&self.centre, b"PK\x05\x06\0\0\0\0".as_slice(), &n, &n, &taille, &debut, &[0, 0]] {
            self.sortie.write_all(morceau).map_err(|e| e.to_string())?;
        }
        self.sortie.flush().map_err(|e| e.to_string())?;
        Ok(self.sortie)
    }
}

/// 0xFFFFFFFF veut dire « voir ZIP64 » : refusé comme le reste au-delà.
fn champ32(v: u64) -> Result<u32, String> {
    u32::try_from(v).ok().filter(|v| *v != u32::MAX).ok_or_else(|| "document trop grand pour un ZIP simple".into())
}

/// CRC-32 des ZIP et des PNG (polynôme 0xEDB88320), table calculée à la compilation.
pub(crate) fn crc32(octets: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let (mut c, mut k) = (i as u32, 0);
            while k < 8 {
                c = if c & 1 == 1 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    !octets.iter().fold(!0, |c, o| TABLE[((c ^ u32::from(*o)) & 0xFF) as usize] ^ (c >> 8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_rend_la_valeur_de_controle() {
        assert_eq!((crc32(b"123456789"), crc32(b"")), (0xCBF4_3926, 0));
    }

    /// Les bornes d'un ZIP simple sont des erreurs : écrire 0xFFFF ou 0xFFFFFFFF voudrait dire « voir
    /// ZIP64 », et boucler à zéro perdrait des entrées sans le dire.
    #[test]
    fn un_document_hors_bornes_est_refuse() {
        let mut z = ZipNeutre::new(std::io::sink());
        for i in 0..65_534u32 {
            z.stocker(&i.to_le_bytes(), 0, b"").unwrap();
        }
        assert!(z.stocker(b"de trop", 0, b"").is_err());
        assert!(ZipNeutre::new(std::io::sink()).stocker(&[b'a'; 65_536], 0, b"").is_err());
        let mut z = ZipNeutre::new(std::io::sink());
        z.position = u64::from(u32::MAX) - 1;
        z.stocker(b"dernier", 0, b"").unwrap();
        assert!(z.stocker(b"au-dela", 0, b"").is_err() && z.finir().is_err());
        assert!(champ32(u64::from(u32::MAX)).is_err(), "« voir ZIP64 »");
    }
}
