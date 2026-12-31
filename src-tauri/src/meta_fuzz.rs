//! Fuzzing déterministe des nettoyeurs de métadonnées (couche 9). Harness : `crate::fuzz`.
//!
//! meta.rs lit des fichiers LOCAUX que l'utilisateur choisit d'envoyer : un document piégé reçu
//! ailleurs puis transféré ne doit ni faire tomber l'app, ni faire allouer sans borne, ni
//! partir « nettoyé » à tort. Chaque graine porte des métadonnées marquées « SECRET » ; les
//! graines intactes doivent en ressortir sans la marque.
//!
//! Hors campagne : le PDF. lopdf tourne dans un SOUS-PROCESSUS (une récursion profonde y est
//! un débordement de pile, que `catch_unwind` ne rattrape pas) : le fuzzer ici ferait tomber le
//! binaire de test au lieu d'éprouver la protection réelle, qui est la frontière de processus.

use super::*;
use crate::fuzz::campagne;
use crate::zip_neutre::crc32;
use image::{ImageEncoder, RgbImage, RgbaImage};

const N: usize = 20_000;
const N_FICHIERS: usize = 1_500;

fn bloc_png(typ: &[u8; 4], donnees: &[u8]) -> Vec<u8> {
    let mut v = (donnees.len() as u32).to_be_bytes().to_vec();
    v.extend(typ);
    v.extend(donnees);
    v.extend(crc32(&[typ.as_slice(), donnees].concat()).to_be_bytes());
    v
}

fn bloc_riff(id: &[u8; 4], donnees: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    v.extend((donnees.len() as u32).to_le_bytes());
    v.extend(donnees);
    if donnees.len() % 2 == 1 {
        v.push(0);
    }
    v
}

fn riff(forme: &[u8; 4], blocs: &[u8]) -> Vec<u8> {
    let mut v = b"RIFF".to_vec();
    v.extend(((4 + blocs.len()) as u32).to_le_bytes());
    v.extend(forme);
    v.extend(blocs);
    v
}

fn segment_jpeg(marqueur: u8, charge: &[u8]) -> Vec<u8> {
    let mut v = vec![0xFF, marqueur];
    v.extend(((charge.len() + 2) as u16).to_be_bytes());
    v.extend(charge);
    v
}

fn image_rgb() -> RgbImage {
    RgbImage::from_fn(16, 12, |x, y| image::Rgb([(x * 15) as u8, (y * 20) as u8, 128]))
}

/// JPEG réel (encodeur de `image`) avec EXIF « GPS » et commentaire marqués.
fn jpeg_secret() -> Vec<u8> {
    let mut brut = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut brut, 80).write_image(image_rgb().as_raw(), 16, 12, image::ExtendedColorType::Rgb8).unwrap();
    let mut v = brut[..2].to_vec(); // SOI
    v.extend(segment_jpeg(0xE1, b"Exif\0\0MM\0*\0\0\0\x08SECRET-GPS-48.85N"));
    v.extend(segment_jpeg(0xFE, b"SECRET-COMMENTAIRE"));
    v.extend(&brut[2..]);
    v
}

/// PNG réel avec tEXt, eXIf et un bloc privé marqués.
fn png_secret() -> Vec<u8> {
    let mut brut = Vec::new();
    let img = RgbaImage::from_fn(8, 8, |x, y| image::Rgba([x as u8 * 30, y as u8 * 30, 7, 200]));
    image::codecs::png::PngEncoder::new(&mut brut).write_image(img.as_raw(), 8, 8, image::ExtendedColorType::Rgba8).unwrap();
    let fin_ihdr = 8 + 25;
    let mut v = brut[..fin_ihdr].to_vec();
    v.extend(bloc_png(b"tEXt", b"Comment\0SECRET-PNG"));
    v.extend(bloc_png(b"eXIf", b"MM\0*\0\0\0\x08SECRET-EXIF"));
    v.extend(bloc_png(b"prVt", b"SECRET-PRIVE"));
    v.extend(&brut[fin_ihdr..]);
    v
}

/// WebP sans perte réel, passé en VP8X avec blocs EXIF et XMP marqués.
fn webp_secret() -> Vec<u8> {
    let mut brut = Vec::new();
    image::codecs::webp::WebPEncoder::new_lossless(&mut brut).write_image(image_rgb().as_raw(), 16, 12, image::ExtendedColorType::Rgb8).unwrap();
    let vp8l = &brut[12..]; // bloc « VP8L » complet
    let mut vp8x = vec![0x08 | 0x04, 0, 0, 0];
    vp8x.extend(&15u32.to_le_bytes()[..3]);
    vp8x.extend(&11u32.to_le_bytes()[..3]);
    let blocs = [bloc_riff(b"VP8X", &vp8x), vp8l.to_vec(), bloc_riff(b"EXIF", b"MM\0*SECRET-WEBP"), bloc_riff(b"XMP ", b"<x>SECRET-XMP</x>")].concat();
    riff(b"WEBP", &blocs)
}

/// GIF réel avec une extension commentaire marquée.
fn gif_secret() -> Vec<u8> {
    let mut brut = Vec::new();
    {
        let mut enc = image::codecs::gif::GifEncoder::new(&mut brut);
        let img = RgbaImage::from_fn(6, 4, |x, _| image::Rgba([x as u8 * 40, 0, 0, 255]));
        enc.encode_frame(image::Frame::new(img)).unwrap();
    }
    assert_eq!(brut.last(), Some(&0x3B));
    let mut v = brut[..brut.len() - 1].to_vec();
    v.extend([0x21, 0xFE, 10]);
    v.extend(b"SECRET-GIF");
    v.extend([0, 0x3B]);
    v
}

fn wav_secret() -> Vec<u8> {
    let fmt = [1u16.to_le_bytes(), 1u16.to_le_bytes()].concat().into_iter().chain(8000u32.to_le_bytes()).chain(16000u32.to_le_bytes()).chain(2u16.to_le_bytes()).chain(16u16.to_le_bytes()).collect::<Vec<_>>();
    let info = [b"INFO".as_slice(), &bloc_riff(b"IART", b"SECRET-AUTEUR\0")].concat();
    riff(b"WAVE", &[bloc_riff(b"fmt ", &fmt), bloc_riff(b"LIST", &info), bloc_riff(b"data", &[0u8; 64])].concat())
}

fn mp3_secret() -> Vec<u8> {
    let trame_tit2 = [b"TIT2".as_slice(), &11u32.to_be_bytes(), &[0, 0], b"\x03SECRET-T2"].concat();
    let mut v = b"ID3\x04\x00\x00".to_vec();
    v.extend([0, 0, 0, trame_tit2.len() as u8]); // taille syncsafe (< 128)
    v.extend(trame_tit2);
    for _ in 0..3 {
        v.extend([0xFF, 0xFB, 0x90, 0x00]);
        v.extend([0x11u8; 413]);
    }
    let mut v1 = b"TAG".to_vec();
    v1.extend(b"SECRET-V1");
    v1.resize(128, 0);
    v.extend(v1);
    v
}

fn boite(typ: &[u8; 4], charge: &[u8]) -> Vec<u8> {
    let mut v = ((8 + charge.len()) as u32).to_be_bytes().to_vec();
    v.extend(typ);
    v.extend(charge);
    v
}

fn mp4_secret() -> Vec<u8> {
    let udta = boite(b"udta", &boite(b"meta", b"\0\0\0\0SECRET-LIEU \xa9xyz+48.85"));
    let moov = boite(b"moov", &[boite(b"mvhd", &[0u8; 100]), udta].concat());
    [boite(b"ftyp", b"isom\0\0\x02\0isomiso2mp41"), moov, boite(b"mdat", &[7u8; 256])].concat()
}

fn zip_secret(entrees: &[(&str, Vec<u8>)]) -> Vec<u8> {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    // STOCKÉ : une marque recopiée telle quelle se verrait dans les octets de sortie.
    let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (nom, octets) in entrees {
        z.start_file(*nom, o).unwrap();
        z.write_all(octets).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn docx_secret() -> Vec<u8> {
    zip_secret(&[
        ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#.to_vec()),
        ("docProps/core.xml", b"<cp:coreProperties><dc:creator>SECRET-AUTEUR</dc:creator></cp:coreProperties>".to_vec()),
        ("docProps/app.xml", b"<Properties><Company>SECRET-SOCIETE</Company></Properties>".to_vec()),
        ("word/document.xml", b"<w:document><w:body/></w:document>".to_vec()),
        ("word/media/image1.jpg", jpeg_secret()),
        ("word/media/son.wav", wav_secret()),
        ("word/media/son.mp3", mp3_secret()),
        ("word/embeddings/a.xlsx", zip_secret(&[("[Content_Types].xml", b"<Types/>".to_vec()), ("docProps/core.xml", b"<dc:creator>SECRET-AUTEUR</dc:creator>".to_vec()), ("xl/workbook.xml", b"<workbook/>".to_vec())])),
    ])
}

fn odt_secret() -> Vec<u8> {
    zip_secret(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text".to_vec()),
        ("meta.xml", b"<office:meta><meta:initial-creator>SECRET-AUTEUR</meta:initial-creator></office:meta>".to_vec()),
        ("settings.xml", b"<office:settings>SECRET-IMPRIMANTE</office:settings>".to_vec()),
        ("content.xml", b"<office:document-content/>".to_vec()),
        ("Pictures/a.png", png_secret()),
    ])
}

/// Cas hostiles : son écrit au fil de l'eau (tailles RIFF à 0xFFFFFFFF), dessin EMF
/// qui garde une photo, objet OLE, photo dans media/ à la racine, chemin du classeur, document
/// incorporé signé.
fn docx_hostile() -> Vec<u8> {
    let son = [b"RIFF".as_slice(), &u32::MAX.to_le_bytes(), b"WAVEdata", &u32::MAX.to_le_bytes(), &[0u8; 16]].concat();
    let mut emf = vec![0u8; 88];
    emf[0] = 1;
    emf[40..44].copy_from_slice(b" EMF");
    emf.extend(jpeg_secret());
    let types = ("[Content_Types].xml", b"<Types/>".to_vec());
    zip_secret(&[
        types.clone(),
        ("xl/workbook.xml", br#"<workbook><x15ac:absPath url="C:\Users\SECRET\" xmlns:x15ac="x"/><sheets/></workbook>"#.to_vec()),
        ("word/embeddings/signe.xlsx", zip_secret(&[types, ("xl/workbook.xml", b"<workbook/>".to_vec()), ("_xmlsignatures/sig1.xml", b"<Signature/>".to_vec())])),
        ("word/embeddings/oleObject1.bin", [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".as_slice(), b"SECRET-OLE"].concat()),
        ("word/media/audio1.wav", son),
        ("word/media/image1.emf", emf),
        ("media/image.bin", jpeg_secret()),
    ])
}

/// Classeur incorporé dont les entrées se recouvrent : recopié N fois, il multipliait la sortie.
fn docx_bombe() -> Vec<u8> {
    zip_secret(&[("[Content_Types].xml", b"<Types/>".to_vec()), ("word/embeddings/bombe.xlsx", super::tests::zip_recouvrant(8, 4096))])
}

/// ODF protégé (manifeste à apostrophes), objet OLE d'un sous-document, réglages d'un sous-document.
fn odt_hostile() -> Vec<u8> {
    zip_secret(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text".to_vec()),
        ("META-INF/manifest.xml", b"<manifest:file-entry manifest:full-path='meta.xml'><manifest:encryption-data/></manifest:file-entry>".to_vec()),
        ("meta.xml", b"\x93chiffre".to_vec()),
        ("Object 1/settings.xml", br#"<config:config-item config:name="PrinterName">SECRET</config:config-item><config:config-item config:name="VisibleAreaTop">1</config:config-item>"#.to_vec()),
        ("Object 1/Object 1", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec()),
        ("Versions/Version1", b"PK".to_vec()),
    ])
}

fn contient(o: &[u8], aiguille: &[u8]) -> bool {
    o.windows(aiguille.len()).any(|w| w == aiguille)
}

/// Les graines intactes sortent sans marque : sinon la campagne fuzzerait des chemins morts.
#[test]
fn c9_les_graines_de_fuzz_sont_vraiment_nettoyees() {
    for (nom, g) in [("jpeg", jpeg_secret()), ("png", png_secret()), ("webp", webp_secret()), ("gif", gif_secret())] {
        match prepare_bytes(&g) {
            BytesPrep::Cleaned(v) => assert!(!contient(&v, b"SECRET"), "{nom} : marque restée"),
            _ => panic!("{nom} : la graine devait être nettoyée"),
        }
    }
    for (nom, g, f) in [("wav", wav_secret(), clean_wav as Cleaner), ("mp3", mp3_secret(), clean_mp3)] {
        let v = f(&g).unwrap_or_else(|e| panic!("{nom} : {e}")).unwrap_or_else(|| panic!("{nom} : rien retiré"));
        assert!(!contient(&v, b"SECRET"), "{nom} : marque restée");
    }
    let dir = std::env::temp_dir().join("gl-fuzz-meta-graines");
    fs::create_dir_all(&dir).unwrap();
    for (ext, g) in [("mp4", mp4_secret()), ("docx", docx_secret()), ("odt", odt_secret())] {
        let p = dir.join(format!("graine.{ext}"));
        fs::write(&p, &g).unwrap();
        match prepare(&p) {
            Prep::Cleaned(t) => {
                let v = fs::read(&t).unwrap();
                let _ = fs::remove_file(&t);
                assert!(!contient(&v, b"SECRET"), "{ext} : marque restée");
            }
            autre => panic!("{ext} : la graine devait être nettoyée, obtenu {}", match autre {
                Prep::Untouched => "Untouched".to_string(),
                Prep::Skipped(r) => format!("Skipped({r})"),
                Prep::Failed(e) => format!("Failed({e})"),
                Prep::Cleaned(_) => unreachable!(),
            }),
        }
    }
}

/// Les graines hostiles donnent l'avis attendu : sinon la campagne partirait d'un état faux.
#[test]
fn t19_les_graines_hostiles_donnent_l_avis_attendu() {
    let dir = std::env::temp_dir().join("gl-fuzz-meta-graines");
    fs::create_dir_all(&dir).unwrap();
    let preparer = |nom: &str, g: &[u8]| {
        let p = dir.join(nom);
        fs::write(&p, g).unwrap();
        prepare(&p)
    };
    let Prep::Cleaned(c) = preparer("hostile.docx", &docx_hostile()) else { panic!("docx hostile : Cleaned attendu") };
    assert!(!contient(&fs::read(&c).unwrap(), b"Users\\SECRET"), "chemin du classeur resté");
    assert_eq!(c.reserve.noms, ["signe.xlsx", "oleObject1.bin", "audio1.wav", "image1.emf"]);
    assert!(matches!(preparer("bombe.docx", &docx_bombe()), Prep::Failed(_)), "entrées qui se recouvrent");
    let Prep::Cleaned(c) = preparer("hostile.odt", &odt_hostile()) else { panic!("odt hostile : Cleaned attendu") };
    assert!(c.reserve.protege && c.reserve.noms == ["Object 1", "Version1"], "{:?}", c.reserve);
    assert!(!contient(&fs::read(&c).unwrap(), b"PrinterName"));
}

#[test]
fn c9_fuzz_images_a_nettoyer_en_memoire() {
    let graines = vec![jpeg_secret(), png_secret(), webp_secret(), gif_secret()];
    // Les nettoyeurs travaillent dans l'entrée : rien ne doit dépendre d'une longueur annoncée.
    campagne("meta-images", 0x6d_65_74_01, &graines, N, &[], 1 << 20, |o| {
        match prepare_bytes(o) {
            BytesPrep::Cleaned(v) if v.len() > o.len() + 64 => Err(format!("sortie {} > entrée {}", v.len(), o.len())),
            _ => Ok(()),
        }
    });
}

#[test]
fn c9_fuzz_audio_a_nettoyer_en_memoire() {
    campagne("meta-wav", 0x6d_65_74_02, &[wav_secret()], N, &[], 1 << 20, |o| {
        let _ = clean_wav(o);
        Ok(())
    });
    campagne("meta-mp3", 0x6d_65_74_03, &[mp3_secret()], N, &[], 1 << 20, |o| {
        let _ = clean_mp3(o);
        Ok(())
    });
}

/// Le chemin FICHIER complet (`prepare` : routage par extension puis par magic bytes).
fn campagne_fichier(nom: &str, graine: u64, ext: &str, graines: &[Vec<u8>], plafond: usize) {
    let dir = std::env::temp_dir().join(format!("gl-fuzz-meta-{nom}"));
    fs::create_dir_all(&dir).unwrap();
    let p = if ext.is_empty() { dir.join("entree") } else { dir.join(format!("entree.{ext}")) };
    campagne(nom, graine, graines, N_FICHIERS, &[], plafond, |o| {
        // Un %PDF sans extension irait au sous-processus lopdf (hors campagne, voir l'en-tête).
        if ext.is_empty() && o.starts_with(b"%PDF") {
            return Ok(());
        }
        fs::write(&p, o).map_err(|e| e.to_string())?;
        if let Prep::Cleaned(t) = prepare(&p) {
            let _ = fs::remove_file(t);
        }
        Ok(())
    });
}

#[test]
fn c9_fuzz_fichiers_mp4() {
    campagne_fichier("meta-mp4", 0x6d_65_74_04, "mp4", &[mp4_secret()], 1 << 20);
}

#[test]
fn c9_fuzz_fichiers_bureautiques() {
    // Plafond : quelques Mio pour des entrées de quelques Ko. Une image intégrée peut se
    // décompresser jusqu'à MAX_MEDIA_ENTRY, mais seulement si ses octets existent : la taille
    // DÉCLARÉE ne doit plus rien réserver d'avance (un document de 1 Ko faisait allouer 32 Mio).
    let plafond = 4 << 20;
    campagne_fichier("meta-docx", 0x6d_65_74_05, "docx", &[docx_secret(), docx_hostile(), docx_bombe()], plafond);
    campagne_fichier("meta-odt", 0x6d_65_74_06, "odt", &[odt_secret(), odt_hostile()], plafond);
}

#[test]
fn c9_fuzz_fichiers_sans_extension() {
    let graines = vec![jpeg_secret(), png_secret(), webp_secret(), gif_secret(), wav_secret(), mp3_secret(), mp4_secret(), docx_secret()];
    campagne_fichier("meta-sniff", 0x6d_65_74_07, "", &graines, 4 << 20);
}

/// ZIP64 forgé qui annonce 2^62 entrées pour un répertoire central vide. Une réservation
/// d'après ce nombre ferait avorter le processus (dépassement de capacité ou OOM) : la crate
/// `zip` doit refuser sans rien allouer de notable, et le document rester visible (Failed).
#[test]
fn c9_zip64_au_nombre_d_entrees_demesure_n_alloue_rien() {
    let n: u64 = 1 << 62;
    let mut z = Vec::new();
    let pos_eocd64 = z.len() as u64;
    z.extend(0x0606_4b50u32.to_le_bytes());
    z.extend(44u64.to_le_bytes()); // taille de l'enregistrement après ce champ
    z.extend(45u16.to_le_bytes());
    z.extend(45u16.to_le_bytes());
    z.extend(0u32.to_le_bytes());
    z.extend(0u32.to_le_bytes());
    z.extend(n.to_le_bytes()); // entrées sur ce disque
    z.extend(n.to_le_bytes()); // entrées au total
    z.extend(0u64.to_le_bytes()); // taille du répertoire central
    z.extend(0u64.to_le_bytes()); // position du répertoire central
    z.extend(0x0706_4b50u32.to_le_bytes());
    z.extend(0u32.to_le_bytes());
    z.extend(pos_eocd64.to_le_bytes());
    z.extend(1u32.to_le_bytes());
    z.extend(0x0605_4b50u32.to_le_bytes());
    z.extend([0xFF; 16]); // champs 16/32 bits saturés : « voir ZIP64 »
    z.extend(0u16.to_le_bytes());
    let dir = std::env::temp_dir().join("gl-fuzz-meta-zip64");
    fs::create_dir_all(&dir).unwrap();
    for ext in ["docx", "odt"] {
        let p = dir.join(format!("bombe.{ext}"));
        fs::write(&p, &z).unwrap();
        let (r, pic) = crate::fuzz::plus_grande_allocation(|| prepare(&p));
        assert!(pic < 4 << 20, "{ext} : {pic} o alloués pour {} octets", z.len());
        match r {
            Prep::Failed(_) | Prep::Skipped(_) => {}
            Prep::Cleaned(t) => {
                let _ = fs::remove_file(t);
                panic!("{ext} : un ZIP forgé ne doit pas partir « nettoyé »");
            }
            Prep::Untouched => panic!("{ext} : un ZIP forgé ne doit pas partir en silence"),
        }
    }
}
