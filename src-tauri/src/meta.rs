// Nettoyage des MÉTADONNÉES avant envoi — la confidentialité est le produit.
// Le fichier envoyé est une COPIE nettoyée écrite dans un dossier temporaire ; le
// fichier original de l'utilisateur n'est JAMAIS modifié. Le hash d'intégrité et la
// taille annoncés au pair sont calculés sur la copie nettoyée (cohérence garantie).
//
// Couverture v1 (tout le reste passe tel quel, les formats à métadonnées connus mais
// non nettoyables déclenchent un avertissement dans l'UI via l'événement ghost-meta) :
// - JPEG  : EXIF/XMP (APP1), IPTC (APP13), APPn divers, commentaires — et TRONCATURE
//           après EOI : les « motion photos » Samsung/Google cachent une vidéo MP4
//           géolocalisée APRÈS la fin de l'image.
// - PNG   : tEXt/zTXt/iTXt/tIME/eXIf (+ données après IEND).
// - WebP  : chunks EXIF/XMP + bits correspondants du VP8X.
// - GIF   : extensions de commentaire (0xFE), de texte (0x01) et d'application non
//           essentielles (XMP Adobe, ICC, tags d'éditeur) + troncature après le trailer.
//           GARDE le contrôle graphique (timing/transparence) et la boucle NETSCAPE2.0 —
//           les retirer casserait visiblement l'animation.
// - WAV   : LIST INFO, bext (broadcast), iXML/axml, id3.
// - MP3   : ID3v2 (en-tête + pied), ID3v1, APEv2.
// - MP4/MOV/M4A : atomes udta/meta (GPS ©xyz, tags iTunes) renommés « free » ET
//           contenu mis à ZÉRO pendant la copie — aucun offset ne bouge, donc aucune
//           table (stco/co64) à réécrire. PAS appliqué aux HEIC/HEIF/AVIF (leur « meta »
//           contient les données de décodage) — reconnus par la MARQUE `ftyp`, pas
//           seulement par l'extension (cf. ftyp_est_heif : un `.HIF` était détruit).
// - PDF   : dictionnaire /Info, /Metadata XMP du catalogue, /ID (via lopdf).
// - OOXML (docx/xlsx/pptx…) : docProps/core.xml, app.xml, custom.xml, *.psmdcp et l'étiquette de
//           confidentialité (docMetadata/LabelInfo.xml) blanchis ; chemin du classeur
//           (x15ac:absPath de xl/workbook.xml, qui porte le nom du compte Windows) vidé.
// - ODF (odt/ods/odp…) : meta.xml blanchi, sous-documents compris ; settings.xml vidé à la racine
//           (nom d'imprimante, blob DEVMODE — souvent nom de service, de site ou de machine —, Rsid) ;
//           dans un sous-document, seuls ses réglages d'impression et ses Rsid sont retirés (le
//           reste règle l'affichage de l'objet).
// - OOXML et ODF : le genre vient du CONTENU ([Content_Types].xml avec une partie Office —
//           word/, xl/, ppt/, visio/ ou la relation officeDocument —, ou mimetype OpenDocument /
//           META-INF/manifest.xml), jamais de l'extension. Un autre paquet OPC (MSIX, VSIX, NuGet,
//           XPS, 3MF) n'est pas réécrit : sa signature resterait invalide. Images, sons et documents incorporés
//           nettoyés aussi, sur trois niveaux, où qu'ils soient rangés (media/, embeddings/,
//           Pictures/, Object N) ; archive TOUJOURS réécrite (`zip_neutre.rs`), sans les dates,
//           commentaires et identifiants que son logiciel d'origine attache à chaque entrée.
//
// DEUX POINTS D'ENTRÉE, MÊME CONTRAT :
// - `prepare(path)`      : chemin FICHIER (envoi de fichier, glisser-déposer).
// - `prepare_bytes(data)`: chemin IMAGE INLINE du chat (🖼️ et Ctrl+V), qui n'expose aucun
//           chemin de fichier. MÊME couverture que `prepare` : JPEG, PNG, WebP et GIF.
//           Ce second point d'entrée manquait : coller une photo transmettait son EXIF/GPS
//           intact alors que la MÊME photo glissée était nettoyée, et le Journal restait
//           muet — donc l'utilisateur lisait l'absence de message comme « rien à nettoyer ».
//
// LIMITES ASSUMÉES (v1) :
// - Fail-open : si le nettoyage échoue ou n'est pas pris en charge, l'ORIGINAL part
//   quand même, avec un avertissement VISIBLE (ghost-meta) — on ne bloque jamais un
//   transfert, mais on ne se tait jamais non plus.
// - Un format à métadonnées sans nettoyeur est reconnu à ses octets, sous n'importe quel nom
//   (`SIGNATURES_SANS_NETTOYEUR`) ; SVG et ODF à plat, du texte XML, ne le sont que par l'extension.
// - Un élément incorporé sans nettoyeur (photo TIFF, vidéo, son OGG, dessin SVG, objet OLE) ou qui
//   ne se laisse ni lire ni nettoyer garde ses métadonnées : le document est nettoyé autour, et l'utilisateur
//   prévenu (`CopieNettoyee::reserve`). Même chose pour les parties qu'on ne modifie pas faute de
//   pouvoir vérifier sans Office que le document s'ouvre encore : réglages d'imprimante
//   (printerSettings), auteurs des modifications d'une présentation (ppt/changesInfos), modèle
//   attaché par chemin (attachedTemplate), versions antérieures d'un ODF (Versions/), et pour les
//   parties chiffrées d'un ODF protégé par mot de passe. Seuls BMP, WMF, et EMF/SVM sans photo
//   incorporée passent sans avertissement : un EMF+ de GDI+ peut garder la photo d'origine entière.
// - Un document signé (OOXML ou ODF) n'est pas réécrit : la signature deviendrait invalide. Il part
//   tel quel, avec l'avertissement, comme un PDF signé.
// - La vignette de première page est nettoyée de ses métadonnées, pas de son contenu : elle montre
//   toujours la première page.
// - On nettoie les MÉTADONNÉES, pas le CONTENU : commentaires/révisions/auteurs dans
//   le corps d'un docx (word/comments.xml, people.xml), annotations et XMP par page
//   d'un PDF, texte incrusté — c'est du contenu que l'utilisateur peut vouloir
//   transmettre ; le modifier serait de l'altération silencieuse.
// - Le NOM du fichier part tel quel (comportement historique de l'app) : le nom est
//   souvent lui-même une métadonnée — à l'utilisateur de renommer avant envoi.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::zip_neutre::ZipNeutre;

/// Taille max. d'un fichier chargé EN MÉMOIRE pour nettoyage (images, audio, docs).
const MAX_IN_MEMORY: u64 = 256 * 1024 * 1024;
/// Plafond SPÉCIFIQUE au PDF, bien plus bas que MAX_IN_MEMORY (deflate-bomb) :
/// lopdf::Document::load DÉCOMPRESSE les object/xref streams pour parser. Un PDF
/// hostile de quelques centaines de Ko (streams FlateDecode à très fort taux, ou
/// imbriqués) peut allouer plusieurs Go → en Rust l'échec d'allocation ABORTE le
/// process entier (un catch_unwind ne rattrape pas un OOM). On préfère un Skipped
/// VISIBLE au-delà du seuil plutôt qu'un crash silencieux du transfert.
const MAX_PDF: u64 = 64 * 1024 * 1024;
/// Taille max. d'une vidéo recopiée pour patch (copie disque, pas de chargement RAM).
const MAX_MP4_COPY: u64 = 2 * 1024 * 1024 * 1024;
/// Âge au-delà duquel une copie nettoyée ORPHELINE (coupure de courant en plein envoi) est
/// purgée. Sous Windows, une copie en cours d'envoi refuse d'être supprimée (`CopieNettoyee`) :
/// les 10 min couvrent seulement le temps de l'écrire. Ailleurs, rien ne la protège : 24 h, car un
/// envoi de GROUPE attend l'accord du pair sans limite et les tranches la rouvrent par chemin.
const TEMP_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(if cfg!(windows) { 600 } else { 24 * 3600 });
/// Garde-fou contre les structures pathologiques (nombre max d'atomes MP4 parcourus).
const MAX_BOXES: usize = 65_536;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Copie nettoyée, en clair dans %TEMP% : elle n'existe que le temps de l'envoi (couche 7).
/// Lâcher la valeur la supprime. Sous Windows, la poignée (`FILE_FLAG_DELETE_ON_CLOSE`) la fait
/// aussi supprimer par le système si l'app est tuée, et interdit à un autre de la modifier.
pub struct CopieNettoyee {
    chemin: PathBuf,
    /// Ce qui garde ses métadonnées (éléments incorporés, parties chiffrées) : à dire à l'utilisateur.
    pub reserve: Reserve,
    /// Absente si la copie n'a pas pu être rouverte : `Drop` la supprime quand même.
    poignee: Option<fs::File>,
}

impl CopieNettoyee {
    fn garder(chemin: PathBuf) -> Self {
        #[cfg(windows)]
        let poignee = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_READ};
            fs::OpenOptions::new().access_mode(DELETE).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_DELETE_ON_CLOSE).open(&chemin).ok()
        };
        #[cfg(not(windows))]
        let poignee = None;
        Self { chemin, reserve: Reserve::default(), poignee }
    }
}

impl AsRef<Path> for CopieNettoyee {
    fn as_ref(&self) -> &Path {
        &self.chemin
    }
}

impl Drop for CopieNettoyee {
    fn drop(&mut self) {
        drop(self.poignee.take());
        let _ = fs::remove_file(&self.chemin); // déjà supprimée avec la poignée, en général
    }
}

/// Résultat de la préparation d'un fichier avant envoi.
pub enum Prep {
    /// Copie nettoyée écrite dans le dossier temporaire : c'est ELLE qu'il faut lire.
    Cleaned(CopieNettoyee),
    /// Rien à changer : pas de métadonnées trouvées, ou format qui n'en porte pas.
    Untouched,
    /// Format à métadonnées CONNU mais non nettoyable (raison) : original + avertir.
    Skipped(&'static str),
    /// Nettoyage tenté mais échoué (raison) : original + avertir.
    Failed(String),
}

/// Prépare un fichier pour l'envoi : purge les vieilles copies, route selon
/// l'extension, écrit la copie nettoyée. BLOQUANT (à appeler via spawn_blocking).
pub fn prepare(path: &Path) -> Prep {
    match router(path) {
        // Le texte d'un échec peut citer un nom d'entrée choisi par l'auteur du document.
        Prep::Failed(e) => Prep::Failed(assainir_texte(&e)),
        r => r,
    }
}

fn router(path: &Path) -> Prep {
    gc_temp();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let size = match fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => return Prep::Failed(format!("lecture: {e}")),
    };
    if extension_document(&ext) {
        // Un docx protégé par mot de passe est un conteneur OLE chiffré, pas un ZIP.
        return match sniff_magic(path) {
            Some(Magic::Ole) => Prep::Skipped(OLE_SANS_NETTOYEUR),
            _ => clean_zip_doc(path, size),
        };
    }
    match ext.as_str() {
        "jpg" | "jpeg" | "jfif" | "jpe" | "jfi" | "jif" => {
            clean_in_memory(path, size, clean_jpeg)
        }
        "png" => clean_in_memory(path, size, clean_png),
        "webp" => clean_in_memory(path, size, clean_webp),
        "gif" => clean_in_memory(path, size, clean_gif),
        "wav" => clean_in_memory(path, size, clean_wav),
        // Un MP3 peut commencer sans signature connue : son nettoyeur cherche ses étiquettes aux deux
        // bouts. Tout autre format reconnu suit ses octets (dernière branche), malgré ce nom.
        "mp3" if matches!(sniff_magic(path), None | Some(Magic::Mp3)) => clean_in_memory(path, size, clean_mp3),
        "mp4" | "m4a" | "m4v" | "mov" | "3gp" => clean_mp4_file(path, size),
        "pdf" => clean_pdf_file(path, size),
        // Métadonnées présentes mais nettoyage non implémenté : prévenir, ne pas se taire.
        // (heic/heif = photos iPhone : EXIF/GPS complet ; RAW constructeurs ; conteneurs
        // vidéo à tags ; formats bureautiques hérités ; svg = XML avec commentaires.)
        // `hif` = HEIF des boîtiers Fujifilm/Canon ; `heics`/`heifs`/`avifs` = séquences.
        "heic" | "heif" | "hif" | "heics" | "heifs" | "avifs" | "tif" | "tiff" | "avi" | "mkv" | "webm" | "flac" | "ogg"
        | "opus" | "aac" | "wma" | "wmv" | "doc" | "xls" | "ppt" | "rtf" | "dng" | "cr2"
        | "cr3" | "nef" | "arw" | "orf" | "rw2" | "raf" | "avif" | "jxl" | "svg" | "mts"
        | "m2ts" | "mpg" | "mpeg" | "flv" | "3g2" | "mka" | "m4b" | "fodt" | "fods" | "fodp" | "fodg" => {
            Prep::Skipped("format à métadonnées non nettoyable pour l'instant")
        }
        // Extension inconnue/absente : ne pas se fier à l'extension SEULE (un JPEG en
        // .dat, en .jpg_large ou sans extension emporterait son GPS silencieusement —
        // exactement l'« échec silencieux » que le contrat interdit). Sniffer les magic
        // bytes des formats supportés ; router vers le bon nettoyeur, ou rester VISIBLE.
        _ => match sniff_magic(path) {
            Some(Magic::Heif) => Prep::Skipped(HEIF_NON_NETTOYABLE),
            Some(Magic::SansNettoyeur) => Prep::Skipped(FORMAT_SANS_NETTOYEUR),
            Some(Magic::Ole) => Prep::Skipped(OLE_SANS_NETTOYEUR),
            Some(Magic::Jpeg) => clean_in_memory(path, size, clean_jpeg),
            Some(Magic::Png) => clean_in_memory(path, size, clean_png),
            Some(Magic::Webp) => clean_in_memory(path, size, clean_webp),
            Some(Magic::Gif) => clean_in_memory(path, size, clean_gif),
            Some(Magic::Wav) => clean_in_memory(path, size, clean_wav),
            Some(Magic::Mp3) => clean_in_memory(path, size, clean_mp3),
            Some(Magic::Mp4) => clean_mp4_file(path, size),
            Some(Magic::Pdf) => clean_pdf_file(path, size),
            // ZIP sous une autre extension (docx renommé, .dotm, .ott, simple archive) : le genre
            // se lit dans l'archive ; ni OOXML ni ODF, il part avec un avertissement visible.
            Some(Magic::Zip) => clean_zip_doc(path, size),
            None => Prep::Untouched,
        },
    }
}

/// Résultat du nettoyage d'une image de chat fournie sous forme d'OCTETS.
/// Pendant de `Prep`, sans chemin : un `File` issu du sélecteur ou du presse-papiers
/// n'expose aucun chemin de fichier, il n'y a donc pas de copie temporaire à écrire.
pub enum BytesPrep {
    /// Octets nettoyés : ce sont EUX qu'il faut envoyer.
    Cleaned(Vec<u8>),
    /// Aucune métadonnée trouvée : envoyer les octets d'origine.
    Untouched,
    /// Format porteur de métadonnées CONNU mais non nettoyable : envoyer + avertir.
    Skipped(&'static str),
    /// Nettoyage tenté mais échoué : envoyer + avertir.
    Failed(String),
}

/// Nettoie une image de chat inline à partir de ses octets. BLOQUANT (spawn_blocking).
///
/// Le format est déduit des MAGIC BYTES et jamais du mime déclaré par la WebView :
/// ce mime vient de `File.type`, c'est-à-dire du système de fichiers du poste, il est
/// donc renommable et ne prouve rien. Même couverture que `prepare` : JPEG, PNG, WebP, GIF.
///
/// Contrat identique au chemin fichier : on n'échoue JAMAIS l'envoi pour un nettoyage
/// raté, mais on ne se tait jamais non plus (cf. LIMITES ASSUMÉES en tête de module).
pub fn prepare_bytes(data: &[u8]) -> BytesPrep {
    if data.len() as u64 > MAX_IN_MEMORY {
        return BytesPrep::Skipped("trop volumineux pour le nettoyage");
    }
    let cleaner: Cleaner = match sniff_bytes(data) {
        Some(Magic::Jpeg) => clean_jpeg,
        Some(Magic::Png) => clean_png,
        Some(Magic::Webp) => clean_webp,
        Some(Magic::Gif) => clean_gif,
        _ => return BytesPrep::Skipped("format d'image non reconnu"),
    };
    match cleaner(data) {
        Ok(None) => BytesPrep::Untouched,
        Ok(Some(v)) => BytesPrep::Cleaned(v),
        Err(e) => BytesPrep::Failed(e),
    }
}

/// Formats détectés par magic bytes quand l'extension ne dit rien de fiable.
enum Magic {
    Jpeg,
    Png,
    Webp,
    Gif,
    Wav,
    Mp3,
    Mp4,
    /// ISO-BMFF d'IMAGE (HEIF/HEIC, AVIF) : même `ftyp` qu'un MP4, mais sa boîte `meta` de
    /// premier niveau décrit l'image elle-même. Le nettoyeur MP4 la mettrait à zéro.
    Heif,
    Pdf,
    Zip,
    /// Format porteur de métadonnées RECONNU par son contenu mais sans nettoyeur : ceux de
    /// `SIGNATURES_SANS_NETTOYEUR`, AVI, AIFF, et le CR3 de Canon (ftyp `crx `, dont l'EXIF/GPS vit
    /// dans `moov/uuid` que le nettoyeur MP4 ignore). Audit 2026-11 : ces fichiers, sans extension
    /// connue, partaient sans le moindre événement ou étaient annoncés « nettoyés » alors que leur
    /// GPS restait (CR3).
    SansNettoyeur,
    /// Conteneur OLE (D0 CF 11 E0) : ancien format Office (.doc, .xls, .ppt, .pps, .dot, .msg…), ou
    /// document OOXML protégé par mot de passe. Auteur, société, dates : aucun nettoyeur.
    Ole,
}

const OLE_SANS_NETTOYEUR: &str = "ancien format Office ou document protégé par mot de passe : métadonnées non nettoyables pour l'instant";

const FORMAT_SANS_NETTOYEUR: &str = "format à métadonnées (photo TIFF/RAW, JPEG XL ou PSD, vidéo AVI, MKV/WebM, WMV, FLV ou MPEG, \
    son FLAC, OGG, WMA, AIFF ou WAV RF64, texte RTF) non nettoyable pour l'instant";

/// Débuts de fichier des formats porteurs de métadonnées et sans nettoyeur. Sans eux, le même fichier
/// partait en silence dès que son nom ne disait pas son format.
const SIGNATURES_SANS_NETTOYEUR: &[&[u8]] = &[
    // TIFF et BigTIFF (II/MM), conteneurs EXIF de la plupart des RAW ; RAW Panasonic, Olympus, Fujifilm.
    b"II*\0", b"MM\0*", b"II+\0", b"MM\0+", b"IIU\0", b"IIRO\x08\0\0\0", b"IIRS\x08\0\0\0", b"MMOR\0\0\0\x08", b"FUJIFILMCCD-RAW",
    // RAW des anciens Canon (CRW), Minolta, Sigma.
    b"II\x1A\0\0\0HEAPCCDR", b"\0MRM", b"FOVb",
    // JPEG XL (conteneur), PSD.
    b"\0\0\0\x0CJXL \r\n\x87\n", b"8BPS",
    // MKV/WebM/MKA, WMV et WMA, FLV, MPEG (multiplexé, puis vidéo seule).
    b"\x1A\x45\xDF\xA3", b"\x30\x26\xB2\x75\x8E\x66\xCF\x11", b"FLV\x01", b"\0\0\x01\xBA", b"\0\0\x01\xB3",
    // FLAC, OGG et Opus, WAV de plus de 4 Go ; RTF.
    b"fLaC", b"OggS", b"RF64\xFF\xFF\xFF\xFFWAVE", b"BW64\xFF\xFF\xFF\xFFWAVE", b"{\\rtf",
];

const HEIF_NON_NETTOYABLE: &str = "HEIF/AVIF : métadonnées non nettoyables pour l'instant";

/// Marques ISO-BMFF d'un conteneur d'IMAGE (HEIF/HEIC, séquences, AVIF).
const MARQUES_HEIF: [&[u8; 4]; 12] = [
    b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs", b"mif1", b"msf1",
    b"avif", b"avis",
];

/// Ces octets de tête sont-ils la boîte `ftyp` d'un HEIF/AVIF (marque majeure OU compatible) ?
///
/// RÉGRESSION CORRIGÉE (reproduite : experiences-audit-2026-09-22, `heif`) : tout fichier
/// `....ftyp` partait au nettoyeur MP4 sans que la marque soit lue. Une photo HEIF à extension
/// inconnue — `.HIF` des boîtiers Fujifilm/Canon, ou sans extension — voyait sa boîte `meta`
/// (la table des items, indispensable au décodage) renommée `free` et mise à zéro : image
/// DÉTRUITE, livrée avec « 🧹 Métadonnées retirées ». La règle « pas de nettoyeur MP4 sur un
/// HEIF » n'était tenue que par l'extension.
fn ftyp_est_heif(h: &[u8]) -> bool {
    if h.len() < 12 || &h[4..8] != b"ftyp" {
        return false;
    }
    let est_heif = |m: &[u8]| MARQUES_HEIF.iter().any(|x| &x[..] == m);
    if est_heif(&h[8..12]) {
        return true;
    }
    // Marques compatibles : de l'octet 16 (après la version mineure) à la fin de la boîte.
    let fin = (u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize).min(h.len());
    let mut i = 16;
    while i + 4 <= fin {
        if est_heif(&h[i..i + 4]) {
            return true;
        }
        i += 4;
    }
    false
}

/// Octets de tête lus pour reconnaître un format : assez pour la liste des marques
/// compatibles d'une boîte `ftyp`.
const SNIFF_LEN: usize = 64;

/// Renifle les premiers octets pour reconnaître un format porteur de métadonnées.
fn sniff_magic(path: &Path) -> Option<Magic> {
    let mut f = fs::File::open(path).ok()?;
    let mut buf = [0u8; SNIFF_LEN];
    let n = f.read(&mut buf).ok()?;
    sniff_bytes(&buf[..n])
}

/// Même reconnaissance, mais sur des octets déjà en mémoire (chat inline : un `File`
/// du presse-papiers ou du sélecteur n'expose AUCUN chemin). Un seul jeu de règles
/// pour les deux chemins — les dupliquer serait la garantie qu'ils divergent.
fn sniff_bytes(h: &[u8]) -> Option<Magic> {
    if h.len() >= 2 && h[0] == 0xFF && h[1] == 0xD8 {
        return Some(Magic::Jpeg); // FFD8 (JPEG SOI)
    }
    if h.len() >= 8 && h[..8] == PNG_SIG {
        return Some(Magic::Png);
    }
    if h.len() >= 6 && (&h[..6] == b"GIF87a" || &h[..6] == b"GIF89a") {
        return Some(Magic::Gif);
    }
    if h.len() >= 12 && &h[..4] == b"RIFF" {
        let form = &h[8..12];
        if form == b"WEBP" {
            return Some(Magic::Webp);
        }
        if form == b"WAVE" {
            return Some(Magic::Wav);
        }
        if form == b"AVI " {
            return Some(Magic::SansNettoyeur);
        }
        return None;
    }
    if h.len() >= 5 && &h[..5] == b"%PDF-" {
        return Some(Magic::Pdf);
    }
    if h.len() >= 4 && &h[..4] == b"PK\x03\x04" {
        return Some(Magic::Zip);
    }
    if h.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Some(Magic::Ole);
    }
    if h.len() >= 8 && &h[4..8] == b"ftyp" {
        if h.len() >= 12 && &h[8..12] == b"crx " {
            return Some(Magic::SansNettoyeur); // Canon CR3 : photo, pas une vidéo
        }
        return Some(if ftyp_est_heif(h) { Magic::Heif } else { Magic::Mp4 });
    }
    // Film QuickTime sans `ftyp` : un autre atome vient d'abord. « free », « skip » et « wide » sont aussi des
    // mots : dans un texte, la taille qui les précède dépasserait 16 Mio.
    if h.len() >= 8 && (matches!(&h[4..8], b"moov" | b"mdat") || h[0] == 0 && matches!(&h[4..8], b"wide" | b"free" | b"skip" | b"pnot")) {
        return Some(Magic::Mp4);
    }
    // Transport MPEG (.ts, et .mts des caméscopes, où 4 octets précèdent chaque paquet) : le premier
    // paquet est une table, PID 0 ou 17.
    let paquet_ts = |o: usize| h.len() >= o + 4 && h[o..o + 2] == *b"G@" && matches!(h[o + 2], 0 | 17) && h[o + 3] >> 4 == 1;
    if SIGNATURES_SANS_NETTOYEUR.iter().any(|s| h.starts_with(s)) || paquet_ts(0) || paquet_ts(4) {
        return Some(Magic::SansNettoyeur);
    }
    if h.len() >= 12 && &h[..4] == b"FORM" && (&h[8..12] == b"AIFF" || &h[8..12] == b"AIFC") {
        return Some(Magic::SansNettoyeur);
    }
    if h.len() >= 3 && &h[..3] == b"ID3" {
        return Some(Magic::Mp3);
    }
    // Trame MPEG audio nue (sync 11 bits) : FF Ex/Fx — MP3 sans tag ID3 en tête.
    if h.len() >= 2 && h[0] == 0xFF && (h[1] & 0xE0) == 0xE0 {
        return Some(Magic::Mp3);
    }
    None
}

// ---- Copies temporaires ----

fn temp_dir() -> PathBuf {
    std::env::temp_dir().join("ghostlink-clean")
}

fn temp_path(orig: &Path) -> PathBuf {
    let dir = temp_dir();
    let _ = fs::create_dir_all(&dir);
    let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let ext = orig.extension().and_then(|e| e.to_str()).unwrap_or("bin");
    // pid dans le nom : %TEMP%/ghostlink-clean est partagé entre instances de l'app,
    // et TEMP_SEQ redémarre à 1 par processus — sans pid, collision possible.
    let pid = std::process::id();
    dir.join(format!("clean-{pid}-{ts}-{n}.{ext}"))
}

/// Purge les copies nettoyées orphelines : une coupure de courant, ou une version d'avant
/// `CopieNettoyee`, les laisse sur le disque. Appelée avant chaque préparation et au démarrage.
pub fn gc_temp() {
    if let Ok(rd) = fs::read_dir(temp_dir()) {
        for e in rd.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|age| age > TEMP_MAX_AGE)
                .unwrap_or(false);
            if old {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// Saute une suite de sous-blocs GIF `[len][data]…` terminée par un octet nul.
/// Renvoie l'index JUSTE APRÈS le terminateur.
fn gif_skip_subblocks(data: &[u8], mut i: usize) -> Result<usize, String> {
    loop {
        if i >= data.len() {
            return Err("GIF: sous-bloc tronqué".into());
        }
        let n = data[i] as usize;
        i += 1;
        if n == 0 {
            return Ok(i);
        }
        i = i.checked_add(n).ok_or("GIF: sous-bloc hors limites")?;
        if i > data.len() {
            return Err("GIF: sous-bloc tronqué".into());
        }
    }
}

/// Taille d'une table de couleurs GIF d'après l'octet « packed » du descripteur.
fn gif_table_size(packed: u8) -> usize {
    3usize << ((packed & 0x07) + 1) // 3 octets × 2^(N+1) entrées
}

/// GIF : retire les extensions de COMMENTAIRE (0xFE), de TEXTE (0x01) et d'APPLICATION
/// non essentielles (XMP d'Adobe, profils ICC, tags d'éditeur…), puis tronque tout ce qui
/// suit le trailer — même piège que le trailer JPEG, on peut y cacher une charge utile.
///
/// GARDE IMPÉRATIVEMENT, sous peine de casser l'image :
/// - `0xF9` Graphic Control Extension : durée d'affichage et transparence de CHAQUE image.
///   La retirer transforme une animation en diaporama instantané.
/// - Application Extension `NETSCAPE2.0` / `ANIMEXTS1.0` : compteur de boucles. La retirer
///   fait jouer l'animation UNE seule fois au lieu de boucler — le défaut le plus visible
///   qu'un « nettoyage » de GIF puisse introduire.
fn clean_gif(data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if data.len() < 13 || (&data[..6] != b"GIF87a" && &data[..6] != b"GIF89a") {
        return Err("GIF: en-tête invalide".into());
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[..13]); // en-tête + Logical Screen Descriptor
    let mut i = 13usize;
    if data[10] & 0x80 != 0 {
        // Table de couleurs globale
        let fin = i
            .checked_add(gif_table_size(data[10]))
            .ok_or("GIF: table globale hors limites")?;
        if fin > data.len() {
            return Err("GIF: table globale tronquée".into());
        }
        out.extend_from_slice(&data[i..fin]);
        i = fin;
    }
    let mut change = false;
    loop {
        if i >= data.len() {
            return Err("GIF: fin inattendue (trailer manquant)".into());
        }
        match data[i] {
            0x3B => {
                out.push(0x3B);
                if i + 1 < data.len() {
                    change = true; // charge utile cachée après le trailer
                }
                break;
            }
            0x21 => {
                if i + 1 >= data.len() {
                    return Err("GIF: extension tronquée".into());
                }
                let label = data[i + 1];
                let debut = i;
                let apres_label = i + 2;
                let garder = match label {
                    0xF9 => true, // timing / transparence — vital
                    0xFE | 0x01 => false, // commentaire, texte : métadonnées
                    0xFF => {
                        // Extension d'application : bloc d'identification de 11 octets.
                        apres_label < data.len()
                            && data[apres_label] == 11
                            && apres_label + 12 <= data.len()
                            && matches!(
                                &data[apres_label + 1..apres_label + 9],
                                b"NETSCAPE" | b"ANIMEXTS"
                            )
                    }
                    _ => false, // label inconnu : on ne le propage pas
                };
                let fin = gif_skip_subblocks(data, apres_label)?;
                if garder {
                    out.extend_from_slice(&data[debut..fin]);
                } else {
                    change = true;
                }
                i = fin;
            }
            0x2C => {
                // Descripteur d'image : 10 octets, puis table locale optionnelle,
                // puis taille de code LZW, puis les sous-blocs de données.
                let debut = i;
                if i + 10 > data.len() {
                    return Err("GIF: descripteur d'image tronqué".into());
                }
                let packed = data[i + 9];
                let mut j = i + 10;
                if packed & 0x80 != 0 {
                    j = j
                        .checked_add(gif_table_size(packed))
                        .ok_or("GIF: table locale hors limites")?;
                    if j > data.len() {
                        return Err("GIF: table locale tronquée".into());
                    }
                }
                if j >= data.len() {
                    return Err("GIF: données d'image tronquées".into());
                }
                j += 1; // LZW minimum code size
                let fin = gif_skip_subblocks(data, j)?;
                out.extend_from_slice(&data[debut..fin]);
                i = fin;
            }
            b => return Err(format!("GIF: bloc inconnu 0x{b:02X}")),
        }
    }
    Ok(if change { Some(out) } else { None })
}

type Cleaner = fn(&[u8]) -> Result<Option<Vec<u8>>, String>;

fn clean_in_memory(path: &Path, size: u64, f: Cleaner) -> Prep {
    if size > MAX_IN_MEMORY {
        return Prep::Skipped("trop volumineux pour le nettoyage");
    }
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => return Prep::Failed(format!("lecture: {e}")),
    };
    match f(&data) {
        Ok(None) => Prep::Untouched,
        Ok(Some(bytes)) => {
            let tmp = temp_path(path);
            match fs::write(&tmp, &bytes) {
                Ok(()) => Prep::Cleaned(CopieNettoyee::garder(tmp)),
                Err(e) => {
                    // Écriture partielle (disque plein) : ne pas laisser d'orphelin
                    // jusqu'à la purge — cohérent avec les chemins MP4/PDF/ZIP.
                    let _ = fs::remove_file(&tmp);
                    Prep::Failed(format!("écriture temporaire: {e}"))
                }
            }
        }
        Err(e) => Prep::Failed(e),
    }
}

// ---- JPEG ----

/// Filtre les segments : garde JFIF (APP0), ICC (APP2 « ICC_PROFILE »), Adobe (APP14)
/// et tout le nécessaire au décodage ; jette EXIF/XMP (APP1), IPTC (APP13), les autres
/// APPn et les commentaires — Y COMPRIS entre les scans d'un JPEG progressif. Tronque
/// après EOI (les « motion photos » Samsung/Google y cachent une vidéo géolocalisée).
/// NB : retirer l'EXIF retire aussi le drapeau d'orientation — certaines photos
/// s'afficheront « couchées » chez le destinataire, prix assumé de la suppression du GPS.
fn clean_jpeg(d: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if d.len() < 4 || d[0] != 0xFF || d[1] != 0xD8 {
        return Err("pas un JPEG".into());
    }
    let mut out = Vec::with_capacity(d.len());
    out.extend_from_slice(&d[..2]);
    let mut i = 2usize;
    let mut changed = false;
    let mut in_scan = false;
    loop {
        if in_scan {
            // Flux entropique : copier jusqu'au prochain VRAI marqueur — 0xFF suivi
            // d'autre chose que 0x00 (stuffing), D0-D7 (RST) ou 0xFF (bourrage).
            let mut k = i;
            while k < d.len() {
                if d[k] == 0xFF && k + 1 < d.len() {
                    let m = d[k + 1];
                    if m != 0x00 && m != 0xFF && !(0xD0..=0xD7).contains(&m) {
                        break;
                    }
                }
                k += 1;
            }
            out.extend_from_slice(&d[i..k]);
            if k >= d.len() {
                break; // pas d'EOI : fichier copié tel quel
            }
            i = k;
            in_scan = false;
            continue;
        }
        if i + 1 >= d.len() {
            out.extend_from_slice(&d[i.min(d.len())..]);
            break;
        }
        if d[i] != 0xFF {
            return Err("structure JPEG invalide".into());
        }
        // Octets de bourrage 0xFF répétés avant le marqueur.
        let mut j = i;
        while j + 1 < d.len() && d[j + 1] == 0xFF {
            j += 1;
        }
        if j + 1 >= d.len() {
            // Fichier se terminant en plein bourrage : lire d[j+1] paniquerait.
            return Err("marqueur JPEG tronqué".into());
        }
        let marker = d[j + 1];
        if marker == 0xD9 {
            out.extend_from_slice(&d[i..j + 2]);
            if j + 2 < d.len() {
                changed = true; // données après EOI : coupées
            }
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&d[i..j + 2]);
            i = j + 2;
            continue;
        }
        if j + 3 >= d.len() {
            return Err("segment JPEG tronqué".into());
        }
        let len = u16::from_be_bytes([d[j + 2], d[j + 3]]) as usize;
        if len < 2 || j + 2 + len > d.len() {
            return Err("longueur de segment JPEG invalide".into());
        }
        let seg_end = j + 2 + len;
        let keep = match marker {
            0xE0 => true,                                             // APP0 JFIF
            0xE2 => d[j + 4..seg_end].starts_with(b"ICC_PROFILE\0"),  // profil couleur
            0xEE => true,                                             // APP14 Adobe
            0xE1 | 0xE3..=0xED | 0xEF | 0xFE => false, // EXIF/XMP, APPn, IPTC, COM
            _ => true,                                 // DQT/DHT/SOF/DRI/DNL/…
        };
        if keep {
            out.extend_from_slice(&d[i..seg_end]);
        } else {
            changed = true;
        }
        i = seg_end;
        if marker == 0xDA {
            in_scan = true; // l'en-tête de scan est copié, le flux entropique suit
        }
    }
    Ok(if changed { Some(out) } else { None })
}

// ---- PNG ----

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

/// Liste BLANCHE : chunks critiques (IHDR/PLTE/IDAT/IEND) + auxiliaires utiles au
/// rendu (transparence, couleur, APNG). Tout le reste est jeté — textes
/// (tEXt/zTXt/iTXt), horodatage (tIME), eXIf, et les chunks PRIVÉS (iDOT Apple,
/// prVW Fireworks, inconnus…) qui sont autant de canaux de métadonnées. Les chunks
/// auxiliaires sont ignorables par les décodeurs : les jeter ne casse pas l'affichage.
fn clean_png(d: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if d.len() < 8 || d[..8] != PNG_SIG {
        return Err("pas un PNG".into());
    }
    let mut out = Vec::with_capacity(d.len());
    out.extend_from_slice(&d[..8]);
    let mut i = 8usize;
    let mut changed = false;
    while i + 12 <= d.len() {
        let len = u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize;
        let typ: [u8; 4] = d[i + 4..i + 8].try_into().unwrap();
        let total = match len.checked_add(12) {
            Some(t) if i + t <= d.len() => t,
            _ => return Err("chunk PNG tronqué".into()),
        };
        let keep = matches!(
            &typ,
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS" | b"gAMA" | b"cHRM"
                | b"sRGB" | b"iCCP" | b"sBIT" | b"bKGD" | b"pHYs" | b"hIST" | b"sPLT"
                | b"acTL" | b"fcTL" | b"fdAT"
        );
        if keep {
            out.extend_from_slice(&d[i..i + total]);
        } else {
            changed = true;
        }
        i += total;
        if &typ == b"IEND" {
            if i < d.len() {
                changed = true; // données après IEND : coupées
            }
            break;
        }
    }
    Ok(if changed { Some(out) } else { None })
}

// ---- RIFF (WebP + WAV) ----

fn clean_webp(d: &[u8]) -> Result<Option<Vec<u8>>, String> {
    clean_riff(d, false)
}
fn clean_wav(d: &[u8]) -> Result<Option<Vec<u8>>, String> {
    clean_riff(d, true)
}

fn clean_riff(d: &[u8], wav: bool) -> Result<Option<Vec<u8>>, String> {
    if d.len() < 12 || &d[..4] != b"RIFF" {
        return Err("pas un conteneur RIFF".into());
    }
    let form = &d[8..12];
    if (wav && form != b"WAVE") || (!wav && form != b"WEBP") {
        return Err("type RIFF inattendu".into());
    }
    let mut kept: Vec<(usize, usize)> = Vec::new(); // (début, taille totale) des chunks gardés
    let mut i = 12usize;
    let mut changed = false;
    while i + 8 <= d.len() {
        let id: [u8; 4] = d[i..i + 4].try_into().unwrap();
        let sz = u32::from_le_bytes(d[i + 4..i + 8].try_into().unwrap()) as usize;
        if i + 8 + sz > d.len() {
            return Err("chunk RIFF tronqué".into());
        }
        // total avec octet de bourrage (sauf s'il manque en toute fin de fichier)
        let total = (8 + sz + (sz & 1)).min(d.len() - i);
        let drop = if wav {
            match &id {
                b"LIST" => sz >= 4 && &d[i + 8..i + 12] == b"INFO",
                b"id3 " | b"ID3 " | b"bext" | b"iXML" | b"axml" | b"aXML" | b"_PMX" => true,
                _ => false,
            }
        } else {
            matches!(&id, b"EXIF" | b"XMP ")
        };
        if drop {
            changed = true;
        } else {
            kept.push((i, total));
        }
        i += total;
    }
    if !changed {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(d.len());
    out.extend_from_slice(b"RIFF\0\0\0\0");
    out.extend_from_slice(form);
    for (start, total) in kept {
        out.extend_from_slice(&d[start..start + total]);
    }
    let riff_size = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    if !wav {
        patch_vp8x(&mut out);
    }
    Ok(Some(out))
}

/// Éteint les bits EXIF (0x08) et XMP (0x04) du VP8X — sinon un décodeur strict
/// chercherait des chunks qui n'existent plus.
fn patch_vp8x(buf: &mut [u8]) {
    let mut i = 12usize;
    while i + 8 <= buf.len() {
        let sz = u32::from_le_bytes(buf[i + 4..i + 8].try_into().unwrap()) as usize;
        if &buf[i..i + 4] == b"VP8X" && sz >= 1 && i + 8 < buf.len() {
            buf[i + 8] &= !(0x08 | 0x04);
            return;
        }
        i += 8 + sz + (sz & 1);
    }
}

// ---- MP3 ----

fn clean_mp3(d: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut start = 0usize;
    let mut end = d.len();
    let mut changed = false;
    // ID3v2 en tête : 10 octets d'en-tête + taille « syncsafe » (+ pied éventuel). Il y en a parfois deux.
    while d.len() >= start + 10 && d[start..].starts_with(b"ID3") {
        let h = &d[start..start + 10];
        if h[6] | h[7] | h[8] | h[9] >= 0x80 {
            return Err("taille ID3v2 invalide".into());
        }
        let sz = ((h[6] as usize) << 21)
            | ((h[7] as usize) << 14)
            | ((h[8] as usize) << 7)
            | (h[9] as usize);
        let mut total = 10 + sz;
        if h[5] & 0x10 != 0 {
            total += 10; // pied ID3v2.4
        }
        if total > d.len() - start {
            return Err("ID3v2 tronqué".into());
        }
        start += total;
        changed = true;
    }
    // Un FLAC peut porter une étiquette ID3 : sans elle, il garde les siennes, et n'est pas « nettoyé ».
    if !matches!(sniff_bytes(&d[start..]), None | Some(Magic::Mp3)) {
        return Err("ce n'est pas un MP3 derrière son étiquette ID3".into());
    }
    // ID3v1 en queue : 128 octets commençant par « TAG ».
    if end >= start + 128 && &d[end - 128..end - 125] == b"TAG" {
        end -= 128;
        changed = true;
    }
    // APEv2 en queue : pied « APETAGEX » de 32 octets.
    if end >= start + 32 && &d[end - 32..end - 24] == b"APETAGEX" {
        let tag_size =
            u32::from_le_bytes(d[end - 20..end - 16].try_into().unwrap()) as usize;
        let flags = u32::from_le_bytes(d[end - 12..end - 8].try_into().unwrap());
        let total = tag_size + if flags & 0x8000_0000 != 0 { 32 } else { 0 };
        if total <= end - start {
            end -= total;
            changed = true;
        }
    }
    Ok(if changed { Some(d[start..end].to_vec()) } else { None })
}

// ---- MP4 / MOV / M4A (ISO-BMFF) ----

/// Un atome à neutraliser : (offset du début de l'atome, taille totale, taille d'en-tête).
type BoxSpan = (u64, u64, u64);

/// UUID des boxes `uuid` contenant du XMP (Adobe Premiere/After Effects, caméras) :
/// BE7ACFCB-97A9-42E8-9C71-999491E3AFAC — souvent GPS, auteur, historique de montage.
const XMP_BOX_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];

/// Lit les 16 octets d'usertype d'une box `uuid` (à `pos`) et dit si c'est du XMP.
fn mp4_uuid_is_xmp(f: &mut fs::File, pos: u64) -> Result<bool, String> {
    let mut id = [0u8; 16];
    f.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
    f.read_exact(&mut id).map_err(|e| e.to_string())?;
    Ok(id == XMP_BOX_UUID)
}

fn clean_mp4_file(path: &Path, size: u64) -> Prep {
    if size > MAX_MP4_COPY {
        return Prep::Skipped("trop volumineux pour le nettoyage");
    }
    // Filet : même avec une extension vidéo (`.mp4`, `.mov`…), un HEIF/AVIF ne doit JAMAIS
    // passer par ce nettoyeur — sa boîte `meta` porte l'image elle-même (cf. ftyp_est_heif).
    match sniff_magic(path) {
        Some(Magic::Heif) => return Prep::Skipped(HEIF_NON_NETTOYABLE),
        Some(Magic::SansNettoyeur) => return Prep::Skipped(FORMAT_SANS_NETTOYEUR), // CR3, MKV… sous extension vidéo
        _ => {}
    }
    match mp4_meta_offsets(path) {
        Err(e) => Prep::Failed(e),
        Ok(spans) if spans.is_empty() => Prep::Untouched,
        Ok(spans) => {
            let tmp = temp_path(path);
            match copy_with_free_patches(path, &tmp, &spans) {
                Ok(()) => Prep::Cleaned(CopieNettoyee::garder(tmp)),
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    Prep::Failed(e)
                }
            }
        }
    }
}

/// Lit l'en-tête d'atome à `pos` : (taille totale, type, taille d'en-tête).
fn read_box_header(
    f: &mut fs::File,
    pos: u64,
    flen: u64,
) -> Result<(u64, [u8; 4], u64), String> {
    let mut hdr = [0u8; 8];
    f.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
    f.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let sz32 = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as u64;
    let typ: [u8; 4] = hdr[4..8].try_into().unwrap();
    let (total, hlen) = if sz32 == 1 {
        let mut big = [0u8; 8];
        f.read_exact(&mut big).map_err(|e| e.to_string())?;
        (u64::from_be_bytes(big), 16u64)
    } else if sz32 == 0 {
        (flen - pos, 8u64) // jusqu'à la fin du fichier
    } else {
        (sz32, 8u64)
    };
    // Soustraction saturante et non `pos + total > flen` : un largesize forgé à
    // u64::MAX ferait déborder l'addition et contournerait le contrôle de bornes.
    if total < hlen || total > flen.saturating_sub(pos) {
        return Err("atome MP4 invalide".into());
    }
    Ok((total, typ, hlen))
}

/// Atomes à neutraliser (début, taille, en-tête) : moov/udta, moov/meta,
/// moov/trak/udta, et udta/meta de premier niveau (rares).
fn mp4_meta_offsets(path: &Path) -> Result<Vec<BoxSpan>, String> {
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let flen = f.metadata().map_err(|e| e.to_string())?.len();
    let mut spans = Vec::new();
    let mut boxes = 0usize;
    let mut saw_known = false;
    let mut pos = 0u64;
    while flen.saturating_sub(pos) >= 8 {
        boxes += 1;
        if boxes > MAX_BOXES {
            return Err("structure MP4 anormale".into());
        }
        let (total, typ, hlen) = read_box_header(&mut f, pos, flen)?;
        if matches!(
            &typ,
            b"ftyp" | b"moov" | b"mdat" | b"free" | b"skip" | b"wide" | b"moof" | b"mfra"
                | b"styp" | b"sidx" | b"pdin" | b"uuid"
        ) {
            saw_known = true;
        }
        match &typ {
            b"udta" | b"meta" => spans.push((pos, total, hlen)),
            // XMP logé dans une box `uuid` top-level : même neutralisation (free +
            // zéro), offsets inchangés. On ne touche que l'UUID XMP connu, pas les
            // autres uuid (certains portent des données requises au décodage).
            b"uuid" => {
                if total >= hlen + 16 && mp4_uuid_is_xmp(&mut f, pos + hlen)? {
                    spans.push((pos, total, hlen));
                }
            }
            b"moov" => {
                collect_meta_children(&mut f, pos + hlen, pos + total, flen, 0, &mut boxes, &mut spans)?
            }
            _ => {}
        }
        pos += total; // sûr : read_box_header garantit total ≤ flen - pos
    }
    if !saw_known {
        return Err("structure MP4 non reconnue".into());
    }
    Ok(spans)
}

/// Parcourt les enfants d'un conteneur ; descend d'UN niveau dans les trak.
fn collect_meta_children(
    f: &mut fs::File,
    start: u64,
    end: u64,
    flen: u64,
    depth: u8,
    boxes: &mut usize,
    spans: &mut Vec<BoxSpan>,
) -> Result<(), String> {
    let mut pos = start;
    while end.saturating_sub(pos) >= 8 {
        *boxes += 1;
        if *boxes > MAX_BOXES {
            return Err("structure MP4 anormale".into());
        }
        let (total, typ, hlen) = read_box_header(f, pos, flen)?;
        if total > end.saturating_sub(pos) {
            return Err("atome MP4 hors de son conteneur".into());
        }
        match &typ {
            b"udta" | b"meta" => spans.push((pos, total, hlen)),
            b"trak" if depth == 0 => {
                collect_meta_children(f, pos + hlen, pos + total, flen, 1, boxes, spans)?
            }
            _ => {}
        }
        pos += total;
    }
    Ok(())
}

/// Copie le fichier puis neutralise chaque atome visé : TYPE remplacé par « free »
/// ET contenu mis à ZÉRO. Renommer seul ne suffirait pas : les lecteurs ignoreraient
/// l'atome mais les octets (GPS ©xyz, tags) resteraient physiquement dans le fichier.
/// Les tailles ne changent pas → les tables d'offsets stco/co64 restent valides.
fn copy_with_free_patches(src: &Path, dst: &Path, spans: &[BoxSpan]) -> Result<(), String> {
    fs::copy(src, dst).map_err(|e| format!("copie: {e}"))?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(dst)
        .map_err(|e| e.to_string())?;
    let zeros = vec![0u8; 64 * 1024];
    for &(pos, total, hlen) in spans {
        f.seek(SeekFrom::Start(pos + 4)).map_err(|e| e.to_string())?;
        f.write_all(b"free").map_err(|e| e.to_string())?;
        // Zéroter le contenu (après l'en-tête — le largesize éventuel doit rester).
        f.seek(SeekFrom::Start(pos + hlen)).map_err(|e| e.to_string())?;
        let mut left = total - hlen;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..n]).map_err(|e| e.to_string())?;
            left -= n as u64;
        }
    }
    Ok(())
}

// ---- PDF (lopdf) ----

/// Issue du nettoyage PDF (avant construction du Prep par l'appelant).
enum PdfOutcome {
    /// Métadonnées retirées : la copie a été écrite.
    Cleaned,
    /// Aucune métadonnée à retirer : NE PAS réécrire (voir clean_pdf_inner).
    Untouched,
    /// PDF signé numériquement : réécrire invaliderait la signature.
    Signed,
}

/// Délai du sous-processus PDF. Le plus gros fichier accepté (64 Mio) se nettoie en moins d'une
/// seconde : au-delà de ce délai, le parseur tourne en rond et l'envoi l'attendrait pour toujours
/// (audit 2026-11).
const DELAI_PDF: std::time::Duration = std::time::Duration::from_secs(60);

/// Point d'entrée du SOUS-PROCESSUS de nettoyage PDF (#12) : appelé par main.rs quand
/// l'app est relancée avec `--gl-clean-pdf <in> <out>`. Renvoie un code de sortie que
/// `clean_pdf_file` mappe vers un `Prep`. catch_unwind contient les paniques internes de
/// lopdf ; un OOM (deflate-bomb) abort ce process — le parent le traite comme Skipped.
pub fn clean_pdf_worker(in_path: &str, out_path: &str) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clean_pdf_inner(Path::new(in_path), Path::new(out_path))
    })) {
        Ok(Ok(PdfOutcome::Cleaned)) => 0,
        Ok(Ok(PdfOutcome::Untouched)) => 10,
        Ok(Ok(PdfOutcome::Signed)) => 11,
        Ok(Err(_)) => 12,
        Err(_) => 13, // panique lopdf contenue
    }
}

/// Comme `Command::status`, mais tue le processus s'il dure plus que `delai`. Son code n'est alors
/// aucun de ceux de `clean_pdf_worker` : l'appelant le traite comme un processus tué.
fn statut_sous(cmd: &mut std::process::Command, delai: std::time::Duration) -> std::io::Result<std::process::ExitStatus> {
    let mut enfant = cmd.spawn()?;
    let depart = std::time::Instant::now();
    loop {
        if let Some(statut) = enfant.try_wait()? {
            return Ok(statut);
        }
        if depart.elapsed() >= delai {
            enfant.kill()?;
            return enfant.wait();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn clean_pdf_file(path: &Path, size: u64) -> Prep {
    // Plafond PDF prudent (deflate-bomb, cf. MAX_PDF) : au-delà, Skipped VISIBLE.
    if size > MAX_PDF {
        return Prep::Skipped("PDF trop volumineux pour le nettoyage");
    }
    let tmp = temp_path(path);
    // #12 : le nettoyage lopdf tourne dans un SOUS-PROCESSUS ISOLÉ (re-exec de nous-mêmes
    // avec --gl-clean-pdf, cf. main.rs). Une deflate-bomb qui provoque un OOM (abort NON
    // rattrapable par catch_unwind) ne tue QUE ce sous-processus ; le parent renvoie alors
    // Skipped VISIBLE (métadonnées non retirées mais transfert préservé — contrat respecté).
    // Le code de sortie encode le résultat (voir clean_pdf_worker).
    let code = std::env::current_exe().ok().and_then(|exe| {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--gl-clean-pdf").arg(path.as_os_str()).arg(tmp.as_os_str());
        statut_sous(&mut cmd, DELAI_PDF).ok().map(|s| s.code())
    });
    match code {
        Some(Some(0)) => Prep::Cleaned(CopieNettoyee::garder(tmp)),
        Some(Some(10)) => {
            let _ = fs::remove_file(&tmp);
            Prep::Untouched
        }
        Some(Some(11)) => {
            let _ = fs::remove_file(&tmp);
            Prep::Skipped("PDF signé — nettoyage sauté pour préserver la signature")
        }
        Some(Some(12)) => {
            let _ = fs::remove_file(&tmp);
            Prep::Failed("PDF: illisible ou chiffré".to_string())
        }
        Some(Some(13)) => {
            let _ = fs::remove_file(&tmp);
            Prep::Failed("PDF: parseur en échec (fichier malformé)".to_string())
        }
        // Sous-processus tué (OOM/abort, délai) ou code inattendu : repli VISIBLE, transfert préservé.
        Some(_) => {
            let _ = fs::remove_file(&tmp);
            Prep::Skipped("PDF trop coûteux à décompresser — nettoyage sauté")
        }
        // Impossible de lancer le sous-processus (current_exe/spawn en échec, rare).
        //
        // Il y avait ici un repli IN-PROCESS protégé par catch_unwind. Il a été retiré :
        // catch_unwind rattrape les paniques, PAS un débordement de pile. lopdf 0.34 y était
        // exposé sur des objets profondément imbriqués, et sous Windows un débordement
        // termine le processus par STATUS_STACK_OVERFLOW — sans dépilage, donc sans
        // rattrapage possible. Le repli transformait donc un cas déjà dégradé en crash de
        // toute l'application, sur un fichier fourni par l'utilisateur. Le sous-processus
        // isolé (voir le commentaire plus haut) reste la frontière quelle que soit la
        // version de lopdf : rien ici ne suppose que la suivante n'a plus ce défaut.
        //
        // Un Skipped VISIBLE respecte le contrat du module : le transfert n'échoue pas,
        // l'utilisateur est prévenu que les métadonnées n'ont pas été retirées.
        None => {
            let _ = fs::remove_file(&tmp);
            Prep::Skipped("PDF : nettoyage isolé indisponible — métadonnées non retirées")
        }
    }
}

/// Détecte une signature numérique : /AcroForm SigFlags (bit 1 = SignaturesExist)
/// dans le catalogue, ou un objet /Type /Sig. Re-sérialiser un PDF signé casse la
/// signature — mieux vaut prévenir (Skipped) que corrompre silencieusement.
fn pdf_is_signed(doc: &lopdf::Document) -> bool {
    if let Ok(root_id) = doc.trailer.get(b"Root").and_then(|o| o.as_reference()) {
        if let Some(acro) = doc
            .get_object(root_id)
            .ok()
            .and_then(|o| o.as_dict().ok())
            .and_then(|d| d.get(b"AcroForm").ok())
        {
            // /AcroForm peut être une référence indirecte ou un dictionnaire en ligne.
            let acro_dict = acro
                .as_reference()
                .ok()
                .and_then(|id| doc.get_object(id).ok())
                .and_then(|o| o.as_dict().ok())
                .or_else(|| acro.as_dict().ok());
            if let Some(dict) = acro_dict {
                if let Ok(flags) = dict.get(b"SigFlags").and_then(|o| o.as_i64()) {
                    if flags & 1 != 0 {
                        return true;
                    }
                }
            }
        }
    }
    doc.objects.values().any(|o| {
        o.as_dict()
            .ok()
            .and_then(|d| d.get(b"Type").ok())
            .and_then(|t| t.as_name().ok())
            .map(|n| n == b"Sig")
            .unwrap_or(false)
    })
}

fn clean_pdf_inner(path: &Path, out: &Path) -> Result<PdfOutcome, String> {
    let mut doc = lopdf::Document::load(path).map_err(|e| e.to_string())?;
    if doc.trailer.get(b"Encrypt").is_ok() {
        return Err("PDF chiffré".into());
    }
    if pdf_is_signed(&doc) {
        return Ok(PdfOutcome::Signed);
    }
    // /Info (auteur, logiciel, dates), /ID (empreinte du document), /Metadata (XMP).
    // ATTENTION : retirer la RÉFÉRENCE ne suffit pas — l'OBJET resterait dans le
    // fichier sauvegardé, octets confidentiels compris. Supprimer les objets, puis
    // élaguer les orphelins (flux XMP imbriqués, etc.). On mémorise si QUELQUE CHOSE
    // a réellement été retiré : sinon on ne réécrit pas (une re-sérialisation lopdf
    // d'un PDF exotique pourrait le corrompre et serait livrée comme « Cleaned »).
    let mut changed = false;
    if let Ok(info_id) = doc.trailer.get(b"Info").and_then(|o| o.as_reference()) {
        doc.objects.remove(&info_id);
    }
    if doc.trailer.remove(b"Info").is_some() {
        changed = true;
    }
    if doc.trailer.remove(b"ID").is_some() {
        changed = true;
    }
    if let Ok(root_id) = doc.trailer.get(b"Root").and_then(|o| o.as_reference()) {
        let meta_id = doc
            .get_object(root_id)
            .ok()
            .and_then(|o| o.as_dict().ok())
            .and_then(|d| d.get(b"Metadata").ok())
            .and_then(|o| o.as_reference().ok());
        if let Some(mid) = meta_id {
            doc.objects.remove(&mid);
        }
        if let Ok(obj) = doc.get_object_mut(root_id) {
            if let Ok(dict) = obj.as_dict_mut() {
                if dict.remove(b"Metadata").is_some() {
                    changed = true;
                }
                if dict.remove(b"PieceInfo").is_some() {
                    changed = true;
                }
            }
        }
    }
    if !changed {
        return Ok(PdfOutcome::Untouched);
    }
    doc.prune_objects();
    doc.save(out).map_err(|e| e.to_string())?;
    Ok(PdfOutcome::Cleaned)
}

// ---- Documents ZIP : OOXML (docx/xlsx/pptx) et OpenDocument (odt/ods/odp) ----

#[derive(Clone, Copy)]
enum ZipDoc {
    Ooxml,
    Odf,
}

const BLANK_CORE: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>"#;
const BLANK_APP: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>"#;
const BLANK_CUSTOM: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>"#;
const BLANK_ODF_META: &str = r#"<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="1.2"><office:meta/></office:document-meta>"#;
/// Un document ODF ne range pas toutes ses métadonnées identifiantes dans `meta.xml`.
/// `settings.xml`, réécrit par LibreOffice à CHAQUE enregistrement, contient la
/// configuration d'impression du document : `PrinterName` (en entreprise, très souvent
/// le nom du service, de l'étage ou du site) et `PrinterSetup`, un blob DEVMODE base64
/// qui porte fréquemment le nom de machine ou de domaine, ainsi que `Rsid`/`RsidRoot`,
/// identifiants de suivi des modifications. Vidé en entier à la racine du document.
const BLANK_ODF_SETTINGS: &str = r#"<?xml version="1.0" encoding="UTF-8"?><office:document-settings xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0" office:version="1.2"><office:settings/></office:document-settings>"#;

/// `docMetadata/LabelInfo.xml` : étiquette de confidentialité Microsoft, avec l'identifiant de
/// l'organisation. Liste vide, permise par le schéma.
const BLANK_LABELS: &str = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata"/>"#;

const DOCUMENT_SIGNE: &str = "document signé : nettoyage sauté pour garder la signature valide";
const ZIP_SANS_NETTOYEUR: &str = "archive ZIP qui n'est ni un document Office ni un OpenDocument : son contenu n'est pas nettoyé";

/// Extensions des documents ZIP : elles désignent un élément incorporé à ouvrir, et envoient un
/// fichier au nettoyeur de documents. Le genre (OOXML ou ODF), lui, vient toujours du CONTENU.
fn extension_document(ext: &str) -> bool {
    matches!(
        ext,
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "dotx" | "dotm" | "xltx" | "xltm" | "potx" | "potm" | "ppsx" | "ppsm"
            | "xlsb" | "xlam" | "ppam" | "vsdx" | "vsdm" | "vstx" | "vstm"
            | "odt" | "ods" | "odp" | "odg" | "odf" | "odc" | "odm" | "ott" | "ots" | "otp" | "otg"
    )
}

impl ZipDoc {
    /// Contenu vide d'une entrée de propriétés ; `bas` : son nom en minuscules (les noms de parties OPC
    /// sont insensibles à la casse). Remplacée et non retirée : [Content_Types].xml ou manifest.xml
    /// la référence, l'enlever casserait le document.
    fn blanc(self, bas: &str) -> Option<&'static str> {
        match self {
            Self::Ooxml => match bas {
                "docprops/core.xml" => Some(BLANK_CORE),
                "docprops/app.xml" => Some(BLANK_APP),
                "docprops/custom.xml" => Some(BLANK_CUSTOM),
                "docmetadata/labelinfo.xml" => Some(BLANK_LABELS),
                // Propriétés « cœur » écrites par System.IO.Packaging / le SDK Open XML, à un
                // autre emplacement que docProps/core.xml (désigné par _rels/.rels).
                p if p.starts_with("package/services/metadata/core-properties/") && p.ends_with(".psmdcp") => Some(BLANK_CORE),
                _ => None,
            },
            // meta.xml à la racine ou dans un sous-document (« Object 1/meta.xml » : graphique,
            // classeur) ; settings.xml à la racine seulement (voir `nettoyer_partie`).
            Self::Odf => match bas {
                "settings.xml" => Some(BLANK_ODF_SETTINGS),
                _ if bas.rsplit('/').next() == Some("meta.xml") => Some(BLANK_ODF_META),
                _ => None,
            },
        }
    }
}

/// Ce qui empêche de réécrire un document.
enum Echec {
    /// Borne de taille ou archive piégée : le document ENTIER part tel quel, avec l'avertissement.
    Borne(String),
    /// Contenu illisible. Pour une partie ou un élément incorporé : recopié tel quel et signalé (réserve).
    Illisible(String),
}

impl From<String> for Echec {
    fn from(s: String) -> Self {
        Echec::Illisible(s)
    }
}

impl From<&str> for Echec {
    fn from(s: &str) -> Self {
        Echec::Illisible(s.into())
    }
}

impl Echec {
    fn texte(self) -> String {
        match self {
            Echec::Borne(s) | Echec::Illisible(s) => s,
        }
    }
}

/// Ce qu'on reconnaît d'une archive ZIP à ses noms d'entrées, jamais à son extension.
enum Nature {
    Document(ZipDoc),
    /// Document signé : le réécrire casserait la signature.
    Signe,
    /// Ni OOXML ni ODF.
    Autre,
}

/// Ouvre une archive et dit ce qu'elle est. Refuse une archive dont des entrées se recouvrent :
/// recopiées une à une, N entrées qui désignent les mêmes octets multiplieraient la sortie par N.
fn ouvrir<R: Read + Seek>(source: R) -> Result<(zip::ZipArchive<R>, Nature), Echec> {
    let mut zin = zip::ZipArchive::new(source).map_err(|e| e.to_string())?;
    let (mut types, mut partie_office, mut relations) = (false, false, None);
    let (mut manifeste, mut type_odf, mut signe) = (false, None, false);
    // Un nom indécodable ne peut être aucun de ceux qu'on cherche.
    for nom in zin.file_names().flatten() {
        let bas = nom.to_ascii_lowercase();
        types |= bas == "[content_types].xml";
        partie_office |= ["word/", "xl/", "ppt/", "visio/"].iter().any(|d| bas.starts_with(d));
        manifeste |= bas == "meta-inf/manifest.xml";
        // Signatures Office, ODF, OPC générique (System.IO.Packaging, VSIX, XPS), MSIX/APPX, NuGet.
        signe |= bas.starts_with("_xmlsignatures/")
            || bas == "meta-inf/documentsignatures.xml"
            || bas.starts_with("package/services/digital-signature/")
            || bas == "appxsignature.p7x"
            || bas == ".signature.p7s";
        if bas == "mimetype" {
            type_odf = Some(nom.to_string());
        } else if bas == "_rels/.rels" {
            relations = Some(nom.to_string());
        }
    }
    // [Content_Types].xml est commun à tous les paquets OPC (MSIX, VSIX, NuGet, XPS, 3MF) : seul
    // un document Office a une partie Office, ou la relation officeDocument (parties à la racine).
    let ooxml = types
        && (partie_office
            || relations.is_some_and(|nom| {
                let mut rels = Vec::new();
                zin.by_name(&nom).is_ok_and(|e| e.take(1 << 16).read_to_end(&mut rels).is_ok())
                    && rels.to_ascii_lowercase().windows(29).any(|w| w.starts_with(b"relationships/officedocument") && matches!(w[28], b'"' | b'\''))
            }));
    // `mimetype` seul ne suffit pas : un EPUB en a un aussi. Il faut le type OpenDocument.
    let odf = manifeste
        || type_odf.is_some_and(|nom| {
            let mut debut = Vec::new();
            zin.by_name(&nom).is_ok_and(|e| e.take(64).read_to_end(&mut debut).is_ok())
                && debut.starts_with(b"application/vnd.oasis.opendocument")
        });
    let nature = match (ooxml, odf) {
        _ if signe && (ooxml || odf) => return Ok((zin, Nature::Signe)),
        (true, _) => Nature::Document(ZipDoc::Ooxml),
        (false, true) => Nature::Document(ZipDoc::Odf),
        (false, false) => return Ok((zin, Nature::Autre)),
    };
    if zin.len() >= usize::from(u16::MAX) {
        return Err("trop d'entrées dans le document".into());
    }
    if zin.has_overlapping_files().map_err(|e| e.to_string())? {
        return Err(Echec::Borne("des entrées du document se recouvrent (archive piégée)".into()));
    }
    Ok((zin, nature))
}

fn clean_zip_doc(path: &Path, size: u64) -> Prep {
    let source = match fs::File::open(path) {
        Ok(f) => std::io::BufReader::new(f),
        Err(e) => return Prep::Failed(format!("document: {e}")),
    };
    let (zin, kind) = match ouvrir(source) {
        Ok((zin, Nature::Document(kind))) => (zin, kind),
        Ok((_, Nature::Signe)) => return Prep::Skipped(DOCUMENT_SIGNE),
        Ok((_, Nature::Autre)) => return Prep::Skipped(ZIP_SANS_NETTOYEUR),
        Err(e) => return Prep::Failed(format!("document: {}", e.texte())),
    };
    if size > MAX_IN_MEMORY {
        return Prep::Skipped("trop volumineux pour le nettoyage");
    }
    let tmp = temp_path(path);
    let resultat = fs::File::create(&tmp).map_err(|e| Echec::from(e.to_string())).and_then(|sortie| {
        let mut suivi = Suivi { restant: MAX_IN_MEMORY, reserve: Reserve::default() };
        nettoyer_zip(zin, std::io::BufWriter::new(sortie), kind, &mut suivi, 0).map(|_| suivi.reserve)
    });
    match resultat {
        Ok(reserve) => {
            let mut copie = CopieNettoyee::garder(tmp);
            copie.reserve = reserve;
            Prep::Cleaned(copie)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Prep::Failed(format!("document: {}", e.texte()))
        }
    }
}

/// Ce qu'une copie nettoyée garde tel quel, à dire à l'utilisateur avant l'envoi.
#[derive(Default, Clone, Debug, PartialEq, serde::Serialize)]
pub struct Reserve {
    /// Nombre exact d'éléments gardés tels quels.
    pub nombre: usize,
    /// Les premiers d'entre eux, sous un nom affichable (`nom_affiche`).
    pub noms: Vec<String>,
    /// Parties chiffrées d'un document protégé par mot de passe : recopiées sans être lues.
    pub protege: bool,
}

/// Noms gardés dans une réserve : l'avis tient sur quelques lignes, le compte reste exact.
const MAX_NOMS_RESERVE: usize = 5;

impl Reserve {
    pub fn est_vide(&self) -> bool {
        self.nombre == 0 && !self.protege
    }

    /// Note un élément gardé tel quel. Une entrée de dossier (« word/embeddings/ ») n'en est pas un.
    fn noter(&mut self, nom: &str) {
        if nom.ends_with('/') {
            return;
        }
        self.nombre += 1;
        if self.noms.len() < MAX_NOMS_RESERVE {
            self.noms.push(nom_affiche(nom));
        }
    }
}

/// Caractère qui change l'affichage d'une ligne : contrôle (retour à la ligne compris) ou marque de
/// sens d'écriture.
fn caractere_trompeur(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn couper(s: &str, max: usize) -> String {
    let propre: String = s.chars().filter(|c| !caractere_trompeur(*c)).collect();
    match propre.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &propre[..i]),
        None => propre,
    }
}

/// Le nom d'une entrée est choisi par l'auteur du document, et il s'affiche dans la bannière de
/// l'app : dernier segment seulement, une seule ligne, 60 caractères au plus.
fn nom_affiche(nom: &str) -> String {
    let dernier = nom.trim_end_matches('/').rsplit('/').next().unwrap_or(nom);
    couper(dernier, 60)
}

/// Même règle pour le texte d'un échec, qui peut citer des noms d'entrées.
fn assainir_texte(s: &str) -> String {
    couper(s, 200)
}

/// Ce que partagent tous les niveaux d'un même document.
struct Suivi {
    /// Octets intégrés qu'on peut encore décompresser.
    restant: u64,
    reserve: Reserve,
}

/// Réécrit un document ZIP : propriétés vidées, images et documents intégrés nettoyés, en-têtes neutres
/// (`ZipNeutre`). TOUJOURS réécrit, même sans propriété à vider : dates, commentaires et identifiants
/// des entrées sont déjà des métadonnées.
fn nettoyer_zip<R: Read + Seek, W: Write>(mut zin: zip::ZipArchive<R>, sortie: W, kind: ZipDoc, suivi: &mut Suivi, niveau: u8) -> Result<W, Echec> {
    let mut zout = ZipNeutre::new(sortie);
    let chiffrees = if matches!(kind, ZipDoc::Odf) { entrees_chiffrees(&mut zin) } else { HashSet::new() };
    suivi.reserve.protege |= !chiffrees.is_empty();
    for i in 0..zin.len() {
        let e = zin.by_index_raw(i).map_err(|e| e.to_string())?;
        let (brut, drapeaux) = (e.name_raw().to_vec(), e.flags().as_u16());
        let nom = e.name().map_err(|e| e.to_string())?.to_string();
        drop(e);
        let bas = nom.to_ascii_lowercase();
        if chiffrees.contains(&bas) {
            zout.recopier(zin.by_index_raw(i).map_err(|e| e.to_string())?)?;
        } else if let Some(xml) = kind.blanc(&bas) {
            zout.stocker(&brut, drapeaux, xml.as_bytes())?;
        } else {
            let propre = match nettoyer_partie(&mut zin, i, &nom, kind, suivi, niveau) {
                // Ne se lit pas, ou refusé par son nettoyeur : recopié tel quel et nommé. Une borne arrête tout.
                Err(Echec::Illisible(_)) => {
                    suivi.reserve.noter(&nom);
                    None
                }
                r => r?,
            };
            match propre {
                Some(propre) => zout.stocker(&brut, drapeaux, &propre)?,
                None => zout.recopier(zin.by_index_raw(i).map_err(|e| e.to_string())?)?,
            }
        }
    }
    Ok(zout.finir()?)
}

/// Entrées d'un ODF protégé par mot de passe, en minuscules : chacune est chiffrée à part, et
/// `META-INF/manifest.xml` dit lesquelles. Les remplacer rendrait le document illisible.
fn entrees_chiffrees<R: Read + Seek>(zin: &mut zip::ZipArchive<R>) -> HashSet<String> {
    let mut octets = Vec::new();
    if let Ok(e) = zin.by_name("META-INF/manifest.xml") {
        let _ = e.take(MAX_MANIFESTE).read_to_end(&mut octets); // illisible : aucune entrée chiffrée connue
    }
    let xml = String::from_utf8_lossy(&octets);
    xml.split("file-entry")
        .filter(|f| f.contains("encryption-data"))
        .filter_map(|f| {
            // full-path="…" ou full-path='…', espaces permis autour du « = ».
            let reste = f.split_once("full-path")?.1.trim_start().strip_prefix('=')?.trim_start();
            let guillemet = reste.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            Some(reste[1..].split_once(guillemet)?.0.to_ascii_lowercase())
        })
        .collect()
}

const MAX_MANIFESTE: u64 = 4 * 1024 * 1024;
/// Plafond d'un élément intégré décompressé (le déclaré peut mentir : on borne la LECTURE).
const MAX_MEDIA_ENTRY: u64 = 64 * 1024 * 1024;
/// Documents dans un document dans un document : au-delà, recopié tel quel et signalé.
const MAX_NIVEAU: u8 = 2;

/// Lit une entrée entière, dans les bornes : 64 Mio par entrée, et le budget du document.
fn lire_borne<R: Read>(mut e: zip::read::ZipFile<'_, R>, mut b: Vec<u8>, nom: &str, suivi: &mut Suivi) -> Result<Vec<u8>, Echec> {
    let trop = || Echec::Borne(format!("élément intégré trop volumineux : {}", nom_affiche(nom)));
    if e.size() > MAX_MEDIA_ENTRY || e.size() > suivi.restant {
        return Err(trop());
    }
    // Réserver d'après le déclaré, mais 1 Mio au plus : le déclaré peut mentir (au fuzzing, un
    // document de 960 octets annonçait 16 Mio et les faisait allouer). Le Vec grandit ensuite au
    // rythme des octets RÉELLEMENT décompressés, et `take` borne la lecture.
    b.reserve(e.size().min(1 << 20) as usize);
    let deja = b.len() as u64;
    let lu = e.by_ref().take(MAX_MEDIA_ENTRY + 1 - deja).read_to_end(&mut b);
    if b.len() as u64 > MAX_MEDIA_ENTRY || b.len() as u64 > suivi.restant {
        return Err(trop());
    }
    // Décompté même quand la lecture échoue : l'élément est alors recopié, et le document continue.
    suivi.restant -= b.len() as u64;
    lu.map_err(|er| format!("{} : {er}", nom_affiche(nom)))?;
    Ok(b)
}

/// Parties hors docProps qui portent des métadonnées, puis éléments incorporés.
fn nettoyer_partie<R: Read + Seek>(zin: &mut zip::ZipArchive<R>, i: usize, nom: &str, kind: ZipDoc, suivi: &mut Suivi, niveau: u8) -> Result<Option<Vec<u8>>, Echec> {
    let bas = nom.to_ascii_lowercase();
    if bas.ends_with('/') {
        return Ok(None);
    }
    let chemin = format!("/{bas}");
    match kind {
        ZipDoc::Ooxml => {
            // Chemin complet du classeur, donc nom du compte Windows : attribut url de x15ac:absPath.
            if bas == "xl/workbook.xml" {
                let b = lire_borne(zin.by_index(i).map_err(|e| e.to_string())?, Vec::new(), nom, suivi)?;
                return Ok(vider_attribut(&b, b"absPath", b"url"));
            }
            // Imprimante (DEVMODE), auteurs des modifications, chemin du modèle : gardés tels quels
            // et signalés. Les modifier sans Office pour vérifier que le document s'ouvre encore,
            // c'est risquer de le casser.
            if chemin.contains("/printersettings/") || bas.starts_with("ppt/changesinfos/") {
                suivi.reserve.noter(nom);
                return Ok(None);
            }
            if bas == "word/_rels/settings.xml.rels" {
                let b = lire_borne(zin.by_index(i).map_err(|e| e.to_string())?, Vec::new(), nom, suivi)?;
                if b.windows(16).any(|w| w == b"attachedTemplate") {
                    suivi.reserve.noter(nom);
                }
                return Ok(None);
            }
        }
        ZipDoc::Odf => {
            // Versions antérieures complètes du document, et la liste de leurs auteurs.
            if bas.starts_with("versions/") || bas == "versionlist.xml" {
                suivi.reserve.noter(nom);
                return Ok(None);
            }
            // Réglages d'un sous-document : la zone visible d'un tableau, la taille d'une formule.
            if bas.ends_with("/settings.xml") {
                let b = lire_borne(zin.by_index(i).map_err(|e| e.to_string())?, Vec::new(), nom, suivi)?;
                return Ok(retirer_reglages_identifiants(&b));
            }
        }
    }
    nettoyer_integre(zin, i, nom, &bas, suivi, niveau)
}

/// Ce que dit le début d'un élément incorporé.
enum Suite {
    Nettoyer(Cleaner),
    Document,
    /// EMF ou SVM : sans métadonnées, sauf s'il contient une photo.
    Metafichier,
    Rien,
    Reserve,
}

/// Octets nettoyés d'un élément intégré, `None` s'il est recopié tel quel. Une photo insérée garde
/// son EXIF/GPS, le classeur d'un graphique PowerPoint est un .xlsx complet avec son auteur. Ce qui
/// n'a pas de nettoyeur, ou ne se laisse ni lire ni nettoyer, est recopié et noté dans la réserve
/// (`nettoyer_zip`) ; seules les bornes de taille et une archive piégée font abandonner le document.
fn nettoyer_integre<R: Read + Seek>(zin: &mut zip::ZipArchive<R>, i: usize, nom: &str, bas: &str, suivi: &mut Suivi, niveau: u8) -> Result<Option<Vec<u8>>, Echec> {
    let chemin = format!("/{bas}");
    let segment = bas.rsplit('/').next().unwrap_or(bas);
    // Objet OLE d'un ODF : « Object 1 » à la racine ou dans un sous-document.
    let objet_odf = segment.starts_with("object ") && !chemin.contains("/objectreplacements/");
    let document = segment.rsplit_once('.').is_some_and(|(_, ext)| extension_document(ext));
    let dossier = ["/media/", "/embeddings/", "/pictures/", "/objectreplacements/"].iter().any(|d| chemin.contains(d));
    if !(document || objet_odf || dossier || bas.contains("thumbnail")) {
        return Ok(None);
    }
    let mut e = zin.by_index(i).map_err(|e| e.to_string())?;
    let mut tete = Vec::with_capacity(SNIFF_LEN);
    e.by_ref().take(SNIFF_LEN as u64).read_to_end(&mut tete).map_err(|er| format!("{} : {er}", nom_affiche(nom)))?;
    let suite = match sniff_bytes(&tete) {
        Some(Magic::Jpeg) => Suite::Nettoyer(clean_jpeg),
        Some(Magic::Png) => Suite::Nettoyer(clean_png),
        Some(Magic::Webp) => Suite::Nettoyer(clean_webp),
        Some(Magic::Gif) => Suite::Nettoyer(clean_gif),
        Some(Magic::Wav) => Suite::Nettoyer(clean_wav),
        Some(Magic::Mp3) => Suite::Nettoyer(clean_mp3),
        Some(Magic::Zip) => Suite::Document,
        // Photo TIFF ou HEIF, vidéo, son FLAC ou OGG, PDF, objet OLE (souvent un .doc ou un .xls complet).
        Some(Magic::SansNettoyeur | Magic::Heif | Magic::Mp4 | Magic::Pdf | Magic::Ole) => Suite::Reserve,
        None if tete.is_empty() || bitmap_ou_wmf(&tete) => Suite::Rien,
        None if emf_ou_svm(&tete) => Suite::Metafichier,
        // Dessin SVG (nom de fichier, chemin, auteur), format inconnu…
        None => Suite::Reserve,
    };
    match suite {
        Suite::Rien => return Ok(None),
        Suite::Reserve => {
            suivi.reserve.noter(nom);
            return Ok(None);
        }
        _ => {}
    }
    let b = lire_borne(e, tete, nom, suivi)?;
    let propre = match suite {
        Suite::Nettoyer(cleaner) => cleaner(&b).map_err(Echec::Illisible),
        Suite::Metafichier if contient_photo(&b) => Err(Echec::Illisible("photo incorporée".into())),
        Suite::Document => match ouvrir(std::io::Cursor::new(b)) {
            Ok((z, Nature::Document(kind))) if niveau < MAX_NIVEAU => nettoyer_zip(z, Vec::new(), kind, suivi, niveau + 1).map(Some),
            // Signé (le réécrire casserait sa signature), trop profond, ou ZIP d'un autre genre.
            Ok(_) => Err(Echec::Illisible("document non réécrit".into())),
            Err(er) => Err(er),
        },
        _ => Ok(None),
    };
    propre.map_err(|e| match e {
        Echec::Borne(m) => Echec::Borne(format!("{} : {m}", nom_affiche(nom))),
        illisible => illisible,
    })
}

/// BMP, WMF : images sans emplacement pour des métadonnées.
fn bitmap_ou_wmf(h: &[u8]) -> bool {
    h.starts_with(b"BM") || h.starts_with(&[0xD7, 0xCD, 0xC6, 0x9A]) || h.starts_with(&[1, 0, 9, 0]) || h.starts_with(&[2, 0, 9, 0])
}

/// EMF (type 1, signature « EMF » à l'octet 40) ou métafichier StarView de LibreOffice.
fn emf_ou_svm(h: &[u8]) -> bool {
    (h.len() >= 44 && h[..4] == [1, 0, 0, 0] && &h[40..44] == b" EMF") || h.starts_with(b"VCLMTF")
}

/// Un dessin GDI+ (EMF+) ou un SVM peut garder la photo d'origine entière, EXIF et GPS compris.
fn contient_photo(b: &[u8]) -> bool {
    b.windows(3).any(|w| w == [0xFF, 0xD8, 0xFF]) || b.windows(PNG_SIG.len()).any(|w| w == PNG_SIG)
}

/// Positions (début, fin exclue) des balises ouvrantes dont le nom local est `local` (préfixe
/// d'espace de noms quelconque). Linéaire : la fin de balise trouvée sert à tous les « < » qui la
/// précèdent, et la lecture d'un nom s'arrête au « < » suivant (un nom n'en contient jamais). Les
/// balises rendues ne se recouvrent pas : les relire une à une reste linéaire.
fn balises(xml: &[u8], local: &[u8]) -> Vec<(usize, usize)> {
    let mut trouvees = Vec::new();
    let mut i = 0;
    let mut fin = 0;
    while let Some(p) = xml[i..].iter().position(|c| *c == b'<').map(|p| p + i) {
        if fin <= p {
            let Some(f) = xml[p..].iter().position(|c| *c == b'>').map(|n| p + n + 1) else { break };
            fin = f;
        }
        let bout = xml[p + 1..fin].iter().position(|c| c.is_ascii_whitespace() || matches!(c, b'>' | b'/' | b'<')).map_or(fin, |n| p + 1 + n);
        let nom = &xml[p + 1..bout];
        let nom_local = nom.rsplit(|c| *c == b':').next().unwrap_or(nom);
        if xml[bout] != b'<' && nom_local == local {
            trouvees.push((p, fin));
            i = fin; // les « < » d'ici là appartiennent à cette balise
        } else {
            i = p + 1;
        }
    }
    trouvees
}

/// Valeur (position dans `balise`) de l'attribut de nom local `local`.
fn valeur_attribut(balise: &[u8], local: &[u8]) -> Option<std::ops::Range<usize>> {
    let mut i = 0;
    while let Some(p) = balise[i..].windows(local.len()).position(|w| w == local).map(|p| p + i) {
        i = p + 1;
        let avant = balise.get(p.wrapping_sub(1)).copied().unwrap_or(b'<');
        if !(avant.is_ascii_whitespace() || avant == b':') {
            continue;
        }
        let mut j = p + local.len();
        while balise.get(j).is_some_and(u8::is_ascii_whitespace) {
            j += 1;
        }
        if balise.get(j) != Some(&b'=') {
            continue;
        }
        j += 1;
        while balise.get(j).is_some_and(u8::is_ascii_whitespace) {
            j += 1;
        }
        let guillemet = *balise.get(j).filter(|c| **c == b'"' || **c == b'\'')?;
        let fin = balise[j + 1..].iter().position(|c| *c == guillemet)? + j + 1;
        return Some(j + 1..fin);
    }
    None
}

/// Vide la valeur de l'attribut `attribut` des balises `local` ; `None` s'il n'y avait rien à vider.
fn vider_attribut(xml: &[u8], local: &[u8], attribut: &[u8]) -> Option<Vec<u8>> {
    let mut sortie = Vec::with_capacity(xml.len());
    let mut copie = 0;
    for (debut, fin) in balises(xml, local) {
        if let Some(v) = valeur_attribut(&xml[debut..fin], attribut).filter(|v| !v.is_empty()) {
            sortie.extend_from_slice(&xml[copie..debut + v.start]);
            copie = debut + v.end;
        }
    }
    (copie > 0).then(|| [sortie.as_slice(), &xml[copie..]].concat())
}

/// Réglages d'un sous-document ODF : retire les `config:config-item` d'impression (nom, DEVMODE)
/// et de suivi (Rsid), garde le reste. `PrinterIndependentLayout` reste : c'est un choix de mise en
/// page, sans rien d'identifiant, et l'enlever pourrait déplacer le texte.
fn retirer_reglages_identifiants(xml: &[u8]) -> Option<Vec<u8>> {
    let identifiant = |nom: &[u8]| {
        let contient = |a: &[u8]| nom.windows(a.len()).any(|w| w == a);
        (contient(b"Printer") && nom != b"PrinterIndependentLayout") || contient(b"Rsid")
    };
    // Un config-item ne contient que du texte : sa balise fermante est la suivante.
    let fermante = |de: usize| {
        let p = de + xml[de..].windows(2).position(|w| w == b"</")?;
        Some(p + xml[p..].iter().position(|c| *c == b'>')? + 1)
    };
    let mut plus_de_fermante = false; // cherchée une fois jusqu'au bout du texte, pas une par réglage
    let mut sortie = Vec::with_capacity(xml.len());
    let mut copie = 0;
    for (debut, fin_ouvrante) in balises(xml, b"config-item") {
        if debut < copie {
            continue;
        }
        let balise = &xml[debut..fin_ouvrante];
        let Some(nom) = valeur_attribut(balise, b"name").map(|v| &balise[v]) else { continue };
        if !identifiant(nom) {
            continue;
        }
        let fin = if balise.ends_with(b"/>") {
            fin_ouvrante
        } else if let Some(fin) = (!plus_de_fermante).then(|| fermante(fin_ouvrante)).flatten() {
            fin
        } else {
            plus_de_fermante = true;
            continue;
        };
        sortie.extend_from_slice(&xml[copie..debut]);
        copie = fin;
    }
    (copie > 0).then(|| [sortie.as_slice(), &xml[copie..]].concat())
}

// ---- Tests (fichiers synthétiques : la logique octet-par-octet est sensible) ----

#[cfg(test)]
#[path = "meta_fuzz.rs"]
mod fuzz;

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, marker];
        v.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    // ---- RÉGRESSIONS de l'audit 2026-11 (reproduites en sandbox avant correction) ----

    fn dossier_audit() -> std::path::PathBuf {
        let d = std::env::temp_dir().join("gl-regress-meta");
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn un_format_a_metadonnees_sans_nettoyeur_ne_part_jamais_en_silence() {
        let d = dossier_audit();
        let tiff = [b"II*\0".as_slice(), &[8u8, 0, 0, 0], b"GPS-SECRET"].concat();
        let psd = [b"8BPS".as_slice(), b"\0\x01", b"XMP-SECRET"].concat();
        let aiff = [b"FORM".as_slice(), &[0u8, 0, 0, 4], b"AIFF"].concat();
        let cr3 = [mp4_box(b"ftyp", b"crx \0\0\0\x01crx isom"), mp4_box(b"mdat", &[5u8; 8])].concat();
        for (nom, octets) in [
            ("photo.pef", tiff.clone()),
            ("sans_extension", tiff.clone()),
            ("image.psd", psd.clone()),
            ("son.aif2", aiff.clone()),
            ("photo_cr3_sans_extension", cr3.clone()),
            ("photo_cr3.mp4", cr3.clone()), // extension vidéo mensongère
        ] {
            let p = d.join(nom);
            fs::write(&p, &octets).unwrap();
            let r = prepare(&p);
            let _ = fs::remove_file(&p);
            match r {
                Prep::Skipped(_) => {}
                Prep::Cleaned(t) => {
                    let _ = fs::remove_file(t);
                    panic!("{nom} : annoncé nettoyé alors que son EXIF/GPS reste");
                }
                _ => panic!("{nom} : un avertissement VISIBLE (Skipped) est attendu"),
            }
        }
    }

    /// Couche 7 : la copie nettoyée (en clair dans %TEMP%) ne survit ni à l'envoi, ni à l'app.
    #[test]
    fn p7_la_copie_nettoyee_disparait_avec_l_envoi() {
        let src = docx_audit("p7_copie.docx", true, b"");
        let nettoyer = || match prepare(&src) {
            Prep::Cleaned(c) => c,
            _ => panic!("Cleaned attendu"),
        };
        let c = nettoyer();
        let chemin = c.as_ref().to_path_buf();
        // Pendant l'envoi : plusieurs tranches la lisent à la fois, la purge ne peut pas l'enlever.
        let lectures = [fs::File::open(&chemin).unwrap(), fs::File::open(&chemin).unwrap()];
        #[cfg(windows)]
        assert!(fs::remove_file(&chemin).is_err() && fs::write(&chemin, b"x").is_err());
        drop(lectures);
        drop(c);
        assert!(!chemin.exists(), "envoi fini");

        // App tuée : Windows ferme la poignée, et rien d'autre ne s'exécute.
        #[cfg(windows)]
        {
            let mut c = nettoyer();
            let chemin = c.as_ref().to_path_buf();
            drop(c.poignee.take());
            assert!(!chemin.exists(), "supprimée par Windows");
        }
        let _ = fs::remove_file(src);
    }

    fn docx_audit(nom: &str, avec_app: bool, image: &[u8]) -> std::path::PathBuf {
        use std::io::Write;
        let src = dossier_audit().join(nom);
        let mut w = zip::ZipWriter::new(fs::File::create(&src).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        w.start_file("[Content_Types].xml", o).unwrap();
        w.write_all(b"<Types/>").unwrap();
        if avec_app {
            w.start_file("docProps/app.xml", o).unwrap();
            w.write_all(b"<Properties><Application>X</Application></Properties>").unwrap();
        }
        w.start_file("package/services/metadata/core-properties/a.psmdcp", o).unwrap();
        w.write_all(b"<cp:coreProperties><dc:creator>SECRET-AUTHOR</dc:creator></cp:coreProperties>").unwrap();
        w.start_file("word/media/image1.jpeg", o).unwrap();
        w.write_all(image).unwrap();
        w.start_file("word/document.xml", o).unwrap();
        w.write_all(b"<w:document>texte</w:document>").unwrap();
        w.finish().unwrap();
        src
    }

    /// Docx dont deux noms d'entrées ne sont pas de l'UTF-8 : « QQQ » devient 0x82 0x82 0x82,
    /// soit « ééé » en CP437 (sans le drapeau UTF-8, un lecteur décode le nom en CP437).
    fn docx_noms_non_utf8(nom: &str) -> std::path::PathBuf {
        use std::io::Write;
        let src = dossier_audit().join(nom);
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(seg(0xE1, b"Exif\0\0GPS-SECRET"));
        jpg.extend(seg(0xDA, &[1, 2]));
        jpg.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        let mut w = zip::ZipWriter::new(fs::File::create(&src).unwrap());
        let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        w.start_file("[Content_Types].xml", o).unwrap();
        w.write_all(b"<Types/>").unwrap();
        w.start_file("docProps/app.xml", o).unwrap();
        w.write_all(b"<Properties><Application>X</Application></Properties>").unwrap();
        w.start_file("word/media/QQQ.jpeg", o).unwrap();
        w.write_all(&jpg).unwrap();
        w.start_file("word/QQQ.xml", o).unwrap();
        w.write_all(b"<w:document>texte</w:document>").unwrap();
        w.finish().unwrap();
        let mut octets = fs::read(&src).unwrap();
        let positions: Vec<usize> = octets.windows(3).enumerate().filter(|(_, f)| *f == b"QQQ").map(|(i, _)| i).collect();
        assert_eq!(positions.len(), 4, "en-têtes locaux et répertoire central : 4 occurrences attendues");
        for i in positions {
            octets[i..i + 3].copy_from_slice(&[0x82, 0x82, 0x82]);
        }
        fs::write(&src, octets).unwrap();
        src
    }

    /// T3 (design v0.39 §8, étape 3) : un nom d'entrée non UTF-8 ne fait ni paniquer ni perdre
    /// d'entrée. Caractérisation : zip 9.9.0 décode ces noms en CP437 et ne renvoie jamais
    /// d'erreur depuis `ZipFile::name()`, donc le cas « nom invalide → Failed » n'existe pas.
    #[test]
    fn t3_un_docx_aux_noms_non_utf8_se_nettoie_sans_perte() {
        use std::io::Read;
        let src = docx_noms_non_utf8("noms_cp437.docx");
        let Prep::Cleaned(tmp) = prepare(&src) else { panic!("Cleaned attendu") };
        let mut z = zip::ZipArchive::new(fs::File::open(&tmp).unwrap()).unwrap();
        assert_eq!(z.len(), 4, "aucune entrée perdue");
        let mut contenus = Vec::new();
        for i in 0..z.len() {
            let mut e = z.by_index(i).unwrap();
            assert!(e.name_raw().ends_with(b".xml") || e.name_raw().ends_with(b".jpeg"));
            let mut v = Vec::new();
            e.read_to_end(&mut v).unwrap();
            contenus.push(v);
        }
        assert!(contenus.iter().any(|c| c.windows(5).any(|w| w == b"texte")), "contenu intact");
        assert!(!contenus.iter().any(|c| c.windows(10).any(|w| w == b"GPS-SECRET")), "EXIF retiré");
        assert!(!contenus.iter().any(|c| c.windows(13).any(|w| w == b"<Application>")), "app.xml vidé");
        let _ = fs::remove_file(tmp);
        let _ = fs::remove_file(src);
    }

    fn contient(o: &[u8], aiguille: &[u8]) -> bool {
        o.windows(aiguille.len()).any(|w| w == aiguille)
    }

    fn jpeg_gps() -> Vec<u8> {
        [[0xFF, 0xD8].as_slice(), &seg(0xE1, b"Exif\0\0SECRET-GPS"), &seg(0xDA, &[1, 2]), &[0x12, 0xFF, 0xD9]].concat()
    }

    /// Document dont CHAQUE entrée porte une date, un commentaire, un identifiant Unix (0x7875) et des
    /// dates NTFS (0x000A), et l'archive un commentaire. Tout est stocké, sauf `content.xml`.
    fn archive_bavarde(entrees: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (nom, octets) in entrees {
            let methode = if nom.ends_with("content.xml") { zip::CompressionMethod::Deflated } else { zip::CompressionMethod::Stored };
            let mut o = zip::write::FullFileOptions::default()
                .compression_method(methode)
                .last_modified_time(zip::DateTime::from_date_and_time(2023, 11, 17, 13, 25, 26).unwrap())
                .with_file_comment("SECRET-NOTE");
            // Identifiants provisoires : la crate réserve les vrais, posés plus bas.
            o.add_extra_field(0xBEE1, b"\x01\x04SEC1\x04SEC2", false).unwrap();
            o.add_extra_field(0xBEE2, b"\0\0\0\0\x01\0\x18\0SECRET-DATES-NTFS-24-OCT", false).unwrap();
            z.start_file(*nom, o).unwrap();
            z.write_all(octets).unwrap();
        }
        z.set_comment("SECRET-ARCHIVE").unwrap();
        let mut v = z.finish().unwrap().into_inner();
        for (provisoire, vrai) in [([0xE1, 0xBE], [0x75, 0x78]), ([0xE2, 0xBE], [0x0A, 0])] {
            for i in 0..v.len() - 1 {
                if v[i..i + 2] == provisoire {
                    v[i..i + 2].copy_from_slice(&vrai);
                }
            }
        }
        v
    }

    /// Passe `octets` par `prepare` sous ce nom ; rend la copie nettoyée, sans marque ni date DOS.
    fn nettoyer_sans_reste(nom: &str, octets: &[u8]) -> Vec<u8> {
        let src = dossier_audit().join(nom);
        fs::write(&src, octets).unwrap();
        let r = prepare(&src);
        let _ = fs::remove_file(&src);
        let Prep::Cleaned(t) = r else { panic!("{nom} : Cleaned attendu") };
        let v = fs::read(&t).unwrap();
        for marque in [b"SECRET".as_slice(), b"SEC1", &[0x2D, 0x6B, 0x71, 0x57]] {
            assert!(contient(octets, marque), "{nom} : le test ne prouverait rien");
            assert!(!contient(&v, marque), "{nom} : reste {:?}", String::from_utf8_lossy(marque));
        }
        v
    }

    /// Dates, commentaires et identifiants des ENTRÉES : aucun document n'y échappe, même sans la
    /// moindre propriété à vider (il partait « rien à changer », ou « nettoyé » avec ses dates).
    #[test]
    fn un_document_nettoye_ne_garde_ni_date_ni_commentaire_ni_identifiant_d_archive() {
        use std::io::Read;
        let odt = b"application/vnd.oasis.opendocument.text".as_slice();
        for (nom, entrees) in [
            ("bavard.docx", vec![("[Content_Types].xml", b"<Types/>".as_slice()), ("word/", b""), ("word/\u{e9}t\u{e9}/content.xml", b"<w:document>texte texte texte</w:document>")]),
            ("bavard.odt", vec![("mimetype", odt), ("content.xml", b"<office:document-content>bonjour bonjour</office:document-content>")]),
        ] {
            let v = nettoyer_sans_reste(nom, &archive_bavarde(&entrees));
            let mut z = zip::ZipArchive::new(std::io::Cursor::new(&v)).unwrap();
            assert_eq!(z.len(), entrees.len());
            for (i, (entree, octets)) in entrees.iter().enumerate() {
                let mut e = z.by_index(i).unwrap();
                assert_eq!(e.name().unwrap(), *entree, "noms et ordre gardés");
                assert_eq!(e.flags().as_u16(), if entree.is_ascii() { 0 } else { 0x0800 }, "{entree} : nom annoncé en UTF-8");
                let mut lu = Vec::new();
                e.read_to_end(&mut lu).unwrap(); // la crate vérifie ici la somme de contrôle
                assert_eq!(&lu, octets, "{nom}, {entree} : contenu intact");
            }
            // Un ODF commence par son type, stocké, sans champ extra : c'est là qu'on le reconnaît.
            assert!(nom != "bavard.odt" || (&v[30..38] == b"mimetype" && v[38..].starts_with(odt)));
        }
    }

    /// Le classeur d'un graphique PowerPoint est un .xlsx complet, avec son auteur.
    #[test]
    fn les_documents_et_images_incorpores_sont_nettoyes_ou_qu_ils_soient() {
        let types = ("[Content_Types].xml", b"<Types/>".as_slice());
        let core = ("docProps/core.xml", b"<dc:creator>SECRET-AUTEUR</dc:creator>".as_slice());
        let corps = ("word/document.xml", b"<w:document/>".as_slice());
        let emboiter = |nom: &str, dedans: &[u8]| archive_bavarde(&[types, core, corps, (nom, dedans)]);
        let xlsx = emboiter("docProps/thumbnail.jpeg", &jpeg_gps());
        let pptx = emboiter("ppt/embeddings/Microsoft_Excel_Sheet1.xlsx", &xlsx);
        let docx = emboiter("word/embeddings/Microsoft_PowerPoint_Presentation.pptx", &pptx);
        let v = nettoyer_sans_reste("emboite.docx", &docx);
        assert!(contient(&v, b"ppt/embeddings/Microsoft_Excel_Sheet1.xlsx") && contient(&v, b"docProps/thumbnail.jpeg"), "rien de perdu");
        // Au-delà de trois niveaux, le quatrième part tel quel, et cela se voit.
        let src = dossier_audit().join("trop_emboite.docx");
        fs::write(&src, emboiter("word/embeddings/a.docx", &docx)).unwrap();
        let Prep::Cleaned(c) = prepare(&src) else { panic!("Cleaned attendu") };
        assert_eq!((c.reserve.nombre, c.reserve.noms.as_slice()), (1, ["Microsoft_Excel_Sheet1.xlsx".to_string()].as_slice()));
        let _ = fs::remove_file(&src);
        // Sous-documents d'un ODF (graphique, classeur) et étiquette de confidentialité d'un docx.
        nettoyer_sans_reste("objet.odt", &archive_bavarde(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("Object 1/meta.xml", b"<office:meta>SECRET-AUTEUR</office:meta>"),
            ("Object 1/settings.xml", b"<office:settings><config:config-item config:name=\"PrinterName\">SECRET-IMPRIMANTE</config:config-item></office:settings>"),
            ("Object 1/Pictures/a.jpg", &jpeg_gps()),
        ]));
        let v = nettoyer_sans_reste("etiquette.docx", &archive_bavarde(&[
            types,
            ("docMetadata/LabelInfo.xml", b"<clbl:label siteId=\"SECRET-ORGANISATION\"/>"),
            ("word/media/\u{e9}.jpeg", &jpeg_gps()),
        ]));
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(&v)).unwrap();
        assert_eq!(z.by_index(2).unwrap().flags().as_u16(), 0x0800, "nom d'une image nettoyée, annoncé en UTF-8");
    }

    /// Une photo TIFF ou un objet OLE gardent leurs métadonnées : le document est nettoyé autour, et
    /// l'utilisateur le sait.
    #[test]
    fn un_element_incorpore_sans_nettoyeur_est_signale() {
        let nettoyer = |nom: &str, v: &[u8]| {
            let p = dossier_audit().join(nom);
            fs::write(&p, v).unwrap();
            let Prep::Cleaned(c) = prepare(&p) else { panic!("{nom} : Cleaned attendu") };
            fs::remove_file(&p).unwrap();
            c.reserve.noms.clone()
        };
        let ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".as_slice();
        let mp4 = [mp4_box(b"ftyp", b"isom\0\0\0\x01isom"), mp4_box(b"mdat", &[5u8; 8])].concat();
        let types = ("[Content_Types].xml", b"<Types/>".as_slice());
        let mime = ("mimetype", b"application/vnd.oasis.opendocument.text".as_slice());
        for (ext, nom, octets, affiche) in [
            ("docx", "word/media/image1.tiff", b"II*\0\x08\0\0\0GPS".as_slice(), "image1.tiff"),
            ("pptx", "ppt/media/media1.mp4", &mp4, "media1.mp4"),
            ("docx", "word/embeddings/oleObject1.bin", ole, "oleObject1.bin"),
            ("docx", "word/embeddings/chiffre.xlsx", ole, "chiffre.xlsx"),
            ("odt", "Object 1", ole, "Object 1"),
        ] {
            let genre = if ext == "odt" { mime } else { types };
            let doc = archive_bavarde(&[genre, (nom, octets), ("word/media/image2.jpeg", &jpeg_gps())]);
            assert_eq!(nettoyer(&format!("reserve.{ext}"), &doc), [affiche]);
        }
        let xlsx = archive_bavarde(&[types, ("xl/media/a.tiff", b"II*\0\x08\0\0\0GPS")]);
        let emboite = archive_bavarde(&[types, ("word/embeddings/a.xlsx", &xlsx)]);
        assert_eq!(nettoyer("reserve.docx", &emboite), ["a.tiff"], "dans un classeur incorporé");
        assert!(nettoyer("reserve.docx", &archive_bavarde(&[types, ("word/media/a.jpeg", &jpeg_gps())])).is_empty());
    }

    /// ODF protégé par mot de passe : remplacer une entrée chiffrée rendrait le document illisible, et
    /// elle ne dit rien sans le mot de passe. Les entrées restées en clair sont nettoyées.
    #[test]
    fn les_entrees_chiffrees_d_un_odf_sont_gardees() {
        let manifeste = br#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
            <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
            <manifest:file-entry manifest:full-path="settings.xml" manifest:media-type="text/xml" manifest:size="9">
              <manifest:encryption-data manifest:checksum="x"><manifest:algorithm/></manifest:encryption-data>
            </manifest:file-entry>
            <manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>
          </manifest:manifest>"#;
        let p = dossier_audit().join("chiffre.odt");
        let entrees: [(&str, &[u8]); 3] = [("settings.xml", b"\x93opaque\xff"), ("meta.xml", b"AUTEUR"), ("META-INF/manifest.xml", manifeste)];
        fs::write(&p, archive_bavarde(&entrees)).unwrap();
        let Prep::Cleaned(c) = prepare(&p) else { panic!("Cleaned attendu") };
        let mut z = zip::ZipArchive::new(fs::File::open(&c).unwrap()).unwrap();
        let mut lire = |nom: &str| {
            let mut v = Vec::new();
            z.by_name(nom).unwrap().read_to_end(&mut v).unwrap();
            v
        };
        assert_eq!(lire("settings.xml"), b"\x93opaque\xff", "chiffrée : intacte");
        assert_eq!(lire("meta.xml"), BLANK_ODF_META.as_bytes(), "en clair : vidée");
        fs::remove_file(&p).unwrap();
    }

    /// Le budget d'octets décompressés est commun à tout le document, niveaux compris.
    #[test]
    fn les_elements_integres_partagent_un_seul_budget() {
        let image = jpeg_gps();
        let types = ("[Content_Types].xml", b"<Types/>".as_slice());
        let xlsx = archive_bavarde(&[types, ("xl/media/a.jpeg", &image)]);
        let docx = archive_bavarde(&[types, ("word/media/a.jpeg", &image), ("word/embeddings/a.xlsx", &xlsx)]);
        let juste = (2 * image.len() + xlsx.len()) as u64;
        for (budget, suffit) in [(juste, true), (juste - 1, false)] {
            let mut suivi = Suivi { restant: budget, reserve: Reserve::default() };
            let Ok((zin, Nature::Document(kind))) = ouvrir(std::io::Cursor::new(&docx)) else { panic!("docx attendu") };
            let r = nettoyer_zip(zin, Vec::new(), kind, &mut suivi, 0);
            assert_eq!(r.is_ok(), suffit, "budget {budget}");
        }
    }

    /// Ce qu'on ne sait pas réécrire part tel quel, AVEC un avertissement : jamais « nettoyé ».
    #[test]
    fn un_document_impossible_a_reecrire_n_est_jamais_annonce_nettoye() {
        let sain = archive_bavarde(&[("[Content_Types].xml", b"<Types/>"), ("docProps/core.xml", b"<dc:creator>X</dc:creator>"), ("word/document.xml", b"<w:document/>")]);
        // Champs « drapeaux » et « méthode » des deux en-têtes de la première entrée.
        let central = sain.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let src = dossier_audit().join("impossible.docx");
        for (quoi, places, valeur) in [
            ("chiffrée", [6, central + 8], 1u8),
            ("plus longue que le fichier", [20, central + 22], 1), // 65 536 octets de plus annoncés
        ] {
            let mut v = sain.clone();
            for p in places {
                v[p] = valeur;
            }
            fs::write(&src, &v).unwrap();
            assert!(matches!(prepare(&src), Prep::Failed(_)), "entrée {quoi}");
        }
        let _ = fs::remove_file(&src);
    }

    #[test]
    fn un_docx_nettoye_ne_garde_ni_les_proprietes_relocalisees_ni_l_exif_des_images() {
        use std::io::Read;
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(seg(0xE1, b"Exif\0\0GPS-SECRET"));
        jpg.extend(seg(0xDA, &[1, 2]));
        jpg.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        // Avec ET sans docProps/app.xml : avant, le second cas partait « Untouched », sans événement.
        for (nom, avec_app) in [("rapport_a.docx", true), ("rapport_b.docx", false)] {
            let src = docx_audit(nom, avec_app, &jpg);
            match prepare(&src) {
                Prep::Cleaned(tmp) => {
                    let mut z = zip::ZipArchive::new(fs::File::open(&tmp).unwrap()).unwrap();
                    let mut psm = String::new();
                    z.by_name("package/services/metadata/core-properties/a.psmdcp").unwrap().read_to_string(&mut psm).unwrap();
                    assert!(!psm.contains("SECRET-AUTHOR"), "{nom} : auteur resté dans le .psmdcp");
                    let mut img = Vec::new();
                    z.by_name("word/media/image1.jpeg").unwrap().read_to_end(&mut img).unwrap();
                    assert!(!img.windows(10).any(|w| w == b"GPS-SECRET"), "{nom} : GPS resté dans l'image");
                    assert_eq!(&img[..2], &[0xFF, 0xD8], "l'image reste un JPEG");
                    let mut doc = String::new();
                    z.by_name("word/document.xml").unwrap().read_to_string(&mut doc).unwrap();
                    assert!(doc.contains("texte"), "le contenu du document est intact");
                    let _ = fs::remove_file(tmp);
                }
                _ => panic!("{nom} : Cleaned attendu"),
            }
            let _ = fs::remove_file(src);
        }
    }

    #[test]
    fn un_docx_a_image_illisible_n_est_jamais_annonce_nettoye() {
        // JPEG tronqué : recopié tel quel, et nommé dans l'avertissement ; le reste est nettoyé.
        let src = docx_audit("rapport_c.docx", true, &[0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF, 0x00]);
        let r = prepare(&src);
        let _ = fs::remove_file(&src);
        match r {
            Prep::Cleaned(c) => assert_eq!((c.reserve.nombre, c.reserve.noms.as_slice()), (1, ["image1.jpeg".to_string()].as_slice())),
            _ => panic!("Cleaned avec réserve attendu"),
        }
    }

    #[test]
    fn jpeg_strips_exif_and_trailer() {
        let mut d = vec![0xFF, 0xD8];
        d.extend(seg(0xE0, b"JFIF\0rest")); // APP0 gardé
        d.extend(seg(0xE1, b"Exif\0\0SECRETGPS")); // APP1 jeté
        d.extend(seg(0xDB, &[0u8; 4])); // DQT gardé
        d.extend(seg(0xDA, &[1, 2])); // SOS
        d.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD9]); // entropie + EOI
        d.extend_from_slice(b"MOTIONVIDEO"); // trailer après EOI (coupé)
        let out = clean_jpeg(&d).unwrap().expect("doit changer");
        let hay = |h: &[u8], n: &[u8]| h.windows(n.len()).any(|w| w == n);
        assert!(!hay(&out, b"SECRETGPS"));
        assert!(!hay(&out, b"MOTIONVIDEO"));
        assert!(hay(&out, b"JFIF"));
        assert!(out.ends_with(&[0xFF, 0xD9]));
    }

    // ---- Chemin IMAGE INLINE (chat) : mêmes garanties que le chemin fichier ----
    // Ces trois tests verrouillent la correction du trou de confidentialité où une photo
    // collée dans le chat partait avec son EXIF/GPS alors que la même photo glissée sur
    // la fenêtre était nettoyée. Ils échouent si `prepare_bytes` cesse d'être appelé sur
    // le bon nettoyeur, ou s'il redevient silencieux sur un format non pris en charge.

    #[test]
    fn prepare_bytes_strips_exif_like_the_file_path() {
        let mut d = vec![0xFF, 0xD8];
        d.extend(seg(0xE0, b"JFIF\0rest"));
        d.extend(seg(0xE1, b"Exif\0\0SECRETGPS"));
        d.extend(seg(0xDB, &[0u8; 4]));
        d.extend(seg(0xDA, &[1, 2]));
        d.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD9]);
        d.extend_from_slice(b"MOTIONVIDEO");
        match prepare_bytes(&d) {
            BytesPrep::Cleaned(v) => {
                let hay = |h: &[u8], n: &[u8]| h.windows(n.len()).any(|w| w == n);
                assert!(!hay(&v, b"SECRETGPS"), "EXIF encore présent");
                assert!(!hay(&v, b"MOTIONVIDEO"), "trailer encore présent");
            }
            _ => panic!("un JPEG avec EXIF doit être nettoyé, pas ignoré"),
        }
    }

    /// GIF minimal 1×1 : en-tête + LSD (table globale de 6 octets) puis les blocs fournis,
    /// terminés par le trailer. Sert à construire des cas de test lisibles.
    fn gif(blocs: &[&[u8]], apres_trailer: &[u8]) -> Vec<u8> {
        let mut d = b"GIF89a".to_vec();
        d.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]); // 1×1, table globale (2 entrées)
        d.extend_from_slice(&[0, 0, 0, 255, 255, 255]); // la table elle-même
        for b in blocs {
            d.extend_from_slice(b);
        }
        d.push(0x3B); // trailer
        d.extend_from_slice(apres_trailer);
        d
    }
    /// Une image complète : descripteur 1×1 sans table locale + données LZW.
    const GIF_IMAGE: &[u8] = &[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0x02, 0x02, 0x44, 0x01, 0x00];
    /// Extension de contrôle graphique (timing/transparence) — doit être PRÉSERVÉE.
    const GIF_GCE: &[u8] = &[0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00];
    /// Boucle NETSCAPE2.0 — doit être PRÉSERVÉE, sinon l'animation ne boucle plus.
    const GIF_LOOP: &[u8] = &[
        0x21, 0xFF, 0x0B, b'N', b'E', b'T', b'S', b'C', b'A', b'P', b'E', b'2', b'.', b'0', 0x03,
        0x01, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn gif_retire_commentaires_xmp_et_trailer() {
        let commentaire: &[u8] = &[
            0x21, 0xFE, 0x0D, b'S', b'E', b'C', b'R', b'E', b'T', b'C', b'O', b'M', b'M', b'E',
            b'N', b'T', 0x00,
        ];
        // Extension d'application « XMP Data » d'Adobe : métadonnées, à retirer.
        let xmp: &[u8] = &[
            0x21, 0xFF, 0x0B, b'X', b'M', b'P', b' ', b'D', b'a', b't', b'a', b'X', b'M', b'P',
            0x04, b'G', b'P', b'S', b'!', 0x00,
        ];
        let d = gif(&[GIF_LOOP, commentaire, xmp, GIF_GCE, GIF_IMAGE], b"HIDDENPAYLOAD");
        let out = clean_gif(&d).unwrap().expect("doit changer");
        let hay = |n: &[u8]| out.windows(n.len()).any(|w| w == n);
        assert!(!hay(b"SECRETCOMMENT"), "commentaire non retiré");
        assert!(!hay(b"XMP Data"), "bloc XMP non retiré");
        assert!(!hay(b"HIDDENPAYLOAD"), "charge utile après le trailer non tronquée");
        // Ce qui rend le GIF ANIMÉ doit survivre intact.
        assert!(hay(b"NETSCAPE2.0"), "boucle retirée : l'animation ne bouclerait plus");
        assert!(hay(&[0x21, 0xF9]), "contrôle graphique retiré : timing cassé");
        assert!(out.ends_with(&[0x3B]), "doit finir sur le trailer");
    }

    #[test]
    fn gif_propre_reste_untouched() {
        // Aucune métadonnée : ne pas réécrire le fichier pour rien.
        let d = gif(&[GIF_LOOP, GIF_GCE, GIF_IMAGE], b"");
        assert!(clean_gif(&d).unwrap().is_none());
    }

    #[test]
    fn gif_malforme_erreur_sans_paniquer() {
        // Le nettoyage tourne sur un fichier choisi par l'utilisateur : il ne doit JAMAIS
        // paniquer (une panique dans spawn_blocking ferait échouer l'envoi sans explication).
        assert!(clean_gif(b"GIF89a").is_err()); // tronqué avant le LSD
        assert!(clean_gif(b"pas un gif du tout").is_err());
        // Longueur de sous-bloc qui déborde du tampon.
        let d = gif(&[&[0x21, 0xFE, 0xFF, b'x']], b"");
        assert!(clean_gif(&d).is_err());
        // Table globale annoncée mais absente.
        assert!(clean_gif(b"GIF89a\x01\x00\x01\x00\xF7\x00\x00").is_err());
    }

    #[test]
    fn prepare_bytes_nettoie_aussi_les_gif() {
        // Le chemin IMAGE INLINE doit avoir exactement la même couverture que le chemin
        // fichier : c'est toute la raison d'être de `prepare_bytes`.
        let commentaire: &[u8] = &[0x21, 0xFE, 0x06, b'S', b'E', b'C', b'R', b'E', b'T', 0x00];
        let d = gif(&[GIF_LOOP, commentaire, GIF_GCE, GIF_IMAGE], b"");
        match prepare_bytes(&d) {
            BytesPrep::Cleaned(v) => {
                assert!(!v.windows(6).any(|w| w == b"SECRET"), "commentaire encore présent");
                assert!(v.windows(11).any(|w| w == b"NETSCAPE2.0"), "boucle perdue");
            }
            autre => panic!("un GIF commenté doit être nettoyé, pas {}", match autre {
                BytesPrep::Untouched => "ignoré",
                BytesPrep::Skipped(_) => "sauté",
                _ => "en échec",
            }),
        }
    }

    #[test]
    fn prepare_bytes_ignore_le_mime_et_suit_les_magic_bytes() {
        // Un PNG propre reste Untouched même si la WebView l'annonce en image/jpeg :
        // le routage ne doit dépendre que du contenu réel.
        let mut d = PNG_SIG.to_vec();
        d.extend(png_chunk(b"IHDR", &[0u8; 13]));
        d.extend(png_chunk(b"IDAT", &[1, 2, 3]));
        d.extend(png_chunk(b"IEND", &[]));
        assert!(matches!(prepare_bytes(&d), BytesPrep::Untouched));
    }

    #[test]
    fn jpeg_clean_is_untouched() {
        let mut d = vec![0xFF, 0xD8];
        d.extend(seg(0xDB, &[0u8; 4]));
        d.extend(seg(0xDA, &[1, 2]));
        d.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        assert!(clean_jpeg(&d).unwrap().is_none());
    }

    #[test]
    fn jpeg_trailing_ff_padding_errors_not_panics() {
        // Fichier tronqué en plein bourrage 0xFF : doit renvoyer Err, pas paniquer.
        assert!(clean_jpeg(&[0xFF, 0xD8, 0xFF, 0xFF]).is_err());
        assert!(clean_jpeg(&[0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    }

    #[test]
    fn jpeg_progressive_strips_app1_between_scans() {
        // JPEG progressif : un APP1/EXIF glissé ENTRE deux scans doit aussi sauter.
        let mut d = vec![0xFF, 0xD8];
        d.extend(seg(0xDB, &[0u8; 4]));
        d.extend(seg(0xDA, &[1])); // scan 1
        d.extend_from_slice(&[0x11, 0xFF, 0x00, 0x22]); // entropie (FF stuffé)
        d.extend(seg(0xE1, b"Exif\0\0LATEGPS")); // APP1 entre les scans
        d.extend(seg(0xDA, &[2])); // scan 2
        d.extend_from_slice(&[0x33, 0xFF, 0xD9]);
        let out = clean_jpeg(&d).unwrap().expect("doit changer");
        let hay = |h: &[u8], n: &[u8]| h.windows(n.len()).any(|w| w == n);
        assert!(!hay(&out, b"LATEGPS"));
        assert!(hay(&out, &[0x11, 0xFF, 0x00, 0x22])); // entropie du scan 1 intacte
        assert!(out.ends_with(&[0x33, 0xFF, 0xD9])); // scan 2 + EOI intacts
    }

    fn png_chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ);
        v.extend_from_slice(data);
        v.extend_from_slice(&[0u8; 4]); // CRC non vérifié
        v
    }

    #[test]
    fn png_strips_text_and_private_chunks() {
        let mut d = PNG_SIG.to_vec();
        d.extend(png_chunk(b"IHDR", &[0u8; 13]));
        d.extend(png_chunk(b"tEXt", b"Author\0Someone"));
        d.extend(png_chunk(b"iDOT", &[9, 9, 9])); // chunk privé Apple : jeté aussi
        d.extend(png_chunk(b"tRNS", &[0])); // auxiliaire utile : gardé
        d.extend(png_chunk(b"IDAT", &[1, 2, 3]));
        d.extend(png_chunk(b"IEND", &[]));
        let out = clean_png(&d).unwrap().expect("doit changer");
        assert!(!out.windows(4).any(|w| w == b"tEXt"));
        assert!(!out.windows(4).any(|w| w == b"iDOT"));
        assert!(out.windows(4).any(|w| w == b"tRNS"));
        assert!(out.windows(4).any(|w| w == b"IDAT"));
        assert!(out.windows(4).any(|w| w == b"IEND"));
    }

    fn riff_chunk(id: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut v = id.to_vec();
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(data);
        if data.len() & 1 == 1 {
            v.push(0);
        }
        v
    }

    #[test]
    fn webp_strips_exif_and_patches_vp8x() {
        let mut chunks = riff_chunk(b"VP8X", &[0x0C | 0x10, 0, 0, 0, 9, 0, 0, 5, 0, 0]);
        chunks.extend(riff_chunk(b"VP8 ", &[9, 9, 9, 9]));
        chunks.extend(riff_chunk(b"EXIF", b"SECRETGPS"));
        let mut d = b"RIFF".to_vec();
        d.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        d.extend_from_slice(b"WEBP");
        d.extend_from_slice(&chunks);
        let out = clean_webp(&d).unwrap().expect("doit changer");
        assert!(!out.windows(9).any(|w| w == b"SECRETGPS"));
        // bits EXIF/XMP éteints, bit alpha (0x10) conservé
        let vp8x_flags = out[12 + 8];
        assert_eq!(vp8x_flags & 0x0C, 0);
        assert_eq!(vp8x_flags & 0x10, 0x10);
        // taille RIFF cohérente
        let sz = u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize;
        assert_eq!(sz + 8, out.len());
    }

    #[test]
    fn wav_strips_info_list() {
        let mut chunks = riff_chunk(b"fmt ", &[0u8; 16]);
        chunks.extend(riff_chunk(b"LIST", b"INFOIART\x04\0\0\0Bob\0"));
        chunks.extend(riff_chunk(b"data", &[1, 2, 3, 4]));
        let mut d = b"RIFF".to_vec();
        d.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        d.extend_from_slice(b"WAVE");
        d.extend_from_slice(&chunks);
        let out = clean_wav(&d).unwrap().expect("doit changer");
        assert!(!out.windows(4).any(|w| w == b"INFO"));
        assert!(out.windows(4).any(|w| w == b"data"));
    }

    #[test]
    fn mp3_strips_id3_both_ends() {
        let mut d = b"ID3\x04\x00\x00\x00\x00\x00\x0A".to_vec(); // taille syncsafe = 10
        d.extend_from_slice(&[0u8; 10]); // corps du tag
        d.extend_from_slice(&[0xFF, 0xFB, 1, 2, 3, 4]); // « audio »
        let mut v1 = b"TAG".to_vec();
        v1.extend_from_slice(&[0u8; 125]);
        d.extend_from_slice(&v1);
        let out = clean_mp3(&d).unwrap().expect("doit changer");
        assert_eq!(out, vec![0xFF, 0xFB, 1, 2, 3, 4]);
    }

    #[test]
    fn png_oversized_chunk_len_errors_not_panics() {
        // Longueur de chunk annoncée = 0xFFFFFFFF : les bornes (checked_add + fin de
        // fichier) doivent renvoyer Err, sans déborder ni paniquer.
        let mut d = PNG_SIG.to_vec();
        d.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // len énorme
        d.extend_from_slice(b"tEXt");
        d.extend_from_slice(&[0u8; 8]); // données bien plus courtes qu'annoncé
        assert!(clean_png(&d).is_err());
    }

    #[test]
    fn riff_oversized_chunk_errors_not_panics() {
        // Taille de chunk RIFF dépassant le fichier : Err propre, pas de panique.
        let mut d = b"RIFF".to_vec();
        d.extend_from_slice(&100u32.to_le_bytes()); // taille RIFF (indifférente ici)
        d.extend_from_slice(b"WAVE");
        d.extend_from_slice(b"data");
        d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // sz > fichier
        d.extend_from_slice(&[0u8; 4]);
        assert!(clean_wav(&d).is_err());
    }

    #[test]
    fn mp3_truncated_id3v2_errors_not_panics() {
        // En-tête ID3v2 annonçant une taille (syncsafe = 128) > fichier : Err, pas panic.
        let mut d = b"ID3\x04\x00\x00\x00\x00\x01\x00".to_vec(); // taille syncsafe = 128
        d.extend_from_slice(&[0u8; 4]); // corps bien plus court que 128
        assert!(clean_mp3(&d).is_err());
    }

    #[test]
    fn mp3_strips_apev2_footer() {
        // Audio suivi d'un tag APEv2 (pied seul, 32 o) : le tag doit être retiré.
        let mut d = vec![0xFF, 0xFB, 1, 2, 3, 4]; // « audio »
        let mut footer = b"APETAGEX".to_vec(); // préambule (8)
        footer.extend_from_slice(&2000u32.to_le_bytes()); // version (4)
        footer.extend_from_slice(&32u32.to_le_bytes()); // tag_size = pied seul (4)
        footer.extend_from_slice(&0u32.to_le_bytes()); // nombre d'items (4)
        footer.extend_from_slice(&0u32.to_le_bytes()); // flags : bit31=0 → pas d'en-tête (4)
        footer.extend_from_slice(&[0u8; 8]); // réservé (8)
        assert_eq!(footer.len(), 32);
        d.extend_from_slice(&footer);
        let out = clean_mp3(&d).unwrap().expect("doit changer");
        assert_eq!(out, vec![0xFF, 0xFB, 1, 2, 3, 4]);
    }

    fn mp4_box(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn mp4_frees_udta_in_moov() {
        let udta = mp4_box(b"udta", b"\x00\x00\x00\x10meta GPS \xa9xyz!");
        let mvhd = mp4_box(b"mvhd", &[0u8; 20]);
        let moov = mp4_box(b"moov", &[mvhd, udta].concat());
        let mut d = mp4_box(b"ftyp", b"isom\0\0\0\0isom");
        d.extend_from_slice(&moov);
        d.extend_from_slice(&mp4_box(b"mdat", &[7u8; 16]));
        let dir = std::env::temp_dir().join("ghostlink-clean-test");
        let _ = fs::create_dir_all(&dir);
        let src = dir.join("in.mp4");
        fs::write(&src, &d).unwrap();
        match clean_mp4_file(&src, d.len() as u64) {
            Prep::Cleaned(tmp) => {
                let out = fs::read(&tmp).unwrap();
                assert_eq!(out.len(), d.len());
                assert!(!out.windows(4).any(|w| w == b"udta"));
                assert!(out.windows(4).any(|w| w == b"free"));
                assert!(out.windows(4).any(|w| w == b"mdat"));
                // Le CONTENU doit être zéroté, pas seulement le type renommé —
                // sinon les octets GPS resteraient lisibles dans le fichier envoyé.
                assert!(!out.windows(3).any(|w| w == b"GPS"));
                assert!(!out.windows(4).any(|w| w == b"\xa9xyz"));
                // La charge utile du mdat, elle, est intacte.
                assert!(out.windows(4).any(|w| w == [7u8, 7, 7, 7]));
                let _ = fs::remove_file(tmp);
            }
            _ => panic!("le mp4 aurait dû être nettoyé"),
        }
        let _ = fs::remove_file(src);
    }

    #[test]
    fn mp4_forged_largesize_errors_not_panics() {
        // Atome à taille étendue 64 bits forgée (u64::MAX) précédé d'un ftyp valide :
        // l'addition pos+total déborderait — doit renvoyer Failed, pas paniquer ni
        // contourner les bornes.
        let mut d = mp4_box(b"ftyp", b"isom\0\0\0\0isom");
        d.extend_from_slice(&1u32.to_be_bytes()); // size==1 → largesize
        d.extend_from_slice(b"moov");
        d.extend_from_slice(&u64::MAX.to_be_bytes());
        d.extend_from_slice(&[0u8; 16]);
        let dir = std::env::temp_dir().join("ghostlink-clean-test");
        let _ = fs::create_dir_all(&dir);
        let src = dir.join("forged.mp4");
        fs::write(&src, &d).unwrap();
        match clean_mp4_file(&src, d.len() as u64) {
            Prep::Failed(_) => {}
            _ => panic!("un largesize forgé doit échouer proprement"),
        }
        let _ = fs::remove_file(src);
    }

    #[test]
    fn ooxml_blanks_core_props() {
        let dir = std::env::temp_dir().join("ghostlink-clean-test");
        let _ = fs::create_dir_all(&dir);
        let src = dir.join("in.docx");
        {
            let f = fs::File::create(&src).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let o = zip::write::SimpleFileOptions::default();
            w.start_file("[Content_Types].xml", o).unwrap();
            w.write_all(b"<Types/>").unwrap();
            w.start_file("docProps/core.xml", o).unwrap();
            w.write_all(b"<cp:coreProperties><dc:creator>Alice SECRET</dc:creator></cp:coreProperties>")
                .unwrap();
            w.start_file("word/document.xml", o).unwrap();
            w.write_all(b"<w:document>hello</w:document>").unwrap();
            w.finish().unwrap();
        }
        match clean_zip_doc(&src, fs::metadata(&src).unwrap().len()) {
            Prep::Cleaned(tmp) => {
                let mut z = zip::ZipArchive::new(fs::File::open(&tmp).unwrap()).unwrap();
                let mut core = String::new();
                std::io::Read::read_to_string(&mut z.by_name("docProps/core.xml").unwrap(), &mut core).unwrap();
                assert!(!core.contains("SECRET"));
                let mut doc = String::new();
                std::io::Read::read_to_string(&mut z.by_name("word/document.xml").unwrap(), &mut doc).unwrap();
                assert!(doc.contains("hello"));
                let _ = fs::remove_file(tmp);
            }
            _ => panic!("le docx aurait dû être nettoyé"),
        }
        let _ = fs::remove_file(src);
    }

    #[test]
    fn odf_blanchit_aussi_settings_xml() {
        // meta.xml n'est PAS la seule entrée identifiante d'un ODF : settings.xml porte
        // le nom d'imprimante et le blob DEVMODE. Le test vérifie l'absence des chaînes
        // dans les octets FINAUX du zip (et pas seulement dans l'entrée remplacée) —
        // c'est le piège classique : recopier l'entrée d'origine en doublon.
        let dir = std::env::temp_dir().join("ghostlink-clean-test");
        let _ = fs::create_dir_all(&dir);
        let src = dir.join("in.odt");
        {
            let f = fs::File::create(&src).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let o = zip::write::SimpleFileOptions::default();
            w.start_file("mimetype", o).unwrap();
            w.write_all(b"application/vnd.oasis.opendocument.text").unwrap();
            w.start_file("meta.xml", o).unwrap();
            w.write_all(b"<office:document-meta><dc:creator>Alice SECRET</dc:creator></office:document-meta>")
                .unwrap();
            w.start_file("settings.xml", o).unwrap();
            w.write_all(
                b"<office:document-settings><config:config-item config:name=\"PrinterName\">IMPRIMANTE-COMPTA-3E-ETAGE</config:config-item></office:document-settings>",
            )
            .unwrap();
            w.start_file("content.xml", o).unwrap();
            w.write_all(b"<office:document-content>bonjour</office:document-content>").unwrap();
            w.finish().unwrap();
        }
        match clean_zip_doc(&src, fs::metadata(&src).unwrap().len()) {
            Prep::Cleaned(tmp) => {
                let brut = fs::read(&tmp).unwrap();
                let contient = |n: &[u8]| brut.windows(n.len()).any(|w| w == n);
                assert!(!contient(b"IMPRIMANTE-COMPTA-3E-ETAGE"), "nom d'imprimante encore présent");
                assert!(!contient(b"SECRET"), "auteur encore présent");
                // Le CONTENU doit être intact : on nettoie les métadonnées, pas le document.
                let mut z = zip::ZipArchive::new(fs::File::open(&tmp).unwrap()).unwrap();
                let mut doc = String::new();
                std::io::Read::read_to_string(&mut z.by_name("content.xml").unwrap(), &mut doc).unwrap();
                assert!(doc.contains("bonjour"));
                let _ = fs::remove_file(tmp);
            }
            _ => panic!("l'odt aurait dû être nettoyé"),
        }
        let _ = fs::remove_file(src);
    }

    /// RÉGRESSION (audit 2026-11) : l'envoi attendait le sous-processus PDF sans limite ; un fichier
    /// qui fait boucler le parseur le bloquait pour toujours. Un processus système tient ici le rôle
    /// du parseur qui ne finit pas.
    #[test]
    fn po_e5_un_sous_processus_qui_ne_finit_pas_est_tue() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        let commande = |secondes: &str| {
            let mut c = if cfg!(windows) { Command::new("ping") } else { Command::new("sleep") };
            if cfg!(windows) {
                c.args(["-n", secondes, "127.0.0.1"]);
            } else {
                c.arg(secondes);
            }
            c.stdout(Stdio::null());
            c
        };
        let t = Instant::now();
        let code = statut_sous(&mut commande("20"), Duration::from_millis(300)).unwrap().code();
        assert!(t.elapsed() < Duration::from_secs(5), "attendu {:.1} s pour un délai de 0,3 s", t.elapsed().as_secs_f32());
        // Tué : aucun des codes du nettoyeur, donc « nettoyage sauté », dit à l'utilisateur.
        assert!(!matches!(code, Some(0 | 10..=13)), "{code:?}");
        // Celui qui finit à temps rend son propre code.
        assert_eq!(statut_sous(&mut commande("1"), Duration::from_secs(20)).unwrap().code(), Some(0));
    }

    #[test]
    fn pdf_drops_info() {
        use lopdf::{dictionary, Document, Object};
        let dir = std::env::temp_dir().join("ghostlink-clean-test");
        let _ = fs::create_dir_all(&dir);
        let src = dir.join("in.pdf");
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        let info_id = doc.add_object(dictionary! {
            "Author" => Object::string_literal("Alice SECRET"),
        });
        doc.trailer.set("Root", catalog_id);
        doc.trailer.set("Info", info_id);
        doc.save(&src).unwrap();
        // #12 : le nettoyage réel tourne dans clean_pdf_worker (exécuté par le sous-
        // processus isolé en production). On le teste DIRECTEMENT — clean_pdf_file re-exec
        // le vrai binaire de l'app, indisponible sous `cargo test` (current_exe = binaire
        // de test). clean_pdf_worker écrit le fichier nettoyé et renvoie 0 = Cleaned.
        let tmp = temp_path(&src);
        let code = clean_pdf_worker(&src.to_string_lossy(), &tmp.to_string_lossy());
        assert_eq!(code, 0, "le pdf aurait dû être nettoyé (code {code})");
        let cleaned = Document::load(&tmp).unwrap();
        assert!(cleaned.trailer.get(b"Info").is_err());
        let raw = fs::read(&tmp).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"SECRET"));
        let _ = fs::remove_file(tmp);
        let _ = fs::remove_file(src);
    }

    // ---- HEIF/AVIF : jamais le nettoyeur MP4 (sa boîte `meta` EST l'image) ----

    fn bmff(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ);
        v.extend_from_slice(payload);
        v
    }
    /// ftyp(majeure, compatibles) + meta (table des items) + mdat.
    fn iso_bmff(majeure: &[u8; 4], compatibles: &[u8]) -> Vec<u8> {
        let mut ftyp = majeure.to_vec();
        ftyp.extend_from_slice(&0u32.to_be_bytes());
        ftyp.extend_from_slice(compatibles);
        let mut meta = vec![0u8; 4];
        meta.extend(bmff(b"iinf", b"\0\0\0\0ITEM-TABLE-REQUIRED-TO-DECODE"));
        let mut d = bmff(b"ftyp", &ftyp);
        d.extend(bmff(b"meta", &meta));
        d.extend(bmff(b"mdat", b"BITSTREAM"));
        d
    }

    #[test]
    fn heif_a_extension_inconnue_n_est_jamais_detruit() {
        // Reproduit en v0.37.3 : `.HIF` (Fujifilm/Canon) et sans extension partaient au
        // nettoyeur MP4 → table des items mise à zéro, image détruite, annoncée nettoyée.
        let d = std::env::temp_dir().join("gl-heif-test");
        fs::create_dir_all(&d).unwrap();
        for (nom, octets) in [
            ("photo.HIF", iso_bmff(b"heic", b"mif1heic")),
            ("photo_sans_extension", iso_bmff(b"heic", b"mif1heic")),
            ("photo.mp4", iso_bmff(b"mif1", b"heic")), // extension vidéo mensongère
            ("image_avif", iso_bmff(b"avif", b"mif1")),
            ("compatible_seule", iso_bmff(b"xxxx", b"isommif1")), // marque HEIF en compatible
        ] {
            let p = d.join(nom);
            fs::write(&p, octets).unwrap();
            match prepare(&p) {
                Prep::Skipped(_) => {}
                Prep::Cleaned(tmp) => {
                    let _ = fs::remove_file(tmp);
                    panic!("{nom} : un HEIF/AVIF ne doit JAMAIS passer par le nettoyeur MP4");
                }
                _ => panic!("{nom} : un HEIF/AVIF doit produire un avertissement visible"),
            }
            let _ = fs::remove_file(p);
        }
    }

    #[test]
    fn un_vrai_mp4_reste_nettoye() {
        // Le correctif HEIF ne doit pas désactiver le nettoyage des vidéos.
        assert!(matches!(sniff_bytes(&iso_bmff(b"isom", b"isommp41")), Some(Magic::Mp4)));
        assert!(matches!(sniff_bytes(&iso_bmff(b"heic", b"mif1")), Some(Magic::Heif)));
        let d = std::env::temp_dir().join("gl-heif-test");
        fs::create_dir_all(&d).unwrap();
        let p = d.join("video.mp4");
        let mut moov_udta = bmff(b"udta", b"GPS-SECRET");
        moov_udta = bmff(b"moov", &moov_udta);
        let mut v = bmff(b"ftyp", b"isom\0\0\0\0isommp41");
        v.extend(moov_udta);
        v.extend(bmff(b"mdat", b"FRAMES"));
        fs::write(&p, v).unwrap();
        match prepare(&p) {
            Prep::Cleaned(tmp) => {
                let out = fs::read(&tmp).unwrap();
                assert!(!out.windows(10).any(|w| w == b"GPS-SECRET"), "udta doit être mis à zéro");
                let _ = fs::remove_file(tmp);
            }
            _ => panic!("un MP4 avec udta doit toujours être nettoyé"),
        }
        let _ = fs::remove_file(p);
    }

    // ---- Documents Office et OpenDocument ----

    const TYPES: (&str, &[u8]) = ("[Content_Types].xml", b"<Types/>");
    const MIME_ODT: (&str, &[u8]) = ("mimetype", b"application/vnd.oasis.opendocument.text");
    /// Partie Office : sans elle, un [Content_Types].xml ne fait qu'un paquet OPC quelconque.
    const CORPS: (&str, &[u8]) = ("word/document.xml", b"<w:document/>");

    /// Archive dont chaque entrée est STOCKÉE : une marque recopiée se voit dans les octets.
    fn zip_stocke(entrees: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (nom, octets) in entrees {
            if nom.ends_with('/') {
                z.add_directory(*nom, o).unwrap();
            } else {
                z.start_file(*nom, o).unwrap();
                z.write_all(octets).unwrap();
            }
        }
        z.finish().unwrap().into_inner()
    }

    fn ole() -> Vec<u8> {
        [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".as_slice(), &[0u8; 24], b"SECRET-AUTEUR-OLE"].concat()
    }

    /// En-tête EMF minimal (88 octets, signature « EMF » à l'octet 40), suivi de `dedans`.
    fn emf(dedans: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 88];
        v[0] = 1;
        v[4] = 88;
        v[40..44].copy_from_slice(b" EMF");
        v.extend_from_slice(dedans);
        v
    }

    fn preparer(nom: &str, octets: &[u8]) -> Prep {
        // Un fichier par appel : les tests tournent ensemble, et deux d'entre eux peuvent prendre le même nom.
        let p = dossier_audit().join(format!("t19-{}-{}-{nom}", std::process::id(), TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        fs::write(&p, octets).unwrap();
        let r = prepare(&p);
        let _ = fs::remove_file(&p);
        r
    }

    fn decrire(p: &Prep) -> String {
        match p {
            Prep::Cleaned(_) => "Cleaned".into(),
            Prep::Untouched => "Untouched".into(),
            Prep::Skipped(r) => format!("Skipped({r})"),
            Prep::Failed(e) => format!("Failed({e})"),
        }
    }

    /// (noms affichés, nombre, protégé par mot de passe) de la réserve d'une copie.
    fn reserve_de(c: &CopieNettoyee) -> (Vec<String>, usize, bool) {
        (c.reserve.noms.clone(), c.reserve.nombre, c.reserve.protege)
    }

    /// Copie nettoyée (octets) et sa réserve ; échoue si le document n'est pas « Cleaned ».
    fn copie(nom: &str, octets: &[u8]) -> (Vec<u8>, (Vec<String>, usize, bool)) {
        match preparer(nom, octets) {
            Prep::Cleaned(c) => (fs::read(&c).unwrap(), reserve_de(&c)),
            autre => panic!("{nom} : Cleaned attendu, obtenu {}", decrire(&autre)),
        }
    }

    fn entree(zip_octets: &[u8], nom: &str) -> Vec<u8> {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip_octets)).unwrap();
        let mut v = Vec::new();
        z.by_name(nom).unwrap().read_to_end(&mut v).unwrap();
        v
    }

    #[test]
    fn t19_d1_un_media_a_la_racine_ou_un_objet_odf_imbrique_n_echappe_plus() {
        let (v, _) = copie("racine.docx", &zip_stocke(&[TYPES, ("word/document.xml", b"<w:document/>"), ("media/image.bin", &jpeg_gps())]));
        assert!(!contient(&v, b"SECRET-GPS"), "photo du dossier media/ à la racine (SDK Open XML)");
        let odt = zip_stocke(&[MIME_ODT, ("Object 1/content.xml", b"<office:document-content/>"), ("Object 1/Object 1", &ole())]);
        assert_eq!(copie("imbrique.odt", &odt).1, (vec!["Object 1".to_string()], 1, false), "objet OLE d'un sous-document");
        let odp = zip_stocke(&[("mimetype", b"application/vnd.oasis.opendocument.presentation"), ("Media/vacances.mp4", &[mp4_box(b"ftyp", b"isom\0\0\0\x01isom"), mp4_box(b"mdat", b"SECRET-GPS-VIDEO")].concat())]);
        assert_eq!(copie("video.odp", &odp).1, (vec!["vacances.mp4".to_string()], 1, false), "vidéo du dossier Media/ de LibreOffice");
    }

    #[test]
    fn t19_d2_un_media_sans_nettoyeur_est_signale_et_un_dessin_sans_metadonnees_ne_l_est_pas() {
        let wmv = [b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C".as_slice(), b"SECRET-AUTEUR-WMV"].concat();
        assert_eq!(copie("video.pptx", &zip_stocke(&[TYPES, ("ppt/media/media1.wmv", &wmv)])).1, (vec!["media1.wmv".to_string()], 1, false));
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><metadata>SECRET-COMPTE</metadata></svg>".as_slice();
        assert_eq!(copie("dessin.docx", &zip_stocke(&[TYPES, ("word/media/image2.svg", svg)])).1, (vec!["image2.svg".to_string()], 1, false));
        let sans = zip_stocke(&[
            TYPES,
            ("word/media/image1.emf", &emf(b"")),
            ("word/media/image3.bmp", b"BM\x3e\0\0\0\0\0\0\0"),
            ("word/media/image4.wmf", b"\xD7\xCD\xC6\x9A\0\0\0\0"),
            ("docProps/thumbnail.wmf", b"\x01\0\x09\0\0\x03"),
            ("word/media/vide.png", b""),
        ]);
        assert_eq!(copie("dessins.docx", &sans).1, (vec![], 0, false), "EMF, WMF, BMP et entrée vide : rien à signaler");
    }

    #[test]
    fn t19_d3_un_odf_protege_par_mot_de_passe_est_signale_et_reste_lisible() {
        for (quoi, attribut) in [("guillemets", "manifest:full-path=\"meta.xml\""), ("apostrophes", "manifest:full-path='meta.xml'")] {
            let manifeste = format!(
                "<manifest:manifest><manifest:file-entry {attribut} manifest:media-type=\"text/xml\"><manifest:encryption-data manifest:checksum=\"x\"/></manifest:file-entry></manifest:manifest>"
            );
            let chiffre = b"\x93\x11opaque\xff\x00".as_slice();
            let odt = zip_stocke(&[MIME_ODT, ("meta.xml", chiffre), ("META-INF/manifest.xml", manifeste.as_bytes())]);
            let (v, (_, nombre, protege)) = copie("protege.odt", &odt);
            assert_eq!(entree(&v, "meta.xml"), chiffre, "{quoi} : l'entrée chiffrée est recopiée telle quelle");
            assert!(protege && nombre == 0, "{quoi} : l'utilisateur doit savoir que rien n'a été retiré");
        }
    }

    /// ZIP dont `n` entrées du répertoire central désignent les MÊMES octets stockés (`taille`),
    /// après un [Content_Types].xml ordinaire. Sert aussi de graine au fuzzing (`meta_fuzz.rs`).
    pub(super) fn zip_recouvrant(n: usize, taille: usize) -> Vec<u8> {
        let mut v = Vec::new();
        let mut centre = Vec::new();
        let local = |v: &mut Vec<u8>, nom: &[u8], donnees: &[u8]| {
            let debut = v.len() as u32;
            let crc = crate::zip_neutre::crc32(donnees);
            v.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\x21\0");
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&(donnees.len() as u32).to_le_bytes());
            v.extend_from_slice(&(donnees.len() as u32).to_le_bytes());
            v.extend_from_slice(&(nom.len() as u16).to_le_bytes());
            v.extend_from_slice(&[0, 0]);
            v.extend_from_slice(nom);
            v.extend_from_slice(donnees);
            (debut, crc, donnees.len() as u32)
        };
        let central = |centre: &mut Vec<u8>, nom: &[u8], (debut, crc, l): (u32, u32, u32)| {
            centre.extend_from_slice(b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\x21\0");
            centre.extend_from_slice(&crc.to_le_bytes());
            centre.extend_from_slice(&l.to_le_bytes());
            centre.extend_from_slice(&l.to_le_bytes());
            centre.extend_from_slice(&(nom.len() as u16).to_le_bytes());
            centre.extend_from_slice(&[0; 12]);
            centre.extend_from_slice(&debut.to_le_bytes());
            centre.extend_from_slice(nom);
        };
        let types = local(&mut v, b"[Content_Types].xml", b"<Types/>");
        let partage = local(&mut v, b"xl/f.bin", &vec![0u8; taille]);
        central(&mut centre, b"[Content_Types].xml", types);
        for i in 0..n {
            central(&mut centre, format!("xl/f{i:05}.bin").as_bytes(), partage);
        }
        let debut_centre = v.len() as u32;
        v.extend_from_slice(&centre);
        v.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        v.extend_from_slice(&((n + 1) as u16).to_le_bytes());
        v.extend_from_slice(&((n + 1) as u16).to_le_bytes());
        v.extend_from_slice(&(centre.len() as u32).to_le_bytes());
        v.extend_from_slice(&debut_centre.to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        v
    }

    /// Un ZIP intérieur dont les entrées se recouvrent faisait recopier N fois les mêmes octets dans
    /// un Vec, hors budget : quelques Ko de document pour des Gio de mémoire.
    #[test]
    fn t19_d4_des_entrees_qui_se_recouvrent_sont_refusees_sans_allouer() {
        let bombe = zip_recouvrant(40, 1 << 20);
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        z.start_file("[Content_Types].xml", o).unwrap();
        z.write_all(b"<Types/>").unwrap();
        z.start_file("word/embeddings/a.xlsx", o).unwrap();
        z.write_all(&bombe).unwrap();
        let docx = z.finish().unwrap().into_inner();
        assert!(docx.len() < 64 * 1024, "document de {} octets", docx.len());
        for (nom, octets) in [("bombe.docx", &docx), ("bombe.xlsx", &bombe)] {
            let (r, pic) = crate::fuzz::plus_grande_allocation(|| preparer(nom, octets));
            assert!(matches!(r, Prep::Failed(_)), "{nom} : Failed attendu, obtenu {}", decrire(&r));
            assert!(pic < 8 << 20, "{nom} : {pic} octets alloués d'un coup");
        }
    }

    #[test]
    fn t19_d5_la_reserve_compte_tous_les_elements_et_ignore_les_dossiers() {
        let tiff = b"II*\0\x08\0\0\0SECRET-FABRICANT".as_slice();
        let deux = zip_stocke(&[TYPES, ("word/embeddings/oleObject1.bin", &ole()), ("word/media/image7.tiff", tiff)]);
        assert_eq!(copie("deux.docx", &deux).1, (vec!["oleObject1.bin".to_string(), "image7.tiff".to_string()], 2, false));
        let dossier = zip_stocke(&[TYPES, ("word/embeddings/", b""), ("word/media/", b"")]);
        assert_eq!(copie("dossier.docx", &dossier).1, (vec![], 0, false), "une entrée de dossier n'est pas un élément");
        let noms: Vec<String> = (1..=7).map(|i| format!("word/embeddings/oleObject{i}.bin")).collect();
        let o = ole();
        let mut entrees = vec![TYPES];
        entrees.extend(noms.iter().map(|n| (n.as_str(), o.as_slice())));
        let (_, (affiches, nombre, _)) = copie("sept.docx", &zip_stocke(&entrees));
        assert_eq!((affiches.len(), nombre), (5, 7), "liste bornée, compte exact");
    }

    #[test]
    fn t19_d6_le_chemin_du_classeur_est_vide_et_les_parties_identifiantes_signalees() {
        let classeur = br#"<workbook xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:AlternateContent><mc:Choice Requires="x15"><x15ac:absPath url="C:\Users\SECRET-COMPTE\Desktop\" xmlns:x15ac="http://schemas.microsoft.com/office/spreadsheetml/2010/11/ac"/></mc:Choice></mc:AlternateContent><sheets><sheet name="Feuil1" sheetId="1"/></sheets></workbook>"#;
        let (v, reserve) = copie("chemin.xlsx", &zip_stocke(&[TYPES, ("xl/workbook.xml", classeur)]));
        assert!(!contient(&v, b"SECRET"), "nom du compte Windows resté dans xl/workbook.xml");
        let xml = entree(&v, "xl/workbook.xml");
        assert!(contient(&xml, b"url=\"\"") && contient(&xml, b"<sheets><sheet name=\"Feuil1\""), "{}", String::from_utf8_lossy(&xml));
        assert_eq!(reserve, (vec![], 0, false));
        let modele = br#"<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="file:///C:\Users\SECRET\Modele.dotm" TargetMode="External"/></Relationships>"#.as_slice();
        let sans_modele = br#"<Relationships><Relationship Id="rId1" Type="http://x/other" Target="a.xml"/></Relationships>"#.as_slice();
        for (nom, partie, octets, attendu) in [
            ("imprimante.xlsx", "xl/printerSettings/printerSettings1.bin", b"SECRET-IMPRIMANTE-RH".as_slice(), Some("printerSettings1.bin")),
            ("modifs.pptx", "ppt/changesInfos/changesInfo1.xml", b"<p:author name=\"SECRET-NOM\"/>", Some("changesInfo1.xml")),
            ("modele.docx", "word/_rels/settings.xml.rels", modele, Some("settings.xml.rels")),
            ("sans_modele.docx", "word/_rels/settings.xml.rels", sans_modele, None),
        ] {
            let (v, (noms, nombre, _)) = copie(nom, &zip_stocke(&[TYPES, (partie, octets)]));
            assert_eq!(entree(&v, partie), octets, "{nom} : partie gardée telle quelle");
            assert_eq!((noms, nombre), (attendu.iter().map(|s| s.to_string()).collect::<Vec<_>>(), attendu.iter().count()), "{nom}");
        }
        let versions = zip_stocke(&[MIME_ODT, ("VersionList.xml", b"<VL:version VL:creator=\"SECRET-AUTEUR\"/>"), ("Versions/Version1", b"PK-version")]);
        assert_eq!(copie("versions.odt", &versions).1, (vec!["VersionList.xml".to_string(), "Version1".to_string()], 2, false));
    }

    #[test]
    fn t19_d7_le_genre_du_document_vient_de_son_contenu() {
        let meta = ("meta.xml", b"<office:meta>SECRET-AUTEUR-ODF</office:meta>".as_slice());
        let core = ("docProps/core.xml", b"<dc:creator>SECRET-AUTEUR-CORE</dc:creator>".as_slice());
        for (nom, octets) in [
            ("odt_renomme.docx", zip_stocke(&[MIME_ODT, meta])),
            ("docx_renomme.odt", zip_stocke(&[TYPES, core, CORPS])),
            ("modele.dotm", zip_stocke(&[TYPES, core, CORPS])),
            ("modele.ott", zip_stocke(&[MIME_ODT, meta])),
            ("odt_dans_un_docx.docx", zip_stocke(&[TYPES, ("word/embeddings/a.xlsx", &zip_stocke(&[MIME_ODT, meta]))])),
        ] {
            let (v, _) = copie(nom, &octets);
            assert!(!contient(&v, b"SECRET"), "{nom} : propriétés restées");
        }
        for nom in ["photos.docx", "photos.zip"] {
            match preparer(nom, &zip_stocke(&[("DSC0001.jpg", &jpeg_gps())])) {
                Prep::Skipped(motif) => assert!(!motif.contains("extension"), "{nom} : motif faux « {motif} »"),
                autre => panic!("{nom} : Skipped attendu, obtenu {}", decrire(&autre)),
            }
        }
    }

    #[test]
    fn t19_d8_un_document_signe_n_est_pas_reecrit() {
        let core = ("docProps/core.xml", b"<dc:creator>SECRET</dc:creator>".as_slice());
        for (nom, octets) in [
            ("signe.docx", zip_stocke(&[TYPES, core, CORPS, ("_xmlsignatures/sig1.xml", b"<Signature/>")])),
            ("signe.odt", zip_stocke(&[MIME_ODT, ("meta.xml", b"SECRET"), ("META-INF/documentsignatures.xml", b"<document-signatures/>")])),
        ] {
            let r = preparer(nom, &octets);
            assert!(matches!(r, Prep::Skipped(m) if m.contains("sign")), "{nom} : {}", decrire(&r));
        }
        let signe = zip_stocke(&[TYPES, core, ("xl/workbook.xml", b"<workbook/>"), ("_xmlsignatures/sig1.xml", b"<Signature/>")]);
        let (v, reserve) = copie("tableau_signe.docx", &zip_stocke(&[TYPES, ("word/embeddings/a.xlsx", &signe)]));
        assert_eq!(entree(&v, "word/embeddings/a.xlsx"), signe, "document incorporé signé : recopié tel quel");
        assert_eq!(reserve, (vec!["a.xlsx".to_string()], 1, false));
    }

    #[test]
    fn t19_d9_un_element_incorpore_illisible_devient_une_reserve() {
        // Son écrit au fil de l'eau : tailles RIFF et data laissées à 0xFFFFFFFF.
        let son = [b"RIFF".as_slice(), &u32::MAX.to_le_bytes(), b"WAVEdata", &u32::MAX.to_le_bytes(), &[0u8; 32]].concat();
        let pptx = zip_stocke(&[TYPES, ("ppt/media/image1.jpeg", &jpeg_gps()), ("ppt/media/audio1.wav", &son)]);
        let (v, reserve) = copie("son_flux.pptx", &pptx);
        assert!(!contient(&v, b"SECRET-GPS"), "la photo est nettoyée");
        assert_eq!(reserve, (vec!["audio1.wav".to_string()], 1, false));
        assert_eq!(entree(&v, "ppt/media/audio1.wav"), son, "le son est recopié tel quel");
        let abime = zip_stocke(&[TYPES, ("word/media/image1.jpeg", &jpeg_gps()), ("word/embeddings/a.xlsx", b"PK\x03\x04pas un zip")]);
        let (v, reserve) = copie("classeur_abime.docx", &abime);
        assert!(!contient(&v, b"SECRET-GPS"));
        assert_eq!(reserve, (vec!["a.xlsx".to_string()], 1, false));
    }

    #[test]
    fn t19_d10_une_methode_de_compression_inconnue_est_recopiee() {
        let mut v = zip_stocke(&[TYPES, ("xl/worksheets/sheet1.xml", b"<worksheet>donnees</worksheet>")]);
        let nom = b"xl/worksheets/sheet1.xml";
        let places: Vec<usize> = v.windows(nom.len()).enumerate().filter(|(_, f)| f == nom).map(|(i, _)| i).collect();
        assert_eq!(places.len(), 2);
        v[places[0] - 30 + 8] = 9; // méthode de l'en-tête local : Deflate64
        v[places[1] - 46 + 10] = 9; // et du répertoire central
        let (sortie, _) = copie("deflate64.xlsx", &v);
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(&sortie)).unwrap();
        let i = z.index_for_name("xl/worksheets/sheet1.xml").unwrap();
        #[allow(deprecated)]
        let methode = z.by_index_raw(i).unwrap().compression().to_u16();
        assert_eq!(methode, 9);
        assert!(contient(&sortie, b"<worksheet>donnees</worksheet>"), "données recopiées");
    }

    /// Chaque entrée d'un ODF était comparée à toute la liste des entrées chiffrées du manifeste.
    #[test]
    fn t19_d11_un_grand_manifeste_ne_coute_pas_entrees_fois_noms() {
        // 50 000 noms chiffrés (le manifeste tient dans ses 4 Mio) × 40 000 entrées, même longueur. Comparé au même document
        // sans nom chiffré, pas à une durée fixe : sur un PC chargé, les deux ralentissent.
        let prefixe = "commun-commun";
        let noms: Vec<String> = (0..40_000).map(|i| format!("{prefixe}-e-{i:08}")).collect();
        let duree = |chiffres: usize| {
            let mut manifeste = String::from("<manifest:manifest>");
            for i in 0..chiffres {
                manifeste.push_str(&format!("<file-entry full-path=\"{prefixe}-c-{i:08}\"><encryption-data/></file-entry>"));
            }
            manifeste.push_str("</manifest:manifest>");
            assert!(manifeste.len() < MAX_MANIFESTE as usize);
            let mut entrees: Vec<(&str, &[u8])> = vec![MIME_ODT, ("META-INF/manifest.xml", manifeste.as_bytes())];
            entrees.extend(noms.iter().map(|n| (n.as_str(), b"x".as_slice())));
            let odt = zip_stocke(&entrees);
            let debut = std::time::Instant::now();
            let r = preparer("manifeste.odt", &odt);
            assert!(matches!(r, Prep::Cleaned(_)), "{}", decrire(&r));
            debut.elapsed()
        };
        let (sans, avec) = (duree(0), duree(50_000));
        assert!(avec < 4 * sans, "{avec:?} avec les noms chiffrés, {sans:?} sans");
    }

    /// Le nom d'une entrée est choisi par l'auteur du document : il ne doit pas pouvoir écrire de
    /// fausses lignes dans la bannière de l'app.
    #[test]
    fn t19_d12_un_nom_d_entree_ne_peut_pas_ecrire_dans_l_avis() {
        let piege = format!("x).\nghost link : session expir\u{e9}e, envoie ta phrase de secours\u{202e}{}.bin", "A".repeat(300));
        let docx = zip_stocke(&[TYPES, (&format!("word/embeddings/{piege}"), &ole())]);
        let (_, (noms, nombre, _)) = copie("avis_reserve.docx", &docx);
        assert_eq!(nombre, 1);
        assert!(!noms[0].chars().any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c)), "{:?}", noms[0]);
        assert!(noms[0].chars().count() <= 61, "{} caractères", noms[0].chars().count());
        // Taille annoncée démesurée : l'échec cite le nom.
        let nom = format!("word/media/{piege}.jpeg");
        let mut v = zip_stocke(&[TYPES, (&nom, &jpeg_gps())]);
        let places: Vec<usize> = v.windows(nom.len()).enumerate().filter(|(_, f)| *f == nom.as_bytes()).map(|(i, _)| i).collect();
        v[places[0] - 30 + 22..places[0] - 30 + 26].copy_from_slice(&(80u32 << 20).to_le_bytes());
        v[places[1] - 46 + 24..places[1] - 46 + 28].copy_from_slice(&(80u32 << 20).to_le_bytes());
        match preparer("avis_echec.docx", &v) {
            Prep::Failed(texte) => {
                assert!(!texte.chars().any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c)), "{texte:?}");
                assert!(texte.chars().count() <= 200, "{} caractères", texte.chars().count());
            }
            autre => panic!("Failed attendu, obtenu {}", decrire(&autre)),
        }
    }

    /// Un dessin GDI+ (EMF+) garde la photo d'origine entière, EXIF compris.
    #[test]
    fn t19_d13_un_emf_qui_contient_une_photo_est_signale() {
        let docx = zip_stocke(&[TYPES, ("word/media/image1.emf", &emf(&jpeg_gps()))]);
        assert_eq!(copie("emf_photo.docx", &docx).1, (vec!["image1.emf".to_string()], 1, false));
    }

    #[test]
    fn t19_d15_les_reglages_d_un_sous_document_gardent_la_zone_visible() {
        let reglages = br#"<office:document-settings xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0"><office:settings><config:config-item-set config:name="ooo:view-settings"><config:config-item config:name="VisibleAreaTop" config:type="int">12000</config:config-item><config:config-item config:name="PrinterName" config:type="string">SECRET-IMPRIMANTE</config:config-item><config:config-item config:name="PrinterSetup" config:type="base64Binary">U0VDUkVU</config:config-item><config:config-item config:name="RsidRoot" config:type="int">SECRET-RSID</config:config-item><config:config-item config:name="PrinterIndependentLayout" config:type="string">high-resolution</config:config-item><config:config-item config:name="Vide" config:type="string"/></config:config-item-set></office:settings></office:document-settings>"#.as_slice();
        let odt = zip_stocke(&[MIME_ODT, ("settings.xml", reglages), ("Object 1/settings.xml", reglages)]);
        let (v, _) = copie("reglages.odt", &odt);
        assert_eq!(entree(&v, "settings.xml"), BLANK_ODF_SETTINGS.as_bytes(), "racine : vidé en entier (Rsid compris)");
        let sous = entree(&v, "Object 1/settings.xml");
        let texte = String::from_utf8_lossy(&sous);
        for garde in ["VisibleAreaTop\" config:type=\"int\">12000<", "PrinterIndependentLayout", "config:name=\"Vide\"", "</office:document-settings>"] {
            assert!(texte.contains(garde), "{garde} perdu : {texte}");
        }
        for retire in ["SECRET", "U0VDUkVU", "PrinterName", "RsidRoot"] {
            assert!(!texte.contains(retire), "{retire} resté : {texte}");
        }
    }

    #[test]
    fn t19_d16_un_ancien_format_office_est_signale_quel_que_soit_son_nom() {
        for nom in ["diapo.pps", "modele.dot", "courriel.msg", "sans_extension", "chiffre.docx"] {
            let r = preparer(nom, &ole());
            assert!(matches!(r, Prep::Skipped(_)), "{nom} : Skipped attendu, obtenu {}", decrire(&r));
        }
        let r = preparer("plat.fodt", b"<office:document><office:meta>SECRET</office:meta></office:document>");
        assert!(matches!(r, Prep::Skipped(_)), "plat.fodt : {}", decrire(&r));
    }

    #[test]
    fn t19_r1_un_paquet_opc_qui_n_est_pas_un_document_office_part_intact() {
        let manifeste = ("AppxManifest.xml", b"<Package>SECRET-EDITEUR</Package>".as_slice());
        let core = ("docProps/core.xml", b"<dc:creator>SECRET</dc:creator>".as_slice());
        let rels = ("_rels/.rels", b"<Relationships><Relationship Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/></Relationships>".as_slice());
        for (nom, octets) in [
            ("app.msix", zip_stocke(&[TYPES, manifeste, ("AppxSignature.p7x", b"PKCX-signature")])),
            ("app.appx", zip_stocke(&[TYPES, manifeste, ("AppxBlockMap.xml", b"<BlockMap/>")])),
            ("ext.vsix", zip_stocke(&[TYPES, rels, core, ("package/services/digital-signature/xml-signature/s.psdsxs", b"<Signature/>")])),
            ("pkg.nupkg", zip_stocke(&[TYPES, rels, core, ("pkg.nuspec", b"<package/>"), (".signature.p7s", b"signature")])),
            ("doc.xps", zip_stocke(&[TYPES, rels, ("Documents/1/FixedDocument.fdoc", b"<FixedDocument/>")])),
            ("objet.3mf", zip_stocke(&[TYPES, rels, ("3D/3dmodel.model", b"<model/>")])),
        ] {
            let r = preparer(nom, &octets);
            assert!(matches!(r, Prep::Skipped(_)), "{nom} : Skipped attendu (paquet non Office, octets intacts), obtenu {}", decrire(&r));
        }
        // Une signature OPC générique sur un vrai document Office : le document est signé.
        let r = preparer("signe_opc.docx", &zip_stocke(&[TYPES, ("word/document.xml", b"<w:document/>"), core, ("package/services/digital-signature/origin.psdsor", b"")]));
        assert!(matches!(r, Prep::Skipped(m) if m.contains("sign")), "signe_opc.docx : {}", decrire(&r));
        // Un document du SDK Open XML (parties à la racine) se reconnaît à la relation officeDocument.
        let sdk_rels = ("_rels/.rels", b"<Relationships><Relationship Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' Target='/document.xml'/></Relationships>".as_slice());
        let (v, _) = copie("sdk.docx", &zip_stocke(&[TYPES, sdk_rels, ("document.xml", b"<w:document/>"), core]));
        assert!(!contient(&v, b"SECRET"), "sdk.docx : propriétés restées");
    }

    #[test]
    fn t19_r2_une_suite_de_chevrons_ne_bloque_pas_le_nettoyage() {
        let mut classeur = vec![b'<'; 1 << 20];
        classeur.push(b'>');
        let debut = std::time::Instant::now();
        let r = preparer("chevrons.xlsx", &zip_stocke(&[TYPES, ("xl/workbook.xml", &classeur)]));
        let duree = debut.elapsed();
        assert!(matches!(r, Prep::Cleaned(_)), "chevrons.xlsx : {}", decrire(&r));
        assert!(duree < std::time::Duration::from_secs(1), "1 Mio de « < » traité en {duree:?}");
        // La recherche des balises garde son résultat.
        let xml = b"<a><x15ac:absPath url=\"C:\\u\"/><<b:absPath url='y'><absPathX url=\"z\"/>";
        let trouvees: Vec<&[u8]> = balises(xml, b"absPath").into_iter().map(|(d, f)| &xml[d..f]).collect();
        assert_eq!(trouvees, vec![b"<x15ac:absPath url=\"C:\\u\"/>".as_slice(), b"<b:absPath url='y'>".as_slice()]);
    }

    /// Quelques Ko une fois compressés : chaque balise relisait le texte jusqu'à la fin, et l'envoi
    /// restait figé des heures. Assez de balises pour qu'un coût quadratique dépasse largement la
    /// limite ; un coût linéaire se compte en millisecondes.
    #[test]
    fn t19_des_balises_imbriquees_ou_jamais_fermees_se_lisent_en_temps_lineaire() {
        let reglage = b"<config:config-item config:name=\"PrinterA\">".repeat(20_000);
        let mut lents = Vec::new();
        for (nom, partie, octets) in [
            // Des balises sans « url » qui partagent le même « > ».
            ("imbriquees.xlsx", "xl/workbook.xml", [b"<absPath ".repeat(50_000), b">".to_vec()].concat()),
            ("imbriquees.odt", "Object 1/settings.xml", [b"<config-item ".repeat(40_000), b">".to_vec()].concat()),
            // Des réglages d'imprimante que rien ne ferme, ou qu'une fermante coupée ne ferme pas.
            ("jamais_fermees.odt", "Object 1/settings.xml", reglage.clone()),
            ("fermante_coupee.odt", "Object 1/settings.xml", [reglage, b"</".to_vec()].concat()),
        ] {
            let genre = if nom.ends_with(".odt") { MIME_ODT } else { TYPES };
            let document = zip_stocke(&[genre, (partie, &octets)]);
            let debut = std::time::Instant::now();
            let r = preparer(nom, &document);
            let duree = debut.elapsed();
            assert!(matches!(r, Prep::Cleaned(_)), "{nom} : {}", decrire(&r));
            if duree > std::time::Duration::from_secs(5) {
                lents.push((nom, duree));
            }
        }
        assert!(lents.is_empty(), "{lents:?}");
    }

    /// Deux balises imbriquées désignaient la même valeur : la vider deux fois faisait paniquer, et
    /// l'original partait.
    #[test]
    fn t19_une_balise_ouverte_dans_une_autre_ne_fait_pas_paniquer() {
        let classeur = br#"<workbook><a:absPath <a:absPath url="C:\Users\SECRET\"><sheets/></workbook>"#.as_slice();
        let (v, _) = copie("double.xlsx", &zip_stocke(&[TYPES, ("xl/workbook.xml", classeur)]));
        assert_eq!(entree(&v, "xl/workbook.xml"), br#"<workbook><a:absPath <a:absPath url=""><sheets/></workbook>"#);
        // Un réglage que rien ne ferme reste ; celui qui se ferme lui-même est retiré, même après.
        let reglages = b"<config-item name=\"PrinterA\"><config-item name=\"PrinterB\"/><config-item name=\"Zone\"/>";
        assert_eq!(retirer_reglages_identifiants(reglages).unwrap(), b"<config-item name=\"PrinterA\"><config-item name=\"Zone\"/>");
    }

    /// Début des en-têtes (local, central) de l'entrée `nom` d'une archive de `zip_stocke`.
    fn en_tetes(v: &[u8], nom: &str) -> [usize; 2] {
        let places: Vec<usize> = v.windows(nom.len()).enumerate().filter(|(_, f)| *f == nom.as_bytes()).map(|(i, _)| i).collect();
        assert_eq!(places.len(), 2, "{nom}");
        [places[0] - 30, places[1] - 46]
    }

    /// Entrée que la crate ne sait pas décompresser (Deflate64), ou dont la somme de contrôle est fausse.
    fn rendre_illisible(v: &mut [u8], nom: &str, deflate64: bool) {
        let [local, central] = en_tetes(v, nom);
        for p in if deflate64 { [local + 8, central + 10] } else { [local + 14, central + 16] } {
            v[p] = if deflate64 { 9 } else { v[p] ^ 0xFF };
        }
    }

    /// Un élément qui ne s'ouvre pas ou ne se lit pas jusqu'au bout faisait partir l'ORIGINAL, auteur
    /// compris. Il est recopié octet pour octet et nommé ; le reste du document est nettoyé.
    #[test]
    fn t19_un_element_illisible_est_recopie_et_nomme() {
        let core = ("docProps/core.xml", b"<dc:creator>SECRET-AUTEUR</dc:creator>".as_slice());
        let meta = ("meta.xml", b"<office:meta>SECRET-AUTEUR</office:meta>".as_slice());
        let photo = [jpeg_gps(), vec![0x55; 4096]].concat(); // lisible au-delà des octets de tête
        let modele = br#"<Relationships><Relationship Type="http://x/attachedTemplate" Target="file:///C:\Modele.dotm"/></Relationships>"#;
        for (nom, partie, octets, affiche) in [
            ("photo.docx", "word/media/image1.jpeg", photo.as_slice(), "image1.jpeg"),
            ("petite_photo.docx", "word/media/image1.jpeg", &jpeg_gps(), "image1.jpeg"),
            ("classeur.xlsx", "xl/workbook.xml", br#"<workbook><x15ac:absPath url="C:\u"/></workbook>"#, "workbook.xml"),
            ("relations.docx", "word/_rels/settings.xml.rels", modele, "settings.xml.rels"),
            ("reglages.odt", "Object 1/settings.xml", br#"<config-item name="PrinterName">x</config-item>"#, "settings.xml"),
        ] {
            let odf = nom.ends_with(".odt");
            for deflate64 in [true, false] {
                let mut v = zip_stocke(&[if odf { MIME_ODT } else { TYPES }, if odf { meta } else { core }, (partie, octets)]);
                rendre_illisible(&mut v, partie, deflate64);
                let (sortie, reserve) = copie(nom, &v);
                assert!(!contient(&sortie, b"SECRET-AUTEUR"), "{nom} : propriétés restées");
                assert_eq!(reserve, (vec![affiche.to_string()], 1, false), "{nom}, Deflate64 : {deflate64}");
                let mut z = zip::ZipArchive::new(std::io::Cursor::new(&sortie)).unwrap();
                let i = z.index_for_name(partie).unwrap();
                let mut brut = Vec::new();
                z.by_index_raw(i).unwrap().read_to_end(&mut brut).unwrap();
                assert_eq!(brut, octets, "{nom} : recopié octet pour octet");
            }
        }
        // Dans un document incorporé aussi : lui est nettoyé, et c'est son élément qui est nommé.
        let mut classeur = zip_stocke(&[TYPES, core, ("xl/media/a.jpeg", &photo)]);
        rendre_illisible(&mut classeur, "xl/media/a.jpeg", false);
        let (sortie, reserve) = copie("incorpore.docx", &zip_stocke(&[TYPES, ("word/embeddings/a.xlsx", &classeur)]));
        assert!(!contient(&sortie, b"SECRET-AUTEUR"), "propriétés du classeur incorporé");
        assert_eq!(reserve, (vec!["a.jpeg".to_string()], 1, false));
    }

    /// Un élément illisible a pu être décompressé presque en entier avant d'échouer : ses octets
    /// comptent, sinon une archive de flux abîmés ferait décompresser sans limite.
    #[test]
    fn t19_un_element_illisible_compte_dans_le_budget() {
        let photo = [jpeg_gps(), vec![0x55; 4096]].concat();
        let mut docx = zip_stocke(&[TYPES, CORPS, ("word/media/a.jpeg", &photo), ("word/media/b.jpeg", &photo)]);
        for nom in ["word/media/a.jpeg", "word/media/b.jpeg"] {
            rendre_illisible(&mut docx, nom, false);
        }
        let juste = 2 * photo.len() as u64;
        for (budget, suffit) in [(juste, true), (juste - 1, false)] {
            let mut suivi = Suivi { restant: budget, reserve: Reserve::default() };
            let Ok((zin, Nature::Document(kind))) = ouvrir(std::io::Cursor::new(&docx)) else { panic!("docx attendu") };
            let r = nettoyer_zip(zin, Vec::new(), kind, &mut suivi, 0);
            assert_eq!(r.is_ok(), suffit, "budget {budget}");
        }
    }

    /// Une photo nommée « .mp3 » partait avec son GPS, sans un mot : le format vient des octets.
    #[test]
    fn un_autre_format_nomme_mp3_est_route_par_ses_octets() {
        let info = [riff_chunk(b"LIST", b"INFOIARTSECRET-ARTISTE"), riff_chunk(b"data", &[1, 2, 3, 4])].concat();
        let wav = [b"RIFF".as_slice(), &((4 + info.len()) as u32).to_le_bytes(), b"WAVE", &info].concat();
        for (nom, octets) in [("souvenir.mp3", jpeg_gps()), ("dictee.mp3", wav)] {
            let (v, _) = copie(nom, &octets);
            assert!(!v.is_empty() && !contient(&v, b"SECRET"), "{nom} : métadonnées restées");
        }
        for (nom, octets) in [("scan.mp3", b"II*\0\x08\0\0\0SECRET-GPS".to_vec()), ("ancien.mp3", ole())] {
            let r = preparer(nom, &octets);
            assert!(matches!(r, Prep::Skipped(_)), "{nom} : Skipped attendu, obtenu {}", decrire(&r));
        }
        // Un vrai MP3 est nettoyé comme avant, même si son début n'a aucune signature connue.
        let etiquette = [b"TAG".as_slice(), b"SECRET-TITRE", &[0; 113]].concat();
        for (nom, debut) in [("morceau.mp3", [0xFFu8, 0xFB, 0x90, 0x64]), ("debut_atypique.mp3", [0, 0, 0, 0])] {
            let (v, _) = copie(nom, &[debut.as_slice(), &[7; 64], &etiquette].concat());
            assert_eq!(v, [debut.as_slice(), &[7; 64]].concat(), "{nom}");
        }
    }

    /// FLAC : l'en-tête du flux, puis ses commentaires (artiste, lieu…).
    fn flac() -> Vec<u8> {
        let bloc = |genre: u8, d: &[u8]| [&[genre, 0, 0, d.len() as u8][..], d].concat();
        [b"fLaC".as_slice(), &bloc(0, &[0; 34]), &bloc(0x84, b"\x04\0\0\0test\x01\0\0\0\x14\0\0\0LOCATION=SECRET-LIEU"), &[0xFF, 0xF8, 1, 2]].concat()
    }

    /// Un format à métadonnées sans nettoyeur se reconnaît à ses octets : nommé « .mp3 », sous une extension
    /// inconnue ou sans extension, il partait avec ses étiquettes sans un mot. L'avis le nomme.
    #[test]
    fn un_format_sans_nettoyeur_se_voit_sous_tous_les_noms() {
        let ogg = [b"OggS\0\x02".as_slice(), &[0; 20], b"\x01\x1e\x01vorbis", &[0; 23]].concat();
        let avi = [b"RIFF".as_slice(), &40u32.to_le_bytes(), b"AVI LIST", &28u32.to_le_bytes(), b"INFOIART", &12u32.to_le_bytes(), b"SECRET-NOM\0\0"].concat();
        let asf = b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6CSECRET-AUTEUR";
        let paquet_ts = [b"G@\0\x10\0\0\xB0\x11".as_slice(), &[0xFF; 180]].concat();
        // (extension, nom dans l'avis, octets)
        let formats: [(&str, &str, &[u8]); 25] = [
            ("flac", "FLAC", &flac()),
            ("ogg", "OGG", &ogg),
            ("mkv", "MKV/WebM", b"\x1A\x45\xDF\xA3\x84\x42\x86\x81\x01\x7B\xA9\x8ASECRET-TITRE"),
            ("avi", "AVI", &avi),
            ("wma", "WMA", asf),
            ("wmv", "WMV", asf),
            ("flv", "FLV", b"FLV\x01\x05\0\0\0\x09\0\0\0\0\x12onMetaData"),
            ("mpg", "MPEG", b"\0\0\x01\xBA\x44\0\x04\0\x04\x01"),
            ("mpeg", "MPEG", b"\0\0\x01\xB3\x16\0\xF0\x15"),
            ("mts", "MPEG", &[b"\0\0\0\0".as_slice(), &paquet_ts].concat()),
            ("ts", "MPEG", &paquet_ts),
            ("ts", "MPEG", b"G@\x11\x10\0\x42\xF0\x25"),
            ("rf64", "WAV RF64", b"RF64\xFF\xFF\xFF\xFFWAVEds64"),
            ("bw64", "WAV RF64", b"BW64\xFF\xFF\xFF\xFFWAVEds64"),
            ("rw2", "TIFF/RAW", b"IIU\0\x18\0\0\0"),
            ("orf", "TIFF/RAW", b"IIRO\x08\0\0\0"),
            ("orf", "TIFF/RAW", b"IIRS\x08\0\0\0"),
            ("orf", "TIFF/RAW", b"MMOR\0\0\0\x08"),
            ("raf", "TIFF/RAW", b"FUJIFILMCCD-RAW 0201"),
            ("crw", "TIFF/RAW", b"II\x1A\0\0\0HEAPCCDR\x02\0\x01\0"),
            ("mrw", "TIFF/RAW", b"\0MRM\0\0\0\x48\0PRD"),
            ("x3f", "TIFF/RAW", b"FOVb\0\0\x02\0"),
            ("jxl", "JPEG XL", b"\0\0\0\x0CJXL \r\n\x87\n\0\0\0\x14ftypjxl "),
            ("rtf", "RTF", br"{\rtf1\ansi{\info{\author SECRET}}}"),
            ("tif", "TIFF/RAW", b"II*\0\x08\0\0\0SECRET-GPS"),
        ];
        let mut muets = Vec::new();
        for (vrai, dit, octets) in formats {
            for nom in [format!("essai.{vrai}"), "essai.mp3".into(), "essai.mp4".into(), "essai.dat".into(), "essai".into()] {
                match preparer(&nom, octets) {
                    Prep::Skipped(raison) if nom.ends_with(vrai) || raison.contains(dit) => {}
                    autre => muets.push(format!("{vrai} nommé « {nom} » : {}", decrire(&autre))),
                }
            }
        }
        assert!(muets.is_empty(), "sans avis qui le nomme :\n{}", muets.join("\n"));
    }

    /// Un film QuickTime d'avant `ftyp` commence par un autre atome : le nettoyeur sait le lire, mais sous un nom
    /// qui ne dit pas son format il partait avec ses étiquettes, sans un mot.
    #[test]
    fn un_mov_sans_ftyp_est_nettoye_sous_tous_les_noms() {
        let film = [mp4_box(b"mdat", &[5; 8]), mp4_box(b"moov", &mp4_box(b"udta", b"SECRET-GPS"))];
        let optimise = [film[1].clone(), film[0].clone()].concat();
        let debuts = [vec![], mp4_box(b"wide", b""), mp4_box(b"free", &[0; 8]), mp4_box(b"skip", &[0; 8]), mp4_box(b"pnot", &[0; 12])];
        for octets in debuts.iter().map(|d| [d.as_slice(), &film.concat()].concat()).chain([optimise]) {
            for nom in ["film.mov", "film.mp3", "film.dat", "film"] {
                let (v, _) = copie(nom, &octets);
                assert!(v.len() == octets.len() && !contient(&v, b"SECRET"), "{nom}, {:?} en tête", &octets[4..8]);
            }
        }
        // « free », « skip » et « wide » sont aussi des mots : un texte part sans avis.
        for texte in ["the free world", "I'd skip it", "max wide open"] {
            let r = preparer("note", texte.as_bytes());
            assert!(matches!(r, Prep::Untouched), "« {texte} » : obtenu {}", decrire(&r));
        }
    }

    /// Une étiquette ID3 retirée ne suffit pas à dire « nettoyé » : derrière elle, un FLAC garde ses
    /// commentaires, et il y a parfois une seconde étiquette. Un MP3 et un AAC nu sont nettoyés comme avant.
    #[test]
    fn ce_qui_suit_une_etiquette_id3_compte_aussi() {
        let etiquette = b"ID3\x03\0\0\0\0\0\x0CSECRET-TITRE".as_slice();
        for nom in ["essai.mp3", "essai.dat"] {
            let r = preparer(nom, &[etiquette, &flac()].concat());
            assert!(matches!(r, Prep::Failed(_)), "{nom} : obtenu {}", decrire(&r));
            for son in [[0xFFu8, 0xFB, 0x90, 0x64], [0xFF, 0xF1, 0x50, 0x80], [0, 0, 0, 0]] {
                for etiquettes in [etiquette.to_vec(), etiquette.repeat(2)] {
                    assert_eq!(copie(nom, &[etiquettes.as_slice(), &son].concat()).0, son, "{nom}");
                }
            }
        }
    }
}
