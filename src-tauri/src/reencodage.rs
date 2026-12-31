//! Couche 9 : toute image affichée par la WebView est d'abord ré-encodée ici.
//!
//! Chromium décode les images avec des bibliothèques C/C++ (libwebp, libjpeg-turbo, libpng,
//! skcms…). CVE-2023-4863 (libwebp, exploitée avant correctif) montre qu'un seul fichier forgé
//! suffit à y exécuter du code, et notre WebView a accès à tout l'IPC de l'application : un
//! moteur de rendu compromis vaut plus cher ici que dans un onglet de navigateur.
//!
//! Ici, les octets sont décodés par des décodeurs RUST (png, zune-jpeg, gif, image-webp : sûrs en
//! mémoire, un défaut y devient une erreur, pas une exécution de code), dans des limites strictes,
//! puis ré-encodés par NOS encodeurs. Chromium ne voit plus que des octets que nous avons produits.
//! S'applique à toute origine : image reçue d'un pair (1-à-1, groupe), fichier reçu affiché en
//! aperçu, image déposée, collée ou choisie localement.
//!
//! Règles de sortie (le format est lu dans les OCTETS, jamais dans le mime annoncé) :
//! - JPEG, ou WebP avec pertes, sans transparence utilisée → JPEG qualité 90 ;
//! - PNG, GIF fixe, WebP sans perte, ou toute image dont la transparence sert → PNG ;
//! - animations (GIF animé, WebP animé, APNG) → GIF, image par image, en flux.
//! Aucune métadonnée ne sort (EXIF, XMP, ICC, textes PNG, commentaires JPEG) ; l'orientation EXIF
//! est APPLIQUÉE aux pixels avant d'être jetée, pour que l'image s'affiche comme avant.
//!
//! DIVERGENCES ASSUMÉES : les profils ICC sont ignorés (une photo « Display P3 » paraît un peu
//! plus terne) ; une animation WebP ou APNG devient un GIF (256 couleurs par image) ; une source
//! JPEG perd une génération de compression (qualité 90).

use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::jpeg::{JpegDecoder, JpegEncoder};
use image::codecs::png::{CompressionType, FilterType, PngDecoder, PngEncoder};
use image::codecs::webp::WebPDecoder;
use image::metadata::Orientation;
use image::{AnimationDecoder, DynamicImage, ExtendedColorType, Frame, ImageDecoder, ImageEncoder, ImageError, ImageResult, Limits};
use std::io::Cursor;

/// Côté maximal, en pixels (limites dures d'`image::Limits`).
pub(crate) const COTE_MAX: u32 = 16_384;
/// Pixels maximaux d'une image : 48 MP couvrent un écran 8K (33 MP) et une photo de 48 MP.
/// Vérifié sur l'EN-TÊTE, avant toute allocation : une « bombe » (petit fichier annonçant
/// 100 000 × 100 000) est refusée sans rien décoder.
pub(crate) const PIXELS_MAX: u64 = 48_000_000;
/// Images maximales d'une animation.
pub(crate) const IMAGES_MAX: usize = 500;
/// Pixels cumulés maximaux d'une animation : borne le temps de calcul (la quantification GIF
/// coûte de l'ordre de 10 à 20 ns par pixel).
pub(crate) const PIXELS_ANIMATION_MAX: u64 = 300_000_000;
/// Taille maximale d'un résultat (au-delà, l'événement vers la WebView deviendrait absurde).
pub(crate) const SORTIE_MAX: usize = 48 * 1024 * 1024;
/// Allocation maximale d'un décodeur (`Limits::max_alloc`).
const ALLOC_MAX: u64 = 256 * 1024 * 1024;
const QUALITE_JPEG: u8 = 90;
/// 1 (lent, meilleur) à 30 (rapide) : 10 garde des couleurs correctes à un coût raisonnable.
const VITESSE_GIF: i32 = 10;

/// Mémoire tenue en même temps, toutes images confondues : 64 jetons de 4 Mio = 256 Mio. Une image
/// réserve ce que ses pixels font tenir au plus fort du ré-encodage (`memoire_a_reserver`). Celle qui demande
/// plus que le total prend tous les jetons et passe seule : le pic est alors le sien. Pas comptés : la sortie
/// compressée, inconnue d'avance, et les tables des décodeurs, que bornent les octets reçus. Sans ce
/// plafond, des pairs qui envoient des images en parallèle additionnent leurs décodages.
const JETON_OCTETS: u64 = 4 * 1024 * 1024;
const JETONS_TOTAL: u32 = 64;
static JETONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(JETONS_TOTAL as usize);

/// Ré-encodages simultanés au plus : la moitié des cœurs, entre 1 et 4. Les jetons ci-dessus
/// bornent la MÉMOIRE ; ce plafond borne le CALCUL. Chaque flux entrant a sa propre tâche et un
/// pair peut en ouvrir 100 : sans lui, un seul pair occupait tous les cœurs avec des GIF
/// d'amplification (51 Ko d'entrée, 1,5 s de quantification chacun, mesuré).
fn creneaux_de_calcul() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get() / 2).clamp(1, 4)
}
static CALCUL: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
fn calcul() -> &'static tokio::sync::Semaphore {
    CALCUL.get_or_init(|| tokio::sync::Semaphore::new(creneaux_de_calcul()))
}

/// Pourquoi une image n'est pas ré-encodée (donc pas affichée).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refus {
    /// Ni PNG, ni JPEG, ni GIF, ni WebP d'après les octets : SVG, BMP, TIFF, AVIF, HEIC, HTML…
    FormatInconnu,
    /// Dimensions, nombre d'images, mémoire ou taille de sortie au-delà des limites.
    Demesuree(String),
    /// Décodage ou encodage impossible (données tronquées, corrompues ou forgées).
    Illisible(String),
}

impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refus::FormatInconnu => f.write_str("format d'image non pris en charge"),
            Refus::Demesuree(d) => write!(f, "image démesurée ({d})"),
            Refus::Illisible(d) => write!(f, "image illisible ({d})"),
        }
    }
}

impl std::error::Error for Refus {}

/// Octets produits par nos encodeurs, et leur vrai type.
#[derive(Debug)]
pub(crate) struct ImagePropre {
    pub octets: Vec<u8>,
    pub mime: &'static str,
}

/// Ré-encode sur un thread bloquant, après avoir réservé la mémoire de décodage.
pub(crate) async fn reencoder(octets: Vec<u8>) -> Result<ImagePropre, Refus> {
    // En-tête seulement (quelques octets lus, rien d'alloué à la taille de l'image) : les refus
    // évidents tombent ici, et l'on sait combien de mémoire réserver avant de décoder.
    let jetons = jetons_a_reserver(&octets)?;
    // Le créneau de calcul d'abord : on attend son tour sans retenir de mémoire réservée.
    let arret = |_| Refus::Illisible("arrêt en cours".into());
    let creneau = calcul().acquire().await.map_err(arret)?;
    let permis = JETONS.acquire_many(jetons).await.map_err(arret)?;
    match tokio::task::spawn_blocking(move || {
        let (_creneau, _permis) = (creneau, permis); // rendus à la fin du calcul, quoi qu'il arrive
        reencoder_sync(&octets)
    })
    .await
    {
        Ok(r) => r,
        Err(e) if e.is_panic() => Err(Refus::Illisible("panique du décodeur".into())),
        Err(e) => Err(Refus::Illisible(e.to_string())),
    }
}

/// Ré-encode à son tour sur `connexion` : une connexion ne fait tourner qu'un ré-encodage à la
/// fois. Avec le plafond global de calcul, un pair qui inonde de GIF d'amplification n'occupe
/// qu'un créneau, et les images des autres pairs passent sur les autres.
pub(crate) async fn reencoder_a_son_tour(connexion: &tokio::sync::Semaphore, octets: Vec<u8>) -> Result<ImagePropre, Refus> {
    let _tour = connexion.acquire().await.map_err(|_| Refus::Illisible("connexion fermée".into()))?;
    reencoder(octets).await
}

/// Ré-encodage synchrone (tests, fuzzing). Ne panique pas : une panique d'un décodeur devient
/// `Refus::Illisible`.
pub(crate) fn reencoder_sync(octets: &[u8]) -> Result<ImagePropre, Refus> {
    let format = format_de(octets).ok_or(Refus::FormatInconnu)?;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match format {
        Format::Jpeg => fixe(JpegDecoder::new(Cursor::new(octets)).map_err(refus_de)?, true),
        Format::Png => {
            // `with_limits` et non `new` + `set_limits` : `new` crée le décodeur png interne SANS
            // limite d'allocation, et `set_limits` ne la répercute pas (TODO d'image 0.25.10,
            // codecs/png.rs:269). Les limites doivent exister dès la lecture de l'en-tête.
            let d = PngDecoder::with_limits(Cursor::new(png_sans_annexes(octets)), limites()).map_err(refus_de)?;
            if d.is_apng().map_err(refus_de)? {
                let (l, h) = d.dimensions();
                verifier_dimensions(l, h)?;
                // L'ApngDecoder hérite des limites du PngDecoder (il n'a pas de set_limits).
                animation(d.apng().map_err(refus_de)?.into_frames())
            } else {
                fixe(d, false)
            }
        }
        Format::Gif => gif(octets),
        Format::WebP => {
            let mut d = WebPDecoder::new(Cursor::new(octets)).map_err(refus_de)?;
            verifier_webp(octets, d.dimensions())?;
            if d.has_animation() {
                let (l, h) = d.dimensions();
                verifier_dimensions(l, h)?;
                d.set_limits(limites()).map_err(refus_de)?;
                animation(d.into_frames())
            } else {
                fixe(d, webp_avec_pertes(octets))
            }
        }
    }))
    .unwrap_or_else(|_| Err(Refus::Illisible("panique du décodeur".into())))?;
    if r.octets.len() > SORTIE_MAX {
        return Err(Refus::Demesuree(format!("{} octets après ré-encodage", r.octets.len())));
    }
    Ok(r)
}

/// WebP avec pertes ? (présence d'un bloc « VP8 » ; « VP8L » = sans perte). Parcours BORNÉ des
/// blocs RIFF : jamais d'indexation hors limites, quelle que soit la taille annoncée.
pub(crate) fn webp_avec_pertes(o: &[u8]) -> bool {
    let mut i = 12usize;
    for _ in 0..64 {
        let Some(entete) = o.get(i..i + 8) else { return false };
        if &entete[..4] == b"VP8 " {
            return true;
        }
        let taille = u32::from_le_bytes([entete[4], entete[5], entete[6], entete[7]]) as usize;
        let Some(suivant) = i.checked_add(8).and_then(|x| x.checked_add(taille)).and_then(|x| x.checked_add(taille & 1)) else {
            return false;
        };
        i = suivant;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Png,
    Jpeg,
    Gif,
    WebP,
}

/// Le format d'après les octets. Le mime annoncé par un pair n'est jamais cru.
fn format_de(o: &[u8]) -> Option<Format> {
    if o.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Format::Png)
    } else if o.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(Format::Jpeg)
    } else if o.starts_with(b"GIF87a") || o.starts_with(b"GIF89a") {
        Some(Format::Gif)
    } else if o.len() >= 12 && &o[..4] == b"RIFF" && &o[8..12] == b"WEBP" {
        Some(Format::WebP)
    } else {
        None
    }
}

fn limites() -> Limits {
    let mut l = Limits::default();
    l.max_image_width = Some(COTE_MAX);
    l.max_image_height = Some(COTE_MAX);
    l.max_alloc = Some(ALLOC_MAX);
    l
}

fn refus_de(e: ImageError) -> Refus {
    match e {
        ImageError::Limits(l) => Refus::Demesuree(l.to_string()),
        autre => Refus::Illisible(autre.to_string()),
    }
}

fn verifier_dimensions(l: u32, h: u32) -> Result<(), Refus> {
    if l == 0 || h == 0 {
        return Err(Refus::Illisible("dimensions nulles".into()));
    }
    if l > COTE_MAX || h > COTE_MAX || u64::from(l) * u64::from(h) > PIXELS_MAX {
        return Err(Refus::Demesuree(format!("{l}×{h}")));
    }
    Ok(())
}

/// Le PNG sans son profil ICC ni ses textes, qui ne servent pas ici : le décodeur les garde tous, et décompresse
/// le profil dès l'en-tête, avant toute réserve (256 Kio reçus en font tenir 256 Mio).
fn png_sans_annexes(o: &[u8]) -> Vec<u8> {
    let (signature, mut reste) = o.split_at(o.len().min(8));
    let mut v = Vec::with_capacity(o.len());
    v.extend_from_slice(signature);
    while !reste.is_empty() {
        let taille = reste.first_chunk().map_or(usize::MAX, |n| u32::from_be_bytes(*n) as usize);
        let (bloc, suite) = reste.split_at(taille.saturating_add(12).min(reste.len())); // longueur, genre, données, somme
        if !matches!(bloc.get(4..8), Some(b"iCCP" | b"iTXt" | b"tEXt" | b"zTXt")) {
            v.extend_from_slice(bloc);
        }
        reste = suite;
    }
    v
}

/// Refuse un WebP qui ferait allouer plus que son canevas. Le décodeur alloue la taille annoncée du bloc EXIF
/// (jusqu'à 4 Gio) même si le fichier est plus court, et décode une image VP8 avant de comparer sa taille à celle
/// du canevas. Cette image est cherchée partout : celles d'une animation sont dans d'autres blocs.
fn verifier_webp(o: &[u8], (l, h): (u32, u32)) -> Result<(), Refus> {
    let mut i = 12usize;
    while let Some(bloc) = o.get(i..).filter(|b| b.len() >= 8) {
        let taille = u32::from_le_bytes([bloc[4], bloc[5], bloc[6], bloc[7]]) as usize;
        if bloc.starts_with(b"EXIF") && taille > bloc.len() - 8 {
            return Err(Refus::Illisible("bloc EXIF plus long que le fichier".into()));
        }
        i = i.saturating_add(taille).saturating_add(8 + (taille & 1));
    }
    let cote = |b: &[u8]| u32::from(u16::from_le_bytes([b[0], b[1]]) & 0x3FFF);
    if o.windows(18).any(|b| b.starts_with(b"VP8 ") && b[11..14] == [0x9D, 0x01, 0x2A] && (cote(&b[14..]) > l || cote(&b[16..]) > h)) {
        return Err(Refus::Illisible("image plus grande que son canevas".into()));
    }
    Ok(())
}

/// Jetons de mémoire à réserver, d'après le seul EN-TÊTE.
fn jetons_a_reserver(o: &[u8]) -> Result<u32, Refus> {
    Ok(memoire_a_reserver(o)?.div_ceil(JETON_OCTETS).clamp(1, u64::from(JETONS_TOTAL)) as u32)
}

/// Octets tenus en même temps au plus fort du ré-encodage : l'image décodée (ou le canevas RGBA d'une
/// animation), autant de fois que le décodeur et l'encodeur en gardent l'équivalent au pire
/// (`c9_la_reserve_couvre_la_memoire_tenue` le mesure), et les octets reçus, recopiés pour un JPEG et un PNG.
fn memoire_a_reserver(o: &[u8]) -> Result<u64, Refus> {
    let format = format_de(o).ok_or(Refus::FormatInconnu)?;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(u32, u32, u64, u64), Refus> {
        Ok(match format {
            Format::Png => {
                let mut d = PngDecoder::with_limits(Cursor::new(png_sans_annexes(o)), limites()).map_err(refus_de)?;
                let (l, h) = d.dimensions();
                if d.is_apng().unwrap_or(false) {
                    // Pour effacer une image, le décodeur liste ses pixels : 12 octets chacun, dans un tableau qui double.
                    (l, h, octets_rgba(l, h), 12)
                } else {
                    (l, h, d.total_bytes(), exemplaires(&mut d))
                }
            }
            Format::Jpeg => {
                let mut d = JpegDecoder::new(Cursor::new(o)).map_err(refus_de)?;
                let (l, h) = d.dimensions();
                (l, h, d.total_bytes(), if jpeg_garde_ses_coefficients(o) { 4 } else { exemplaires(&mut d) })
            }
            Format::Gif => {
                let (l, h) = GifDecoder::new(Cursor::new(o)).map_err(refus_de)?.dimensions();
                (l, h, octets_rgba(l, h), CANEVAS_GIF)
            }
            Format::WebP => {
                let d = WebPDecoder::new(Cursor::new(o)).map_err(refus_de)?;
                let (l, h) = d.dimensions();
                if d.has_animation() {
                    (l, h, octets_rgba(l, h), 4)
                } else {
                    (l, h, d.total_bytes(), 3) // plans de couleur, ou image RGBA de travail, et alpha décodé à part
                }
            }
        })
    }))
    .unwrap_or_else(|_| Err(Refus::Illisible("panique du décodeur".into())))?;
    let (l, h, image, fois) = r;
    verifier_dimensions(l, h)?;
    Ok(image * fois + o.len() as u64)
}

/// Canevas qu'un GIF animé fait tenir : celui du décodeur, l'image lue, l'image composée, la première image
/// (gardée le temps de savoir s'il y en a une deuxième), et les indices de couleur.
const CANEVAS_GIF: u64 = 5;

fn octets_rgba(l: u32, h: u32) -> u64 {
    u64::from(l).saturating_mul(u64::from(h)).saturating_mul(4)
}

/// Exemplaires d'une image fixe : deux pendant un quart de tour, ou pendant la conversion qui précède
/// l'encodage (alpha inutile retiré, 16 bits ramenés à 8).
fn exemplaires(d: &mut impl ImageDecoder) -> u64 {
    use Orientation::{Rotate270, Rotate270FlipH, Rotate90, Rotate90FlipH};
    let quart_de_tour = matches!(d.orientation(), Ok(Rotate90 | Rotate90FlipH | Rotate270 | Rotate270FlipH));
    let c = d.color_type();
    if quart_de_tour || c.has_alpha() || c.bytes_per_pixel() > c.channel_count() { 2 } else { 1 }
}

/// Le décodeur JPEG garde-t-il les coefficients de toute l'image, deux octets chacun ? Oui pour une image
/// progressive, ou dont les composantes arrivent en plusieurs passages. Parcours borné de l'en-tête,
/// segment par segment ; au moindre doute, oui.
fn jpeg_garde_ses_coefficients(o: &[u8]) -> bool {
    let (mut i, mut composantes) = (2usize, None);
    while let Some(&[0xFF, marqueur, a, b]) = o.get(i..).and_then(|s| s.first_chunk()) {
        match marqueur {
            0xC0 | 0xC1 => composantes = o.get(i + 9),
            0xDA => return composantes.is_none() || o.get(i + 4) != composantes,
            0xC4 | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE => {}
            _ => break,
        }
        i += 2 + usize::from(u16::from_be_bytes([a, b]));
    }
    true
}

/// Image fixe : décodage borné, orientation appliquée, ré-encodage.
fn fixe(mut d: impl ImageDecoder, avec_pertes: bool) -> Result<ImagePropre, Refus> {
    let (l, h) = d.dimensions();
    verifier_dimensions(l, h)?;
    d.set_limits(limites()).map_err(refus_de)?;
    // Une orientation illisible n'empêche pas l'affichage : l'image reste telle qu'encodée.
    let orientation = d.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(d).map_err(refus_de)?;
    img.apply_orientation(orientation);
    encoder_fixe(img, avec_pertes)
}

/// La transparence sert-elle (au moins un pixel pas totalement opaque) ?
fn transparence_utilisee(img: &DynamicImage) -> bool {
    match img {
        DynamicImage::ImageRgba8(b) => b.pixels().any(|p| p[3] < u8::MAX),
        DynamicImage::ImageLumaA8(b) => b.pixels().any(|p| p[1] < u8::MAX),
        DynamicImage::ImageRgba16(b) => b.pixels().any(|p| p[3] < u16::MAX),
        DynamicImage::ImageLumaA16(b) => b.pixels().any(|p| p[1] < u16::MAX),
        DynamicImage::ImageRgba32F(b) => b.pixels().any(|p| p[3] < 1.0),
        _ => false,
    }
}

/// Prend l'image : `into_…` la rend telle quelle quand elle a déjà le bon type, là où `to_…` la recopie.
fn encoder_fixe(img: DynamicImage, avec_pertes: bool) -> Result<ImagePropre, Refus> {
    let couleur = img.color().has_color();
    let alpha = img.color().has_alpha() && transparence_utilisee(&img);
    let (l, h) = (img.width(), img.height());
    let mut sortie = Vec::new();
    let enc = |e: ImageError| Refus::Illisible(format!("encodage : {e}"));
    if avec_pertes && !alpha {
        let jpeg = JpegEncoder::new_with_quality(&mut sortie, QUALITE_JPEG);
        if couleur {
            jpeg.write_image(img.into_rgb8().as_raw(), l, h, ExtendedColorType::Rgb8).map_err(enc)?;
        } else {
            jpeg.write_image(img.into_luma8().as_raw(), l, h, ExtendedColorType::L8).map_err(enc)?;
        }
        return Ok(ImagePropre { octets: sortie, mime: "image/jpeg" });
    }
    let png = PngEncoder::new_with_quality(&mut sortie, CompressionType::Default, FilterType::Adaptive);
    match (couleur, alpha) {
        (true, true) => png.write_image(img.into_rgba8().as_raw(), l, h, ExtendedColorType::Rgba8),
        (true, false) => png.write_image(img.into_rgb8().as_raw(), l, h, ExtendedColorType::Rgb8),
        (false, true) => png.write_image(img.into_luma_alpha8().as_raw(), l, h, ExtendedColorType::La8),
        (false, false) => png.write_image(img.into_luma8().as_raw(), l, h, ExtendedColorType::L8),
    }
    .map_err(enc)?;
    Ok(ImagePropre { octets: sortie, mime: "image/png" })
}

/// GIF : une seule image → PNG (sans perte) ; plusieurs → animation.
fn gif(o: &[u8]) -> Result<ImagePropre, Refus> {
    let mut d = GifDecoder::new(Cursor::new(o)).map_err(refus_de)?;
    let (l, h) = d.dimensions();
    verifier_dimensions(l, h)?;
    // Une image peut dépasser son canevas, même d'un seul pixel : le décodeur n'a que sa part de la réserve
    // (canevas, image lue, image composée) ; le reste va à la première image et aux indices de couleur.
    let mut bornes = limites();
    bornes.max_alloc = Some(ALLOC_MAX.min((octets_rgba(l, h) * CANEVAS_GIF).max(JETON_OCTETS) * 7 / 10));
    d.set_limits(bornes).map_err(refus_de)?;
    let mut images = d.into_frames();
    let premiere = match images.next() {
        Some(p) => p.map_err(refus_de)?,
        None => return Err(Refus::Illisible("GIF sans image".into())),
    };
    match images.next() {
        None => encoder_fixe(DynamicImage::ImageRgba8(premiere.into_buffer()), false),
        Some(seconde) => {
            let seconde = seconde.map_err(refus_de)?;
            animation(std::iter::once(Ok(premiere)).chain(std::iter::once(Ok(seconde))).chain(images))
        }
    }
}

/// Animation → GIF, image par image : une seule image décodée en mémoire à la fois.
fn animation(images: impl Iterator<Item = ImageResult<Frame>>) -> Result<ImagePropre, Refus> {
    let mut sortie = Vec::new();
    let enc = |e: ImageError| Refus::Illisible(format!("encodage : {e}"));
    {
        let mut gif = GifEncoder::new_with_speed(&mut sortie, VITESSE_GIF);
        gif.set_repeat(Repeat::Infinite).map_err(enc)?;
        let (mut n, mut cumul) = (0usize, 0u64);
        for image in images {
            let image = image.map_err(refus_de)?;
            n += 1;
            if n > IMAGES_MAX {
                return Err(Refus::Demesuree(format!("plus de {IMAGES_MAX} images")));
            }
            let b = image.buffer();
            cumul = cumul.saturating_add(u64::from(b.width()) * u64::from(b.height()));
            if cumul > PIXELS_ANIMATION_MAX {
                return Err(Refus::Demesuree("animation trop lourde".into()));
            }
            gif.encode_frame(image).map_err(enc)?;
        }
        if n == 0 {
            return Err(Refus::Illisible("animation sans image".into()));
        }
    }
    Ok(ImagePropre { octets: sortie, mime: "image/gif" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip_neutre::crc32;
    use image::{GenericImageView, ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};

    // ---------- fabrication des échantillons ----------

    fn bloc_png(genre: &[u8; 4], donnees: &[u8]) -> Vec<u8> {
        let mut v = (donnees.len() as u32).to_be_bytes().to_vec();
        let mut corps = genre.to_vec();
        corps.extend_from_slice(donnees);
        v.extend_from_slice(&corps);
        v.extend_from_slice(&crc32(&corps).to_be_bytes());
        v
    }

    fn rgba(l: u32, h: u32, transparent: bool) -> RgbaImage {
        RgbaImage::from_fn(l, h, |x, y| {
            let a = if transparent { ((x * 255) / l.max(1)) as u8 } else { 255 };
            Rgba([(x * 7) as u8, (y * 5) as u8, ((x + y) * 3) as u8, a])
        })
    }

    fn png(img: &RgbaImage) -> Vec<u8> {
        let mut v = Vec::new();
        PngEncoder::new(&mut v).write_image(img.as_raw(), img.width(), img.height(), ExtendedColorType::Rgba8).unwrap();
        v
    }

    /// Insère un bloc tEXt juste avant IEND (les 12 derniers octets).
    fn png_avec_texte(p: &[u8], texte: &str) -> Vec<u8> {
        let fin = p.len() - 12;
        let mut v = p[..fin].to_vec();
        let mut d = b"Comment\0".to_vec();
        d.extend_from_slice(texte.as_bytes());
        v.extend_from_slice(&bloc_png(b"tEXt", &d));
        v.extend_from_slice(&p[fin..]);
        v
    }

    /// PNG minimal annonçant `l` × `h` (IDAT vide) : une « bombe » de quelques dizaines d'octets.
    fn png_bombe(l: u32, h: u32) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = l.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        v.extend_from_slice(&bloc_png(b"IHDR", &ihdr));
        v.extend_from_slice(&bloc_png(b"IDAT", &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]));
        v.extend_from_slice(&bloc_png(b"IEND", &[]));
        v
    }

    fn jpeg(l: u32, h: u32) -> Vec<u8> {
        let img = RgbImage::from_fn(l, h, |x, y| Rgb([(x * 4) as u8, (y * 4) as u8, 128]));
        let mut v = Vec::new();
        JpegEncoder::new_with_quality(&mut v, 95).write_image(img.as_raw(), l, h, ExtendedColorType::Rgb8).unwrap();
        v
    }

    /// Insère, juste après SOI, un segment EXIF (orientation `o`) et un commentaire.
    fn jpeg_avec_exif(j: &[u8], o: u16, commentaire: &str) -> Vec<u8> {
        let mut tiff = b"II*\0\x08\0\0\0".to_vec();
        tiff.extend_from_slice(&1u16.to_le_bytes()); // une entrée
        tiff.extend_from_slice(&0x0112u16.to_le_bytes()); // Orientation
        tiff.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&(o as u32).to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes()); // pas d'IFD suivant
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&tiff);
        let mut v = j[..2].to_vec(); // SOI
        v.extend_from_slice(&[0xFF, 0xE1]);
        v.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
        v.extend_from_slice(&app1);
        v.extend_from_slice(&[0xFF, 0xFE]);
        v.extend_from_slice(&((commentaire.len() + 2) as u16).to_be_bytes());
        v.extend_from_slice(commentaire.as_bytes());
        v.extend_from_slice(&j[2..]);
        v
    }

    /// Remplace les dimensions annoncées par le SOF0 d'un JPEG valide.
    fn jpeg_bombe(l: u16, h: u16) -> Vec<u8> {
        let mut j = jpeg(16, 16);
        let i = j.windows(2).position(|w| w == [0xFF, 0xC0]).expect("SOF0");
        j[i + 5..i + 7].copy_from_slice(&h.to_be_bytes());
        j[i + 7..i + 9].copy_from_slice(&l.to_be_bytes());
        j
    }

    /// GIF d'AMPLIFICATION : un fond `cote`×`cote` de 256 couleurs, puis `n` images de 1×1 pixel
    /// (29 octets chacune) qui ajoutent chacune une couleur SANS effacer le canevas. Dès la
    /// deuxième, l'image composée dépasse 256 couleurs : chaque image de sortie repasse par
    /// NeuQuant sur tout le canevas, pour quelques octets d'entrée.
    fn gif_amplification(cote: u16, n: usize) -> Vec<u8> {
        let mut fond = Vec::new();
        {
            let mut e = GifEncoder::new_with_speed(&mut fond, 30);
            let img = RgbaImage::from_fn(cote as u32, cote as u32, |x, _| Rgba([x as u8, 0, 0, 255]));
            e.encode_frame(Frame::new(img)).unwrap();
        }
        let mut v = fond[..fond.len() - 1].to_vec(); // sans le terminateur 0x3B
        for k in 0..n {
            v.extend([0x21, 0xF9, 0x04, 0x04, 0x01, 0x00, 0x00, 0x00]); // GCE : ne pas effacer, 10 ms
            v.push(0x2C);
            v.extend(((k * 7) as u16 % cote).to_le_bytes());
            v.extend(((k * 13) as u16 % cote).to_le_bytes());
            v.extend([1, 0, 1, 0, 0x80]); // 1×1, table locale de 2 couleurs
            v.extend([(k * 37) as u8, (k * 91) as u8, 200, 0, 0, 0]); // couleur 0 = nouvelle couleur
            v.extend([0x02, 0x02, 0x44, 0x01, 0x00]); // LZW : un pixel d'indice 0
        }
        v.push(0x3B);
        v
    }

    /// Trouvé par libFuzzer (2026-12-12, « slow unit » de 11 s sous ASan) : 166 octets, un canevas
    /// de 1792 × 12288 (22 M pixels) et des images de quelques pixels. Chaque image composée
    /// repasse par la quantification sur tout le canevas.
    const GIF_GRAND_CANEVAS: [u8; 166] = [
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x00, 0x07, 0x00, 0x30, 0x80, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21,
        0xf9, 0x04, 0x09, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x05, 0x00, 0x84, 0x00, 0x00, 0x06,
        0x1e, 0x00, 0x03, 0x1e, 0x31, 0x03, 0x1e, 0x64, 0x03, 0x1e, 0x96, 0x03, 0x1e, 0xc8, 0x03, 0x3c, 0x00, 0x03, 0x3c, 0x31,
        0x03, 0x3c, 0x64, 0x03, 0x3c, 0x96, 0x03, 0x3c, 0x46, 0x38, 0x39, 0x61, 0x07, 0x00, 0x85, 0x00, 0x80, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x09, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00,
        0x05, 0x00, 0x84, 0x00, 0x00, 0x03, 0x03, 0x00, 0x31, 0x1e, 0x1e, 0x06, 0x96, 0xc8, 0x03, 0xb4, 0x00, 0x03, 0xb4, 0x32,
        0x03, 0x4b, 0x9b, 0xfc, 0x49, 0xd6, 0x03, 0xb4, 0xc8, 0x03, 0x00, 0x00, 0x00, 0x05, 0x1d, 0x20, 0x10, 0x18, 0x0b, 0x54,
        0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd2, 0x48, 0x17, 0x07, 0x10, 0x89, 0x33, 0x61, 0x1d, 0x50, 0x28, 0x0f,
        0x4a, 0xc6, 0x13, 0x02, 0x00, 0x3b,
    ];

    /// Mesure (ignorée par défaut) : coût CPU du ré-encodage d'un GIF d'amplification.
    /// `cargo test --release perf_amplification_gif -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn perf_amplification_gif() {
        let t = std::time::Instant::now();
        let r = reencoder_sync(&GIF_GRAND_CANEVAS);
        println!("grand canevas (166 o) -> {:?} en {:.2} s", r.map(|p| p.octets.len()), t.elapsed().as_secs_f64());
        for (cote, n) in [(1000u16, 20usize), (1000, 60), (500, 200)] {
            let g = gif_amplification(cote, n);
            let t = std::time::Instant::now();
            let r = reencoder_sync(&g);
            let dt = t.elapsed();
            println!(
                "amplification : {cote}x{cote}, {n} images 1x1, entrée {} o -> {:?} en {:.2} s ({:.1} ns/pixel composé)",
                g.len(),
                r.as_ref().map(|p| p.octets.len()).map_err(|e| e.to_string()),
                dt.as_secs_f64(),
                dt.as_nanos() as f64 / ((cote as f64).powi(2) * (n + 1) as f64)
            );
        }
    }

    fn gif(images: usize, l: u32, h: u32) -> Vec<u8> {
        let mut v = Vec::new();
        {
            let mut e = GifEncoder::new_with_speed(&mut v, 30);
            e.set_repeat(Repeat::Infinite).unwrap();
            for k in 0..images {
                let img = RgbaImage::from_fn(l, h, |x, y| Rgba([(x as usize * 30 + k * 60) as u8, (y * 30) as u8, 90, 255]));
                e.encode_frame(Frame::from_parts(img, 0, 0, image::Delay::from_numer_denom_ms(100, 1))).unwrap();
            }
        }
        v
    }

    fn gif_bombe() -> Vec<u8> {
        let mut v = b"GIF89a".to_vec();
        v.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00]);
        v.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00]);
        v.push(0x3B);
        v
    }

    fn webp_sans_perte(img: &RgbaImage) -> Vec<u8> {
        let mut v = Vec::new();
        image::codecs::webp::WebPEncoder::new_lossless(&mut v)
            .encode(img.as_raw(), img.width(), img.height(), ExtendedColorType::Rgba8)
            .unwrap();
        v
    }

    fn bloc_riff(genre: &[u8; 4], donnees: &[u8]) -> Vec<u8> {
        let mut v = genre.to_vec();
        v.extend_from_slice(&(donnees.len() as u32).to_le_bytes());
        v.extend_from_slice(donnees);
        if donnees.len() % 2 == 1 {
            v.push(0);
        }
        v
    }

    fn u24(n: u32) -> [u8; 3] {
        let b = n.to_le_bytes();
        [b[0], b[1], b[2]]
    }

    /// WebP ANIMÉ construit à la main (aucun encodeur Rust ne l'écrit) : VP8X + ANIM + un ANMF
    /// par image, chacun contenant le flux VP8L d'un WebP sans perte encodé par image-webp.
    fn webp_anime(images: usize, l: u32, h: u32) -> Vec<u8> {
        let mut corps = b"WEBP".to_vec();
        let mut vp8x = vec![0x02 | 0x10, 0, 0, 0]; // animation + alpha
        vp8x.extend_from_slice(&u24(l - 1));
        vp8x.extend_from_slice(&u24(h - 1));
        corps.extend_from_slice(&bloc_riff(b"VP8X", &vp8x));
        corps.extend_from_slice(&bloc_riff(b"ANIM", &[0, 0, 0, 0, 0, 0]));
        for k in 0..images {
            let img = RgbaImage::from_fn(l, h, |x, y| Rgba([(x as usize * 20 + k * 70) as u8, (y * 20) as u8, 40, 255]));
            let w = webp_sans_perte(&img);
            let i = w.windows(4).position(|f| f == b"VP8L").expect("VP8L");
            let n = u32::from_le_bytes([w[i + 4], w[i + 5], w[i + 6], w[i + 7]]) as usize;
            let vp8l = &w[i + 8..i + 8 + n];
            let mut anmf = Vec::new();
            anmf.extend_from_slice(&u24(0));
            anmf.extend_from_slice(&u24(0));
            anmf.extend_from_slice(&u24(l - 1));
            anmf.extend_from_slice(&u24(h - 1));
            anmf.extend_from_slice(&u24(100));
            anmf.push(0);
            anmf.extend_from_slice(&bloc_riff(b"VP8L", vp8l));
            corps.extend_from_slice(&bloc_riff(b"ANMF", &anmf));
        }
        let mut v = b"RIFF".to_vec();
        v.extend_from_slice(&(corps.len() as u32).to_le_bytes());
        v.extend_from_slice(&corps);
        v
    }

    fn apng(images: u32, l: u32, h: u32) -> Vec<u8> {
        let mut v = Vec::new();
        {
            let mut e = png::Encoder::new(&mut v, l, h);
            e.set_color(png::ColorType::Rgba);
            e.set_depth(png::BitDepth::Eight);
            e.set_animated(images, 0).unwrap();
            let mut w = e.write_header().unwrap();
            for k in 0..images {
                let img = RgbaImage::from_fn(l, h, |x, y| Rgba([(x * 20 + k * 80) as u8, (y * 20) as u8, 10, 255]));
                w.write_image_data(img.as_raw()).unwrap();
            }
            w.finish().unwrap();
        }
        v
    }

    fn images_gif(g: &[u8]) -> usize {
        GifDecoder::new(Cursor::new(g)).unwrap().into_frames().collect_frames().unwrap().len()
    }

    fn sans(sortie: &[u8], aiguille: &[u8]) -> bool {
        !sortie.windows(aiguille.len()).any(|w| w == aiguille)
    }

    // ---------- comportement ----------

    #[test]
    fn c9_png_transparent_reste_png_sans_perte() {
        let src = rgba(64, 48, true);
        let r = reencoder_sync(&png(&src)).expect("PNG valide");
        assert_eq!(r.mime, "image/png");
        let lu = image::load_from_memory_with_format(&r.octets, ImageFormat::Png).unwrap().to_rgba8();
        assert_eq!(lu, src, "PNG → PNG doit être sans perte, transparence comprise");
    }

    #[test]
    fn c9_png_opaque_reste_png_sans_perte() {
        let src = rgba(40, 30, false);
        let r = reencoder_sync(&png(&src)).unwrap();
        assert_eq!(r.mime, "image/png");
        let lu = image::load_from_memory_with_format(&r.octets, ImageFormat::Png).unwrap().to_rgba8();
        assert_eq!(lu, src);
    }

    #[test]
    fn c9_jpeg_reste_jpeg_oriente_et_sans_metadonnees() {
        let src = jpeg_avec_exif(&jpeg(64, 48), 6, "commentaire-secret-gps");
        let r = reencoder_sync(&src).unwrap();
        assert_eq!(r.mime, "image/jpeg");
        assert_eq!(&r.octets[..3], &[0xFF, 0xD8, 0xFF]);
        assert!(sans(&r.octets, b"Exif"), "aucun EXIF en sortie");
        assert!(sans(&r.octets, b"secret"), "aucun commentaire en sortie");
        let lu = image::load_from_memory_with_format(&r.octets, ImageFormat::Jpeg).unwrap();
        assert_eq!(lu.dimensions(), (48, 64), "orientation 6 (rotation 90°) APPLIQUÉE aux pixels");
    }

    #[test]
    fn c9_jpeg_reencode_deux_fois_reste_stable() {
        let une = reencoder_sync(&jpeg(32, 32)).unwrap();
        let deux = reencoder_sync(&une.octets).unwrap();
        assert_eq!(deux.mime, "image/jpeg");
        assert_eq!(image::load_from_memory(&deux.octets).unwrap().dimensions(), (32, 32));
    }

    #[test]
    fn c9_gif_fixe_devient_png() {
        let r = reencoder_sync(&gif(1, 8, 8)).unwrap();
        assert_eq!(r.mime, "image/png");
    }

    #[test]
    fn c9_gif_anime_reste_anime() {
        let r = reencoder_sync(&gif(3, 8, 8)).unwrap();
        assert_eq!(r.mime, "image/gif");
        assert_eq!(images_gif(&r.octets), 3);
    }

    #[test]
    fn c9_webp_sans_perte_devient_png_sans_perte() {
        let src = rgba(20, 10, true);
        let r = reencoder_sync(&webp_sans_perte(&src)).unwrap();
        assert_eq!(r.mime, "image/png");
        assert_eq!(image::load_from_memory_with_format(&r.octets, ImageFormat::Png).unwrap().to_rgba8(), src);
    }

    #[test]
    fn c9_webp_anime_devient_gif() {
        let w = webp_anime(3, 12, 10);
        assert!(WebPDecoder::new(Cursor::new(&w[..])).unwrap().has_animation(), "échantillon animé valide");
        let r = reencoder_sync(&w).unwrap();
        assert_eq!(r.mime, "image/gif");
        assert_eq!(images_gif(&r.octets), 3);
    }

    #[test]
    fn c9_apng_devient_gif() {
        let r = reencoder_sync(&apng(2, 10, 10)).unwrap();
        assert_eq!(r.mime, "image/gif");
        assert_eq!(images_gif(&r.octets), 2);
    }

    #[test]
    fn c9_formats_inconnus_refuses() {
        let cas: [&[u8]; 8] = [
            b"",
            b"\x89PN",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
            b"<?xml version=\"1.0\"?><svg/>",
            b"BM\x36\0\0\0\0\0\0\0\x36\0\0\0",
            b"II*\0\x08\0\0\0",
            b"\0\0\0\x1cftypavif\0\0\0\0avifmif1",
            b"<html><body>bonjour</body></html>",
        ];
        for c in cas {
            assert_eq!(reencoder_sync(c).unwrap_err(), Refus::FormatInconnu, "{:?}", String::from_utf8_lossy(c));
        }
    }

    #[test]
    fn c9_bombes_refusees_sur_l_en_tete() {
        for (nom, o) in [
            ("PNG 100000×1", png_bombe(100_000, 1)),
            ("PNG 10000×10000", png_bombe(10_000, 10_000)),
            ("GIF 65535×65535", gif_bombe()),
            ("JPEG 60000×60000", jpeg_bombe(60_000, 60_000)),
        ] {
            let t = std::time::Instant::now();
            let r = reencoder_sync(&o);
            assert!(matches!(r, Err(Refus::Demesuree(_))), "{nom} : {r:?}");
            assert!(t.elapsed() < std::time::Duration::from_secs(2), "{nom} : refus immédiat, sans décoder");
        }
    }

    #[test]
    fn c9_animation_trop_longue_refusee() {
        let r = reencoder_sync(&gif(IMAGES_MAX + 1, 1, 1));
        assert!(matches!(r, Err(Refus::Demesuree(_))), "{r:?}");
    }

    #[test]
    fn c9_polyglotte_et_textes_png_retires() {
        let mut p = png_avec_texte(&png(&rgba(16, 16, false)), "auteur-secret");
        p.extend_from_slice(b"<script>alert(1)</script>");
        let r = reencoder_sync(&p).unwrap();
        assert!(sans(&r.octets, b"<script>"), "octets en queue jetés");
        assert!(sans(&r.octets, b"auteur-secret"), "texte PNG jeté");
    }

    #[test]
    fn c9_donnees_tronquees_sans_panique() {
        let echantillons = [png(&rgba(32, 32, true)), jpeg(32, 32), gif(3, 8, 8), webp_sans_perte(&rgba(16, 16, true)), webp_anime(2, 8, 8), apng(2, 8, 8)];
        for e in &echantillons {
            for coupe in [8usize, 20, e.len() / 3, e.len() / 2, e.len() - 1] {
                match reencoder_sync(&e[..coupe.min(e.len())]) {
                    Ok(r) => assert!(image::load_from_memory(&r.octets).is_ok(), "une sortie est toujours une image valide"),
                    Err(Refus::Illisible(m)) => assert!(!m.contains("panique"), "panique : {m}"),
                    Err(_) => {}
                }
            }
        }
        assert!(reencoder_sync(&png(&rgba(32, 32, true))[..60]).is_err(), "un PNG tronqué est refusé");
    }

    #[test]
    fn c9_mutations_aleatoires_sans_panique() {
        let echantillons = [png(&rgba(24, 24, true)), jpeg(24, 24), gif(2, 6, 6), webp_sans_perte(&rgba(12, 12, true)), webp_anime(2, 6, 6), apng(2, 6, 6)];
        let mut graine = 0x9E37_79B9_7F4A_7C15u64;
        let mut alea = move || {
            graine ^= graine << 13;
            graine ^= graine >> 7;
            graine ^= graine << 17;
            graine
        };
        let (mut ok, mut refus) = (0usize, 0usize);
        for e in &echantillons {
            for _ in 0..300 {
                let mut m = e.clone();
                for _ in 0..(1 + alea() % 8) {
                    let i = (alea() as usize) % m.len();
                    match alea() % 4 {
                        0 => m[i] ^= 1 << (alea() % 8),
                        1 => m[i] = alea() as u8,
                        2 => m.insert(i, alea() as u8),
                        _ => {
                            if m.len() > 16 {
                                m.remove(i);
                            }
                        }
                    }
                }
                match reencoder_sync(&m) {
                    Ok(r) => {
                        ok += 1;
                        assert!(r.octets.len() <= SORTIE_MAX);
                    }
                    Err(Refus::Illisible(msg)) => {
                        assert!(!msg.contains("panique"), "panique d'un décodeur : {msg}");
                        refus += 1;
                    }
                    Err(_) => refus += 1,
                }
            }
        }
        assert_eq!(ok + refus, 6 * 300);
        // Le test doit exercer les deux issues : des mutations décodables (le ré-encodage tourne
        // vraiment) et des refus. Que des refus voudrait dire qu'on ne teste que l'en-tête.
        eprintln!("mutations : {ok} ré-encodées, {refus} refusées");
        assert!(ok > 100 && refus > 100, "ok={ok} refus={refus}");
    }

    #[test]
    fn c9_webp_avec_pertes_detecte_sur_les_blocs() {
        let riff = |blocs: &[u8]| {
            let mut v = b"RIFF".to_vec();
            v.extend_from_slice(&((blocs.len() + 4) as u32).to_le_bytes());
            v.extend_from_slice(b"WEBP");
            v.extend_from_slice(blocs);
            v
        };
        assert!(webp_avec_pertes(&riff(&bloc_riff(b"VP8 ", &[1, 2, 3]))));
        assert!(!webp_avec_pertes(&riff(&bloc_riff(b"VP8L", &[1, 2, 3]))));
        let mut x = bloc_riff(b"VP8X", &[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        x.extend_from_slice(&bloc_riff(b"ALPH", &[0; 5]));
        x.extend_from_slice(&bloc_riff(b"VP8 ", &[0; 4]));
        assert!(webp_avec_pertes(&riff(&x)), "VP8X + ALPH + VP8 = avec pertes");
        // Taille annoncée absurde : pas de lecture hors limites, pas de boucle infinie.
        let mut absurde = riff(b"VP8X");
        absurde.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(!webp_avec_pertes(&absurde));
        assert!(!webp_avec_pertes(b"RIFF"));
    }

    #[tokio::test]
    async fn c9_reencoder_asynchrone_rend_ses_jetons() {
        let r = reencoder(png(&rgba(64, 64, true))).await.unwrap();
        assert_eq!(r.mime, "image/png");
        assert_eq!(reencoder(b"<svg/>".to_vec()).await.unwrap_err(), Refus::FormatInconnu);
        assert!(matches!(reencoder(png_bombe(100_000, 100_000)).await, Err(Refus::Demesuree(_))));
        // « Tous les jetons finissent par revenir », et non « autant qu'avant » : d'autres tests
        // ré-encodent en parallèle, un instantané du compteur serait instable.
        let d = std::time::Duration::from_secs(20);
        drop(tokio::time::timeout(d, JETONS.acquire_many(JETONS_TOTAL)).await.expect("jetons perdus").unwrap());
        let n = creneaux_de_calcul() as u32;
        drop(tokio::time::timeout(d, calcul().acquire_many(n)).await.expect("créneaux perdus").unwrap());
    }

    /// Une connexion ré-encode une image à la fois : la deuxième attend la fin de la première.
    #[test]
    fn c9_une_connexion_reencode_une_image_a_la_fois() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let connexion = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
            let en_cours = connexion.clone().acquire_owned().await.unwrap();
            let c = connexion.clone();
            let tache = tokio::spawn(async move { reencoder_a_son_tour(&c, png(&rgba(16, 16, false))).await });
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(!tache.is_finished(), "deux ré-encodages simultanés sur une même connexion");
            drop(en_cours);
            let r = tokio::time::timeout(std::time::Duration::from_secs(20), tache).await.expect("toujours bloqué").unwrap();
            assert!(r.is_ok(), "{r:?}");
            connexion.close();
            let refus = reencoder_a_son_tour(&connexion, png(&rgba(16, 16, false))).await;
            assert!(matches!(refus, Err(Refus::Illisible(_))), "connexion fermée : {refus:?}");
        });
    }

    /// Un ré-encodage attend un créneau de calcul : un pair qui ouvre 100 flux d'images ne doit
    /// pas occuper tous les cœurs.
    #[test]
    fn c9_un_reencodage_attend_un_creneau_de_calcul() {
        let n = creneaux_de_calcul();
        assert!((1..=4).contains(&n), "{n} créneaux");
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let tous = calcul().acquire_many(n as u32).await.unwrap();
            let tache = tokio::spawn(reencoder(png(&rgba(32, 32, false))));
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(!tache.is_finished(), "le ré-encodage a tourné sans créneau de calcul");
            drop(tous);
            let r = tokio::time::timeout(std::time::Duration::from_secs(20), tache)
                .await
                .expect("toujours bloqué après libération des créneaux")
                .unwrap();
            assert!(r.is_ok(), "{r:?}");
        });
    }

    // ---------- mémoire réservée ----------

    fn segment_jpeg(v: &mut Vec<u8>, marqueur: u8, corps: &[u8]) {
        v.extend_from_slice(&[0xFF, marqueur]);
        v.extend_from_slice(&((corps.len() + 2) as u16).to_be_bytes());
        v.extend_from_slice(corps);
    }

    /// JPEG gris uni fait main (l'encodeur d'`image` n'écrit que du JPEG de base en un seul passage) :
    /// `marqueur` 0xC0 (de base) ou 0xC2 (progressif), `par_passage` composantes lues à la fois. Tout
    /// coefficient est nul, et codé par un bit nul.
    fn jpeg_a_la_main(marqueur: u8, l: u16, h: u16, composantes: u8, par_passage: usize) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8];
        segment_jpeg(&mut v, 0xDB, &[&[0u8][..], &[1; 64]].concat());
        let mut trame = [&[8][..], &h.to_be_bytes(), &l.to_be_bytes(), &[composantes]].concat();
        (1..=composantes).for_each(|c| trame.extend_from_slice(&[c, 0x11, 0]));
        segment_jpeg(&mut v, marqueur, &trame);
        for table in [0x00, 0x10] {
            segment_jpeg(&mut v, 0xC4, &[&[table, 1][..], &[0; 15], &[0]].concat()); // un seul code, « 0 », pour 0
        }
        let blocs = usize::from(l.div_ceil(8)) * usize::from(h.div_ceil(8));
        let (bits, fin) = if marqueur == 0xC2 { (1, 0) } else { (2, 63) };
        let ids: Vec<u8> = (1..=composantes).collect();
        for passage in ids.chunks(par_passage) {
            let mut corps = vec![passage.len() as u8];
            passage.iter().for_each(|c| corps.extend_from_slice(&[*c, 0]));
            corps.extend_from_slice(&[0, fin, 0]);
            segment_jpeg(&mut v, 0xDA, &corps);
            v.resize(v.len() + (blocs * passage.len() * bits).div_ceil(8), 0);
        }
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }

    /// PNG (ou APNG de trois images, si `effacer` est donné) uni, orienté par un bloc eXIf si demandé.
    fn png_de(l: u32, h: u32, couleur: png::ColorType, bits: png::BitDepth, octet: u8, quart_de_tour: bool, effacer: Option<png::DisposeOp>) -> Vec<u8> {
        let mut v = Vec::new();
        {
            let mut e = png::Encoder::new(&mut v, l, h);
            e.set_color(couleur);
            e.set_depth(bits);
            if let Some(d) = effacer {
                e.set_animated(3, 0).unwrap();
                e.set_dispose_op(d).unwrap();
            }
            let mut w = e.write_header().unwrap();
            let image = vec![octet; couleur.samples() * (l * h) as usize * if bits == png::BitDepth::Sixteen { 2 } else { 1 }];
            let images = if effacer.is_some() { 3 } else { 1 };
            for _ in 0..images {
                w.write_image_data(&image).unwrap();
            }
            w.finish().unwrap();
        }
        if quart_de_tour {
            v.splice(33..33, bloc_png(b"eXIf", b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0"));
        }
        v
    }

    fn webp(blocs: &[Vec<u8>]) -> Vec<u8> {
        let corps = [b"WEBP".to_vec(), blocs.concat()].concat();
        [&b"RIFF"[..], &(corps.len() as u32).to_le_bytes(), &corps].concat()
    }

    /// Bloc « VP8 » (avec pertes) fait main : une image clé dont toutes les données sont nulles.
    fn vp8(l: u32, h: u32) -> Vec<u8> {
        let macroblocs = (l.div_ceil(16) * h.div_ceil(16)) as usize;
        let premiere = 1024 + macroblocs;
        let mut v = ((premiere as u32) << 5 | 1 << 4).to_le_bytes()[..3].to_vec();
        v.extend_from_slice(&[0x9D, 0x01, 0x2A]);
        v.extend_from_slice(&(l as u16).to_le_bytes());
        v.extend_from_slice(&(h as u16).to_le_bytes());
        v.resize(v.len() + premiere + 1024 + macroblocs * 16, 0);
        bloc_riff(b"VP8 ", &v)
    }

    fn vp8x(drapeaux: u8, l: u32, h: u32) -> Vec<u8> {
        bloc_riff(b"VP8X", &[&[drapeaux, 0, 0, 0][..], &u24(l - 1), &u24(h - 1)].concat())
    }

    /// L'en-tête seul d'une image VP8 de 8000 × 8000 : le décodeur alloue ses plans avant de lire la suite.
    fn vp8_geant() -> Vec<u8> {
        bloc_riff(b"VP8 ", &[&[0x10, 0, 0, 0x9D, 0x01, 0x2A][..], &8000u16.to_le_bytes(), &8000u16.to_le_bytes()].concat())
    }

    /// WebP sans perte de `l` × `h`, suivi de `exif` tel quel.
    fn webp_avec_exif(l: u32, h: u32, exif: &[u8]) -> Vec<u8> {
        webp(&[vp8x(0x08, l, h), webp_sans_perte(&RgbaImage::new(l, h))[12..].to_vec(), exif.to_vec()])
    }

    /// Bloc « ALPH » compressé : le flux VP8L d'une image opaque, sans ses cinq octets d'en-tête.
    fn alph(l: u32, h: u32) -> Vec<u8> {
        let w = webp_sans_perte(&RgbaImage::from_pixel(l, h, Rgba([0, 9, 0, 255])));
        let i = w.windows(4).position(|f| f == b"VP8L").unwrap();
        let n = u32::from_le_bytes([w[i + 4], w[i + 5], w[i + 6], w[i + 7]]) as usize;
        bloc_riff(b"ALPH", &[&[1u8][..], &w[i + 13..i + 8 + n]].concat())
    }

    /// Le profil ICC et les textes n'arrivent pas au décodeur ; tout le reste si, même d'un fichier coupé.
    #[test]
    fn c9_png_sans_annexes_ne_retire_que_le_profil_et_les_textes() {
        let p = png_de(5, 4, png::ColorType::Rgba, png::BitDepth::Eight, 9, true, Some(png::DisposeOp::None));
        let annexes: Vec<u8> = [b"iCCP", b"iTXt", b"tEXt", b"zTXt"].into_iter().flat_map(|genre| bloc_png(genre, b"x\0\0")).collect();
        assert_eq!(png_sans_annexes(&[&p[..33], &annexes, &p[33..], &annexes].concat()), p);
        for n in 0..=p.len() {
            assert_eq!(png_sans_annexes(&p[..n]), p[..n], "coupé à {n} octets");
        }
    }

    /// Un WebP qui annonce plus qu'il ne contient est refusé avant d'allouer ; un vrai bloc EXIF tourne toujours l'image.
    #[test]
    fn c9_un_webp_qui_annonce_trop_est_refuse() {
        let refus = |o: &[u8]| reencoder_sync(o).map(|p| p.mime).unwrap_err().to_string();
        let court = [&b"EXIF"[..], &9u32.to_le_bytes(), &[0; 8]].concat();
        assert_eq!(refus(&webp_avec_exif(6, 3, &court)), "image illisible (bloc EXIF plus long que le fichier)");
        let dans_une_animation = {
            let image = [&[0; 6][..], &u24(0), &u24(0), &u24(100), &[0], &vp8_geant()].concat();
            webp(&[vp8x(0x02, 1, 1), bloc_riff(b"ANIM", &[0; 6]), bloc_riff(b"ANMF", &image)])
        };
        for o in [webp(&[vp8x(0, 1, 1), vp8_geant()]), dans_une_animation] {
            assert_eq!(refus(&o), "image illisible (image plus grande que son canevas)");
        }
        let tourne = bloc_riff(b"EXIF", b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0");
        let p = reencoder_sync(&webp_avec_exif(6, 3, &tourne)).unwrap();
        let d = PngDecoder::new(Cursor::new(&p.octets[..])).unwrap();
        assert_eq!(d.dimensions(), (3, 6));
    }

    /// Les photos ordinaires ne réservent qu'une fois leur taille ; ce que l'en-tête ne dit pas nettement
    /// compte pour le pire.
    #[test]
    fn c9_un_jpeg_ordinaire_ne_reserve_qu_une_fois_sa_taille() {
        let j = jpeg(64, 48);
        assert_eq!(memoire_a_reserver(&j).unwrap(), 64 * 48 * 3 + j.len() as u64);
        for simple in [j.clone(), jpeg_avec_exif(&j, 1, "commentaire"), jpeg_a_la_main(0xC0, 64, 48, 3, 3)] {
            assert!(!jpeg_garde_ses_coefficients(&simple));
        }
        // Deux photos de 30 millions de pixels tiennent ensemble : 22 jetons chacune sur 64.
        assert_eq!(jetons_a_reserver(&jpeg_bombe(6000, 5000)).unwrap(), 22);
        // Des octets de remplissage avant un marqueur, ou un en-tête coupé : le décodeur lit peut-être plus loin.
        let remplissage = [&j[..2], &[0xFF], &j[2..]].concat();
        for doute in [jpeg_a_la_main(0xC2, 64, 48, 3, 3), jpeg_a_la_main(0xC0, 64, 48, 3, 2), remplissage, j[..30].to_vec(), Vec::new()] {
            assert!(jpeg_garde_ses_coefficients(&doute));
        }
    }

    /// Ce qu'une image réserve couvre ce que son ré-encodage tient vraiment, au pire de chaque décodeur et pour
    /// des fichiers qui mentent. L'écart admis : la sortie compressée, qui n'est pas comptée (le tableau double en
    /// grandissant), et 1 Mio de tampons fixes. Lire l'en-tête, avant toute réserve, ne tient guère que les octets reçus.
    #[test]
    fn c9_la_reserve_couvre_la_memoire_tenue() {
        use png::{BitDepth::{Eight, Sixteen}, ColorType as C, DisposeOp};
        // Juste au-dessus de 2^20 pixels : le pire cas d'un tableau qui grandit en doublant.
        let (l, h) = (1025u32, 1024u32);
        let (l16, h16) = (l as u16, h as u16);
        let canevas = |mut g: Vec<u8>, l: u16, h: u16| {
            g[6..8].copy_from_slice(&l.to_le_bytes());
            g[8..10].copy_from_slice(&h.to_le_bytes());
            g
        };
        let rgb_sans_perte = {
            let mut v = Vec::new();
            image::codecs::webp::WebPEncoder::new_lossless(&mut v).encode(&vec![7; (l * h * 3) as usize], l, h, ExtendedColorType::Rgb8).unwrap();
            v
        };
        // Un profil de zéros : quelques dizaines de Kio dans le fichier, 48 Mio une fois décompressé.
        let png_au_profil_enorme = {
            let mut info = png::Info::with_size(1, 1);
            info.icc_profile = Some(vec![0; 48 << 20].into());
            let mut v = Vec::new();
            png::Encoder::with_info(&mut v, info).unwrap().write_header().unwrap().write_image_data(&[0]).unwrap();
            v
        };
        let webp_anime = {
            let image = [&[0; 6][..], &u24(l - 1), &u24(h - 1), &u24(100), &[0], &alph(l, h), &vp8(l, h)].concat();
            let anmf = bloc_riff(b"ANMF", &image);
            webp(&[vp8x(0x12, l, h), bloc_riff(b"ANIM", &[0; 6]), anmf.clone(), anmf])
        };
        let mut deborde = Vec::new();
        for (nom, o) in [
            ("JPEG", jpeg(l, h)),
            ("JPEG pivoté", jpeg_avec_exif(&jpeg(l, h), 6, "x")),
            ("JPEG progressif, gris", jpeg_a_la_main(0xC2, l16, h16, 1, 1)),
            ("JPEG progressif", jpeg_a_la_main(0xC2, l16, h16, 3, 3)),
            ("JPEG progressif, quatre composantes", jpeg_a_la_main(0xC2, l16, h16, 4, 4)),
            ("JPEG de base, une composante par passage", jpeg_a_la_main(0xC0, l16, h16, 3, 1)),
            ("PNG", png_de(l, h, C::Rgb, Eight, 9, false, None)),
            ("PNG pivoté", png_de(l, h, C::Rgb, Eight, 9, true, None)),
            ("PNG, alpha inutile", png_de(l, h, C::Rgba, Eight, 255, false, None)),
            ("PNG gris, alpha inutile", png_de(l, h, C::GrayscaleAlpha, Eight, 255, false, None)),
            ("PNG de 16 bits", png_de(l, h, C::Rgb, Sixteen, 9, false, None)),
            ("PNG de 16 bits, alpha, pivoté", png_de(l, h, C::Rgba, Sixteen, 9, true, None)),
            ("WebP sans perte, sans alpha", rgb_sans_perte),
            ("WebP sans perte, alpha", webp_sans_perte(&RgbaImage::from_pixel(l, h, Rgba([1, 2, 3, 255])))),
            ("WebP avec pertes", webp(&[vp8(l, h)])),
            ("WebP avec pertes, alpha compressé", webp(&[vp8x(0x10, l, h), alph(l, h), vp8(l, h)])),
            ("GIF fixe", gif(1, l, h)),
            ("GIF animé, image plus petite que le canevas", canevas(gif(2, l, h), l16 + 1, h16)),
            ("GIF animé, image un peu plus grande que le canevas", canevas(gif(2, l, h), l16, h16 / 4 * 3)),
            ("GIF animé, image bien plus grande que le canevas", canevas(gif(2, 2 * l, h), 1, 1)),
            ("APNG", png_de(l, h, C::Rgb, Eight, 200, false, Some(DisposeOp::None))),
            ("APNG qui efface chaque image", png_de(l, h, C::Rgb, Eight, 200, false, Some(DisposeOp::Background))),
            ("WebP animé, avec pertes, alpha compressé", webp_anime),
            ("PNG d'un pixel au profil ICC énorme", png_au_profil_enorme),
            ("WebP d'un pixel, image de 64 millions de pixels", webp(&[vp8x(0, 1, 1), vp8_geant()])),
            ("WebP au bloc EXIF de 300 Mio, absent du fichier", webp_avec_exif(l, h, &[&b"EXIF"[..], &(300u32 << 20).to_le_bytes()].concat())),
        ] {
            let (jetons, en_tete) = crate::fuzz::pic_tenu(|| jetons_a_reserver(&o));
            let reserve = jetons.unwrap() as usize * JETON_OCTETS as usize;
            if en_tete > 2 * o.len() + (1 << 20) {
                deborde.push(format!("{nom} : {en_tete} octets tenus pour lire l'en-tête, {} reçus", o.len()));
            }
            let (r, pic) = crate::fuzz::pic_tenu(|| reencoder_sync(&o));
            let sortie = r.as_ref().map_or(0, |p| p.octets.len());
            let vu = format!("{nom} : {pic} octets tenus ({en_tete} pour l'en-tête), {reserve} réservés, {sortie} en sortie, {:?}", r.map(|p| p.mime));
            println!("{vu}");
            if pic > reserve + 3 * sortie + (1 << 20) {
                deborde.push(vu);
            }
        }
        assert!(deborde.is_empty(), "{deborde:#?}");
    }
}
