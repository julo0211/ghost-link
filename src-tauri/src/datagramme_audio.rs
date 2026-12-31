//! Un datagramme audio reçu d'un pair : une étiquette, puis un paquet Opus.
//!
//! À part d'audio.rs (cartes son, tâches, mixage) pour être exercé seul sur des octets hostiles : libopus
//! est du C, et chaque octet qu'il lit ici est choisi par le pair. Campagne à chaque `cargo test`
//! (`lecteurs.rs`), et cible libFuzzer `reseau` (`src-tauri/fuzz`).

use audiopus::coder::Decoder;

/// Opus fonctionne à 48 kHz mono, trame de 20 ms = 960 échantillons.
pub(crate) const OPUS_FRAME: usize = 960;
pub(crate) const VOICE_TAG: u8 = 1; // premier octet d'un datagramme = type « voix »
pub(crate) const SCREEN_TAG: u8 = 2; // premier octet d'un datagramme = « son d'écran » (process-loopback)
pub(crate) const CALL_PING: u8 = 3; // balise « je suis dans l'appel » (indépendante de la parole)

/// Décodeur d'UN flux reçu, 48 kHz mono comme les encodeurs. Opus garde un état d'une trame à l'autre :
/// la voix et le son d'écran d'un même pair ont chacun le leur.
pub(crate) fn decodeur() -> audiopus::Result<Decoder> {
    Decoder::new(audiopus::SampleRate::Hz48000, audiopus::Channels::Mono)
}

/// Ce qu'un datagramme audio apporte.
pub(crate) enum Recu<'a> {
    /// Ce pair est dans l'appel, même muet.
    Balise,
    /// Une trame décodée ; `ecran` : son d'écran, et non sa voix.
    Son { ecran: bool, pcm: &'a [f32] },
}

/// Lit un datagramme. `None` : rien à en tirer (étiquette inconnue, paquet vide ou refusé par Opus).
/// `ecran` absent (appel à deux, qui n'en a pas) : un son d'écran est ignoré sans être décodé. `pcm`
/// (`OPUS_FRAME` échantillons) borne ce qu'Opus écrit : un paquet qui annonce plus de 20 ms est refusé.
pub(crate) fn lire<'a>(dg: &[u8], voix: &mut Decoder, ecran: Option<&mut Decoder>, pcm: &'a mut [f32]) -> Option<Recu<'a>> {
    let (&etiquette, opus) = dg.split_first()?;
    let decodeur = match (etiquette, opus.is_empty()) {
        (CALL_PING, true) => return Some(Recu::Balise),
        (VOICE_TAG, false) => voix,
        (SCREEN_TAG, false) => ecran?,
        _ => return None,
    };
    let n = decodeur.decode_float(Some(opus), &mut pcm[..], false).ok()?;
    Some(Recu::Son { ecran: etiquette == SCREEN_TAG, pcm: pcm.get(..n)? })
}
