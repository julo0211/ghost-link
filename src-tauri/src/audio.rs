// Audio temps réel (cpal + Opus).
// Opus tourne TOUJOURS en 48 kHz mono. On convertit n'importe quel format de
// périphérique (f32/i16/u16) et on ré-échantillonne automatiquement vers/depuis 48 kHz,
// pour que l'appel fonctionne quelle que soit la carte son (ex. micro en 44,1 kHz).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::SampleFormat;
use crate::datagramme_audio::{self, Recu, CALL_PING, OPUS_FRAME, SCREEN_TAG, VOICE_TAG};
use crate::tunnel::Lien;
use tauri::{AppHandle, Emitter};

/// Couche 1 : Opus en débit CONSTANT. Débit de la voix, en bits par seconde.
const DEBIT_VOIX: i32 = 32_000;
/// Débit du son d'écran (musique, vidéo), en bits par seconde.
const DEBIT_ECRAN: i32 = 64_000;
/// Seuil de crête au-dessus duquel une trame voix compte comme « parle ».
const SPEAK_PEAK: f32 = 0.02;

/// Activité vocale d'un participant : dernier instant où il a PARLÉ (voix > seuil) et
/// dernière balise CALL_PING reçue. Sert à l'indicateur « en appel / parle » de l'UI.
#[derive(Clone, Copy, Default)]
struct VoiceMark {
    last_voice: Option<Instant>,
    last_ping: Option<Instant>,
}
/// Activité par code de pair (+ clé « me » pour mon propre micro).
type VoiceAct = Arc<Mutex<HashMap<String, VoiceMark>>>;

/// Clé du tampon de mixage pour le SON D'ÉCRAN d'un pair — distincte de sa voix pour
/// que chaque flux garde SON décodeur Opus (les codes de pair ne contiennent pas `#`).
fn screen_mix_key(peer: &str) -> String {
    format!("{peer}#écran")
}

// ---- Conversions de format d'échantillon ----
fn f32_in(s: f32) -> f32 { s }
fn i16_in(s: i16) -> f32 { s as f32 / 32768.0 }
fn u16_in(s: u16) -> f32 { (s as f32 - 32768.0) / 32768.0 }
fn f32_out(s: f32) -> f32 { s }
fn i16_out(s: f32) -> i16 { (s.clamp(-1.0, 1.0) * 32767.0) as i16 }
fn u16_out(s: f32) -> u16 { ((s.clamp(-1.0, 1.0) * 32767.0) + 32768.0) as u16 }

/// Ré-échantillonne un bloc mono `input` vers exactement `out_len` échantillons
/// (interpolation linéaire). Suffisant pour de la voix.
fn resample_block(input: &[f32], out_len: usize) -> Vec<f32> {
    let n = input.len();
    if out_len == 0 {
        return Vec::new();
    }
    if n == 0 {
        return vec![0.0; out_len];
    }
    if n == out_len {
        return input.to_vec();
    }
    if n == 1 {
        return vec![input[0]; out_len];
    }
    let mut out = Vec::with_capacity(out_len);
    let step = (n - 1) as f32 / (out_len - 1) as f32;
    for i in 0..out_len {
        let x = i as f32 * step;
        let j = x.floor() as usize;
        let frac = x - j as f32;
        let a = input[j];
        let b = if j + 1 < n { input[j + 1] } else { a };
        out.push(a + (b - a) * frac);
    }
    out
}

/// Périphériques audio choisis (None = périphérique par défaut du système).
#[derive(Clone, Default)]
pub struct AudioCfg {
    input: Arc<Mutex<Option<String>>>,
    output: Arc<Mutex<Option<String>>>,
}
impl AudioCfg {
    pub fn set_input(&self, name: Option<String>) {
        *self.input.lock().unwrap_or_else(|e| e.into_inner()) = name.filter(|s| !s.trim().is_empty());
    }
    pub fn set_output(&self, name: Option<String>) {
        *self.output.lock().unwrap_or_else(|e| e.into_inner()) = name.filter(|s| !s.trim().is_empty());
    }
    fn input_name(&self) -> Option<String> {
        self.input.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn output_name(&self) -> Option<String> {
        self.output.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Liste les périphériques disponibles : (entrées, sorties), par nom.
pub fn list_devices() -> (Vec<String>, Vec<String>) {
    let host = cpal::default_host();
    let inputs = host
        .input_devices()
        .map(|it| it.filter_map(|d| d.name().ok()).collect())
        .unwrap_or_default();
    let outputs = host
        .output_devices()
        .map(|it| it.filter_map(|d| d.name().ok()).collect())
        .unwrap_or_default();
    (inputs, outputs)
}

fn pick_input(host: &cpal::Host, name: &Option<String>) -> Option<cpal::Device> {
    if let Some(n) = name {
        if let Ok(devs) = host.input_devices() {
            for d in devs {
                if d.name().map(|x| &x == n).unwrap_or(false) {
                    return Some(d);
                }
            }
        }
    }
    host.default_input_device()
}

fn pick_output(host: &cpal::Host, name: &Option<String>) -> Option<cpal::Device> {
    if let Some(n) = name {
        if let Ok(devs) = host.output_devices() {
            for d in devs {
                if d.name().map(|x| &x == n).unwrap_or(false) {
                    return Some(d);
                }
            }
        }
    }
    host.default_output_device()
}

/// Construit le flux d'entrée (micro) : convertit le format natif → f32, downmix mono → `in_buf`.
fn build_input(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    fmt: SampleFormat,
    in_buf: Arc<Mutex<VecDeque<f32>>>,
    ch: usize,
    in_cap: usize,
    dev_lost: Arc<AtomicBool>,
) -> anyhow::Result<cpal::Stream> {
    macro_rules! build {
        ($t:ty, $conv:path) => {{
            let dev_lost = dev_lost.clone();
            device.build_input_stream(
                config,
                move |data: &[$t], _: &cpal::InputCallbackInfo| {
                    if let Ok(mut q) = in_buf.lock() {
                        for chunk in data.chunks(ch) {
                            let m: f32 = chunk.iter().map(|&s| $conv(s)).sum::<f32>() / ch as f32;
                            q.push_back(m);
                        }
                        while q.len() > in_cap {
                            q.pop_front();
                        }
                    }
                },
                // Erreur cpal (périphérique débranché, défaut pilote) : lever un drapeau
                // que la boucle de traitement observe (sinon l'appel devient un zombie
                // silencieux — flux mort mais boucle qui tourne).
                move |e| {
                    eprintln!("erreur flux micro: {e}");
                    dev_lost.store(true, Ordering::SeqCst);
                },
                None,
            )
        }};
    }
    let stream = match fmt {
        SampleFormat::F32 => build!(f32, f32_in),
        SampleFormat::I16 => build!(i16, i16_in),
        SampleFormat::U16 => build!(u16, u16_in),
        other => return Err(anyhow::anyhow!("format micro non géré: {other:?}")),
    }
    .map_err(|e| anyhow::anyhow!("ouverture du flux micro: {e}"))?;
    Ok(stream)
}

/// Construit le flux de sortie (haut-parleur) : lit `out_buf` (mono f32), upmix → format natif.
fn build_output(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    fmt: SampleFormat,
    out_buf: Arc<Mutex<VecDeque<f32>>>,
    ch: usize,
    dev_lost: Arc<AtomicBool>,
) -> anyhow::Result<cpal::Stream> {
    macro_rules! build {
        ($t:ty, $conv:path) => {{
            let dev_lost = dev_lost.clone();
            device.build_output_stream(
                config,
                move |data: &mut [$t], _: &cpal::OutputCallbackInfo| {
                    if let Ok(mut q) = out_buf.lock() {
                        for chunk in data.chunks_mut(ch) {
                            let v = $conv(q.pop_front().unwrap_or(0.0));
                            for x in chunk.iter_mut() {
                                *x = v;
                            }
                        }
                    } else {
                        let z = $conv(0.0);
                        for x in data.iter_mut() {
                            *x = z;
                        }
                    }
                },
                // Voir build_input : périphérique de sortie perdu → drapeau observé par
                // la boucle de traitement.
                move |e| {
                    eprintln!("erreur flux sortie: {e}");
                    dev_lost.store(true, Ordering::SeqCst);
                },
                None,
            )
        }};
    }
    let stream = match fmt {
        SampleFormat::F32 => build!(f32, f32_out),
        SampleFormat::I16 => build!(i16, i16_out),
        SampleFormat::U16 => build!(u16, u16_out),
        other => return Err(anyhow::anyhow!("format sortie non géré: {other:?}")),
    }
    .map_err(|e| anyhow::anyhow!("ouverture du flux sortie: {e}"))?;
    Ok(stream)
}

/// Ouvre le flux micro en essayant la config par défaut PUIS toutes les configs
/// supportées (en préférant 48 kHz), jusqu'à ce qu'une s'ouvre vraiment. Renvoie (flux, taux).
/// Indispensable pour les périphériques (casques gaming Chat/Game, etc.) dont la config
/// « par défaut » annoncée n'est pas réellement ouvrable.
fn open_input_stream(
    device: &cpal::Device,
    in_buf: Arc<Mutex<VecDeque<f32>>>,
    dev_lost: Arc<AtomicBool>,
) -> anyhow::Result<(cpal::Stream, u32)> {
    let mut candidates: Vec<cpal::SupportedStreamConfig> = Vec::new();
    if let Ok(def) = device.default_input_config() {
        candidates.push(def);
    }
    if let Ok(list) = device.supported_input_configs() {
        for range in list {
            let sr = if range.min_sample_rate().0 <= 48000 && 48000 <= range.max_sample_rate().0 {
                cpal::SampleRate(48000)
            } else {
                range.max_sample_rate()
            };
            candidates.push(range.with_sample_rate(sr));
        }
    }
    let mut last = anyhow::anyhow!("aucune configuration micro disponible");
    for sup in candidates {
        let fmt = sup.sample_format();
        let config: cpal::StreamConfig = sup.into();
        let ch = (config.channels as usize).max(1);
        let rate = config.sample_rate.0;
        let in_cap = (rate as usize / 50) * 50;
        match build_input(device, &config, fmt, in_buf.clone(), ch, in_cap, dev_lost.clone()) {
            Ok(s) => return Ok((s, rate)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Idem pour la sortie (haut-parleur). Renvoie (flux, taux).
fn open_output_stream(
    device: &cpal::Device,
    out_buf: Arc<Mutex<VecDeque<f32>>>,
    dev_lost: Arc<AtomicBool>,
) -> anyhow::Result<(cpal::Stream, u32)> {
    let mut candidates: Vec<cpal::SupportedStreamConfig> = Vec::new();
    if let Ok(def) = device.default_output_config() {
        candidates.push(def);
    }
    if let Ok(list) = device.supported_output_configs() {
        for range in list {
            let sr = if range.min_sample_rate().0 <= 48000 && 48000 <= range.max_sample_rate().0 {
                cpal::SampleRate(48000)
            } else {
                range.max_sample_rate()
            };
            candidates.push(range.with_sample_rate(sr));
        }
    }
    let mut last = anyhow::anyhow!("aucune configuration sortie disponible");
    for sup in candidates {
        let fmt = sup.sample_format();
        let config: cpal::StreamConfig = sup.into();
        let ch = (config.channels as usize).max(1);
        let rate = config.sample_rate.0;
        match build_output(device, &config, fmt, out_buf.clone(), ch, dev_lost.clone()) {
            Ok(s) => return Ok((s, rate)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Met un encodeur Opus en débit CONSTANT (couche 1). En VBR (le défaut d'Opus), la taille de
/// chaque trame de 20 ms suit le contenu : silence, voyelles et consonnes se distinguent sur le
/// réseau même chiffrés (mesuré : 10 tailles de 57 à 156 octets pour 5 signaux). En CBR, chaque
/// trame fait exactement `debit × 20 ms / 8` octets. La DTX (trames sautées dans les silences)
/// reste coupée, c'est le défaut d'Opus. Garde : `l1_opus_voix_et_son_d_ecran_en_debit_constant`.
fn debit_constant(mut enc: audiopus::coder::Encoder, debit: i32) -> anyhow::Result<audiopus::coder::Encoder> {
    enc.set_vbr(false).map_err(|e| anyhow::anyhow!("Opus : débit constant refusé : {e:?}"))?;
    enc.set_bitrate(audiopus::Bitrate::BitsPerSecond(debit))
        .map_err(|e| anyhow::anyhow!("Opus : débit de {debit} b/s refusé : {e:?}"))?;
    Ok(enc)
}

fn new_encoder() -> anyhow::Result<audiopus::coder::Encoder> {
    let enc = audiopus::coder::Encoder::new(
        audiopus::SampleRate::Hz48000,
        audiopus::Channels::Mono,
        audiopus::Application::Voip,
    )
    .map_err(|e| anyhow::anyhow!("init encodeur Opus: {e:?}"))?;
    debit_constant(enc, DEBIT_VOIX)
}

/// Encode la trame micro en datagramme `VOICE_TAG ‖ Opus` dans `paquet` ; rend sa longueur.
///
/// Couche 6 : en sourdine, ce qui part est du SILENCE encodé, pas rien du tout. Au débit constant
/// (couche 1), ce paquet a la taille et le rythme d'un paquet de voix : la ligne ne dit plus à quel
/// moment le micro est coupé ni rouvert. Le son capté ne quitte pas la machine : la trame est
/// remise à zéro AVANT l'encodeur. Celui qui reçoit décode du silence, donc n'allume pas « parle ».
fn paquet_voix(enc: &audiopus::coder::Encoder, trame: &mut [f32], muet: bool, paquet: &mut [u8]) -> Option<usize> {
    if muet {
        trame.fill(0.0);
    }
    let trame48 = resample_block(trame, OPUS_FRAME);
    let n = enc.encode_float(&trame48, &mut paquet[1..]).ok()?;
    paquet[0] = VOICE_TAG;
    Some(1 + n)
}

fn new_decoder() -> anyhow::Result<audiopus::coder::Decoder> {
    datagramme_audio::decodeur().map_err(|e| anyhow::anyhow!("init décodeur Opus: {e:?}"))
}

/// Encodeur pour le SON D'ÉCRAN : profil « Audio » (musique/vidéo), pas « Voip ».
fn new_screen_encoder() -> anyhow::Result<audiopus::coder::Encoder> {
    let enc = audiopus::coder::Encoder::new(
        audiopus::SampleRate::Hz48000,
        audiopus::Channels::Mono,
        audiopus::Application::Audio,
    )
    .map_err(|e| anyhow::anyhow!("init encodeur Opus (écran): {e:?}"))?;
    debit_constant(enc, DEBIT_ECRAN)
}

/// État partagé du test vocal : contient le drapeau d'arrêt de la boucle en cours (s'il y en a une).
#[derive(Clone, Default)]
pub struct Voice {
    flag: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

impl Voice {
    /// Démarre (ou redémarre) la boucle locale micro→Opus→haut-parleur.
    pub fn start(&self, cfg: AudioCfg) -> anyhow::Result<()> {
        self.stop();
        let f = start_loopback(cfg)?;
        *self.flag.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
        Ok(())
    }
    /// Coupe la boucle en cours (s'il y en a une).
    pub fn stop(&self) {
        if let Some(f) = self.flag.lock().unwrap_or_else(|e| e.into_inner()).take() {
            f.store(true, Ordering::SeqCst);
        }
    }
}

/// Lance la boucle audio locale (à travers Opus). Renvoie un drapeau : le passer à `true` coupe la boucle.
fn start_loopback(cfg: AudioCfg) -> anyhow::Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();

    // cpal::Stream n'est pas `Send` : on construit ET on garde les streams sur CE thread,
    // qui exécute aussi le traitement Opus (hors des callbacks audio temps réel).
    std::thread::spawn(move || {
        type Setup = (
            cpal::Stream,
            cpal::Stream,
            Arc<Mutex<VecDeque<f32>>>, // tampon d'entrée (mono @ in_rate)
            Arc<Mutex<VecDeque<f32>>>, // tampon de sortie (mono @ out_rate)
            usize,                     // trame d'entrée (échantillons @ in_rate)
            usize,                     // trame de sortie (échantillons @ out_rate)
            audiopus::coder::Encoder,
            audiopus::coder::Decoder,
        );
        // Levé par le callback d'erreur cpal (périphérique perdu) → coupe la boucle.
        let dev_lost = Arc::new(AtomicBool::new(false));
        let setup = (|| -> anyhow::Result<Setup> {
            let host = cpal::default_host();
            let input = pick_input(&host, &cfg.input_name())
                .ok_or_else(|| anyhow::anyhow!("aucun micro détecté"))?;
            let output = pick_output(&host, &cfg.output_name())
                .ok_or_else(|| anyhow::anyhow!("aucune sortie audio détectée"))?;

            let in_buf: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));
            let out_buf: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));

            let (input_stream, in_rate) = open_input_stream(&input, in_buf.clone(), dev_lost.clone())?;
            let (output_stream, out_rate) = open_output_stream(&output, out_buf.clone(), dev_lost.clone())?;

            let in_frame = (in_rate as usize) / 50; // 20 ms @ in_rate
            let out_frame = (out_rate as usize) / 50; // 20 ms @ out_rate
            // Petit coussin (~100 ms) en sortie pour lisser.
            out_buf
                .lock()
                .unwrap()
                .extend(std::iter::repeat_n(0.0f32, out_frame * 5));

            let encoder = new_encoder()?;
            let decoder = new_decoder()?;

            input_stream.play()?;
            output_stream.play()?;
            Ok((
                input_stream,
                output_stream,
                in_buf,
                out_buf,
                in_frame,
                out_frame,
                encoder,
                decoder,
            ))
        })();

        match setup {
            Ok((_in_s, _out_s, in_buf, out_buf, in_frame, out_frame, encoder, mut decoder)) => {
                let _ = tx.send(Ok(()));
                let out_cap = out_frame * 50;
                let mut packet = [0u8; 4000];
                let mut framebuf = vec![0f32; in_frame];
                let mut decoded = vec![0f32; OPUS_FRAME];
                while !stop_thread.load(Ordering::SeqCst) {
                    if dev_lost.load(Ordering::SeqCst) {
                        break; // périphérique perdu : inutile de tourner à vide
                    }
                    let got = if let Ok(mut q) = in_buf.lock() {
                        if q.len() >= in_frame {
                            for x in framebuf.iter_mut() {
                                *x = q.pop_front().unwrap_or(0.0);
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if got {
                        // in_rate → 48 kHz → Opus encode → decode → 48 kHz → out_rate.
                        let frame48 = resample_block(&framebuf, OPUS_FRAME);
                        if let Ok(n) = encoder.encode_float(&frame48, &mut packet) {
                            if let Ok(samples) =
                                decoder.decode_float(Some(&packet[..n]), &mut decoded[..], false)
                            {
                                let play = resample_block(&decoded[..samples], out_frame);
                                if let Ok(mut q) = out_buf.lock() {
                                    for &s in play.iter() {
                                        q.push_back(s);
                                    }
                                    while q.len() > out_cap {
                                        q.pop_front();
                                    }
                                }
                            }
                        }
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(3));
                    }
                }
                // streams (_in_s, _out_s) droppés ici → capture/lecture arrêtées.
            }
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
            }
        }
    });

    match rx.recv() {
        Ok(Ok(())) => Ok(stop),
        Ok(Err(e)) => Err(anyhow::anyhow!(e)),
        Err(_) => Err(anyhow::anyhow!("démarrage audio interrompu")),
    }
}

// ===== Appel vocal réel entre deux pairs (datagrammes iroh) =====

/// Appel vocal en cours (ou non). Détient le drapeau d'arrêt et l'état « muet ».
#[derive(Clone, Default)]
pub struct Call {
    flag: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    muted: Arc<AtomicBool>,
}

impl Call {
    /// Démarre un appel duplex sur la connexion `conn`, avec les périphériques `cfg`.
    /// `rt` (handle Tokio) sert à lancer la tâche asynchrone de réception des datagrammes.
    pub fn start(
        &self,
        app: AppHandle,
        conn: Lien,
        rt: tokio::runtime::Handle,
        cfg: AudioCfg,
    ) -> anyhow::Result<()> {
        self.stop();
        self.muted.store(false, Ordering::SeqCst);
        let stop = Arc::new(AtomicBool::new(false));
        let out_buf: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));
        // 1) Capture micro → 48 kHz → Opus → datagrammes (envoi). Renvoie le taux de SORTIE.
        let out_rate = start_capture_send(
            app,
            conn.clone(),
            stop.clone(),
            out_buf.clone(),
            cfg,
            self.muted.clone(),
        )?;
        // 2) Réception des datagrammes → Opus (48 kHz) → ré-échantillonnage vers la sortie → lecture.
        rt.spawn(receive_voice(conn, stop.clone(), out_buf, out_rate));
        *self.flag.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
        Ok(())
    }
    /// Active/désactive le micro (muet) pendant l'appel.
    pub fn set_mute(&self, on: bool) {
        self.muted.store(on, Ordering::SeqCst);
    }
    /// Termine l'appel en cours (s'il y en a un).
    pub fn stop(&self) {
        if let Some(f) = self.flag.lock().unwrap_or_else(|e| e.into_inner()).take() {
            f.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
impl Call {
    /// Un appel en cours, sans carte son ni connexion, et le drapeau qui ferme son micro.
    pub(crate) fn en_cours_de_test() -> (Self, Arc<AtomicBool>) {
        let (appel, arret) = (Self::default(), Arc::new(AtomicBool::new(false)));
        *appel.flag.lock().unwrap() = Some(arret.clone());
        (appel, arret)
    }
}

/// Capture le micro, ré-échantillonne vers 48 kHz, encode en Opus, envoie chaque trame en datagramme.
/// Joue aussi `out_buf` (rempli par la réception). Renvoie le taux d'échantillonnage de SORTIE.
fn start_capture_send(
    app: AppHandle,
    conn: Lien,
    stop: Arc<AtomicBool>,
    out_buf: Arc<Mutex<VecDeque<f32>>>,
    cfg: AudioCfg,
    muted: Arc<AtomicBool>,
) -> anyhow::Result<u32> {
    let (tx, rx) = std::sync::mpsc::channel::<Result<u32, String>>();
    std::thread::spawn(move || {
        type S = (
            cpal::Stream,
            cpal::Stream,
            Arc<Mutex<VecDeque<f32>>>,
            usize, // trame d'entrée (échantillons @ in_rate)
            audiopus::coder::Encoder,
        );
        // Levé par le callback d'erreur cpal (micro/sortie débranché en plein appel) →
        // couper la capture au lieu de laisser un appel zombie qui tourne à vide.
        let dev_lost = Arc::new(AtomicBool::new(false));
        let setup = (|| -> anyhow::Result<(S, u32)> {
            let host = cpal::default_host();
            let input = pick_input(&host, &cfg.input_name())
                .ok_or_else(|| anyhow::anyhow!("aucun micro détecté"))?;
            let output = pick_output(&host, &cfg.output_name())
                .ok_or_else(|| anyhow::anyhow!("aucune sortie audio détectée"))?;

            let in_buf: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));
            let (input_stream, in_rate) = open_input_stream(&input, in_buf.clone(), dev_lost.clone())?;
            let (output_stream, out_rate) = open_output_stream(&output, out_buf.clone(), dev_lost.clone())?;

            let in_frame = (in_rate as usize) / 50;

            let encoder = new_encoder()?;

            input_stream.play()?;
            output_stream.play()?;
            Ok(((input_stream, output_stream, in_buf, in_frame, encoder), out_rate))
        })();

        match setup {
            Ok(((_in_s, _out_s, in_buf, in_frame, encoder), out_rate)) => {
                let _ = tx.send(Ok(out_rate));
                let mut packet = vec![0u8; 4000];
                let mut framebuf = vec![0f32; in_frame];
                while !stop.load(Ordering::SeqCst) {
                    if dev_lost.load(Ordering::SeqCst) {
                        // Périphérique perdu : couper la capture (plus de zombie) ET le dire
                        // — sans l'événement, l'UI restait « En appel » sans aucun son.
                        let _ = app.emit(
                            "ghost-audio-error",
                            serde_json::json!({ "scope": "call", "reason": "périphérique audio perdu" }),
                        );
                        break;
                    }
                    // Connexion fermée (pair parti, session remplacée) : le micro n'a plus
                    // aucune raison de rester ouvert — l'UI est prévenue par ghost-disconnected.
                    if conn.close_reason().is_some() {
                        break;
                    }
                    let got = if let Ok(mut q) = in_buf.lock() {
                        if q.len() >= in_frame {
                            for x in framebuf.iter_mut() {
                                *x = q.pop_front().unwrap_or(0.0);
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if got {
                        // En sourdine : du silence encodé part quand même (`paquet_voix`).
                        if let Some(n) = paquet_voix(&encoder, &mut framebuf, muted.load(Ordering::SeqCst), &mut packet) {
                            let _ = conn.send_datagram(&packet[..n]);
                        }
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(3));
                    }
                }
                // streams (_in_s, _out_s) droppés ici → capture/lecture arrêtées.
            }
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
            }
        }
    });

    match rx.recv() {
        Ok(Ok(out_rate)) => Ok(out_rate),
        Ok(Err(e)) => Err(anyhow::anyhow!(e)),
        Err(_) => Err(anyhow::anyhow!("démarrage audio interrompu")),
    }
}

/// Lit les datagrammes voix, les décode (Opus 48 kHz), ré-échantillonne vers `out_rate`,
/// et pousse dans `out_buf` pour lecture.
async fn receive_voice(
    conn: Lien,
    stop: Arc<AtomicBool>,
    out_buf: Arc<Mutex<VecDeque<f32>>>,
    out_rate: u32,
) {
    let mut decoder = match new_decoder() {
        Ok(d) => d,
        Err(_) => return,
    };
    let out_frame = (out_rate as usize) / 50;
    let out_cap = out_frame * 50;
    // Coussin anti-gigue (~60 ms) : le tampon de sortie démarre plein de silence pour
    // absorber la première gigue réseau au lieu de sous-alimenter la sortie (crépitements).
    if let Ok(mut q) = out_buf.lock() {
        q.extend(std::iter::repeat_n(0.0f32, out_frame * 3));
    }
    let mut decoded = vec![0f32; OPUS_FRAME];
    while !stop.load(Ordering::SeqCst) {
        tokio::select! {
            res = conn.read_datagram() => {
                match res {
                    Ok(dg) => {
                        // Pas de décodeur d'écran : l'appel à deux n'a que des voix.
                        if let Some(Recu::Son { pcm, .. }) = datagramme_audio::lire(&dg, &mut decoder, None, &mut decoded) {
                            let play = resample_block(pcm, out_frame);
                            if let Ok(mut q) = out_buf.lock() {
                                for &s in play.iter() {
                                    q.push_back(s);
                                }
                                // Résorption active de la latence : au-delà de ~240 ms
                                // (dérive d'horloge / rafale après gigue), jeter une trame
                                // de 20 ms au lieu d'attendre le plafond de 1 s.
                                if q.len() > out_frame * 12 {
                                    for _ in 0..out_frame {
                                        q.pop_front();
                                    }
                                }
                                while q.len() > out_cap {
                                    q.pop_front();
                                }
                            }
                        }
                    }
                    Err(_) => break, // connexion fermée
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                // re-vérifie le drapeau d'arrêt même sans datagramme entrant
            }
        }
    }
}

// ===== Appel vocal de GROUPE (maillage : diffusion + mixage multi-flux) =====

/// Tampons de mixage par pair : code → (gain, échantillons en attente).
type Peers = Arc<Mutex<HashMap<String, (f32, VecDeque<f32>)>>>;

/// Connexions VIVANTES d'un appel de groupe : (code du pair, connexion, jeton). Partagées entre la
/// boucle de capture (qui diffuse à toutes) et `sync_peers` (arrivants, reconnexions).
///
/// Le jeton, neuf à chaque rattachement, est la vie de la tâche de réception : elle s'arrête dès que
/// le sien n'est plus dans la liste (exclusion, reconnexion, appel suivant). Un pair exclu puis
/// réadmis sur la MÊME connexion repart ainsi avec une seule tâche, pas deux qui se partageraient
/// ses datagrammes.
type Links = Arc<Mutex<Vec<(String, Lien, u64)>>>;

static JETON_LIEN: AtomicU64 = AtomicU64::new(1);

fn nouveau_jeton() -> u64 {
    JETON_LIEN.fetch_add(1, Ordering::SeqCst)
}

/// Ce qu'il faut pour rattacher un pair à l'appel EN COURS (cf. `sync_peers`).
#[derive(Clone)]
struct CallSession {
    stop: Arc<AtomicBool>,
    out_rate: u32,
    my_gen: u64,
    rt: tokio::runtime::Handle,
}

/// Appel de groupe en cours : diffuse le micro à tous les pairs et mixe leurs flux.
#[derive(Clone, Default)]
pub struct GroupCall {
    flag: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    muted: Arc<AtomicBool>,
    peers: Peers,
    act: VoiceAct,
    /// Génération de l'appel : incrémentée à chaque start(). L'émetteur d'activité ne
    /// publie son événement de fin (« plus personne en vocal ») que s'il est ENCORE la
    /// génération courante — sinon, basculer d'un appel à l'autre effacerait les
    /// indicateurs tout juste allumés par le nouvel appel.
    gen: Arc<AtomicU64>,
    /// Destinataires de la diffusion. N'était qu'un instantané pris au démarrage : un membre
    /// arrivé (ou reconnecté) APRÈS n'entendait personne et personne ne l'entendait, alors
    /// que sa pastille « dans le vocal » s'allumait partout (elle passe par un autre chemin).
    links: Links,
    session: Arc<Mutex<Option<CallSession>>>,
}

impl GroupCall {
    /// Démarre l'appel de groupe avec la liste des pairs (code, connexion du maillage).
    /// `app` sert à pousser l'activité vocale (« qui est en appel / parle ») à l'UI.
    pub fn start(
        &self,
        app: AppHandle,
        conns: Vec<(String, Lien)>,
        rt: tokio::runtime::Handle,
        cfg: AudioCfg,
    ) -> anyhow::Result<()> {
        self.stop();
        // Génération de CET appel, incrémentée EN PREMIER — avant toute remise à zéro de
        // l'état partagé. Les tâches d'un appel précédent survivent ~200 ms après stop() ;
        // incrémenter seulement après l'ouverture des périphériques audio (lente) leur
        // laissait une fenêtre où elles se croyaient encore l'appel courant et effaçaient
        // le gain, le tampon ou la connexion d'un pair tout juste rattaché au nouvel appel.
        let my_gen = self.gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.muted.store(false, Ordering::SeqCst);
        if let Ok(mut p) = self.peers.lock() {
            p.clear();
        }
        if let Ok(mut a) = self.act.lock() {
            a.clear();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let peers = self.peers.clone();
        let act = self.act.clone();
        let rattaches: Vec<(String, Lien, u64)> = conns.into_iter().map(|(p, c)| (p, c, nouveau_jeton())).collect();
        *self.links.lock().unwrap_or_else(|e| e.into_inner()) = rattaches.clone();
        // Capture micro → diffusion à tous + sortie mixée. Renvoie le taux de sortie.
        let out_rate = start_group_capture_mix(
            app.clone(),
            self.links.clone(),
            stop.clone(),
            peers.clone(),
            cfg,
            self.muted.clone(),
            act.clone(),
        )?;
        // Une tâche de réception par pair → décodage → tampon du pair (mixé à la lecture).
        // Chacune ne nettoie l'état d'un pair en sortant QUE si `my_gen` est toujours
        // l'appel courant (cf. l'incrément en tête de fonction).
        for (peer, conn, jeton) in rattaches {
            rt.spawn(receive_group_voice(
                conn,
                stop.clone(),
                peers.clone(),
                peer,
                out_rate,
                act.clone(),
                self.gen.clone(),
                my_gen,
                self.links.clone(),
                jeton,
            ));
        }
        // Émetteur d'activité : pousse ~10 Hz à l'UI qui est en appel et qui parle.
        rt.spawn(emit_voice_activity(app, stop.clone(), act, self.gen.clone(), my_gen));
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(CallSession { stop: stop.clone(), out_rate, my_gen, rt });
        *self.flag.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
        Ok(())
    }

    /// Rattache à l'appel EN COURS les pairs arrivés depuis son démarrage, et remplace la
    /// connexion de ceux qui se sont reconnectés (nouvelle `stable_id`). Renvoie le nombre de
    /// pairs (re)rattachés. Sans appel en cours : ne fait rien. Best-effort par nature : ça
    /// AJOUTE des destinataires, ça ne conditionne jamais rien (leçon n° 1 de CLAUDE.md).
    pub fn sync_peers(&self, conns: Vec<(String, Lien)>) -> usize {
        let Some(s) = self.session.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return 0;
        };
        if s.stop.load(Ordering::SeqCst) {
            return 0;
        }
        let mut n = 0;
        for (peer, conn) in conns {
            let a_brancher = {
                let mut l = self.links.lock().unwrap_or_else(|e| e.into_inner());
                match l.iter_mut().find(|(p, _, _)| *p == peer) {
                    Some((_, c, _)) if c.stable_id() == conn.stable_id() => None,
                    Some((_, c, j)) => {
                        // Reconnecté : l'ancienne connexion est morte, sa tâche s'arrête (jeton).
                        (*c, *j) = (conn.clone(), nouveau_jeton());
                        Some(*j)
                    }
                    None => {
                        let j = nouveau_jeton();
                        l.push((peer.clone(), conn.clone(), j));
                        Some(j)
                    }
                }
            };
            if let Some(jeton) = a_brancher {
                s.rt.spawn(receive_group_voice(
                    conn,
                    s.stop.clone(),
                    self.peers.clone(),
                    peer,
                    s.out_rate,
                    self.act.clone(),
                    self.gen.clone(),
                    s.my_gen,
                    self.links.clone(),
                    jeton,
                ));
                n += 1;
            }
        }
        n
    }
    /// Règle le volume (gain) de la VOIX d'un pair. 1.0 = normal, 0 = muet, 2.0 = ×2.
    /// Le son d'écran de ce pair a son propre contrôle (`set_screen_gain`) : le curseur
    /// de volume ne coupe donc pas le partage, et couper le partage ne coupe pas la voix.
    pub fn set_gain(&self, code: &str, gain: f32) {
        if let Ok(mut p) = self.peers.lock() {
            p.entry(code.to_string()).or_insert((1.0, VecDeque::new())).0 = gain;
        }
    }
    /// Règle le VOLUME du son d'écran partagé par un pair (le « stream qu'on regarde »).
    /// 1.0 = normal, 0 = muet (raccourci 🔇 = gain 0), 2.0 = ×2. Clé distincte de la voix
    /// (`screen_mix_key`) : régler ce volume ne touche pas la voix du pair.
    pub fn set_screen_gain(&self, code: &str, gain: f32) {
        if let Ok(mut p) = self.peers.lock() {
            p.entry(screen_mix_key(code)).or_insert((1.0, VecDeque::new())).0 = gain.max(0.0);
        }
    }
    pub fn set_mute(&self, on: bool) {
        self.muted.store(on, Ordering::SeqCst);
    }
    /// Retire `pair` de l'appel EN COURS (son groupe l'a exclu) : plus rien ne lui est diffusé, sa
    /// tâche de réception s'arrête et rien de ce qu'il envoie n'atteint plus le mixeur ni les
    /// indicateurs « en appel / parle ». Sa connexion reste ouverte. Le rattacher de nouveau est
    /// l'affaire de `sync_peers`, que main.rs n'appelle qu'avec les pairs non exclus.
    pub fn retirer(&self, pair: iroh::EndpointId) {
        let mut l = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let codes: Vec<String> = l.iter().filter(|x| x.1.remote_id() == pair).map(|x| x.0.clone()).collect();
        l.retain(|x| x.1.remote_id() != pair);
        // Sous le verrou des liens, comme la tâche de réception : une trame qu'elle aurait déjà lue
        // ne peut pas recréer le tampon après ce nettoyage.
        if let Ok(mut m) = self.peers.lock() {
            for code in &codes {
                m.remove(code);
                m.remove(&screen_mix_key(code));
            }
        }
        if let Ok(mut a) = self.act.lock() {
            for code in &codes {
                a.remove(code);
            }
        }
    }
    pub fn stop(&self) {
        if let Some(f) = self.flag.lock().unwrap_or_else(|e| e.into_inner()).take() {
            f.store(true, Ordering::SeqCst);
        }
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Sortie audio qui MIXE plusieurs flux (somme des pairs + écrêtage), un échantillon par pair.
fn build_group_output(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    fmt: SampleFormat,
    peers: Peers,
    ch: usize,
    dev_lost: Arc<AtomicBool>,
) -> anyhow::Result<cpal::Stream> {
    macro_rules! build {
        ($t:ty, $conv:path) => {{
            let dev_lost = dev_lost.clone();
            device.build_output_stream(
                config,
                move |data: &mut [$t], _: &cpal::OutputCallbackInfo| {
                    if let Ok(mut m) = peers.lock() {
                        for chunk in data.chunks_mut(ch) {
                            let mut s = 0.0f32;
                            for (gain, buf) in m.values_mut() {
                                s += *gain * buf.pop_front().unwrap_or(0.0);
                            }
                            let v = $conv(s.clamp(-1.0, 1.0));
                            for x in chunk.iter_mut() {
                                *x = v;
                            }
                        }
                    } else {
                        let z = $conv(0.0);
                        for x in data.iter_mut() {
                            *x = z;
                        }
                    }
                },
                // Voir build_input : sortie du mixeur perdue → drapeau observé par la
                // boucle de capture/diffusion de l'appel de groupe.
                move |e| {
                    eprintln!("erreur flux sortie groupe: {e}");
                    dev_lost.store(true, Ordering::SeqCst);
                },
                None,
            )
        }};
    }
    let stream = match fmt {
        SampleFormat::F32 => build!(f32, f32_out),
        SampleFormat::I16 => build!(i16, i16_out),
        SampleFormat::U16 => build!(u16, u16_out),
        other => return Err(anyhow::anyhow!("format sortie non géré: {other:?}")),
    }
    .map_err(|e| anyhow::anyhow!("ouverture du flux sortie groupe: {e}"))?;
    Ok(stream)
}

fn open_group_output(
    device: &cpal::Device,
    peers: Peers,
    dev_lost: Arc<AtomicBool>,
) -> anyhow::Result<(cpal::Stream, u32)> {
    let mut candidates: Vec<cpal::SupportedStreamConfig> = Vec::new();
    if let Ok(def) = device.default_output_config() {
        candidates.push(def);
    }
    if let Ok(list) = device.supported_output_configs() {
        for range in list {
            let sr = if range.min_sample_rate().0 <= 48000 && 48000 <= range.max_sample_rate().0 {
                cpal::SampleRate(48000)
            } else {
                range.max_sample_rate()
            };
            candidates.push(range.with_sample_rate(sr));
        }
    }
    let mut last = anyhow::anyhow!("aucune configuration sortie disponible");
    for sup in candidates {
        let fmt = sup.sample_format();
        let config: cpal::StreamConfig = sup.into();
        let ch = (config.channels as usize).max(1);
        let rate = config.sample_rate.0;
        match build_group_output(device, &config, fmt, peers.clone(), ch, dev_lost.clone()) {
            Ok(s) => return Ok((s, rate)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Capture micro → 48 kHz → Opus → diffusion en datagramme à TOUS les pairs ; sortie mixée.
/// `app` sert à prévenir l'UI (ghost-audio-error) si un périphérique est perdu en appel.
fn start_group_capture_mix(
    app: AppHandle,
    links: Links,
    stop: Arc<AtomicBool>,
    peers: Peers,
    cfg: AudioCfg,
    muted: Arc<AtomicBool>,
    act: VoiceAct,
) -> anyhow::Result<u32> {
    let (tx, rx) = std::sync::mpsc::channel::<Result<u32, String>>();
    std::thread::spawn(move || {
        type S = (
            cpal::Stream,
            cpal::Stream,
            Arc<Mutex<VecDeque<f32>>>,
            usize,
            audiopus::coder::Encoder,
        );
        // Levé par le callback d'erreur cpal (micro/sortie débranché) → on prévient l'UI.
        let dev_lost = Arc::new(AtomicBool::new(false));
        let setup = (|| -> anyhow::Result<(S, u32)> {
            let host = cpal::default_host();
            let input = pick_input(&host, &cfg.input_name())
                .ok_or_else(|| anyhow::anyhow!("aucun micro détecté"))?;
            let output = pick_output(&host, &cfg.output_name())
                .ok_or_else(|| anyhow::anyhow!("aucune sortie audio détectée"))?;
            let in_buf: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));
            let (input_stream, in_rate) = open_input_stream(&input, in_buf.clone(), dev_lost.clone())?;
            let (output_stream, out_rate) = open_group_output(&output, peers.clone(), dev_lost.clone())?;
            let in_frame = (in_rate as usize) / 50;
            let encoder = new_encoder()?;
            input_stream.play()?;
            output_stream.play()?;
            Ok(((input_stream, output_stream, in_buf, in_frame, encoder), out_rate))
        })();
        match setup {
            Ok(((_in_s, _out_s, in_buf, in_frame, encoder), out_rate)) => {
                let _ = tx.send(Ok(out_rate));
                let mut packet = vec![0u8; 4000];
                let mut framebuf = vec![0f32; in_frame];
                // Balise CALL_PING cadencée sur L'HORLOGE (pas sur l'arrivée des trames
                // micro) : émise même sans trame (micro en underrun) pour que les autres
                // ne voient pas le participant « sortir » de l'appel au bout de 3 s.
                let mut last_ping = Instant::now();
                while !stop.load(Ordering::SeqCst) {
                    // Périphérique perdu (débranché en plein appel) : prévenir l'UI et
                    // arrêter la capture au lieu de laisser un appel zombie tourner à vide.
                    if dev_lost.load(Ordering::SeqCst) {
                        // Écouté par groups.ts (il ne l'était PAS avant v0.38 : l'UI restait
                        // « En appel » sans micro). `stop` coupe aussi les tâches de réception
                        // et l'émetteur d'activité, qui annonçait encore « me » en appel.
                        let _ = app.emit(
                            "ghost-audio-error",
                            serde_json::json!({ "scope": "group", "reason": "périphérique audio perdu" }),
                        );
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    let got = if let Ok(mut q) = in_buf.lock() {
                        if q.len() >= in_frame {
                            for x in framebuf.iter_mut() {
                                *x = q.pop_front().unwrap_or(0.0);
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if got {
                        let muet = muted.load(Ordering::SeqCst);
                        if !muet {
                            // Indicateur « je parle » : crête du micro (mais pas si muet —
                            // seul du silence part, donc je ne « parle » pas pour les autres).
                            let peak = framebuf.iter().fold(0f32, |m, &s| m.max(s.abs()));
                            if peak > SPEAK_PEAK {
                                if let Ok(mut a) = act.lock() {
                                    a.entry("me".to_string()).or_default().last_voice = Some(Instant::now());
                                }
                            }
                        }
                        // En sourdine : du silence encodé part quand même (`paquet_voix`).
                        if let Some(n) = paquet_voix(&encoder, &mut framebuf, muet, &mut packet) {
                            // Scellé par lien : chaque pair a ses clés de datagrammes.
                            let dg = &packet[..n];
                            if let Ok(l) = links.lock() {
                                for (_, c, _) in l.iter() {
                                    let _ = c.send_datagram(dg);
                                }
                            }
                        }
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(3));
                    }
                    // Balise « je suis dans l'appel » ~1 Hz sur l'horloge, ÉMISE MÊME SI
                    // MUET et MÊME sans trame micro (les autres doivent voir un participant
                    // muet ou en underrun comme présent).
                    if last_ping.elapsed() >= std::time::Duration::from_secs(1) {
                        last_ping = Instant::now();
                        let dg: &[u8] = &[CALL_PING];
                        if let Ok(l) = links.lock() {
                            for (_, c, _) in l.iter() {
                                let _ = c.send_datagram(dg);
                            }
                        }
                    }
                }
                // streams (_in_s, _out_s) droppés ici → capture/lecture arrêtées.
            }
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
            }
        }
    });
    match rx.recv() {
        Ok(Ok(out_rate)) => Ok(out_rate),
        Ok(Err(e)) => Err(anyhow::anyhow!(e)),
        Err(_) => Err(anyhow::anyhow!("démarrage audio interrompu")),
    }
}

/// Reçoit les datagrammes voix ET son d'écran d'UN pair, décode, ré-échantillonne,
/// remplit son tampon de mixage. Deux flux Opus indépendants arrivent sur la même
/// connexion (micro = VOICE_TAG, écran = SCREEN_TAG) : chacun a SON décodeur — les
/// mélanger dans un seul corromprait l'état interne d'Opus.
#[allow(clippy::too_many_arguments)]
async fn receive_group_voice(
    conn: Lien,
    stop: Arc<AtomicBool>,
    peers: Peers,
    peer: String,
    out_rate: u32,
    act: VoiceAct,
    gen: Arc<AtomicU64>,
    my_gen: u64,
    links: Links,
    jeton: u64,
) {
    let rattachee = |l: &[(String, Lien, u64)]| l.iter().any(|x| x.2 == jeton);
    let mut voice_dec = match new_decoder() {
        Ok(d) => d,
        Err(_) => return,
    };
    let mut screen_dec = match new_decoder() {
        Ok(d) => d,
        Err(_) => return,
    };
    let skey = screen_mix_key(&peer);
    let out_frame = (out_rate as usize) / 50;
    let out_cap = out_frame * 50;
    // Coussin anti-gigue (~60 ms) pour la VOIX de ce pair : le tampon démarre plein de
    // silence pour absorber la première gigue réseau au lieu de sous-alimenter le mixeur
    // (crépitements). Le son d'écran, moins sensible à la latence, démarre vide.
    if let Ok(mut m) = peers.lock() {
        let e = m.entry(peer.clone()).or_insert((1.0, VecDeque::new()));
        e.1.extend(std::iter::repeat_n(0.0f32, out_frame * 3));
    }
    let mut decoded = vec![0f32; OPUS_FRAME];
    while !stop.load(Ordering::SeqCst) {
        tokio::select! {
            res = conn.read_datagram() => {
                match res {
                    Ok(dg) => {
                        // Sous le verrou des liens : retirée (exclusion, reconnexion, appel suivant),
                        // la tâche ne pousse plus rien, pas même une trame déjà lue.
                        let l = links.lock().unwrap_or_else(|e| e.into_inner());
                        if !rattachee(&l) {
                            break;
                        }
                        match datagramme_audio::lire(&dg, &mut voice_dec, Some(&mut screen_dec), &mut decoded) {
                            None => {}
                            // Balise de présence : ce pair est dans l'appel (même muet).
                            Some(Recu::Balise) => {
                                if let Ok(mut a) = act.lock() {
                                    a.entry(peer.clone()).or_default().last_ping = Some(Instant::now());
                                }
                            }
                            Some(Recu::Son { ecran, pcm }) => {
                                // Indicateur « parle » : seulement la VOIX du pair (pas
                                // son son d'écran), au-dessus du seuil de crête.
                                if !ecran {
                                    let peak = pcm.iter().fold(0f32, |m, &s| m.max(s.abs()));
                                    if peak > SPEAK_PEAK {
                                        if let Ok(mut a) = act.lock() {
                                            a.entry(peer.clone()).or_default().last_voice = Some(Instant::now());
                                        }
                                    }
                                }
                                let play = resample_block(pcm, out_frame);
                                let key = if ecran { &skey } else { &peer };
                                if let Ok(mut m) = peers.lock() {
                                    let e = m.entry(key.clone()).or_insert((1.0, VecDeque::new()));
                                    for &s in play.iter() {
                                        e.1.push_back(s);
                                    }
                                    // Résorption active de la latence : au-delà de ~240 ms
                                    // (dérive d'horloge / rafale après un pic de gigue), on
                                    // jette une trame de 20 ms pour ne pas laisser la latence
                                    // monter jusqu'au plafond de 1 s et y rester.
                                    if e.1.len() > out_frame * 12 {
                                        for _ in 0..out_frame {
                                            e.1.pop_front();
                                        }
                                    }
                                    while e.1.len() > out_cap {
                                        e.1.pop_front();
                                    }
                                }
                            }
                        }
                        drop(l);
                    }
                    Err(_) => break,
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                if !rattachee(&links.lock().unwrap_or_else(|e| e.into_inner())) {
                    break;
                }
            }
        }
    }
    // Nettoyage final UNIQUEMENT si l'appel courant est toujours le nôtre : une tâche
    // d'un appel précédent (qui peut survivre ~200 ms) ne doit pas supprimer l'entrée
    // d'un pair commun tout juste recréée par le nouvel appel (gain remis à 1.0, tampon
    // jeté). Même garde que emit_voice_activity.
    // ET seulement si notre rattachement (jeton) est encore dans la liste : après une reconnexion
    // (sync_peers), l'ancienne tâche sort — elle ne doit pas effacer le gain et le tampon que la
    // nouvelle tâche est en train d'utiliser ; après une exclusion, `retirer` a déjà nettoyé.
    // Génération testée AVANT de toucher à `links` : un nouvel appel réutilise la même liste
    // et, très souvent, la même connexion (même stable_id).
    let encore_la_notre = gen.load(Ordering::SeqCst) == my_gen
        && links
            .lock()
            .map(|mut l| {
                let avant = l.len();
                l.retain(|x| x.2 != jeton);
                l.len() != avant
            })
            .unwrap_or(false);
    if encore_la_notre {
        if let Ok(mut m) = peers.lock() {
            m.remove(&peer);
            m.remove(&skey);
        }
        if let Ok(mut a) = act.lock() {
            a.remove(&peer);
        }
    }
}

/// Pousse l'activité vocale à l'UI ~10 Hz : par code, `inCall` (balise ou voix < 3 s) et
/// `speaking` (voix < 400 ms). « me » est toujours en appel tant que la boucle tourne.
async fn emit_voice_activity(
    app: AppHandle,
    stop: Arc<AtomicBool>,
    act: VoiceAct,
    gen: Arc<AtomicU64>,
    my_gen: u64,
) {
    while !stop.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let now = Instant::now();
        let mut map = serde_json::Map::new();
        if let Ok(a) = act.lock() {
            for (code, v) in a.iter() {
                let speaking = v.last_voice.map(|t| now.duration_since(t).as_millis() < 400).unwrap_or(false);
                let in_call = code == "me"
                    || v.last_ping.map(|t| now.duration_since(t).as_secs() < 3).unwrap_or(false)
                    || v.last_voice.map(|t| now.duration_since(t).as_secs() < 3).unwrap_or(false);
                map.insert(code.clone(), serde_json::json!({ "inCall": in_call, "speaking": speaking }));
            }
        }
        if !map.contains_key("me") {
            map.insert("me".to_string(), serde_json::json!({ "inCall": true, "speaking": false }));
        }
        let _ = app.emit("ghost-voice-activity", serde_json::Value::Object(map));
    }
    // Fin d'appel : signaler que plus personne n'est en vocal — MAIS seulement si un
    // nouvel appel n'a pas déjà démarré (sinon on éteindrait ses indicateurs).
    if gen.load(Ordering::SeqCst) == my_gen {
        let _ = app.emit("ghost-voice-activity", serde_json::json!({}));
    }
}

// ===== SON D'ÉCRAN (partage) : process-loopback système → Opus → datagrammes =====

/// Capture du SON SYSTÈME pour le partage d'écran — repli natif : WebView2 ne capture
/// JAMAIS l'audio d'une fenêtre partagée, seulement « Écran entier » + case cochée
/// (MicrosoftEdge/WebView2Feedback#4327). Les trames partent taguées SCREEN_TAG aux
/// mêmes connexions que la voix de groupe ; seuls les membres DANS l'appel de groupe
/// les décodent (receive_group_voice). Anti-écho À LA SOURCE : la capture exclut notre
/// propre processus (sysaudio, process-loopback EXCLUDE), donc les voix de l'appel que
/// ghost link joue ne sont jamais réinjectées — aucun duck nécessaire.
#[derive(Clone, Default)]
pub struct ScreenAudio {
    flag: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    /// Destinataires, mis à jour à chaud par `sync_targets` (même défaut que l'appel de
    /// groupe : figés au démarrage, un membre arrivé ensuite n'entendait pas le partage).
    targets: Arc<Mutex<Vec<Lien>>>,
}

impl ScreenAudio {
    /// Démarre (ou redémarre) la capture vers les connexions données. `pid = None` →
    /// TOUT le son système sauf nous (écran plein). `pid = Some(p)` → uniquement le son
    /// de ce process (partage d'UNE fenêtre : on ne diffuse que le son de cette appli).
    pub fn start(&self, conns: Vec<Lien>, pid: Option<u32>) -> anyhow::Result<()> {
        self.stop();
        *self.targets.lock().unwrap_or_else(|e| e.into_inner()) = conns;
        let f = start_screen_capture(self.targets.clone(), pid)?;
        *self.flag.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
        Ok(())
    }
    /// Remplace les destinataires d'une capture EN COURS (arrivants, reconnexions). Sans
    /// capture en cours : ne fait rien (ne jamais démarrer un partage de son d'ici).
    pub fn sync_targets(&self, conns: Vec<Lien>) {
        if self.flag.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            *self.targets.lock().unwrap_or_else(|e| e.into_inner()) = conns;
        }
    }
    /// Ne diffuse plus le son d'écran à `pair` (exclu de l'appel en cours). Sans capture en cours :
    /// rien à faire. Le rattacher est l'affaire de `sync_targets`, appelé sans les exclus.
    pub fn retirer(&self, pair: iroh::EndpointId) {
        self.targets.lock().unwrap_or_else(|e| e.into_inner()).retain(|c| c.remote_id() != pair);
    }
    /// Coupe la capture en cours (s'il y en a une).
    pub fn stop(&self) {
        if let Some(f) = self.flag.lock().unwrap_or_else(|e| e.into_inner()).take() {
            f.store(true, Ordering::SeqCst);
        }
    }
}

/// Seuil de silence (crête) sous lequel une trame n'est pas envoyée. Le process-loopback
/// livre un flux CONTINU (silence compris) tant qu'une sortie est active ; sans porte,
/// on inonderait le réseau de trames muettes. Un court maintien évite de hacher les fins.
#[cfg(windows)]
const SILENCE_PEAK: f32 = 1e-4;
#[cfg(windows)]
const SILENCE_HANG_FRAMES: u32 = 25; // 500 ms : couvre les silences courts dans un morceau

/// Thread de framing : lit le tampon rempli par la capture système (mono 48 kHz),
/// découpe en trames de 20 ms, encode en Opus et diffuse en SCREEN_TAG. La capture
/// WASAPI (COM) tourne sur SON propre thread dans `sysaudio`.
#[cfg(windows)]
fn start_screen_capture(targets: Arc<Mutex<Vec<Lien>>>, pid: Option<u32>) -> anyhow::Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();

    // Thread A : capture (EXCLUDE self = système entier, ou INCLUDE le PID d'une
    // fenêtre = son de cette appli seulement), remplit `sink`.
    let sink: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));
    let sink_cap = 48_000; // ~1 s de coussin
    let target = match pid {
        Some(p) => crate::sysaudio::LoopbackTarget::IncludeProcess(p),
        None => crate::sysaudio::LoopbackTarget::ExcludeSelf,
    };
    {
        let stop = stop.clone();
        let sink = sink.clone();
        std::thread::spawn(move || {
            crate::sysaudio::capture_process_loopback(target, stop, ready_tx, sink, sink_cap);
        });
    }

    // Thread B : framing + Opus + envoi. Démarré seulement si la capture s'est lancée.
    let sink_b = sink.clone();
    let stop_b = stop.clone();
    let start_framing = move || {
        std::thread::spawn(move || {
            let encoder = match new_screen_encoder() {
                Ok(e) => e,
                // Sans ça, le thread B meurt mais le thread A de capture continuerait
                // de tourner (CPU) sans que rien ne soit émis — échec silencieux.
                Err(_) => {
                    stop_b.store(true, Ordering::SeqCst);
                    return;
                }
            };
            let in_frame = OPUS_FRAME; // 48 kHz déjà : 960 échantillons = 20 ms
            let mut packet = vec![0u8; 4000];
            let mut framebuf = vec![0f32; in_frame];
            let mut hang = 0u32;
            while !stop_b.load(Ordering::SeqCst) {
                let got = if let Ok(mut q) = sink_b.lock() {
                    if q.len() >= in_frame {
                        for x in framebuf.iter_mut() {
                            *x = q.pop_front().unwrap_or(0.0);
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !got {
                    std::thread::sleep(std::time::Duration::from_millis(3));
                    continue;
                }
                // Porte de silence : ne transmettre que si la trame porte du signal
                // (ou juste après, pour ne pas couper les fins de sons).
                let peak = framebuf.iter().fold(0.0f32, |m, &s| m.max(s.abs()));
                if peak >= SILENCE_PEAK {
                    hang = SILENCE_HANG_FRAMES;
                } else if hang > 0 {
                    hang -= 1;
                } else {
                    continue; // silence prolongé : rien à envoyer
                }
                if let Ok(n) = encoder.encode_float(&framebuf, &mut packet[1..]) {
                    packet[0] = SCREEN_TAG;
                    let dg = &packet[..1 + n];
                    if let Ok(t) = targets.lock() {
                        for c in t.iter() {
                            let _ = c.send_datagram(dg);
                        }
                    }
                }
            }
        });
    };

    // recv_timeout : si l'activation WASAPI gèle, ne pas bloquer la commande Tauri.
    match ready_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => {
            start_framing();
            Ok(stop)
        }
        Ok(Err(e)) => {
            stop.store(true, Ordering::SeqCst);
            Err(anyhow::anyhow!(e))
        }
        Err(_) => {
            stop.store(true, Ordering::SeqCst);
            Err(anyhow::anyhow!(
                "démarrage de la capture du son système impossible (pilote audio bloqué ?)"
            ))
        }
    }
}

/// Hors Windows, la capture « process loopback » n'existe pas : échec propre (l'UI le
/// signale, l'app ne compile pas moins).
#[cfg(not(windows))]
fn start_screen_capture(_targets: Arc<Mutex<Vec<Lien>>>, _pid: Option<u32>) -> anyhow::Result<Arc<AtomicBool>> {
    Err(anyhow::anyhow!(
        "capture du son système non disponible sur cette plateforme"
    ))
}

#[cfg(test)]
mod tests {
    /// Taille de chaque trame de 20 ms en débit constant : débit × 20 ms / 8 bits.
    const OCTETS_TRAME_VOIX: usize = super::DEBIT_VOIX as usize * 20 / 8000; // 80
    const OCTETS_TRAME_ECRAN: usize = super::DEBIT_ECRAN as usize * 20 / 8000; // 160
    use super::*;
    use std::time::Duration;

    /// Signaux de 20 ms aussi différents que possible : silence numérique, sinus faible et fort,
    /// bruit, impulsions. En VBR, chacun donnerait une taille de trame différente.
    fn signaux_varies() -> Vec<Vec<f32>> {
        let sinus = |amp: f32, f: f32| (0..OPUS_FRAME).map(|i| amp * (i as f32 * f * std::f32::consts::TAU / 48_000.0).sin()).collect();
        let mut graine = 0x2545_f491_u32;
        let bruit = (0..OPUS_FRAME)
            .map(|_| {
                graine ^= graine << 13;
                graine ^= graine >> 17;
                graine ^= graine << 5;
                (graine as f32 / u32::MAX as f32) * 2.0 - 1.0
            })
            .collect();
        let impulsions = (0..OPUS_FRAME).map(|i| if i % 97 == 0 { 0.9 } else { 0.0 }).collect();
        vec![vec![0.0; OPUS_FRAME], sinus(0.01, 220.0), sinus(0.8, 1_000.0), bruit, impulsions]
    }

    /// Un datagramme audio : l'étiquette et ces octets d'Opus.
    fn datagramme(enc: &audiopus::coder::Encoder, etiquette: u8, signal: &[f32]) -> Vec<u8> {
        let mut paquet = [0u8; 4000];
        let n = enc.encode_float(signal, &mut paquet[..]).unwrap();
        [&[etiquette][..], &paquet[..n]].concat()
    }

    /// Ce que les deux tâches de réception tirent d'un datagramme : la voix, le son d'écran (en groupe
    /// seulement), la balise ; rien d'une étiquette inconnue, d'un paquet vide ou d'une balise qui n'en est pas une.
    #[test]
    fn c9_lecture_d_un_datagramme_audio() {
        let (voix, ecran) = (new_encoder().unwrap(), new_screen_encoder().unwrap());
        let (mut dv, mut de) = (new_decoder().unwrap(), new_decoder().unwrap());
        let mut pcm = vec![0f32; OPUS_FRAME];
        let mut lu = |dg: &[u8], groupe: bool| match datagramme_audio::lire(dg, &mut dv, groupe.then_some(&mut de), &mut pcm) {
            None => "rien".to_string(),
            Some(Recu::Balise) => "balise".into(),
            Some(Recu::Son { ecran, pcm }) => format!("{} {}", if ecran { "écran" } else { "voix" }, pcm.len()),
        };
        for signal in signaux_varies() {
            let (v, e) = (datagramme(&voix, VOICE_TAG, &signal), datagramme(&ecran, SCREEN_TAG, &signal));
            assert_eq!([lu(&v, true), lu(&v, false), lu(&e, true), lu(&e, false)], ["voix 960", "voix 960", "écran 960", "rien"]);
        }
        assert_eq!([lu(&[CALL_PING], true), lu(&[CALL_PING], false)], ["balise", "balise"]);
        for dg in [&[][..], &[VOICE_TAG], &[SCREEN_TAG], &[CALL_PING, 0], &[0, 1, 2], &[4, 1, 2], &[255]] {
            assert_eq!([lu(dg, true), lu(dg, false)], ["rien", "rien"], "{dg:?}");
        }
    }

    /// Datagrammes d'un pair hostile pendant un appel, lus par le code et les décodeurs de la réception : de
    /// vraies trames de nos deux encodeurs, abîmées, et un paquet pour chacun des 256 en-têtes d'Opus (modes,
    /// durées, stéréo, plusieurs trames), dont nos encodeurs n'écrivent que quelques-uns.
    #[test]
    fn c9_fuzz_datagrammes_audio() {
        let suite = |dgs: &[Vec<u8>]| dgs.iter().flat_map(|d| [&(d.len() as u16).to_be_bytes()[..], d].concat()).collect::<Vec<u8>>();
        let (voix, ecran) = (new_encoder().unwrap(), new_screen_encoder().unwrap());
        let mut graines: Vec<Vec<u8>> =
            signaux_varies().iter().map(|s| suite(&[datagramme(&voix, VOICE_TAG, s), datagramme(&ecran, SCREEN_TAG, s), vec![CALL_PING]])).collect();
        let mut a = crate::fuzz::Alea::new(0x72_65_73_01);
        for entetes in (0..=255u8).collect::<Vec<_>>().chunks(4) {
            let paquets: Vec<Vec<u8>> = entetes.iter().map(|&e| [VOICE_TAG, e].into_iter().chain((0..60).map(|_| a.suivant() as u8)).collect()).collect();
            graines.push(suite(&paquets));
        }
        crate::lecteurs::campagne("audio", 0x72_65_73_01, &graines, 40_000, &[1, 2, 1275, 1276]);
    }

    /// Couche 1 (et 6) : en VBR, la taille de chaque trame de 20 ms suit le contenu (silence,
    /// voyelles, consonnes) et se lit sur le réseau même chiffrée. En CBR, toutes les trames de
    /// la voix, et toutes celles du son d'écran, ont la même taille, quel que soit le signal.
    #[test]
    fn l1_opus_voix_et_son_d_ecran_en_debit_constant() {
        for (nom, enc, attendu) in [
            ("voix", new_encoder().unwrap(), OCTETS_TRAME_VOIX),
            ("écran", new_screen_encoder().unwrap(), OCTETS_TRAME_ECRAN),
        ] {
            let mut tailles = std::collections::BTreeSet::new();
            // Deux passages : l'encodeur a un état, ses premières trames ne doivent pas déroger.
            for _ in 0..2 {
                for signal in signaux_varies() {
                    let mut paquet = [0u8; 4000];
                    tailles.insert(enc.encode_float(&signal, &mut paquet).unwrap());
                }
            }
            assert_eq!(tailles.into_iter().collect::<Vec<_>>(), [attendu], "tailles des trames ({nom})");
        }
    }

    /// Couche 6 : en sourdine, le micro n'envoie pas « rien » mais du silence encodé, de la taille
    /// exacte d'un paquet de voix, et rien du son capté ne part. Hors sourdine, le son passe.
    #[test]
    fn p8_la_sourdine_envoie_du_silence_de_la_taille_de_la_voix() {
        let fort = || signaux_varies().remove(2); // sinus à 0,8 : très au-dessus du seuil « parle »
        for muet in [false, true] {
            let (enc, mut dec) = (new_encoder().unwrap(), new_decoder().unwrap());
            let mut cretes = Vec::new();
            for _ in 0..6 {
                let (mut trame, mut paquet, mut pcm) = (fort(), [0u8; 4000], vec![0f32; OPUS_FRAME]);
                let n = paquet_voix(&enc, &mut trame, muet, &mut paquet).expect("paquet");
                assert_eq!((paquet[0], n), (VOICE_TAG, 1 + OCTETS_TRAME_VOIX), "même datagramme, muet ou non (muet = {muet})");
                let lus = dec.decode_float(Some(&paquet[1..n]), &mut pcm[..], false).unwrap();
                cretes.push(pcm[..lus].iter().fold(0f32, |m, &s| m.max(s.abs())));
            }
            if muet {
                assert!(cretes.iter().all(|&c| c < SPEAK_PEAK), "du son a fui en sourdine : {cretes:?}");
            } else {
                assert!(cretes.iter().skip(1).all(|&c| c > 0.2), "le son ne passe plus hors sourdine : {cretes:?}");
            }
        }
        // La sourdine prise en cours de parole : la trame captée est effacée avant l'encodeur, et
        // dès la trame suivante celui qui écoute n'entend plus rien.
        let (enc, mut dec) = (new_encoder().unwrap(), new_decoder().unwrap());
        let mut cretes = Vec::new();
        for i in 0..8 {
            let (mut trame, mut paquet, mut pcm) = (fort(), [0u8; 4000], vec![0f32; OPUS_FRAME]);
            let n = paquet_voix(&enc, &mut trame, i >= 4, &mut paquet).unwrap();
            assert_eq!(trame.iter().all(|&s| s == 0.0), i >= 4, "trame {i}");
            let lus = dec.decode_float(Some(&paquet[1..n]), &mut pcm[..], false).unwrap();
            cretes.push(pcm[..lus].iter().fold(0f32, |m, &s| m.max(s.abs())));
        }
        assert!(cretes[5..].iter().all(|&c| c < SPEAK_PEAK), "après la mise en sourdine : {cretes:?}");
    }

    const ALPN_TEST: &[u8] = b"ghost-link/test-audio/0";

    async fn ep_local() -> iroh::Endpoint {
        iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .alpns(vec![ALPN_TEST.to_vec()])
            .crypto_provider(crate::net::fournisseur_tls())
            .bind()
            .await
            .unwrap()
    }
    /// Tunnel anonyme réel (les appels ne voient plus que des `Lien`).
    async fn relier(de: &iroh::Endpoint, vers: &iroh::Endpoint) -> (Lien, Lien) {
        crate::tunnel::lien::relier_anonyme(de, vers, ALPN_TEST).await
    }
    /// Simule un appel EN COURS sans ouvrir de périphérique audio (ce que fait start()).
    fn appel_en_cours(call: &GroupCall) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let my_gen = call.gen.fetch_add(1, Ordering::SeqCst) + 1;
        *call.session.lock().unwrap() = Some(CallSession {
            stop: stop.clone(),
            out_rate: 48_000,
            my_gen,
            rt: tokio::runtime::Handle::current(),
        });
        stop
    }

    #[tokio::test]
    async fn appel_de_groupe_rattache_les_arrivants_et_les_reconnexions() {
        // Régression v0.37.3 : les destinataires étaient figés au démarrage de l'appel —
        // un membre arrivé ou reconnecté ensuite n'entendait personne, et inversement.
        let (a, b) = (ep_local().await, ep_local().await);
        let call = GroupCall::default();
        let (c1, _c1_chez_b) = relier(&a, &b).await;
        assert_eq!(call.sync_peers(vec![("B".into(), c1.clone())]), 0, "sans appel : ne rien faire");
        let stop = appel_en_cours(&call);
        assert_eq!(call.sync_peers(vec![("B".into(), c1.clone())]), 1, "arrivant rattaché");
        assert_eq!(call.sync_peers(vec![("B".into(), c1.clone())]), 0, "même connexion : rien à faire");
        let (c2, _c2_chez_b) = relier(&a, &b).await;
        assert_eq!(call.sync_peers(vec![("B".into(), c2.clone())]), 1, "reconnexion : connexion remplacée");
        call.set_gain("B", 1.5);

        // L'ANCIENNE connexion meurt : sa tâche de réception ne doit effacer ni le lien vers
        // la nouvelle, ni le gain que l'utilisateur a réglé pour ce pair.
        c1.close(0u32.into(), b"reconnect");
        tokio::time::sleep(Duration::from_millis(400)).await;
        {
            let l = call.links.lock().unwrap();
            assert_eq!(l.len(), 1);
            assert_eq!(l[0].1.stable_id(), c2.stable_id(), "le lien doit pointer la NOUVELLE connexion");
        }
        assert_eq!(call.peers.lock().unwrap().get("B").map(|e| e.0), Some(1.5), "gain conservé");

        // La connexion COURANTE meurt (le pair est parti) : là, on nettoie.
        c2.close(0u32.into(), b"bye");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(call.links.lock().unwrap().is_empty(), "plus de diffusion vers un pair parti");
        assert!(call.peers.lock().unwrap().get("B").is_none(), "tampon du pair parti libéré");

        stop.store(true, Ordering::SeqCst);
        a.close().await;
        b.close().await;
    }

    /// Échantillons en attente dans le mixeur pour `code` (`None` : pas d'entrée).
    fn tampon(call: &GroupCall, code: &str) -> Option<usize> {
        call.peers.lock().unwrap().get(code).map(|e| e.1.len())
    }

    /// Le pair au bout de `lien` parle (une trame de voix) jusqu'à ce que le tampon de `code`
    /// grossisse, 2 s au plus. Vrai : sa voix est arrivée au mixeur.
    async fn parler_jusqu_a_etre_entendu(call: &GroupCall, lien: &Lien, code: &str) -> bool {
        let enc = new_encoder().unwrap();
        let avant = tampon(call, code).unwrap_or(0);
        for _ in 0..40 {
            let (mut trame, mut paquet) = (vec![0.3f32; OPUS_FRAME], [0u8; 4000]);
            let n = paquet_voix(&enc, &mut trame, false, &mut paquet).unwrap();
            let _ = lien.send_datagram(&paquet[..n]);
            tokio::time::sleep(Duration::from_millis(50)).await;
            if tampon(call, code).unwrap_or(0) > avant {
                return true;
            }
        }
        false
    }

    /// Audit 2026-11 : exclure un membre pendant l'appel ne le retirait de rien. Il entendait encore
    /// les honnêtes (voix, son d'écran) et ils l'entendaient. Main.rs (`group_call_exclude`) fait ce
    /// que fait ce test : la liste, puis `retirer` sur l'appel et le son d'écran. Vraies connexions.
    #[tokio::test]
    async fn po_c_un_exclu_quitte_l_appel_en_cours_et_peut_y_revenir() {
        let (nous, b, c) = (ep_local().await, ep_local().await, ep_local().await);
        let (call, sa, exclus) = (GroupCall::default(), ScreenAudio::default(), crate::net::Exclus::default());
        let stop = appel_en_cours(&call);
        *sa.flag.lock().unwrap() = Some(Arc::new(AtomicBool::new(false))); // capture simulée en cours
        let ((vers_b, chez_b), (vers_c, chez_c)) = (relier(&nous, &b).await, relier(&nous, &c).await);
        let membres = || vec![("B".to_string(), vers_b.clone()), ("C".to_string(), vers_c.clone())];
        // Ce que fait group_call_sync.
        let synchroniser = || {
            let conns = exclus.filtrer(membres());
            sa.sync_targets(conns.iter().map(|(_, c)| c.clone()).collect());
            call.sync_peers(conns)
        };
        let destinataires = || call.links.lock().unwrap().iter().map(|l| l.0.clone()).collect::<Vec<_>>();
        let ecoutent_l_ecran = || sa.targets.lock().unwrap().iter().map(|c| c.remote_id()).collect::<Vec<_>>();
        assert_eq!(synchroniser(), 2);
        assert!(parler_jusqu_a_etre_entendu(&call, &chez_b, "B").await && parler_jusqu_a_etre_entendu(&call, &chez_c, "C").await);

        // B est exclu.
        exclus.regler(b.id(), true);
        call.retirer(b.id());
        sa.retirer(b.id());
        assert_eq!(destinataires(), ["C"], "la voix part encore vers l'exclu");
        assert_eq!(ecoutent_l_ecran(), [c.id()], "le son d'écran part encore vers l'exclu");
        assert!(!parler_jusqu_a_etre_entendu(&call, &chez_b, "B").await, "la voix de l'exclu arrive encore au mixeur");
        assert_eq!(tampon(&call, "B"), None, "son tampon doit être libéré");
        assert!(parler_jusqu_a_etre_entendu(&call, &chez_c, "C").await, "les autres ne sont pas touchés");
        // Leçon n° 11 : la synchronisation suivante (`ghost-mesh-up`) ne le rattache pas.
        assert_eq!(synchroniser(), 0);
        assert_eq!(destinataires(), ["C"]);
        assert_eq!(ecoutent_l_ecran(), [c.id()]);
        assert!(vers_b.close_reason().is_none(), "la connexion du maillage reste ouverte");

        // Réinvité : rattaché par la synchronisation suivante, de nouveau entendu.
        exclus.regler(b.id(), false);
        assert_eq!(synchroniser(), 1);
        assert_eq!(destinataires(), ["C", "B"]);
        assert_eq!(ecoutent_l_ecran(), [b.id(), c.id()]);
        assert!(parler_jusqu_a_etre_entendu(&call, &chez_b, "B").await, "réadmis, il doit être entendu");

        stop.store(true, Ordering::SeqCst);
        for ep in [nous, b, c] {
            ep.close().await;
        }
    }

    #[test]
    fn son_d_ecran_sans_capture_ne_demarre_rien() {
        // sync_targets ne doit JAMAIS faire partir du son système : sans capture en cours,
        // les destinataires restent vides.
        let sa = ScreenAudio::default();
        sa.sync_targets(Vec::new());
        assert!(sa.flag.lock().unwrap().is_none());
        assert!(sa.targets.lock().unwrap().is_empty());
    }
}
