// Frontière typée avec le backend Rust (Tauri, mode withGlobalTauri).
// Tout passe par `invoke` (commandes) et `listen` (événements) ci-dessous :
// les noms de commandes/événements ET la forme de leurs données sont vérifiés
// à la compilation. Une faute de frappe = erreur de build.

/** Canal binaire Tauri (Rust → WebView), créé côté JS et passé en argument d'invoke.
 *  Utilisé par la vidéo native : un message = une image encodée (voir groups.ts). */
export interface BinChannel {
  onmessage: ((data: unknown) => void) | null;
}

declare global {
  interface Window {
    __TAURI__: {
      core: {
        invoke(cmd: string, args?: Record<string, unknown>): Promise<unknown>;
        Channel: new () => BinChannel;
      };
      event: {
        listen(
          event: string,
          handler: (e: { payload: unknown }) => void,
        ): Promise<() => void>;
      };
    };
  }
}

// --- Commandes exposées par Rust : { args attendus ; type de retour } ---
export interface Commands {
  perm_code: { args: void; ret: string };
  eph_code: { args: void; ret: string };
  rotate_eph_code: { args: void; ret: string };
  session_is_ephemeral: { args: void; ret: boolean };
  fingerprint: { args: { code: string }; ret: string };

  connect: { args: { addr: string }; ret: void };
  disconnect: { args: void; ret: void };
  probe: { args: { id: string }; ret: boolean };

  send_file: { args: { path: string }; ret: string };
  cancel_send: { args: void; ret: void };
  cancel_recv: { args: void; ret: void };
  respond_file: { args: { id: number; accept: boolean }; ret: void };

  send_chat: { args: { text: string; name: string }; ret: void };
  send_freq: { args: { name: string }; ret: void };
  send_faccept: { args: { name: string }; ret: void };

  set_friends: { args: { codes: string[] }; ret: void };
  set_download_dir: { args: { path: string }; ret: void };
  get_download_dir: { args: void; ret: string };
  set_only_friends: { args: { on: boolean }; ret: void };
  get_only_friends: { args: void; ret: boolean };
  startup_notices: { args: void; ret: string[] };
  respond_incoming: { args: { id: number; accept: boolean }; ret: void };

  check_update: { args: void; ret: string | null };
  install_update: { args: void; ret: void };
  app_version: { args: void; ret: string };

  voice_test_start: { args: void; ret: void };
  voice_test_stop: { args: void; ret: void };
  call_start: { args: { signal: boolean }; ret: void };
  call_stop: { args: { signal: boolean }; ret: void };
  call_set_mute: { args: { on: boolean }; ret: void };
  list_audio_devices: { args: void; ret: [string[], string[]] };
  set_audio_input: { args: { name: string | null }; ret: void };
  set_audio_output: { args: { name: string | null }; ret: void };

  open_group: { args: { members: string[] }; ret: void };
  send_ginvite: { args: { member: string; gid: string; name: string; members: string }; ret: void };
  send_gmembers: { args: { members: string[]; gid: string; name: string; roster: string }; ret: void };
  send_kick: { args: { members: string[]; gid: string; target: string; voter: string }; ret: void };
  send_gchat: { args: { members: string[]; gid: string; name: string; text: string }; ret: void };
  send_img: { args: { author: string; name: string; mime: string; data: number[] }; ret: void };
  send_gimg: { args: { members: string[]; gid: string; author: string; name: string; mime: string; data: number[] }; ret: void };
  // Octets BRUTS (ArrayBuffer) et non un tableau JSON de nombres. `max` = plafond demandé :
  // au-delà, l'erreur commence par « TROP_GRANDE: » (seul cas où le repli fichier est proposé).
  // Type volontairement LARGE : toujours passer par versOctets (dom.ts).
  read_image_bytes: { args: { path: string; max?: number }; ret: ArrayBuffer | number[] };
  group_call_start: { args: { members: string[]; gid: string; announce: boolean }; ret: void };
  group_call_stop: { args: void; ret: void };
  group_call_mute: { args: { on: boolean }; ret: void };
  // Rattache à l'appel en cours les membres arrivés/reconnectés ; renvoie leur nombre.
  group_call_sync: { args: { members: string[] }; ret: number };
  group_call_volume: { args: { peer: string; vol: number }; ret: void };
  voice_presence: { args: { members: string[]; gid: string; inCall: boolean }; ret: void };
  screen_audio_start: { args: { members: string[]; pid: number | null }; ret: void };
  screen_audio_stop: { args: void; ret: void };
  screen_audio_gain: { args: { peer: string; vol: number }; ret: void };
  send_signal: { args: { peer: string; data: string }; ret: void };
  // Nombre de membres à qui le fichier est PROPOSÉ ; le résultat de chacun arrive ensuite
  // par ghost-gsend-result.
  send_gfile: { args: { members: string[]; path: string }; ret: number };
  respond_gfile: { args: { id: number; accept: boolean }; ret: void };
  set_streams: { args: { n: number }; ret: void };

  // Partage d'écran NATIF (sans WebRTC/STUN) — video.rs.
  video_share_start: {
    args: {
      members: string[];
      monitor: string | null;
      window: string | null;
      maxFps: number;
      maxW: number; // 0 = natif (le backend ne sur-échantillonne jamais)
      maxH: number;
    };
    ret: { w: number; h: number; fps: number; monitor: string; monitorFound: boolean };
  };
  video_share_stop: { args: void; ret: void };
  video_receive_attach: { args: { channel: BinChannel }; ret: void };
  video_list_monitors: {
    args: void;
    ret: { id: string; name: string; w: number; h: number; primary: boolean }[];
  };
  video_list_windows: { args: void; ret: { id: string; name: string; pid: number }[] };
}

// --- Événements émis par Rust : forme du payload reçu ---
export interface Events {
  "ghost-connected": string;
  // Porte le code du pair dont la session se termine (net.rs l'a toujours émis ; le type
  // disait `null`). Émis AUSSI quand une nouvelle connexion remplace la session en cours.
  "ghost-disconnected": string | null;
  "ghost-refused": string;
  // Micro/haut-parleur perdu en plein appel (débranché) : `scope` dit QUEL appel est mort.
  "ghost-audio-error": { scope: "call" | "group"; reason: string };

  // Empreinte SHA-256 en cours chez l'ENVOYEUR : le pair n'est pas encore prévenu (l'empreinte
  // est dans l'entête de l'offre). `done`/`size` en octets.
  "ghost-send-hashing": { name: string; done: number; size: number };
  // L'offre vient d'être envoyée : le pair la voit maintenant et doit répondre.
  "ghost-send-await": { name?: string; size?: number } | null;
  // Tous les octets sont partis ; le pair relit le fichier pour vérifier l'empreinte.
  "ghost-send-verifying": { name: string };
  "ghost-recv-verifying": { name: string; done: number; size: number };
  "ghost-meta": { name: string; status: "cleaned" | "skipped" | "failed"; info?: string };
  "ghost-send-progress": { sent: number; size: number };
  "ghost-recv-start": { name: string; size: number };
  "ghost-recv-progress": { received: number; size: number };
  "ghost-recv-done": { name: string; size: number; path: string };
  "ghost-recv-cancel": { name: string };
  // `dir` = dossier où le fichier atterrira : le consentement doit dire OÙ.
  "ghost-recv-offer": { id: number; name: string; size: number; dir?: string };
  // `id` = l'offre refusée ou expirée (retirée de la file d'attente des offres).
  "ghost-recv-rejected": { id?: number; name: string };
  // Fichier ACCEPTÉ mais impossible à créer (dossier absent, droits, disque plein).
  "ghost-recv-failed": { name?: string; error?: string; from?: string };
  "ghost-recv-corrupt": { name: string };
  // `dir` = dossier de réception dont l'espace libre est insuffisant.
  "ghost-recv-nospace": { name?: string; size?: number; free?: number; from?: string; dir?: string };

  "ghost-chat": { text: string; name: string };
  "ghost-chat-img": { author?: string; name?: string; mime: string; dataB64: string };
  // Image entrante REFUSÉE par une limite de ghost link (événement local : rien ne part sur le fil).
  // `from` = remote_id authentifié de l'expéditeur ; `reason` = texte court déjà rédigé.
  "ghost-img-refused": { from: string; reason: string };
  // `from` = remote_id AUTHENTIFIÉ de la connexion ; `code` = code permanent AUTO-DÉCLARÉ
  // par l'émetteur. Les deux diffèrent légitimement quand un pas-encore-ami compose depuis
  // son identité éphémère — `code` n'est donc jamais une preuve, seulement une déclaration.
  "ghost-freq": { name?: string; code?: string; from?: string };
  "ghost-faccept": { name?: string; code?: string; from?: string };

  "update-progress": { chunk: number; total: number };

  "ghost-incoming": { id: number; peer: string };
  // `id` = la demande qui a expiré ou été refusée (net.rs l'émet depuis toujours).
  "ghost-incoming-cancel": { id?: number } | null;

  "ghost-call-start": null;
  "ghost-call-stop": null;

  "ghost-mesh-up": string;
  "ghost-mesh-down": string;
  // `from` = remote_id AUTHENTIFIÉ, émis par net.rs depuis toujours sur ghost-gchat —
  // seule l'omission de ce type empêchait l'UI de le lire. Rien ne change sur le fil.
  "ghost-gchat": { group: string; author?: string; text?: string; from?: string };
  "ghost-gchat-img": { group: string; author?: string; name?: string; mime: string; dataB64: string; from?: string };
  "ghost-ginvite": { id: string; name?: string; members?: string };
  "ghost-gmembers": { group: string; name?: string; members?: string; from?: string };
  "ghost-kick": { group: string; target: string; voter: string; from?: string };
  // `from` = remote_id authentifié (net.rs l'émet depuis toujours).
  "ghost-gcall": { group: string; from?: string };
  "ghost-voice-presence": { group: string; code: string; inCall: boolean };
  "ghost-signal": { from?: string; data: string };
  "ghost-grecv-start": { name?: string; from?: string };
  // net.rs émet `path` et `from` depuis toujours : seul ce type les omettait, et un
  // commentaire de groups.ts en avait conclu à tort que l'aperçu était impossible.
  "ghost-grecv-done": { name?: string; from?: string; path?: string };
  "ghost-grecv-offer": { id: number; name?: string; size?: number; from?: string; dir?: string };
  "ghost-grecv-rejected": { id?: number; name?: string };
  // Résultat, pour UN membre, d'un fichier de groupe que j'envoie.
  "ghost-gsend-result": { name: string; peer: string; ok: boolean; error?: string | null };
  "ghost-grecv-corrupt": { name?: string; from?: string };
  "ghost-video-ended": { reason?: string };
  "ghost-video-rx-end": string;
  "ghost-video-peer-dead": string;
  "ghost-voice-activity": Record<string, { inCall: boolean; speaking: boolean }>;
  "ghost-video-stats": {
    fps: number;
    kbps: number;
    peers: number;
    peersOk: number;
    level: number;
    pct: number;
    dyn: boolean;
    w: number;
    h: number;
  };

  // Focus de la fenêtre : déjà autorisé par les capabilities actuelles (core:event:default
  // accorde allow-listen, cf. les 4 événements de glisser-déposer ci-dessous).
  "tauri://focus": unknown;
  "tauri://blur": unknown;

  "tauri://drag-enter": unknown;
  "tauri://drag-over": unknown;
  "tauri://drag-leave": unknown;
  "tauri://drag-drop": { paths?: string[] };
}

type HasArgs<K extends keyof Commands> = Commands[K]["args"] extends void ? false : true;

/** Appelle une commande Rust. Le nom et la forme des arguments sont typés. */
export function invoke<K extends keyof Commands>(
  ...[cmd, args]: HasArgs<K> extends true
    ? [cmd: K, args: Commands[K]["args"]]
    : [cmd: K, args?: undefined]
): Promise<Commands[K]["ret"]> {
  return window.__TAURI__.core.invoke(
    cmd as string,
    args as Record<string, unknown> | undefined,
  ) as Promise<Commands[K]["ret"]>;
}

/** Écoute un événement Rust. Le payload est typé selon l'événement. */
export function listen<K extends keyof Events>(
  event: K,
  handler: (e: { payload: Events[K] }) => void,
): void {
  void window.__TAURI__.event.listen(
    event,
    handler as (e: { payload: unknown }) => void,
  );
}
