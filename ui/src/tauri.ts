// Frontière typée avec le backend Rust (Tauri, mode withGlobalTauri).
// Tout passe par `invoke` (commandes) et `listen` (événements) ci-dessous :
// les noms de commandes/événements ET la forme de leurs données sont vérifiés
// à la compilation. Une faute de frappe = erreur de build.

import type { Constat } from "./machine-logique.js";
import type { EvenementMeta } from "./avis-meta.js";
import type { RaisonArret } from "./consentement-logique.js";
import type { Pertes } from "./diffusion-logique.js";
import type { QuoiMasque, StatutMasque } from "./masque-logique.js";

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

/** Réglages de sécurité persistés côté Rust (`reglages.rs`). */
export interface ReglagesSecurite {
  anti_capture: boolean;
  /** Couche 6 : trafic de couverture du chat. */
  couverture: boolean;
  /** Couche 6 : sondes de présence automatiques (coupées par défaut). */
  sondes_presence: boolean;
  /** Couche 6 : mode « sans relais », appliqué au prochain démarrage. */
  sans_relais: boolean;
  /** Couche 0 : vérifier ce PC à chaque démarrage ; `null` tant que la proposition du premier
   *  lancement n'a pas eu de réponse. */
  verification_machine: boolean | null;
}

/** Couche 5 : état du masque avec un ami. `raison` : pour « inutilisable » et « inaccessible ». */
export interface EtatMasque {
  statut: StatutMasque; raison: string | null; exiger: boolean; resteEnvoi: number; messages: number; annonces: number;
  qualite: 0 | 1 | 2 | 3 | 4; role: "createur" | "destinataire" | null; tpm: boolean | null;
}
export interface SupportUsb { racine: string; nom: string; libre: number; serie: number }

// --- Commandes exposées par Rust : { args attendus ; type de retour } ---
/** Issue d'une ouverture ou d'une création de coffre (couche 7). */
export interface ApresCoffre {
  tpmAjoute: boolean;
  avis: string | null;
}

export interface Commands {
  perm_code: { args: void; ret: string };
  eph_code: { args: void; ret: string };
  rotate_eph_code: { args: void; ret: string };
  session_is_ephemeral: { args: void; ret: boolean };
  fingerprint: { args: { code: string }; ret: string };

  connect: { args: { addr: string }; ret: string };
  disconnect: { args: void; ret: void };
  probe: { args: { id: string }; ret: boolean };

  send_file: { args: { path: string }; ret: string };
  /** Sélecteur de fichier natif : chemin choisi, ou null si annulé. Seul un fichier choisi ou glissé
   *  peut partir (send_file, send_gfile). */
  choisir_fichier: { args: void; ret: string | null };
  /** Chemins affichés dans #filePath / #groupFilePath : Rust ne les oublie pas tant qu'ils y sont. */
  fichiers_affiches: { args: { paths: string[] }; ret: void };
  cancel_send: { args: void; ret: void };
  cancel_recv: { args: void; ret: void };
  respond_file: { args: { id: number; accept: boolean }; ret: void };

  // `protection` : "masque" si le texte est parti sous le masque jetable (couche 5), sinon "tunnel".
  send_chat: { args: { text: string; name: string }; ret: { protection: "masque" | "tunnel"; numero: number | null } };
  send_freq: { args: { name: string }; ret: void };
  send_faccept: { args: { name: string }; ret: void };

  set_friends: { args: { codes: string[] }; ret: void };
  /** Boîte native de choix du dossier de réception : dossier enregistré, ou null si annulé. La vue
   *  n'envoie jamais de chemin de dossier (dossier-reception-logique.ts). */
  choisir_dossier_reception: { args: void; ret: string | null };
  /** Retour au dossier par défaut (Téléchargements) ; rend le dossier courant. */
  reinitialiser_dossier_reception: { args: void; ret: string };
  get_download_dir: { args: void; ret: string };
  set_only_friends: { args: { on: boolean }; ret: void };
  get_only_friends: { args: void; ret: boolean };
  startup_notices: { args: void; ret: string[] };
  reglages_securite: { args: void; ret: ReglagesSecurite };
  regler_anti_capture: { args: { actif: boolean }; ret: void };
  regler_couverture: { args: { actif: boolean }; ret: void };
  regler_sondes_presence: { args: { actif: boolean }; ret: void };
  couvrir_groupe: { args: { members: string[] }; ret: void };
  regler_sans_relais: { args: { actif: boolean }; ret: void };
  sans_relais_actif: { args: void; ret: boolean };
  // Couche 0 : vérification de ce PC en lecture seule (machine.rs).
  verifier_machine: { args: void; ret: Constat[] };
  regler_verification_machine: { args: { actif: boolean }; ret: void };
  // Faux : la demande n'attendait plus (délai écoulé, composeur parti), la réponse n'a servi à rien.
  respond_incoming: { args: { id: number; accept: boolean }; ret: boolean };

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
  // Texte et image au groupe : rendent les codes des membres reliés qui ne l'ont pas reçu.
  // Rendent la main quand chaque membre relié l'a, ou que sa liaison est tombée : trois minutes au plus.
  send_gchat: { args: { members: string[]; gid: string; name: string; text: string }; ret: Pertes };
  send_img: { args: { author: string; name: string; mime: string; data: number[] }; ret: void };
  send_gimg: { args: { members: string[]; gid: string; author: string; name: string; mime: string; data: number[] }; ret: Pertes };
  // Octets BRUTS (ArrayBuffer) et non un tableau JSON de nombres. `max` = plafond demandé :
  // au-delà, l'erreur commence par « TROP_GRANDE: » (seul cas où le repli fichier est proposé).
  // Type volontairement LARGE : toujours passer par versOctets (dom.ts).
  // Couche 9 : les octets rendus sont RÉ-ENCODÉS (reencodage.rs), donc PNG, JPEG ou GIF quel que
  // soit le fichier : prendre le type avec mimeDepuisOctets. Refus : « FORMAT_INCONNU: »,
  // « DEMESUREE: », « ILLISIBLE: ».
  read_image_bytes: { args: { path: string; max?: number }; ret: ArrayBuffer | number[] };
  // Couche 9 : ré-encode une image collée ou choisie. Corps BINAIRE brut (pas de JSON), mêmes
  // préfixes d'erreur, plus « TROP_GRANDE: » au-delà de 8 Mio.
  reencoder_image: { args: Uint8Array; ret: ArrayBuffer | number[] };
  // Rend un avis si l'appel est lancé mais que son annonce n'est arrivée chez aucun membre.
  group_call_start: { args: { members: string[]; gid: string; announce: boolean }; ret: string | null };
  group_call_stop: { args: void; ret: void };
  group_call_mute: { args: { on: boolean }; ret: void };
  // Rattache à l'appel en cours les membres arrivés/reconnectés ; renvoie leur nombre.
  group_call_sync: { args: { members: string[] }; ret: number };
  // Retire `peer` de l'appel en cours (excluded: true) ou l'y réadmet (false, puis group_call_sync).
  // Rejette si `peer` n'est pas un code.
  group_call_exclude: { args: { peer: string; excluded: boolean }; ret: void };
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

  // Couches 2 et 8 (docs/securite/tunnel-v1.md) : coffre, empreintes, appairage en personne.
  // `coffre_etat` : "absent" | "verrouille" | "illisible:<raison>" | "plus-recent" | "ouvert".
  coffre_etat: { args: void; ret: string };
  // La phrase arrive normalisée en NFC (coffre-logique.ts).
  // Couche 7 : `tpmAjoute` = la puce TPM protège désormais le coffre (il ne s'ouvre plus que sur
  // ce PC) ; `avis` = coffre ouvert, mais le contrôle d'accès n'a pas pu y entrer ou en sortir.
  coffre_creer: { args: { phrase: string }; ret: ApresCoffre };
  coffre_ouvrir: { args: { phrase: string }; ret: ApresCoffre };
  // "tpm" | "sans-tpm:<raison>" ; null si le coffre n'est pas ouvert.
  coffre_protection: { args: void; ret: string | null };
  // Carnet de l'UI (JSON objet de chaînes) gardé dans le coffre ; erreur s'il n'est pas ouvert.
  carnet_lire: { args: void; ret: string };
  carnet_ecrire: { args: { carnet: string }; ret: void };
  // Purge des fichiers du stockage local de la WebView (webview.rs). `enAttente` : demandée, aura
  // lieu au prochain lancement. `preferences` : elle vient d'avoir lieu, voici ce qu'il faut rendre.
  webview_purge: { args: void; ret: { enAttente: boolean; preferences: string | null } };
  webview_purger_au_lancement: { args: { preferences: string }; ret: void };
  webview_preferences_reprises: { args: void; ret: void };
  // Fermeture de la fenêtre en deux temps (fermeture.ts).
  fermeture_retenir: { args: void; ret: void };
  fermeture_confirmer: { args: void; ret: void };
  // Sauvegarde de secours : 3 parts, 2 suffisent. La fenêtre est exclue des captures jusqu'à
  // `secours_fermer`. La restauration redémarre l'app sur l'identité restaurée.
  // Elle ne peut pas l'être : erreur `CAPTURE_VISIBLE:` (captures-logique.ts), sauf `captureAcceptee`.
  secours_creer: { args: { phrase: string; captureAcceptee: boolean }; ret: string[] };
  secours_fermer: { args: void; ret: void };
  secours_restaurer: { args: { partA: string; partB: string; phrase: string; sansCarnet?: boolean }; ret: void };
  // Renvoie le chemin de la copie conservée.
  coffre_mettre_de_cote: { args: void; ret: string };
  mon_empreinte: { args: void; ret: string | null };
  // `statut` : "inconnu" | "epingle" | "appaire" | "cle-changee" | "verrouille".
  amis_securite: { args: { codes: string[] }; ret: { code: string; statut: string; empreinte: string | null }[] };
  appairage_afficher: { args: { code: string }; ret: string };
  // Renvoie l'empreinte de l'ami, désormais épinglée des deux côtés.
  appairage_saisir: { args: { code: string; saisie: string }; ret: string };
  accepter_nouvelle_cle: { args: { code: string; empreinte: string }; ret: void };
  ignorer_nouvelle_cle: { args: { code: string }; ret: void };
  get_appaires_seulement: { args: void; ret: boolean };
  // Renvoie les codes des pairs non appairés dont les liens ouverts viennent d'être fermés.
  set_appaires_seulement: { args: { on: boolean }; ret: string[] };
  // Couche 5 : masque jetable du chat à deux. `masque_deposer_dev` (scénarios de bout en bout) n'est
  // volontairement pas déclarée : l'interface ne l'appelle jamais.
  masque_etat: { args: { code: string }; ret: EtatMasque };
  masque_etats: { args: { codes: string[] }; ret: { code: string; statut: StatutMasque; exiger: boolean }[] };
  masque_tirage: { args: void; ret: { rdseed: boolean; raison: string | null } };
  masque_supports: { args: void; ret: SupportUsb[] };
  masque_creer: { args: { code: string; taille: number; support: string; serie: number; systemeSeul: boolean; captureAcceptee: boolean };
                  ret: { codeTransfert: string; fichier: string; qualite: 1 | 2 | 3 | 4 } };
  masque_code_ferme: { args: void; ret: void };
  masque_importer: { args: { code: string; chemin: string; codeTransfert: string; effacerSource: boolean };
                     ret: { statut: StatutMasque; effacement: string; avis: string | null } };
  masque_exiger: { args: { code: string; actif: boolean }; ret: void };
  masque_supprimer: { args: { code: string }; ret: string[] };
}

// --- Événements émis par Rust : forme du payload reçu ---
export interface Events {
  "ghost-connected": string;
  // Couche 1 : l'échange de clés qui protège une connexion (session 1-à-1 ou maillage de groupe),
  // émis juste avant ghost-connected / ghost-mesh-up. `pq` = résiste à un ordinateur quantique.
  "ghost-tls": { peer: string; groupe: string; pq: boolean; portee: "session" | "groupe" };
  // Porte le code du pair dont la session se termine (net.rs l'a toujours émis ; le type
  // disait `null`). Émis AUSSI quand une nouvelle connexion remplace la session en cours.
  "ghost-disconnected": string | null;
  "ghost-refused": string;
  // Micro/haut-parleur perdu en plein appel (débranché) : `scope` dit QUEL appel est mort.
  "ghost-audio-error": { scope: "call" | "group"; reason: string };

  // Tous les octets sont partis, l'ENVOYEUR calcule encore l'empreinte SHA-256 que le pair attend. `done`/`size` en octets.
  "ghost-send-hashing": { name: string; done: number; size: number };
  // L'offre vient d'être envoyée : le pair la voit maintenant et doit répondre.
  "ghost-send-await": { name?: string; size?: number } | null;
  // Tous les octets sont partis ; le pair relit le fichier pour vérifier l'empreinte.
  "ghost-send-verifying": { name: string };
  "ghost-recv-verifying": { name: string; done: number; size: number };
  // `reserve` avec « cleaned » : ce qui garde ses métadonnées (compte exact, 5 noms au plus, parties
  // chiffrées). `info` : motif d'un « skipped » ou d'un « failed ». `groupe` : envoi à un groupe.
  "ghost-meta": EvenementMeta;
  "ghost-send-progress": { sent: number; size: number };
  "ghost-recv-start": { name: string; size: number };
  "ghost-recv-progress": { received: number; size: number };
  // `motw` : marque « venu d'Internet » posée sur le fichier (couche 9) ; false = disque sans
  // flux alternatifs (FAT/exFAT, réseau), à signaler. `provisoire` : un autre programme l'a empêché de prendre son nom,
  // `path` finit par « .incomplet » bien que le fichier soit entier.
  "ghost-recv-done": { name: string; size: number; path: string; motw?: boolean; provisoire?: boolean };
  // Réception arrêtée sans fichier : annulée ici ou par l'expéditeur, abandonnée (5 minutes sans un octet, ou 10
  // secondes sans un octet une fois la liaison coupée), ou impossible à enregistrer sur ce PC.
  "ghost-recv-cancel": { name: string; raison: "annulee" | Exclude<RaisonArret, "corrompu"> };
  // `dir` = dossier où le fichier atterrira : le consentement doit dire OÙ.
  "ghost-recv-offer": { id: number; name: string; size: number; dir?: string };
  // L'offre `id` n'attend plus : `refusee` par l'utilisateur, sinon délai écoulé, envoi annulé ou liaison coupée.
  "ghost-recv-rejected": { id: number; name: string; from: string; refusee: boolean };
  // Fichier ACCEPTÉ mais impossible à créer (dossier absent, droits, disque plein).
  "ghost-recv-failed": { name?: string; error?: string; from?: string };
  "ghost-recv-corrupt": { name: string };
  // `dir` = dossier de réception dont l'espace libre est insuffisant.
  "ghost-recv-nospace": { name?: string; size?: number; free?: number; from?: string; dir?: string };

  // `masque` (couche 5) : "tunnel-seul" si un masque complet existe avec cet ami mais n'est pas exigé.
  "ghost-chat": { text: string; name: string; masque: "sans" | "tunnel-seul" };
  // Couche 5 : texte reçu sous le masque jetable. `envoyeLe` : horloge de l'ami, en ms Unix (toute valeur possible).
  "ghost-chat-masque": { peer: string; text: string; num: number; envoyeLe: number; manquants: number; marqueEcrite: boolean };
  // Couche 5 : avis du masque. `texte` est rédigé par Rust et porte `{nom}` à la place du nom de l'ami.
  "ghost-masque": { peer: string; quoi: QuoiMasque; texte: string; rang?: number; reste?: number; messages?: number;
                    annonces?: number; n?: number; numero?: number; raison?: number };
  "ghost-chat-img": { author?: string; name?: string; mime: string; dataB64: string };
  // Image entrante REFUSÉE par une limite de ghost link (événement local : rien ne part sur le fil).
  // `from` = remote_id authentifié de l'expéditeur ; `reason` = texte court déjà rédigé.
  "ghost-img-refused": { from: string; reason: string };
  // Un fichier proposé par ce pair a été refusé d'office (trop de propositions en attente). Local, lui aussi.
  "ghost-offer-refused": { from: string; reason: string };
  // `from` = remote_id AUTHENTIFIÉ de la connexion ; `code` = code permanent AUTO-DÉCLARÉ
  // par l'émetteur. Les deux diffèrent légitimement quand un pas-encore-ami compose depuis
  // son identité éphémère — `code` n'est donc jamais une preuve, seulement une déclaration.
  "ghost-freq": { name?: string; code?: string; from?: string };
  "ghost-faccept": { name?: string; code?: string; from?: string };

  "update-progress": { chunk: number; total: number };
  // La fenêtre attend que l'UI ait écrit ses derniers changements pour se fermer (fermeture.ts).
  "ghost-fermeture": null;
  // Couche 7 : des clés n'ont pas pu être verrouillées en mémoire. Texte déjà rédigé, une fois par page.
  "ghost-avis-memoire": string;

  // `mode` : la poignée de main du tunnel qui a précédé la demande (couche 2).
  "ghost-incoming": { id: number; peer: string; mode?: "identifie" | "anonyme" | "appairage" };
  // Une demande de connexion a disparu SANS réponse (délai de 45 s, changement de code, ou pair
  // reparti) : `id` est celui de « ghost-incoming », `peer` le code du pair. Rien n'est émis après un
  // Accepter/Refuser arrivé à temps.
  "ghost-incoming-cancel": { id?: number; peer?: string } | null;

  // Couches 2 et 8. Refus d'une poignée de main du tunnel (au plus un par pair toutes les 10 s),
  // `texte` déjà rédigé ; motif « coffre » = session établie mais coffre non enregistré.
  "ghost-tunnel-refus": { peer: string; motif: string; texte: string };
  "ghost-appairage": { peer: string; empreinte: string | null; remplacee: boolean };
  // Connexion bloquée : l'ami présente une autre identité que celle épinglée.
  "ghost-cle-changee": { peer: string; ancienne: string | null; nouvelle: string };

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
  "ghost-grecv-done": { name?: string; from?: string; path?: string; motw?: boolean; provisoire?: boolean };
  "ghost-grecv-offer": { id: number; name?: string; size?: number; from?: string; dir?: string };
  // Comme `ghost-recv-rejected`.
  "ghost-grecv-rejected": { id: number; name: string; from: string; refusee: boolean };
  // Résultat, pour UN membre, d'un fichier de groupe que j'envoie.
  "ghost-gsend-result": { name: string; peer: string; ok: boolean; error?: string | null };
  "ghost-grecv-corrupt": { name: string; from: string; raison: RaisonArret };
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

  // Focus de la fenêtre : autorisé par core:event:allow-listen (capabilities/default.json), comme
  // les 4 événements de glisser-déposer ci-dessous.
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

/** Écoute un événement Rust. Le payload est typé selon l'événement. La promesse est tenue une fois
 *  l'écouteur enregistré : ce que Rust émet avant se perd. */
export function listen<K extends keyof Events>(
  event: K,
  handler: (e: { payload: Events[K] }) => void,
): Promise<unknown> {
  return window.__TAURI__.event.listen(
    event,
    handler as (e: { payload: unknown }) => void,
  );
}
