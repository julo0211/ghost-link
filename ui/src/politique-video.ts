// Politique vidéo de la couche 1 : quel chemin la vidéo de groupe peut prendre.
//
// WebRTC (caméra, et partage d'écran quand le natif est désactivé) est COUPÉ par défaut. Son
// chiffrement est le DTLS de Chromium : pas post-quantique, et hors de notre contrôle. Il ouvre
// aussi une connexion directe qui expose l'adresse IP aux membres, et au serveur STUN s'il y en a
// un. Le partage d'écran natif (video.rs) passe par le canal iroh habituel : c'est le défaut.
// Aucun serveur STUN par défaut (avant la couche 1 : celui de Google).
//
// Sans DOM ni Tauri : testable seul (`npm test`, tests-ui/politique-video.test.mjs).

import { PERSONNE_RELIEE } from "./diffusion-logique.js";

/** Ce que la politique lit dans le stockage : `localStorage` en production. */
export interface Lecteur {
  getItem(cle: string): string | null;
}

/** WebRTC n'est permis qu'après un choix explicite dans les Réglages (`ghostlink_webrtc` = "1"). */
export function webrtcActif(ls: Lecteur): boolean {
  return ls.getItem("ghostlink_webrtc") === "1";
}

/** Partage d'écran natif : le défaut, et forcé tant que WebRTC est coupé. Le chemin WebRTC
 *  demande deux choix explicites : WebRTC activé ET partage natif désactivé ("0"). */
export function partageNatifVoulu(ls: Lecteur): boolean {
  return !webrtcActif(ls) || ls.getItem("ghostlink_native_video") !== "0";
}

/** Le partage natif n'a pas démarré : comment partager quand même, et ce que cela coûte. Tant que
 *  WebRTC est coupé, la case du partage natif est grisée : il faut d'abord activer WebRTC. Sans membre
 *  relié, WebRTC ne partirait pas non plus (sa signalisation passe par les mêmes liens) : ne pas le conseiller. */
export function texteEchecNatif(erreur: string, webrtc: boolean): string {
  if (erreur.startsWith(PERSONNE_RELIEE)) return "🖥️ Partage natif impossible : " + erreur + ".";
  return (
    "🖥️ Partage natif impossible : " +
    erreur +
    ". Il reste WebRTC, qui n'est pas post-quantique et expose ton adresse IP : dans Réglages, " +
    (webrtc ? "" : "active « Vidéo WebRTC », puis ") +
    "décoche « Partage d'écran natif »."
  );
}

/** Serveurs ICE de WebRTC : celui que l'utilisateur a saisi, sinon aucun (réseau local seul). */
export function configIce(ls: Lecteur): { iceServers: { urls: string }[] } {
  const v = (ls.getItem("ghostlink_ice") ?? "").trim();
  return v ? { iceServers: [{ urls: v }] } : { iceServers: [] };
}
