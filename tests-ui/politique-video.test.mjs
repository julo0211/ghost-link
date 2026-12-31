// Tests de la politique vidéo de la couche 1 (ui/src/politique-video.ts), sans DOM ni Tauri.
// WebRTC (caméra, et partage d'écran non natif) est COUPÉ par défaut : son DTLS est celui de
// Chromium, pas post-quantique, et il expose l'adresse IP. Aucun serveur STUN par défaut.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webrtcActif, partageNatifVoulu, configIce, texteEchecNatif } from "../ui/js/politique-video.js";
import { PERSONNE_RELIEE } from "../ui/js/diffusion-logique.js";
import { executer, moduleCompile } from "./js-compile.mjs";

/** Un localStorage réduit à `getItem`, rempli avec `valeurs`. */
const stockage = (valeurs = {}) => ({ getItem: (k) => (k in valeurs ? valeurs[k] : null) });

test("WebRTC est coupé tant que l'utilisateur ne l'a pas activé explicitement", () => {
  assert.equal(webrtcActif(stockage()), false);
  assert.equal(webrtcActif(stockage({ ghostlink_webrtc: "0" })), false);
  assert.equal(webrtcActif(stockage({ ghostlink_webrtc: "oui" })), false);
  assert.equal(webrtcActif(stockage({ ghostlink_webrtc: "1" })), true);
});

test("le partage d'écran natif est le défaut, et il est forcé tant que WebRTC est coupé", () => {
  assert.equal(partageNatifVoulu(stockage()), true);
  // Un « 0 » enregistré du temps où le natif était optionnel ne rouvre pas WebRTC.
  assert.equal(partageNatifVoulu(stockage({ ghostlink_native_video: "0" })), true);
  assert.equal(partageNatifVoulu(stockage({ ghostlink_webrtc: "1" })), true);
  assert.equal(partageNatifVoulu(stockage({ ghostlink_webrtc: "1", ghostlink_native_video: "1" })), true);
  // Seul cas WebRTC : WebRTC activé ET partage natif désactivé, deux choix explicites.
  assert.equal(partageNatifVoulu(stockage({ ghostlink_webrtc: "1", ghostlink_native_video: "0" })), false);
});

/** Ce que l'utilisateur lit quand le partage natif ne démarre pas, WebRTC permis ou non. */
async function echecDuNatif(webrtc, erreur = "pas d'encodeur") {
  const dits = [];
  const m = executer("groups.js", ["startScreenNative"], {
    screenBusy: false,
    nativeShareEpoch: 0,
    currentFps: () => ({ fps: 60 }),
    currentRes: () => ({ w: 0, h: 0 }),
    webrtcActif: () => webrtc,
    texteEchecNatif,
    invoke: () => Promise.reject(erreur),
    log() {},
    notifier: (t) => void dits.push(t),
  });
  await m.startScreenNative({ id: "g", members: [] }, { kind: "screen", id: "" });
  return dits.join("\n");
}

test("partage natif impossible : le conseil se suit dans les Réglages tels qu'ils sont, et dit ce que coûte WebRTC", async () => {
  // Tant que WebRTC est coupé (le défaut), la case du partage natif est grisée : la décocher ne se peut pas.
  assert.match(moduleCompile("main.js"), /\("#setNativeVideo"\)\.disabled = !webrtcActif\(\);/);
  const coupe = await echecDuNatif(false);
  assert.match(coupe, /active « Vidéo WebRTC », puis décoche « Partage d'écran natif »/);
  const permis = await echecDuNatif(true);
  assert.match(permis, /décoche « Partage d'écran natif »/);
  assert.doesNotMatch(permis, /active « Vidéo WebRTC »/, "déjà activé");
  const page = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");
  for (const t of [coupe, permis]) {
    assert.match(t, /pas d'encodeur/);
    assert.match(t, /pas post-quantique/);
    assert.match(t, /adresse IP/);
    for (const [, libelle] of t.matchAll(/« ([^»]+) »/g)) assert.ok(page.includes(libelle), "absent des Réglages : " + libelle);
  }
});

test("partage natif impossible faute de membre relié : WebRTC passe par les mêmes liens, il n'est pas conseillé", async () => {
  const erreur = PERSONNE_RELIEE + " ; tu n'acceptes que tes amis appairés (Réglages), et un membre ne l'est pas";
  for (const webrtc of [false, true]) assert.equal(await echecDuNatif(webrtc, erreur), "🖥️ Partage natif impossible : " + erreur + ".");
});

test("aucun serveur STUN n'est contacté par défaut", () => {
  assert.deepEqual(configIce(stockage()), { iceServers: [] });
  assert.deepEqual(configIce(stockage({ ghostlink_ice: "" })), { iceServers: [] });
  assert.deepEqual(configIce(stockage({ ghostlink_ice: "   " })), { iceServers: [] });
  assert.deepEqual(configIce(stockage({ ghostlink_ice: " stun:stun.exemple.org:3478 " })), {
    iceServers: [{ urls: "stun:stun.exemple.org:3478" }],
  });
});
