// Couper « 📹 Vidéo WebRTC » pendant un partage d'écran WebRTC arrête aussi la capture native du son qui
// l'accompagne (TOUT le son du PC), et le bouton ne dit « 🖥️ Écran » que si plus rien ne part.

import { test } from "node:test";
import assert from "node:assert/strict";
import { executer } from "./js-compile.mjs";

/** Un appel de groupe avec un partage d'écran en cours, tel que groups.ts le tient. */
function appel({ webrtc = false, natif = false, son = false, bouton, echecArret = null }) {
  const rien = () => {};
  const elements = { "#btnGroupScreen": { textContent: bouton }, "#btnGroupCam": { textContent: "📹 Caméra" } };
  const m = {
    commandes: [],
    avis: [],
    pistesArretees: 0,
    bouton: () => elements["#btnGroupScreen"].textContent,
    // Portée du module groups.js.
    S: { localCam: null, localScreen: null, localScreenNative: natif, pcs: {}, meshOnline: new Set() },
    screenAudioNative: son,
    screenUpgraded: false,
    screenEncoderChecked: false,
    nativeShareEpoch: 0,
    nativeShareMembers: natif ? [] : null,
    nativeShareGidLocal: null,
    nativeShareName: "",
    nativeSharePid: null,
    NATIVE_KEY: "_natscr",
    $: (s) => elements[s],
    notifier: (t) => void m.avis.push(t),
    invoke: (c) => {
      m.commandes.push(c);
      return echecArret ? Promise.reject(echecArret) : Promise.resolve();
    },
    removeStreamFromPcs: rien,
    disarmScreenWatchdog: rien,
    dropTile: rien,
    dropPeerTiles: rien,
    sigSend: rien,
  };
  if (webrtc) m.S.localScreen = { getTracks: () => [{ stop: () => void m.pistesArretees++ }] };
  return executer("groups.js", ["couperWebrtc", "stopScreen", "stopCam"], m);
}

test("partage d'écran WebRTC avec le son : l'image ET la capture du son s'arrêtent, le bouton dit vrai", () => {
  const m = appel({ webrtc: true, son: true, bouton: "⏹️ Écran · 🔴 son système" });
  m.couperWebrtc();
  assert.equal(m.S.localScreen, null);
  assert.equal(m.pistesArretees, 1);
  assert.deepEqual(m.commandes, ["screen_audio_stop"], "le son du PC partait encore");
  assert.equal(m.screenAudioNative, false);
  assert.equal(m.bouton(), "🖥️ Écran");
});

test("partage natif en cours : il continue, avec son son et son bouton", () => {
  const m = appel({ natif: true, son: true, bouton: "⏹️ Écran · 🔴 son système" });
  m.couperWebrtc();
  assert.equal(m.S.localScreenNative, true);
  assert.deepEqual(m.commandes, []);
  assert.equal(m.screenAudioNative, true);
  assert.equal(m.bouton(), "⏹️ Écran · 🔴 son système");
});

test("« amis appairés seulement » allumé : la vidéo WebRTC, hors du tunnel, ne survit pas au lien fermé", () => {
  const [fermees, vignettes] = [[], []];
  const pcs = Object.fromEntries(["COUPE", "DEJA_SANS_LIEN", "APPAIRE"].map((c) => [c, { pc: { close: () => void fermees.push(c) } }]));
  // Rust vient de fermer le lien de COUPE (l'événement ghost-mesh-down n'est pas encore passé).
  const m = executer("groups.js", ["couperWebrtcSansLien"], {
    S: { pcs, meshOnline: new Set(["COUPE", "APPAIRE"]) },
    dropPeerTiles: (c) => void vignettes.push(c),
  });
  m.couperWebrtcSansLien(["COUPE", "EN_SESSION"]);
  assert.deepEqual([fermees, vignettes, Object.keys(m.S.pcs)], [["COUPE", "DEJA_SANS_LIEN"], ["COUPE", "DEJA_SANS_LIEN"], ["APPAIRE"]]);
});

test("un arrêt du son qui échoue se voit : le bouton, lui, dit que rien ne part", async () => {
  const m = appel({ webrtc: true, son: true, bouton: "⏹️ Écran · 🔴 son système", echecArret: "pont coupé" });
  m.couperWebrtc();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(m.avis.length, 1);
  assert.match(m.avis[0], /son .*pont coupé/);
});
