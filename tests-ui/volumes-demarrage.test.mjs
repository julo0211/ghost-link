// Volumes par pair (voix, son d'écran) au démarrage : ils se lisent APRÈS la préparation du stockage.
// Avant elle, la façade ne rend rien de sensible (carnet-logique.ts) : lus au chargement du module,
// ils repartaient tous à 100 %, et le premier curseur bougé effaçait ceux des autres pairs.
// Les VRAIS modules compilés tournent ici, avec un faux Rust et un faux stockage local. Leur état
// vit au niveau du module : chaque scénario a donc son propre fil, où ce fichier se relance.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

const JS = new URL("../ui/js/", import.meta.url);
const [A, B, C] = ["a", "b", "c"].map((c) => c.repeat(64));

/** Dans le fil : démarre dans l'ordre de main.js (modules, stockage, volumes), puis bouge UN curseur. */
async function demarrage({ etat, carnet, local }) {
  class FauxStockage {
    getItem(k) {
      return Object.hasOwn(this, k) ? this[k] : null;
    }
    setItem(k, v) {
      this[k] = String(v);
    }
    removeItem(k) {
      delete this[k];
    }
  }
  const localStorage = Object.assign(new FauxStockage(), local);
  let auCoffre = JSON.stringify(carnet);
  const rust = {
    webview_purge: () => ({ enAttente: false, preferences: null }),
    webview_purger_au_lancement: () => undefined,
    coffre_etat: () => etat,
    carnet_lire: () => auCoffre,
    carnet_ecrire: (a) => void (auCoffre = a.carnet),
  };
  const poser = (nom, value) => Object.defineProperty(globalThis, nom, { value, configurable: true });
  poser("localStorage", localStorage);
  poser("window", { addEventListener() {}, __TAURI__: { core: { invoke: async (c, a) => rust[c](a) } } });

  const { S, chargerVolumes, saveGains, saveSGains } = await import(new URL("state.js", JS));
  const { preparerStockage, viderStockage } = await import(new URL("stockage.js", JS));
  await preparerStockage();
  chargerVolumes();
  const lus = { voix: { ...S.groupGains }, ecran: { ...S.screenGains } };
  S.groupGains[A] = 40;
  S.screenGains[B] = 0;
  saveGains();
  saveSGains();
  await viderStockage();
  const garde = etat === "ouvert" ? JSON.parse(auCoffre) : localStorage;
  return { lus, gardes: { voix: JSON.parse(garde.ghostlink_gains), ecran: JSON.parse(garde.ghostlink_sgains) } };
}

if (!isMainThread) {
  parentPort.postMessage(await demarrage(workerData));
} else {
  const REGLES = {
    ghostlink_friends: JSON.stringify([{ name: "A", code: A }]),
    ghostlink_groups: JSON.stringify([{ id: "g", name: "G", members: [A, B, C] }]),
    ghostlink_gains: JSON.stringify({ [A]: 30, [B]: 150, [C]: 60 }),
    ghostlink_sgains: JSON.stringify({ [A]: 50, [C]: 0 }),
  };
  const lancer = (scenario) =>
    new Promise((oui, non) => {
      const fil = new Worker(new URL(import.meta.url), { workerData: { carnet: {}, local: {}, ...scenario } });
      fil.once("message", oui);
      fil.once("error", non);
    });

  for (const [ou, scenario] of [
    ["du coffre", { etat: "ouvert", carnet: REGLES }],
    ["du stockage local, sans coffre", { etat: "absent", local: REGLES }],
  ]) {
    test("les volumes " + ou + " sont là après la préparation, et un curseur bougé garde les autres", async () => {
      const r = await lancer(scenario);
      assert.deepEqual(r.lus, { voix: { [A]: 30, [B]: 150, [C]: 60 }, ecran: { [A]: 50, [C]: 0 } });
      assert.deepEqual(r.gardes, { voix: { [A]: 40, [B]: 150, [C]: 60 }, ecran: { [A]: 50, [B]: 0, [C]: 0 } });
    });
  }

  test("main.js relit les volumes une fois le stockage préparé, avant d'initialiser les modules", () => {
    const main = readFileSync(new URL("main.js", JS), "utf8");
    assert.match(main, /^void preparerStockage\(\)\.then\(demarrer, /m);
    assert.match(main, /^function demarrer\(\) \{\s+chargerVolumes\(\);\s+initIdentity\(\);/m);
  });
}
