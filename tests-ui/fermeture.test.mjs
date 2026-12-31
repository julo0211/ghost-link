// Couche 7 : fermeture de la fenêtre en deux temps (ui/src/fermeture.ts). Les derniers changements
// partent au coffre avant que la fenêtre se ferme ; s'ils n'y arrivent pas, l'utilisateur décide.

import { test } from "node:test";
import assert from "node:assert/strict";
import { surFermeture } from "../ui/js/fermeture.js";

/** Déroule une fermeture et rend l'ordre des appels. */
async function derouler({ ecrit, quandMeme = false }) {
  const appels = [];
  await surFermeture({
    vider: async () => {
      await new Promise((r) => setTimeout(r, 5));
      appels.push("vider");
      return ecrit;
    },
    retenir: async () => void appels.push("retenir"),
    fermerQuandMeme: () => {
      appels.push("question");
      return quandMeme;
    },
    fermer: async () => void appels.push("fermer"),
  });
  return appels;
}

test("la fenêtre se ferme une fois les changements écrits, sans question", async () => {
  assert.deepEqual(await derouler({ ecrit: true }), ["vider", "fermer"]);
});

test("écriture impossible : la fermeture forcée est suspendue, puis l'utilisateur décide", async () => {
  assert.deepEqual(await derouler({ ecrit: false, quandMeme: true }), ["vider", "retenir", "question", "fermer"]);
  assert.deepEqual(await derouler({ ecrit: false, quandMeme: false }), ["vider", "retenir", "question"]);
});
