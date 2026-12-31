// Couche 6 : présence à la demande (ui/src/presence-logique.ts). Sondes automatiques coupées, une
// présence vérifiée ne reste affichée qu'un court instant.

import { test } from "node:test";
import assert from "node:assert/strict";
import { VALIDITE_PRESENCE_MS, presencesPerimees, libellePresence } from "../ui/js/presence-logique.js";

test("une présence vérifiée vaut deux minutes, pas une de plus", () => {
  assert.equal(VALIDITE_PRESENCE_MS, 120_000);
  const vues = { ana: 1_000, bob: 60_000, cleo: 120_500 };
  assert.deepEqual(presencesPerimees(vues, 120_999), [], "ana a 119 999 ms : encore valable");
  assert.deepEqual(presencesPerimees(vues, 121_000), ["ana"], "120 000 ms pile : périmée");
  assert.deepEqual(presencesPerimees(vues, 180_000).sort(), ["ana", "bob"]);
  assert.deepEqual(presencesPerimees(vues, 240_500).sort(), ["ana", "bob", "cleo"]);
  assert.deepEqual(presencesPerimees({}, 5), []);
  assert.deepEqual(presencesPerimees({ ana: 1_000 }, 1_500, 500), ["ana"], "durée passée en argument");
  assert.deepEqual(presencesPerimees({ ana: 1_000 }, 1_499, 500), []);
});

test("une horloge revenue en arrière périme la présence", () => {
  assert.deepEqual(presencesPerimees({ ana: 10_000 }, 9_999), ["ana"]);
  assert.deepEqual(presencesPerimees({ ana: 10_000 }, 10_000), [], "âge nul : valable");
});

test("la pastille sans état dit « non vérifiée », jamais « hors ligne »", () => {
  assert.equal(libellePresence("online"), "en ligne");
  assert.equal(libellePresence("checking"), "vérification…");
  assert.equal(libellePresence("offline"), "hors ligne");
  assert.match(libellePresence(undefined), /non vérifiée/);
  assert.match(libellePresence("autre"), /non vérifiée/);
});
