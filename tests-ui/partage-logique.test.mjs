// Réception du partage natif (ui/src/partage-logique.ts) : une image qui lève est ignorée, et le
// Journal le dit au plus une fois toutes les 30 s, avec le pair concerné.

import { test } from "node:test";
import assert from "node:assert/strict";
import { INTERVALLE_JOURNAL_MS, doitJournaliser, codeDeTrame } from "../ui/js/partage-logique.js";

test("une ligne au plus toutes les 30 s, jamais une seule fois pour tout le lancement", () => {
  assert.equal(INTERVALLE_JOURNAL_MS, 30_000);
  assert.equal(doitJournaliser(null, 5_000), true, "première erreur : écrite");
  assert.equal(doitJournaliser(5_000, 6_000), false, "rafale : une seule ligne");
  assert.equal(doitJournaliser(5_000, 34_999), false);
  assert.equal(doitJournaliser(5_000, 35_000), true, "30 s après : la panne suivante se voit");
  assert.equal(doitJournaliser(5_000, 36_000), true, "deux erreurs à 31 s d'écart : deux lignes");
  assert.equal(doitJournaliser(50_000, 10_000), true, "horloge revenue en arrière : écrite");
});

test("le pair se lit en tête de trame, sous toutes les formes que le canal livre", () => {
  const code = "ab12";
  const trame = [code.length, ...new TextEncoder().encode(code), 1, 0, 0, 0, 0, 0, 0, 0, 7, 0xaa];
  assert.equal(codeDeTrame(trame), code);
  assert.equal(codeDeTrame(Uint8Array.from(trame)), code);
  assert.equal(codeDeTrame(Uint8Array.from(trame).buffer), code);
  assert.equal(codeDeTrame(trame.slice(0, 10)), null, "trame tronquée");
  assert.equal(codeDeTrame([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]), null, "code vide");
  assert.equal(codeDeTrame("pas une trame"), null);
  assert.equal(codeDeTrame(null), null);
});
