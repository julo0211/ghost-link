// Des clés hors des pages verrouillées en mémoire : Rust l'annonce, le Journal le garde. Exercé sur le
// JavaScript compilé (ui/js, celui qui part).

import { test } from "node:test";
import assert from "node:assert/strict";
import { ecouteur, fonctionCompilee } from "./js-compile.mjs";

test("clés non verrouillées en mémoire : une ligne au Journal, sans bannière", () => {
  const journal = [];
  const m = { log: (t) => void journal.push(t), notifier: () => assert.fail("bannière, pour un avis qui ne demande rien") };
  ecouteur("main.js", "ghost-avis-memoire", m)({ payload: "texte de Rust" });
  assert.deepEqual(journal, ["⚠️ texte de Rust"]);
});

// Lire les avis de démarrage dit à Rust que la page écoute, et il répond aussitôt : un écouteur encore en
// cours d'enregistrement raterait l'avis, sans que rien le dise.
test("« startup_notices » n'est lu qu'une fois cet écouteur enregistré", () => {
  const demarrer = fonctionCompilee("main.js", "demarrer");
  const pose = /const (\w+) = listen\("ghost-avis-memoire"/.exec(demarrer);
  const lu = /(\w+)\s*\.then\(\(\) => invoke\("startup_notices"\)\)/.exec(demarrer);
  assert.ok(pose && lu && pose[1] === lu[1] && pose.index < lu.index, "lu sans attendre l'écouteur");
});
