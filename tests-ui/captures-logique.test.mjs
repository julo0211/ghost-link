// Fenêtre que Windows refuse de cacher aux captures d'écran (ui/src/captures-logique.ts) : un secret ne
// s'affiche alors qu'après un avertissement et l'accord de l'utilisateur.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { avecAccordCapture, raisonCaptureVisible, texteCaptures } from "../ui/js/captures-logique.js";

const REFUS = "CAPTURE_VISIBLE:Windows a refusé de cacher la fenêtre.";

test("le refus se reconnaît à son préfixe, le même que dans Rust ; toute autre erreur reste une erreur", () => {
  const rust = readFileSync(new URL("../src-tauri/src/captures.rs", import.meta.url), "utf8");
  assert.equal(raisonCaptureVisible(/const PREFIXE: &str = "([^"]+)"/.exec(rust)?.[1] + "pourquoi"), "pourquoi");
  assert.equal(raisonCaptureVisible(REFUS), "Windows a refusé de cacher la fenêtre.");
  for (const autre of ["phrase de passe incorrecte", "Erreur : " + REFUS, "", undefined]) assert.equal(raisonCaptureVisible(autre), null);
});

/** Lance avec un Rust qui refuse tant que l'accord n'est pas donné ; `reponse` : celle de l'utilisateur. */
async function lancer(reponse, premier = REFUS) {
  const appels = [];
  const questions = [];
  const issue = await avecAccordCapture(
    async (acceptee) => {
      appels.push(acceptee);
      if (!acceptee && premier) throw premier;
      return "secret";
    },
    (texte) => (questions.push(texte), reponse),
    "Afficher quand même ?",
  ).catch((e) => ({ erreur: e }));
  return { appels, questions, issue };
}

test("fenêtre cachée : rien n'est demandé", async () => {
  assert.deepEqual(await lancer(false, null), { appels: [false], questions: [], issue: { rendu: "secret", visible: false } });
});

test("fenêtre visible : l'utilisateur est prévenu avant, et rien ne s'affiche sans son accord", async () => {
  const { appels, questions, issue } = await lancer(false);
  assert.deepEqual(appels, [false], "relancé sans accord");
  assert.deepEqual(questions, ["⚠️ Windows a refusé de cacher la fenêtre.\n\nAfficher quand même ?"]);
  assert.deepEqual(issue, { erreur: "Rien n'a été affiché. Windows a refusé de cacher la fenêtre." });
});

test("fenêtre visible, accord donné : relancé avec lui, et la fenêtre le dit", async () => {
  const { appels, questions, issue } = await lancer(true);
  assert.deepEqual([appels, questions.length, issue], [[false, true], 1, { rendu: "secret", visible: true }]);
  assert.match(texteCaptures(true), /n'est pas cachée aux captures/);
  assert.match(texteCaptures(false), /exclue des captures/);
});

test("une autre erreur ne demande rien", async () => {
  assert.deepEqual(await lancer(true, "phrase de passe incorrecte"), { appels: [false], questions: [], issue: { erreur: "phrase de passe incorrecte" } });
});
