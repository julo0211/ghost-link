// Le dossier de réception se choisit dans une boîte NATIVE (commande choisir_dossier_reception).
// La vue n'envoie plus aucun chemin de dossier : #setDir ne fait que montrer le dossier courant
// (ui/src/dossier-reception-logique.ts, ui/src/main.ts, index.html).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dossierChoisi, BOUTON_CHOISIR_DOSSIER, BOUTON_DOSSIER_PAR_DEFAUT } from "../ui/js/dossier-reception-logique.js";

const racine = new URL("../ui/", import.meta.url);
const html = readFileSync(new URL("index.html", racine), "utf8");
const js = (nom) => readFileSync(new URL("js/" + nom, racine), "utf8");

function balise(id) {
  const m = html.match(new RegExp("<[a-z]+\\b[^>]*\\bid=\"" + id + "\"[^>]*>"));
  assert.ok(m, "#" + id + " absent de index.html");
  return m[0];
}

test("po_k_ annuler la boîte ne change rien, valider rend le dossier à afficher", () => {
  assert.equal(dossierChoisi(null), null);
  assert.equal(dossierChoisi(undefined), null);
  assert.equal(dossierChoisi(""), null);
  assert.equal(dossierChoisi("\\\\nas\\partage\\recus"), "\\\\nas\\partage\\recus");
  assert.equal(dossierChoisi("D:\\Reçus"), "D:\\Reçus");
});

test("po_k_ #setDir garde son id et passe en lecture seule", () => {
  const b = balise("setDir");
  assert.match(b, /\breadonly\b/, "#setDir doit être en lecture seule");
  assert.match(b, /\bclass="[^"]*\bmono\b/);
  assert.doesNotMatch(b, /placeholder="[^"]*(tape|colle|chemin)/i, "#setDir invite encore à taper un chemin");
});

test("po_k_ un bouton « Choisir un dossier » (id existant gardé) et un bouton « Par défaut »", () => {
  assert.ok(html.includes('id="btnSaveDir">' + BOUTON_CHOISIR_DOSSIER + "</button>"), "btnSaveDir");
  assert.ok(html.includes('id="btnResetDir">' + BOUTON_DOSSIER_PAR_DEFAUT + "</button>"), "btnResetDir");
  assert.equal(BOUTON_CHOISIR_DOSSIER, "📂 Choisir un dossier");
  assert.equal(BOUTON_DOSSIER_PAR_DEFAUT, "Par défaut");
  // À côté du champ, dans la même rangée, avec les classes des boutons existants.
  assert.match(html, /id="setDir"[^>]*>\s*<button class="btn sm" id="btnSaveDir">[^<]*<\/button>\s*<button class="btn sm" id="btnResetDir">/);
});

test("po_k_ le JS livré n'envoie plus de chemin de dossier à Rust", () => {
  for (const f of readdirSync(new URL("js/", racine)).filter((n) => n.endsWith(".js"))) {
    assert.doesNotMatch(js(f), /set_download_dir/, f + " appelle encore set_download_dir");
  }
  const m = js("main.js");
  assert.match(m, /invoke\("choisir_dossier_reception"\)/);
  assert.match(m, /invoke\("reinitialiser_dossier_reception"\)/);
  assert.doesNotMatch(m, /"#setDir"\)\.value\.trim\(\)/, "main.js relit encore le champ tapé");
});

test("po_k_ les échecs du dossier se voient (notifier), jamais un catch muet", () => {
  const m = js("main.js");
  for (const c of ["choisir_dossier_reception", "reinitialiser_dossier_reception", "get_download_dir"]) {
    const i = m.indexOf('invoke("' + c + '"');
    assert.ok(i > 0, c);
    const suite = m.slice(i, i + 600);
    assert.doesNotMatch(suite, /catch\(\(\) => \{\s*\}\)/, c + " : catch muet");
    assert.match(suite, /notifier\(|log\(/, c + " : échec non signalé");
  }
  const i = m.indexOf('invoke("choisir_dossier_reception"');
  assert.match(m.slice(i - 400, i + 600), /notifier\(/, "un refus de dossier doit se voir hors du Journal");
});
