// Un fichier n'est envoyé que s'il a été CHOISI (sélecteur natif) ou glissé sur la fenêtre : plus de
// chemin tapé ou collé (ui/src/choix-fichier-logique.ts, ui/src/fichier-choisi.ts, index.html).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { cheminsAffiches, cheminChoisi, AIDE_DEPOT, AUCUN_FICHIER } from "../ui/js/choix-fichier-logique.js";

const racine = new URL("../ui/", import.meta.url);
const html = readFileSync(new URL("index.html", racine), "utf8");
const js = (nom) => readFileSync(new URL("js/" + nom, racine), "utf8");

function balise(id) {
  const m = html.match(new RegExp("<[a-z]+\\b[^>]*\\bid=\"" + id + "\"[^>]*>"));
  assert.ok(m, "#" + id + " absent de index.html");
  return m[0];
}

test("les chemins retenus côté Rust sont ceux des deux champs, sans vide ni doublon", () => {
  assert.deepEqual(cheminsAffiches("C:\\a.txt", ""), ["C:\\a.txt"]);
  assert.deepEqual(cheminsAffiches("  ", ""), []);
  assert.deepEqual(cheminsAffiches("C:\\a.txt", "C:\\a.txt"), ["C:\\a.txt"]);
  assert.deepEqual(cheminsAffiches("C:\\a.txt", "\\\\nas\\p\\b.txt"), ["C:\\a.txt", "\\\\nas\\p\\b.txt"]);
});

test("annuler le sélecteur ne rend aucun chemin, sans erreur", () => {
  assert.equal(cheminChoisi(null), null);
  assert.equal(cheminChoisi(undefined), null);
  assert.equal(cheminChoisi(""), null);
  assert.equal(cheminChoisi("C:\\Users\\moi\\photo.jpg"), "C:\\Users\\moi\\photo.jpg");
});

test("les deux champs gardent leur id, passent en lecture seule et ne proposent plus de coller un chemin", () => {
  for (const id of ["filePath", "groupFilePath"]) {
    const b = balise(id);
    assert.match(b, /\breadonly\b/, "#" + id + " doit être en lecture seule");
    const ph = (b.match(/placeholder="([^"]*)"/) || [, ""])[1];
    assert.ok(ph.startsWith(AUCUN_FICHIER), "#" + id + " : placeholder « " + ph + " »");
    assert.doesNotMatch(ph, /coll|chemin/i, "#" + id + " invite encore à coller un chemin");
  }
});

test("un bouton « Choisir un fichier » à côté de chaque champ", () => {
  for (const id of ["btnChooseFile", "btnGroupChooseFile"]) {
    assert.match(balise(id), /<button\b/);
    assert.ok(html.includes('id="' + id + '">📂 Choisir un fichier</button>'), id);
  }
  // À côté : dans le même bloc que le champ et le bouton d'envoi.
  assert.match(html, /id="filePath"[^>]*>\s*<button[^>]*id="btnChooseFile"/);
  assert.match(html, /id="groupFilePath"[^>]*>\s*<button[^>]*id="btnGroupChooseFile"/);
});

test("le texte d'aide de la zone de dépôt est à jour, à l'affichage comme après une déconnexion", () => {
  assert.ok(html.includes(AIDE_DEPOT), "index.html : aide de #drop");
  assert.ok(js("session.js").includes("AIDE_DEPOT"), "session.js remet l'aide à jour");
});

test("plus aucun texte n'invite à coller un chemin", () => {
  for (const f of ["transfer.js", "groups.js", "session.js"]) {
    assert.doesNotMatch(js(f), /coll(e|er) (le|son|un) chemin|ou colle/i, f);
  }
});

test("chaque champ fichier est rempli par afficherFichier, qui prévient Rust de ce qui est affiché", () => {
  for (const f of ["transfer.js", "groups.js", "session.js"]) {
    assert.doesNotMatch(js(f), /"#(group)?[fF]ilePath"\)\.value\s*=/, f + " écrit le champ sans passer par afficherFichier");
  }
  assert.match(js("fichier-choisi.js"), /invoke\("fichiers_affiches"/);
  assert.match(js("fichier-choisi.js"), /invoke\("choisir_fichier"\)/);
  assert.match(js("transfer.js"), /#btnChooseFile/);
  assert.match(js("groups.js"), /#btnGroupChooseFile/);
});

test("le refus d'un envoi de groupe est visible, pas seulement dans le Journal", () => {
  const g = js("groups.js");
  const i = g.indexOf('invoke("send_gfile"');
  assert.ok(i > 0);
  assert.match(g.slice(i, i + 800), /notifier\(/);
  const t = js("transfer.js");
  const j = t.indexOf('invoke("send_gfile"');
  assert.match(t.slice(j, j + 800), /notifier\(/);
});
