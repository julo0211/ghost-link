// Contrat DOM (CLAUDE.md) : chaque id que le JS livré lit en dur doit exister dans index.html.
// Un id renommé d'un seul côté ne casse ni tsc ni le chargement : `$()` rend null et le premier
// `.onclick =` lève une TypeError au démarrage, qui coupe tout le câblage qui suit.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const racine = new URL("../ui/", import.meta.url);
const html = readFileSync(new URL("index.html", racine), "utf8");
const idsHtml = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));

/** Ids lus en dur par un module compilé : `$("#x")`, `$<T>("#x")` (devenu `$("#x")` après tsc)
 *  et `getElementById("x")`. Un id concaténé (`"vid_" + code`) n'est pas un id en dur : le motif
 *  exige la parenthèse fermante juste après la chaîne. Les lignes de commentaire sont ignorées. */
function idsLus(source) {
  const lignes = source.split(/\r?\n/).filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l));
  const texte = lignes.join("\n");
  const ids = new Set();
  for (const m of texte.matchAll(/\$(?:<[^>]+>)?\(\s*"#([\w-]+)"\s*\)/g)) ids.add(m[1]);
  for (const m of texte.matchAll(/getElementById\(\s*"([\w-]+)"\s*\)/g)) ids.add(m[1]);
  return ids;
}

test("chaque id lu par le JS livré existe dans index.html", () => {
  const dossier = new URL("js/", racine);
  const manquants = [];
  let total = 0;
  for (const f of readdirSync(dossier).filter((n) => n.endsWith(".js"))) {
    for (const id of idsLus(readFileSync(new URL(f, dossier), "utf8"))) {
      total++;
      if (!idsHtml.has(id)) manquants.push(f + " → #" + id);
    }
  }
  assert.ok(total > 100, "le motif ne trouve presque plus d'ids (" + total + ") : il est cassé");
  assert.deepEqual(manquants, []);
});

test("les ids du coffre et de l'appairage sont présents", () => {
  for (const id of ["coffreWrap", "coffreBanner", "cleBanner", "appairageWrap", "setAppairesSeulement", "fpPqBox"]) {
    assert.ok(idsHtml.has(id), id);
  }
});

test("les ids du masque jetable sont présents", () => {
  for (const id of ["masqueWrap", "masqueTitre", "masquePastille", "masqueCode", "masqueImporterBox", "masqueExiger",
    "masqueExigerRow", "masqueSystemeSeulRow", "masqueStatut", "groupeMasqueNote"]) {
    assert.ok(idsHtml.has(id), id);
  }
});

test("aucun id n'est déclaré deux fois dans index.html", () => {
  const vus = new Map();
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) vus.set(m[1], (vus.get(m[1]) ?? 0) + 1);
  assert.deepEqual([...vus].filter(([, n]) => n > 1), []);
});
