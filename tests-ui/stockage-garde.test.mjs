// Couche 7 : le carnet (amis, groupes, surnoms…) passe par `stock` (ui/src/stockage.ts), qui le
// garde dans le coffre. Un accès direct à localStorage le contournerait sans bruit : le carnet
// resterait en clair dans le profil de la WebView. Ce test l'interdit hors d'une liste blanche.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { CLES_SENSIBLES } from "../ui/js/carnet-logique.js";

const sources = new URL("../ui/src/", import.meta.url);
const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");

/** Lignes de code (les lignes de commentaire sont ignorées : elles peuvent nommer localStorage). */
function lignesDeCode(texte) {
  return texte.split(/\r?\n/).filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l));
}

/** Clés passées à localStorage.getItem/setItem/removeItem ; null pour une clé non littérale. */
function clesLocales(texte) {
  return [...texte.matchAll(/localStorage\.(?:get|set|remove)Item\(\s*(?:"([^"]+)"|'([^']+)'|([^,)]+))/g)].map(
    (m) => m[1] ?? m[2] ?? null,
  );
}

test("seuls stockage.ts et dom.ts touchent localStorage", () => {
  const fautifs = [];
  for (const f of readdirSync(sources).filter((n) => n.endsWith(".ts"))) {
    const code = lignesDeCode(readFileSync(new URL(f, sources), "utf8"));
    if (code.some((l) => /\blocalStorage\b/.test(l)) && !["stockage.ts", "dom.ts"].includes(f)) fautifs.push(f);
  }
  assert.deepEqual(fautifs, [], "passer par `stock` (stockage.ts)");
});

test("stockage.ts ne fait que donner localStorage à la façade", () => {
  const code = lignesDeCode(readFileSync(new URL("stockage.ts", sources), "utf8")).filter((l) => /\blocalStorage\b/.test(l));
  assert.deepEqual(code.map((l) => l.trim()), ["local: localStorage,", "clesLocales: () => Object.keys(localStorage),"]);
});

test("les accès directs restants ne visent que des clés non sensibles, écrites en toutes lettres", () => {
  const dom = lignesDeCode(readFileSync(new URL("dom.ts", sources), "utf8")).join("\n");
  const cles = [...clesLocales(dom), ...clesLocales(html)];
  assert.ok(cles.length >= 2, "le motif ne trouve plus rien : il est cassé");
  for (const c of cles) {
    assert.notEqual(c, null, "clé calculée : impossible de vérifier qu'elle n'est pas sensible");
    assert.ok(!CLES_SENSIBLES.includes(c), c);
  }
});
