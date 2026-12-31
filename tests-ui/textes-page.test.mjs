// Textes que l'utilisateur lit : des phrases que le code dément, retirées une fois, ne reviennent pas.
// Cherchées dans la page, dans le JS livré (commentaires compris : ils se recopient en textes) et dans le README.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const racine = new URL("../ui/", import.meta.url);
const livres = [
  ["index.html", readFileSync(new URL("index.html", racine), "utf8")],
  ["README.md", readFileSync(new URL("../README.md", racine), "utf8")],
  ...readdirSync(new URL("js/", racine))
    .filter((f) => f.endsWith(".js"))
    .map((f) => ["js/" + f, readFileSync(new URL("js/" + f, racine), "utf8")]),
];

/** Lignes livrées où `motif` apparaît, avec leur fichier. */
function ou(motif) {
  return livres.flatMap(([f, texte]) =>
    texte.split(/\r?\n/).flatMap((l, i) => {
      const m = motif.exec(l);
      return m ? [f + ":" + (i + 1) + " « " + l.slice(Math.max(0, m.index - 30), m.index + 60).trim() + " »"] : [];
    }),
  );
}

for (const [pourquoi, motif] of [
  ["une fenêtre exclue des captures en est absente : on voit ce qui est derrière, pas du noir", /rectangle noir|fenêtre noire/i],
  ["un pair joint en direct voit l'adresse IP, partage d'écran natif compris", /jamais exposée|aucune IP\b/i],
  ["le chemin peut passer par un relais, et l'application ne sait pas lequel elle a", /session directe/i],
  ["une voix s'imite : une identité se vérifie en personne", /vive voix|au téléphone si/i],
  ["un logiciel lancé sous le même compte suffit pour lire l'écran ou le coffre ouvert", /logiciel malveillant qui a les droits/i],
]) {
  test("texte absent : " + pourquoi, () => assert.deepEqual(ou(motif), []));
}
