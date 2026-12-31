// Couche 0 : vérification de ce PC (ui/src/machine-logique.ts). Tri des constats, phrase de
// synthèse, proposition du premier lancement, avis du démarrage.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { trierConstats, phraseSynthese, montrerOffre, texteAvis, marqueEtat } from "../ui/js/machine-logique.js";

const c = (id, etat) => ({ id, etat, titre: "T " + id, detail: "d", conseil: "c" });

test("les alertes d'abord, puis l'inconnu, l'info et le bon ; ordre d'origine gardé à égalité", () => {
  const liste = [c("disque", "ok"), c("hibernation", "alerte"), c("echange", "info"), c("demarrage", "inconnu"), c("puce", "alerte"), c("coffre", "ok")];
  assert.deepEqual(
    trierConstats(liste).map((x) => x.id),
    ["hibernation", "puce", "demarrage", "echange", "disque", "coffre"],
  );
  assert.equal(liste[0].id, "disque", "la liste reçue n'est pas modifiée");
  assert.deepEqual(trierConstats([]), []);
});

test("un état inconnu de l'UI est rangé comme « inconnu », jamais comme « ok »", () => {
  assert.deepEqual(trierConstats([c("a", "ok"), c("b", "bizarre")]).map((x) => x.id), ["b", "a"]);
  assert.equal(marqueEtat("bizarre"), marqueEtat("inconnu"));
});

test("chaque état a sa marque", () => {
  const marques = ["ok", "alerte", "info", "inconnu"].map(marqueEtat);
  assert.equal(new Set(marques).size, 4);
  for (const m of marques) assert.ok(m.length > 0);
});

test("la synthèse compte les alertes sur les points LUS, et à part ceux qui n'ont pas pu l'être", () => {
  const n = (etat, k) => Array.from({ length: k }, (_, i) => c(etat + i, etat));
  assert.equal(phraseSynthese([]), "Aucun point vérifié.");
  assert.equal(phraseSynthese([c("a", "ok"), c("b", "info")]), "Aucune alerte sur 2 points lus.");
  assert.equal(phraseSynthese([c("a", "alerte"), c("b", "ok")]), "1 alerte sur 2 points lus.");
  assert.equal(phraseSynthese([c("a", "ok")]), "Aucune alerte sur 1 point lu.");
  assert.equal(
    phraseSynthese([c("a", "alerte"), c("b", "alerte"), c("c", "inconnu")]),
    "2 alertes sur 2 points lus ; 1 point n'a pas pu être lu.",
  );
  // Les points illisibles ne comptent pas comme vérifiés.
  assert.equal(phraseSynthese([...n("ok", 2), ...n("inconnu", 7)]), "Aucune alerte sur 2 points lus ; 7 points n'ont pas pu être lus.");
  assert.equal(phraseSynthese([...n("alerte", 1), ...n("ok", 7), ...n("inconnu", 1)]), "1 alerte sur 8 points lus ; 1 point n'a pas pu être lu.");
  assert.equal(phraseSynthese([...n("alerte", 2), ...n("ok", 7)]), "2 alertes sur 9 points lus.");
  // Un état que l'UI ne connaît pas compte comme illisible, jamais comme lu.
  assert.equal(phraseSynthese([c("a", "ok"), c("b", "bizarre")]), "Aucune alerte sur 1 point lu ; 1 point n'a pas pu être lu.");
  // Rien de lu : pas de « aucune alerte », qui rassurerait à tort.
  assert.equal(phraseSynthese(n("inconnu", 9)), "Aucun point n'a pu être lu : vérifie ce PC à la main.");
  assert.equal(phraseSynthese([c("a", "inconnu")]), "Aucun point n'a pu être lu : vérifie ce PC à la main.");
  for (const k of [1, 2, 9]) assert.doesNotMatch(phraseSynthese([...n("ok", k), ...n("inconnu", 2)]), /vérifiés?\b/);
});

test("la proposition revient tant que l'utilisateur n'a pas répondu, plus jamais ensuite", () => {
  assert.equal(montrerOffre(null), true);
  assert.equal(montrerOffre(undefined), true, "réglages d'avant la couche 0");
  assert.equal(montrerOffre(true), false);
  assert.equal(montrerOffre(false), false);
});

test("un seul avis au démarrage, et seulement s'il y a une alerte", () => {
  assert.equal(texteAvis([c("a", "ok"), c("b", "inconnu"), c("c", "info")]), null);
  assert.equal(texteAvis([]), null);
  const un = texteAvis([c("a", "alerte"), c("b", "ok")]);
  assert.match(un, /1 alerte\b/);
  assert.match(un, /Réglages → Sécurité/);
  const deux = texteAvis([c("a", "alerte"), c("b", "alerte")]);
  assert.match(deux, /2 alertes/);
});

// ---- Ajout de la campagne de mutation de la couche 0 (2026-12-19) ----

test("la marque dit l'état, et chaque état a sa couleur dans index.html", () => {
  // machine.ts pose la marque, en minuscules, comme classe de la ligne : c'est le nom de l'état. Quatre
  // marques distinctes ne suffisent pas : une alerte marquée « OK » serait distincte aussi.
  for (const etat of ["alerte", "info", "ok", "inconnu"]) assert.equal(marqueEtat(etat).toLowerCase(), etat);
  // « inconnu » garde la couleur neutre ; les trois autres ont chacun la leur.
  const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");
  for (const bloc of ["machine-ligne", "machine-marque"]) {
    const couleurs = ["alerte", "info", "ok"].map((etat) => html.match(new RegExp(`\\.${bloc}\\.${etat}\\{[^}]*(var\\(--[\\w-]+\\))`))?.[1]);
    assert.ok(couleurs.every(Boolean), `.${bloc} : une couleur par état (${couleurs})`);
    assert.equal(new Set(couleurs).size, 3, `.${bloc} : trois couleurs différentes (${couleurs})`);
  }
});
