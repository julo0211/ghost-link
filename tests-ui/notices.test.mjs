// Tests des notices en attente de lecture (ui/src/notices.ts), sans DOM ni Tauri.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ajouterNotice, ajouterRefus, completerNotice, MAX_NOTICES, texteNotices } from "../ui/js/notices.js";
import { executer } from "./js-compile.mjs";

test("une notice non lue n'est pas remplacée par la suivante", () => {
  // Cas réel : cocher « amis uniquement » lance deux enregistrements, qui échouent dans la même
  // milliseconde (c9-acces).
  const un = ajouterNotice([], "liste d'amis non enregistrée");
  assert.deepEqual(ajouterNotice(un, "réglage non enregistré"), ["liste d'amis non enregistrée", "réglage non enregistré"]);
});

test("une notice répétée n'apparaît qu'une fois, en dernier", () => {
  assert.deepEqual(ajouterNotice(["a", "b"], "a"), ["b", "a"]);
});

test("le nombre est borné : la plus ancienne part", () => {
  let l = [];
  for (let i = 0; i < 50; i++) l = ajouterNotice(l, "notice " + i);
  assert.equal(l.length, MAX_NOTICES);
  assert.equal(l.at(-1), "notice 49");
});

test("un résultat par membre allonge la même notice, sans répéter un membre", () => {
  const debut = "« a.pdf » non reçu par ";
  let l = completerNotice(["avant"], debut, "Bob (refusé)");
  l = ajouterNotice(l, "après");
  l = completerNotice(l, debut, "Carol (lien fermé)");
  assert.deepEqual(l, ["avant", "« a.pdf » non reçu par Bob (refusé), Carol (lien fermé)", "après"]);
  assert.deepEqual(completerNotice(l, debut, "Bob (refusé)"), l, "le même échec, renvoyé, ne s'écrit pas deux fois");
  assert.deepEqual(completerNotice([], debut, "Bob (refusé)"), ["« a.pdf » non reçu par Bob (refusé)"], "notice fermée : une neuve");
});

test("le même refus chez plusieurs pairs tient en une notice, qui les nomme tous", () => {
  const pourquoi = "ce pair n'accepte que ses amis appairés en personne : appairez-vous d'abord.";
  let l = ["avant"];
  for (const nom of ["Bob", "Carol", "Dave", "Eve", "Carol"]) l = ajouterRefus(l, nom, pourquoi);
  assert.deepEqual(l, ["avant", "🔒 Bob, Carol, Dave, Eve : " + pourquoi]);
  l = ajouterRefus(l, "Bob", "appairez-vous d'abord.");
  assert.deepEqual(l.slice(1), ["🔒 Bob, Carol, Dave, Eve : " + pourquoi, "🔒 Bob : appairez-vous d'abord."], "un autre refus a la sienne");
  assert.equal(ajouterRefus(l, "Dave", pourquoi).at(-1), l[1], "redit, il passe en dernier");
  assert.deepEqual(ajouterRefus([], "Bob", pourquoi), ["🔒 Bob : " + pourquoi], "notice fermée : une neuve");
});

test("un nom peut contenir ce qui sépare les noms : redit, il ne s'ajoute pas une seconde fois", () => {
  const refus = "échange refusé.";
  let l = [];
  for (const nom of ["Durand, Bob", "Carol : la vraie", "Durand, Bob", "Bob", "Carol : la vraie", "Bob"]) l = ajouterRefus(l, nom, refus);
  assert.deepEqual(l, ["🔒 Durand Bob, Carol la vraie, Bob : " + refus], "« Bob » n'est pas pris pour la fin de « Durand, Bob »");
  const debut = "« a.pdf » non reçu par ";
  l = completerNotice([], debut, "Durand, Bob (refusé)");
  assert.deepEqual(completerNotice(l, debut, "Durand, Bob (refusé)"), l);
  l = [];
  for (const nom of ["Carol", "Durand, Bob", "Durand, Bob"]) l = completerNotice(l, debut, nom + " (refusé)");
  assert.deepEqual(l, [debut + "Carol (refusé), Durand Bob (refusé)"], "arrivé en second");
  l = [];
  for (const nom of ["Durand,, Bob", "a : : b", "Zoé ,  : , x", "Durand,, Bob", "Bob"]) l = ajouterRefus(l, nom, refus);
  assert.deepEqual(l, ["🔒 Durand Bob, a b, Zoé x, Bob : " + refus], "séparateurs répétés");
});

test("un nom qui commence ou finit comme un séparateur n'a pas sa notice à lui", () => {
  const refus = "échange refusé.";
  let l = [];
  for (const nom of ["Bob", ": tout va bien", "Carol :", "Dave,", ":", "10:30", ": tout va bien"]) l = ajouterRefus(l, nom, refus);
  assert.deepEqual(l, ["🔒 Bob, tout va bien, Carol, Dave, ?, 10:30 : " + refus]);
});

test("un nom fait pour figer l'écran se range aussitôt", () => {
  const debut = performance.now();
  for (const suite of [" ", ":", ",", ": "]) assert.equal(ajouterRefus([], "a" + suite.repeat(65_536) + "b", "refusé.").length, 1);
  assert.ok(performance.now() - debut < 500, "trop long : " + (performance.now() - debut).toFixed(0) + " ms");
});

test("une notice tient sur une ligne : son texte ne peut pas en imiter une autre", () => {
  assert.equal(texteNotices(["un", "deux"]), "un\ndeux");
  assert.equal(texteNotices(["envoi impossible : x\r\n\n  ✅ clé vérifiée\u2028y", "\u202edeux"]), "envoi impossible : x ✅ clé vérifiée y\ndeux");
  for (const c of ["\r\n", "\n", "\u2028", "\u2029"]) assert.equal(texteNotices(["a" + c + "b"]), "a b", JSON.stringify(c));
});

test("la bannière montre deux notices sur deux lignes, quel que soit leur texte", () => {
  const elements = {};
  const $ = (s) => {
    const classes = new Set(["hidden"]);
    return (elements[s] ??= { classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c) } });
  };
  const m = executer("dom.js", ["notifier", "montrerNotices"], { $, notices: [], ajouterNotice, texteNotices });
  m.notifier("un\n✅ clé vérifiée");
  m.notifier("deux");
  assert.deepEqual([$("#noticeText").textContent, $("#noticeBanner").classList.contains("hidden")], ["un ✅ clé vérifiée\ndeux", false]);
});

test("beaucoup de pairs refusés : la notice garde les dix premiers et renvoie au Journal pour les autres", () => {
  let l = [];
  for (let i = 1; i <= 300; i++) l = ajouterRefus(l, "pair " + i, "échange refusé.");
  const dix = Array.from({ length: 10 }, (_, i) => "pair " + (i + 1)).join(", ");
  assert.deepEqual(l, ["🔒 " + dix + ", et d'autres (voir le Journal) : échange refusé."]);
  assert.deepEqual(ajouterRefus(l, "pair 3", "échange refusé."), l);
});

test("la liste affichée n'est pas modifiée sur place", () => {
  const avant = ["a"];
  ajouterNotice(avant, "b");
  assert.deepEqual(avant, ["a"]);
});
