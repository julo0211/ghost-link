// Tests de la logique pure du coffre et de l'appairage (ui/src/coffre-logique.ts), sans DOM ni
// Tauri. Ils exercent le JS COMPILÉ (ui/js/coffre-logique.js), celui qui est livré.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  verifierNouvellePhrase,
  normaliserPhrase,
  formaterReste,
  vueCoffre,
  badgeEcarte,
  badgeStatut,
  suffixeMode,
  PHRASE_MIN,
} from "../ui/js/coffre-logique.js";

test("une phrase trop courte est refusée, en caractères et non en octets", () => {
  assert.equal(PHRASE_MIN, 12);
  assert.match(verifierNouvellePhrase("court", "court") ?? "", /12/);
  // Onze lettres accentuées = 22 octets en UTF-8, mais 11 caractères : refusé.
  const onze = "é".repeat(11);
  assert.match(verifierNouvellePhrase(onze, onze) ?? "", /12/);
  const douze = "é".repeat(12);
  assert.equal(verifierNouvellePhrase(douze, douze), null);
});

test("les deux saisies doivent être identiques", () => {
  assert.match(verifierNouvellePhrase("cheval batterie agrafe", "cheval batterie agrafes") ?? "", /diff/);
  assert.equal(verifierNouvellePhrase("cheval batterie agrafe", "cheval batterie agrafe"), null);
});

test("une même phrase tapée sur deux claviers (formes NFC et NFD) est la même phrase", () => {
  const composee = "café crème au lait";
  const decomposee = composee.normalize("NFD");
  assert.notEqual(composee, decomposee);
  assert.equal(verifierNouvellePhrase(composee, decomposee), null);
  assert.equal(normaliserPhrase(decomposee), composee);
  // La longueur se juge après normalisation : 12 « é » décomposés font 24 points de code.
  const douzeNfd = "é".repeat(12).normalize("NFD");
  assert.equal(verifierNouvellePhrase(douzeNfd, douzeNfd), null);
});

test("une phrase faite d'espaces est refusée", () => {
  assert.notEqual(verifierNouvellePhrase(" ".repeat(20), " ".repeat(20)), null);
});

test("le compte à rebours du code d'appairage", () => {
  assert.equal(formaterReste(600_000), "10:00");
  assert.equal(formaterReste(61_000), "1:01");
  // Arrondi vers le haut : « 0:00 » ne s'affiche qu'une fois le code réellement expiré.
  assert.equal(formaterReste(59_500), "1:00");
  assert.equal(formaterReste(1), "0:01");
  assert.equal(formaterReste(0), "0:00");
  assert.equal(formaterReste(-5_000), "0:00");
});

test("la vue du coffre suit son état", () => {
  const absent = vueCoffre("absent");
  assert.equal(absent.mode, "creer");
  assert.equal(absent.confirmation, true);
  assert.equal(absent.deCote, false);
  assert.ok(absent.banniere);

  const verrouille = vueCoffre("verrouille");
  assert.equal(verrouille.mode, "ouvrir");
  assert.equal(verrouille.confirmation, false);
  assert.equal(verrouille.deCote, true);
  assert.ok(verrouille.bouton);

  const illisible = vueCoffre("illisible:contenu");
  assert.equal(illisible.mode, "illisible");
  assert.equal(illisible.bouton, null);
  assert.equal(illisible.deCote, true);
  assert.match(illisible.explication, /contenu/);

  const ouvert = vueCoffre("ouvert");
  assert.equal(ouvert.mode, "ouvert");
  assert.equal(ouvert.banniere, null);

  // État inattendu (version plus récente du cœur) : traité comme verrouillé, jamais comme ouvert.
  assert.equal(vueCoffre("bizarre").mode, "ouvrir");
});

test("un coffre d'une version plus récente se met à jour, il ne se remplace pas", () => {
  const v = vueCoffre("plus-recent");
  assert.equal(v.bouton, null, "aucune phrase ne l'ouvrirait");
  assert.equal(v.deCote, false);
  assert.equal(v.restaurer, false, "restaurer le mettrait de côté");
  for (const t of [v.titre, v.explication, v.banniere]) assert.match(t, /[Mm]ets ghost link à jour/);
  assert.match(v.explication, /intact/);
  assert.doesNotMatch(v.explication, /illisible|nouveau coffre/);
  // Les autres états fermés gardent la restauration, l'ouvert non.
  for (const e of ["absent", "verrouille", "illisible:contenu", "bizarre"]) assert.equal(vueCoffre(e).restaurer, true, e);
  assert.equal(vueCoffre("ouvert").restaurer, false);
});

test("couche 7 : les textes disent ce que cache un coffre verrouillé et où est le recours", () => {
  // « Plus tard » cache le graphe social : l'utilisateur doit le savoir avant de choisir.
  assert.match(vueCoffre("verrouille").explication, /amis et tes groupes restent cachés/);
  // Phrase perdue, puce réinitialisée, coffre illisible : la sauvegarde de secours est le recours.
  for (const e of ["absent", "verrouille", "illisible:contenu"]) {
    assert.match(vueCoffre(e).explication, /sauvegarde de secours/, e);
  }
});

test("le badge de sécurité d'un ami", () => {
  assert.equal(badgeStatut("appaire")?.classe, "appaire");
  assert.equal(badgeStatut("epingle")?.classe, "epingle");
  assert.equal(badgeStatut("inconnu")?.classe, "inconnu");
  assert.equal(badgeStatut("cle-changee")?.classe, "cle-changee");
  for (const s of ["appaire", "epingle", "inconnu", "cle-changee"]) {
    const b = badgeStatut(s);
    assert.ok(b && b.texte && b.titre, s);
  }
  // Coffre verrouillé : la bannière du coffre le dit déjà, pas de badge par ami.
  assert.equal(badgeStatut("verrouille"), null);
  assert.equal(badgeStatut("n'importe quoi"), null);
});

test("membre de groupe non relié parce qu'on n'accepte que ses amis appairés : le badge dit pourquoi et quoi faire", () => {
  for (const statut of ["epingle", "inconnu"]) {
    const b = badgeEcarte(true, statut);
    assert.equal(b?.texte, "non appairé");
    assert.equal(b.classe, "epingle", "couleur d'un ami épinglé");
    assert.match(b.titre, /Pas relié.*amis appairés.*🤝/);
    assert.equal(badgeEcarte(false, statut), null, "réglage éteint");
  }
  // Ce réglage n'y est pour rien : appairé, clé changée (elle a sa bannière), coffre fermé, pas un ami.
  for (const statut of ["appaire", "cle-changee", "verrouille", undefined]) assert.equal(badgeEcarte(true, statut), null, String(statut));
});

test("la bannière d'une demande entrante dit si l'identité est authentifiée", () => {
  assert.match(suffixeMode("anonyme"), /non vérifiée/);
  assert.match(suffixeMode("identifie"), /authentifiée/);
  assert.equal(suffixeMode(undefined), "");
  assert.equal(suffixeMode("autre"), "");
});
