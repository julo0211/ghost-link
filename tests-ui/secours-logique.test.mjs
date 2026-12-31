// Couche 7 : vérification de la copie papier d'une sauvegarde de secours (ui/src/secours-logique.ts).
// La saisie suit la même tolérance que Rust (crypto/secours.rs) : minuscules acceptées, O lu 0,
// I et L lus 1, espaces et tirets ignorés.

import { test } from "node:test";
import assert from "node:assert/strict";
import { normaliserSaisie, verifierGroupe, tirerVerifications, raisonCarnetIllisible, GROUPES_PAR_PART } from "../ui/js/secours-logique.js";

test("la saisie est tolérante comme dans Rust", () => {
  assert.equal(normaliserSaisie("ab-cd o1 il"), "ABCD0111");
  assert.equal(normaliserSaisie("  7k9-z  "), "7K9Z");
});

test("un groupe se vérifie par son numéro, à partir de 1", () => {
  const part = "ABCD-EF0H-1JKM";
  assert.ok(verifierGroupe(part, 1, "abcd"));
  assert.ok(verifierGroupe(part, 2, "efoh"), "O tapé pour 0");
  assert.ok(verifierGroupe(part, 3, "ljkm"), "L tapé pour 1");
  assert.ok(!verifierGroupe(part, 2, "abcd"));
  assert.ok(!verifierGroupe(part, 0, "abcd"));
  assert.ok(!verifierGroupe(part, 4, ""));
});

test("une vérification par part, numéro tiré entre 1 et 29", () => {
  assert.equal(GROUPES_PAR_PART, 29);
  assert.deepEqual(tirerVerifications(3, () => 0), [1, 1, 1]);
  assert.deepEqual(tirerVerifications(3, () => 0.99999), [29, 29, 29]);
  const vus = new Set(tirerVerifications(200, Math.random));
  for (const n of vus) assert.ok(n >= 1 && n <= 29, String(n));
});

test("un carnet de secours illisible se distingue de toute autre erreur de restauration", () => {
  assert.equal(raisonCarnetIllisible("CARNET_ILLISIBLE:carnet de secours abîmé"), "carnet de secours abîmé");
  assert.equal(raisonCarnetIllisible("CARNET_ILLISIBLE:lecture impossible (a:b)"), "lecture impossible (a:b)");
  assert.equal(raisonCarnetIllisible("part 1 : faute de frappe"), null);
  assert.equal(raisonCarnetIllisible("erreur : CARNET_ILLISIBLE:x"), null, "le préfixe, pas une sous-chaîne");
  assert.equal(raisonCarnetIllisible(new Error("x")), null);
});
