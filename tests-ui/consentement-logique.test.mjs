// Files des demandes qui attendent un clic (ui/src/consentement-logique.ts) : un clic ne répond qu'à
// la demande affichée, jamais à une autre arrivée ou passée en tête entre-temps.

import { test } from "node:test";
import assert from "node:assert/strict";
import { FileConsentement, DELAI_CLIC, texteClicRefuse } from "../ui/js/consentement-logique.js";

const T = DELAI_CLIC + 1;

test("po_h deux demandes se croisent : le clic sur A ne répond pas à B", () => {
  const f = new FileConsentement();
  f.ajouter({ id: 1, peer: "A" }, 0);
  const afficheeA = f.tete().id;
  f.ajouter({ id: 2, peer: "B" }, 10);
  assert.equal(f.tete().id, 1, "A reste affichée tant qu'on n'y a pas répondu");
  // A disparaît (délai de 45 s, changement de code) : B passe en tête.
  assert.equal(f.retirer(1, 20)?.peer, "A");
  // Un clic prévu pour A (id lu à son affichage) ne doit pas répondre à B.
  const p = f.prendre(afficheeA, 20 + T);
  assert.deepEqual(p, { ok: false, raison: "autre" });
  assert.equal(f.taille, 1, "B attend toujours");
  assert.equal(f.prendre(2, 20 + T).item?.peer, "B");
  assert.equal(f.taille, 0);
});

test("po_h une demande disparue est retirée, et seulement elle", () => {
  const f = new FileConsentement();
  f.ajouter({ id: 1 }, 0);
  f.ajouter({ id: 2 }, 0);
  f.ajouter({ id: 3 }, 0);
  assert.equal(f.retirer(2, 5)?.id, 2);
  assert.equal(f.retirer(2, 5), undefined, "déjà retirée");
  assert.equal(f.retirer(9, 5), undefined, "inconnue");
  assert.equal(f.tete().id, 1, "la demande affichée ne bouge pas quand une autre disparaît");
  assert.equal(f.taille, 2);
});

test("po_i un clic trop proche de l'apparition de la demande n'y consent pas", () => {
  const f = new FileConsentement();
  f.ajouter({ id: 1 }, 1000);
  assert.deepEqual(f.prendre(1, 1000 + DELAI_CLIC - 1), { ok: false, raison: "trop-tot" });
  assert.equal(f.taille, 1, "rien n'est consommé");
  // La tête change sous le curseur (A refusée par l'expéditeur, B apparaît) : le délai repart.
  f.ajouter({ id: 2 }, 1100);
  assert.equal(f.tete().id, 1, "une arrivée en queue ne change pas la tête affichée");
  f.retirer(1, 5000);
  assert.deepEqual(f.prendre(2, 5000 + 100), { ok: false, raison: "trop-tot" });
  assert.equal(f.prendre(2, 5000 + T).ok, true);
});

test("po_i une arrivée en queue ne retarde pas le clic sur la demande affichée", () => {
  const f = new FileConsentement();
  f.ajouter({ id: 1 }, 0);
  f.ajouter({ id: 2 }, 5000);
  assert.equal(f.prendre(1, 5000 + 10).ok, true, "la tête n'a pas changé : pas de délai à refaire");
});

test("po_i file vide, ou rien d'affiché : aucun consentement", () => {
  const f = new FileConsentement();
  assert.deepEqual(f.prendre(1, T), { ok: false, raison: "vide" });
  f.ajouter({ id: 1 }, 0);
  assert.deepEqual(f.prendre(undefined, T), { ok: false, raison: "autre" });
  assert.deepEqual(f.vider().map((x) => x.id), [1]);
  assert.equal(f.taille, 0);
});

test("po_i vérifier avant une confirmation ne consomme rien, et chaque refus se dit", () => {
  const f = new FileConsentement();
  f.ajouter({ id: 7 }, 0);
  assert.deepEqual(f.verifier(7, 10), { ok: false, raison: "trop-tot" });
  assert.equal(f.verifier(7, T).ok, true);
  assert.equal(f.taille, 1, "verifier ne retire pas");
  assert.equal(f.prendre(7, T).ok, true);
  for (const r of ["vide", "autre", "trop-tot"]) assert.ok(texteClicRefuse(r).length > 10, r);
});
