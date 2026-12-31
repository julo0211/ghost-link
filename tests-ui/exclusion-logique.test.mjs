// Vote d'exclusion (ui/src/exclusion-logique.ts) : auto-exclusion sur 60 % de TOUS les membres,
// avis sinon, votes périmés, dénominateur qui ne baisse pas, retrait de l'appel en cours.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  KICK_TTL,
  quorumDe,
  enregistrerVote,
  voixVivantes,
  denominateur,
  verdictExclusion,
  texteAvisExclusion,
  AvisParTour,
  retirerDeLAppel,
  aReadmettre,
} from "../ui/js/exclusion-logique.js";

/** Rejoue un dépouillement comme tallyKick : votes enregistrés, dénominateur mémorisé, verdict. */
function depouiller({ votants, cibleEstMoi, enLigne, totalMembres, t = 0, denomPrecedent }) {
  const votes = {};
  for (const v of votants) enregistrerVote(votes, v, t);
  const voix = voixVivantes(votes, t);
  const denom = denominateur(denomPrecedent, enLigne, voix);
  return verdictExclusion({ cibleEstMoi, voix, denom: denom ?? enLigne, totalMembres });
}

test("po_g groupe de six : deux complices, seuls amis en ligne, ne me font pas quitter le groupe", () => {
  // Je vois en ligne : moi + les deux complices (mes seuls amis du groupe). 2 voix sur 3 en ligne
  // = 60 % de MA vue, mais 2 sur 6 membres seulement.
  const v = depouiller({ votants: ["A", "B"], cibleEstMoi: true, enLigne: 3, totalMembres: 6 });
  assert.equal(v.action, "avis", "le groupe est gardé et un avis le dit : " + JSON.stringify(v));
  // Il faut 4 voix sur 6 (60 % de tous les membres, moi compris) pour partir d'office.
  assert.equal(depouiller({ votants: ["A", "B", "C"], cibleEstMoi: true, enLigne: 4, totalMembres: 6 }).action, "avis");
  assert.equal(depouiller({ votants: ["A", "B", "C"], cibleEstMoi: true, enLigne: 6, totalMembres: 6 }).action, "attendre");
  assert.equal(depouiller({ votants: ["A", "B", "C", "D"], cibleEstMoi: true, enLigne: 6, totalMembres: 6 }).action, "quitter");
  // Pour exclure un AUTRE membre, la règle des en-ligne ne change pas (exclusion consultative).
  assert.equal(depouiller({ votants: ["A", "B"], cibleEstMoi: false, enLigne: 3, totalMembres: 6 }).action, "exclure");
});

test("po_g groupe de trois : deux voix suffisent à me faire quitter, une seule jamais", () => {
  assert.equal(depouiller({ votants: ["A", "B"], cibleEstMoi: true, enLigne: 3, totalMembres: 3 }).action, "quitter");
  assert.equal(depouiller({ votants: ["A"], cibleEstMoi: true, enLigne: 3, totalMembres: 3 }).action, "attendre");
  assert.equal(depouiller({ votants: ["A"], cibleEstMoi: true, enLigne: 2, totalMembres: 3 }).action, "attendre", "plancher à 2");
});

test("po_g les votes périmés ne comptent plus et ouvrent un nouveau tour", () => {
  const votes = {};
  assert.equal(enregistrerVote(votes, "A", 0), true, "premier vote : nouveau tour");
  assert.equal(enregistrerVote(votes, "B", 1000), false);
  assert.equal(voixVivantes(votes, 1000), 2);
  const tard = KICK_TTL + 1001;
  assert.equal(voixVivantes(votes, tard), 0, "les deux votes ont plus de 5 min");
  assert.equal(enregistrerVote(votes, "C", tard), true, "plus aucun vote vivant : nouveau tour");
  assert.deepEqual(Object.keys(votes), ["C"]);
  const v = verdictExclusion({ cibleEstMoi: true, voix: voixVivantes(votes, tard), denom: 3, totalMembres: 3 });
  assert.equal(v.action, "attendre");
});

test("po_g le dénominateur mémorisé ne baisse pas tant que des votes courent", () => {
  // Vote entamé à 6 en ligne, puis la salle se vide à 3 : la barre reste à 4.
  let d = denominateur(undefined, 6, 1);
  assert.equal(d, 6);
  d = denominateur(d, 3, 2);
  assert.equal(d, 6);
  assert.equal(verdictExclusion({ cibleEstMoi: false, voix: 2, denom: d, totalMembres: 6 }).action, "attendre");
  assert.equal(verdictExclusion({ cibleEstMoi: true, voix: 2, denom: d, totalMembres: 6 }).action, "attendre");
  // Plus aucun vote vivant : oublié, le tour suivant repart de l'effectif du moment.
  assert.equal(denominateur(d, 3, 0), undefined);
  // Pour moi, un dénominateur mémorisé plus grand que le groupe actuel garde la barre haute : le
  // groupe est passé de 6 à 4 membres pendant le vote, 3 voix (60 % de 4) ne suffisent pas.
  assert.equal(verdictExclusion({ cibleEstMoi: true, voix: 3, denom: 6, totalMembres: 4 }).action, "attendre");
  assert.equal(verdictExclusion({ cibleEstMoi: true, voix: 4, denom: 6, totalMembres: 4 }).action, "quitter");
  assert.equal(quorumDe(6), 4);
  assert.equal(quorumDe(1), 2);
});

test("po_g un seul avis par tour de vote, avec le texte demandé", () => {
  const a = new AvisParTour();
  assert.equal(a.aDonner("g|moi"), true);
  assert.equal(a.aDonner("g|moi"), false, "le même tour ne redonne pas l'avis");
  assert.equal(a.aDonner("h|moi"), true, "un autre groupe a son propre avis");
  a.nouveauTour("g|moi");
  assert.equal(a.aDonner("g|moi"), true, "un nouveau tour le redonne");
  assert.equal(
    texteAvisExclusion(2, "Les amis"),
    "2 membres ont voté ton exclusion du groupe « Les amis ». Certains ne te voient peut-être plus. Tu peux quitter le groupe si tu le veux.",
  );
});

test("po_f un exclu quitte l'appel seulement si c'est CE groupe qui est en appel", () => {
  assert.equal(retirerDeLAppel({ enAppel: true, gidAppel: "g1", gid: "g1" }), true);
  assert.equal(retirerDeLAppel({ enAppel: true, gidAppel: "g2", gid: "g1" }), false, "appel d'un autre groupe : il y reste");
  assert.equal(retirerDeLAppel({ enAppel: false, gidAppel: null, gid: "g1" }), false);
});

test("po_f un membre réinvité pendant l'appel de ce groupe y est réadmis", () => {
  assert.deepEqual(aReadmettre({ enAppel: true, gidAppel: "g1", gid: "g1", nouveaux: ["B", "C"] }), ["B", "C"]);
  assert.deepEqual(aReadmettre({ enAppel: true, gidAppel: "g2", gid: "g1", nouveaux: ["B"] }), []);
  assert.deepEqual(aReadmettre({ enAppel: false, gidAppel: null, gid: "g1", nouveaux: ["B"] }), []);
});
