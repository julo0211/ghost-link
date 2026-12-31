// Vote d'exclusion et appel en cours : départ d'office sur l'effectif TOTAL (exclus compris), avis donné
// pendant l'appel, retrait et réadmission dans l'appel en cours, nettoyage au départ.
// Logique pure dans ui/src/exclusion-logique.ts ; câblage vérifié sur le code COMPILÉ ui/js/groups.js
// (celui qui part), sur le modèle de choix-fichier.test.mjs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  enregistrerVote,
  voixVivantes,
  denominateur,
  verdictExclusion,
  texteAvisExclusion,
  effectifTotal,
} from "../ui/js/exclusion-logique.js";
import { executer } from "./js-compile.mjs";

const groupsJs = readFileSync(new URL("../ui/js/groups.js", import.meta.url), "utf8");

/** Corps d'une fonction de groups.js (accolades équilibrées, sans analyse des chaînes : suffisant ici). */
function corps(nom) {
  const debut = groupsJs.indexOf("function " + nom + "(");
  assert.ok(debut >= 0, "fonction " + nom + " absente de groups.js");
  const ouvre = groupsJs.indexOf("{", groupsJs.indexOf(")", debut));
  let n = 0;
  for (let i = ouvre; i < groupsJs.length; i++) {
    if (groupsJs[i] === "{") n++;
    else if (groupsJs[i] === "}" && --n === 0) return groupsJs.slice(ouvre, i + 1);
  }
  assert.fail("corps de " + nom + " non fermé");
}

/** Dépouillement comme groups.ts depouiller : un tour de vote neuf, la vue en ligne, l'effectif total. */
function depouiller({ votants, cibleEstMoi, enLigne, membres, exclus }) {
  const votes = {};
  for (const v of votants) enregistrerVote(votes, v, 0);
  const voix = voixVivantes(votes, 0);
  const denom = denominateur(undefined, enLigne, voix);
  return verdictExclusion({ cibleEstMoi, voix, denom: denom ?? enLigne, totalMembres: effectifTotal(membres, exclus) });
}

test("po_b2 deux complices qui excluent d'abord les membres invisibles ne me font pas quitter le groupe", () => {
  // Groupe de six : moi, A et B (mes seuls amis en ligne), C, D et E (invisibles chez moi).
  let membres = ["A", "B", "C", "D", "E"];
  const exclus = new Set();
  for (const cible of ["C", "D", "E"]) {
    const v = depouiller({ votants: ["A", "B"], cibleEstMoi: false, enLigne: 3, membres, exclus });
    assert.equal(v.action, "exclure", "exclusion consultative d'un autre : inchangée");
    membres = membres.filter((c) => c !== cible); // applyKick : retiré du roster, tombstone posé
    exclus.add(cible);
  }
  const v = depouiller({ votants: ["A", "B"], cibleEstMoi: true, enLigne: 3, membres, exclus });
  assert.equal(v.action, "avis", "des exclusions décidées sur ma vue partielle ne doivent pas abaisser la barre : " + JSON.stringify(v));
  assert.equal(v.quorum, 4, "60 % des six membres connus");
});

test("po_b2 effectif total : membres et exclus réunis, moi compris, sans doublon", () => {
  assert.equal(effectifTotal(["A", "B"], new Set()), 3);
  assert.equal(effectifTotal(["A", "B"], new Set(["C", "A"])), 4);
  assert.equal(effectifTotal([], []), 1);
});

test("po_r1 l'avis dit qu'on est peut-être déjà coupé de l'appel en cours de ce groupe", () => {
  const enAppel = texteAvisExclusion(2, "Amis", true);
  assert.match(enAppel, /appel/, enAppel);
  assert.match(enAppel, /n'entend|ne t'entend|plus/, enAppel);
  assert.doesNotMatch(texteAvisExclusion(2, "Amis", false), /appel/);
});

test("po_r1 câblage : l'avis connaît l'appel en cours du groupe", () => {
  const appels = groupsJs.match(/texteAvisExclusion\([^)]*\)/g) || [];
  assert.ok(appels.length >= 2, "texteAvisExclusion n'est plus appelé");
  for (const a of appels) assert.equal(a.split(",").length, 3, "appel sans l'état de l'appel en cours : " + a);
  assert.match(corps("montrerAvisExclusion"), /retirerDeLAppel\(/, "l'avis doit savoir si CE groupe est en appel");
});

test("po_b3 câblage : exclusion et réinvitation touchent l'appel en cours", () => {
  assert.match(corps("applyKick"), /retirerExcluDeLAppel\(g, target\)/);
  assert.match(corps("addMembersToGroup"), /readmettreDansLAppel\(/);
  assert.match(corps("tallyKick"), /depouiller\(g, target\)/);
  assert.match(corps("depouiller"), /effectifTotal\(g\.members, kickedSet\(g\.id\)\)/);
  assert.match(corps("retirerExcluDeLAppel"), /group_call_exclude", \{ peer: target, excluded: true \}/);
  assert.match(corps("readmettreDansLAppel"), /group_call_exclude", \{ peer, excluded: false \}/);
  assert.match(corps("readmettreDansLAppel"), /group_call_sync/);
});

/** Deux groupes, « g » (ouvert, en appel) et « h », avec tout ce qu'un départ doit nettoyer. */
function deuxGroupes() {
  const pour = (x) => ({ g: x("g"), h: x("h") });
  const garde = new Map([
    ["groupes", JSON.stringify(["g", "h"].map((id) => ({ id, name: id, members: ["A", "B"] })))],
    ["ghostlink_pinv", JSON.stringify(["g", "h"].map((gid) => ({ member: "D", gid, name: gid, csv: "" })))],
    ["ghostlink_myvotes", JSON.stringify(pour(() => ["B"]))],
  ]);
  const m = {
    gestes: [],
    lu: (cle) => JSON.parse(garde.get(cle)),
    PINV: "ghostlink_pinv",
    S: {
      myCode: "MOI",
      openGroupId: "g",
      inGroupCall: true,
      groupCallId: "g",
      groupMsgs: pour((id) => [{ text: "message de " + id }]),
      voicePresence: pour(() => ({ A: 1 })),
      kickVotes: { "g|MOI": { A: 1, B: 1 }, "h|MOI": { A: 1 } },
    },
    stock: { getItem: (c) => garde.get(c) ?? null, setItem: (c, v) => void garde.set(c, v) },
    loadGroups: () => JSON.parse(garde.get("groupes")),
    saveGroups: (g) => void garde.set("groupes", JSON.stringify(g)),
  };
  for (const geste of ["stopGroupCall", "closeGroup", "renderGroups", "oublierAvisExclusion", "log", "notifier"]) {
    m[geste] = (...a) => void m.gestes.push([geste, ...a]);
  }
  return executer(
    "groups.js",
    ["leaveGroupSelf", "quitterGroupe", "kickKey", "loadPInv", "savePInv", "clearPInvGroup", "myVotes", "saveMyVote"],
    m,
  );
}

test("départ d'office : le même nettoyage qu'un départ volontaire, et rien chez l'autre groupe", () => {
  for (const depart of ["quitterGroupe", "leaveGroupSelf"]) {
    const m = deuxGroupes();
    m[depart](m.loadGroups()[0], "🚫 exclu");
    assert.deepEqual(m.lu("groupes").map((g) => g.id), ["h"], depart);
    // Sinon l'invitation en attente repart toutes les 60 s, pour un groupe où je ne suis plus.
    assert.deepEqual(m.lu("ghostlink_pinv").map((i) => i.gid), ["h"], depart + " : invitations en attente");
    // Sinon mes anciens votes repartent si l'on me réinvite, contre des membres réadmis depuis.
    assert.deepEqual(m.lu("ghostlink_myvotes"), { h: ["B"] }, depart + " : mes votes");
    assert.deepEqual(Object.keys(m.S.groupMsgs), ["h"], depart + " : messages gardés");
    assert.deepEqual(Object.keys(m.S.voicePresence), ["h"], depart + " : pastilles « dans le vocal »");
    const gestes = m.gestes.map((g) => g[0]);
    for (const geste of ["stopGroupCall", "closeGroup", "renderGroups", "oublierAvisExclusion"]) {
      assert.ok(gestes.includes(geste), depart + " : " + geste);
    }
  }
});

test("départ d'office : les votes contre moi sont oubliés, et c'est dit dans la bannière", () => {
  const m = deuxGroupes();
  m.leaveGroupSelf(m.loadGroups()[0], "🚫 exclu");
  assert.deepEqual(Object.keys(m.S.kickVotes), ["h|MOI"]);
  // Le groupe disparaît de la liste : au seul Journal, l'utilisateur ne saurait pas pourquoi.
  assert.deepEqual(m.gestes.slice(-2).sort(), [["log", "🚫 exclu"], ["notifier", "🚫 exclu"]]);
});

test("po_r3 câblage : un réadmis retrouve ses volumes, comme un pair rattaché sur ghost-mesh-up", () => {
  const g = corps("repousserGains");
  assert.match(g, /group_call_volume/);
  assert.match(g, /applyStreamGain\(peer\)/);
  assert.match(corps("readmettreDansLAppel"), /repousserGains/, "volumes non repoussés après réadmission");
  const meshUp = groupsJs.slice(groupsJs.indexOf('listen("ghost-mesh-up"'));
  assert.match(meshUp.slice(0, 3000), /repousserGains\(peer\)/);
});
