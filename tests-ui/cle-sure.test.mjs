// Identifiant de groupe reçu d'un pair (ui/src/cle-sure.ts) : jamais un nom de l'objet de base.

import { test } from "node:test";
import assert from "node:assert/strict";
import { gidRecevable } from "../ui/js/cle-sure.js";

test("po_j un gid « __proto__ », « constructor » ou « toString » est refusé", () => {
  const refuses = ["__proto__", "constructor", "toString", "hasOwnProperty", "valueOf", "__defineGetter__", "isPrototypeOf"];
  assert.deepEqual(refuses.filter((g) => gidRecevable(g)), []);
});

test("po_j un gid vide, trop long, non textuel ou avec des caractères de contrôle est refusé", () => {
  for (const g of ["", "x".repeat(129), "g\u0000", "g\n1", 42, null, undefined, {}, ["g1"]]) {
    assert.equal(gidRecevable(g), false, JSON.stringify(g));
  }
});

test("po_j les gid réels restent acceptés, anciens formats compris", () => {
  for (const g of ["g0123456789abcdef", "1699999999999abc", "lkj3h4-xyz", "x".repeat(128), "Groupe_1"]) {
    assert.equal(gidRecevable(g), true, g);
  }
});

test("po_j un dictionnaire alimenté après ce filtre ne touche jamais l'objet de base", () => {
  const presence = {};
  for (const gid of ["__proto__", "constructor", "g1"]) {
    if (!gidRecevable(gid)) continue;
    const g = (presence[gid] = presence[gid] || {});
    g["c0de"] = 1;
  }
  assert.equal(Object.prototype.c0de, undefined, "Object.prototype pollué");
  assert.deepEqual(Object.keys(presence), ["g1"]);
});
