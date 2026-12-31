// Couche 7 : messages éphémères à l'écran (ui/src/ephemere.ts). Passé le délai, une bulle quitte
// l'écran et le tampon de rejeu des groupes.

import { test } from "node:test";
import assert from "node:assert/strict";
import { CLE_EPHEMERE, DELAIS_EPHEMERE, lireDelai, estExpire, elaguer } from "../ui/js/ephemere.js";

test("le réglage n'accepte que les délais proposés, sinon jamais", () => {
  assert.equal(CLE_EPHEMERE, "ghostlink_ephemere");
  assert.deepEqual([...DELAIS_EPHEMERE], [0, 60, 300, 3600]);
  assert.equal(lireDelai(null), 0, "absent = jamais");
  assert.equal(lireDelai("60"), 60);
  assert.equal(lireDelai("300"), 300);
  assert.equal(lireDelai("3600"), 3600);
  for (const v of ["", "abc", "-60", "61", "1e9", "Infinity", "NaN"]) assert.equal(lireDelai(v), 0, v);
});

/** Même instant sur les deux horloges (cas courant). */
const i = (ms) => ({ mono: ms, mur: ms });

test("une bulle expire au délai exact, pas avant", () => {
  assert.ok(!estExpire(i(1000), i(60_999), 60));
  assert.ok(estExpire(i(1000), i(61_000), 60));
  assert.ok(!estExpire(i(1000), i(10_000_000), 0), "délai 0 = jamais");
  assert.ok(!estExpire(undefined, i(10_000_000), 60), "sans horodatage : on ne touche pas");
  assert.ok(!estExpire({ mono: Number.NaN, mur: Number.NaN }, i(10_000_000), 60));
});

test("la première horloge qui dit « expiré » l'emporte", () => {
  // Veille du PC : l'horloge monotone peut ne pas avancer, l'heure murale, si.
  assert.ok(estExpire(i(1000), { mono: 2000, mur: 1000 + 3_600_000 }, 60));
  // Heure système reculée : l'heure murale ne dit plus rien, la monotone avance toujours.
  assert.ok(estExpire(i(1000), { mono: 61_000, mur: 0 }, 60));
  assert.ok(!estExpire(i(1000), { mono: 2000, mur: 0 }, 60));
  // Une horloge illisible ne bloque pas l'autre.
  assert.ok(estExpire({ mono: Number.NaN, mur: 1000 }, { mono: 0, mur: 61_000 }, 60));
});

test("élaguer garde l'ordre et ce qui n'a pas expiré", () => {
  const l = [{ t: i(0), x: "a" }, { x: "sans" }, { t: i(50_000), x: "b" }, { t: i(70_000), x: "c" }];
  assert.deepEqual(
    elaguer(l, i(120_000), 60).map((m) => m.x),
    ["sans", "c"],
  );
  assert.equal(elaguer(l, i(120_000), 0).length, 4, "jamais : rien n'est retiré");
  assert.equal(l.length, 4, "la liste d'origine n'est pas modifiée");
});
