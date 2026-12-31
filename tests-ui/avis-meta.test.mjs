// Avis de nettoyage des métadonnées (ui/src/avis-meta.ts) : ce que la bannière et le Journal disent.

import { test } from "node:test";
import assert from "node:assert/strict";
import { avisMeta } from "../ui/js/avis-meta.js";

const reserve = (nombre, noms, protege = false) => ({ nombre, noms, protege });

test("t19_d5 : tous les éléments non nettoyés sont comptés et nommés", () => {
  const a = avisMeta({ name: "rapport.docx", status: "cleaned", info: null, reserve: reserve(2, ["oleObject1.bin", "image7.tiff"]) });
  assert.match(a.bandeau, /SAUF dans 2 éléments incorporés \(oleObject1\.bin, image7\.tiff\)/);
  assert.match(a.journal, /SAUF dans 2 éléments incorporés/);
});

test("t19_d5 : un seul élément, au singulier", () => {
  const a = avisMeta({ name: "r.docx", status: "cleaned", reserve: reserve(1, ["oleObject1.bin"]) });
  assert.match(a.bandeau, /SAUF dans 1 élément incorporé \(oleObject1\.bin\)/);
});

test("t19_d5 : la liste est bornée, le compte reste exact", () => {
  const a = avisMeta({ name: "r.docx", status: "cleaned", reserve: reserve(7, ["a", "b", "c", "d", "e"]) });
  assert.match(a.bandeau, /SAUF dans 7 éléments incorporés \(a, b, c, d, e…\)/);
});

test("t19_d5 : une réserve vide n'est pas un avertissement", () => {
  const a = avisMeta({ name: "r.docx", status: "cleaned", reserve: reserve(0, []) });
  assert.equal(a.bandeau, null);
  assert.match(a.journal, /Métadonnées retirées/);
  assert.equal(avisMeta({ name: "r.docx", status: "cleaned", reserve: null }).bandeau, null);
});

test("t19_d3 : un document protégé par mot de passe est signalé", () => {
  const a = avisMeta({ name: "secret.odt", status: "cleaned", reserve: reserve(0, [], true) });
  assert.ok(a.bandeau, "l'utilisateur doit le voir");
  assert.match(a.bandeau, /mot de passe/);
  assert.doesNotMatch(a.bandeau, /0 élément/);
});

test("t19_d12 : un nom d'élément ne peut pas ajouter de ligne à la bannière", () => {
  const a = avisMeta({ name: "r.docx", status: "cleaned", reserve: reserve(1, ["x).\nghost link : session expirée\u202e" + "A".repeat(200)]) });
  assert.doesNotMatch(a.bandeau, /[\n\r\u202a-\u202e\u2066-\u2069]/);
  const b = avisMeta({ name: "r.docx", status: "failed", info: "élément intégré trop volumineux : x\nghost link : faux" });
  assert.doesNotMatch(b.bandeau, /[\n\r]/);
  const c = avisMeta({ name: "a\n.docx" + "x".repeat(9000), status: "cleaned", reserve: reserve(1, ["y".repeat(9000)]) });
  assert.doesNotMatch(c.bandeau + c.journal, /[\n\r]/);
  assert.ok(c.bandeau.length < 600, "un nom de fichier sans fin : " + c.bandeau.length + " caractères");
});

test("t19_d14 : pour un groupe, l'avis ne renvoie pas à un bouton « Annuler » absent", () => {
  for (const p of [
    { name: "d.pptx", status: "cleaned", reserve: reserve(1, ["media1.mp4"]), groupe: true },
    { name: "d.heic", status: "skipped", info: "HEIF", groupe: true },
    { name: "d.docx", status: "failed", info: "x", groupe: true },
  ]) {
    const a = avisMeta(p);
    assert.doesNotMatch(a.bandeau, /Annuler/, p.status);
    assert.match(a.bandeau, /groupe/, p.status);
  }
  const seul = avisMeta({ name: "d.heic", status: "skipped", info: "HEIF", groupe: false });
  assert.match(seul.bandeau, /Annuler/);
});

test("image de chat : l'avis ne propose ni « Annuler » ni un refus qui n'existent pas", () => {
  // Une image collée part aussitôt, sans offre à accepter : ni bouton « Annuler » chez soi, ni
  // refus possible chez les membres d'un groupe. Charges telles que les émet clean_inline_img.
  for (const groupe of [true, false]) {
    for (const p of [
      { name: "photo.jpg", status: "skipped", info: "format", groupe, image: true },
      { name: "photo.jpg", status: "failed", info: "x", groupe, image: true },
    ]) {
      const a = avisMeta(p);
      assert.doesNotMatch(a.bandeau, /Annuler/, `${p.status} groupe=${groupe}`);
      assert.doesNotMatch(a.bandeau, /refuser/, `${p.status} groupe=${groupe}`);
      assert.match(a.bandeau, /image/, `${p.status} groupe=${groupe}`);
      assert.match(a.bandeau, /ne peut pas être annulé/, `${p.status} groupe=${groupe}`);
    }
  }
  // Une image nettoyée sans réserve reste un simple message au Journal.
  assert.equal(avisMeta({ name: "photo.jpg", status: "cleaned", groupe: true, image: true }).bandeau, null);
});
