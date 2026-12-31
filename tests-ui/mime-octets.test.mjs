// Tests du type d'image lu dans les octets (ui/src/mime-octets.ts), sans DOM ni Tauri.
// Couche 9 : le Blob d'une image affichée prend le type de SES octets (sortie de reencodage.rs),
// jamais celui d'une extension ou d'un mime annoncé par un pair.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mimeDepuisOctets } from "../ui/js/mime-octets.js";

const o = (...b) => new Uint8Array(b);

test("PNG, JPEG, GIF et WebP sont reconnus à leurs premiers octets", () => {
  assert.equal(mimeDepuisOctets(o(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)), "image/png");
  assert.equal(mimeDepuisOctets(o(0xff, 0xd8, 0xff, 0xe0)), "image/jpeg");
  assert.equal(mimeDepuisOctets(new TextEncoder().encode("GIF89a")), "image/gif");
  assert.equal(mimeDepuisOctets(new TextEncoder().encode("RIFF\0\0\0\0WEBPVP8L")), "image/webp");
});

test("tout le reste est inconnu, y compris un SVG et des octets trop courts", () => {
  assert.equal(mimeDepuisOctets(new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'/>")), null);
  assert.equal(mimeDepuisOctets(new TextEncoder().encode("RIFF\0\0\0\0WAVE")), null);
  assert.equal(mimeDepuisOctets(o(0x89, 0x50)), null);
  assert.equal(mimeDepuisOctets(o()), null);
});
