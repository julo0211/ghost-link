// Badge « appairé » : vert et lisible dans les quatre habillages et les deux thèmes. Sa couleur suivait
// `--good`, qui est cyan dans deux habillages, dont celui par défaut.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const css = /<style>([\s\S]*?)<\/style>/.exec(readFileSync(new URL("../ui/index.html", import.meta.url), "utf8"))[1].replace(/\/\*[\s\S]*?\*\//g, "");
const regles = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({ selecteurs: m[1].split(",").map((s) => s.trim()), corps: m[2] }));

/** Déclarations d'un corps de règle : nom → valeur. */
const declarations = (corps) => Object.fromEntries([...corps.matchAll(/([\w-]+)\s*:\s*([^;]+)/g)].map((m) => [m[1], m[2].trim()]));

/** Variables posées sur <html> : blocs de même poids, donc le dernier écrit gagne. */
function variables(habillage, theme) {
  const portees = [":root", `[data-skin="${habillage}"]`, `[data-theme="${theme}"]`];
  return Object.assign({}, ...regles.filter((r) => r.selecteurs.some((s) => portees.includes(s))).map((r) => declarations(r.corps)));
}

const hex = (c) => [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16));

function couleur(valeur, vars) {
  const v = valeur.replace(/var\((--[\w-]+)\)/, (_, nom) => vars[nom] ?? "").trim();
  if (/^#[0-9a-f]{3}$/i.test(v)) return hex("#" + [...v.slice(1)].map((x) => x + x).join(""));
  assert.match(v, /^#[0-9a-f]{6}$/i, "couleur illisible pour ce test : " + valeur + " → " + v);
  return hex(v);
}

/** Luminance relative et rapport de contraste (WCAG 2). */
function luminance(rgb) {
  const [r, g, b] = rgb.map((x) => x / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contraste(a, b) {
  const [clair, sombre] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (clair + 0.05) / (sombre + 0.05);
}
function teinte([r, g, b]) {
  const max = Math.max(r, g, b);
  const e = max - Math.min(r, g, b);
  if (e === 0) return -1;
  const t = max === r ? ((g - b) / e) % 6 : max === g ? (b - r) / e + 2 : (r - g) / e + 4;
  return (t * 60 + 360) % 360;
}

test("calcul du contraste et de la teinte : valeurs connues", () => {
  assert.equal(contraste([255, 255, 255], [0, 0, 0]).toFixed(1), "21.0");
  assert.equal(contraste([255, 255, 255], [118, 118, 118]).toFixed(2), "4.54"); // #767676, la limite usuelle
  assert.deepEqual([[255, 0, 0], [0, 255, 0], [0, 255, 255]].map(teinte), [0, 120, 180]);
});

test("badge « appairé » : vert et lisible, quels que soient l'habillage et le thème", () => {
  // Seules comptent les règles qui changent la couleur : une règle de mise en page n'y touche pas.
  const colore = (r) => Object.keys(declarations(r.corps)).some((d) => /^(color|background(-color|-image)?|opacity|filter|mix-blend-mode|-webkit-text-fill-color|all)$/.test(d));
  const visees = regles.filter((r) => r.selecteurs.some((s) => /\.sec-badge(\.appaire)?$/.test(s)) && colore(r));
  assert.equal(visees.length, 2, "une autre règle colore ce badge : la prendre en compte ici");
  const badge = Object.assign({}, ...visees.map((r) => declarations(r.corps)));
  const rates = [];
  for (const habillage of ["spectral", "operateur", "neon", "humain"]) {
    for (const theme of ["dark", "light"]) {
      const vars = variables(habillage, theme);
      const fond = couleur(badge.background, vars);
      const t = teinte(fond);
      const c = contraste(couleur(badge.color, vars), fond);
      if (t < 100 || t > 160 || c < 4.5) rates.push(`${habillage}/${theme} : teinte ${Math.round(t)}°, contraste ${c.toFixed(2)}`);
    }
  }
  assert.deepEqual(rates, []);
});
