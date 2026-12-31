// Ce que chaque commande rend, selon ui/src/tauri.ts, est ce que Rust rend : rien (`void`), une valeur, ou
// une valeur qui peut manquer (`null` pour `Option`). Sans cela, l'interface ignore un retour qu'elle ne
// voit pas dans les types. Les NOMS des commandes, eux, sont comparés par un test de main.rs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const lire = (chemin) => readFileSync(new URL("../" + chemin, import.meta.url), "utf8").replace(/\r\n/g, "\n");

/** Ce qu'une commande rend si elle réussit : "rien", "valeur" ou "valeur ou null". */
const genre = (rien, optionnel) => (rien ? "rien" : optionnel ? "valeur ou null" : "valeur");

function retoursRust() {
  const commande = /#\[tauri::command\]\n(?:#\[.*\]\n)*(?:async )?fn (\w+)\([\s\S]*?\)(?: -> ([^{]+?))? \{\n/g;
  return Object.fromEntries(
    [...lire("src-tauri/src/main.rs").matchAll(commande)].map(([, nom, retour = "()"]) => {
      const reussite = /^Result<([\s\S]+), \w+>$/.exec(retour)?.[1] ?? retour;
      return [nom, genre(reussite === "()", reussite.startsWith("Option<"))];
    }),
  );
}

function retoursTs() {
  const ts = lire("ui/src/tauri.ts");
  const debut = ts.indexOf("export interface Commands {");
  const commandes = ts.slice(debut, ts.indexOf("\n}", debut));
  // Une commande va de son nom, en retrait de deux espaces, jusqu'au nom suivant.
  return Object.fromEntries(
    commandes
      .split(/\n {2}(?=\w+: \{)/)
      .slice(1)
      .map((c) => {
        const retour = /\bret: ([\s\S]+?);? ?\n? *\};/.exec(c.slice(c.lastIndexOf("ret: ")));
        assert.ok(retour, "retour illisible : " + c);
        return [c.slice(0, c.indexOf(":")), genre(retour[1] === "void", retour[1].endsWith("| null"))];
      }),
  );
}

test("le retour de chaque commande est le même dans tauri.ts et dans Rust", () => {
  const rust = retoursRust();
  delete rust.masque_deposer_dev; // réservée aux scénarios de bout en bout : pas offerte à l'interface
  assert.ok(Object.keys(rust).length > 90, "le motif ne trouve plus les commandes : " + Object.keys(rust).length);
  assert.deepEqual(retoursTs(), rust);
});
