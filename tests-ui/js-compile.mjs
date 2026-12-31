// Aide des tests de câblage : exécute des fonctions du JavaScript COMPILÉ (ui/js, celui qui part) avec
// de faux voisins, sans DOM ni Tauri. Pas un test : `node --test` ne lance que les *.test.mjs.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createContext, runInContext } from "node:vm";

/** Texte d'un module compilé, par exemple "groups.js". */
export function moduleCompile(nom) {
  return readFileSync(new URL("../ui/js/" + nom, import.meta.url), "utf8");
}

/** Texte d'une fonction écrite à la racine d'un module (tsc ferme sa dernière accolade en colonne 0). */
export function fonctionCompilee(module, nom) {
  const m = new RegExp("^(?:export )?((?:async )?function " + nom + "\\([\\s\\S]*?^\\})", "m").exec(moduleCompile(module));
  assert.ok(m, "fonction " + nom + " absente de " + module);
  return m[1];
}

/** Exécute ces fonctions dans `monde`, qui tient lieu de portée du module : il fournit les imports et les
 *  variables qu'elles lisent, et garde ce qu'elles y changent. Un voisin oublié lève une ReferenceError. */
export function executer(module, noms, monde) {
  createContext(monde);
  runInContext('"use strict";\n' + noms.map((n) => fonctionCompilee(module, n)).join("\n"), monde);
  return monde;
}

/** Le gestionnaire qu'un module pose sur un événement Rust, exécutable dans `monde` (voir `executer`). */
export function ecouteur(module, evenement, monde) {
  const m = new RegExp('^ {4}(?:const \\w+ = )?listen\\("' + evenement + '", (\\(\\w*\\) => \\{[\\s\\S]*?^ {4}\\})\\);', "m").exec(moduleCompile(module));
  assert.ok(m, "écouteur de " + evenement + " absent de " + module);
  createContext(monde);
  return runInContext('"use strict";\n(' + m[1] + ")", monde);
}
