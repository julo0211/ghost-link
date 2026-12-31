// Champs fichier (#filePath, #groupFilePath) et sélecteur natif. Les champs sont en lecture seule :
// ils montrent le fichier choisi ou glissé, le seul que Rust acceptera d'envoyer.

import { invoke } from "./tauri.js";
import { $, log, notifier } from "./dom.js";
import { cheminsAffiches, cheminChoisi } from "./choix-fichier-logique.js";

export type ChampFichier = "#filePath" | "#groupFilePath";

/** Affiche `chemin` dans `champ` ("" = vider) et dit à Rust quels fichiers sont affichés : tant
 *  qu'ils le sont, son registre (32 entrées) ne les oublie pas. */
export function afficherFichier(champ: ChampFichier, chemin: string): void {
  $<HTMLInputElement>(champ).value = chemin;
  const paths = cheminsAffiches($<HTMLInputElement>("#filePath").value, $<HTMLInputElement>("#groupFilePath").value);
  invoke("fichiers_affiches", { paths }).catch((e) => log("Fichier affiché : " + e));
}

/** Ouvre le sélecteur natif. Rend le chemin choisi, ou null : annulé (sans un mot, ce n'est pas une
 *  erreur) ou échec (dit à l'utilisateur, pas seulement au Journal). */
export async function choisirFichier(): Promise<string | null> {
  try {
    return cheminChoisi(await invoke("choisir_fichier"));
  } catch (e) {
    log("Choix de fichier : " + e);
    notifier("📂 Choix de fichier impossible : " + e);
    return null;
  }
}
