// Champs fichier (#filePath, #groupFilePath) et sélecteur natif. Les champs sont en lecture seule :
// ils montrent le fichier choisi ou glissé, le seul que Rust acceptera d'envoyer.
import { invoke } from "./tauri.js";
import { $, log, notifier } from "./dom.js";
import { cheminsAffiches, cheminChoisi } from "./choix-fichier-logique.js";
/** Affiche `chemin` dans `champ` ("" = vider) et dit à Rust quels fichiers sont affichés : tant
 *  qu'ils le sont, son registre (32 entrées) ne les oublie pas. */
export function afficherFichier(champ, chemin) {
    $(champ).value = chemin;
    const paths = cheminsAffiches($("#filePath").value, $("#groupFilePath").value);
    invoke("fichiers_affiches", { paths }).catch((e) => log("Fichier affiché : " + e));
}
/** Ouvre le sélecteur natif. Rend le chemin choisi, ou null : annulé (sans un mot, ce n'est pas une
 *  erreur) ou échec (dit à l'utilisateur, pas seulement au Journal). */
export async function choisirFichier() {
    try {
        return cheminChoisi(await invoke("choisir_fichier"));
    }
    catch (e) {
        log("Choix de fichier : " + e);
        notifier("📂 Choix de fichier impossible : " + e);
        return null;
    }
}
