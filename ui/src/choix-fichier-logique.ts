// Choix du fichier à envoyer, sans DOM (testable : tests-ui/choix-fichier.test.mjs).
//
// Un fichier ne part que si l'utilisateur l'a CHOISI (sélecteur natif, commande choisir_fichier) ou
// glissé sur la fenêtre : Rust refuse tout autre chemin (main.rs, chemin_autorise). Les champs
// #filePath et #groupFilePath ne font plus que montrer le fichier choisi.

/** Aide de la zone de dépôt (#drop), à l'affichage comme après une déconnexion. */
export const AIDE_DEPOT = "Glisse un fichier ici, ou clique « Choisir un fichier »";

/** Début du texte des champs vides. */
export const AUCUN_FICHIER = "Aucun fichier choisi";

/** Ce que dit un clic sur « Envoyer » sans fichier choisi. */
export const INVITE_CHOIX = "Glisse un fichier sur la fenêtre, ou clique « 📂 Choisir un fichier ».";

/** Chemins que Rust doit garder autorisés : ceux qu'affichent les champs, sans vide ni doublon. */
export function cheminsAffiches(...champs: string[]): string[] {
  const vus: string[] = [];
  for (const c of champs) {
    const t = c.trim();
    if (t && !vus.includes(t)) vus.push(t);
  }
  return vus;
}

/** Réponse de choisir_fichier : le chemin à afficher, ou null si l'utilisateur a annulé (ce n'est
 *  pas une erreur : rien à dire, rien à changer). */
export function cheminChoisi(r: string | null | undefined): string | null {
  return r ? r : null;
}
