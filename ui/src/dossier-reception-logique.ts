// Dossier de réception, sans DOM (testable : tests-ui/dossier-reception.test.mjs).
//
// Le dossier se choisit dans la boîte NATIVE de choix de dossier (commande choisir_dossier_reception) :
// la vue n'envoie plus aucun chemin de dossier à Rust (juger un \\hôte\partage tapé dans la vue
// contactait l'hôte en SMB). #setDir, en lecture seule, ne fait que montrer le dossier courant.

/** Bouton qui ouvre la boîte (#btnSaveDir, id gardé). */
export const BOUTON_CHOISIR_DOSSIER = "📂 Choisir un dossier";

/** Bouton de retour au dossier par défaut (#btnResetDir). */
export const BOUTON_DOSSIER_PAR_DEFAUT = "Par défaut";

/** Réponse de choisir_dossier_reception : le dossier enregistré, à afficher, ou null si
 *  l'utilisateur a annulé (ce n'est pas une erreur : rien à dire, rien à changer). */
export function dossierChoisi(r: string | null | undefined): string | null {
  return r ? r : null;
}
