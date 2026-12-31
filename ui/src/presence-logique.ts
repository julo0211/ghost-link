// Couche 6 : présence vérifiée à la demande. Sans DOM ni Tauri, pour être testé (tests-ui/).

/** Durée pendant laquelle une présence vérifiée reste affichée quand les sondes automatiques sont
 *  coupées. Au-delà, la pastille redevient « non vérifiée » : un « en ligne » vieux d'une heure
 *  serait un mensonge. */
export const VALIDITE_PRESENCE_MS = 120_000;

/** Codes dont la présence, vérifiée à l'instant `vues[code]` (ms), ne vaut plus à `maintenant`.
 *  Une horloge revenue en arrière (âge négatif) périme aussi : on ne sait plus quand c'était. */
export function presencesPerimees(vues: Record<string, number>, maintenant: number, validite: number = VALIDITE_PRESENCE_MS): string[] {
  return Object.keys(vues).filter((code) => {
    const age = maintenant - vues[code];
    return !(age >= 0 && age < validite);
  });
}

/** Infobulle de la pastille de présence. Sans état : jamais vérifiée, ou vérification périmée. */
export function libellePresence(etat: string | undefined): string {
  if (etat === "online") return "en ligne";
  if (etat === "checking") return "vérification…";
  if (etat === "offline") return "hors ligne";
  return "présence non vérifiée (⟳ pour vérifier)";
}
