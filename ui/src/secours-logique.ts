// Couche 7 : vérifier qu'une sauvegarde de secours a bien été recopiée sur papier (un groupe
// tiré au hasard par part, tapé depuis le papier), et lire les erreurs d'une restauration.
// Logique pure, testée sous Node.

export const GROUPES_PAR_PART = 29;

/** Même tolérance que Rust (crypto/secours.rs) : minuscules acceptées, O lu 0, I et L lus 1,
 *  espaces et tirets ignorés. */
export function normaliserSaisie(s: string): string {
  return s.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
}

/** Le groupe `numero` (à partir de 1) de `part` est-il celui tapé ? */
export function verifierGroupe(part: string, numero: number, saisie: string): boolean {
  if (numero < 1) return false;
  const g = part.split("-")[numero - 1];
  return g !== undefined && g !== "" && normaliserSaisie(saisie) === g;
}

/** Pourquoi le carnet de secours (amis, groupes) trouvé sur ce PC ne se lit pas ; `null` pour toute
 *  autre erreur de `secours_restaurer`. Le préfixe est un contrat avec Rust (`tunnel/etat.rs`). */
export function raisonCarnetIllisible(erreur: unknown): string | null {
  const prefixe = "CARNET_ILLISIBLE:";
  const t = String(erreur);
  return t.startsWith(prefixe) ? t.slice(prefixe.length) : null;
}

/** Un numéro de groupe par part, tiré dans [1, GROUPES_PAR_PART] ; `alea` rend un réel de [0, 1). */
export function tirerVerifications(parts: number, alea: () => number): number[] {
  return Array.from({ length: parts }, () => 1 + Math.min(GROUPES_PAR_PART - 1, Math.floor(alea() * GROUPES_PAR_PART)));
}
