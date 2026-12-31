// Couche 7 : messages éphémères À L'ÉCRAN. Passé le délai choisi, une bulle (texte ou image)
// quitte l'écran et le tampon de rejeu des groupes (S.groupMsgs). Ce n'est pas un effacement de
// la mémoire : la WebView peut garder les chaînes jusqu'au passage du ramasse-miettes, et un
// pair peut toujours garder ce qu'il a reçu. Logique pure, testée sous Node.

/** Réglage non sensible (ce n'est pas le carnet) : il reste dans le stockage local. */
export const CLE_EPHEMERE = "ghostlink_ephemere";

/** Délais proposés, en secondes ; 0 = jamais. */
export const DELAIS_EPHEMERE: readonly number[] = [0, 60, 300, 3600];

/** Période du balayage : un message part entre son délai et son délai + 5 s. */
export const PERIODE_BALAYAGE_MS = 5000;

/** Délai enregistré ; toute autre valeur que celles proposées vaut « jamais ». */
export function lireDelai(v: string | null): number {
  const n = Number(v);
  return DELAIS_EPHEMERE.includes(n) ? n : 0;
}

/** Un instant lu sur deux horloges, en millisecondes : `mono` = performance.now() (ne recule pas
 *  quand on règle l'heure, mais peut s'arrêter pendant la veille du PC), `mur` = Date.now()
 *  (avance pendant la veille, mais suit l'heure système). */
export interface Instant {
  mono: number;
  mur: number;
}

function passe(avant: number, apres: number, ms: number): boolean {
  return Number.isFinite(avant) && Number.isFinite(apres) && apres - avant >= ms;
}

/** Expiré dès que L'UNE des deux horloges a vu passer le délai : un message ne reste pas à
 *  l'écran au réveil du PC, ni parce qu'on a reculé l'heure. Sans horodatage : jamais expiré. */
export function estExpire(t: Instant | undefined, maintenant: Instant, delaiS: number): boolean {
  if (!(delaiS > 0) || t === undefined) return false;
  const ms = delaiS * 1000;
  return passe(t.mono, maintenant.mono, ms) || passe(t.mur, maintenant.mur, ms);
}

/** Copie de `liste` sans les éléments expirés, dans le même ordre. */
export function elaguer<T extends { t?: Instant }>(liste: readonly T[], maintenant: Instant, delaiS: number): T[] {
  return liste.filter((m) => !estExpire(m.t, maintenant, delaiS));
}
