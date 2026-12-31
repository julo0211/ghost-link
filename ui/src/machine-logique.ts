// Couche 0 : vérification de ce PC. Sans DOM ni Tauri, pour être testé (tests-ui/).

/** État d'un constat, tel que `machine.rs` le sérialise. */
export type EtatConstat = "ok" | "alerte" | "info" | "inconnu";

/** Un constat de `verifier_machine` : le texte vient de Rust et s'insère par textContent. */
export interface Constat {
  id: string;
  etat: EtatConstat;
  titre: string;
  detail: string;
  conseil: string;
}

/** Rang d'affichage : les alertes d'abord. Un état que l'UI ne connaît pas est rangé comme
 *  « inconnu », jamais comme « ok ». */
const RANG: Record<EtatConstat, number> = { alerte: 0, inconnu: 1, info: 2, ok: 3 };

function rang(etat: string): number {
  return RANG[etat as EtatConstat] ?? RANG.inconnu;
}

/** Copie triée (la liste reçue n'est pas touchée) ; à égalité, l'ordre de Rust est gardé. */
export function trierConstats(constats: readonly Constat[]): Constat[] {
  return constats
    .map((c, i) => ({ c, i }))
    .sort((a, b) => rang(a.c.etat) - rang(b.c.etat) || a.i - b.i)
    .map((x) => x.c);
}

/** Marque d'état montrée devant chaque ligne. */
export function marqueEtat(etat: string): string {
  if (etat === "alerte") return "Alerte";
  if (etat === "info") return "Info";
  if (etat === "ok") return "OK";
  return "Inconnu";
}

function compter(constats: readonly Constat[], etat: EtatConstat): number {
  return constats.filter((c) => (rang(c.etat) === RANG[etat])).length;
}

function pluriel(n: number, un: string, plusieurs: string): string {
  return n + " " + (n > 1 ? plusieurs : un);
}

/** Ligne de synthèse sous la liste. Le compte porte sur les points LUS : un point illisible n'a
 *  pas été vérifié, et « aucune alerte » sur des points illisibles rassurerait à tort. */
export function phraseSynthese(constats: readonly Constat[]): string {
  if (constats.length === 0) return "Aucun point vérifié.";
  const alertes = compter(constats, "alerte");
  const inconnus = compter(constats, "inconnu");
  const lus = constats.length - inconnus;
  if (lus === 0) return "Aucun point n'a pu être lu : vérifie ce PC à la main.";
  const debut = (alertes === 0 ? "Aucune alerte" : pluriel(alertes, "alerte", "alertes")) + " sur " + pluriel(lus, "point lu", "points lus");
  if (inconnus === 0) return debut + ".";
  return debut + " ; " + (inconnus > 1 ? inconnus + " points n'ont pas pu être lus." : "1 point n'a pas pu être lu.");
}

/** La proposition du premier lancement : tant que l'utilisateur n'a pas répondu (`null`, ou
 *  `undefined` pour des réglages écrits avant la couche 0). */
export function montrerOffre(verification: boolean | null | undefined): boolean {
  return verification === null || verification === undefined;
}

/** L'avis UNIQUE du démarrage ; `null` s'il n'y a aucune alerte. */
export function texteAvis(constats: readonly Constat[]): string | null {
  const alertes = compter(constats, "alerte");
  if (alertes === 0) return null;
  return "🛡️ Vérification de ce PC : " + pluriel(alertes, "alerte", "alertes") + ". Détail et corrections dans Réglages → Sécurité → Ce PC.";
}
