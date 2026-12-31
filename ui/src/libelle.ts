// Noms choisis par quelqu'un d'autre (pseudo d'un pair, nom d'un groupe, élément d'un document), rendus affichables.
// Sans DOM ni Tauri, pour être testé (tests-ui/libelle.test.mjs).

/** Retours à la ligne et autres caractères de contrôle, marques et inversions du sens d'écriture. */
const HORS_D_UNE_LIGNE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g;

/** Un début où rien ne se voit : espaces, caractères qu'aucune police ne dessine, ou que Segoe UI dessine vides. */
const DEBUT_INVISIBLE = /^[\s\u2800\u1cbb\u1cbc\p{Default_Ignorable_Code_Point}]+/u;

/** Une seule ligne, lue dans l'ordre, de longueur bornée, vide si rien ne s'y voit. Sinon un nom ajoute une fausse
 *  ligne à la bannière, ou repousse hors de vue l'empreinte qu'une confirmation demande de comparer. */
export function uneLigne(s: string, max: number): string {
  const propre = s.replace(HORS_D_UNE_LIGNE, "").replace(DEBUT_INVISIBLE, "").trimEnd();
  if (propre.length <= max) return propre;
  return propre.slice(0, max).replace(/[\ud800-\udbff]$/, "") + "…"; // jamais la moitié d'un emoji
}

/** Une phrase de l'application, qui peut citer un pair (motif de fermeture, nom de fichier) : une seule ligne aussi.
 *  Les blancs sont pris suite par suite : chercher un retour à la ligne depuis chacun coûte le carré de leur nombre. */
export function ligneCitant(s: string): string {
  return s.replace(/\s+/g, (blancs) => (/[\r\n\u2028\u2029]/.test(blancs) ? " " : blancs)).replace(HORS_D_UNE_LIGNE, "");
}

/** Nom d'une personne. Celui qu'un pair déclare arrive par read_lp16, borné seulement par son préfixe u16 (64 Kio). */
export function clampLabel(s?: string): string {
  return uneLigne(String(s ?? ""), 40);
}

/** Nom d'un groupe, choisi par celui qui l'a créé. */
export function nomDeGroupe(s?: string): string {
  return uneLigne(String(s ?? ""), 100) || "Groupe";
}
