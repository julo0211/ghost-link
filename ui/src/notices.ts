// Notices de la bannière (dom.ts) que l'utilisateur n'a pas encore fermées.

import { ligneCitant } from "./libelle.js";

/** Au-delà, la plus ancienne part : plusieurs notices sont déclenchées par le réseau, un pair bavard
 *  ne doit pas faire grandir la bannière. */
export const MAX_NOTICES = 3;

/** Ajoute une notice à celles encore affichées. Une place unique faisait disparaître la précédente
 *  avant qu'elle soit lue : deux échecs dans la même milliseconde, ou un avis de démarrage (identité,
 *  coffre) suivi d'un autre. */
export function ajouterNotice(affichees: readonly string[], texte: string): string[] {
  return [...affichees.filter((t) => t !== texte), texte].slice(-MAX_NOTICES);
}

/** Le texte de la bannière : une notice par ligne, sans qu'un texte puisse en ajouter une fausse. */
export function texteNotices(affichees: readonly string[]): string {
  return affichees.map(ligneCitant).join("\n");
}

/** Un nom peut contenir ce qui sépare les noms d'une notice, ou la fin de leur liste ; à son bord, il le compléterait.
 *  Pris suite par suite, comme dans `ligneCitant`. */
function sansSeparateur(s: string): string {
  const net = s.replace(/[,:\s]+/g, (suite, debut: number) => {
    if (debut === 0 || debut + suite.length === s.length) return "";
    return /, | : /.test(suite) ? " " : suite;
  });
  return net || "?";
}

/** Allonge de `suite` la notice encore affichée qui commence par `debut`, ou en ajoute une. Pour un résultat
 *  qui arrive membre par membre : une notice par membre chasserait les autres. */
export function completerNotice(affichees: readonly string[], debut: string, suite: string): string[] {
  const element = sansSeparateur(suite);
  const deja = affichees.find((t) => t.startsWith(debut));
  if (deja === undefined) return ajouterNotice(affichees, debut + element);
  if (deja.slice(debut.length).split(", ").includes(element)) return [...affichees];
  return affichees.map((t) => (t === deja ? t + ", " + element : t));
}

/** Pairs nommés dans une notice de refus ; les suivants sont au Journal. Un groupe en compte jusqu'à 64, et un
 *  inconnu change d'identité à volonté. */
const MAX_NOMS = 10;

/** Ajoute le refus d'une connexion, « 🔒 Bob, Carol : pourquoi ». Le même chez plusieurs pairs tient en une notice :
 *  un groupe ne redit pas ses refus (Rust, `dire_une_fois`), une notice par membre chasserait les premiers. */
export function ajouterRefus(affichees: readonly string[], nom: string, pourquoi: string): string[] {
  const refuse = sansSeparateur(nom);
  const debut = "🔒 ";
  const fin = " : " + pourquoi;
  const deja = affichees.find((t) => t.startsWith(debut) && t.slice(t.indexOf(" : ")) === fin);
  const noms = deja === undefined ? [] : deja.slice(debut.length, -fin.length).split(", ");
  if (!noms.includes(refuse)) {
    if (noms.length < MAX_NOMS) noms.push(refuse);
    else noms.splice(MAX_NOMS, 1, "et d'autres (voir le Journal)");
  }
  return ajouterNotice(affichees.filter((t) => t !== deja), debut + noms.join(", ") + fin);
}
