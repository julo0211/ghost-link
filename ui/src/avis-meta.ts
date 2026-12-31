// Texte de l'avis de nettoyage des métadonnées (événement ghost-meta). Sans DOM ni Tauri, pour
// être testé (tests-ui/avis-meta.test.mjs).

import { uneLigne } from "./libelle.js";

/** Ce qu'une copie nettoyée garde tel quel : éléments sans nettoyeur, parties chiffrées. */
export interface ReserveMeta {
  /** Nombre exact d'éléments gardés tels quels. */
  nombre: number;
  /** Les premiers d'entre eux (liste bornée côté Rust). */
  noms: string[];
  /** Parties protégées par mot de passe, recopiées sans être lues. */
  protege: boolean;
}

/** Charge de l'événement ghost-meta. */
export interface EvenementMeta {
  name: string;
  status: "cleaned" | "skipped" | "failed";
  info?: string | null;
  reserve?: ReserveMeta | null;
  /** Envoi à un groupe : aucun bouton n'arrête un tel envoi. */
  groupe?: boolean;
  /** Image de chat (collée ou glissée, envoyée en ligne) : elle part aussitôt, sans offre. */
  image?: boolean;
}

/** Ligne du Journal, et texte de la bannière quand l'utilisateur doit le voir. */
export interface AvisMeta {
  journal: string;
  bandeau: string | null;
}

/** Un nom vient du document (choisi par son auteur). Le Rust l'a déjà assaini ; on ne s'y fie pas pour l'affichage. */
const LONGUEUR_NOM = 60;

function texteReserve(r: ReserveMeta): string | null {
  const morceaux: string[] = [];
  if (r.nombre > 0) {
    const noms = r.noms.map((n) => uneLigne(n, LONGUEUR_NOM)).join(", ") + (r.nombre > r.noms.length ? "…" : "");
    const quoi = r.nombre === 1 ? "1 élément incorporé" : r.nombre + " éléments incorporés";
    morceaux.push("dans " + quoi + " (" + noms + "), qu'on ne sait pas nettoyer");
  }
  if (r.protege) morceaux.push("dans les parties protégées par mot de passe, qui ne peuvent pas être lues");
  return morceaux.length ? "métadonnées retirées, SAUF " + morceaux.join(" et ") : null;
}

function quoiFaire(p: EvenementMeta): string {
  if (p.image)
    return p.groupe
      ? "Une image de chat part aussitôt vers tous les membres du groupe et ne peut pas être annulée."
      : "Une image de chat part aussitôt et ne peut pas être annulée.";
  return p.groupe
    ? "Un envoi à un groupe ne peut pas être annulé : si ce n'est pas voulu, demande aux membres de refuser le fichier."
    : "Clique « Annuler » dans la zone d'envoi si ce n'est pas voulu.";
}

export function avisMeta(p: EvenementMeta): AvisMeta {
  const nom = uneLigne(p.name, 200);
  if (p.status === "cleaned") {
    const reste = p.reserve ? texteReserve(p.reserve) : null;
    if (!reste) return { journal: "🧹 Métadonnées retirées avant envoi : " + nom, bandeau: null };
    return {
      journal: "⚠️ " + nom + " : " + reste,
      bandeau: "⚠️ « " + nom + " » : " + reste + ". " + quoiFaire(p),
    };
  }
  const info = p.info ? uneLigne(p.info, 300) : "";
  const raison = p.status === "skipped" ? info || "format non pris en charge" : "nettoyage échoué : " + (info || "?");
  return {
    journal: "⚠️ Métadonnées NON retirées (" + raison + ") — fichier envoyé tel quel : " + nom,
    bandeau:
      "⚠️ « " + nom + " » : métadonnées (GPS, auteur, appareil…) NON retirées (" + raison +
      "). " + (p.image ? "L'image sera envoyée telle quelle. " : "Le fichier sera envoyé tel quel. ") + quoiFaire(p),
  };
}
