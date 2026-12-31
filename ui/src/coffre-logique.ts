// Logique PURE du coffre et de l'appairage (couches 2 et 8) : sans DOM ni Tauri, pour être
// testée par `npm test` sur le JS compilé. Le câblage (modales, bannières) est dans securite.ts.

/** Durée de vie d'un code d'appairage affiché : même valeur que `appairage::VALIDITE` (Rust). */
export const VALIDITE_CODE_MS = 600_000;

/** Attente la plus longue de celui qui saisit le code, en secondes : somme des délais que `net::appairer`
 *  enchaîne (tour avec ce pair, connexion, poignée de main, réponse de l'ami). Un test Rust la recalcule. */
export const APPAIRAGE_MAX_S = 90;

/** Longueur minimale d'une NOUVELLE phrase de passe, en caractères (Rust applique la même). */
export const PHRASE_MIN = 12;

/** Forme canonique d'une phrase : NFC, pour qu'un « é » tapé sur deux claviers (composé ou
 *  e + accent combinant) donne les mêmes octets, donc la même clé. */
export function normaliserPhrase(p: string): string {
  return p.normalize("NFC");
}

/** Contrôle d'une nouvelle phrase avant création du coffre. `null` = acceptable. */
export function verifierNouvellePhrase(p1: string, p2: string): string | null {
  const a = normaliserPhrase(p1);
  const b = normaliserPhrase(p2);
  if (!a.trim()) return "Saisis une phrase de passe.";
  if ([...a].length < PHRASE_MIN) {
    return "Phrase trop courte : " + PHRASE_MIN + " caractères au moins (plusieurs mots, c'est mieux).";
  }
  if (a !== b) return "Les deux saisies diffèrent.";
  return null;
}

/** Temps restant `m:ss`, arrondi vers le haut (0:00 = réellement expiré). */
export function formaterReste(ms: number): string {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
}

export type ModeCoffre = "creer" | "ouvrir" | "illisible" | "plus-recent" | "ouvert";

export interface VueCoffre {
  mode: ModeCoffre;
  titre: string;
  explication: string;
  /** Libellé du bouton principal ; `null` = pas de saisie possible. */
  bouton: string | null;
  /** Deuxième champ (confirmation) affiché. */
  confirmation: boolean;
  /** Bouton « mettre de côté » affiché. */
  deCote: boolean;
  /** Bouton « restaurer ma sauvegarde de secours » affiché (restaurer met le coffre de côté). */
  restaurer: boolean;
  /** Texte de la bannière permanente ; `null` = pas de bannière. */
  banniere: string | null;
  boutonBanniere: string;
}

/** Ce que l'UI montre pour un état du coffre (`coffre_etat`). Un état inconnu est traité comme
 *  verrouillé : jamais comme ouvert. */
export function vueCoffre(etat: string): VueCoffre {
  if (etat === "ouvert") {
    return {
      mode: "ouvert",
      titre: "🔐 Coffre ouvert",
      explication: "Ton coffre est ouvert : tes amis peuvent te joindre.",
      bouton: null,
      confirmation: false,
      deCote: false,
      restaurer: false,
      banniere: null,
      boutonBanniere: "",
    };
  }
  if (etat === "absent") {
    return {
      mode: "creer",
      titre: "🔐 Crée ton coffre",
      explication:
        "Ton identité post-quantique, les clés de tes amis, ta liste d'amis et tes groupes sont gardés dans un coffre chiffré par une phrase de passe " +
        "(et par la puce TPM de ce PC s'il en a une). " +
        "Tant qu'il n'est pas ouvert, tes amis ne peuvent pas te joindre (les sessions par code du moment restent possibles). " +
        "Choisis plusieurs mots, " + PHRASE_MIN + " caractères au moins : elle te sera demandée à chaque lancement. " +
        "Personne ne peut la retrouver pour toi : fais ensuite ta sauvegarde de secours (Réglages → Sécurité), sinon une phrase perdue " +
        "te fait tout perdre : amis et groupes à ajouter de nouveau, et chaque ami devra accepter ta nouvelle clé.",
      bouton: "Créer le coffre",
      confirmation: true,
      deCote: false,
      restaurer: true,
      banniere: "🔐 Pas encore de coffre : tes amis ne peuvent pas te joindre.",
      boutonBanniere: "Créer le coffre",
    };
  }
  if (etat.startsWith("illisible")) {
    const raison = etat.slice("illisible".length).replace(/^:/, "") || "raison inconnue";
    return {
      mode: "illisible",
      titre: "⚠️ Coffre illisible",
      explication:
        "Ton coffre ne peut pas être lu (" + raison + "). Il n'a pas été modifié. " +
        "Si tu as une sauvegarde de secours, restaure-la : tu gardes ton identité, tes amis et tes groupes. " +
        "Sinon, tu peux le mettre de côté (une copie est gardée, rien n'est effacé), puis créer un nouveau coffre. Il partira vide : " +
        "amis et groupes seront à ajouter de nouveau, et chaque ami verra que ta clé a changé et devra l'accepter après avoir comparé les empreintes avec toi, en personne.",
      bouton: null,
      confirmation: false,
      deCote: true,
      restaurer: true,
      banniere: "⚠️ Coffre illisible : tes amis ne peuvent pas te joindre.",
      boutonBanniere: "Voir",
    };
  }
  if (etat === "plus-recent") {
    return {
      mode: "plus-recent",
      titre: "⬆️ Mets ghost link à jour",
      explication:
        "Ton coffre vient d'une version plus récente de ghost link : celle-ci ne sait pas le lire. Il est intact : " +
        "mets ghost link à jour (Réglages → Mises à jour), puis ouvre-le avec ta phrase de passe. " +
        "D'ici là, ta liste d'amis et tes groupes restent cachés.",
      bouton: null,
      confirmation: false,
      deCote: false,
      restaurer: false,
      banniere: "⬆️ Coffre d'une version plus récente : mets ghost link à jour. D'ici là, tes amis ne peuvent pas te joindre.",
      boutonBanniere: "Voir",
    };
  }
  return {
    mode: "ouvrir",
    titre: "🔐 Ouvre ton coffre",
    explication:
      "Saisis ta phrase de passe pour que tes amis puissent te joindre. Tant qu'il est verrouillé, ta liste d'amis et tes groupes restent cachés. " +
      "Phrase perdue, ou puce TPM réinitialisée : restaure ta sauvegarde de secours, ton identité, tes amis et tes groupes reviennent.",
    bouton: "Ouvrir",
    confirmation: false,
    deCote: true,
    restaurer: true,
    banniere: "🔒 Coffre verrouillé : tes amis ne peuvent pas te joindre.",
    boutonBanniere: "Ouvrir le coffre",
  };
}

export interface Badge {
  texte: string;
  titre: string;
  classe: string;
}

/** Badge de sécurité d'un ami (`amis_securite`). `null` : rien à afficher (coffre verrouillé,
 *  statut inconnu de cette version de l'UI). */
export function badgeStatut(statut: string): Badge | null {
  switch (statut) {
    case "appaire":
      return { texte: "appairé", classe: "appaire", titre: "Appairé en personne : sa clé post-quantique est vérifiée." };
    case "epingle":
      return {
        texte: "épinglé",
        classe: "epingle",
        titre: "Clé retenue à la première connexion, jamais vérifiée en personne : appairez-vous (🤝) pour la confirmer.",
      };
    case "inconnu":
      return { texte: "jamais vu", classe: "inconnu", titre: "Pas encore connecté par le tunnel : sa clé sera retenue à la première connexion." };
    case "cle-changee":
      return { texte: "clé changée", classe: "cle-changee", titre: "Sa clé a changé : connexion bloquée jusqu'à ce que vous refassiez l'appairage, ou compariez les empreintes, en personne." };
    default:
      return null;
  }
}

/** Badge d'un membre de groupe resté non relié parce qu'on n'accepte que ses amis appairés. `null` : ce
 *  réglage n'y est pour rien (éteint, membre appairé, clé changée ou coffre fermé, qui ont leur alerte). */
export function badgeEcarte(appairesSeulement: boolean, statut: string | undefined): Badge | null {
  if (!appairesSeulement || (statut !== "epingle" && statut !== "inconnu")) return null;
  return {
    texte: "non appairé",
    classe: "epingle",
    titre: "Pas relié : tu n'acceptes que tes amis appairés (Réglages). Appairez-vous (🤝) pour le relier à tes groupes.",
  };
}

/** Complément de la bannière « X veut se connecter » selon le mode du tunnel. */
export function suffixeMode(mode: string | undefined): string {
  if (mode === "anonyme") return " (code du moment : identité non vérifiée)";
  if (mode === "identifie") return " (identité post-quantique authentifiée)";
  return "";
}
