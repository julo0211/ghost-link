// Couche 5 : masque jetable. Logique pure (ni DOM, ni Tauri, ni horloge, ni état partagé), testée
// sous Node : les textes de l'interface, ce que montrent la modale, la pastille et les bulles, et la
// lecture des erreurs de Rust. Les préfixes `MASQUE_…:`, les raisons 1 à 9 et les noms de statut et
// d'avis sont un contrat avec Rust (masque/mod.rs, masque/format.rs).

import { normaliserSaisie } from "./secours-logique.js";

/** Statut du masque avec un ami (contrat avec Rust). */
export type StatutMasque =
  | "aucun" | "emission-seule" | "reception-seule" | "complet" | "brule" | "inutilisable" | "inaccessible";
/** Nature d'un avis `ghost-masque` (contrat avec Rust). */
export type QuoiMasque =
  | "attente" | "pret" | "absent" | "inutilisable" | "restauration" | "pair-restaure" | "non-recus" | "manquants"
  | "non-recus-corrige" | "refus" | "refuse-par-l-ami" | "texte-refuse" | "reste-bas" | "etat-bas" | "zone-reemployee"
  | "etat-non-ecrit" | "annonce-non-ecrite" | "export-interrompu" | "coupure" | "session-anonyme" | "session-tardive" | "journal";

/** Textes écrits par l'interface. `{nom}` = le nom de l'ami (surnom local, puis nom du carnet) ; les
 *  autres marqueurs sont remplis par `dire`. */
export const TEXTES = {
  // Modale : état
  titre: "🎭 Masque avec {nom}",
  "etat-aucun":
    "Un masque jetable protège le TEXTE de vos messages même si toute la cryptographie de ghost link était cassée un jour. Chacun crée sa moitié sur une clé USB et la donne à l'autre EN MAIN PROPRE.",
  "etat-aucun-suite": "Crée ta moitié, ou importe celle de {nom} s'il a commencé.",
  "etat-non-appaire": "Appairez-vous d'abord en personne (🤝) : le masque ne s'échange qu'entre amis qui se sont vus.",
  "etat-emission": "Ta moitié est créée. Importe maintenant celle de {nom} (son fichier .glmasque et son code).",
  "etat-reception": "La moitié de {nom} est importée. Crée maintenant la tienne et donne-lui la clé.",
  "etat-complet": "Masque actif avec {nom}.",
  "etat-brule":
    "⚠️ Ton profil a été restauré ou copié : ta moitié d'envoi pour {nom} ne peut plus servir sans risque de réemploi. Elle est désactivée. Ce masque ne peut plus servir : supprimez-le tous les deux et refaites-en un ensemble. Ce blocage peut aussi être provoqué par {nom} lui-même ou par quiconque détient le masque.",
  "etat-inutilisable": "Masque inutilisable : {raison}. Supprime-le puis refaites-en un ensemble.",
  "etat-inaccessible": "Masque momentanément illisible ({raison}) : ferme ghost link et relance-le. Ne le supprime pas.",
  "echec-etat": "État du masque impossible à lire : {e}",
  "echec-liste": "État des masques impossible à lire : {e}",
  "coffre-ferme": "🎭 Ouvre d'abord ton coffre : c'est lui qui garde la clé de tes masques.",
  "tpm-absent":
    "Ton coffre n'est pas protégé par la puce TPM de ce PC. N'installe jamais une copie de ce profil sur un autre PC : une copie du masque utilisée en même temps ferait réemployer le masque et révélerait vos messages.",
  limites:
    "Ce que le masque ne couvre pas : images, fichiers, voix, vidéo, groupes, et le fait que vous vous écrivez. Sur ce PC et sur la clé, il n'est protégé que par un chiffrement ordinaire : un PC ou une clé saisis peuvent le livrer. L'effacement du masque déjà utilisé n'est pas garanti sur un disque SSD.",
  "limites-creation":
    "Ce masque ne survit pas à une réinstallation de Windows ni à une réinitialisation de ton mot de passe Windows par un administrateur. Ne clone jamais ce disque ni cette machine virtuelle tant que le masque sert : deux copies en service réemploieraient le masque. Ne restaure jamais une sauvegarde de ce profil tant qu'un masque sert. Si c'est arrivé, supprime le masque et refaites-en un, même si ghost link n'a rien signalé. Les disques USB que Windows voit comme des disques fixes ne sont pas proposés.",
  "fermer-occupe": "Attends la fin de l'opération en cours.",
  "captures-echec": "⚠️ Réglage des captures d'écran non rétabli : {e}",
  // Créer
  "source-ok":
    "Tirage : générateur du processeur (RDSEED, testé) ⊕ générateur du système. Inconditionnel si au moins l'un des deux est vraiment aléatoire et indépendant de l'autre, ce que ghost link ne peut pas prouver.",
  "source-absente":
    "Le générateur du processeur est absent ou a échoué à ses tests ({raison}). Seul le générateur du système est disponible : le masque serait CALCULATOIRE, pas inconditionnel.",
  "source-echec": "Test du générateur impossible : {e}. Appuie sur ↻ pour recommencer.",
  support: "{cle} ({racine}) · {libre} libres",
  "support-aucun": "Aucune clé USB détectée : branche-la, puis ↻",
  "creation-en-cours": "Création… (quelques secondes)",
  "code-aide":
    "Montre ce code à {nom} : il le tape une seule fois, avec le fichier {fichier} de la clé. Il ne sera plus jamais affiché : perdu, il faut supprimer cette moitié et la recréer. Ne le photographie pas, ne l'envoie à personne. Le fichier ne doit JAMAIS passer par Internet (courriel, messagerie, cloud) : donne la clé de la main à la main. Éjecte la clé (« Retirer le périphérique en toute sécurité ») avant de la retirer.",
  calculatoire: "Ta moitié est CALCULATOIRE : tirée du générateur du système seul, elle n'est pas inconditionnelle.",
  // Importer
  "fichier-depose": "📄 {fichier}",
  "import-sans-fichier": "Glisse d'abord sur cette fenêtre le fichier .glmasque de la clé USB.",
  "import-code-incomplet": "Code incomplet : 28 caractères attendus, en 7 groupes de 4.",
  "import-en-cours": "Import… (quelques secondes)",
  "import-reussi":
    "✅ Moitié de {nom} importée. {effacement} Détruis physiquement la clé USB, ou garde-la sous clé : ni l'effacement ni le formatage ne garantissent qu'une mémoire flash oublie ce fichier.",
  "effacement-fait": "Fichier écrasé puis supprimé de la clé (au mieux : la clé peut en garder une copie interne).",
  "effacement-non-demande": "Fichier laissé sur la clé (tu l'as demandé).",
  "effacement-echec": "Le fichier n'a pas pu être effacé de la clé ({raison}) : efface-le toi-même.",
  "depot-hors-modale":
    "🎭 Pour importer un masque, ouvre d'abord 🎭 à côté du nom de l'ami, puis dépose le fichier dans la fenêtre. Il n'a pas été envoyé.",
  "depot-sans-import": "Rien à importer ici pour {nom}. Le fichier n'a été ni lu ni envoyé.",
  "depot-autre-fichier":
    "« {fichier} » n'est pas un fichier de masque (.glmasque) : il n'a été ni lu ni envoyé. Ferme cette fenêtre pour l'envoyer à un ami.",
  // Réglages, suppression
  reste: "Il te reste {reste}. Zone d'état : environ {annonces} ouvertures de session.",
  "confirmer-exiger":
    "Sans « exiger », un message que le masque ne peut pas protéger partira protégé par le tunnel seul, et un message non protégé de {nom} sera affiché (marqué). Un attaquant qui casserait le tunnel pourrait alors lire ou injecter ces messages. Continuer ?",
  "exiger-coupe": "« Exiger » est coupé avec {nom}.",
  "exiger-remis": "« Exiger » est actif avec {nom}.",
  "confirmer-suppression":
    "Supprimer définitivement le masque avec {nom} ? Il ne pourra pas être réimporté ; vous devrez en refaire un ensemble. Effacement au mieux : un SSD peut garder des traces.",
  supprime: "Masque avec {nom} supprimé.",
  "supprime-mais": "Masque avec {nom} supprimé, mais :",
  // Liste d'amis (infobulles)
  "bouton-ami": "Masque jetable",
  "libelle-aucun": "Masque jetable : aucun avec cet ami",
  "libelle-emission-seule": "Masque jetable : ta moitié est créée, il manque la sienne",
  "libelle-reception-seule": "Masque jetable : sa moitié est importée, il manque la tienne",
  "libelle-complet": "Masque jetable : vos deux moitiés sont là",
  "libelle-brule": "Masque jetable : à supprimer et à refaire ensemble",
  "libelle-inutilisable": "Masque jetable : inutilisable",
  "libelle-inaccessible": "Masque jetable : momentanément illisible",
  // Pastille
  "pastille-attente": "⏳ masque : en attente de l'ami",
  "pastille-brule": "⚠️ masque à refaire",
  "pastille-inutilisable": "⚠️ masque inutilisable",
  "pastille-inaccessible": "⚠️ masque illisible pour l'instant",
  "reste-forme": "{taille} · environ {n} messages",
  "reste-forme-un": "{taille} · environ 1 message",
  "taille-mio": "{n} Mio",
  "taille-kio": "{n} Kio",
  "taille-sous-kio": "moins de 1 Kio",
  "reste-epuise": "épuisé",
  "titre-attente":
    "Vos deux applis échangent l'état du masque. D'ici là, un message texte est refusé, jamais envoyé sans masque.",
  "titre-pret": "Ce qui reste de TA moitié, pour les textes que tu envoies.",
  "titre-epuise": "Ta moitié du masque est épuisée : refaites-en un (🎭 à côté de son nom).",
  // Bulles
  "bulle-masque": "🎭",
  "bulle-non-masque": "non protégé par le masque",
  "bulle-coffre-ferme": "non protégé par le masque (coffre fermé)",
  "bulle-image": "image non protégée par le masque",
  "bulle-marque": "⚠️ état du masque non enregistré : ce message pourrait être rejoué après un redémarrage",
  "bulle-non-lue": "non lu par {nom} (selon son appli)",
  "bulle-refusee": "refusé par {nom} (selon son appli)",
  "manquants-un": "⚠️ 1 message manquant avant celui-ci (perdu, supprimé en route, ou jamais parti)",
  "manquants-plusieurs": "⚠️ {n} messages manquants avant celui-ci (perdus, supprimés en route, ou jamais partis)",
  "ecart-minutes": "envoyé il y a {n} minutes",
  "ecart-heure": "envoyé il y a 1 heure",
  "ecart-heures": "envoyé il y a {n} heures",
  "ecart-jour": "envoyé il y a 1 jour",
  "ecart-jours": "envoyé il y a {n} jours",
  "ecart-futur": "daté du futur par son appli : l'une de vos deux horloges est fausse",
  "autre-session": "Message sous masque de {nom} arrivé après la fin de sa session : non affiché.",
  // Message non envoyé
  "envoi-attente":
    "🎭 Message non envoyé : le masque attend l'échange d'état avec {nom} (quelques secondes après la connexion, jusqu'à 30 s après plusieurs reconnexions rapprochées). Réessaie dans un instant. Si ça dure, {nom} n'a peut-être pas le même masque.",
  "envoi-epuise":
    "🎭 Message non envoyé : ta moitié du masque avec {nom} est épuisée. Refaites un masque (🎭 à côté de son nom).",
  "envoi-brule":
    "🎭 Message non envoyé : ta moitié du masque avec {nom} est désactivée (profil restauré ou copié, ou blocage provoqué par quelqu'un qui détient le masque). Ce masque ne peut plus servir : supprimez-le tous les deux et refaites-en un ensemble.",
  "envoi-trop-long":
    "🎭 Message non envoyé : il dépasse ce qui reste de ta moitié du masque avec {nom} ({taille}). Raccourcis-le, ou refaites un masque.",
  "envoi-inutilisable":
    "🎭 Message non envoyé : masque inutilisable ({raison}). Ouvre 🎭 à côté du nom de {nom} pour savoir quoi faire.",
  "envoi-absent":
    "🎭 Message non envoyé : selon l'appli de {nom}, {raison}. Cet avis n'est pas authentifié : un attaquant peut l'envoyer. Vérifiez en personne.",
  "envoi-ecriture":
    "🎭 Message NON envoyé : l'état du masque n'a pas pu être enregistré ({raison}). Libère de la place ou vérifie le disque, puis réessaie.",
  "envoi-inconnu": "🎭 Message non envoyé : {raison}",
  "envoi-autre": "💬 Message non envoyé : {e}",
  // Raison d'un statut reçu
  "raison-1": "il n'a pas de masque avec toi",
  "raison-2": "vous n'avez pas le même masque",
  "raison-3": "il n'arrive pas à lire son masque",
  "raison-4": "la zone d'état de son masque est épuisée : refaites un masque",
  "raison-5": "son masque est incomplet : il lui manque une des deux moitiés",
  "raison-7":
    "elle n'arrive pas à enregistrer l'état de son masque (disque plein ou en panne ?) ; tant que ça dure, vous ne pouvez pas vous écrire sous masque",
  "raison-9": "son profil a été restauré ou copié : supprimez ce masque tous les deux et refaites-en un ensemble",
  "raison-autre": "il ne peut pas recevoir tes messages sous masque (raison {n})",
  // Avis « absent » (Rust laisse son texte vide : la phrase est composée ici)
  absent:
    "Selon l'appli de {nom}, {raison}. Tes messages texte ne partent pas. (Avis non authentifié : un attaquant peut l'envoyer. Vérifiez en personne.)",
} as const;
export type CleTexte = keyof typeof TEXTES;

/** Ce que la modale montre pour un statut : phrases de `#masqueEtat` et blocs offerts. */
export interface VueMasque {
  phrases: CleTexte[];
  creer: boolean;
  importer: boolean;
  exiger: boolean;
  supprimer: boolean;
}
/** Ce que la pastille de session montre ; `null` = cachée. */
export interface VuePastille {
  classe: "" | "attente" | "ko";
  texte: string;
  titre: string;
}

const MIO = 1048576;
/** Espace insécable, séparateur des milliers. */
const NB = "\u00a0";
/** Raisons d'un statut « absent » qui ont leur phrase (6 et 8 n'arrivent jamais ainsi). */
const RAISONS_DITES = [1, 2, 3, 4, 5, 7, 9];

/** Remplit un gabarit en UNE passe : chaque marqueur est lu dans le gabarit seul, jamais dans une
 *  valeur déjà insérée (un nom ou une raison qui contiendrait `{raison}` ou `{nom}` reste tel quel).
 *  La fonction de remplacement n'interprète pas `$&`. `{nom}` n'est rempli que si `nom` est donné. */
export function dire(cle: CleTexte, valeurs?: Record<string, string>, nom?: string): string {
  const v = valeurs ?? {};
  return TEXTES[cle].replace(/\{(\w+)\}/g, (m: string, k: string) => {
    if (k === "nom") return nom === undefined ? m : nom;
    return Object.prototype.hasOwnProperty.call(v, k) ? v[k] : m;
  });
}

/** Remplace chaque `{nom}` d'un texte déjà rédigé (par Rust, ou par `dire`). Ni expression régulière
 *  ni `replace` : un nom contenant `$&` y serait interprété. */
export function avecNom(texte: string, nom: string): string {
  return texte.split("{nom}").join(nom);
}

/** Entier avec séparateur des milliers (espace insécable). */
function grouper(n: number): string {
  return String(Math.trunc(n)).replace(/\B(?=(\d{3})+(?!\d))/g, NB);
}

/** Trois chiffres significatifs, arrondis vers le bas ; en dessous de 1 000, le nombre tel quel. */
function troisChiffres(n: number): number {
  if (n < 1000) return n;
  const p = 10 ** (String(n).length - 3);
  return Math.floor(n / p) * p;
}

export function libelleMasque(statut: StatutMasque): string {
  return TEXTES[("libelle-" + statut) as CleTexte];
}

/** Ce qui reste d'une moitié. Tout s'arrondit vers le bas : on ne promet jamais plus que ce qui reste. */
export function formaterReste(octets: number, messages: number): string {
  const m = Math.floor(messages);
  if (!(m > 0)) return TEXTES["reste-epuise"];
  let taille: string;
  if (octets >= MIO) {
    const dixiemes = Math.floor((octets * 10) / MIO);
    const dec = dixiemes % 10;
    taille = dire("taille-mio", { n: grouper(Math.floor(dixiemes / 10)) + (dec ? "," + dec : "") });
  } else if (octets >= 1024) {
    taille = dire("taille-kio", { n: grouper(Math.floor(octets / 1024)) });
  } else {
    taille = TEXTES["taille-sous-kio"];
  }
  if (m === 1) return dire("reste-forme-un", { taille });
  return dire("reste-forme", { taille, n: grouper(troisChiffres(m)) });
}

/** Phrase « ce qui reste » de la modale (masque complet), suivie de l'avertissement d'une moitié
 *  calculatoire (qualité 2 ou 4). `annonces` : l'entier tel quel, sans arrondi. */
export function texteResteModale(resteEnvoi: number, messages: number, annonces: number, qualite: number): string {
  const t =
    Math.floor(messages) > 0
      ? dire("reste", { reste: formaterReste(resteEnvoi, messages), annonces: grouper(annonces) })
      : TEXTES["titre-epuise"];
  return qualite === 2 || qualite === 4 ? t + " " + TEXTES.calculatoire : t;
}

/** Code de transfert mis en forme : 28 caractères au plus, en groupes de 4. */
export function normaliserCode(saisie: string): string {
  const s = normaliserSaisie(saisie).slice(0, 28);
  return (s.match(/.{1,4}/g) ?? []).join("-");
}

/** Le code a-t-il la forme attendue ? Son contrôle reste à Rust. */
export function codeComplet(saisie: string): boolean {
  return /^[0-9A-HJKMNP-TV-Z]{28}$/.test(normaliserSaisie(saisie));
}

/** Phrase d'une raison reçue (trame de statut), sous forme de texte. */
function phraseRaison(texte: string): string {
  const t = texte.trim();
  const r = /^\d+$/.test(t) ? Number(t) : NaN;
  if (RAISONS_DITES.includes(r)) return TEXTES[("raison-" + r) as CleTexte];
  return dire("raison-autre", { n: texte });
}

/** Texte d'un refus d'envoi ou d'une erreur de commande. Le préfixe `MASQUE_…:` est un contrat avec
 *  Rust, jamais montré ; un texte sans préfixe est déjà rédigé, `{nom}` y est seulement remplacé. */
export function texteErreurMasque(erreur: string, nom: string): string {
  const m = /^MASQUE_([A-Z_]+):([\s\S]*)$/.exec(erreur);
  if (!m) return avecNom(erreur, nom);
  const prefixe = m[1];
  const reste = m[2];
  switch (prefixe) {
    case "ATTENTE":
      return dire("envoi-attente", {}, nom);
    case "EPUISE":
      return dire("envoi-epuise", {}, nom);
    case "BRULE":
      return dire("envoi-brule", {}, nom);
    case "TROP_LONG": {
      const t = reste.trim();
      const kio = /^\d+$/.test(t) ? Number(t) : 0;
      const taille = kio > 0 && Number.isSafeInteger(kio) ? dire("taille-kio", { n: grouper(kio) }) : TEXTES["taille-sous-kio"];
      return dire("envoi-trop-long", { taille }, nom);
    }
    case "INUTILISABLE":
      return dire("envoi-inutilisable", { raison: avecNom(reste, nom) }, nom);
    case "ECRITURE":
      return dire("envoi-ecriture", { raison: avecNom(reste, nom) }, nom);
    case "ABSENT_CHEZ_L_AMI":
      return dire("envoi-absent", { raison: phraseRaison(reste) }, nom);
    case "COFFRE":
      return TEXTES["coffre-ferme"];
    default:
      // Préfixe inconnu de cette interface : tout est dit, sauf le mot réservé au contrat.
      return dire("envoi-inconnu", { raison: avecNom(erreur.slice("MASQUE_".length), nom) }, nom);
  }
}

/** Phrase de l'avis « absent » (raison reçue de l'appli de l'ami, non authentifiée). */
export function texteAbsent(raison: number, nom: string): string {
  const r = RAISONS_DITES.includes(raison) ? TEXTES[("raison-" + raison) as CleTexte] : dire("raison-autre", { n: String(raison) });
  return dire("absent", { raison: r }, nom);
}

/** Texte de l'effacement du fichier source rendu par `masque_importer`. Une valeur inconnue dit « pas effacé »
 *  plutôt que de supposer qu'il l'est. */
export function texteEffacement(effacement: string): string {
  if (effacement === "fait") return TEXTES["effacement-fait"];
  if (effacement === "non-demande") return TEXTES["effacement-non-demande"];
  const prefixe = "impossible:";
  const raison = effacement.startsWith(prefixe) ? effacement.slice(prefixe.length) : effacement;
  return dire("effacement-echec", { raison });
}

export function texteManquants(n: number): string {
  return n === 1 ? TEXTES["manquants-un"] : dire("manquants-plusieurs", { n: grouper(n) });
}

/** Écart entre l'heure d'envoi écrite par l'appli de l'ami et cette horloge ; `null` sous dix minutes. */
export function ecartHorodatage(envoyeLe: number, maintenant: number): string | null {
  const d = maintenant - envoyeLe;
  if (!Number.isFinite(d) || Math.abs(d) <= 600_000) return null;
  if (d < 0) return TEXTES["ecart-futur"];
  const minutes = Math.floor(d / 60_000);
  if (minutes < 60) return dire("ecart-minutes", { n: grouper(minutes) });
  const heures = Math.floor(minutes / 60);
  if (heures < 24) return heures === 1 ? TEXTES["ecart-heure"] : dire("ecart-heures", { n: grouper(heures) });
  const jours = Math.floor(heures / 24);
  return jours === 1 ? TEXTES["ecart-jour"] : dire("ecart-jours", { n: grouper(jours) });
}

/** États où Rust protège ou refuse le texte avec cet ami. */
export function compteCommeMasque(statut: StatutMasque): boolean {
  return statut === "complet" || statut === "brule" || statut === "inutilisable" || statut === "inaccessible";
}

/** Une bulle partie ou reçue doit-elle dire qu'elle n'est pas protégée par le masque ? */
export function doitMarquerNonMasque(
  protection: "masque" | "tunnel" | "sans" | "tunnel-seul",
  aDesMasques: boolean,
  coffreVerrouille: boolean,
): boolean {
  if (protection === "masque") return false;
  if (protection === "tunnel-seul") return true;
  return aDesMasques || coffreVerrouille;
}

/** Blocs de la modale selon le statut et l'appairage. Un masque existant se consulte et se supprime
 *  toujours, sauf s'il est momentanément illisible ; rien ne s'échange sans appairage. */
export function vueMasque(statut: StatutMasque, appaire: boolean): VueMasque {
  const v: VueMasque = { phrases: [], creer: false, importer: false, exiger: false, supprimer: false };
  switch (statut) {
    case "aucun":
      v.phrases = ["etat-aucun", appaire ? "etat-aucun-suite" : "etat-non-appaire"];
      v.creer = appaire;
      v.importer = appaire;
      break;
    case "emission-seule":
      v.phrases = appaire ? ["etat-emission"] : ["etat-emission", "etat-non-appaire"];
      v.importer = appaire;
      v.supprimer = true;
      break;
    case "reception-seule":
      v.phrases = appaire ? ["etat-reception"] : ["etat-reception", "etat-non-appaire"];
      v.creer = appaire;
      v.supprimer = true;
      break;
    case "complet":
      v.phrases = ["etat-complet"];
      v.exiger = true;
      v.supprimer = true;
      break;
    case "brule":
      v.phrases = ["etat-brule"];
      v.supprimer = true;
      break;
    case "inutilisable":
      v.phrases = ["etat-inutilisable"];
      v.supprimer = true;
      break;
    case "inaccessible":
      v.phrases = ["etat-inaccessible"];
      break;
  }
  return v;
}

/** Pastille de la session affichée. `envoi` : dernier avis d'échange d'état reçu pour cette session. */
export function vuePastille(
  statut: StatutMasque | null,
  envoi: "attente" | "pret" | null,
  octets: number,
  messages: number,
): VuePastille | null {
  switch (statut) {
    case "brule":
    case "inutilisable":
    case "inaccessible":
      return { classe: "ko", texte: TEXTES[("pastille-" + statut) as CleTexte], titre: libelleMasque(statut) };
    case "complet":
      if (envoi !== "pret") return { classe: "attente", texte: TEXTES["pastille-attente"], titre: TEXTES["titre-attente"] };
      if (Math.floor(messages) > 0) return { classe: "", texte: "🎭 " + formaterReste(octets, messages), titre: TEXTES["titre-pret"] };
      return { classe: "attente", texte: "🎭 " + TEXTES["reste-epuise"], titre: TEXTES["titre-epuise"] };
    default:
      return null;
  }
}
