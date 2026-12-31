// Files des demandes qui attendent un clic (connexion entrante, offres de fichier). Sans DOM ni
// Tauri, pour être testé (tests-ui/).

/** Délai minimal entre l'apparition d'une demande dans la bannière et un clic qui y répond. */
export const DELAI_CLIC = 600;

export type Prise<T> = { ok: true; item: T } | { ok: false; raison: "vide" | "autre" | "trop-tot" };

/** File d'attente : la bannière montre la tête, et un clic ne répond qu'à elle.
 *
 *  Deux garde-fous. (1) Le clic passe l'id de la demande AFFICHÉE (lu au moment où la bannière a
 *  été peinte) : si la tête a changé entre-temps, il ne répond à rien. (2) Quand la tête change
 *  (nouvelle demande, ou la précédente expirée), un clic dans les DELAI_CLIC ms qui suivent est
 *  refusé : la bannière vient de changer sous le curseur, l'utilisateur visait l'ancienne. */
export class FileConsentement<T extends { id: number }> {
  private items: T[] = [];
  private depuis = 0;

  /** À appeler après toute modification : l'horloge du délai repart si la tête a changé. */
  private noter(avant: T | undefined, maintenant: number): void {
    if (this.items[0] !== avant) this.depuis = maintenant;
  }
  ajouter(item: T, maintenant: number): void {
    const avant = this.items[0];
    this.items.push(item);
    this.noter(avant, maintenant);
  }
  retirer(id: number, maintenant: number): T | undefined {
    const i = this.items.findIndex((x) => x.id === id);
    if (i < 0) return undefined;
    const avant = this.items[0];
    const [r] = this.items.splice(i, 1);
    this.noter(avant, maintenant);
    return r;
  }
  tete(): T | undefined {
    return this.items[0];
  }
  get taille(): number {
    return this.items.length;
  }
  liste(): readonly T[] {
    return this.items;
  }
  vider(): T[] {
    const tout = this.items;
    this.items = [];
    return tout;
  }
  /** Le clic sur la demande `idAffiche` peut-il y répondre ? Ne retire rien (à appeler avant une
   *  confirmation modale, dont la durée ne doit pas tenir lieu de délai). */
  verifier(idAffiche: number | undefined, maintenant: number): Prise<T> {
    const t = this.items[0];
    if (!t) return { ok: false, raison: "vide" };
    if (idAffiche === undefined || t.id !== idAffiche) return { ok: false, raison: "autre" };
    if (maintenant - this.depuis < DELAI_CLIC) return { ok: false, raison: "trop-tot" };
    return { ok: true, item: t };
  }
  /** Retire et rend la demande à laquelle le clic répond, si `verifier` l'accepte. */
  prendre(idAffiche: number | undefined, maintenant: number): Prise<T> {
    const v = this.verifier(idAffiche, maintenant);
    if (!v.ok) return v;
    this.items.shift();
    this.depuis = maintenant;
    return v;
  }
}

/** Pourquoi un fichier accepté n'arrivera pas (net.rs, `attendre_les_octets` et `verifier_le_recu`). */
export type RaisonArret = "expediteur" | "coupure" | "inactivite" | "ecriture" | "corrompu";

/** Ce qu'on en dit. `de` : au groupe, celui qui l'envoyait. Une raison de plus dans net.rs a besoin de son texte ici. */
export function texteReceptionArretee(nom: string, raison: RaisonArret, de?: string): string {
  const quoi = "« " + nom + " »" + (de ? " (de " + de + ")" : "");
  if (raison === "corrompu") return "⚠️ Fichier corrompu (intégrité invalide), rejeté : " + quoi + ".";
  const pourquoi = {
    expediteur: "l'expéditeur a arrêté l'envoi. Demande-lui",
    coupure: "la connexion s'est coupée. Demande-lui",
    inactivite: "plus rien n'arrivait depuis 5 minutes. Demande-lui",
    ecriture: "ce PC n'a pas pu l'enregistrer (disque plein ou débranché ?). Vérifie le dossier de réception, puis demande-lui",
  }[raison];
  return "⌛ Réception de " + quoi + " abandonnée : " + pourquoi + " de le renvoyer.";
}

/** Ce qu'on dit quand un clic n'a répondu à rien (leçon n° 7 : jamais en silence). */
export function texteClicRefuse(raison: "vide" | "autre" | "trop-tot"): string {
  if (raison === "vide") return "Cette demande n'attend plus de réponse.";
  return "La demande affichée vient de changer : relis-la, puis clique de nouveau.";
}

/** Ce qu'on dit d'une offre de fichier retirée sans que l'utilisateur l'ait refusée : il la voyait
 *  encore, ou vient de cliquer « Accepter ». Sans le nom du fichier, qui va au Journal : un pair qui
 *  part avec seize offres en attente chasserait les autres notices. */
export function texteOffrePerdue(de: string): string {
  return (
    "⌛ Un fichier proposé par " + de + " n'attend plus de réponse (délai écoulé, envoi annulé ou connexion coupée). " +
    "Pour le recevoir, demande-lui de le renvoyer."
  );
}
