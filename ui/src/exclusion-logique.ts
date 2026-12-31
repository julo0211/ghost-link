// Vote d'exclusion d'un groupe : règles de dépouillement, sans DOM ni Tauri (testées dans tests-ui/).

/** Un vote vaut 5 minutes. */
export const KICK_TTL = 5 * 60 * 1000;

/** 60 % de l'effectif, plancher à 2 : jamais d'exclusion « solo ». */
export function quorumDe(effectif: number): number {
  return Math.max(2, Math.ceil(0.6 * effectif));
}

/** Retire les votes périmés. */
export function purgerVotes(votes: Record<string, number>, maintenant: number): void {
  for (const v of Object.keys(votes)) if (maintenant - votes[v] > KICK_TTL) delete votes[v];
}

/** Enregistre le vote de `votant`. Rend vrai si c'est le premier vote d'un nouveau tour (aucun vote
 *  vivant avant lui) : le dénominateur mémorisé et l'avis repartent alors de zéro. */
export function enregistrerVote(votes: Record<string, number>, votant: string, maintenant: number): boolean {
  purgerVotes(votes, maintenant);
  const nouveauTour = Object.keys(votes).length === 0;
  votes[votant] = maintenant;
  return nouveauTour;
}

/** Nombre de votes vivants. */
export function voixVivantes(votes: Record<string, number> | undefined, maintenant: number): number {
  if (!votes) return 0;
  return Object.keys(votes).filter((v) => maintenant - votes[v] <= KICK_TTL).length;
}

/** Dénominateur mémorisé : tant que des votes courent, il ne peut que monter (quitter la salle ne
 *  doit jamais abaisser la barre d'un vote entamé). Sans vote vivant, il est oublié (`undefined`). */
export function denominateur(precedent: number | undefined, enLigne: number, voix: number): number | undefined {
  if (voix === 0) return undefined;
  return Math.max(precedent ?? 0, enLigne);
}

export type Action = "exclure" | "quitter" | "avis" | "attendre";
export interface Verdict {
  action: Action;
  voix: number;
  quorum: number;
}

/** Verdict d'un dépouillement. `denom` : membres en ligne mémorisés (ma vue, moi compris) ;
 *  `totalMembres` : tous les membres du groupe, moi compris.
 *
 *  Exclure un AUTRE membre : 60 % des en-ligne (exclusion consultative, inchangée).
 *  M'exclure MOI : je ne vois en ligne que mes amis, donc deux complices dans un groupe de six
 *  atteignaient 60 % de ma vue et me faisaient supprimer le groupe chez moi. Le départ d'office
 *  demande 60 % de TOUS les membres ; 60 % de ma vue seulement ne donne qu'un avis. */
export function verdictExclusion(p: { cibleEstMoi: boolean; voix: number; denom: number; totalMembres: number }): Verdict {
  const qVue = quorumDe(p.denom);
  if (!p.cibleEstMoi) return { action: p.voix >= qVue ? "exclure" : "attendre", voix: p.voix, quorum: qVue };
  // Le dénominateur mémorisé garde son rôle : un groupe qui rétrécit pendant le vote n'abaisse pas la barre.
  const qTous = quorumDe(Math.max(p.totalMembres, p.denom));
  if (p.voix >= qTous) return { action: "quitter", voix: p.voix, quorum: qTous };
  return { action: p.voix >= qVue ? "avis" : "attendre", voix: p.voix, quorum: qTous };
}

/** Effectif pour le départ d'office : membres du groupe ET membres que j'en ai exclus (tombstones),
 *  moi compris. Sans les exclus, deux complices excluaient d'abord, sur ma vue partielle, les membres
 *  que je ne vois pas, puis me faisaient quitter un groupe réduit à trois. Un réinvité sort des exclus
 *  (addMembersToGroup) : il n'est jamais compté deux fois. */
export function effectifTotal(membres: readonly string[], exclus: Iterable<string>): number {
  return new Set([...membres, ...exclus]).size + 1;
}

/** Texte de l'avis montré quand le quorum n'est atteint que sur ma vue des membres en ligne.
 *  `enAppel` : je suis dans l'appel de CE groupe. Ceux qui ont voté m'en ont peut-être déjà retiré
 *  (leur règle est celle des en-ligne) : le dire, plutôt que laisser un appel muet sans explication. */
export function texteAvisExclusion(voix: number, nomGroupe: string, enAppel: boolean): string {
  const appel = enAppel
    ? " Ceux qui ont voté t'ont peut-être déjà retiré de l'appel en cours : tu ne les entends plus et ils ne t'entendent plus."
    : "";
  return voix + " membres ont voté ton exclusion du groupe « " + nomGroupe + " ». Certains ne te voient peut-être plus." + appel + " Tu peux quitter le groupe si tu le veux.";
}

/** Un avis par tour de vote : `nouveauTour` l'arme de nouveau, `aDonner` ne rend vrai qu'une fois. */
export class AvisParTour {
  private donnes = new Set<string>();
  nouveauTour(cle: string): void {
    this.donnes.delete(cle);
  }
  aDonner(cle: string): boolean {
    if (this.donnes.has(cle)) return false;
    this.donnes.add(cle);
    return true;
  }
}

// ----- Appel en cours -----

/** Le retrait d'un exclu touche l'appel seulement si c'est CE groupe qui est en appel. */
export function retirerDeLAppel(p: { enAppel: boolean; gidAppel: string | null; gid: string }): boolean {
  return p.enAppel && p.gidAppel === p.gid;
}

/** Membres ajoutés (réinvités) à réadmettre dans l'appel en cours. */
export function aReadmettre(p: { enAppel: boolean; gidAppel: string | null; gid: string; nouveaux: readonly string[] }): string[] {
  return retirerDeLAppel(p) ? [...p.nouveaux] : [];
}
