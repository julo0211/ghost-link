// Réception du partage d'écran natif : décisions sans DOM ni Tauri, pour être testées (tests-ui/).

/** Au plus une ligne au Journal par intervalle pour les images de partage ignorées : assez pour
 *  qu'une panne durable, ou celle d'un autre ami, reste visible, sans noyer le Journal. */
export const INTERVALLE_JOURNAL_MS = 30_000;

/** Faut-il écrire au Journal l'erreur survenue à `maintenant` ? `derniere` : instant de la dernière
 *  ligne écrite (null : aucune). Une horloge revenue en arrière écrit aussi. */
export function doitJournaliser(derniere: number | null, maintenant: number, intervalle: number = INTERVALLE_JOURNAL_MS): boolean {
  return derniere === null || maintenant < derniere || maintenant - derniere >= intervalle;
}

/** Code du pair en tête d'une trame de partage natif (`[u8 longueur][code][drapeaux][u64 id][données]`),
 *  ou null si la trame est illisible. */
export function codeDeTrame(brute: unknown): string | null {
  let b: Uint8Array;
  if (brute instanceof ArrayBuffer) b = new Uint8Array(brute);
  else if (ArrayBuffer.isView(brute)) b = new Uint8Array(brute.buffer, brute.byteOffset, brute.byteLength);
  else if (Array.isArray(brute)) b = Uint8Array.from(brute as number[]);
  else return null;
  if (b.length < 1 || b.length <= 10 + b[0] || b[0] === 0) return null;
  return new TextDecoder().decode(b.subarray(1, 1 + b[0]));
}
