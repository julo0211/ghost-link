// Type d'une image d'après ses premiers octets. Module PUR (aucun import) : testé sous Node
// (tests-ui/mime-octets.test.mjs) sur le JS compilé.

/** Vrai type d'une image d'après ses premiers octets : PNG, JPEG ou GIF (ce que produit
 *  reencodage.rs), WebP pour être complet. `null` si inconnu. Couche 9 : le Blob d'une image
 *  affichée prend le type de SES octets, jamais celui d'une extension ou d'un mime annoncé. */
export function mimeDepuisOctets(o: Uint8Array): string | null {
  const commence = (...sig: number[]): boolean => sig.every((b, i) => o[i] === b);
  if (commence(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return "image/png";
  if (commence(0xff, 0xd8, 0xff)) return "image/jpeg";
  if (commence(0x47, 0x49, 0x46, 0x38)) return "image/gif";
  if (commence(0x52, 0x49, 0x46, 0x46) && o[8] === 0x57 && o[9] === 0x45 && o[10] === 0x42 && o[11] === 0x50) return "image/webp";
  return null;
}
