// Identifiants reçus d'un pair qui servent de clé de dictionnaire (gid). Sans DOM ni Tauri.

/** Longueur maximale d'un gid reçu : les nôtres font 17 caractères, les anciens une vingtaine. */
const MAX_GID = 128;

/** Un identifiant de groupe reçu peut-il servir de clé ? Le gid sert de clé à des dictionnaires
 *  ordinaires (S.voicePresence, S.groupMsgs, S.unread, ghostlink_kicked…) : « __proto__ » y désigne
 *  le prototype, et `d[gid] = d[gid] || {}` rendait alors Object.prototype lui-même, que l'écriture
 *  suivante polluait pour toute l'interface. On filtre ici, au point d'entrée des gid venus du
 *  réseau, plutôt que de reprendre chaque dictionnaire : tout nom hérité d'Object.prototype est
 *  refusé, comme le vide, le trop long et les caractères de contrôle. Le format reste libre
 *  (aucun code ne le parse), donc les groupes existants restent valides. */
export function gidRecevable(id: unknown): id is string {
  if (typeof id !== "string" || id.length === 0 || id.length > MAX_GID) return false;
  if (/[\u0000-\u001f\u007f]/.test(id)) return false;
  return !(id in Object.prototype);
}
