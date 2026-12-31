// Couche 7 : le stockage de l'UI. Les clés sensibles (le graphe social) passent par le carnet
// du coffre, le reste par le stockage local de la WebView (`carnet-logique.ts`). Tout module lit
// et écrit par `stock`, jamais par `localStorage` directement : un test le vérifie. Deux lectures d'une
// clé non sensible font exception : le son (`playPing`, dom.ts) et l'habillage (script en tête
// d'index.html, avant tout module).

import { invoke } from "./tauri.js";
import { creerStockage } from "./carnet-logique.js";

let signal: (message: string) => void = (m) => console.error(m);

/** Branché par main.ts (Journal + notice) : ce module reste à la base du graphe d'imports. */
export function brancherSignal(f: (message: string) => void): void {
  signal = f;
}

const s = creerStockage({
  local: localStorage,
  clesLocales: () => Object.keys(localStorage),
  etatCoffre: () => invoke("coffre_etat"),
  lire: () => invoke("carnet_lire"),
  ecrire: (carnet) => invoke("carnet_ecrire", { carnet }),
  purgeEnAttente: async () => (await invoke("webview_purge")).enAttente,
  purgerAuLancement: (preferences) => invoke("webview_purger_au_lancement", { preferences }),
  signaler: (m) => signal(m),
  planifier: (f, ms) => setTimeout(f, ms),
  annuler: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
});

export const stock = s.stock;
export const carnetApresOuverture = s.apresOuverture;
export const modeStockage = s.mode;
export const viderStockage = s.vider;

/** Au démarrage, AVANT tout module qui lit le stockage. */
export async function preparerStockage(): Promise<void> {
  // Le profil de la WebView vient d'être purgé (`webview.rs`) : les préférences gardées à part y
  // reviennent, puis la page se recharge, car index.html a déjà appliqué le thème par défaut. Le
  // fichier est supprimé AVANT d'être appliqué : illisible, il ne bloque qu'une fois.
  try {
    const { preferences } = await invoke("webview_purge");
    if (preferences !== null) {
      await invoke("webview_preferences_reprises");
      s.rendrePreferences(preferences);
      location.reload();
      await new Promise<never>(() => undefined);
    }
  } catch (e) {
    signal("⚠️ Tes préférences d'affichage (thème, périphériques…) n'ont pas été reprises : " + String(e));
  }
  await s.preparer();
}

// Écrire tout de suite ce qui attendait la minuterie quand la page se recharge, et quand la fenêtre
// perd le focus : un arrêt de Windows ne prévient pas l'app. La fermeture de la fenêtre, elle,
// attend cette écriture (`fermeture.ts`).
window.addEventListener("pagehide", () => void s.vider());
window.addEventListener("blur", () => void s.vider());
