// Couche 9 : Windows peut refuser de cacher la fenêtre aux captures d'écran (`captures.rs`). Avant un secret à
// l'écran (parts de secours, code du masque), l'utilisateur est alors prévenu, et il choisit. Logique
// pure, testée sous Node.

/** Pourquoi la fenêtre reste visible des captures ; `null` pour toute autre erreur. Le préfixe est un
 *  contrat avec Rust. */
export function raisonCaptureVisible(erreur: unknown): string | null {
  const prefixe = "CAPTURE_VISIBLE:";
  const t = String(erreur);
  return t.startsWith(prefixe) ? t.slice(prefixe.length) : null;
}

/** Lance une commande qui rend un secret à afficher. Refusée parce que la fenêtre reste visible, elle n'a
 *  rien rendu : elle n'est relancée que si l'utilisateur répond oui à `question`. `visible` : le secret
 *  s'affiche dans une fenêtre que les captures voient. */
export async function avecAccordCapture<T>(
  lancer: (captureAcceptee: boolean) => Promise<T>,
  demander: (texte: string) => boolean,
  question: string,
): Promise<{ rendu: T; visible: boolean }> {
  try {
    return { rendu: await lancer(false), visible: false };
  } catch (e) {
    const raison = raisonCaptureVisible(e);
    if (raison === null) throw e;
    if (!demander("⚠️ " + raison + "\n\n" + question)) throw "Rien n'a été affiché. " + raison;
    return { rendu: await lancer(true), visible: true };
  }
}

/** Ce que la fenêtre dit d'elle-même pendant qu'elle montre un secret. */
export function texteCaptures(visible: boolean): string {
  return visible
    ? "⚠️ Cette fenêtre n'est pas cachée aux captures d'écran : ferme d'abord tout logiciel d'enregistrement ou de partage d'écran."
    : "Pendant l'affichage, cette fenêtre est exclue des captures d'écran logicielles.";
}
