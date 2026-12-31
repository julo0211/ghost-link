// Couche 7 : fermeture de la fenêtre en deux temps. Rust la retient et prévient l'UI
// (`ghost-fermeture`) ; l'UI écrit au coffre les changements qui attendaient leur regroupement, puis
// demande la vraie fermeture. Sans réponse en 3 s, Rust ferme quand même. Logique pure (tests Node).

export interface FermetureDeps {
  /** Écrit ce qui attend ; `false` si l'écriture a échoué. */
  vider(): Promise<boolean>;
  /** Suspend la fermeture forcée : une question va s'afficher. */
  retenir(): Promise<void>;
  /** L'utilisateur choisit de fermer malgré les changements perdus. */
  fermerQuandMeme(): boolean;
  fermer(): Promise<void>;
}

export async function surFermeture(d: FermetureDeps): Promise<void> {
  if (!(await d.vider())) {
    await d.retenir();
    if (!d.fermerQuandMeme()) return;
  }
  await d.fermer();
}
