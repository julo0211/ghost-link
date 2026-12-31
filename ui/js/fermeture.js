// Couche 7 : fermeture de la fenêtre en deux temps. Rust la retient et prévient l'UI
// (`ghost-fermeture`) ; l'UI écrit au coffre les changements qui attendaient leur regroupement, puis
// demande la vraie fermeture. Sans réponse en 3 s, Rust ferme quand même. Logique pure (tests Node).
export async function surFermeture(d) {
    if (!(await d.vider())) {
        await d.retenir();
        if (!d.fermerQuandMeme())
            return;
    }
    await d.fermer();
}
