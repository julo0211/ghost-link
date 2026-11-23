// Porte de l'invite de confidentialité vidéo pour les signaux WebRTC ENTRANTS.
//
// `confirm()` est modal ET synchrone. Le gestionnaire de `ghost-signal` l'appelait pour chaque
// signal d'un pair tant que le consentement n'était pas donné : un membre de l'appel qui
// enchaînait les signaux obtenait une boîte de dialogue par signal, et l'interface restait
// bloquée tant que l'utilisateur ne les avait pas toutes fermées (audit 2026-11).
//
// Une invite par fenêtre. La fenêtre court depuis la RÉPONSE, pas depuis l'ouverture : les
// signaux arrivés pendant que la boîte était ouverte sont traités à sa fermeture, et une réponse
// lente (plus longue que la fenêtre) ne doit pas leur laisser rouvrir une seconde invite.
//
// Sans DOM ni Tauri : testable seul (`npm test`, tests-ui/).

export interface IncomingGateDeps {
  /** Le consentement a-t-il déjà été donné (ghostlink_video_ok) ? */
  accepted(): boolean;
  /** Ouvre l'invite modale ; true = l'utilisateur accepte. */
  prompt(): boolean;
  now(): number;
}

/** Après une invite (acceptée ou refusée), les signaux entrants suivants se taisent pendant ce délai. */
export const INCOMING_PROMPT_WINDOW_MS = 60_000;

export function makeIncomingPrivacyGate(deps: IncomingGateDeps, windowMs: number = INCOMING_PROMPT_WINDOW_MS): () => boolean {
  let last = Number.NEGATIVE_INFINITY;
  return () => {
    if (deps.accepted()) return true;
    if (deps.now() - last < windowMs) return false;
    const ok = deps.prompt();
    last = deps.now();
    return ok;
  };
}
