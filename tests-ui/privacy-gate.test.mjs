// Tests de la porte d'invite de confidentialité (ui/src/privacy-gate.ts), sans DOM ni Tauri.
// Ils exercent le JS COMPILÉ (ui/js/privacy-gate.js), celui qui est livré : `npm test` recompile
// d'abord (tsc), puis lance node --test.

import { test } from "node:test";
import assert from "node:assert/strict";
import { makeIncomingPrivacyGate, INCOMING_PROMPT_WINDOW_MS } from "../ui/js/privacy-gate.js";

/** Un contexte où l'utilisateur REFUSE chaque invite ; `dureeInvite` = temps passé devant la boîte. */
function contexteRefus(dureeInvite = 0) {
  const etat = { invites: 0, t: 0 };
  const porte = makeIncomingPrivacyGate({
    accepted: () => false,
    prompt: () => {
      etat.invites++;
      etat.t += dureeInvite;
      return false;
    },
    now: () => etat.t,
  });
  return { etat, porte };
}

// confirm() est modal et synchrone : un membre qui enchaîne les signaux WebRTC obtenait UNE boîte
// de dialogue par signal (audit 2026-11). Une seule invite doit suffire.
test("un flot de signaux entrants ne produit qu'une seule invite", () => {
  const { etat, porte } = contexteRefus();
  for (let i = 0; i < 50; i++) assert.equal(porte(), false);
  assert.equal(etat.invites, 1);
});

// Les signaux empilés pendant que la boîte est ouverte sont traités À SA FERMETURE : si la
// fenêtre courait depuis l'ouverture, une réponse lente (> fenêtre) rouvrirait une 2e invite.
test("une réponse lente ne rouvre pas la porte aux signaux déjà en file", () => {
  const { etat, porte } = contexteRefus(INCOMING_PROMPT_WINDOW_MS + 10_000);
  for (let i = 0; i < 50; i++) porte();
  assert.equal(etat.invites, 1);
});

test("passée la fenêtre, un signal peut proposer l'invite à nouveau", () => {
  const { etat, porte } = contexteRefus();
  porte();
  etat.t += INCOMING_PROMPT_WINDOW_MS - 1;
  porte();
  assert.equal(etat.invites, 1, "encore dans la fenêtre");
  etat.t += 2;
  porte();
  assert.equal(etat.invites, 2, "fenêtre écoulée");
});

test("consentement déjà donné : aucune invite", () => {
  let invites = 0;
  const porte = makeIncomingPrivacyGate({ accepted: () => true, prompt: () => (invites++, false), now: () => 0 });
  for (let i = 0; i < 10; i++) assert.equal(porte(), true);
  assert.equal(invites, 0);
});

test("accepter l'invite ouvre la porte aux signaux suivants sans nouvelle invite", () => {
  let consenti = false;
  let invites = 0;
  const porte = makeIncomingPrivacyGate({
    accepted: () => consenti,
    prompt: () => {
      invites++;
      consenti = true; // comme videoPrivacyOk : mémorise dans localStorage
      return true;
    },
    now: () => 0,
  });
  for (let i = 0; i < 10; i++) assert.equal(porte(), true);
  assert.equal(invites, 1);
});
