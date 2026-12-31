// Demande d'ami et acceptation qui ne partent pas (ui/src/friends.ts) : la bannière le dit, et une
// acceptation perdue est redite quand on rappelle cet ami. Exercé sur les fonctions
// compilées de ui/js.

import { test } from "node:test";
import assert from "node:assert/strict";
import { clampLabel } from "../ui/js/libelle.js";
import { executer } from "./js-compile.mjs";

/** Les amis, une session avec « A » et sa demande à l'écran. `invoke` : la réponse de Rust. */
function amis(invoke) {
  const elements = {};
  const evenements = {};
  const garde = new Map();
  const m = {
    avis: [],
    journal: [],
    ajoutes: [],
    S: { currentPeer: "A", pendingFreqCode: "A", pendingFreqName: "Ana", fpCache: {} },
    PINV: "ghostlink_pinv",
    PENDING_FREQ_OUT: "ghostlink_pending_freq_out",
    PENDING_FACCEPT: "ghostlink_pending_faccept",
    stock: { getItem: (c) => garde.get(c) ?? null, setItem: (c, v) => void garde.set(c, v) },
    $: (s) => (elements[s] ??= { textContent: "", classList: { add() {}, remove() {}, contains: () => true } }),
    document: { addEventListener() {} },
    listen: (nom, suite) => void (evenements[nom] = suite),
    log: (t) => void m.journal.push(t),
    notifier: (t) => void m.avis.push(t),
    invoke,
    myName: () => "moi",
    memberName: (c) => "ami " + c,
    saveMutual: (code, nom) => void m.ajoutes.push([code, nom]),
    refreshPresence() {},
    renderFriends() {},
    loadFriends: () => [{ code: "A" }, { code: "B" }],
    saveFriends() {},
    pushFriendsToBackend() {},
    loadFingerprints: async () => {},
    ensureFpLabel: async () => {},
    playPing() {},
    clampLabel,
    shortId: (c) => c,
  };
  executer("friends.js", ["initFriends", "demanderAmi", "accepterDemande", "redireAcceptation", "loadCodes", "saveCodes", "garderCode", "removeFriend"], m).initFriends();
  m.enAttente = (cle) => JSON.parse(garde.get("ghostlink_pending_" + cle) ?? "[]");
  m.cliquer = async (s) => (await m.$(s).onclick(), await new Promise((r) => setTimeout(r, 0)));
  m.recevoir = (nom, payload) => evenements[nom]({ payload });
  m.connecter = async (pair) => (evenements["ghost-connected"]({ payload: pair }), await new Promise((r) => setTimeout(r, 0)));
  return m;
}
const perdue = async () => {
  throw "pas connecté à un pair";
};

test("demande d'ami qui n'est pas partie : la bannière le dit, et aucune réponse n'est attendue", async () => {
  const m = amis(perdue);
  await m.cliquer("#btnFreq");
  assert.equal(m.avis.length, 1, "seulement au Journal : " + m.journal.join(" | "));
  assert.match(m.avis[0], /Demande d'ami non envoyée.*pas connecté à un pair.*[Rr]envoie-la/);
  assert.deepEqual([m.journal, m.enAttente("freq_out")], [m.avis, []]);
});

test("demande d'ami envoyée : la réponse est attendue de celui à qui elle est partie", async () => {
  const m = amis(async () => void (m.S.currentPeer = "B")); // la session change pendant l'envoi
  await m.cliquer("#btnFreq");
  assert.deepEqual([m.avis, m.journal, m.enAttente("freq_out")], [[], ["Demande d'ami envoyée."], ["A"]]);
});

test("acceptation reçue : sans demande de ma part, personne n'est ajouté ; sinon, sous le nom qu'il donne", async () => {
  const m = amis(async () => {});
  const recevoir = (p) => m.recevoir("ghost-faccept", p);
  recevoir({ name: "Mallory", code: "M", from: "A" });
  assert.deepEqual(m.ajoutes, []);
  assert.match(m.journal.at(-1), /sans demande en attente/);
  await m.cliquer("#btnFreq");
  recevoir({ name: "Bob", code: "P", from: "A" });
  recevoir({ name: "Bob", code: "Q", from: "A" });
  assert.deepEqual(m.ajoutes, [["P", "Bob"]], "une seule réponse par demande");
});

test("acceptation reçue : c'est celui qui l'envoie qui compte, pas la session affichée", async () => {
  const m = amis(async () => {});
  await m.cliquer("#btnFreq"); // demande à A
  // M, dont la session vient d'être remplacée par celle de A : sans ça, il entrait dans les amis à la place de A.
  m.recevoir("ghost-faccept", { name: "A", code: "M", from: "M" });
  assert.deepEqual([m.ajoutes, m.enAttente("freq_out")], [[], ["A"]]);
  m.S.currentPeer = null; // et A, qui répond juste avant de partir, est entendu
  m.recevoir("ghost-faccept", { name: "Ana", code: "P", from: "A" });
  assert.deepEqual([m.ajoutes, m.enAttente("freq_out")], [[["P", "Ana"]], []]);
});

test("acceptation sans code lisible (Rust le rend vide) : c'est l'identité de la connexion qui est inscrite", async () => {
  const m = amis(async () => {});
  await m.cliquer("#btnFreq");
  m.recevoir("ghost-faccept", { name: "Ana", code: "", from: "A" });
  assert.deepEqual(m.ajoutes, [["A", "Ana"]]);
});

test("demande sans code lisible : c'est le code de celui qui l'envoie qui est proposé", () => {
  const m = amis(async () => {});
  Object.assign(m.S, { currentPeer: "B", pendingFreqCode: "" });
  m.recevoir("ghost-freq", { name: "Ana", code: "", from: "A" });
  assert.equal(m.S.pendingFreqCode, "A");
});

test("une demande affichée n'est pas remplacée par la suivante, et part avec la session", () => {
  const classes = new Set(["hidden"]);
  const banniere = { classList: { add: (c) => void classes.add(c), remove: (c) => void classes.delete(c), contains: (c) => classes.has(c) } };
  const autre = { textContent: "", replaceChildren() {}, classList: { add() {}, remove() {}, contains: () => true } };
  const m = amis(async () => {});
  const rien = () => {};
  Object.assign(m, { $: (s) => (s === "#freqBanner" ? banniere : autre), showTab: rien, setConnStatus: rien, hideCallOffer: rien, clearImgBlobs: rien, afficherFichier: rien, el: rien, AIDE_DEPOT: "" });
  m.document.getElementById = () => null;
  m.S.fileOffers = { vider: () => [] };
  m.recevoir("ghost-freq", { name: "Bob", code: "B", from: "A" });
  m.recevoir("ghost-freq", { name: "Mallory", code: "M", from: "A" });
  assert.deepEqual([m.S.pendingFreqCode, m.S.pendingFreqName, classes.has("hidden")], ["B", "Bob", false], "« Accepter » ajouterait quelqu'un d'autre");
  assert.match(m.journal.at(-1), /une autre est déjà affichée/);
  executer("session.js", ["setDisconnected"], m).setDisconnected();
  assert.ok(classes.has("hidden"));
});

test("acceptation partie : le Journal l'écrit, rien n'est gardé", async () => {
  const m = amis(async () => {});
  await m.cliquer("#btnFreqAccept");
  assert.deepEqual([m.ajoutes, m.avis, m.journal, m.enAttente("faccept")], [[["A", "Ana"]], [], ["Demande d'ami acceptée."], []]);
});

test("acceptation qui n'est pas partie : la bannière le dit, le Journal n'écrit pas « acceptée », et elle attend", async () => {
  const m = amis(perdue);
  await m.cliquer("#btnFreqAccept");
  assert.equal(m.avis.length, 1, "seulement au Journal : " + m.journal.join(" | "));
  assert.match(m.avis[0], /ami A.*acceptation n'est pas partie.*pas connecté à un pair/);
  // Il ne nous a pas dans ses amis : s'il rappelle, c'est depuis son code du moment, et rien ne repart.
  assert.match(m.avis[0], /repartira la prochaine fois que tu te connecteras à cet ami\. Si c'est lui qui t'appelle.*qu'il renvoie sa demande/);
  assert.deepEqual(m.journal, m.avis);
  assert.deepEqual([m.ajoutes, m.enAttente("faccept")], [[["A", "Ana"]], ["A"]]);
});

test("acceptation en attente : redite quand on rappelle cet ami, et retirée une fois partie", async () => {
  const envois = [];
  let session = null;
  const m = amis(async (commande) => {
    if (!session) throw "pas connecté à un pair";
    envois.push([commande, session]);
  });
  await m.cliquer("#btnFreqAccept");
  await m.connecter("A");
  assert.deepEqual([envois, m.enAttente("faccept")], [[], ["A"]], "perdue encore une fois : elle attend toujours");
  session = "B";
  await m.connecter("B");
  assert.deepEqual([envois, m.enAttente("faccept")], [[], ["A"]], "envoyée à un autre que celui qui a demandé");
  session = "code du moment de A";
  await m.connecter(session);
  assert.deepEqual([envois, m.enAttente("faccept")], [[], ["A"]], "c'est A qui rappelle : rien ne prouve que c'est lui");
  session = "A";
  await m.connecter("A");
  await m.connecter("A");
  assert.deepEqual([envois, m.enAttente("faccept")], [[["send_faccept", "A"]], []], "redite une fois, pas à chaque session");
});

test("ami retiré : son acceptation en attente ne part plus", async () => {
  const m = amis(perdue);
  await m.cliquer("#btnFreqAccept");
  m.removeFriend("A");
  assert.deepEqual(m.enAttente("faccept"), []);
});
