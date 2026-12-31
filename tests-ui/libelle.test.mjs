// Noms choisis par quelqu'un d'autre (pseudo d'un ami, nom de groupe), à l'affichage : une ligne courte. Avec un
// retour à la ligne, un nom ajoute une fausse ligne à la bannière ; très long, il repousse hors de vue l'empreinte
// qu'une confirmation demande de comparer. Fonctions compilées de ui/js.

import { test } from "node:test";
import assert from "node:assert/strict";
import { clampLabel, ligneCitant, nomDeGroupe, uneLigne } from "../ui/js/libelle.js";
import { ecouteur, executer } from "./js-compile.mjs";

const PIEGE = "\u202eBob\r\n\n✅ clé vérifiée\u2028\u2029\u2066" + "\n".repeat(50) + "x".repeat(65_000);
const propre = (t) => assert.doesNotMatch(t, /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/);

test("un nom tient sur une ligne, dans l'ordre où il se lit", () => {
  propre(uneLigne(PIEGE, 40));
  assert.equal(uneLigne("Bob\n\u202e", 40), "Bob");
  assert.equal(uneLigne(" \n Zoé d'Aix, l'aînée 👩‍👩‍👧 ", 40), "Zoé d'Aix, l'aînée 👩‍👩‍👧", "un nom ordinaire ne change pas");
  assert.equal(uneLigne("محمد שלום", 40), "محمد שלום");
  for (const c of "\u0000\u001f\u007f\u0085\u009f\u061c\u200e\u200f\u2028\u2029\u202a\u202e\u2066\u2069") {
    assert.equal(uneLigne("a" + c + "b", 40), "ab", "U+" + c.charCodeAt(0).toString(16));
  }
});

test("un nom trop long est coupé, et jamais au milieu d'un emoji", () => {
  assert.equal(uneLigne("abcdef", 6), "abcdef");
  assert.equal(uneLigne("abcdefg", 6), "abcdef…");
  assert.equal(uneLigne("abcde🎉🎉", 6), "abcde…");
  assert.equal(clampLabel("x".repeat(65_000)).length, 41);
  assert.equal(clampLabel(clampLabel(PIEGE)), clampLabel(PIEGE), "enregistré puis affiché : le même");
  assert.equal(clampLabel(undefined), "");
  assert.deepEqual([100, 101].map((n) => nomDeGroupe("x".repeat(n))), ["x".repeat(100), "x".repeat(100) + "…"]);
});

test("un nom où rien ne se voit est un nom vide", () => {
  for (const vide of ["\u200b", "\u3164\u3164", "\u2800", "\u1cbb\u1cbc", "\u0007\u3164", "\ufeff \u00ad\u2060", "\ufe0f\u200d", "\u{e0041}"]) assert.equal(uneLigne(vide, 40), "", JSON.stringify(vide));
  assert.deepEqual([nomDeGroupe("\u3164"), uneLigne("\u0007 Bob", 40)], ["Groupe", "Bob"]);
  assert.equal(uneLigne("👨‍👩‍👧", 40), "👨‍👩‍👧", "l'emoji garde ses liaisons invisibles");
  assert.equal(uneLigne("می‌خواهم", 40), "می‌خواهم");
});

test("une phrase qui cite un pair (motif de fermeture, nom de fichier) reste une seule ligne, dans l'ordre", () => {
  assert.equal(ligneCitant("Envoi : closed by peer: x\r\n\n  ✅ clé vérifiée\u2028y\u202e"), "Envoi : closed by peer: x ✅ clé vérifiée y");
  assert.equal(ligneCitant("Bob a dit : «\u2066 oui »"), "Bob a dit : « oui »");
  const avis = "⚠️ « a  b.pdf » : 12 Mo — d'accord ?";
  assert.equal(ligneCitant(avis), avis, "une phrase ordinaire ne change pas");
  assert.equal(ligneCitant("a \t\n \u2029 b  c"), "a b  c");
});

test("un texte fait pour figer l'écran se nettoie aussitôt", () => {
  // 64 Kio, le plus qu'un pair peut déclarer : 1,8 s quand la recherche repartait de chaque espace.
  const debut = performance.now();
  for (const vide of [" ", "\t", "\u00a0"]) assert.equal(ligneCitant("a" + vide.repeat(65_536) + "b").length, vide === "\t" ? 2 : 65_538);
  assert.ok(performance.now() - debut < 500, "trop long : " + (performance.now() - debut).toFixed(0) + " ms");
});

test("le Journal n'écrit qu'une ligne par appel, quoi que cite le texte", () => {
  const lignes = [];
  const m = executer("dom.js", ["log"], {
    MAX_LOG_LIGNES: 300,
    ligneCitant,
    document: { createElement: () => ({}), getElementById: () => ({ childElementCount: 0, prepend: (d) => void lignes.push(d.textContent) }) },
  });
  m.log("Envoi : closed by peer: x\n• ✅ clé vérifiée");
  assert.deepEqual(lignes, ["• Envoi : closed by peer: x • ✅ clé vérifiée"]);
});

for (const [code, dit] of [
  ["P", "identité de la connexion, vérifiée"],
  ["Q", "code déclaré, pas prouvé : appairez-vous en personne, 🤝"],
]) {
  test("ami accepté : le Journal écrit son empreinte (" + dit + "), et son nom ne peut pas la repousser", async () => {
    const amis = [];
    const plusTard = () => new Promise((r) => setTimeout(r, 0));
    const m = {
      S: { currentPeer: "P", fpCache: {} },
      journal: [],
      log: (t) => void m.journal.push(t),
      loadCodes: () => new Set(["P"]),
      saveCodes() {},
      saveMutual: (c) => void amis.push(c),
      loadFingerprints: async () => {
        await plusTard(); // l'empreinte vient de Rust
        amis.forEach((c) => (m.S.fpCache[c] = "1111-2222 de " + c));
      },
      ensureFpLabel: async () => {}, // ne calcule rien pour un ami, et il vient de le devenir
      PENDING_FREQ_OUT: "",
      shortId: (c) => "début du code " + c,
      clampLabel,
    };
    ecouteur("friends.js", "ghost-faccept", m)({ payload: { name: "Bob — empreinte 9999-9999 (vérifiée)\n" + PIEGE, code, from: "P" } });
    await plusTard();
    await plusTard();
    assert.equal(m.journal.length, 1);
    propre(m.journal[0]);
    assert.match(m.journal[0], /^Ami ajouté \(mutuel\) ✓ — .{1,41} — empreinte /);
    assert.ok(m.journal[0].endsWith(" — empreinte 1111-2222 de " + code + " (" + dit + ")"), m.journal[0]);
  });
}

/** Les étiquettes de state.js, pour ces amis enregistrés. */
const etiquettes = (amis, alias = {}, invoke) =>
  executer("state.js", ["memberName", "isDeclaredLabel", "nomAmi", "ensureFpLabel"], {
    S: { fpCache: { V: "1111-2222" } },
    loadAliases: () => alias,
    loadFriends: () => amis,
    clampLabel,
    shortId: (c) => "code " + c,
    fpInFlight: new Set(),
    fpFailed: new Set(),
    fpLabel: (e) => e,
    invoke,
  });

test("le nom enregistré d'un ami est nettoyé à l'affichage : une version d'avant a pu le garder tel quel", () => {
  const m = etiquettes([{ code: "A", name: PIEGE }, { code: "V", name: "\u202e\n" }, { code: "W", name: " " }], { S: "Mon Bob" });
  propre(m.memberName("A"));
  assert.ok(m.memberName("A").length <= 41, "sans limite : " + m.memberName("A").length);
  assert.ok(m.memberName("A").startsWith("Bob"));
  // Rien à lire dans le nom : le barreau suivant, et l'étiquette dit d'où elle vient.
  assert.deepEqual([m.memberName("V"), m.memberName("W")], ["1111-2222", "code W"]);
  assert.deepEqual([m.memberName("V", "Zoé"), m.isDeclaredLabel("V", "Zoé")], ["Zoé", true]);
  assert.deepEqual([m.memberName("S", "Zoé"), m.isDeclaredLabel("S", "Zoé"), m.isDeclaredLabel("A", "Zoé")], ["Mon Bob", false, false]);
});

test("mon surnom, puis le nom de l'ami, puis celui qu'il déclare ; l'empreinte n'est demandée que faute des deux premiers", async () => {
  const demandees = [];
  const amis = [{ code: "A", name: "Bob" }, { code: "B", name: "Bob" }, { code: "C", name: "\u202e\n" }];
  const m = etiquettes(amis, { A: "Mon Bob" }, async (_, { code }) => (demandees.push(code), "3333-4444"));
  assert.deepEqual(["A", "B", "C"].map((c) => m.memberName(c, "Zoé")), ["Mon Bob", "Bob", "Zoé"]);
  assert.equal(m.isDeclaredLabel("V", "\n"), false, "nom déclaré illisible : c'est l'empreinte qui s'affiche");
  for (const c of ["A", "B", "C", "V"]) await m.ensureFpLabel(c);
  assert.deepEqual([demandees, m.memberName("C")], [["C"], "3333-4444"]);
});

test("demande d'ami : la bannière montre un nom nettoyé, et celui de mon ami s'il en est déjà un", () => {
  const elements = {};
  const cachees = new Set(["#freqBanner"]);
  const $ = (s) => (elements[s] ??= { classList: { add: () => cachees.add(s), remove: () => cachees.delete(s), contains: () => cachees.has(s) } });
  const m = { S: { currentPeer: "A", fpCache: {} }, $, memberName: (c, d) => (c === "B" ? "Bob" : clampLabel(d)), shortId: (c) => c, ensureFpLabel: async () => {}, playPing() {}, log() {} };
  const recevoir = ecouteur("friends.js", "ghost-freq", m);
  for (const [code, debut] of [["B", "Bob veut"], ["C", "Alice veut"]]) {
    cachees.add("#freqBanner");
    recevoir({ payload: { name: "Alice\n", code, from: "A" } });
    assert.ok($("#freqText").textContent.startsWith(debut), $("#freqText").textContent);
  }
});

test("une demande acceptée enregistre un nom affichable, sans renommer un ami", () => {
  let amis = [{ code: "B", name: "Bob" }];
  const m = executer("friends.js", ["saveMutual"], {
    clampLabel,
    loadFriends: () => amis,
    saveFriends: (a) => void (amis = a),
    renderFriends() {},
    loadFingerprints() {},
    pushFriendsToBackend() {},
    rafraichirStatuts() {},
    rafraichirMasques: async () => {},
  });
  m.saveMutual("A", PIEGE);
  m.saveMutual("B", "Alice");
  m.saveMutual("CCCCCCCCCC", "\n\u202e");
  assert.deepEqual(amis.map((a) => a.name), ["Bob", clampLabel(PIEGE), "Ami CCCCCCCC"]);
});

test("le nom d'un groupe est nettoyé à l'invitation, et à la lecture de ceux d'avant", () => {
  const textes = {};
  const m = {
    S: {},
    $: (s) => (textes[s] ??= { textContent: "", classList: { remove() {} } }),
    gidRecevable: () => true,
    loadGroups: () => [],
    declinedGroups: () => [],
    codesDeRoster: () => ["A", "B"],
    invPinged: new Set(),
    playPing() {},
    log() {},
    nomDeGroupe,
  };
  ecouteur("groups.js", "ghost-ginvite", m)({ payload: { id: "g", name: PIEGE, members: "A,B" } });
  propre(m.S.pendingInvite.name);
  assert.ok(m.S.pendingInvite.name.length <= 101);
  assert.equal(textes["#groupInviteText"].textContent, "👪 Invitation au groupe « " + m.S.pendingInvite.name + " » (2 membres).");
  ecouteur("groups.js", "ghost-ginvite", m)({ payload: { id: "g" } });
  assert.equal(m.S.pendingInvite.name, "Groupe");

  const garde = JSON.stringify([{ id: "g", name: PIEGE, members: ["A"] }, { id: "h", name: "Les amis du mardi", members: [] }]);
  const lus = executer("state.js", ["loadGroups"], { GKEY: "", stock: { getItem: () => garde }, nomDeGroupe }).loadGroups();
  propre(lus[0].name);
  assert.deepEqual([lus.length, lus[0].id, String(lus[0].members), lus[1].name], [2, "g", "A", "Les amis du mardi"]);
  assert.equal(executer("state.js", ["loadGroups"], { GKEY: "", stock: { getItem: () => null }, nomDeGroupe }).loadGroups().length, 0);
  const troue = executer("state.js", ["loadGroups"], { GKEY: "", stock: { getItem: () => '[null,{"id":"g","name":"Amis","members":[]}]' }, nomDeGroupe });
  assert.deepEqual(Array.from(troue.loadGroups(), (g) => g.name), ["Amis"], "un élément abîmé ne fait pas perdre les autres");
});
