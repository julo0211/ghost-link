// Message de groupe qui n'atteint pas tous les membres reliés (ui/src/diffusion-logique.ts) : sa bulle
// les nomme. Les phrases, puis leur câblage, exercé sur les fonctions compilées de ui/js.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PERSONNE_RELIEE, effectifGroupe, noteManques, noteNonEnvoye } from "../ui/js/diffusion-logique.js";
import { completerNotice } from "../ui/js/notices.js";
import { ecouteur, executer, moduleCompile } from "./js-compile.mjs";

test("la note nomme les membres manqués, et il n'y en a pas quand tous ont reçu", () => {
  assert.equal(noteManques([]), null);
  assert.equal(noteManques(["Bob"]), "⚠️ non reçu par Bob");
  assert.equal(noteManques(["Bob", "Carol"]), "⚠️ non reçu par Bob, Carol");
});

/** Ce que Rust ajoute quand « N'accepter que mes amis appairés » écarte un membre (net.rs, `personne_reliee`). */
const REGLAGE = " ; tu n'acceptes que tes amis appairés (Réglages), et un membre ne l'est pas";

test("personne de relié se dit, avec le texte exact de Rust ; un autre échec reste un échec", () => {
  const rust = readFileSync(new URL("../src-tauri/src/net.rs", import.meta.url), "utf8");
  assert.ok(rust.includes('const PERSONNE_RELIEE: &str = "' + PERSONNE_RELIEE + '";'), "net.rs dit autre chose");
  assert.equal(noteNonEnvoye(PERSONNE_RELIEE), "⚠️ personne d'autre n'est relié à toi : non envoyé");
  assert.equal(noteNonEnvoye(PERSONNE_RELIEE + REGLAGE), "⚠️ personne d'autre n'est relié à toi" + REGLAGE + " : non envoyé");
  assert.equal(noteNonEnvoye("message non remis au groupe : lien fermé"), "⚠️ non envoyé");
});

test("l'effectif d'un groupe compte les membres reliés à moi, dans le panneau comme dans la liste", () => {
  const g = { id: "g", name: "Amis", members: ["B", "C"] };
  for (const [relies, attendu] of [
    [[], "3 membres · aucun relié à toi"],
    [["C", "pas du groupe"], "3 membres · 1 relié à toi"],
    [["B", "C"], "3 membres · 2 reliés à toi"],
  ]) {
    const S = { openGroupId: "g", unread: {}, meshOnline: new Set(relies) };
    assert.equal(effectifGroupe(g, S.meshOnline), attendu);

    const ligne = {};
    executer("groups.js", ["updateGroupLine"], { S, effectifGroupe, $: () => ligne }).updateGroupLine(g);
    assert.equal(ligne.textContent, "👥 " + attendu);

    const noeud = () => ({ enfants: [], appendChild(n) { this.enfants.push(n); }, replaceChildren() {} });
    const liste = noeud();
    executer("groups.js", ["renderGroups"], { S, effectifGroupe, $: () => liste, document: { createElement: noeud }, loadGroups: () => [g] }).renderGroups();
    assert.equal(liste.enfants[0].enfants[1].title, attendu);
  }
});

// Le maillage ne sait que qui est RELIÉ. Un membre en ligne peut ne pas l'être : autre version, amitié à sens
// unique, pas encore appairé alors que je n'accepte que mes amis appairés.
test("aucun texte des groupes ne dit « en ligne » pour « relié »", () => {
  for (const module of ["groups.js", "transfer.js"]) {
    const code = moduleCompile(module).split("\n").filter((l) => !/^\s*(\/\/|\/?\*)/.test(l)).join("\n");
    assert.deepEqual(code.match(/"(?:[^"\\\n]|\\.)*"/g).filter((t) => /(en|hors) ligne/.test(t)), [], module);
  }
});

/** Un groupe ouvert, de quoi y écrire, et des bulles qui gardent leurs notes. */
function groupe(invoke, plus) {
  const elements = {};
  const noeud = () => ({ dataset: {}, style: {}, notes: [], enfants: [], appendChild: (n) => void n });
  const m = {
    avis: [],
    journal: [],
    bulles: [],
    S: { openGroupId: "g", groupMsgs: {}, unread: {}, meshOnline: new Set() },
    log: (t) => void m.journal.push(t),
    notifier: (t) => void m.avis.push(t),
    $: (s) => (elements[s] ??= { ...noeud(), value: "", appendChild: (b) => void m.bulles.push(b), replaceChildren: () => void (m.bulles = []) }),
    document: { createElement: noeud },
    loadGroups: () => [{ id: "g", name: "Amis", members: ["B", "C"] }],
    memberName: (c) => "ami " + c,
    myName: () => "moi",
    maintenant: () => 0,
    horodater() {},
    trimTextBubbles() {},
    clearImgBlobs() {},
    bullesGroupe: new WeakMap(),
    annoterBulle: (b, t) => void b.notes.push(t),
    noteManques,
    noteNonEnvoye,
    invoke,
    ...plus,
  };
  return m;
}
const FONCTIONS = ["sendGroupMsg", "pushGroupMsg", "addGroupMsgDom", "renderGroupMsgs", "noterMsgGroupe"];
const notes = (m) => m.bulles.map((b) => b.notes);

test("texte reçu par tous : la bulle n'a pas de note, et le champ est vidé", async () => {
  const appels = [];
  const m = groupe(async (c, a) => (appels.push([c, a.members, a.text]), []));
  executer("groups.js", FONCTIONS, m);
  m.$("#groupChatInput").value = " bonjour ";
  await m.sendGroupMsg();
  assert.deepEqual(appels, [["send_gchat", ["B", "C"], "bonjour"]]);
  assert.deepEqual([notes(m), m.avis, m.$("#groupChatInput").value], [[[]], [], ""]);
});

test("texte manqué par un membre relié : la bulle le nomme, et le dit encore quand on revient au groupe", async () => {
  const m = groupe(async () => ["C"]);
  executer("groups.js", FONCTIONS, m);
  m.$("#groupChatInput").value = "bonjour";
  await m.sendGroupMsg();
  assert.deepEqual(notes(m), [["⚠️ non reçu par ami C"]]);
  assert.equal(m.$("#groupChatInput").value, "", "les autres l'ont reçu : rien à renvoyer à tous");
  m.renderGroupMsgs();
  assert.deepEqual(notes(m), [["⚠️ non reçu par ami C"]]);
});

test("texte parti chez personne : la bulle et la bannière le disent, et il revient dans le champ", async () => {
  const m = groupe(async () => {
    throw PERSONNE_RELIEE + REGLAGE;
  });
  executer("groups.js", FONCTIONS, m);
  m.$("#groupChatInput").value = "bonjour";
  await m.sendGroupMsg();
  assert.deepEqual(notes(m), [["⚠️ personne d'autre n'est relié à toi" + REGLAGE + " : non envoyé"]]);
  assert.deepEqual(m.avis, ["💬 Message non envoyé au groupe « Amis » : personne d'autre n'est relié à toi" + REGLAGE]);
  assert.deepEqual(m.journal, m.avis);
  assert.equal(m.$("#groupChatInput").value, "bonjour");
});

for (const [cas, entretemps, champ] of [
  ["un autre texte est commencé", (m) => void (m.$("#groupChatInput").value = "la suite"), "la suite"],
  ["un autre groupe est ouvert", (m) => void (m.S.openGroupId = "h"), ""],
]) {
  test("texte non envoyé alors qu'" + cas + " : le champ n'est pas touché", async () => {
    const m = groupe(async () => {
      entretemps(m);
      throw "message non remis au groupe : lien fermé";
    });
    executer("groups.js", FONCTIONS, m);
    m.$("#groupChatInput").value = "bonjour";
    await m.sendGroupMsg();
    assert.equal(m.$("#groupChatInput").value, champ);
    assert.equal(m.avis.length, 1);
    // Ce groupe rouvert montre encore que le message n'est pas parti.
    m.S.openGroupId = "g";
    m.renderGroupMsgs();
    assert.deepEqual(notes(m), [["⚠️ non envoyé"]]);
  });
}

for (const [module, fonction, argument] of [
  ["groups.js", "sendImageGroup", { name: "photo.png", type: "image/png", size: 1 }],
  ["transfer.js", "deposerGroupe", "photo.png"],
]) {
  const image = (entretemps) => {
    const bulle = { notes: [] };
    const m = groupe(async () => (entretemps?.(m), ["C"]), {
      mimeImageAccepte: () => true,
      MAX_INLINE_GIMG: 2,
      imagePropre: async () => ({ octets: new Uint8Array([1]), mime: "image/png" }),
      lireImageDeposee: async () => ({ ok: true, bytes: new Uint8Array([1]) }),
      mimeDepuisOctets: () => "image/png",
      baseName: (p) => p,
      URL: { createObjectURL: () => "blob:x" },
      Blob: class {},
      addImgBubble: () => (m.bulles.push(bulle), bulle),
    });
    executer("transfer.js", ["montrerImageGroupe"], m);
    return executer(module, [fonction], m);
  };

  test(fonction + ", image manquée par un membre relié : sa bulle le nomme", async () => {
    const m = image();
    await m[fonction](argument, "image/png");
    assert.deepEqual([notes(m), m.avis], [[["⚠️ non reçu par ami C"]], []]);
  });

  test(fonction + ", autre groupe ouvert entre-temps : pas de bulle chez lui, la bannière nomme les manqués", async () => {
    const m = image((x) => void (x.S.openGroupId = "h"));
    await m[fonction](argument, "image/png");
    assert.deepEqual([notes(m), m.avis], [[], ["🖼️ Image du groupe « Amis » : ⚠️ non reçu par ami C"]]);
  });
}

test("fichier de groupe manqué par plusieurs membres : une seule notice les nomme tous", () => {
  const m = groupe();
  m.notifierSuite = (debut, suite) => void (m.avis = completerNotice(m.avis, debut, suite));
  const resultat = ecouteur("groups.js", "ghost-gsend-result", m);
  resultat({ payload: { name: "a.pdf", peer: "A", ok: true } });
  assert.deepEqual([m.avis, m.journal.length], [[], 1], "reçu : le Journal suffit");
  resultat({ payload: { name: "a.pdf", peer: "B", ok: false, error: "refusé par le pair" } });
  resultat({ payload: { name: "a.pdf", peer: "C", ok: false, error: null } });
  assert.deepEqual(m.avis, ["📎 « a.pdf » non reçu par ami B (refusé par le pair), ami C (échec)"]);
  assert.equal(m.journal.length, 3);
});
