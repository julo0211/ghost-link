// Message de groupe qui n'atteint pas tous les membres reliés (ui/src/diffusion-logique.ts) : sa bulle
// les nomme. Les phrases, puis leur câblage, exercé sur les fonctions compilées de ui/js.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PERSONNE_RELIEE, effectifGroupe, noteNonEnvoye, notePertes } from "../ui/js/diffusion-logique.js";
import { completerNotice } from "../ui/js/notices.js";
import { ecouteur, executer, moduleCompile } from "./js-compile.mjs";

/** Ce que Rust rend : les membres qui ne l'ont pas, et ceux dont personne ne sait. */
const pertes = (manques = [], incertains = []) => ({ manques, incertains });
const PEUT_ETRE_C = "peut-être pas reçu par ami C (liaison coupée avant la réponse)";

test("la note nomme les membres manqués, n'affirme pas ce qu'on ignore, et il n'y en a pas quand tous ont reçu", () => {
  const nom = (c, ...reste) => (assert.deepEqual(reste, []), "ami " + c); // memberName a d'autres paramètres
  assert.equal(notePertes(pertes(), nom), null);
  assert.equal(notePertes(pertes(["B"]), nom), "⚠️ non reçu par ami B");
  assert.equal(notePertes(pertes(["B", "C"]), nom), "⚠️ non reçu par ami B, ami C");
  assert.equal(notePertes(pertes([], ["C"]), nom), "⚠️ " + PEUT_ETRE_C);
  assert.equal(notePertes(pertes(["B"], ["C"]), nom), "⚠️ non reçu par ami B ; " + PEUT_ETRE_C);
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
  function visible() {
    return m.vue && m.bulles.includes(this);
  }
  const noeud = () => ({ dataset: {}, style: {}, notes: [], enfants: [], appendChild: (n) => void n, checkVisibility: visible });
  const m = {
    vue: true, // la vue du groupe est affichée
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
    noteNonEnvoye,
    notePertes,
    invoke,
    ...plus,
  };
  return m;
}
const FONCTIONS = ["sendGroupMsg", "pushGroupMsg", "addGroupMsgDom", "renderGroupMsgs", "noterMsgGroupe"];
const notes = (m) => m.bulles.map((b) => b.notes);

test("texte reçu par tous : la bulle n'a pas de note, et le champ est vidé", async () => {
  const appels = [];
  const m = groupe(async (c, a) => (appels.push([c, a.members, a.text]), pertes()));
  executer("groups.js", FONCTIONS, m);
  m.$("#groupChatInput").value = " bonjour ";
  await m.sendGroupMsg();
  assert.deepEqual(appels, [["send_gchat", ["B", "C"], "bonjour"]]);
  assert.deepEqual([notes(m), m.avis, m.$("#groupChatInput").value], [[[]], [], ""]);
});

test("texte manqué par un membre relié : la bulle le nomme, et le dit encore quand on revient au groupe", async () => {
  const m = groupe(async () => pertes(["C"]));
  executer("groups.js", FONCTIONS, m);
  m.$("#groupChatInput").value = "bonjour";
  await m.sendGroupMsg();
  assert.deepEqual(notes(m), [["⚠️ non reçu par ami C"]]);
  assert.deepEqual([m.avis, m.journal], [[], []], "dit deux fois : la bulle est à l'écran");
  assert.equal(m.$("#groupChatInput").value, "", "les autres l'ont reçu : rien à renvoyer à tous");
  m.renderGroupMsgs();
  assert.deepEqual(notes(m), [["⚠️ non reçu par ami C"]]);
});

/** Ce qui met une bulle hors de vue pendant les trois minutes d'attente. */
const HORS_DE_VUE = [
  ["un autre groupe est ouvert", (m) => void ((m.S.openGroupId = "h"), (m.bulles = []))],
  ["le groupe est fermé", (m) => void ((m.S.openGroupId = null), (m.vue = false))],
  ["la session à deux est affichée", (m) => void (m.vue = false)],
];
for (const [cas, cacher] of HORS_DE_VUE) {
  test("liaison morte avant la réponse d'un membre, " + cas + " depuis : la bannière le dit, puis la bulle au retour", async () => {
    const m = groupe(async () => (cacher(m), pertes([], ["C"])));
    executer("groups.js", FONCTIONS, m);
    m.$("#groupChatInput").value = "bonjour";
    await m.sendGroupMsg();
    assert.deepEqual(m.avis, ["💬 Message au groupe « Amis » : ⚠️ " + PEUT_ETRE_C]);
    assert.deepEqual(m.journal, m.avis);
    m.S.openGroupId = "g";
    m.vue = true;
    m.renderGroupMsgs();
    assert.deepEqual(notes(m), [["⚠️ " + PEUT_ETRE_C]]);
  });
}

test("message éphémère effacé avant la réponse : la bannière dit encore la perte", async () => {
  const m = groupe(async () => (void ((m.S.groupMsgs.g = []), (m.bulles = [])), pertes([], ["C"])));
  executer("groups.js", FONCTIONS, m);
  m.$("#groupChatInput").value = "bonjour";
  await m.sendGroupMsg();
  assert.deepEqual(m.avis, ["💬 Message au groupe « Amis » : ⚠️ " + PEUT_ETRE_C]);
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
  /** `avant` : pendant le ré-encodage ; `pendant` : la bulle est là, l'envoi en cours. */
  const image = (pendant, avant) => {
    const m = groupe(async (c, a) => {
      assert.equal(JSON.stringify([c, a.members, a.gid, a.name, a.mime, a.data]), '["send_gimg",["B","C"],"g","photo.png","image/png",[1]]');
      return pendant(m);
    }, {
      mimeImageAccepte: () => true,
      MAX_INLINE_GIMG: 2,
      imagePropre: async () => (avant?.(m), { octets: new Uint8Array([1]), mime: "image/png" }),
      lireImageDeposee: async () => (avant?.(m), { ok: true, bytes: new Uint8Array([1]) }),
      mimeDepuisOctets: () => "image/png",
      baseName: (p) => p,
      URL: { createObjectURL: () => "blob:x" },
      Blob: class {},
      addImgBubble: () => (m.bulles.push(m.document.createElement()), m.bulles.at(-1)),
    });
    executer("transfer.js", ["envoyerImageGroupe"], m);
    return executer(module, [fonction], m);
  };
  const autreGroupe = HORS_DE_VUE[0][1];

  test(fonction + ", image manquée par un membre relié : sa bulle, affichée sans attendre, le nomme", async () => {
    const m = image((x) => (assert.deepEqual(notes(x), [[]]), pertes(["C"])));
    await m[fonction](argument, "image/png");
    assert.deepEqual([notes(m), m.avis], [[["⚠️ non reçu par ami C"]], []]);
  });

  test(fonction + ", autre groupe ouvert entre-temps : pas de bulle chez lui, la bannière nomme les manqués", async () => {
    for (const m of [image((x) => (autreGroupe(x), pertes([], ["C"]))), image(() => pertes([], ["C"]), autreGroupe)]) {
      await m[fonction](argument, "image/png");
      assert.deepEqual([notes(m), m.avis], [[], ["🖼️ Image du groupe « Amis » : ⚠️ " + PEUT_ETRE_C]]);
      assert.deepEqual(m.journal, m.avis);
    }
  });

  test(fonction + ", vue du groupe cachée entre-temps : la bannière nomme les manqués, la bulle aussi", async () => {
    for (const [, cacher] of HORS_DE_VUE.slice(1)) {
      const m = image((x) => (cacher(x), pertes(["C"])));
      await m[fonction](argument, "image/png");
      assert.deepEqual([notes(m), m.avis], [[["⚠️ non reçu par ami C"]], ["🖼️ Image du groupe « Amis » : ⚠️ non reçu par ami C"]]);
      assert.deepEqual(m.journal, m.avis);
    }
  });

  test(fonction + ", image partie chez personne : la bulle et la bannière le disent", async () => {
    const m = image(() => {
      throw PERSONNE_RELIEE;
    });
    await m[fonction](argument, "image/png");
    assert.deepEqual(notes(m), [["⚠️ personne d'autre n'est relié à toi : non envoyé"]]);
    assert.deepEqual(m.avis, ["🖼️ Image non envoyée : " + PERSONNE_RELIEE]);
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
