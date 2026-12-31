// « N'accepter que mes amis appairés » dans la page : ce que dit le réglage, et le membre de groupe qu'il
// laisse non relié, visible dans le panneau du groupe. Exercé sur le JS COMPILÉ (ui/js).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { executer, moduleCompile } from "./js-compile.mjs";

const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8").replace(/\r\n/g, "\n");

test("le texte du réglage dit ce qu'il fait des deux côtés, et ce qui reste possible", () => {
  const texte = /id="setAppairesSeulement"[\s\S]*?<p class="hint st-28">([^<]*)<\/p>/.exec(html)?.[1] ?? "";
  assert.match(texte, /ne peut plus se connecter à toi/);
  assert.match(texte, /ferme les liens ouverts/);
  assert.match(texte, /ne l'appelle plus de lui-même dans tes groupes/);
  assert.match(texte, /L'appeler toi-même reste possible/);
});

/** Panneau du groupe ouvert, avec un badge pour les membres d'`ecartes`. */
function panneau(membres, relies, ecartes) {
  const boite = { enfants: [], replaceChildren: () => void (boite.enfants = []), appendChild: (e) => void boite.enfants.push(e) };
  const monde = executer("groups.js", ["renderGroupMembers"], {
    $: () => boite,
    document: {
      createElement: () => {
        const e = { dataset: {}, enfants: [], appendChild: (x) => void e.enfants.push(x), classList: { add() {} } };
        return e;
      },
    },
    S: { editingAlias: null, inGroupCall: false, groupCallId: null, voiceAct: {}, meshOnline: new Set(relies) },
    memberName: (code) => code,
    paintVoicePresence() {},
    badgeNonAppaire: (code) => (ecartes.includes(code) ? { badge: code } : null),
  });
  monde.renderGroupMembers({ id: "g", members: membres });
  return Object.fromEntries(boite.enfants.map((puce) => [puce.dataset.code, puce.enfants.filter((e) => e.badge).map((e) => e.badge)]));
}

test("panneau du groupe : le membre que ce réglage laisse non relié porte le badge, les autres non", () => {
  assert.deepEqual(panneau(["A", "B", "C"], ["A"], ["B"]), { me: [], A: [], B: ["B"], C: [] });
  // Relié : la pastille verte fait foi, même si les statuts n'ont pas encore été relus.
  assert.deepEqual(panneau(["A"], ["A"], ["A"]), { me: [], A: [] });
});

test("câblage : un statut relu ou le réglage changé repeint aussi le panneau du groupe", () => {
  assert.match(moduleCompile("main.js"), /surStatuts: \(\) => \{\s*renderFriends\(\);\s*refreshGroupCounts\(\);\s*\}/);
  assert.match(moduleCompile("main.js"), /surLiensFermes: couperWebrtcSansLien,/);
});
