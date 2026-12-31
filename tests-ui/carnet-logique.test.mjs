// Couche 7 : le carnet de l'UI (amis, groupes, surnoms, votes…) vit dans le coffre. Tests de la
// machine à états du stockage (ui/src/carnet-logique.ts) avec un faux stockage local, un faux
// coffre et une fausse minuterie. Ils exercent le JS COMPILÉ (ui/js/carnet-logique.js).

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  amisUniquementImpose,
  creerStockage,
  estSensible,
  lireCarnet,
  ecrireCarnet,
  CLES_SENSIBLES,
} from "../ui/js/carnet-logique.js";

/** Banc : stockage local en Map, coffre en mémoire, minuteries déclenchées à la main. `lecture` : une promesse
 *  qui retient la lecture du coffre ; ce qui s'écrit entre-temps est donc traité avant elle. */
function banc({ etat = "absent", carnet = "", local = {}, echecEcriture = false, echecLecture = false, echecPurge = false, purge = false, lecture } = {}) {
  const l = new Map(Object.entries(local));
  const ecrits = [];
  /** Préférences confiées à Rust pour après la purge, avec l'ancien carnet encore en clair à ce moment. */
  const purges = [];
  const signaux = [];
  const minuteries = new Map();
  let prochaine = 1;
  const coffre = { etat, carnet };
  const d = {
    local: {
      getItem: (k) => (l.has(k) ? l.get(k) : null),
      setItem: (k, v) => void l.set(k, String(v)),
      removeItem: (k) => void l.delete(k),
    },
    clesLocales: () => [...l.keys()],
    purgeEnAttente: async () => purge,
    purgerAuLancement: async (p) => {
      if (echecPurge) throw "dossier protégé";
      purges.push({ preferences: JSON.parse(p), enClair: l.get("ghostlink_friends") });
    },
    etatCoffre: async () => coffre.etat,
    lire: async () => {
      await lecture;
      if (echecLecture) throw new Error("lecture impossible");
      return coffre.carnet;
    },
    ecrire: async (c) => {
      if (echecEcriture) throw "disque plein";
      ecrits.push(c);
      coffre.carnet = c;
    },
    signaler: (m) => void signaux.push(m),
    planifier: (f) => {
      const id = prochaine++;
      minuteries.set(id, f);
      return id;
    },
    annuler: (id) => void minuteries.delete(id),
  };
  const s = creerStockage(d);
  /** Déclenche les minuteries en attente puis laisse les promesses se terminer. */
  async function tirer() {
    const fs = [...minuteries.values()];
    minuteries.clear();
    for (const f of fs) f();
    await new Promise((r) => setTimeout(r, 0));
    await s.vider();
  }
  return { s, l, ecrits, purges, signaux, coffre, tirer, minuteries };
}

test("les clés sensibles sont celles du graphe social, pas l'apparence ni les périphériques", () => {
  assert.equal(CLES_SENSIBLES.length, 13);
  for (const k of ["ghostlink_friends", "ghostlink_groups", "ghostlink_aliases", "ghostlink_name", "ghostlink_kicked", "ghostlink_gains", "ghostlink_pending_faccept"]) {
    assert.ok(estSensible(k), k);
  }
  for (const k of ["ghostlink_theme", "ghostlink_skin", "ghostlink_mic", "ghostlink_sound", "ghostlink_ice", "ghostlink_ephemere"]) {
    assert.ok(!estSensible(k), k);
  }
});

test("le carnet s'écrit de façon stable et se relit strictement", () => {
  assert.equal(ecrireCarnet(new Map([["b", "1"], ["a", "2"]])), '{"a":"2","b":"1"}');
  assert.equal(lireCarnet("").size, 0);
  assert.deepEqual([...lireCarnet('{"ghostlink_name":"moi"}')], [["ghostlink_name", "moi"]]);
  for (const mauvais of ["pas du json", "[]", "null", '"x"', '{"ghostlink_friends":3}']) {
    assert.throws(() => lireCarnet(mauvais), mauvais);
  }
  const proto = lireCarnet('{"__proto__":"x"}');
  assert.equal(proto.get("__proto__"), "x");
  assert.equal(ecrireCarnet(proto), '{"__proto__":"x"}', "une clé « __proto__ » reste une donnée");
});

test("sans coffre : tout reste dans le stockage local, comme avant", async () => {
  const b = banc({ etat: "absent" });
  await b.s.preparer();
  assert.equal(b.s.mode(), "local");
  b.s.stock.setItem("ghostlink_friends", "[1]");
  assert.equal(b.l.get("ghostlink_friends"), "[1]");
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[1]");
  await b.tirer();
  assert.deepEqual(b.ecrits, []);
});

test("coffre verrouillé : le graphe social est caché, et rien de la session n'est écrit nulle part", async () => {
  const b = banc({ etat: "verrouille", local: { ghostlink_friends: "[ancien]", ghostlink_theme: "dark" } });
  await b.s.preparer();
  assert.equal(b.s.mode(), "memoire");
  assert.equal(b.s.stock.getItem("ghostlink_friends"), null, "l'ancien stockage local n'est pas montré");
  assert.equal(b.s.stock.getItem("ghostlink_theme"), "dark");
  b.s.stock.setItem("ghostlink_friends", "[session]");
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[session]");
  assert.equal(b.l.get("ghostlink_friends"), "[ancien]", "rien en clair");
  b.s.stock.setItem("ghostlink_theme", "light");
  assert.equal(b.l.get("ghostlink_theme"), "light");
  await b.tirer();
  assert.deepEqual(b.ecrits, [], "rien au coffre");
});

test("coffre ouvert au démarrage : le carnet se charge, l'ancien stockage local y entre (le coffre gagne) puis disparaît", async () => {
  const b = banc({
    etat: "ouvert",
    carnet: '{"ghostlink_name":"du coffre"}',
    local: { ghostlink_name: "du local", ghostlink_friends: "[f]", ghostlink_theme: "dark" },
  });
  await b.s.preparer();
  assert.equal(b.s.mode(), "coffre");
  assert.equal(b.s.stock.getItem("ghostlink_name"), "du coffre");
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[f]");
  assert.equal(b.ecrits.length, 1);
  assert.deepEqual(JSON.parse(b.ecrits[0]), { ghostlink_friends: "[f]", ghostlink_name: "du coffre" });
  assert.ok(!b.l.has("ghostlink_name") && !b.l.has("ghostlink_friends"), "plus rien de sensible en clair");
  assert.equal(b.l.get("ghostlink_theme"), "dark");
});

test("coffre ouvert : une rafale d'écritures part en une fois, et rien si rien n'a changé", async () => {
  const b = banc({ etat: "ouvert" });
  await b.s.preparer();
  b.s.stock.setItem("ghostlink_friends", "[a]");
  b.s.stock.setItem("ghostlink_friends", "[a,b]");
  assert.equal(b.minuteries.size, 1, "une seule minuterie en attente");
  assert.deepEqual(b.ecrits, []);
  await b.tirer();
  assert.deepEqual(b.ecrits, ['{"ghostlink_friends":"[a,b]"}']);
  b.s.stock.setItem("ghostlink_friends", "[a,b]");
  await b.tirer();
  assert.equal(b.ecrits.length, 1, "contenu identique : pas de réécriture du coffre");
  b.s.stock.removeItem("ghostlink_friends");
  await b.s.vider();
  assert.deepEqual(b.ecrits.at(-1), "{}");
  assert.equal(b.l.size, 0, "jamais rien de sensible en clair");
});

test("création du coffre : le stockage local entre dans le carnet, sans rechargement, écritures concurrentes comprises", async () => {
  const b = banc({ etat: "absent", local: { ghostlink_friends: "[f]", ghostlink_theme: "dark" } });
  await b.s.preparer();
  b.coffre.etat = "ouvert";
  const p = b.s.apresOuverture();
  b.s.stock.setItem("ghostlink_aliases", "{}");
  assert.equal(await p, false, "pas de rechargement : l'UI voyait déjà ces données");
  assert.equal(b.s.mode(), "coffre");
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[f]");
  assert.equal(b.s.stock.getItem("ghostlink_aliases"), "{}");
  assert.ok(!b.l.has("ghostlink_friends"));
  await b.tirer();
  assert.deepEqual(JSON.parse(b.ecrits.at(-1)), { ghostlink_aliases: "{}", ghostlink_friends: "[f]" });
});

test("ouverture après un démarrage verrouillé : rechargement demandé, la session verrouillée n'entre pas au coffre", async () => {
  const b = banc({ etat: "verrouille", carnet: '{"ghostlink_friends":"[coffre]"}' });
  await b.s.preparer();
  b.s.stock.setItem("ghostlink_friends", "[session]");
  b.coffre.etat = "ouvert";
  assert.equal(await b.s.apresOuverture(), true);
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[coffre]");
  await b.tirer();
  assert.deepEqual(b.ecrits, [], "le coffre avait déjà tout");
});

test("un carnet illisible dans le coffre n'est jamais écrasé, et c'est dit", async () => {
  const b = banc({ etat: "ouvert", carnet: "pas du json", local: { ghostlink_friends: "[f]" } });
  await b.s.preparer();
  assert.equal(b.s.mode(), "memoire");
  assert.equal(b.signaux.length, 1);
  b.s.stock.setItem("ghostlink_groups", "[g]");
  await b.tirer();
  assert.deepEqual(b.ecrits, []);
  assert.equal(b.coffre.carnet, "pas du json");
  assert.equal(b.l.get("ghostlink_friends"), "[f]", "l'ancien stockage local est gardé");
});

/** Une lecture du coffre qui dure : `lacher` la termine. `attendre` laisse passer tout ce qui peut avancer. */
function lectureRetenue() {
  let lacher;
  const lecture = new Promise((r) => (lacher = r));
  return { lecture, lacher };
}
const attendre = () => new Promise((r) => setTimeout(r, 0));

test("fenêtre quittée pendant la lecture du carnet : rien ne s'écrit avant qu'il soit lu", async () => {
  const { lecture, lacher } = lectureRetenue();
  const b = banc({ etat: "ouvert", carnet: '{"ghostlink_friends":"[f]"}', lecture });
  const pret = b.s.preparer();
  await attendre();
  const ecriture = b.s.vider(); // perte du focus, rechargement ou fermeture
  await attendre();
  assert.deepEqual(b.ecrits, [], "le carnet du coffre est remplacé par un carnet pas encore chargé");
  lacher();
  await pret;
  assert.equal(await ecriture, true);
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[f]");
  assert.equal(b.coffre.carnet, '{"ghostlink_friends":"[f]"}');
});

test("clé changée pendant la lecture du carnet : le coffre gagne sur les siennes, une clé qu'il n'a pas est gardée", async () => {
  const { lecture, lacher } = lectureRetenue();
  const b = banc({ etat: "verrouille", carnet: '{"ghostlink_friends":"[coffre]"}', lecture });
  await b.s.preparer();
  b.coffre.etat = "ouvert";
  const p = b.s.apresOuverture();
  b.s.stock.setItem("ghostlink_friends", "[calculée sans le coffre]");
  b.s.stock.setItem("ghostlink_pinv", "[i]");
  for (const f of [...b.minuteries.values()]) f(); // la lecture dure plus que le délai de regroupement
  await attendre();
  assert.deepEqual(b.ecrits, []);
  lacher();
  await p;
  await b.tirer();
  assert.deepEqual(JSON.parse(b.coffre.carnet), { ghostlink_friends: "[coffre]", ghostlink_pinv: "[i]" });
});

test("carnet illisible : une écriture demandée pendant sa lecture ne l'écrase pas non plus", async () => {
  const { lecture, lacher } = lectureRetenue();
  const b = banc({ etat: "ouvert", carnet: "pas du json", lecture });
  const pret = b.s.preparer();
  await attendre();
  const ecriture = b.s.vider();
  await attendre();
  lacher();
  await pret;
  await ecriture;
  assert.deepEqual(b.ecrits, []);
  assert.equal(b.coffre.carnet, "pas du json");
  assert.equal(b.s.mode(), "memoire");
});

test("lecture du coffre impossible : rien n'est écrit ni effacé, et c'est dit", async () => {
  const b = banc({ etat: "ouvert", echecLecture: true, local: { ghostlink_friends: "[f]" } });
  await b.s.preparer();
  assert.equal(b.s.mode(), "memoire");
  assert.equal(b.signaux.length, 1);
  assert.equal(b.l.get("ghostlink_friends"), "[f]");
});

test("écriture du coffre impossible : l'ancien stockage local reste, et c'est dit", async () => {
  const b = banc({ etat: "ouvert", echecEcriture: true, local: { ghostlink_friends: "[f]" } });
  await b.s.preparer();
  assert.equal(b.s.mode(), "coffre");
  assert.equal(b.s.stock.getItem("ghostlink_friends"), "[f]");
  assert.equal(b.l.get("ghostlink_friends"), "[f]", "pas effacé tant que le coffre ne l'a pas");
  assert.match(b.signaux.join(" "), /disque plein/);
});

test("coffre verrouillé : un changement qui ne sera pas gardé est dit, une seule fois", async () => {
  const b = banc({ etat: "verrouille" });
  await b.s.preparer();
  b.s.stock.setItem("ghostlink_theme", "light");
  b.s.stock.removeItem("ghostlink_gains");
  assert.deepEqual(b.signaux, [], "ni une préférence, ni l'effacement d'une clé absente");
  b.s.stock.setItem("ghostlink_friends", "[a]");
  assert.equal(b.signaux.length, 1);
  assert.match(b.signaux[0], /ne sera PAS gardé/);
  b.s.stock.setItem("ghostlink_groups", "[g]");
  b.s.stock.removeItem("ghostlink_friends");
  assert.equal(b.signaux.length, 1);
});

test("un changement perdu n'invite pas à ouvrir un coffre que cette version ne sait pas ouvrir", async () => {
  for (const etat of ["verrouille", "illisible:contenu", "plus-recent"]) {
    const b = banc({ etat });
    await b.s.preparer();
    b.s.stock.setItem("ghostlink_friends", "[a]");
    assert.match(b.signaux[0], /ton coffre n'est pas ouvert.*une fois ton coffre ouvert/i, etat);
    assert.doesNotMatch(b.signaux[0], /verrouillé|ouvre ton coffre/i, etat);
  }
});

test("entrée au coffre : les fichiers du stockage local seront purgés, et les préférences mises à l'abri avant", async () => {
  const b = banc({ etat: "ouvert", local: { ghostlink_friends: "[f]", ghostlink_theme: "dark", ghostlink_ice: "stun:x" } });
  await b.s.preparer();
  assert.deepEqual(b.purges, [{ preferences: { ghostlink_theme: "dark", ghostlink_ice: "stun:x" }, enClair: "[f]" }]);
  assert.ok(!b.l.has("ghostlink_friends"));
  // Une préférence changée avant la purge part avec ; rien n'est redemandé quand rien ne change.
  b.s.stock.setItem("ghostlink_theme", "light");
  b.s.stock.removeItem("ghostlink_ice");
  await b.tirer();
  b.s.stock.setItem("ghostlink_friends", "[f, g]");
  await b.tirer();
  assert.deepEqual(b.purges.slice(1).map((p) => p.preferences), [{ ghostlink_theme: "light" }]);
});

test("les préférences mises à l'abri reviennent, jamais une clé sensible", () => {
  const b = banc();
  b.s.rendrePreferences('{"ghostlink_theme":"light","ghostlink_friends":"[f]"}');
  assert.deepEqual([...b.l], [["ghostlink_theme", "light"]]);
  assert.throws(() => b.s.rendrePreferences("pas du json"));
});

test("aucun carnet en clair dans le stockage local : pas de purge", async () => {
  const b = banc({ etat: "ouvert", carnet: '{"ghostlink_friends":"[f]"}', local: { ghostlink_theme: "dark" } });
  await b.s.preparer();
  b.s.stock.setItem("ghostlink_theme", "light");
  await b.tirer();
  assert.deepEqual(b.purges, []);
});

test("purge restée en attente d'un lancement précédent : les préférences changées y entrent", async () => {
  for (const etat of ["absent", "verrouille", "ouvert"]) {
    const b = banc({ etat, purge: true, local: { ghostlink_theme: "dark" } });
    await b.s.preparer();
    b.s.stock.setItem("ghostlink_theme", "light");
    await b.tirer();
    assert.deepEqual(b.purges.at(-1)?.preferences, { ghostlink_theme: "light" }, etat);
  }
});

test("purge en attente : une préférence changée part d'elle-même avec la purge, sans attendre une fermeture", async () => {
  for (const etat of ["absent", "verrouille", "ouvert"]) {
    const b = banc({ etat, purge: true, local: { ghostlink_theme: "dark" } });
    await b.s.preparer();
    b.s.stock.setItem("ghostlink_theme", "light");
    assert.equal(b.minuteries.size, 1, etat + " : une écriture est planifiée");
    // Seule la minuterie part : pas de vider() explicite (fermeture) derrière.
    const fs = [...b.minuteries.values()];
    b.minuteries.clear();
    for (const f of fs) f();
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(b.purges.at(-1)?.preferences, { ghostlink_theme: "light" }, etat);
  }
});

test("purge impossible : le carnet en clair reste dans le stockage local, pour être repris, et c'est dit", async () => {
  const b = banc({ etat: "ouvert", echecPurge: true, local: { ghostlink_friends: "[f]" } });
  await b.s.preparer();
  assert.equal(b.s.mode(), "coffre");
  assert.equal(b.l.get("ghostlink_friends"), "[f]");
  assert.match(b.signaux.join(" "), /dossier protégé/);
  assert.equal(await b.s.vider(), true, "la fermeture n'est pas retenue pour ça");
});

test("« amis uniquement » au démarrage : seul le choix d'un PC sans coffre est imposé à Rust", () => {
  assert.equal(amisUniquementImpose("local", "1"), true);
  assert.equal(amisUniquementImpose("local", "0"), false);
  assert.equal(amisUniquementImpose("local", null), null);
  // La copie du carnet peut dater d'avant une restauration qui a gardé le réglage de ce PC.
  for (const mode of ["coffre", "memoire"]) {
    for (const brut of ["0", "1", null]) assert.equal(amisUniquementImpose(mode, brut), null, mode + " " + brut);
  }
});

test("avant la préparation, rien de sensible ne se lit ni ne s'écrit en clair", () => {
  const b = banc({ etat: "absent", local: { ghostlink_friends: "[f]" } });
  assert.equal(b.s.stock.getItem("ghostlink_friends"), null);
  b.s.stock.setItem("ghostlink_friends", "[x]");
  assert.equal(b.l.get("ghostlink_friends"), "[f]");
});
