// Câblage du coffre et de la clé changée (ui/src/securite.ts) : le JS COMPILÉ (ui/js, celui qui part),
// joué dans Node avec un DOM et un Rust simulés. Les classes de départ de chaque élément viennent de
// index.html ; un id que la page n'a pas fait échouer le test.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { APPAIRAGE_MAX_S } from "../ui/js/coffre-logique.js";

const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");

function element(id) {
  const balise = html.match(new RegExp(`<[a-z][^>]*\\sid="${id}"[^>]*>`))?.[0];
  assert.ok(balise, "id absent de index.html : " + id);
  const classes = new Set((balise.match(/\sclass="([^"]*)"/)?.[1] ?? "").split(/\s+/).filter(Boolean));
  return {
    textContent: "",
    value: "",
    childElementCount: 0,
    classList: {
      contains: (c) => classes.has(c),
      add: (c) => void classes.add(c),
      remove: (c) => void classes.delete(c),
      toggle: (c, on = !classes.has(c)) => (on ? classes.add(c) : classes.delete(c), on),
    },
    focus() {},
    select() {},
    prepend() {},
  };
}

let page = new Map();
function q(selecteur) {
  const id = selecteur.slice(1);
  if (!page.has(id)) page.set(id, element(id));
  return page.get(id);
}
const visible = (selecteur) => !q(selecteur).classList.contains("hidden");

/** Réponse de chaque commande : une valeur, ou une fonction de ses arguments. */
let rust = {};
let appels = [];
let ecouteurs = {};
let confirmer = () => true;
/** Combien de fois les statuts des amis ont été relus, et les groupes relancés. */
let statutsRelus = 0;
let relances = 0;
/** Les pairs dont on a dit à la page que les liens sont fermés (elle coupe leur vidéo WebRTC). */
let liensFermes = null;
const appelsDe = (commande) => appels.filter((a) => a.commande === commande).map((a) => a.args);
const emettre = (evenement, payload) => ecouteurs[evenement].forEach((f) => f({ payload }));

const stockageVide = { getItem: () => null, setItem() {}, removeItem() {} };
for (const [nom, valeur] of Object.entries({
  window: globalThis,
  addEventListener() {},
  document: { querySelector: q, getElementById: (id) => q("#" + id), createElement: () => ({ textContent: "" }) },
  localStorage: stockageVide,
  sessionStorage: stockageVide,
  confirm: (texte) => confirmer(texte),
  __TAURI__: {
    core: {
      async invoke(commande, args) {
        appels.push({ commande, args });
        const r = rust[commande];
        return typeof r === "function" ? r(args) : r ?? null;
      },
    },
    event: { listen: async (evenement, f) => void (ecouteurs[evenement] ??= []).push(f) },
  },
})) {
  Object.defineProperty(globalThis, nom, { value: valeur, configurable: true, writable: true });
}

/** Laisse passer tout ce qui est prêt : promesses résolues, événements en attente. */
const calme = () => new Promise((r) => setTimeout(r, 5));

let essais = 0;
/** Un lancement de la page : module neuf, éléments neufs, coffre dans l'état demandé. */
async function lancer(reponses) {
  page = new Map();
  appels = [];
  ecouteurs = {};
  confirmer = () => true;
  liensFermes = null;
  rust = reponses;
  const securite = await import("../ui/js/securite.js?essai=" + ++essais);
  securite.initSecurite({
    surStatuts: () => void statutsRelus++,
    apresOuverture: () => void relances++,
    surCoffre() {},
    surLiensFermes: (codes) => void (liensFermes = codes),
  });
  await calme();
  return securite;
}

const AMI = "a".repeat(64);
const AUTRE = "b".repeat(64);
const cle = (peer, nouvelle) => emettre("ghost-cle-changee", { peer, ancienne: "0000 0000", nouvelle });

test("accepter une clé, c'est accepter l'empreinte affichée, pas celle arrivée pendant la comparaison", async () => {
  let enAttente = "1111 1111"; // la clé que Rust garde pour cet ami
  await lancer({
    coffre_etat: "ouvert",
    accepter_nouvelle_cle: ({ empreinte }) => {
      if (empreinte !== enAttente) throw "la clé présentée a encore changé";
    },
  });
  cle(AMI, "1111 1111");
  // La boîte de confirmation bloque la page : une autre clé remplace la première chez Rust, et son
  // événement attend.
  confirmer = (texte) => {
    assert.match(texte, /1111 1111/);
    enAttente = "2222 2222";
    setTimeout(() => cle(AMI, enAttente));
    return true;
  };
  q("#btnCleAccepter").onclick();
  await calme();
  assert.deepEqual(appelsDe("accepter_nouvelle_cle"), [{ code: AMI, empreinte: "1111 1111" }]);
  assert.ok(visible("#noticeBanner"), "le refus se voit");
  assert.match(q("#noticeText").textContent, /encore changé/);
  assert.ok(visible("#cleBanner"));
  assert.match(q("#cleText").textContent, /nouvelle : 2222 2222/, "la bannière montre la clé à comparer maintenant");
});

test("une clé arrivée pendant l'enregistrement de la précédente reste à juger", async () => {
  let finir;
  await lancer({ coffre_etat: "ouvert", accepter_nouvelle_cle: () => new Promise((r) => (finir = r)) });
  cle(AMI, "1111 1111");
  cle(AUTRE, "3333 3333");
  q("#btnCleAccepter").onclick();
  await calme();
  cle(AMI, "2222 2222");
  finir();
  await calme();
  assert.match(q("#cleText").textContent, /nouvelle : 2222 2222/, "jamais montrée : ni acceptée, ni perdue");
  q("#btnCleRefuser").onclick();
  assert.match(q("#cleText").textContent, /nouvelle : 3333 3333/);
});

/** La modale demande la mise à jour, et ne propose rien d'autre. */
function seuleLaMiseAJour() {
  assert.ok(visible("#coffreWrap"));
  assert.match(q("#coffreTitre").textContent, /à jour/);
  for (const id of ["#coffreSaisie", "#btnCoffreDeCote", "#btnSecoursRestaurer"]) assert.ok(!visible(id), id);
  assert.match(q("#coffreEtatReglages").textContent, /version plus récente/);
  assert.match(q("#coffreBannerText").textContent, /mets ghost link à jour/);
}

test("coffre d'une version plus récente, su dès le démarrage : ni saisie, ni mise de côté, ni restauration", async () => {
  await lancer({ coffre_etat: "plus-recent" });
  seuleLaMiseAJour();
  // Un ami frappe : le Journal ne parle pas d'un coffre « verrouillé », qu'il suffirait d'ouvrir.
  const journal = [];
  q("#log").prepend = (ligne) => void journal.push(ligne.textContent);
  emettre("ghost-tunnel-refus", { peer: AMI, motif: "verrouille", texte: "" });
  assert.match(journal.join(), /connexion refusée, ton coffre n'est pas ouvert\./);
});

test("contenu d'une version plus récente, su une fois le coffre ouvert : la modale change alors", async () => {
  let etat = "verrouille";
  await lancer({
    coffre_etat: () => etat,
    coffre_ouvrir: () => {
      etat = "plus-recent";
      throw "ce coffre vient d'une version plus récente de ghost link : mets ghost link à jour";
    },
  });
  assert.ok(visible("#btnCoffreDeCote") && visible("#btnSecoursRestaurer"), "avant la phrase, la version du contenu n'est pas connue");
  q("#coffrePhrase").value = "une phrase de passe";
  q("#btnCoffreValider").onclick();
  await calme();
  assert.ok(visible("#coffreErreur"));
  seuleLaMiseAJour();
});

test("format plus récent, su seulement en restaurant : refusée, la restauration n'est plus proposée", async () => {
  let etat = "verrouille"; // le fichier ne se lisait pas au démarrage
  await lancer({
    coffre_etat: () => etat,
    secours_restaurer: () => {
      etat = "plus-recent";
      throw "ce coffre vient d'une version plus récente de ghost link : mets ghost link à jour";
    },
  });
  q("#btnSecoursRestaurer").onclick();
  for (const id of ["#restaurationPartA", "#restaurationPartB", "#restaurationPhrase", "#restaurationPhrase2"]) q(id).value = "une phrase de passe";
  q("#btnRestaurer").onclick();
  await calme();
  assert.match(q("#restaurationErreur").textContent, /à jour/);
  q("#btnRestaurationFermer").onclick();
  seuleLaMiseAJour();
});

// Un groupe ne redit pas ses refus : ceux de tous ses membres doivent tenir dans la bannière.
test("cinq membres d'un groupe refusent à la fois : la bannière les nomme tous", async () => {
  await lancer({ coffre_etat: "ouvert" });
  const { memberName } = await import("../ui/js/state.js");
  const membres = [..."12345"].map((c) => c.repeat(64));
  const texte = "ce pair n'accepte que ses amis appairés en personne : appairez-vous d'abord.";
  for (const peer of membres) emettre("ghost-tunnel-refus", { peer, motif: "appaires-seulement", texte });
  assert.ok(visible("#noticeBanner"));
  assert.equal(q("#noticeText").textContent, "🔒 " + membres.map((m) => memberName(m)).join(", ") + " : " + texte);
});

// Rust ne rend l'échec qu'après avoir attendu la réponse de l'ami : l'utilisateur a pu fermer le dialogue,
// ou l'ouvrir pour quelqu'un d'autre.
for (const [cas, geste, ouvertPour] of [
  ["dialogue encore ouvert : il le dit", () => {}, AMI],
  ["dialogue fermé : la bannière le dit", () => q("#btnAppairageFermer").onclick(), null],
  ["dialogue rouvert pour un autre : la bannière le dit, pas lui", (s) => s.ouvrirAppairage(AUTRE), AUTRE],
]) {
  test("appairage que l'ami ne confirme pas, " + cas, async () => {
    let echouer;
    const s = await lancer({ coffre_etat: "ouvert", appairage_saisir: () => new Promise((_, non) => (echouer = non)) });
    s.ouvrirAppairage(AMI);
    q("#appairageSaisie").value = "le code affiché";
    q("#btnAppairageSaisir").onclick();
    await calme();
    assert.match(q("#appairageStatut").textContent, new RegExp("en cours.*jusqu'à " + APPAIRAGE_MAX_S + " s"));
    geste(s);
    echouer("l'appairage est enregistré chez toi, mais ton ami ne l'a pas confirmé");
    await calme();
    const dialogue = /pas confirmé/.test(q("#appairageStatut").textContent);
    const banniere = visible("#noticeBanner") && /pas confirmé/.test(q("#noticeText").textContent);
    assert.deepEqual([dialogue, banniere], [ouvertPour === AMI, ouvertPour !== AMI]);
    if (banniere) assert.match(q("#noticeText").textContent, /aaaa/, "la bannière dit de quel ami il s'agit");
  });
}

test("appairage que l'ami ne confirme pas : il est enregistré de ce côté, le badge de l'ami est relu", async () => {
  const s = await lancer({
    coffre_etat: "ouvert",
    appairage_saisir: () => {
      throw "l'appairage est enregistré chez toi, mais ton ami ne l'a pas confirmé";
    },
  });
  const relecture = () => new Promise((r) => setTimeout(r, 300));
  await relecture(); // celle du lancement
  const avant = statutsRelus;
  s.ouvrirAppairage(AMI);
  q("#appairageSaisie").value = "le code affiché";
  q("#btnAppairageSaisir").onclick();
  await relecture();
  assert.equal(statutsRelus, avant + 1);
});

test("une mise de côté qui échoue dit pourquoi", async () => {
  await lancer({
    coffre_etat: "illisible:contenu",
    coffre_mettre_de_cote: () => {
      throw "mise de côté impossible : accès refusé";
    },
  });
  q("#btnCoffreDeCote").onclick();
  await calme();
  assert.ok(visible("#coffreWrap"));
  assert.match(q("#coffreErreur").textContent, /accès refusé/);
  assert.ok(visible("#coffreErreur"));
});

for (const accord of [false, true]) {
  test("parts de secours, fenêtre visible des captures, " + (accord ? "accepté : affichées, et la fenêtre le dit" : "refusé : rien ne s'affiche"), async () => {
    const questions = [];
    await lancer({
      coffre_etat: "ouvert",
      secours_creer: ({ captureAcceptee }) => {
        if (!captureAcceptee) throw "CAPTURE_VISIBLE:Windows a refusé de cacher la fenêtre.";
        return ["PART-1", "PART-2", "PART-3"];
      },
    });
    confirmer = (texte) => {
      questions.push(texte);
      assert.equal(q("#secoursPart1").textContent, "", "affichée avant l'avertissement");
      return accord;
    };
    q("#secoursPhrase").value = "une phrase de passe";
    q("#btnSecoursCreer").onclick();
    await calme();
    assert.equal(questions.length, 1);
    assert.match(questions[0], /Windows a refusé/);
    assert.equal(q("#secoursPart1").textContent, accord ? "PART-1" : "");
    assert.deepEqual([visible("#secoursEtape2"), visible("#secoursErreur")], [accord, !accord]);
    if (accord) assert.match(q("#secoursCaptures").textContent, /n'est pas cachée/);
    else assert.match(q("#secoursErreur").textContent, /Rien n'a été affiché/);
  });
}

test("parts de secours fermées : une protection qui ne revient pas au réglage se voit dans la bannière", async () => {
  await lancer({
    coffre_etat: "ouvert",
    secours_fermer: () => {
      throw "Windows n'a pas remontré la fenêtre.";
    },
  });
  q("#btnSecoursFermer").onclick();
  await calme();
  assert.ok(visible("#noticeBanner"), "seulement au Journal");
  assert.match(q("#noticeText").textContent, /captures d'écran.*Windows n'a pas remontré la fenêtre/);
});

test("la phrase ratée sur l'ancien coffre ne préremplit pas celle du nouveau", async () => {
  let etat = "verrouille";
  await lancer({
    coffre_etat: () => etat,
    coffre_ouvrir: () => {
      throw "phrase de passe incorrecte";
    },
    coffre_mettre_de_cote: () => {
      etat = "absent";
      return "coffre.bin.illisible-1";
    },
  });
  q("#coffrePhrase").value = "une phrase ratée";
  q("#btnCoffreValider").onclick();
  await calme();
  assert.match(q("#coffreErreur").textContent, /incorrecte/);
  assert.equal(q("#coffrePhrase").value, "une phrase ratée", "gardée : on corrige une faute de frappe");
  q("#btnCoffreDeCote").onclick();
  await calme();
  assert.equal(q("#coffrePhrase").placeholder, "Nouvelle phrase de passe");
  assert.deepEqual([q("#coffrePhrase").value, q("#coffrePhrase2").value], ["", ""]);
  assert.ok(visible("#coffreWrap") && !visible("#coffreErreur"));
});

// « N'accepter que mes amis appairés » : Rust ferme les liens et n'appelle plus ; la page le dit.

/** Coche ou décoche la case, comme l'utilisateur. */
async function regler(on) {
  q("#setAppairesSeulement").checked = on;
  await q("#setAppairesSeulement").onchange();
}
const notice = () => (visible("#noticeBanner") ? q("#noticeText").textContent : "");

test("« amis appairés seulement » allumé : la question dit les trois effets, la bannière nomme les liens fermés", async () => {
  await lancer({ coffre_etat: "ouvert", get_appaires_seulement: false, set_appaires_seulement: [AMI, AUTRE] });
  let question = "";
  confirmer = (texte) => ((question = texte), false);
  await regler(true);
  assert.deepEqual([q("#setAppairesSeulement").checked, appelsDe("set_appaires_seulement")], [false, []], "refusé : rien ne change");
  assert.match(question, /ne pourront plus se connecter à toi/);
  assert.match(question, /liens ouverts se ferment/);
  assert.match(question, /ne les appelle plus de lui-même/);
  assert.match(question, /toujours les appeler toi-même/);

  confirmer = () => true;
  relances = 0;
  const avant = statutsRelus;
  await regler(true);
  assert.deepEqual(appelsDe("set_appaires_seulement"), [{ on: true }]);
  assert.match(notice(), /Liens fermés : .*aaaa.*, .*bbbb/, "l'utilisateur voit qui vient d'être coupé");
  assert.deepEqual(liensFermes, [AMI, AUTRE], "leur vidéo WebRTC continue");
  assert.ok(statutsRelus > avant, "le panneau du groupe est repeint");
  assert.equal(relances, 0, "rien à rappeler");
});

test("« amis appairés seulement » allumé sans lien à fermer : aucune notice, rien d'inventé", async () => {
  await lancer({ coffre_etat: "ouvert", get_appaires_seulement: false, set_appaires_seulement: [] });
  await regler(true);
  assert.equal(notice(), "");
  assert.deepEqual(liensFermes, [], "une vidéo WebRTC a pu rester sans lien");
});

test("« amis appairés seulement » éteint : les groupes rappellent les membres qu'il écartait", async () => {
  await lancer({ coffre_etat: "ouvert", get_appaires_seulement: true, set_appaires_seulement: [] });
  assert.equal(q("#setAppairesSeulement").checked, true);
  relances = 0;
  await regler(false);
  assert.deepEqual(appelsDe("set_appaires_seulement"), [{ on: false }]);
  assert.equal(relances, 1);
  assert.equal(liensFermes, null, "rien à couper");
});

test("« amis appairés seulement » refusé par Rust : la case revient, rien n'est relancé", async () => {
  await lancer({
    coffre_etat: "ouvert",
    get_appaires_seulement: true,
    set_appaires_seulement: () => {
      throw "coffre non enregistré : disque plein";
    },
  });
  relances = 0;
  await regler(false);
  assert.equal(q("#setAppairesSeulement").checked, true);
  assert.match(notice(), /disque plein/);
  assert.deepEqual([relances, liensFermes], [0, null]);
});

for (const [reglage, attendu] of [
  [true, 1],
  [false, 0],
]) {
  test("appairage réussi, « amis appairés seulement » " + (reglage ? "allumé : l'ami rejoint les groupes sans attendre" : "éteint : rien à relancer"), async () => {
    await lancer({ coffre_etat: "ouvert", get_appaires_seulement: reglage });
    relances = 0;
    emettre("ghost-appairage", { peer: AMI, empreinte: "1111 1111", remplacee: false });
    assert.equal(relances, attendu);
  });
}
