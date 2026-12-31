// Un échec que l'utilisateur subit se voit dans la bannière (`notifier`), pas seulement au Journal : il
// est rangé dans les Réglages, fermés par défaut. Exercé sur les fonctions compilées de ui/js.

import { test } from "node:test";
import assert from "node:assert/strict";
import * as consentement from "../ui/js/consentement-logique.js";
import { noteNonEnvoye } from "../ui/js/diffusion-logique.js";
import { ajouterNotice } from "../ui/js/notices.js";
import { texteEchecNatif } from "../ui/js/politique-video.js";
import { ecouteur, executer } from "./js-compile.mjs";

const { FileConsentement, texteClicRefuse, texteReceptionArretee } = consentement;

/** Ce que l'utilisateur lit : `avis` (la bannière) et `journal`. */
function monde(voisins) {
  const m = { avis: [], journal: [], log: (t) => void m.journal.push(t), notifier: (t) => void m.avis.push(t), ...voisins };
  return m;
}

/** Un seul avis, le même au Journal. */
function unSeulAvis(m, attendu) {
  assert.equal(m.avis.length, 1, "seulement au Journal : " + m.journal.join(" | "));
  assert.match(m.avis[0], attendu);
  assert.ok(m.journal.includes(m.avis[0]), "absent du Journal : " + m.journal.join(" | "));
}

/** Faux DOM : un sélecteur rend toujours le même élément, qui garde ses textes, ses classes et ses clics. */
function page() {
  const elements = {};
  return (selecteur) => {
    const classes = new Set();
    return (elements[selecteur] ??= {
      textContent: "",
      classList: {
        add: (c) => void classes.add(c),
        remove: (c) => void classes.delete(c),
        contains: (c) => classes.has(c),
        toggle: (c, oui) => void (oui ? classes.add(c) : classes.delete(c)),
      },
    });
  };
}

/** Laisse finir ce qu'un clic a lancé sans qu'on puisse l'attendre. */
const laisserFinir = () => new Promise((r) => setTimeout(r, 0));

for (const [fonction, commande, bulles] of [
  ["deposer1a1", "send_img", []],
  ["deposerGroupe", "send_gimg", ["⚠️ non envoyé"]],
]) {
  test("image glissée, " + commande + " échoue : la bannière le dit, et aucune bulle ne la montre envoyée", async () => {
    const vues = [];
    const m = monde({
      S: { currentPeer: "A", openGroupId: "g" },
      loadGroups: () => [{ id: "g", members: ["A"] }],
      lireImageDeposee: async () => ({ ok: true, bytes: new Uint8Array([1]) }),
      mimeDepuisOctets: () => "image/png",
      myName: () => "moi",
      baseName: (p) => p,
      invoke: async (c) => {
        throw c + " : session coupée";
      },
      $: page(),
      URL: { createObjectURL: () => "blob:x" },
      Blob: class {},
      addImgBubble: () => (vues.push({ note: "montrée envoyée" }), vues.at(-1)),
      annoterBulle: (bulle, note) => void (bulle.note = note),
      noteNonEnvoye,
    });
    await executer("transfer.js", [fonction, "envoyerImageGroupe"], m)[fonction]("photo.png", "image/png");
    assert.deepEqual(m.avis, ["🖼️ Image non envoyée : " + commande + " : session coupée"]);
    assert.deepEqual(vues.map((b) => b.note), bulles);
  });
}

test("image trop lourde, à envoyer en fichier pendant un autre envoi : elle attend, et la bannière le dit", async () => {
  for (const occupe of [true, false]) {
    const [$, prets, clics] = [page(), [], []];
    Object.assign($("#btnSend"), { disabled: occupe, click: () => void clics.push("envoyer") });
    const m = monde({
      $, S: { currentPeer: "A" }, baseName: (p) => p, setFile: (p) => void prets.push(p),
      lireImageDeposee: async () => ({ ok: false, tropGrande: true }), accepteRepliFichier: () => true,
    });
    await executer("transfer.js", ["deposer1a1"], m).deposer1a1("photo.png", "image/png");
    assert.deepEqual([prets, clics], [["photo.png"], occupe ? [] : ["envoyer"]]);
    assert.equal(m.avis.length, occupe ? 1 : 0);
    if (occupe) assert.match(m.avis[0], /déjà en cours.*« photo\.png ».*« Envoyer le fichier ».*Un seul fichier peut attendre/);
  }
});

test("tous les octets confiés au réseau, pas encore arrivés : la barre le dit, et « Annuler » reste", () => {
  const $ = page();
  $("#sendBar").style = {};
  const avance = ecouteur("transfer.js", "ghost-send-progress", { $, S: { sT: 0 }, performance });
  for (const [sent, dit] of [[4, "44%"], [9, "📡 derniers octets en route…"]]) {
    avance({ payload: { name: "a.pdf", sent, size: 9 } });
    assert.equal($("#sendPct").textContent, dit);
  }
  assert.ok(!$("#btnCancelSend").classList.contains("hidden"));
});

for (const [module, evenement, payload, attendu] of [
  ["transfer.js", "ghost-recv-failed", { name: "a.pdf", error: "disque absent" }, /« a\.pdf » accepté.*\(disque absent\).*dossier de réception/],
  ["transfer.js", "ghost-recv-corrupt", { name: "a.pdf" }, /corrompu.*a\.pdf/],
  ["transfer.js", "ghost-recv-cancel", { name: "a.pdf", raison: "inactivite" }, /« a\.pdf » abandonnée.*5 minutes/],
  ["transfer.js", "ghost-recv-cancel", { name: "a.pdf", raison: "coupure" }, /« a\.pdf » abandonnée : la connexion s'est coupée/],
  ["transfer.js", "ghost-recv-cancel", { name: "a.pdf", raison: "expediteur" }, /« a\.pdf » abandonnée : l'expéditeur a arrêté l'envoi/],
  ["transfer.js", "ghost-recv-cancel", { name: "a.pdf", raison: "ecriture" }, /« a\.pdf » abandonnée : ce PC n'a pas pu l'enregistrer \(disque plein ou débranché \?\)\. Vérifie le dossier de réception/],
  ["groups.js", "ghost-grecv-corrupt", { name: "a.pdf", from: "A", raison: "corrompu" }, /corrompu.*« a\.pdf » \(de ami A\)/],
  ["groups.js", "ghost-grecv-corrupt", { name: "a.pdf", from: "A", raison: "ecriture" }, /« a\.pdf » \(de ami A\) abandonnée : ce PC n'a pas pu l'enregistrer/],
  ["groups.js", "ghost-grecv-corrupt", { name: "a.pdf", from: "A", raison: "coupure" }, /« a\.pdf » \(de ami A\) abandonnée : la connexion s'est coupée/],
]) {
  test(evenement + " : un fichier accepté qui n'arrivera pas est expliqué dans la bannière", () => {
    const m = monde({ $: page(), memberName: (c) => "ami " + c, texteReceptionArretee });
    executer("transfer.js", ["retirerBarreReception"], m);
    ecouteur(module, evenement, m)({ payload });
    assert.equal(m.avis.length, 1, "seulement au Journal : " + m.journal.join(" | "));
    assert.match(m.avis[0], attendu);
    assert.deepEqual(m.journal, m.avis);
  });
}

for (const [evenement, payload, fini] of [
  ["ghost-recv-done", { path: "C:\\recus\\a.pdf" }, true],
  ["ghost-recv-cancel", { raison: "annulee" }, true],
  ["ghost-recv-corrupt", {}, true],
  // Ceux-là n'ont jamais eu de barre : s'il y en a une, c'est celle d'un autre, même s'il porte le même nom.
  ["ghost-recv-failed", {}, false],
  ["ghost-recv-nospace", {}, false],
  ["ghost-recv-rejected", { refusee: true }, false],
]) {
  test(evenement + " : la barre d'une autre réception reste, avec son bouton « Annuler »", () => {
    for (const montre of ["a.pdf", "autre.zip"]) {
      const $ = page();
      Object.assign($("#recvList"), { querySelector: () => null, prepend() {} });
      $("#recvName").textContent = montre;
      const m = monde({
        $, texteReceptionArretee, fmt: String, S: { fileOffers: { retirer() {} } }, paintFileOffer() {}, avertirDuFichierRecu() {},
        guessImageMime: () => null, document: { createElement: () => ({ append() {} }) },
      });
      executer("transfer.js", ["retirerBarreReception"], m);
      ecouteur("transfer.js", evenement, m)({ payload: { name: "a.pdf", ...payload } });
      assert.equal($("#recvBox").classList.contains("hidden"), fini && montre === "a.pdf", montre);
    }
  });
}

for (const [module, evenement] of [
  ["transfer.js", "ghost-recv-done"],
  ["groups.js", "ghost-grecv-done"],
]) {
  test(evenement + " : le fichier est là, mais sans la marque de Windows, ou sans son nom : la bannière le dit", () => {
    const [marque, nom] = [/ne garde pas la marque « venu d'Internet »/, /« a\.pdf » est arrivé entier.*il s'appelle encore « a\.pdf\.incomplet »\. .*renomme-le/];
    for (const [motw, provisoire, attendus] of [
      [true, false, []],
      [false, false, [marque]],
      [true, true, [nom]],
      [false, true, [marque, nom]],
    ]) {
      const m = monde({
        $: () => ({ classList: { add() {} }, querySelector: () => null, prepend() {} }),
        S: {},
        document: { createElement: () => ({ append() {} }) },
        guessImageMime: () => null,
        loadGroups: () => [],
        memberName: (c) => c,
      });
      executer("dom.js", ["baseName"], m);
      executer("transfer.js", ["avertirDuFichierRecu", "retirerBarreReception"], m);
      const path = "C:\\recus\\a.pdf" + (provisoire ? ".incomplet" : "");
      ecouteur(module, evenement, m)({ payload: { name: "a.pdf", from: "A", size: 3, path, motw, provisoire } });
      assert.equal(m.avis.length, attendus.length, m.avis.join(" | "));
      attendus.forEach((a, i) => assert.match(m.avis[i], a));
      const journal = m.journal.join("\n");
      assert.deepEqual([!motw, provisoire], [/Marque « venu d'Internet » absente/.test(journal), /s'appelle encore/.test(journal)], journal);
    }
  });

  test(evenement + " : une image qui garde son nom provisoire s'affiche quand même, et son chemin est montré", async () => {
    const chemin = "C:\\recus\\photo.jpg.incomplet";
    const crees = [], lus = [], montrees = [];
    const m = monde({
      $: () => ({ classList: { add() {} }, querySelector: () => null, prepend() {} }),
      S: { openGroupId: "g", currentPeer: "A" },
      document: { createElement: () => (crees.push({ append() {} }), crees.at(-1)) },
      loadGroups: () => [{ id: "g", members: ["A"] }],
      memberName: (c) => c,
      invoke: async (c, a) => (lus.push([c, a.path]), new ArrayBuffer(1)),
      versOctets: () => new Uint8Array(1),
      mimeDepuisOctets: () => "image/jpeg",
      Blob,
      URL: { createObjectURL: () => "blob:x" },
      addImgBubble: () => void montrees.push(1),
      marquerImage() {},
    });
    executer("dom.js", ["baseName", "guessImageMime"], m);
    executer("transfer.js", ["avertirDuFichierRecu", "retirerBarreReception"], m);
    ecouteur(module, evenement, m)({ payload: { name: "photo.jpg", from: "A", size: 3, path: chemin, motw: true, provisoire: true } });
    await laisserFinir();
    assert.deepEqual([lus, montrees.length], [[["read_image_bytes", chemin]], 1]);
    assert.ok(module === "groups.js" ? m.journal.some((t) => t.includes(chemin)) : crees.some((d) => d.textContent === chemin), "où est le fichier ?");
  });
}

test("fichier refusé d'office : l'avis dit quoi faire, même quand aucun n'est affiché", () => {
  const m = monde({ memberName: (c) => c });
  ecouteur("transfer.js", "ghost-offer-refused", m)({ payload: { from: "B", reason: "trop" } });
  assert.deepEqual(m.avis, ["📄 Un fichier proposé par B a été refusé d'office (trop). Réponds à ceux qui sont affichés ou attends deux minutes, puis demande-lui de le renvoyer."]);
});

test("tout est parti : « Annuler » disparaît, il ne pourrait plus rien arrêter", () => {
  const caches = [];
  const $ = (s) => ({ style: {}, classList: { add: (c) => caches.push(s + " " + c) } });
  ecouteur("transfer.js", "ghost-send-verifying", { $ })({ payload: { name: "a.pdf" } });
  assert.deepEqual(caches, ["#btnCancelSend hidden"]);
});

test("envoi : « Annuler » se voit pendant l'envoi seulement, et revient au suivant, quelle que soit la fin", async () => {
  const appels = [];
  let finir;
  const $ = page();
  const m = monde({
    S: {},
    $: (s) => Object.assign($(s), { style: {}, addEventListener() {} }),
    listen() {},
    baseName: (p) => p,
    sendChat() {},
    pickAndSendImage() {},
    document: { addEventListener() {}, querySelectorAll: () => [] },
    window: { addEventListener() {} },
    invoke: (c) => (appels.push(c), c === "send_file" ? new Promise((oui, non) => void (finir = { oui, non })) : Promise.resolve()),
  });
  executer("transfer.js", ["initTransfer"], m).initTransfer();
  $("#filePath").value = "a.pdf";
  const etat = () => [$("#btnCancelSend").classList.contains("hidden"), !!$("#btnSend").disabled];
  for (const [fin, valeur, dit, avis] of [
    ["oui", "a.pdf", "✅ envoyé", 0],
    ["non", "annulé", "✗ annulé", 0],
    ["non", "refusé par le pair", "✗ erreur", 1],
    ["oui", "a.pdf", "✅ envoyé", 0],
  ]) {
    m.avis = [];
    const envoi = $("#btnSend").onclick();
    assert.deepEqual(etat(), [false, true], "pendant l'envoi");
    $("#btnCancelSend").onclick();
    assert.equal(appels.at(-1), "cancel_send");
    finir[fin](valeur);
    await envoi;
    await laisserFinir();
    assert.deepEqual([etat(), $("#sendPct").textContent, m.avis.length], [[true, false], dit, avis]);
  }
});

test("réception annulée par l'utilisateur : il le sait, le Journal suffit", () => {
  const m = monde({ $: page(), retirerBarreReception() {} });
  ecouteur("transfer.js", "ghost-recv-cancel", m)({ payload: { name: "a.pdf", raison: "annulee" } });
  assert.deepEqual([m.avis, m.journal], [[], ["Réception annulée : a.pdf"]]);
});

for (const [module, evenement, payload, attendu] of [
  ["call.js", "ghost-audio-error", { scope: "call", reason: "casque débranché" }, /Appel coupé : casque débranché/],
  ["groups.js", "ghost-audio-error", { scope: "group", reason: "casque débranché" }, /Appel de groupe coupé : casque débranché/],
  ["groups.js", "ghost-video-ended", { reason: "encodeur perdu" }, /Partage natif interrompu : encodeur perdu/],
]) {
  test(module + ", " + evenement + " : ce qui s'arrête tout seul est expliqué dans la bannière", () => {
    const m = monde({
      S: { inCall: true, inGroupCall: true, localScreenNative: true },
      nativeShareEpoch: 0,
      invoke: async () => {},
      setCallUI() {},
      stopGroupCall() {},
      stopScreen() {},
    });
    ecouteur(module, evenement, m)({ payload });
    unSeulAvis(m, attendu);
  });
}

test("appel accepté dont le micro ne s'ouvre pas : la bannière le dit, et l'appelant n'attend pas tout seul", async () => {
  const commandes = [];
  const m = monde({
    $: page(),
    S: { inCall: false },
    ringTimer: 0,
    listen() {},
    loadAudioDevices() {},
    invoke: async (commande, { signal }) => {
      commandes.push([commande, signal]);
      throw commande === "call_start" ? "aucun micro" : "session fermée";
    },
  });
  executer("call.js", ["initCall", "setCallUI", "hideCallOffer"], m).initCall();
  await m.$("#btnCallAccept").onclick();
  await laisserFinir();
  unSeulAvis(m, /[Aa]ppel.*aucun micro/);
  assert.ok(m.journal.some((l) => l.includes("session fermée")), "l'appelant n'est pas prévenu, et rien ne le dit");
  assert.equal(m.S.inCall, false);
  assert.deepEqual(commandes, [["call_start", false], ["call_stop", true]], "l'appelant se croit en communication");
});

/** Partage d'écran lancé depuis un groupe en appel, son demandé. `rendre` : la réponse de chaque commande. */
async function partager(fonction, rendre) {
  const flux = { getVideoTracks: () => [] };
  const m = monde({
    $: page(),
    S: { openGroupId: "g", meshOnline: new Set(), localScreen: null, localScreenNative: false },
    loadGroups: () => [{ id: "g", members: ["A"] }],
    inThisCall: () => true,
    confirm: () => true,
    invoke: async (commande) => rendre[commande](),
    // Chemin natif.
    nativeShareEpoch: 0,
    lastNativeLevel: 0,
    nativeShareName: "",
    nativeShareMembers: [],
    nativeShareGidLocal: "",
    nativeSharePid: null,
    currentFps: () => ({ fps: 60 }),
    currentRes: () => ({ w: 0, h: 0 }),
    webrtcActif: () => false,
    texteEchecNatif,
    showNativePlaceholder() {},
    // Chemin WebRTC.
    nativeVideoWanted: () => false,
    videoPrivacyOk: () => true,
    stock: { getItem: () => "1" },
    navigator: { mediaDevices: { getDisplayMedia: async () => flux } },
    disarmScreenWatchdog() {},
    showTile() {},
    ensureGroupPcs() {},
    addStreamToPcs() {},
    screenUpgraded: false,
    screenEncoderChecked: false,
    // Les deux.
    screenBusy: false,
    screenAudioNative: false,
  });
  await executer("groups.js", [fonction], m)[fonction]({ id: "g", members: ["A"] }, { kind: "screen", id: "ÉCRAN 2" });
  assert.equal(m.screenBusy, false, "le bouton reste bloqué");
  return m;
}
const parti = (monitorFound) => () => ({ w: 1920, h: 1080, fps: 60, monitor: "ÉCRAN 1", monitorFound });
const refuse = (raison) => async () => {
  throw raison;
};

test("partage d'écran natif impossible : la bannière dit pourquoi", async () => {
  unSeulAvis(await partager("startScreenNative", { video_share_start: refuse("pas d'encodeur") }), /pas d'encodeur/);
});

for (const [chemin, fonction] of [
  ["natif", "startScreenNative"],
  ["WebRTC", "startScreen"],
]) {
  test("partage d'écran " + chemin + " dont le son est indisponible : la bannière le dit", async () => {
    const m = await partager(fonction, { video_share_start: parti(true), screen_audio_start: refuse("aucune sortie audio") });
    unSeulAvis(m, /sans le son.*aucune sortie audio/);
    assert.equal(m.screenAudioNative, false);
  });
}

test("écran choisi introuvable : la bannière nomme celui qui est diffusé à sa place", async () => {
  unSeulAvis(await partager("startScreenNative", { video_share_start: parti(false), screen_audio_start() {} }), /introuvable.*ÉCRAN 1/);
});

for (const fonction of ["sendImage1to1", "sendImageGroup"]) {
  const module = fonction === "sendImage1to1" ? "transfer.js" : "groups.js";
  for (const [cas, image, attendu] of [
    ["d'un type refusé", { type: "image/bmp", size: 10 }, /« image\/bmp » non prise en charge/],
    ["trop lourde", { type: "image/png", size: 5 * 1024 * 1024 + 1 }, /> 5 Mo.*glisse-la/],
  ]) {
    test(fonction + ", image collée " + cas + " : la bannière le dit, et rien ne part", async () => {
      const m = monde({
        S: { openGroupId: "g" },
        loadGroups: () => [{ id: "g", members: ["A"] }],
        mimeImageAccepte: (type) => type === "image/png",
        MAX_INLINE_IMG: 5 * 1024 * 1024,
        MAX_INLINE_GIMG: 5 * 1024 * 1024,
        imagePropre: () => assert.fail("image refusée, et pourtant préparée"),
      });
      await executer(module, [fonction], m)[fonction](image);
      unSeulAvis(m, attendu);
    });
  }
}

/** Dépose `chemins` sur la fenêtre, `vue` affichée ; rend aussi ce qui a été remis à une conversation. */
function deposer(chemins, vue) {
  const remis = [];
  const m = monde({
    finSurvol() {},
    modaleMasque: () => false,
    guessImageMime: () => null,
    baseName: (p) => p,
    vueAffichee: (v) => v === vue,
    deposer1a1: (p) => void remis.push(p),
    deposerGroupe: (p) => void remis.push(p),
  });
  ecouteur("transfer.js", "tauri://drag-drop", m)({ payload: { paths: chemins } });
  return { m, remis };
}

test("fichier déposé sans conversation ouverte : la bannière dit quoi faire", () => {
  const { m, remis } = deposer(["a.pdf"], "connect");
  unSeulAvis(m, /« a\.pdf ».*ouvre d'abord une conversation/);
  assert.deepEqual(remis, []);
});

test("plusieurs fichiers déposés : la bannière dit lequel est retenu", () => {
  const { m, remis } = deposer(["a.pdf", "b.pdf", "c.pdf"], "session");
  unSeulAvis(m, /« a\.pdf ».*2 ignoré/);
  assert.deepEqual(remis, ["a.pdf"]);
});

test("fichier déposé sur un groupe qui n'existe plus : la bannière le dit", async () => {
  const m = monde({ S: { openGroupId: "g" }, loadGroups: () => [] });
  await executer("transfer.js", ["deposerGroupe"], m).deposerGroupe("a.pdf", null);
  unSeulAvis(m, /[Oo]uvre un groupe/);
});

test("image glissée illisible : la bannière dit pourquoi elle n'est pas partie", () => {
  const m = monde({});
  executer("transfer.js", ["imageIllisible"], m).imageIllisible("a.png", "fichier verrouillé", false);
  unSeulAvis(m, /« a\.png ».*fichier verrouillé.*clique « 📤 Envoyer le fichier »/);
});

/** La bannière montre une demande de connexion de A depuis assez longtemps pour qu'un clic y réponde. */
function demandeALEcran(S, invoke) {
  const evenements = {};
  let heure = 0;
  const m = monde({
    $: page(),
    S,
    invoke,
    notifier: (t) => void (m.avis = ajouterNotice(m.avis, t)),
    listen: (nom, suite) => void (evenements[nom] = suite),
    Date: { now: () => heure },
    demandes: new FileConsentement(),
    demandeAffichee: undefined,
    texteClicRefuse,
    memberName: (c) => "ami " + c,
    suffixeMode: () => "",
    ensureFpLabel() {},
    loadFriends: () => [],
    confirm: () => true,
  });
  executer("session.js", ["initSession", "peindreDemande", "repondreDemande", "texteDemandePerdue"], m).initSession();
  evenements["ghost-incoming"]({ payload: { id: 7, peer: "A" } });
  heure = 1000;
  return { m, evenements };
}

test("connexion acceptée : le Journal ne l'écrit qu'une fois la réponse arrivée à temps", async () => {
  let repondre;
  const { m } = demandeALEcran({ currentPeer: "B" }, () => new Promise((r) => void (repondre = r)));
  m.$("#btnAccept").onclick();
  await laisserFinir();
  assert.deepEqual(m.journal, [], "écrit avant de savoir si la demande attendait encore");
  m.S.currentPeer = null; // la session d'avant se ferme pendant ce temps
  repondre(true);
  await laisserFinir();
  assert.deepEqual([m.journal, m.avis], [["Session précédente fermée — nouvelle connexion acceptée."], []]);
});

for (const [bouton, dit] of [
  ["#btnAccept", "Connexion acceptée."],
  ["#btnRefuse", "Connexion refusée."],
]) {
  test(bouton + " sur une demande qui n'attendait plus : un seul avis, et le Journal ne dit pas le contraire", async () => {
    let reponse = true;
    const invoke = async (commande, { id, accept }) => {
      assert.deepEqual([commande, id, accept], ["respond_incoming", 7, bouton === "#btnAccept"]);
      return reponse;
    };
    const aTemps = demandeALEcran({ currentPeer: null }, invoke).m;
    aTemps.$(bouton).onclick();
    await laisserFinir();
    assert.deepEqual([aTemps.journal, aTemps.avis], [[dit], []]);

    reponse = false;
    const { m, evenements } = demandeALEcran({ currentPeer: null }, invoke);
    m.$(bouton).onclick();
    await laisserFinir();
    assert.equal(m.avis.length, 1, "réponse perdue en silence : " + m.journal.join(" | "));
    assert.match(m.avis[0], /demande de connexion de ami A n'attend plus/);
    assert.ok(!m.journal.includes(dit), "le Journal dit le contraire : " + m.journal.join(" | "));
    // Rust annonce aussi la fin de cette demande, avant ou après la réponse : toujours un seul avis.
    evenements["ghost-incoming-cancel"]({ payload: { id: 7, peer: "A" } });
    assert.equal(m.avis.length, 1, m.avis.join(" | "));
  });
}

test("réponse à une demande de connexion non transmise : la bannière le dit", async () => {
  const { m } = demandeALEcran({ currentPeer: null }, refuse("commande absente"));
  m.$("#btnAccept").onclick();
  await laisserFinir();
  unSeulAvis(m, /demande de connexion.*commande absente/);
});

for (const [module, evenement, file, peindre, refus] of [
  ["transfer.js", "ghost-recv-rejected", "fileOffers", "paintFileOffer", "Fichier refusé : a.pdf"],
  ["groups.js", "ghost-grecv-rejected", "gfileOffers", "paintGfileOffer", "Fichier de groupe refusé : a.pdf"],
]) {
  /** Rust annonce la fin de l'offre 7, encore à l'écran, ou déjà retirée par un clic (`rafale` fois). */
  const finOffre = (refusee, aLEcran, rafale = 1) => {
    const offres = new FileConsentement();
    if (aLEcran) offres.ajouter({ id: 7, name: "a.pdf" }, 0);
    let peinte = 7;
    const m = monde({
      ...consentement,
      $: page(),
      S: { [file]: offres },
      refuseesDOffice: new Set(),
      [peindre]: () => void (peinte = offres.tete()?.id),
      memberName: (c) => "ami " + c,
      notifier: (t) => void (m.avis = ajouterNotice(m.avis, t)),
    });
    m.avis = ["avis important"];
    const recevoir = ecouteur(module, evenement, m);
    for (let i = 0; i < rafale; i++) recevoir({ payload: { id: 7 + i, name: "a.pdf" + (i || ""), from: "A", refusee } });
    assert.equal(peinte, undefined, "la bannière montre encore l'offre");
    assert.equal(m.avis.shift(), "avis important", "une notice par fichier a chassé les autres");
    return m;
  };

  test(evenement + " : une offre qui n'attend plus quitte la bannière, et une notice dit pourquoi", () => {
    // Déjà retirée : l'utilisateur vient de cliquer « Accepter », trop tard.
    for (const aLEcran of [true, false])
      unSeulAvis(finOffre(false, aLEcran), /Un fichier proposé par ami A n'attend plus de réponse.*délai écoulé, envoi annulé ou connexion coupée.*renvoyer/);
  });

  test(evenement + " : seize offres d'un pair qui part tiennent en une notice, le Journal les nomme", () => {
    const m = finOffre(false, true, 16);
    unSeulAvis(m, /ami A/);
    for (const nom of ["a.pdf ", "a.pdf15 "]) assert.ok(m.journal.some((l) => l.includes(nom)), nom + "n'est nommé nulle part");
  });

  test(evenement + " : un refus de l'utilisateur ne va qu'au Journal", () => {
    const m = finOffre(true, false);
    assert.deepEqual([m.avis, m.journal], [[], [refus]]);
  });
}

test("fichier d'un pair qui n'est dans aucun de mes groupes : refusé sans être montré, sa fin ne va qu'au Journal", () => {
  const offres = new FileConsentement();
  const reponses = [];
  const m = monde({
    ...consentement,
    S: { gfileOffers: offres },
    refuseesDOffice: new Set(),
    paintGfileOffer() {},
    memberName: (c) => "ami " + c,
    loadGroups: () => [{ id: "g", members: ["B"] }],
    invoke: async (...appel) => void reponses.push(appel),
  });
  const offrir = ecouteur("groups.js", "ghost-grecv-offer", m);
  const finir = ecouteur("groups.js", "ghost-grecv-rejected", m);
  // Il part avant que le refus n'arrive (`refusee` faux), ou après.
  for (const refusee of [false, true]) {
    offrir({ payload: { id: 7, name: "a.pdf", size: 1, from: "A" } });
    finir({ payload: { id: 7, name: "a.pdf", from: "A", refusee } });
  }
  assert.deepEqual([offres.taille, m.avis, reponses.length], [0, [], 2], "l'utilisateur est renvoyé vers une offre qu'il n'a jamais vue");
  assert.ok(m.journal.some((l) => l.includes("a.pdf") && l.includes("aucun de tes groupes")), "rien au Journal");
  // Le numéro est oublié avec l'offre : celle d'un membre se dit comme les autres.
  finir({ payload: { id: 7, name: "b.pdf", from: "B", refusee: false } });
  assert.equal(m.avis.length, 1);
});

for (const [module, fonction, commande, file, affichee, peindre] of [
  ["transfer.js", "answerFileOffer", "respond_file", "fileOffers", "offreAffichee", "paintFileOffer"],
  ["groups.js", "answerGfileOffer", "respond_gfile", "gfileOffers", "gfileAffichee", "paintGfileOffer"],
]) {
  test(commande + " échoue : la bannière le dit, l'utilisateur n'attend pas un fichier qui ne viendra pas", async () => {
    const offres = new FileConsentement();
    offres.ajouter({ id: 7, name: "a.pdf" }, 0);
    const m = monde({ S: { [file]: offres }, [affichee]: 7, [peindre]() {}, invoke: refuse("commande absente") });
    assert.equal(executer(module, [fonction], m)[fonction](true), true);
    await laisserFinir();
    unSeulAvis(m, /[Rr]éponse à l'offre de fichier non transmise.*commande absente/);
  });
}

test("coffre créé avec un avis (pas de puce TPM) : la bannière le dit, le coffre est créé", async () => {
  let ferme = false;
  const m = monde({
    $: page(),
    S: {},
    etatCoffre: "absent",
    coffreOccupe: false,
    vueCoffre: () => ({ mode: "creer" }),
    verifierNouvellePhrase: () => null,
    normaliserPhrase: (p) => p,
    erreurCoffre() {},
    fermerModaleCoffre: () => void (ferme = true),
    carnetApresOuverture: async () => false,
    apresChangementCoffre: async () => {},
    invoke: async () => ({ tpmAjoute: false, avis: "deux facteurs au lieu de trois" }),
  });
  await executer("securite.js", ["validerCoffre"], m).validerCoffre();
  assert.ok(ferme);
  assert.equal(m.avis.length, 1);
  assert.match(m.avis[0], /^⚠️ deux facteurs au lieu de trois/);
  assert.ok(m.journal.includes("⚠️ deux facteurs au lieu de trois"));
});

test("vote d'exclusion que personne n'a reçu : la bannière le dit, et il reste à redire au retour d'un membre", async () => {
  const gestes = [];
  const m = monde({
    S: { myCode: "MOI" },
    confirm: () => true,
    memberName: (c) => "ami " + c,
    recordKickVote: () => {},
    saveMyVote: (...a) => void gestes.push(a),
    tallyKick: () => {},
    invoke: async () => {
      throw "message non remis au groupe : lien fermé";
    },
  });
  executer("groups.js", ["castKick"], m).castKick({ id: "g", name: "Amis", members: ["A", "C"] }, "C");
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(m.avis.length, 1, "vote perdu en silence");
  assert.match(m.avis[0], /vote contre ami C.*« Amis ».*lien fermé/);
  assert.deepEqual(gestes, [["g", "C", true]]);
});

for (const [cas, reponse, avis] of [
  ["dont l'annonce n'arrive chez personne : l'appel tient, et la bannière le dit", "message non remis au groupe : lien fermé", 1],
  ["annoncé : aucune bannière", null, 0],
]) {
  test("appel de groupe " + cas, async () => {
    const m = monde({
      S: { meshOnline: new Set(), groupGains: {}, inGroupCall: false, groupCallId: null },
      voiceBeacon: 0,
      window: { setInterval: () => 1 },
      loadGroups: () => [],
      refreshGroupCallUI: () => {},
      $: () => ({}),
      invoke: async () => reponse,
    });
    await executer("groups.js", ["startGroupCall"], m).startGroupCall({ id: "g", name: "Amis", members: ["A"] }, true);
    assert.equal(m.S.inGroupCall, true, "le micro est ouvert : sans cet état, plus de bouton pour raccrocher");
    assert.equal(m.avis.length, avis, m.journal.join(" | "));
    for (const t of m.avis) assert.match(t, /personne.*lien fermé/);
  });
}
