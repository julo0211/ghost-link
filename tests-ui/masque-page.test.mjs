// Couche 5 : la VRAIE page (index.html et ui/js) avec un faux Rust, jouée dans Edge SANS FENÊTRE (le moteur de
// WebView2). Ici, ce que Node seul ne voit pas : une ligne de statut hors de l'écran, un nom d'ami tronqué, l'ordre des
// notices, une case qui reprend une ancienne valeur, le routage d'un dépôt. Un seul lancement pour tous les scénarios,
// profil jetable dans le dossier temporaire, réseau coupé. Sans Edge, ces tests sont SAUTÉS, et le disent.

import { test } from "node:test";
import assert from "node:assert/strict";
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const UI = new URL("../ui/", import.meta.url);
const EDGE = ["C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe"].find(existsSync);

/** Faux Rust et aides de mesure. `REP` : réponse de chaque commande (valeur ou fonction) ; `ETAT` : ce que rend
 *  `masque_etat` ; `APPELS` : les commandes reçues. */
const FAUX = String.raw`
localStorage.clear();
window.confirm = () => true;
const H = {};
window.APPELS = []; window.ERREURS = [];
addEventListener("error", (e) => ERREURS.push(String(e.message)));
addEventListener("unhandledrejection", (e) => ERREURS.push("rejet : " + String(e.reason)));
window.A = "a".repeat(64); window.B = "b".repeat(64); window.C = "c".repeat(64);
window.ETAT = { statut: "aucun", raison: null, exiger: true, resteEnvoi: 3932160, messages: 13653, annonces: 2730, qualite: 1, role: "createur", tpm: true };
window.REP = {
  coffre_etat: "ouvert", coffre_protection: "tpm", mon_empreinte: null,
  carnet_lire: () => JSON.stringify({ ghostlink_name: "Moi", ghostlink_friends: JSON.stringify([
    { name: "Bérénice", code: A, mutual: true }, { name: "Maximilien-Alexandre", code: B, mutual: true }, { name: "Maximilien", code: C, mutual: true }]) }),
  carnet_ecrire: null, webview_purge: { enAttente: false, preferences: null },
  reglages_securite: { anti_capture: true, couverture: true, sondes_presence: false, sans_relais: false, verification_machine: false },
  get_only_friends: false, get_appaires_seulement: false, startup_notices: [], verifier_machine: [], sans_relais_actif: false,
  perm_code: "moi", eph_code: "eph", app_version: "0.0.0", get_download_dir: "C:\\Recus", fingerprint: "0011 2233 4455 6677",
  amis_securite: ({ codes }) => codes.map((code) => ({ code, statut: "appaire", empreinte: null })),
  masque_etats: ({ codes }) => codes.map((code) => ({ code, statut: ETAT.statut, exiger: ETAT.exiger })),
  masque_etat: () => ({ ...ETAT }),
  masque_tirage: { rdseed: true, raison: null },
  masque_supports: [{ racine: "E:\\", nom: "CLE USB", libre: 8e9, serie: 7 }],
  masque_code_ferme: null, session_is_ephemeral: false, check_update: null, probe: true,
};
window.__TAURI__ = {
  core: {
    invoke(cmd, args) {
      APPELS.push(cmd);
      return Promise.resolve().then(() => { const r = REP[cmd]; return typeof r === "function" ? r(args) : r === undefined ? null : r; });
    },
    Channel: class { onmessage = null; },
  },
  event: { listen(n, h) { (H[n] ??= []).push(h); return Promise.resolve(() => {}); } },
};
window.emettre = (n, payload) => (H[n] || []).forEach((h) => h({ payload }));
window.dormir = (ms) => new Promise((r) => setTimeout(r, ms));
window.q = (s) => document.querySelector(s);
window.visible = (s) => { const e = q(s); return !!e && !e.classList.contains("hidden") && e.getClientRects().length > 0; };
window.masqueDe = async (i) => { document.querySelectorAll('#friendsList [data-act="masque"]')[i].click(); await dormir(200); };
/** Le statut de la modale est-il ENTIÈREMENT à l'écran, là où l'utilisateur se trouve (sans rien faire défiler) ? */
window.statut = () => {
  const e = q("#masqueStatut"), r = e.getBoundingClientRect(), m = q("#masqueWrap .modal").getBoundingClientRect();
  const haut = Math.max(m.top, 0), bas = Math.min(m.bottom, innerHeight);
  return { texte: e.textContent, vu: r.height > 0 && r.top >= haut - 1 && r.bottom <= bas + 1, place: [r.top, r.bottom, haut, bas].map(Math.round) };
};
`;

const DEFAUT = [1000, 740]; // taille d'origine de la fenêtre (tauri.conf.json)
const PRET = `emettre("ghost-masque", { peer: S, quoi: "pret", texte: "x", rang: 5, reste: 3932160, messages: 13653 });`;
const ENTETE = (qui) => `
  ETAT.statut = "complet"; const S = ${qui};
  emettre("ghost-connected", S); await dormir(200); ${PRET} await dormir(100);
  const h = (e) => Math.round(e.getBoundingClientRect().height);
  rendre({ entete: h(q("#sessionBox > .chead")), bloc: h(q("#peerLabel").parentElement), nom: q("#peerLabel").textContent,
    pastille: visible("#masquePastille") && q("#masquePastille").getBoundingClientRect().right <= innerWidth });`;

/** nom → [largeur, hauteur, corps]. Un corps finit par `rendre(objet)`. */
const SCENARIOS = {
  "création refusée": [...DEFAUT, `
    REP.masque_creer = () => Promise.reject("la clé refuse l'écriture (protégée ou verrouillée)");
    await masqueDe(0); q("#btnMasqueCreer").click(); await dormir(300);
    rendre(statut());`],
  "création, fenêtre visible des captures": [...DEFAUT, `
    const r = { questions: [], accords: [] }; let accord = false;
    window.confirm = (t) => { r.questions.push(t); return accord; };
    REP.masque_creer = ({ captureAcceptee }) => { r.accords.push(captureAcceptee);
      return captureAcceptee ? { codeTransfert: "CODE-DE-TRANSFERT", fichier: "f.glmasque", qualite: 1 } : Promise.reject("CAPTURE_VISIBLE:Windows a refusé de cacher la fenêtre."); };
    await masqueDe(0); q("#btnMasqueCreer").click(); await dormir(300);
    r.refus = { ...statut(), code: visible("#masqueCodeBox") };
    accord = true; q("#btnMasqueCreer").click(); await dormir(300);
    r.accepte = { code: visible("#masqueCodeBox") && q("#masqueCode").textContent, aide: q("#masqueCodeAide").textContent };
    rendre(r);`],
  "import": [...DEFAUT, `
    await masqueDe(0); const r = {};
    q("#btnMasqueImporter").click(); await dormir(50); r.sansFichier = statut();
    emettre("tauri://drag-drop", { paths: ["E:\\\\photo.png"] }); await dormir(50); r.autreFichier = statut();
    emettre("tauri://drag-drop", { paths: ["E:\\\\ghost-link-masque-00112233.glmasque"] });
    q("#masqueCodeSaisie").value = "0123456789ABCDEFGHJKMNPQRSTV";
    REP.masque_importer = () => { ETAT.statut = "reception-seule"; return { statut: "reception-seule", effacement: "fait", avis: null }; };
    q("#btnMasqueImporter").click(); await dormir(300); r.reussi = statut();
    rendre(r);`],
  "suppression": [...DEFAUT, `
    ETAT.statut = "complet"; await masqueDe(0);
    REP.masque_supprimer = () => { ETAT.statut = "aucun"; return []; };
    q("#btnMasqueSupprimer").click(); await dormir(300);
    rendre(statut());`],
  "suppression ratée en partie": [...DEFAUT, `
    emettre("ghost-recv-corrupt", { name: "photo.png" }); // une notice pas encore lue
    ETAT.statut = "complet"; await masqueDe(0);
    // Tout échoue : la liste entière que Rust peut rendre (deux copies de l'état, quatre fichiers temporaires).
    const reste = (quoi) => quoi + " : fichier resté sur le disque (accès refusé). Relance ghost link et supprime encore ce masque.";
    REP.masque_supprimer = () => { ETAT.statut = "aucun"; return [
      "Ce masque n'a pas pu être noté comme supprimé (accès refusé). Le fichier de transfert de {nom} ne doit plus jamais être importé : détruis la clé USB qui le porte.",
      reste("Ta moitié"), reste("La moitié de {nom}"), reste("L'état du masque"), reste("L'état du masque"),
      ...Array(4).fill(reste("Un fichier temporaire du masque"))]; };
    q("#btnMasqueSupprimer").click(); await dormir(300); const r = { modale: statut() };
    q("#btnMasqueFermer").click(); await dormir(100);
    r.fermee = !visible("#masqueWrap"); r.banniere = visible("#noticeBanner") ? q("#noticeText").textContent.split("\\n") : [];
    rendre(r);`],
  "exiger": [...DEFAUT, `
    ETAT.statut = "complet"; await masqueDe(0);
    const vue = () => ({ coche: q("#masqueExiger").checked, texte: q("#masqueStatut").textContent }), r = {};
    REP.masque_exiger = ({ actif }) => { ETAT.exiger = actif; return null; };
    REP.masque_etat = async () => { r.pendant ??= vue(); await dormir(100); return { ...ETAT }; };
    q("#masqueExiger").click(); await dormir(400); r.apres = vue();
    REP.masque_exiger = () => Promise.reject("coffre refermé");
    q("#masqueExiger").click(); await dormir(400); r.refus = vue();
    rendre(r);`],
  "liste d'amis": [...DEFAUT, `
    REP.masque_etats = ({ codes }) => codes.map((code) => ({ code, statut: code === A ? "complet" : "inutilisable", exiger: true }));
    emettre("ghost-connected", B); await dormir(200); emettre("ghost-disconnected", B); await dormir(100);
    const lignes = [...document.querySelectorAll("#friendsList .item")];
    // Le nom est mesuré par son texte (le premier nœud de la cellule), tel qu'il se voit : jamais au-delà de sa boîte.
    const mesurer = (d) => { const g = d.querySelector(".grow"), bord = g.getBoundingClientRect().right, n = g.firstChild, t = document.createRange();
      t.selectNodeContents(n); const r = t.getBoundingClientRect(), boite = n.nodeType === 1 ? Math.min(bord, n.getBoundingClientRect().right) : bord;
      const badges = [...g.children].filter((b) => b !== n);
      return { nom: n.textContent, place: g.clientWidth, entier: Math.round(r.width), nomVisible: Math.round(Math.min(r.right, boite) - r.left),
        badges: badges.map((b) => [b.textContent, b.getBoundingClientRect().right <= bord + 1]) }; };
    const amis = lignes.map(mesurer);
    const bouton = lignes[1].querySelector('[data-act="masque"]');
    bouton.style.transition = "none"; bouton.focus(); await dormir(100); // l'état visé, pas une image de la transition
    rendre({ amis, clavier: { atteint: document.activeElement === bouton, largeur: Math.round(bouton.getBoundingClientRect().width),
      opacite: getComputedStyle(bouton).opacity, nomVisible: mesurer(lignes[1]).nomVisible } });`],
  "en-tête, nom court, 492": [492, 740, ENTETE("A")],
  "en-tête, nom court, 644": [644, 740, ENTETE("A")],
  "en-tête, nom long, 492": [492, 740, ENTETE("B")],
  "en-tête, nom long, 644": [644, 740, ENTETE("B")],
  "en-tête, nom long, 1000": [...DEFAUT, ENTETE("B")],
  "création en cours, puis code": [...DEFAUT, `
    let finir; REP.masque_creer = () => new Promise((r) => { finir = r; });
    await masqueDe(0); q("#btnMasqueCreer").click(); await dormir(50);
    const r = { grises: ["#btnMasqueCreer", "#btnMasqueImporter"].map((s) => q(s).disabled) };
    q("#btnMasqueFermer").click(); await dormir(20); r.fermer = { ...statut(), ouverte: visible("#masqueWrap") };
    finir({ codeTransfert: "CODE-DE-TRANSFERT", fichier: "f.glmasque", qualite: 1 }); await dormir(100);
    r.code = visible("#masqueCodeBox") && q("#masqueCode").textContent;
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" })); r.echap = visible("#masqueWrap");
    APPELS.length = 0; q("#btnMasqueCodeVu").click(); await dormir(20);
    r.fin = { ouverte: visible("#masqueWrap"), code: q("#masqueCode").textContent, dit: APPELS.includes("masque_code_ferme") };
    rendre(r);`],
  "réponse tardive": [...DEFAUT, `
    let tarde; REP.masque_etat = ({ code }) => code === A ? new Promise((r) => { tarde = () => r({ ...ETAT, statut: "brule" }); }) : { ...ETAT, statut: "complet" };
    await masqueDe(0); q("#btnMasqueFermer").click(); await masqueDe(1);
    const avant = q("#masqueEtat").textContent; tarde(); await dormir(200);
    rendre({ avant, apres: q("#masqueEtat").textContent });`],
  "dépôts": [...DEFAUT, `
    emettre("ghost-connected", A); await dormir(200); APPELS.length = 0; const r = {};
    emettre("tauri://drag-drop", { paths: ["E:\\\\M.GLMASQUE"] }); await dormir(100);
    r.horsModale = { banniere: q("#noticeText").textContent, champ: q("#filePath").value };
    await masqueDe(0); emettre("tauri://drag-drop", { paths: ["E:\\\\photo.png"] }); await dormir(100);
    r.surLaModale = { texte: q("#masqueStatut").textContent, champ: q("#filePath").value };
    r.lusOuEnvoyes = APPELS.filter((c) => /^send_|^read_image/.test(c));
    rendre(r);`],
  "bulles": [...DEFAUT, `
    ETAT.statut = "complet"; emettre("ghost-connected", A); await dormir(200);
    const bulles = () => [...document.querySelectorAll("#chatLog .msg")].map((m) => ({ marquee: m.classList.contains("non-masque"), notes: [...m.querySelectorAll(".masque-note")].map((n) => n.textContent) }));
    emettre("ghost-chat-masque", { peer: A, text: "un", num: 1, envoyeLe: Date.now(), manquants: 2, marqueEcrite: false });
    emettre("ghost-chat", { text: "deux", name: "x", masque: "tunnel-seul" });
    emettre("ghost-chat-masque", { peer: B, text: "trois", num: 1, envoyeLe: Date.now(), manquants: 0, marqueEcrite: true });
    await dormir(50); const r = { recues: bulles(), autreSession: q("#noticeText").textContent };
    REP.send_chat = { protection: "masque", numero: 4 };
    q("#chatInput").value = "quatre"; q("#btnChat").click(); await dormir(100); r.envoyee = bulles().at(-1);
    emettre("ghost-masque", { peer: A, quoi: "texte-refuse", texte: "refusé", numero: 4 }); await dormir(50); r.refusee = bulles().at(-1);
    rendre(r);`],
  "session refermée": [...DEFAUT, `
    const lu = () => visible("#noticeBanner") ? q("#noticeText").textContent : "", r = {};
    emettre("ghost-masque", { peer: A, quoi: "session-anonyme", texte: "x" }); await dormir(50); r.anonyme = lu();
    emettre("ghost-masque", { peer: A, quoi: "session-tardive", texte: "La session avec {nom} est refermée." }); await dormir(50); r.tardive = lu();
    rendre(r);`],
  "rang des avis": [...DEFAUT, `
    ETAT.statut = "complet"; emettre("ghost-connected", A); await dormir(200); const S = A, r = {};
    const vue = () => q("#masquePastille").className + " | " + q("#masquePastille").textContent;
    r.connexion = vue(); ${PRET} await dormir(20); r.pret = vue();
    emettre("ghost-masque", { peer: A, quoi: "attente", texte: "x", rang: 4 }); await dormir(20); r.vieil = vue();
    emettre("ghost-masque", { peer: B, quoi: "attente", texte: "x", rang: 9 }); await dormir(20); r.autreAmi = vue();
    emettre("ghost-masque", { peer: A, quoi: "attente", texte: "x", rang: 6 }); await dormir(20); r.neuf = vue();
    rendre(r);`],
};

/** Joue tous les scénarios en un lancement ; rend nom → résultat. */
function jouerTout() {
  const dossier = mkdtempSync(join(tmpdir(), "gl-page-masque-"));
  try {
    const balise = '<script type="module" src="./js/main.js"></script>';
    const html = readFileSync(new URL("index.html", UI), "utf8");
    assert.ok(html.includes(balise), "balise du module principal introuvable");
    const cadres = Object.entries(SCENARIOS).map(([nom, [l, h, corps]], i) => {
      const rendre = "const rendre = (o) => parent.postMessage({ nom: " + JSON.stringify(nom) + ", o: { ...o, erreurs: ERREURS } }, '*');";
      const suite = `<script type="module">${rendre}\ntry { await dormir(800); ${corps}\n} catch (e) { rendre({ echec: String(e && e.stack || e) }); }</script>`;
      writeFileSync(
        join(dossier, i + ".html"),
        html.replace("<head>", () => `<head><base href="${UI.href}">`).replace(balise, () => `<script>${FAUX}</script>\n${balise}\n${suite}`),
      );
      return { nom, l, h, src: i + ".html" };
    });
    // Un cadre à la fois, à la taille de sa fenêtre ; le résultat part dans un attribut, que --dump-dom rend.
    const hote = `<!doctype html><meta charset="utf-8"><body><script>
      const R = {}; let suivant = () => {};
      addEventListener("message", (e) => { R[e.data.nom] = e.data.o; suivant(); });
      (async () => {
        for (const c of ${JSON.stringify(cadres)}) {
          const f = document.createElement("iframe");
          f.width = c.l; f.height = c.h; f.src = c.src; f.style.border = "0";
          await new Promise((r) => { suivant = r; setTimeout(r, 8000); document.body.append(f); });
          f.remove();
        }
        document.documentElement.setAttribute("data-resultat", btoa(unescape(encodeURIComponent(JSON.stringify(R)))));
      })();
    </script>`;
    writeFileSync(join(dossier, "hote.html"), hote);
    // La sortie va dans un fichier, pas un tube : un processus auxiliaire du navigateur le garderait ouvert.
    const sortie = openSync(join(dossier, "sortie.html"), "w");
    const r = spawnSync(EDGE, [
      "--headless=new", "--dump-dom", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-extensions",
      "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability", "--disable-default-apps",
      "--proxy-server=127.0.0.1:9", "--host-resolver-rules=MAP * ~NOTFOUND", "--allow-file-access-from-files", "--mute-audio",
      "--disable-breakpad", "--disable-crash-reporter", "--user-data-dir=" + join(dossier, "profil"), "--window-size=1200,900",
      "--virtual-time-budget=150000", pathToFileURL(join(dossier, "hote.html")).href,
    ], { timeout: 90_000, windowsHide: true, stdio: ["ignore", sortie, "ignore"] });
    closeSync(sortie);
    const m = /data-resultat="([^"]+)"/.exec(readFileSync(join(dossier, "sortie.html"), "utf8"));
    assert.ok(m, "le navigateur n'a rien rendu (code " + r.status + ", " + String(r.error ?? "sans erreur") + ")");
    return JSON.parse(Buffer.from(m[1], "base64").toString("utf8"));
  } finally {
    rmSync(dossier, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
}

let joue = null;
/** Le navigateur n'est lancé qu'une fois, même s'il échoue : dix essais de suite bloqueraient `npm test`. */
function resultats() {
  if (!joue) {
    try {
      joue = { r: jouerTout() };
    } catch (panne) {
      joue = { panne };
    }
  }
  if (joue.panne) throw joue.panne;
  return joue.r;
}

/** Un test par scénario (ou famille de scénarios). */
function page(nom, verifier) {
  test(nom, { skip: EDGE ? false : "Edge introuvable : à vérifier à la main" }, () => {
    const tous = resultats();
    const r = (cle) => {
      const x = tous[cle];
      assert.ok(x, "scénario sans réponse : " + cle);
      assert.equal(x.echec, undefined, x.echec);
      assert.deepEqual(x.erreurs, [], cle + " : erreurs dans la page");
      return x;
    };
    verifier(r);
  });
}

const vu = (s, attendu) => {
  assert.ok(s.texte.includes(attendu), s.texte);
  assert.ok(s.vu, "statut hors de l'écran (haut, bas, partie visible) : " + s.place + " | " + s.texte);
};

page("p9_ui_page_le_statut_de_la_modale_est_toujours_a_l_ecran", (r) => {
  vu(r("création refusée"), "la clé refuse l'écriture");
  const i = r("import");
  vu(i.sansFichier, "Glisse d'abord sur cette fenêtre");
  vu(i.autreFichier, "« photo.png » n'est pas un fichier de masque");
  vu(i.reussi, "Détruis physiquement la clé USB");
  vu(r("suppression"), "Masque avec Bérénice supprimé.");
  vu(r("suppression ratée en partie").modale, "détruis la clé USB qui le porte");
  vu(r("création en cours, puis code").fermer, "Attends la fin de l'opération en cours.");
});

page("p9_ui_page_le_code_attend_l_accord_quand_les_captures_voient_la_fenetre", (r) => {
  const s = r("création, fenêtre visible des captures");
  assert.equal(s.questions.length, 2);
  for (const q of s.questions) assert.match(q, /Windows a refusé[\s\S]*Créer quand même/);
  assert.deepEqual(s.accords, [false, false, true], "relancé sans accord, ou sans avoir demandé");
  vu(s.refus, "Rien n'a été affiché");
  assert.equal(s.refus.code, false);
  assert.equal(s.accepte.code, "CODE-DE-TRANSFERT");
  assert.match(s.accepte.aide, /n'est pas cachée aux captures/);
  assert.doesNotMatch(s.accepte.aide, /exclue des captures/);
});

page("p9_ui_page_une_session_refermee_d_elle_meme_se_dit", (r) => {
  const s = r("session refermée");
  assert.equal(s.anonyme, "", "l'ouverture du coffre a déjà sa bannière");
  assert.equal(s.tardive, "La session avec Bérénice est refermée.");
});

page("p9_ui_page_la_consigne_de_detruire_la_cle_survit_a_la_fermeture", (r) => {
  const s = r("suppression ratée en partie");
  assert.ok(s.fermee);
  // Une notice pour toute la suppression : une par phrase, la bannière, qui en garde trois, perdait des consignes.
  assert.equal(s.banniere.length, 2, s.banniere.join(" | "));
  const [avant, suppression] = s.banniere;
  assert.match(avant, /photo\.png/, "la suppression a chassé une notice pas encore lue");
  for (const consigne of ["de Bérénice ne doit plus jamais être importé : détruis la clé USB", "Ta moitié : ", "La moitié de Bérénice : ", "L'état du masque : ", "Un fichier temporaire du masque : "]) {
    assert.equal(suppression.split(consigne).length, 2, "« " + consigne + " » absente ou répétée : " + suppression);
  }
});

page("p9_ui_page_la_case_exiger_ne_contredit_jamais_le_statut", (r) => {
  const s = r("exiger");
  assert.deepEqual(s.pendant, { coche: false, texte: "« Exiger » est coupé avec Bérénice." }, "pendant la relecture");
  assert.deepEqual(s.apres, s.pendant);
  assert.deepEqual(s.refus, { coche: false, texte: "coffre refermé" }, "un refus rend la valeur d'avant");
});

page("p9_ui_page_les_noms_et_les_badges_se_lisent_dans_la_liste", (r) => {
  const l = r("liste d'amis");
  assert.deepEqual(l.amis.map((a) => a.nom), ["Bérénice", "Maximilien-Alexandre", "Maximilien"]);
  // Au repos, le nom et ses badges ont toute la ligne : les boutons, invisibles, n'en gardent rien. Quand tout ne tient
  // pas, c'est le nom qui se coupe : aucun badge ne disparaît, quelle que soit la longueur du nom.
  for (const a of l.amis) {
    assert.ok(a.nomVisible >= Math.min(a.entier, 60), a.nom + " : " + a.nomVisible + " px visibles sur " + a.entier + " (place " + a.place + ")");
    for (const [badge, montre] of a.badges) assert.ok(montre, "badge " + badge + " de " + a.nom + " hors de vue");
  }
  assert.equal(l.amis[0].nomVisible, l.amis[0].entier, "un nom court se lit en entier");
  assert.deepEqual(l.amis.map((a) => a.badges.at(-1)[0]), ["🎭", "🎭⚠", "🎭⚠"]);
  // Les boutons restent atteignables au clavier et s'y montrent (même règle qu'au survol) ; le nom se lit encore.
  assert.ok(l.clavier.atteint);
  assert.ok(l.clavier.largeur > 15, "bouton de " + l.clavier.largeur + " px");
  assert.equal(l.clavier.opacite, "1");
  assert.ok(l.clavier.nomVisible >= 70, "nom visible, boutons montrés : " + l.clavier.nomVisible + " px");
});

page("p9_ui_page_l_en_tete_de_session_tient_sur_sa_hauteur", (r) => {
  for (const cle of Object.keys(SCENARIOS).filter((k) => k.startsWith("en-tête"))) {
    const e = r(cle);
    assert.ok(e.nom.startsWith("Connecté à "), e.nom);
    assert.ok(e.pastille, cle + " : pastille hors de la fenêtre");
    assert.ok(e.bloc <= e.entete, cle + " : " + e.bloc + " px de texte pour " + e.entete);
  }
});

page("p9_ui_page_rien_ne_ferme_une_operation_ni_un_code_affiche", (r) => {
  const c = r("création en cours, puis code");
  assert.deepEqual(c.grises, [true, true]);
  assert.ok(c.fermer.ouverte);
  assert.equal(c.code, "CODE-DE-TRANSFERT");
  assert.ok(c.echap, "Échap ne ferme pas un code affiché");
  assert.deepEqual(c.fin, { ouverte: false, code: "", dit: true });
});

page("p9_ui_page_une_reponse_tardive_n_ecrit_pas_chez_un_autre_ami", (r) => {
  const t = r("réponse tardive");
  assert.equal(t.avant, "Masque actif avec Maximilien-Alexandre.");
  assert.equal(t.apres, t.avant);
});

page("p9_ui_page_un_fichier_de_masque_depose_ne_part_jamais", (r) => {
  const d = r("dépôts");
  assert.ok(d.horsModale.banniere.includes("Il n'a pas été envoyé."), d.horsModale.banniere);
  assert.equal(d.horsModale.champ, "");
  assert.ok(d.surLaModale.texte.includes("il n'a été ni lu ni envoyé"), d.surLaModale.texte);
  assert.equal(d.surLaModale.champ, "");
  assert.deepEqual(d.lusOuEnvoyes, []);
});

page("p9_ui_page_les_bulles_disent_leur_protection", (r) => {
  const b = r("bulles");
  assert.deepEqual(b.recues, [
    {
      marquee: false,
      notes: [
        "🎭",
        "⚠️ 2 messages manquants avant celui-ci (perdus, supprimés en route, ou jamais partis)",
        "⚠️ état du masque non enregistré : ce message pourrait être rejoué après un redémarrage",
      ],
    },
    { marquee: true, notes: ["non protégé par le masque"] },
  ]);
  assert.ok(b.autreSession.includes("arrivé après la fin de sa session : non affiché."), b.autreSession);
  assert.deepEqual(b.envoyee, { marquee: false, notes: ["🎭"] });
  assert.deepEqual(b.refusee, { marquee: false, notes: ["🎭", "non lu par Bérénice (selon son appli)"] });
});

page("p9_ui_page_un_vieil_avis_ne_repeint_pas_la_pastille", (r) => {
  const p = r("rang des avis");
  const attente = "sec-badge masque attente | ⏳ masque : en attente de l'ami";
  const pret = "sec-badge masque | 🎭 3,7 Mio · environ 13\u00a0600 messages";
  assert.equal(p.connexion, attente);
  assert.equal(p.pret, pret);
  assert.equal(p.vieil, pret, "rang plus petit : ignoré");
  assert.equal(p.autreAmi, pret, "autre ami : ignoré");
  assert.equal(p.neuf, attente);
});
