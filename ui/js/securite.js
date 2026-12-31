// Couches 2 et 8 (docs/securite/tunnel-v1.md) : coffre (phrase de passe), statut de sécurité des
// amis, appairage en personne, changement de clé d'un ami. Couche 7 : protection par la puce
// TPM, carnet gardé dans le coffre, sauvegarde de secours et restauration. Les ids lus ici sont
// marqués « securite.ts » dans index.html (contrat DOM). La logique sans DOM est dans
// coffre-logique.ts et secours-logique.ts.
import { invoke, listen } from "./tauri.js";
import { carnetApresOuverture, modeStockage } from "./stockage.js";
import { raisonCarnetIllisible, tirerVerifications, verifierGroupe } from "./secours-logique.js";
import { avecAccordCapture, texteCaptures } from "./captures-logique.js";
import { $, el, log, notifier, notifierRefus } from "./dom.js";
import { S, loadFriends, memberName } from "./state.js";
import { VALIDITE_CODE_MS, APPAIRAGE_MAX_S, badgeEcarte, badgeStatut, formaterReste, normaliserPhrase, verifierNouvellePhrase, vueCoffre, } from "./coffre-logique.js";
/** Changements de clé en attente de décision, affichés un par un. Borné : la file est
 *  alimentée par le réseau (une connexion refusée par pair suffit à y ajouter une entrée). */
const MAX_CLES_EN_ATTENTE = 32;
// "verrouille" tant que Rust n'a pas répondu : jamais « ouvert » par défaut.
let etatCoffre = "verrouille";
/** Dernier état LU : null tant que Rust n'a pas répondu, pour ne pas prendre la première lecture
 *  pour un changement. */
let etatLu = null;
let coffreOccupe = false;
/** `coffre_protection` du coffre ouvert : "tpm" | "sans-tpm:<raison>" ; null sinon. */
let protection = null;
/** « N'accepter que mes amis appairés », tel que Rust l'applique. */
let appairesSeuls = false;
/** Avis à montrer après le rechargement qui suit l'ouverture d'un coffre. sessionStorage : Chromium
 *  l'écrit aussi sur le disque, donc jamais un nom ni un code dedans. */
const AVIS_RECHARGEMENT = "ghostlink_avis_rechargement";
const statuts = {};
let minuteurStatuts = null;
let surStatuts = () => { };
let apresOuverture = () => { };
let surCoffre = () => { };
let surLiensFermes = () => { };
let appairagePour = null;
let succesAffichePour = null;
let minuteurCode = null;
const clesEnAttente = [];
// ---------- Coffre ----------
function erreurCoffre(t) {
    $("#coffreErreur").textContent = t;
    $("#coffreErreur").classList.toggle("hidden", !t);
}
function peindreCoffre() {
    const v = vueCoffre(etatCoffre);
    // Bannière PERMANENTE tant que le coffre n'est pas ouvert : le Journal est dans les Réglages,
    // fermés par défaut (leçon n° 7) — sans elle, « mes amis ne me joignent plus » resterait muet.
    $("#coffreBanner").classList.toggle("hidden", v.banniere === null);
    $("#coffreBannerText").textContent = v.banniere ?? "";
    $("#btnCoffreBanner").textContent = v.boutonBanniere;
    $("#coffreTitre").textContent = v.titre;
    $("#coffreExplication").textContent = v.explication;
    $("#coffreSaisie").classList.toggle("hidden", v.bouton === null);
    $("#coffrePhrase2").classList.toggle("hidden", !v.confirmation);
    $("#coffrePhrase").placeholder = v.mode === "creer" ? "Nouvelle phrase de passe" : "Phrase de passe";
    if (!coffreOccupe)
        $("#btnCoffreValider").textContent = v.bouton ?? "";
    $("#btnCoffreDeCote").classList.toggle("hidden", !v.deCote);
    const ouvert = v.mode === "ouvert";
    $("#setAppairesSeulement").disabled = !ouvert;
    $("#btnCoffreReglages").classList.toggle("hidden", ouvert);
    $("#btnSecours").classList.toggle("hidden", !ouvert);
    $("#btnSecoursRestaurer").classList.toggle("hidden", !v.restaurer);
    const mode = { creer: "pas encore créé", ouvrir: "verrouillé", illisible: "illisible", "plus-recent": "d'une version plus récente (mets ghost link à jour)" };
    $("#coffreEtatReglages").textContent = "Coffre : " + (v.mode === "ouvert" ? "ouvert" + texteProtection() : mode[v.mode]);
    if (!ouvert)
        $("#fpPqBox").classList.add("hidden");
}
function texteProtection() {
    if (protection === null)
        return "";
    if (protection === "tpm")
        return " · protégé aussi par la puce TPM de ce PC";
    return " · sans puce TPM (" + protection.replace(/^sans-tpm:/, "") + ")";
}
async function relireEtat() {
    let change = false;
    try {
        etatCoffre = await invoke("coffre_etat");
        change = etatLu !== null && etatLu !== etatCoffre;
        etatLu = etatCoffre;
    }
    catch (e) {
        log("État du coffre illisible : " + e);
    }
    peindreCoffre();
    if (change)
        surCoffre();
}
export function ouvrirModaleCoffre() {
    peindreCoffre();
    if (vueCoffre(etatCoffre).mode === "ouvert")
        return;
    erreurCoffre("");
    $("#coffreWrap").classList.remove("hidden");
    if (!$("#coffreSaisie").classList.contains("hidden"))
        $("#coffrePhrase").focus();
}
function fermerModaleCoffre() {
    // Une chaîne JS ne s'efface pas de la mémoire, mais elle ne doit au moins pas rester dans le DOM.
    $("#coffrePhrase").value = "";
    $("#coffrePhrase2").value = "";
    $("#coffreWrap").classList.add("hidden");
}
/** Le coffre vient de s'ouvrir (ou l'était déjà) : empreinte, réglage, statuts, maillage. */
async function apresChangementCoffre() {
    await relireEtat();
    if (etatCoffre !== "ouvert")
        return;
    try {
        protection = await invoke("coffre_protection");
    }
    catch (e) {
        log("Protection du coffre illisible : " + e);
    }
    peindreCoffre();
    try {
        const emp = await invoke("mon_empreinte");
        if (emp) {
            $("#myFpPq").textContent = emp;
            $("#fpPqBox").classList.remove("hidden");
        }
    }
    catch (e) {
        log("Empreinte post-quantique illisible : " + e);
    }
    try {
        appairesSeuls = await invoke("get_appaires_seulement");
        $("#setAppairesSeulement").checked = appairesSeuls;
    }
    catch (e) {
        log("Réglage « amis appairés seulement » illisible : " + e);
    }
    rafraichirStatuts();
    apresOuverture();
}
async function validerCoffre() {
    if (coffreOccupe)
        return;
    const v = vueCoffre(etatCoffre);
    if (v.mode !== "creer" && v.mode !== "ouvrir")
        return;
    const champ = $("#coffrePhrase");
    const brute = champ.value;
    if (v.mode === "creer") {
        const err = verifierNouvellePhrase(brute, $("#coffrePhrase2").value);
        if (err) {
            erreurCoffre(err);
            return;
        }
    }
    else if (!brute) {
        erreurCoffre("Saisis ta phrase de passe.");
        return;
    }
    // L'UI a démarré sans son carnet : elle se rechargera, et Rust coupe alors la session (et son
    // appel), que la nouvelle page ne connaît pas.
    if (S.currentPeer &&
        modeStockage() === "memoire" &&
        !confirm("Ouvrir ton coffre recharge ghost link : ta session en cours (et l'appel, s'il y en a un) sera fermée.\n\nContinuer ?"))
        return;
    coffreOccupe = true;
    const bouton = $("#btnCoffreValider");
    bouton.disabled = true;
    // Argon2id est volontairement lent : sans ce libellé, le clic paraît ignoré.
    bouton.textContent = v.mode === "creer" ? "Création… (quelques secondes)" : "Ouverture… (quelques secondes)";
    erreurCoffre("");
    let ok = false;
    let r = null;
    try {
        const phrase = normaliserPhrase(brute);
        r = v.mode === "creer" ? await invoke("coffre_creer", { phrase }) : await invoke("coffre_ouvrir", { phrase });
        ok = true;
    }
    catch (e) {
        erreurCoffre(String(e));
        champ.select();
    }
    finally {
        coffreOccupe = false;
        bouton.disabled = false;
    }
    if (ok) {
        fermerModaleCoffre();
        log(v.mode === "creer" ? "🔐 Coffre créé et ouvert." : "🔓 Coffre ouvert.");
        const avis = [];
        if (r?.avis)
            avis.push("⚠️ " + r.avis);
        if (r?.tpmAjoute) {
            avis.push("🔐 Ton coffre est maintenant protégé aussi par la puce TPM de ce PC : une copie faite à partir de maintenant ne s'ouvre sur aucun autre PC " +
                "(une copie plus ancienne n'a pas cette protection). Fais ta sauvegarde de secours (Réglages → Sécurité).");
        }
        if (v.mode === "creer") {
            avis.push("🧩 Fais maintenant ta sauvegarde de secours (Réglages → Sécurité) : sans elle, une phrase perdue ou une puce TPM réinitialisée te ferait perdre ton identité.");
        }
        for (const a of avis)
            log(a);
        // Couche 7 : le carnet sort du coffre. Si l'UI a démarré coffre verrouillé (carnet vide),
        // elle se recharge pour lire le vrai carnet ; les avis passent le rechargement.
        if (await carnetApresOuverture()) {
            if (avis.length)
                sessionStorage.setItem(AVIS_RECHARGEMENT, avis.join("  "));
            location.reload();
            return;
        }
        if (avis.length)
            notifier(avis.join("  "));
        await apresChangementCoffre();
    }
    else {
        // Un coffre découvert illisible à l'ouverture fait changer la modale de mode.
        await relireEtat();
    }
}
async function mettreDeCote() {
    if (!confirm("Mettre ce coffre de côté ?\n\nIl est copié sur le disque (rien n'est effacé), puis tu pourras créer un nouveau coffre.\n\n" +
        "Tes amis, tes groupes et tes surnoms sont DANS ce coffre : le nouveau partira vide. Si tu as deux parts de ta sauvegarde " +
        "de secours, annule et restaure-la plutôt : elle les ramène, avec ton identité.\n\n" +
        "« Amis uniquement » sera activé : personne ne pourra te joindre avant que tu aies ajouté un ami ou décoché ce réglage.\n\n" +
        "Ta nouvelle clé sera différente : chaque ami verra une alerte « clé changée » et devra l'accepter après avoir comparé " +
        "les empreintes avec toi, en personne. Les appairages en personne seront à refaire."))
        return;
    let erreur = "";
    try {
        const copie = await invoke("coffre_mettre_de_cote");
        // La phrase essayée sur l'ancien coffre ne préremplit pas celle du nouveau.
        $("#coffrePhrase").value = "";
        $("#coffrePhrase2").value = "";
        log("Ancien coffre conservé : " + copie);
        notifier("Ancien coffre conservé ici : " + copie);
    }
    catch (e) {
        erreur = String(e);
        log("Coffre non mis de côté : " + erreur);
    }
    await relireEtat();
    ouvrirModaleCoffre();
    // Après l'ouverture de la modale, qui efface l'erreur précédente.
    if (erreur)
        erreurCoffre(erreur);
}
// ---------- Sauvegarde de secours (couche 7) ----------
/** Les parts affichées : jamais ailleurs qu'en mémoire et dans la modale, effacées à la fermeture. */
let partsSecours = [];
let verifsSecours = [];
function erreurSecours(t) {
    $("#secoursErreur").textContent = t;
    $("#secoursErreur").classList.toggle("hidden", !t);
}
function etapeSecours(n) {
    $("#secoursEtape1").classList.toggle("hidden", n !== 1);
    $("#secoursEtape2").classList.toggle("hidden", n !== 2);
    $("#secoursEtape3").classList.toggle("hidden", n !== 3);
}
function viderSecours() {
    partsSecours = [];
    verifsSecours = [];
    $("#secoursPart1").textContent = "";
    $("#secoursPart2").textContent = "";
    $("#secoursPart3").textContent = "";
    $("#secoursPhrase").value = "";
    $("#secoursVerif1").value = "";
    $("#secoursVerif2").value = "";
    $("#secoursVerif3").value = "";
}
function ouvrirSecours() {
    viderSecours();
    erreurSecours("");
    etapeSecours(1);
    $("#secoursWrap").classList.remove("hidden");
    $("#secoursPhrase").focus();
}
function fermerSecours() {
    viderSecours();
    $("#secoursWrap").classList.add("hidden");
    // La protection contre les captures, forcée pendant l'affichage, revient au réglage enregistré.
    invoke("secours_fermer").catch((e) => {
        const t = "⚠️ Réglage des captures d'écran non rétabli : " + e;
        log(t);
        notifier(t);
    });
}
async function creerSecours() {
    const champ = $("#secoursPhrase");
    if (!champ.value) {
        erreurSecours("Saisis ta phrase de passe.");
        return;
    }
    const bouton = $("#btnSecoursCreer");
    bouton.disabled = true;
    // Argon2id est volontairement lent : sans ce libellé, le clic paraît ignoré.
    bouton.textContent = "Vérification… (quelques secondes)";
    erreurSecours("");
    const phrase = normaliserPhrase(champ.value);
    try {
        const r = await avecAccordCapture((captureAcceptee) => invoke("secours_creer", { phrase, captureAcceptee }), (t) => confirm(t), "Afficher quand même tes 3 parts ?");
        partsSecours = r.rendu;
        $("#secoursCaptures").textContent = texteCaptures(r.visible);
    }
    catch (e) {
        erreurSecours(String(e));
        champ.select();
        return;
    }
    finally {
        bouton.disabled = false;
        bouton.textContent = "Afficher mes 3 parts";
    }
    champ.value = "";
    if (partsSecours.length !== 3) {
        erreurSecours("Sauvegarde inattendue (" + partsSecours.length + " parts au lieu de 3) : rien à recopier.");
        partsSecours = [];
        return;
    }
    $("#secoursPart1").textContent = partsSecours[0];
    $("#secoursPart2").textContent = partsSecours[1];
    $("#secoursPart3").textContent = partsSecours[2];
    etapeSecours(2);
}
function aleaUniforme() {
    const v = new Uint32Array(1);
    crypto.getRandomValues(v);
    return v[0] / 2 ** 32;
}
function demanderVerification() {
    verifsSecours = tirerVerifications(3, aleaUniforme);
    $("#secoursQuestion1").textContent = "Part 1, groupe n° " + verifsSecours[0];
    $("#secoursQuestion2").textContent = "Part 2, groupe n° " + verifsSecours[1];
    $("#secoursQuestion3").textContent = "Part 3, groupe n° " + verifsSecours[2];
    $("#secoursVerif1").value = "";
    $("#secoursVerif2").value = "";
    $("#secoursVerif3").value = "";
    erreurSecours("");
    etapeSecours(3);
    $("#secoursVerif1").focus();
}
function verifierSecours() {
    const saisies = [
        $("#secoursVerif1").value,
        $("#secoursVerif2").value,
        $("#secoursVerif3").value,
    ];
    const fausses = [0, 1, 2].filter((i) => !verifierGroupe(partsSecours[i] ?? "", verifsSecours[i] ?? 0, saisies[i]));
    if (fausses.length) {
        erreurSecours("Ne correspond pas : " +
            fausses.map((i) => "part " + (i + 1) + ", groupe n° " + verifsSecours[i]).join(" ; ") +
            ". Corrige ta copie (« Revoir les parts »).");
        return;
    }
    log("🧩 Sauvegarde de secours faite et vérifiée.");
    notifier("🧩 Sauvegarde de secours vérifiée. Range les trois parts dans trois endroits différents. Pour retrouver aussi tes amis et tes groupes " +
        "sur un autre PC, copie de temps en temps le fichier carnet-secours-….bin (dossier %LOCALAPPDATA%\\ghost-link) sur une clé USB.");
    fermerSecours();
}
// ---------- Restauration (couche 7) ----------
function erreurRestauration(t) {
    $("#restaurationErreur").textContent = t;
    $("#restaurationErreur").classList.toggle("hidden", !t);
}
function viderRestauration() {
    $("#restaurationPartA").value = "";
    $("#restaurationPartB").value = "";
    $("#restaurationPhrase").value = "";
    $("#restaurationPhrase2").value = "";
}
function ouvrirRestauration() {
    viderRestauration();
    erreurRestauration("");
    $("#restaurationWrap").classList.remove("hidden");
    $("#restaurationPartA").focus();
}
function fermerRestauration() {
    viderRestauration();
    $("#restaurationWrap").classList.add("hidden");
}
async function restaurer() {
    const partA = $("#restaurationPartA").value;
    const partB = $("#restaurationPartB").value;
    if (!partA.trim() || !partB.trim()) {
        erreurRestauration("Tape deux de tes trois parts.");
        return;
    }
    const brute = $("#restaurationPhrase").value;
    const err = verifierNouvellePhrase(brute, $("#restaurationPhrase2").value);
    if (err) {
        erreurRestauration(err);
        return;
    }
    if (!confirm("Restaurer cette sauvegarde ?\n\nTon coffre actuel (s'il existe) et ton fichier d'identité seront mis de côté " +
        "(copiés, rien n'est effacé), puis ghost link redémarrera avec l'identité de la sauvegarde.\n\n" +
        "Si le carnet de secours de cette identité est sur ce PC, ses amis et ses groupes reviennent aussi, et remplacent ceux de ce PC."))
        return;
    const bouton = $("#btnRestaurer");
    bouton.disabled = true;
    bouton.textContent = "Restauration… (quelques secondes)";
    erreurRestauration("");
    try {
        const demande = { partA, partB, phrase: normaliserPhrase(brute) };
        try {
            await invoke("secours_restaurer", demande);
        }
        catch (e) {
            // Rien n'a encore changé : à l'utilisateur de choisir entre attendre et perdre son carnet.
            const raison = raisonCarnetIllisible(e);
            if (raison === null)
                throw e;
            if (!confirm("Le carnet de secours de cette identité (amis, groupes) est sur ce PC, mais il ne se lit pas : " + raison + ".\n\n" +
                "Continuer sans lui ? Ton identité sera restaurée, tes amis et tes groupes seront à ajouter de nouveau. " +
                "Le fichier illisible sera mis de côté, pas effacé."))
                throw "Restauration annulée, rien n'a changé : carnet de secours illisible (" + raison + ").";
            await invoke("secours_restaurer", { ...demande, sansCarnet: true });
        }
        viderRestauration();
        bouton.textContent = "Redémarrage…";
        log("🧩 Identité restaurée : redémarrage.");
    }
    catch (e) {
        erreurRestauration(String(e));
        bouton.disabled = false;
        bouton.textContent = "Restaurer et redémarrer";
        // Rust relit le coffre avant d'y toucher : il a pu s'avérer plus récent, ou être déjà mis de côté.
        await relireEtat();
    }
}
// ---------- Statut de sécurité des amis ----------
/** Relit le statut de chaque ami (regroupé : plusieurs déclencheurs à la suite = une requête). */
export function rafraichirStatuts() {
    if (minuteurStatuts !== null)
        return;
    minuteurStatuts = window.setTimeout(async () => {
        minuteurStatuts = null;
        const codes = loadFriends().map((f) => f.code);
        let r = [];
        try {
            if (codes.length)
                r = await invoke("amis_securite", { codes });
        }
        catch (e) {
            log("Statut de sécurité des amis illisible : " + e);
            return;
        }
        for (const k of Object.keys(statuts))
            delete statuts[k];
        for (const x of r)
            statuts[x.code] = { statut: x.statut, empreinte: x.empreinte };
        surStatuts();
    }, 250);
}
/** Badge à placer à côté du nom d'un ami ; `null` = rien à montrer. */
export function badgeSecurite(code) {
    const s = statuts[code];
    const b = s ? badgeStatut(s.statut) : null;
    if (!s || !b)
        return null;
    const e = el("span", "sec-badge " + b.classe, b.texte);
    e.title = b.titre + (s.empreinte ? "\nEmpreinte : " + s.empreinte : "");
    return e;
}
/** Badge d'un membre de groupe que « N'accepter que mes amis appairés » laisse non relié ; `null` sinon. */
export function badgeNonAppaire(code) {
    const b = badgeEcarte(appairesSeuls, statuts[code]?.statut);
    if (!b)
        return null;
    const e = el("span", "sec-badge " + b.classe, b.texte);
    e.title = b.titre;
    return e;
}
// ---------- Appairage en personne ----------
function statutAppairage(t) {
    $("#appairageStatut").textContent = t;
}
function arreterCode() {
    if (minuteurCode !== null)
        clearInterval(minuteurCode);
    minuteurCode = null;
    $("#appairageCode").textContent = "";
    $("#appairageReste").textContent = "";
    $("#appairageCodeBox").classList.add("hidden");
}
export function ouvrirAppairage(code) {
    if (etatCoffre !== "ouvert") {
        notifier("🔐 Ouvre d'abord ton coffre : c'est lui qui garde le secret d'appairage.");
        ouvrirModaleCoffre();
        return;
    }
    arreterCode();
    appairagePour = code;
    succesAffichePour = null;
    $("#appairageTitre").textContent = "🤝 Appairer avec " + memberName(code);
    $("#appairageSaisie").value = "";
    statutAppairage("");
    $("#appairageWrap").classList.remove("hidden");
}
function fermerAppairage() {
    arreterCode();
    appairagePour = null;
    $("#appairageSaisie").value = "";
    $("#appairageWrap").classList.add("hidden");
}
async function afficherCode() {
    const pour = appairagePour;
    if (!pour)
        return;
    try {
        const code = await invoke("appairage_afficher", { code: pour });
        if (appairagePour !== pour)
            return; // dialogue fermé ou rouvert pour un autre entre-temps
        arreterCode();
        $("#appairageCode").textContent = code;
        $("#appairageCodeBox").classList.remove("hidden");
        statutAppairage("");
        const fin = Date.now() + VALIDITE_CODE_MS;
        const tic = () => {
            const reste = fin - Date.now();
            if (reste <= 0) {
                arreterCode();
                statutAppairage("Code expiré : affiches-en un nouveau.");
                return;
            }
            $("#appairageReste").textContent =
                "Valable encore " + formaterReste(reste) + ", une seule fois. " + memberName(pour) +
                    " le tape dans son ghost link : 🤝 à côté de ton nom, option 2.";
        };
        tic();
        minuteurCode = window.setInterval(tic, 1000);
    }
    catch (e) {
        statutAppairage("❌ " + e);
    }
}
function texteSucces(peer, empreinte, remplacee) {
    return ("✅ Appairés avec " + memberName(peer) + (empreinte ? " — empreinte " + empreinte : "") + "." +
        (remplacee ? " Sa clé précédente a été remplacée par celle-ci." : ""));
}
function afficherSucces(peer, t) {
    succesAffichePour = peer;
    if (appairagePour === peer && !$("#appairageWrap").classList.contains("hidden")) {
        arreterCode();
        statutAppairage(t);
    }
    else {
        notifier(t);
    }
}
async function saisirCode() {
    const pour = appairagePour;
    const saisie = $("#appairageSaisie").value;
    if (!pour)
        return;
    if (!saisie.trim()) {
        statutAppairage("Tape le code que ton ami affiche.");
        return;
    }
    const b = $("#btnAppairageSaisir");
    b.disabled = true;
    succesAffichePour = null;
    statutAppairage("Appairage en cours… (jusqu'à " + APPAIRAGE_MAX_S + " s)");
    try {
        const empreinte = await invoke("appairage_saisir", { code: pour, saisie });
        $("#appairageSaisie").value = "";
        // L'événement ghost-appairage (qui sait si une clé a été remplacée) a normalement déjà
        // affiché le succès ; sinon, on l'affiche ici.
        if (succesAffichePour !== pour)
            afficherSucces(pour, texteSucces(pour, empreinte, false));
    }
    catch (e) {
        // L'échec peut venir après plusieurs secondes (l'ami n'a pas confirmé) : le dialogue a pu être fermé, ou
        // rouvert pour un autre.
        if (appairagePour === pour)
            statutAppairage("❌ " + e);
        else
            notifier("❌ Appairage avec " + memberName(pour) + " : " + e);
    }
    finally {
        b.disabled = false;
        rafraichirStatuts(); // même en échec : l'appairage a pu être enregistré de ce côté
    }
}
// ---------- Changement de clé d'un ami ----------
function peindreCle() {
    const c = clesEnAttente[0];
    $("#cleBanner").classList.toggle("hidden", !c);
    if (!c)
        return;
    const nom = memberName(c.peer);
    $("#cleText").textContent =
        "⚠️ La clé de " + nom + " a changé. Empreinte connue : " + (c.ancienne ?? "inconnue") + " — nouvelle : " + c.nouvelle +
            ". Quelqu'un essaie peut-être de se faire passer pour cette personne. Si " + nom + " a changé d'ordinateur ou recréé son " +
            "coffre, refaites l'appairage en personne (🤝), ou compare en personne la nouvelle empreinte à celle que montre son ghost link avant d'accepter.";
}
async function accepterCle() {
    const c = clesEnAttente[0];
    if (!c)
        return;
    const nom = memberName(c.peer);
    if (!confirm("Accepter la nouvelle clé de " + nom + " ?\n\nNouvelle empreinte : " + c.nouvelle + "\n\nSeulement après l'avoir comparée, en personne, à celle que montre son ghost link : une voix ou un message s'imitent. Sinon, annule et refaites l'appairage (🤝)."))
        return;
    try {
        // L'accord vaut pour l'empreinte affichée : l'ami a pu présenter une autre clé pendant la comparaison.
        await invoke("accepter_nouvelle_cle", { code: c.peer, empreinte: c.nouvelle });
        // Une clé arrivée pendant l'enregistrement a pris la place de celle-ci : elle reste à juger.
        const i = clesEnAttente.indexOf(c);
        if (i >= 0)
            clesEnAttente.splice(i, 1);
        log("Nouvelle clé de " + nom + " acceptée (empreinte " + c.nouvelle + ").");
        // Les groupes qu'on partage peuvent maintenant se reconnecter.
        apresOuverture();
    }
    catch (e) {
        notifier("⚠️ " + e);
    }
    peindreCle();
    rafraichirStatuts();
}
function refuserCle() {
    const c = clesEnAttente.shift();
    if (!c)
        return;
    invoke("ignorer_nouvelle_cle", { code: c.peer }).catch((e) => log("Refus de clé non transmis : " + e));
    // Les essais d'un groupe ne rouvrent pas cette alerte (Rust, `cle_a_annoncer`) : dire comment la revoir.
    log("Nouvelle clé de " + memberName(c.peer) + " refusée : la connexion reste bloquée. « Se connecter » à cet ami rouvre l'alerte.");
    peindreCle();
    rafraichirStatuts();
}
// ---------- Câblage ----------
export function coffreOuvert() {
    return etatCoffre === "ouvert";
}
/** Coffre existant mais fermé (ou illisible) : on ne peut pas savoir quels amis ont un masque. */
export function coffreVerrouille() {
    return etatCoffre !== "ouvert" && etatCoffre !== "absent";
}
/** `surStatuts` : re-rendu de la liste d'amis et des membres du groupe ouvert quand les badges changent.
 *  `apresOuverture` : ce qui attendait le coffre, une clé acceptée, un appairage ou « appairés seulement »
 *  éteint (reconnexion des groupes). `surCoffre` : l'état du coffre a changé
 *  depuis la lecture précédente (couche 0 : la liste de « Ce PC » le montre). `surLiensFermes` :
 *  « appairés seulement » vient de s'allumer, et a fermé les liens de ces pairs (vidéo WebRTC à couper). */
export function initSecurite(o) {
    surStatuts = o.surStatuts;
    apresOuverture = o.apresOuverture;
    surCoffre = o.surCoffre;
    surLiensFermes = o.surLiensFermes;
    $("#btnCoffreBanner").onclick = ouvrirModaleCoffre;
    $("#btnCoffreReglages").onclick = ouvrirModaleCoffre;
    $("#btnCoffrePlusTard").onclick = fermerModaleCoffre;
    $("#btnCoffreValider").onclick = () => void validerCoffre();
    $("#btnCoffreDeCote").onclick = () => void mettreDeCote();
    // Couche 7 : sauvegarde de secours et restauration.
    $("#btnSecours").onclick = ouvrirSecours;
    $("#btnSecoursFermer").onclick = fermerSecours;
    $("#btnSecoursCreer").onclick = () => void creerSecours();
    $("#btnSecoursRecopie").onclick = demanderVerification;
    $("#btnSecoursRevoir").onclick = () => {
        erreurSecours("");
        etapeSecours(2);
    };
    $("#btnSecoursVerifier").onclick = verifierSecours;
    $("#secoursPhrase").onkeydown = (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            void creerSecours();
        }
        else if (e.key === "Escape") {
            e.preventDefault();
            fermerSecours();
        }
    };
    $("#btnSecoursRestaurer").onclick = () => {
        fermerModaleCoffre();
        ouvrirRestauration();
    };
    $("#btnRestaurationFermer").onclick = () => {
        fermerRestauration();
        ouvrirModaleCoffre();
    };
    $("#btnRestaurer").onclick = () => void restaurer();
    const avisEnAttente = sessionStorage.getItem(AVIS_RECHARGEMENT);
    if (avisEnAttente) {
        sessionStorage.removeItem(AVIS_RECHARGEMENT);
        notifier(avisEnAttente);
    }
    for (const id of ["#coffrePhrase", "#coffrePhrase2"]) {
        $(id).onkeydown = (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                void validerCoffre();
            }
            else if (e.key === "Escape") {
                e.preventDefault();
                fermerModaleCoffre();
            }
        };
    }
    $("#btnAppairageFermer").onclick = fermerAppairage;
    $("#btnAppairageAfficher").onclick = () => void afficherCode();
    $("#btnAppairageSaisir").onclick = () => void saisirCode();
    $("#appairageSaisie").onkeydown = (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            void saisirCode();
        }
    };
    $("#btnCleAccepter").onclick = () => void accepterCle();
    $("#btnCleRefuser").onclick = refuserCle;
    $("#setAppairesSeulement").onchange = async () => {
        const c = $("#setAppairesSeulement");
        const on = c.checked;
        if (on &&
            !confirm("N'accepter que les amis appairés en personne ?\n\nLes amis seulement « épinglés » (clé retenue au premier contact, " +
                "jamais vérifiée en personne) ne pourront plus se connecter à toi. Leurs liens ouverts se ferment tout de suite " +
                "(session, appel, groupes), et ghost link ne les appelle plus de lui-même dans tes groupes.\n\n" +
                "Tu pourras toujours les appeler toi-même, ou t'appairer avec eux (🤝).")) {
            c.checked = false;
            return;
        }
        try {
            const fermes = await invoke("set_appaires_seulement", { on });
            appairesSeuls = on;
            if (on)
                surLiensFermes(fermes);
            log(on ? "🛡 Seuls les amis appairés en personne peuvent te joindre." : "Les amis épinglés peuvent de nouveau te joindre.");
            if (fermes.length) {
                const t = "🛡 Seuls tes amis appairés sont acceptés. Liens fermés : " + fermes.map((c) => memberName(c)).join(", ") + ".";
                log(t);
                notifier(t);
            }
            surStatuts();
            // Les groupes rappellent les membres que le réglage écartait.
            if (!on)
                apresOuverture();
        }
        catch (e) {
            c.checked = !on;
            notifier("⚠️ " + e);
        }
    };
    listen("ghost-tunnel-refus", (e) => {
        const p = e.payload;
        // Notre propre coffre fermé : la bannière du coffre le dit déjà, sans répéter par ami.
        if (p.motif === "verrouille" && etatCoffre !== "ouvert") {
            log("🔒 " + memberName(p.peer) + " : connexion refusée, ton coffre n'est pas ouvert.");
            return;
        }
        log("🔒 " + memberName(p.peer) + " : " + p.texte);
        notifierRefus(memberName(p.peer), p.texte);
    });
    listen("ghost-appairage", (e) => {
        const p = e.payload;
        const t = texteSucces(p.peer, p.empreinte, p.remplacee);
        log(t);
        afficherSucces(p.peer, t);
        rafraichirStatuts();
        // Le réglage l'écartait des groupes : le relier maintenant.
        if (appairesSeuls)
            apresOuverture();
    });
    listen("ghost-cle-changee", (e) => {
        const p = e.payload;
        const i = clesEnAttente.findIndex((x) => x.peer === p.peer);
        if (i >= 0)
            clesEnAttente[i] = p;
        else if (clesEnAttente.length < MAX_CLES_EN_ATTENTE)
            clesEnAttente.push(p);
        log("⚠️ Clé changée pour " + memberName(p.peer) + " : nouvelle empreinte " + p.nouvelle + ".");
        peindreCle();
        rafraichirStatuts();
    });
    // Une première connexion épingle la clé de l'ami : le badge passe de « jamais vu » à « épinglé ».
    listen("ghost-connected", () => rafraichirStatuts());
    listen("ghost-mesh-up", () => rafraichirStatuts());
    void relireEtat().then(() => {
        if (etatCoffre === "ouvert")
            void apresChangementCoffre();
        else
            ouvrirModaleCoffre();
    });
}
