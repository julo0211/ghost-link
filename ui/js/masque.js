// Couche 5 : masque jetable (modale, pastille, avis). Les ids lus ici sont marqués « masque.ts » dans
// index.html (contrat DOM). La logique sans DOM est dans masque-logique.ts.
import { invoke, listen } from "./tauri.js";
import { $, el, log, notifier, baseName, fmt } from "./dom.js";
import { S, loadFriends, memberName } from "./state.js";
import { coffreOuvert, ouvrirModaleCoffre } from "./securite.js";
import { avecAccordCapture, texteCaptures } from "./captures-logique.js";
import { TEXTES, dire, avecNom, codeComplet, compteCommeMasque, normaliserCode, texteAbsent, texteEffacement, texteErreurMasque, texteResteModale, vueMasque, vuePastille, } from "./masque-logique.js";
/** Libellés d'origine des deux boutons qui changent de texte pendant une opération (index.html). */
const LIBELLE_CREER = "Créer ma moitié sur la clé";
const LIBELLE_IMPORTER = "Importer";
// ---------- État du module ----------
/** Code de l'ami dont la modale est ouverte. Toute tâche asynchrone retient sa valeur et s'arrête
 *  après chaque `await` si elle a changé : une réponse tardive n'écrit jamais chez un autre ami. */
let ouvert = null;
let etat = null;
let appaire = false;
let tirage = null;
/** Texte de l'échec du test du générateur ; `null` s'il n'a pas échoué. */
let tirageErreur = null;
let supports = [];
/** Chemin du fichier `.glmasque` déposé (jamais lu par l'interface). */
let depose = null;
/** Le code de transfert est à l'écran : il ne sera plus jamais montré, la modale ne se ferme qu'au bouton. */
let codeAffiche = false;
let occupe = null;
// Pastille de la session affichée.
let pairSession = null;
let envoi = null;
let reste = 0;
let messages = 0;
let raisonAbsent = null;
/** Rang du dernier avis d'échange d'état retenu. Croît sur tout le processus : jamais remis à zéro. */
let dernierRang = 0;
let rafraichissementEnVol = false;
let tourDemande = false;
// ---------- Statut et blocs de la modale ----------
function peindreStatut(texte, erreur) {
    const s = $("#masqueStatut");
    s.textContent = texte;
    s.className = !texte ? "coffre-erreur hidden" : erreur ? "coffre-erreur" : "hint st-26 st-4";
}
/** Journal, puis la modale si elle est ouverte, sinon une notice. */
function direStatut(texte, erreur) {
    log(texte);
    if (ouvert !== null)
        peindreStatut(texte, erreur);
    else
        notifier(texte);
}
/** Résultat d'une opération lancée pour `pour` : dans sa modale si elle est encore la sienne,
 *  sinon au Journal et en notice (jamais dans la modale d'un autre ami, jamais en silence). */
function direPour(pour, texte, erreur) {
    if (ouvert === pour) {
        direStatut(texte, erreur);
    }
    else {
        log(texte);
        notifier(texte);
    }
}
function cacherBlocs() {
    $("#masqueCreerBox").classList.add("hidden");
    $("#masqueCodeBox").classList.add("hidden");
    $("#masqueImporterBox").classList.add("hidden");
    $("#masqueReglagesBox").classList.add("hidden");
    $("#masqueAvertTpm").classList.add("hidden");
    $("#masqueEtat").textContent = "";
}
function peindre() {
    const nom = ouvert ? memberName(ouvert) : "";
    $("#masqueLimites").textContent = TEXTES.limites;
    if (codeAffiche) {
        // Seuls le code, les limites et le statut restent visibles.
        cacherBlocs();
        $("#masqueEtat").classList.add("hidden");
        $("#masqueCodeBox").classList.remove("hidden");
        return;
    }
    $("#masqueEtat").classList.remove("hidden");
    $("#masqueCodeBox").classList.add("hidden");
    if (!etat) {
        cacherBlocs();
        return;
    }
    const v = vueMasque(etat.statut, appaire);
    const raison = etat.raison ?? "";
    $("#masqueEtat").textContent = v.phrases.map((k) => dire(k, { raison }, nom)).join(" ");
    const tpm = $("#masqueAvertTpm");
    tpm.textContent = etat.tpm === false ? TEXTES["tpm-absent"] : "";
    tpm.classList.toggle("hidden", etat.tpm !== false);
    $("#masqueCreerBox").classList.toggle("hidden", !v.creer);
    $("#masqueImporterBox").classList.toggle("hidden", !v.importer);
    $("#masqueReglagesBox").classList.toggle("hidden", !(v.exiger || v.supprimer));
    $("#masqueExigerRow").classList.toggle("hidden", !v.exiger);
    $("#btnMasqueSupprimer").classList.toggle("hidden", !v.supprimer);
    const exiger = $("#masqueExiger");
    if (occupe !== "reglage")
        exiger.checked = etat.exiger;
    $("#masqueReste").textContent = texteResteModale(etat.resteEnvoi, etat.messages, etat.annonces, etat.qualite);
    if (v.creer)
        $("#masqueLimites").textContent = TEXTES.limites + "\n" + TEXTES["limites-creation"];
    exiger.disabled = occupe !== null;
    $("#btnMasqueImporter").disabled = occupe !== null;
    $("#btnMasqueSupprimer").disabled = occupe !== null;
    peindreCreation();
}
/** Phrase du tirage, case « système seul » et bouton de création. */
function peindreCreation() {
    const source = $("#masqueSource");
    const ligne = $("#masqueSystemeSeulRow");
    if (tirageErreur !== null) {
        source.textContent = tirageErreur;
        ligne.classList.add("hidden");
    }
    else if (tirage === null) {
        source.textContent = "";
        ligne.classList.add("hidden");
    }
    else if (tirage.rdseed) {
        source.textContent = TEXTES["source-ok"];
        ligne.classList.add("hidden");
    }
    else {
        source.textContent = dire("source-absente", { raison: tirage.raison ?? "" });
        ligne.classList.remove("hidden");
    }
    const systemeSeul = !ligne.classList.contains("hidden") && $("#masqueSystemeSeul").checked;
    $("#btnMasqueCreer").disabled =
        occupe !== null || choixSupport() === null || !(tirage?.rdseed === true || systemeSeul);
}
function choixSupport() {
    const v = $("#masqueSupport").value;
    if (v === "")
        return null;
    const i = Number(v);
    return Number.isInteger(i) ? supports[i] ?? null : null;
}
/** Une option par clé ; le choix est gardé si la même racine et le même numéro de série y sont encore. */
function peindreSupports(avant) {
    const liste = $("#masqueSupport");
    liste.replaceChildren();
    if (!supports.length) {
        const o = el("option", undefined, TEXTES["support-aucun"]);
        o.value = "";
        o.disabled = true;
        o.selected = true;
        liste.append(o);
        return;
    }
    supports.forEach((s, i) => {
        const o = el("option", undefined, dire("support", { cle: s.nom, racine: s.racine, libre: fmt(s.libre) }));
        o.value = String(i);
        if (avant && s.racine === avant.racine && s.serie === avant.serie)
            o.selected = true;
        liste.append(o);
    });
}
// ---------- Lectures ----------
async function relire() {
    const pour = ouvert;
    if (!pour)
        return;
    let lu;
    let estAppaire = false;
    try {
        lu = await invoke("masque_etat", { code: pour });
        if (ouvert !== pour)
            return;
        const s = await invoke("amis_securite", { codes: [pour] });
        if (ouvert !== pour)
            return;
        estAppaire = s.some((x) => x.code === pour && x.statut === "appaire");
    }
    catch (e) {
        if (ouvert !== pour)
            return;
        etat = null;
        peindre();
        direStatut(dire("echec-etat", { e: texteErreurMasque(String(e), memberName(pour)) }), true);
        return;
    }
    const creationAvant = !$("#masqueCreerBox").classList.contains("hidden");
    etat = lu;
    appaire = estAppaire;
    peindre();
    // Le bloc de création vient de se montrer : tirage et clés USB sont lus.
    if (!creationAvant && !$("#masqueCreerBox").classList.contains("hidden")) {
        void relireTirage();
        void relireSupports();
    }
}
async function relireTirage() {
    const pour = ouvert;
    if (!pour)
        return;
    try {
        const t = await invoke("masque_tirage");
        if (ouvert !== pour)
            return;
        tirage = t;
        tirageErreur = null;
    }
    catch (e) {
        if (ouvert !== pour)
            return;
        tirage = null;
        tirageErreur = dire("source-echec", { e: texteErreurMasque(String(e), memberName(pour)) });
        log(tirageErreur);
    }
    peindreCreation();
}
async function relireSupports() {
    const pour = ouvert;
    if (!pour)
        return;
    const avant = choixSupport();
    try {
        const liste = await invoke("masque_supports");
        if (ouvert !== pour)
            return;
        supports = liste;
        peindreSupports(avant);
    }
    catch (e) {
        if (ouvert !== pour)
            return;
        supports = [];
        peindreSupports(null);
        direStatut(texteErreurMasque(String(e), memberName(pour)), true);
    }
    peindreCreation();
}
// ---------- Ouvrir, fermer, déposer ----------
export function ouvrirMasque(code) {
    if (!coffreOuvert()) {
        notifier(TEXTES["coffre-ferme"]);
        ouvrirModaleCoffre();
        return;
    }
    // Une opération en cours, ou un code de transfert à l'écran : rien ne doit le faire disparaître.
    if (occupe !== null || codeAffiche) {
        if (ouvert !== null)
            peindreStatut(TEXTES["fermer-occupe"], true);
        return;
    }
    $("#masqueCodeSaisie").value = "";
    $("#masqueFichier").textContent = "";
    $("#masqueCode").textContent = "";
    $("#masqueCodeAide").textContent = "";
    $("#masqueEffacerSource").checked = true;
    $("#masqueSystemeSeul").checked = false;
    peindreStatut("", false);
    depose = null;
    etat = null;
    tirage = null;
    tirageErreur = null;
    ouvert = code;
    $("#masqueTitre").textContent = dire("titre", {}, memberName(code));
    cacherBlocs();
    $("#masqueLimites").textContent = TEXTES.limites;
    $("#masqueWrap").classList.remove("hidden");
    void relire();
}
/** Seul chemin de fermeture de la modale (« Fermer », « J'ai fini », Échap). */
export function fermerMasque() {
    if (occupe !== null) {
        // Un code tiré pendant ce temps serait perdu.
        direStatut(TEXTES["fermer-occupe"], true);
        return;
    }
    $("#masqueCode").textContent = "";
    $("#masqueCodeAide").textContent = "";
    $("#masqueCodeSaisie").value = "";
    $("#masqueFichier").textContent = "";
    depose = null;
    codeAffiche = false;
    etat = null;
    ouvert = null;
    $("#masqueWrap").classList.add("hidden");
    // Toujours, code affiché ou non : la fenêtre ne doit pas rester exclue des captures contre le réglage.
    invoke("masque_code_ferme").catch((e) => {
        const t = dire("captures-echec", { e: String(e) });
        log(t);
        notifier(t);
    });
}
/** Un fichier déposé sur la fenêtre, modale ouverte, ou un `.glmasque` déposé ailleurs. Il n'est
 *  jamais envoyé, et l'interface ne le lit pas : seul son chemin est retenu pour l'import. */
export function deposerMasque(chemin) {
    if (ouvert === null || $("#masqueWrap").classList.contains("hidden")) {
        const t = TEXTES["depot-hors-modale"];
        log(t);
        notifier(t);
        return;
    }
    const nom = memberName(ouvert);
    if (codeAffiche || $("#masqueImporterBox").classList.contains("hidden")) {
        direStatut(dire("depot-sans-import", {}, nom), true);
        return;
    }
    if (!/\.glmasque$/i.test(chemin)) {
        direStatut(dire("depot-autre-fichier", { fichier: baseName(chemin) }, nom), true);
        return;
    }
    depose = chemin;
    $("#masqueFichier").textContent = dire("fichier-depose", { fichier: baseName(chemin) });
    $("#masqueCodeSaisie").focus();
}
// ---------- Les quatre parcours ----------
async function creer() {
    const pour = ouvert;
    if (!pour || occupe !== null)
        return;
    const support = choixSupport();
    if (!support)
        return;
    const ligne = $("#masqueSystemeSeulRow");
    const systemeSeul = !ligne.classList.contains("hidden") && $("#masqueSystemeSeul").checked;
    const taille = Number($("#masqueTaille").value);
    const nom = memberName(pour);
    const bouton = $("#btnMasqueCreer");
    peindreStatut("", false);
    occupe = "creation";
    peindre();
    bouton.textContent = TEXTES["creation-en-cours"];
    let echec = false;
    try {
        const { rendu: r, visible } = await avecAccordCapture((captureAcceptee) => invoke("masque_creer", { code: pour, taille, support: support.racine, serie: support.serie, systemeSeul, captureAcceptee }), (t) => confirm(t), "Créer quand même ta moitié et afficher son code ?");
        if (ouvert === pour) {
            codeAffiche = true;
            $("#masqueCode").textContent = r.codeTransfert;
            $("#masqueCodeAide").textContent =
                dire("code-aide", { fichier: r.fichier }, nom) +
                    " " +
                    texteCaptures(visible) +
                    (r.qualite === 2 || r.qualite === 4 ? " " + TEXTES.calculatoire : "");
        }
    }
    catch (e) {
        echec = true;
        direPour(pour, texteErreurMasque(String(e), nom), true);
    }
    finally {
        occupe = null;
        bouton.textContent = LIBELLE_CREER;
        if (ouvert === pour)
            peindre();
        void rafraichirMasques();
    }
    if (codeAffiche && ouvert === pour)
        $("#btnMasqueCodeVu").focus();
    if (echec && ouvert === pour)
        await relire();
}
async function importer() {
    const pour = ouvert;
    if (!pour || occupe !== null)
        return;
    const nom = memberName(pour);
    const champ = $("#masqueCodeSaisie");
    if (!depose) {
        direStatut(TEXTES["import-sans-fichier"], true);
        return;
    }
    if (!codeComplet(champ.value)) {
        direStatut(TEXTES["import-code-incomplet"], true);
        return;
    }
    const chemin = depose;
    const bouton = $("#btnMasqueImporter");
    peindreStatut("", false);
    occupe = "import";
    peindre();
    bouton.textContent = TEXTES["import-en-cours"];
    let reussi = false;
    try {
        const r = await invoke("masque_importer", {
            code: pour,
            chemin,
            codeTransfert: champ.value,
            effacerSource: $("#masqueEffacerSource").checked,
        });
        reussi = true;
        if (ouvert === pour) {
            champ.value = "";
            depose = null;
            $("#masqueFichier").textContent = "";
        }
        let t = dire("import-reussi", { effacement: texteEffacement(r.effacement) }, nom);
        if (r.avis) {
            // Il demande de détruire des clés USB : il doit survivre à la fermeture de la modale.
            const avis = avecNom(r.avis, nom);
            t += "  " + avis;
            notifier(avis);
        }
        direPour(pour, t, false);
    }
    catch (e) {
        // Fichier et code restent en place, pour corriger une faute de frappe.
        direPour(pour, texteErreurMasque(String(e), nom), true);
    }
    finally {
        occupe = null;
        bouton.textContent = LIBELLE_IMPORTER;
        if (ouvert === pour)
            peindre();
        void rafraichirMasques();
    }
    if (reussi && ouvert === pour)
        await relire();
}
async function reglerExiger() {
    const pour = ouvert;
    const caseExiger = $("#masqueExiger");
    const actif = caseExiger.checked;
    if (!pour || occupe !== null) {
        caseExiger.checked = !actif;
        return;
    }
    const nom = memberName(pour);
    if (!actif && !confirm(dire("confirmer-exiger", {}, nom))) {
        caseExiger.checked = true;
        return;
    }
    peindreStatut("", false);
    occupe = "reglage";
    peindre();
    try {
        await invoke("masque_exiger", { code: pour, actif });
        // La case suit la réponse tout de suite, sans attendre la relecture : elle contredirait sinon le statut.
        if (etat && ouvert === pour)
            etat = { ...etat, exiger: actif };
        direPour(pour, dire(actif ? "exiger-remis" : "exiger-coupe", {}, nom), false);
    }
    catch (e) {
        if (ouvert === pour)
            caseExiger.checked = !actif;
        direPour(pour, texteErreurMasque(String(e), nom), true);
    }
    finally {
        occupe = null;
        if (ouvert === pour)
            peindre();
        void rafraichirMasques();
    }
    if (ouvert === pour)
        await relire();
}
async function supprimer() {
    const pour = ouvert;
    if (!pour || occupe !== null)
        return;
    const nom = memberName(pour);
    if (!confirm(dire("confirmer-suppression", {}, nom)))
        return;
    peindreStatut("", false);
    occupe = "suppression";
    peindre();
    try {
        const phrases = (await invoke("masque_supprimer", { code: pour })).map((p) => avecNom(p, nom));
        if (!phrases.length) {
            direPour(pour, dire("supprime", {}, nom), false);
        }
        else {
            const t = [dire("supprime-mais", {}, nom), ...new Set(phrases)].join(" ");
            direPour(pour, t, true);
            // Elles demandent un geste (détruire la clé, relancer l'appli) : elles survivent à la fermeture. Une seule
            // notice pour toutes : la bannière n'en garde que trois, une par phrase perdait des consignes.
            notifier(t);
        }
    }
    catch (e) {
        direPour(pour, texteErreurMasque(String(e), nom), true);
    }
    finally {
        occupe = null;
        if (ouvert === pour)
            peindre();
        void rafraichirMasques();
    }
    if (ouvert === pour)
        await relire();
}
// ---------- Pastille, liste, bulles ----------
function cacherPastille() {
    const p = $("#masquePastille");
    p.classList.add("hidden");
    p.classList.remove("attente", "ko");
    p.textContent = "";
    p.title = "";
}
function peindrePastille() {
    const statut = pairSession ? S.masques[pairSession]?.statut ?? null : null;
    const v = pairSession ? vuePastille(statut, envoi, reste, messages) : null;
    if (!v) {
        cacherPastille();
        return;
    }
    const p = $("#masquePastille");
    p.className = "sec-badge masque" + (v.classe ? " " + v.classe : "");
    p.textContent = v.texte;
    p.title = statut === "complet" && envoi !== "pret" && raisonAbsent ? raisonAbsent : v.titre;
}
/** Relit le statut du masque de chaque ami (et du pair de la session) ; une seule lecture à la fois,
 *  un appel pendant qu'une autre est en vol demande un tour de plus. */
export async function rafraichirMasques() {
    if (rafraichissementEnVol) {
        tourDemande = true;
        return;
    }
    rafraichissementEnVol = true;
    try {
        do {
            tourDemande = false;
            await unTour();
        } while (tourDemande);
    }
    finally {
        rafraichissementEnVol = false;
    }
}
async function unTour() {
    const avant = JSON.stringify(S.masques);
    if (!coffreOuvert()) {
        S.masques = {};
        S.aDesMasques = false;
    }
    else {
        const codes = loadFriends().map((f) => f.code);
        if (pairSession && !codes.includes(pairSession))
            codes.push(pairSession);
        try {
            const liste = codes.length ? await invoke("masque_etats", { codes }) : [];
            const m = {};
            for (const x of liste)
                m[x.code] = { statut: x.statut, exiger: x.exiger };
            S.masques = m;
            S.aDesMasques = Object.values(m).some((x) => compteCommeMasque(x.statut));
        }
        catch (e) {
            // Anciennes valeurs gardées.
            log(dire("echec-liste", { e: texteErreurMasque(String(e), "") }));
        }
        const pour = pairSession;
        if (pour && S.masques[pour]?.statut === "complet") {
            try {
                const et = await invoke("masque_etat", { code: pour });
                if (pairSession === pour) {
                    reste = et.resteEnvoi;
                    messages = et.messages;
                }
            }
            catch (e) {
                // Anciens chiffres gardés.
                log(dire("echec-etat", { e: texteErreurMasque(String(e), memberName(pour)) }));
            }
        }
    }
    peindrePastille();
    $("#groupeMasqueNote").classList.toggle("hidden", !S.aDesMasques);
    // Repeindre la liste d'amis à chaque message fermerait un renommage en cours : seulement si ça change.
    if (JSON.stringify(S.masques) !== avant)
        document.dispatchEvent(new Event("gl-masques"));
}
/** Ajoute une note sous une bulle ; `nonMasque` la marque aussi « non protégée par le masque ». Un
 *  journal défilé en bas y reste. */
export function annoterBulle(bulle, texte, nonMasque) {
    const journal = bulle.parentElement;
    const enBas = !!journal && journal.scrollHeight - journal.scrollTop - journal.clientHeight < 4;
    bulle.append(el("div", "masque-note", texte));
    if (nonMasque)
        bulle.classList.add("non-masque");
    if (journal && enBas)
        journal.scrollTop = journal.scrollHeight;
}
function derniereBulle(selecteur) {
    const l = document.querySelectorAll(selecteur);
    return l.length ? l[l.length - 1] : null;
}
// ---------- Câblage ----------
export function initMasque() {
    $("#btnMasqueFermer").onclick = fermerMasque;
    $("#btnMasqueCodeVu").onclick = fermerMasque;
    $("#btnMasqueCreer").onclick = () => void creer();
    $("#btnMasqueImporter").onclick = () => void importer();
    $("#btnMasqueSupprimer").onclick = () => void supprimer();
    $("#btnMasqueSupports").onclick = () => {
        void relireSupports();
        if (tirageErreur !== null)
            void relireTirage();
    };
    $("#masqueExiger").onchange = () => void reglerExiger();
    $("#masqueSystemeSeul").onchange = peindreCreation;
    $("#masqueSupport").onchange = peindreCreation;
    const champ = $("#masqueCodeSaisie");
    champ.onkeydown = (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            void importer();
        }
    };
    champ.onblur = () => {
        champ.value = normaliserCode(champ.value);
    };
    // Un code affiché ne se ferme qu'au bouton : il ne sera plus jamais montré.
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && !$("#masqueWrap").classList.contains("hidden") && !codeAffiche)
            fermerMasque();
    });
    listen("ghost-connected", (e) => {
        cacherPastille();
        pairSession = e.payload;
        envoi = null;
        reste = 0;
        messages = 0;
        raisonAbsent = null;
        void rafraichirMasques();
    });
    listen("ghost-disconnected", () => {
        pairSession = null;
        envoi = null;
        cacherPastille();
    });
    listen("ghost-masque", (e) => {
        const p = e.payload;
        const nom = memberName(p.peer);
        const texte = p.quoi === "absent" ? texteAbsent(p.raison ?? 0, nom) : avecNom(p.texte, nom);
        log(texte);
        const session = p.peer === pairSession;
        switch (p.quoi) {
            case "attente":
            case "pret":
                if (session && typeof p.rang === "number" && p.rang > dernierRang) {
                    dernierRang = p.rang;
                    envoi = p.quoi;
                    if (p.quoi === "pret") {
                        reste = p.reste ?? 0;
                        messages = p.messages ?? 0;
                        raisonAbsent = null;
                    }
                    peindrePastille();
                }
                break;
            case "absent":
                notifier(texte);
                if (session) {
                    raisonAbsent = texte;
                    peindrePastille();
                }
                break;
            case "inutilisable":
            case "restauration":
            case "export-interrompu":
                notifier(texte);
                void rafraichirMasques();
                break;
            case "reste-bas":
                notifier(texte);
                if (session) {
                    reste = p.reste ?? reste;
                    messages = p.messages ?? messages;
                    peindrePastille();
                }
                break;
            case "texte-refuse": {
                // La dernière de MES bulles encore libre qui porte ce numéro (un masque refait pendant la
                // session repart à 1). Rien à marquer pour une autre session que celle affichée.
                const n = p.numero;
                const bulle = session && p.peer === S.currentPeer && typeof n === "number" && Number.isSafeInteger(n)
                    ? derniereBulle('#chatLog .msg.me[data-num-masque="' + String(n) + '"]')
                    : null;
                if (bulle) {
                    annoterBulle(bulle, dire("bulle-non-lue", {}, nom));
                    bulle.dataset.numMasque = "";
                }
                else {
                    notifier(texte);
                }
                break;
            }
            case "refuse-par-l-ami": {
                notifier(texte);
                const bulle = session && p.peer === S.currentPeer
                    ? derniereBulle("#chatLog .msg.me:not([data-num-masque]):not([data-img]):not(.echec)")
                    : null;
                if (bulle)
                    annoterBulle(bulle, dire("bulle-refusee", {}, nom), true);
                break;
            }
            case "session-anonyme":
            case "journal":
                // Journal seul : la bannière de la session anonyme vient des avis de l'ouverture du coffre.
                break;
            default:
                notifier(texte);
        }
        if (ouvert === p.peer && occupe === null && !codeAffiche && p.quoi !== "attente" && p.quoi !== "pret" && p.quoi !== "journal") {
            void relire();
        }
    });
}
