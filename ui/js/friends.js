// Carnet d'amis : rendu, présence, empreintes, demandes d'ami mutuelles.
import { invoke, listen } from "./tauri.js";
import { stock } from "./stockage.js";
import { $, el, log, notifier, shortId, playPing } from "./dom.js";
import { clampLabel } from "./libelle.js";
import { S, loadFriends, saveFriends, pushFriendsToBackend, PINV, myName, memberName, ensureFpLabel, fpLabel, loadAliases, setAlias, relabelPeer, } from "./state.js";
import { showTab } from "./session.js";
import { presencesPerimees, libellePresence } from "./presence-logique.js";
import { badgeSecurite, ouvrirAppairage, rafraichirStatuts } from "./securite.js";
import { ouvrirMasque, rafraichirMasques } from "./masque.js";
import { TEXTES, libelleMasque } from "./masque-logique.js";
/** Édition EN LIGNE d'un surnom local : le libellé devient un <input>. Entrée valide,
 *  Échap annule, la perte de focus valide.
 *  S.editingAlias porte le code en cours d'édition : la puce de membre de groupe vit dans
 *  #groupMembers, que refreshGroupCounts re-rend à CHAQUE changement de présence — sans cet
 *  état hors du DOM, un ami qui se connecte détruirait la saisie en cours. */
export function startAliasEdit(host, code, after) {
    if (host.querySelector("input"))
        return;
    S.editingAlias = code;
    const inp = document.createElement("input");
    inp.className = "aliasedit";
    inp.value = loadAliases()[code] || "";
    // Indice = le libellé RÉSOLU, et non host.textContent : ce dernier embarque le contenu
    // des enfants (la pastille « ✓ » d'ami mutuel, par exemple).
    inp.placeholder = memberName(code);
    host.textContent = "";
    host.appendChild(inp);
    inp.focus();
    inp.select();
    let done = false;
    const finish = (commit) => {
        if (done)
            return;
        done = true;
        S.editingAlias = null;
        if (commit) {
            setAlias(code, inp.value);
            // Ré-étiquetage EN PLACE de tout ce qui est déjà à l'écran (messages, bulles image,
            // vignettes vidéo). Surtout PAS un re-rendu des journaux de chat : cela détruirait
            // les images affichées.
            relabelPeer(code);
        }
        after();
    };
    inp.onclick = (e) => e.stopPropagation();
    inp.onblur = () => finish(true);
    inp.onkeydown = (e) => {
        e.stopPropagation(); // ne pas laisser Échap fermer la visionneuse d'image
        if (e.key === "Enter") {
            e.preventDefault();
            finish(true);
        }
        else if (e.key === "Escape") {
            e.preventDefault();
            finish(false);
        }
    };
}
export function renderFriends() {
    const a = loadFriends();
    const box = $("#friendsList");
    box.replaceChildren();
    if (!a.length) {
        box.replaceChildren(el("div", "empty", "Aucun ami enregistré."));
        return;
    }
    a.forEach((f) => {
        // Item compact façon Discord : pastille de présence + nom, clic = connexion, ✕ au survol = retirer.
        const d = document.createElement("div");
        d.className = "item";
        const st = S.presence[f.code];
        const pcls = st ? "pdot " + st : "pdot";
        const ptitle = libellePresence(st);
        const pdot = el("span", pcls);
        pdot.title = ptitle;
        const nm = el("span", "grow");
        // Couche 5 : masque jetable du chat à deux (statut tenu par masque.ts).
        const sm = S.masques[f.code];
        const msq = el("button", "iconx", "🎭");
        msq.dataset.act = "masque";
        msq.title = sm ? libelleMasque(sm.statut) : TEXTES["bouton-ami"];
        // Couche 8 : appairage en personne (code affiché d'un côté, tapé de l'autre).
        const pair = el("button", "iconx", "🤝");
        pair.dataset.act = "pair";
        pair.title = "Appairer en personne";
        const ren = el("button", "iconx", "✏️");
        ren.dataset.act = "ren";
        ren.title = "Renommer (surnom local)";
        const del = el("button", "iconx", "✕");
        del.dataset.act = "del";
        del.title = "Retirer";
        d.append(pdot, nm, msq, pair, ren, del);
        // memberName : surnom local d'abord, puis le nom enregistré. Ne PAS lire f.name
        // directement — le surnom serait invisible ici.
        // Dans sa propre boîte : c'est le nom qui se coupe (« … »), jamais les badges qui le suivent.
        nm.append(el("span", undefined, memberName(f.code)));
        nm.title = S.fpCache[f.code] || shortId(f.code);
        if (f.mutual) {
            const bg = document.createElement("span");
            bg.className = "badge";
            bg.textContent = "✓";
            bg.title = "ami mutuel";
            nm.appendChild(bg);
        }
        // Couche 2 : appairé / épinglé / jamais vu / clé changée (statut tenu par securite.ts).
        const sb = badgeSecurite(f.code);
        if (sb)
            nm.appendChild(sb);
        if (sm && sm.statut === "complet") {
            const mb = el("span", "sec-badge masque", "🎭");
            mb.title = libelleMasque(sm.statut);
            nm.appendChild(mb);
        }
        else if (sm && (sm.statut === "brule" || sm.statut === "inutilisable" || sm.statut === "inaccessible")) {
            const mb = el("span", "sec-badge masque ko", "🎭⚠");
            mb.title = libelleMasque(sm.statut);
            nm.appendChild(mb);
        }
        // Clic = ouvrir l'écran de connexion AVEC le code pré-rempli (pas de connexion
        // instantanée) : l'utilisateur lance ensuite la connexion explicitement.
        d.onclick = () => {
            showTab("connect");
            const inp = $("#peerAddr");
            inp.value = f.code;
            inp.focus();
            log("Prêt à te connecter à « " + memberName(f.code) + " » — clique sur « 🔌 Se connecter ».");
        };
        d.querySelector('[data-act="del"]').onclick = (e) => {
            e.stopPropagation();
            removeFriend(f.code);
        };
        d.querySelector('[data-act="pair"]').onclick = (e) => {
            e.stopPropagation();
            ouvrirAppairage(f.code);
        };
        msq.onclick = (e) => {
            e.stopPropagation();
            ouvrirMasque(f.code);
        };
        // Le surnom vit dans une carte SÉPARÉE (ghostlink_aliases), pas dans Friend.name :
        // il doit survivre à removeFriend, à un kick, et au fait que saveMutual laisse un pair
        // écraser le nom stocké localement.
        d.querySelector('[data-act="ren"]').onclick = (e) => {
            e.stopPropagation();
            startAliasEdit(nm, f.code, () => renderFriends());
        };
        box.appendChild(d);
    });
}
function addFriend(name, code) {
    name = (name || "").trim();
    code = (code || "").trim();
    if (!name || !code) {
        log("Donne un nom et un code.");
        return false;
    }
    const a = loadFriends();
    if (a.some((f) => f.code === code)) {
        log("Cet ami est déjà enregistré.");
        return false;
    }
    a.push({ name, code });
    saveFriends(a);
    renderFriends();
    pushFriendsToBackend();
    rafraichirStatuts();
    void rafraichirMasques();
    return true;
}
function removeFriend(code) {
    // Par CODE (pas par index) : un index capté au rendu peut être périmé si la liste
    // a été re-rendue entre-temps → on supprimait le mauvais ami et la cible restait.
    saveFriends(loadFriends().filter((f) => f.code !== code));
    // Les invitations de groupe EN ATTENTE pour cet ami étaient relancées toutes les 60 s : elles
    // rouvraient une connexion vers lui et lui renvoyaient l'identifiant et la liste du groupe
    // (audit 2026-11). Rust refuse désormais ce dial, mais autant ne plus réessayer.
    try {
        const a = JSON.parse(stock.getItem(PINV) || "[]");
        if (Array.isArray(a))
            stock.setItem(PINV, JSON.stringify(a.filter((x) => x && x.member !== code)));
    }
    catch {
        /* stockage illisible : rien à purger */
    }
    const acceptations = loadCodes(PENDING_FACCEPT);
    if (acceptations.delete(code))
        saveCodes(PENDING_FACCEPT, acceptations);
    renderFriends();
    pushFriendsToBackend();
}
// Présence : sonder les amis pour savoir qui est en ligne (P2P, sans serveur).
async function probeFriend(code) {
    S.presence[code] = "checking";
    renderFriends();
    let online = false;
    try {
        online = await invoke("probe", { id: code });
    }
    catch {
        online = false;
    }
    S.presence[code] = online ? "online" : "offline";
    S.presenceVue[code] = Date.now();
    renderFriends();
}
/** Couche 6 : sondes automatiques coupées, une présence vérifiée à la demande ne vaut qu'un instant
 *  (`VALIDITE_PRESENCE_MS`). Passé ce délai la pastille redevient « non vérifiée ». */
export function expirerPresences() {
    const perimees = presencesPerimees(S.presenceVue, Date.now()).filter((c) => S.presence[c] !== "checking");
    if (!perimees.length)
        return;
    for (const c of perimees) {
        delete S.presence[c];
        delete S.presenceVue[c];
    }
    renderFriends();
}
// BUG-4 : sonder par petits lots (et non tous d'un coup) pour ne pas saturer l'endpoint au démarrage.
export async function refreshPresence() {
    const a = loadFriends();
    if (!a.length || S.presenceBusy)
        return;
    S.presenceBusy = true;
    try {
        const B = 3;
        for (let i = 0; i < a.length; i += B) {
            await Promise.all(a.slice(i, i + B).map((f) => probeFriend(f.code)));
        }
    }
    finally {
        S.presenceBusy = false;
    }
}
// Empreintes d'identité
export async function loadFingerprints() {
    const a = loadFriends();
    let changed = false;
    for (const f of a) {
        if (!S.fpCache[f.code]) {
            try {
                // fpCache = ÉTIQUETTE (4 groupes). L'empreinte ENTIÈRE, celle qui sert à la
                // comparaison en personne, est affichée par showFp / #myFp.
                S.fpCache[f.code] = fpLabel(await invoke("fingerprint", { code: f.code }));
                changed = true;
            }
            catch {
                /* ignore */
            }
        }
    }
    if (changed)
        renderFriends();
}
export async function showFp(code) {
    try {
        $("#myFp").textContent = await invoke("fingerprint", { code });
        $("#fpBox").classList.remove("hidden");
    }
    catch {
        /* ignore */
    }
}
// Demandes d'ami (mutuelles)
function saveMutual(code, name) {
    if (!code)
        return;
    const auto = "Ami " + String(code).slice(0, 8);
    const nom = clampLabel(name);
    const a = loadFriends();
    let f = a.find((x) => x.code === code);
    if (!f) {
        f = { name: nom || auto, code, mutual: true };
        a.push(f);
    }
    else {
        f.mutual = true;
        // NE JAMAIS écraser le nom local d'un ami EXISTANT par un nom venu du réseau. Le code
        // d'une demande est auto-déclaré : un inconnu pouvait envoyer une demande portant le
        // code de Bob et le nom « Alice ». La bannière affichait « Bob veut t'ajouter » avec la
        // VRAIE empreinte de Bob (la comparaison des empreintes réussissait donc), et accepter
        // renommait Bob en « Alice » partout. Seule l'étiquette automatique est remplaçable.
        if ((!f.name || f.name === auto) && nom)
            f.name = nom;
    }
    saveFriends(a);
    renderFriends();
    loadFingerprints();
    pushFriendsToBackend();
    rafraichirStatuts();
    void rafraichirMasques();
}
// #48 : trace des demandes d'ami SORTANTES en attente (codes) — pour que ghost-faccept
// (déclenché par un pair qui accepte MA demande) ne puisse pas être détourné en FACCEPT
// non sollicité forçant un ajout/écrasement d'ami. Persisté (une réponse peut arriver
// après un redémarrage de l'app).
const PENDING_FREQ_OUT = "ghostlink_pending_freq_out";
// Acceptations qui n'ont pas pu partir (codes permanents) : redites à la prochaine session avec ce code,
// donc quand c'est nous qui appelons cet ami (lui, sans nous dans ses amis, compose depuis son code du
// moment), et retirées seulement une fois parties.
const PENDING_FACCEPT = "ghostlink_pending_faccept";
function loadCodes(cle) {
    try {
        return new Set(JSON.parse(stock.getItem(cle) || "[]"));
    }
    catch {
        return new Set();
    }
}
function saveCodes(cle, s) {
    stock.setItem(cle, JSON.stringify([...s]));
}
function garderCode(cle, code) {
    const s = loadCodes(cle);
    s.add(code);
    // Borne la croissance : ne garder que les ~64 demandes les plus récentes (un Set
    // JS conserve l'ordre d'insertion) — évite une accumulation illimitée de demandes
    // jamais acceptées à travers les sessions.
    const arr = [...s];
    saveCodes(cle, new Set(arr.slice(-64)));
}
async function demanderAmi() {
    const pair = S.currentPeer; // la session peut changer pendant l'envoi
    try {
        await invoke("send_freq", { name: myName() });
        if (pair)
            garderCode(PENDING_FREQ_OUT, pair);
        log("Demande d'ami envoyée.");
    }
    catch (e) {
        const t = "🤝 Demande d'ami non envoyée : " + e + ". Renvoie-la ; si la session est fermée, reconnecte-toi d'abord.";
        log(t);
        notifier(t);
    }
}
async function accepterDemande() {
    $("#freqBanner").classList.add("hidden");
    const code = S.pendingFreqCode || S.currentPeer;
    if (!code)
        return;
    saveMutual(code, S.pendingFreqName);
    try {
        await invoke("send_faccept", { name: myName() });
        log("Demande d'ami acceptée.");
    }
    catch (e) {
        garderCode(PENDING_FACCEPT, code);
        const t = "🤝 " + memberName(code) + " est dans tes amis, mais ne le sait pas : ton acceptation n'est pas partie (" + e + "). " +
            "Elle repartira la prochaine fois que tu te connecteras à cet ami. Si c'est lui qui t'appelle, ou si tu n'apparais " +
            "toujours pas chez lui, qu'il renvoie sa demande.";
        log(t);
        notifier(t);
    }
}
/** Une session s'ouvre : l'acceptation que cet ami n'a pas eue part maintenant. */
async function redireAcceptation(pair) {
    if (!loadCodes(PENDING_FACCEPT).has(pair))
        return;
    try {
        await invoke("send_faccept", { name: myName() });
        const reste = loadCodes(PENDING_FACCEPT); // relu : une autre a pu entrer pendant l'envoi
        reste.delete(pair);
        saveCodes(PENDING_FACCEPT, reste);
        log("Demande d'ami de " + memberName(pair) + " : acceptation envoyée.");
    }
    catch (e) {
        log("Acceptation toujours pas partie vers " + memberName(pair) + " : " + e);
    }
}
export function initFriends() {
    // Couche 5 : le statut des masques a changé (masque.ts ne peut pas importer ce module).
    document.addEventListener("gl-masques", renderFriends);
    $("#btnAddFriend").onclick = () => {
        if (addFriend($("#friendName").value, $("#friendCode").value)) {
            $("#friendName").value = "";
            $("#friendCode").value = "";
            log("Ami ajouté.");
        }
    };
    $("#btnRefreshPresence").onclick = refreshPresence;
    $("#btnFreq").onclick = demanderAmi;
    listen("ghost-connected", (e) => void redireAcceptation(e.payload));
    listen("ghost-freq", (e) => {
        if (!S.currentPeer)
            return;
        // Une demande est DÉJÀ affichée : on ne la remplace pas. « Accepter » valide ce que S.pending*
        // contient AU CLIC ; un FREQ reçu entre l'affichage et le clic changeait le code inscrit
        // dans la liste blanche sans que l'empreinte affichée ne soit celle-là
        // (audit 2026-11).
        if (!$("#freqBanner").classList.contains("hidden") && S.pendingFreqCode) {
            log("Demande d'ami ignorée : une autre est déjà affichée (réponds-y d'abord).");
            return;
        }
        S.pendingFreqName = e.payload && e.payload.name ? e.payload.name : "";
        // Enregistrer le code PERMANENT de l'autre (pas l'éphémère de la connexion).
        S.pendingFreqCode = e.payload?.code || e.payload?.from || S.currentPeer;
        // Premier barreau PROPRE à ce site : le nom DÉCLARÉ porté par la demande. Les barreaux
        // bas (empreinte → code court) sont factorisés dans memberName/ensureFpLabel — les deux
        // échelles inline (ici et session.ts) ne partageaient QUE ces barreaux-là.
        // Le `code` de la demande est AUTO-DÉCLARÉ : rien ne prouve que l'émetteur le possède
        // (il diffère légitimement du remote_id quand un pas-encore-ami compose en éphémère,
        // donc on ne peut PAS exiger l'égalité sans casser la fonctionnalité). Ce qu'on peut —
        // et doit — faire, c'est montrer QUEL code va entrer dans la liste blanche : c'est lui
        // qui pilotera ensuite `allows()` et l'accès au maillage de groupe. Sans cela, accepter
        // une demande inscrivait un code que l'utilisateur n'avait jamais vu.
        const paint = () => {
            const emp = S.fpCache[S.pendingFreqCode] || shortId(S.pendingFreqCode);
            $("#freqText").textContent =
                memberName(S.pendingFreqCode, S.pendingFreqName) +
                    " veut t'ajouter en ami — empreinte " +
                    emp +
                    ". Rien ne prouve encore que c'est bien cette personne : une fois amis, appairez-vous en personne (🤝).";
        };
        paint();
        void ensureFpLabel(S.pendingFreqCode, paint);
        // Une demande d'ami n'arrive que sur une session déjà établie et acceptée : pas besoin
        // du filtre « ami » appliqué à ghost-incoming.
        playPing("req");
        $("#freqBanner").classList.remove("hidden");
    });
    $("#btnFreqAccept").onclick = accepterDemande;
    $("#btnFreqRefuse").onclick = () => {
        $("#freqBanner").classList.add("hidden");
        log("Demande d'ami refusée.");
    };
    listen("ghost-faccept", (e) => {
        // #48 (défensif) : un FACCEPT n'est légitime que si J'avais une demande d'ami
        // sortante en attente sur CETTE connexion. On valide par `from` (le remote_id
        // AUTHENTIFIÉ de la connexion, = la clé posée par demanderAmi), PAS par `code` : le
        // code permanent auto-déclaré du payload diffère du remote_id éphémère d'un pas-encore-
        // ami, donc tester pending.has(code) rejetterait une acceptation légitime. On stocke
        // ensuite l'ami par son code permanent (`code`). Ni par S.currentPeer : une session vient
        // peut-être d'en remplacer une autre, et l'acceptation de l'ancienne vaudrait pour la neuve.
        const from = e.payload?.from || S.currentPeer;
        if (!from)
            return;
        const nm = clampLabel(e.payload?.name);
        const code = e.payload?.code || from;
        const pending = loadCodes(PENDING_FREQ_OUT);
        if (!pending.has(from)) {
            log("⚠️ Acceptation d'ami reçue sans demande en attente — ignorée.");
            return;
        }
        pending.delete(from);
        saveCodes(PENDING_FREQ_OUT, pending);
        saveMutual(code, nm);
        // Ce chemin est AUTOMATIQUE (aucune bannière, aucun clic) : c'est le seul endroit où un
        // code entre dans la liste blanche sans que l'utilisateur voie quoi que ce soit. On nomme
        // donc explicitement l'identité inscrite. `from` (remote_id authentifié) permet en outre
        // de distinguer le cas fort — le pair a composé avec l'identité même qu'il fait
        // enregistrer — du cas ordinaire où le code reste une simple déclaration.
        const verifie = from === code;
        void loadFingerprints().then(() => log("Ami ajouté (mutuel) ✓" +
            (nm ? " — " + nm : "") +
            " — empreinte " +
            (S.fpCache[code] || shortId(code)) +
            (verifie ? " (identité de la connexion, vérifiée)" : " (code déclaré, pas prouvé : appairez-vous en personne, 🤝)")));
    });
}
