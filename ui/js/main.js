// ghost link — point d'entrée de l'UI. Orchestre les modules de domaine :
// identité + réglages + mises à jour + thème ici, le reste délégué aux init*().
import { invoke, listen } from "./tauri.js";
import { $, log, notifier, playPing, unlockAudio, balayerBulles, balayerVisionneuse, maintenant } from "./dom.js";
import { CLE_EPHEMERE, PERIODE_BALAYAGE_MS, elaguer, lireDelai } from "./ephemere.js";
import { amisUniquementImpose } from "./carnet-logique.js";
import { dossierChoisi } from "./dossier-reception-logique.js";
import { surFermeture } from "./fermeture.js";
import { S, loadGroups, friendsOnly, pushFriendsAuDemarrage, resetGains, chargerVolumes, nativeVideoWanted, webrtcActif, } from "./state.js";
import { showTab, initSession, paintConvoUnread } from "./session.js";
import { initCall } from "./call.js";
import { initFriends, renderFriends, loadFingerprints, showFp, refreshPresence, expirerPresences } from "./friends.js";
import { initTransfer } from "./transfer.js";
import { initGroups, renderGroups, renderGroupFriends, refreshGroupCounts, clearUnreadIfWatching, couperWebrtc, couperWebrtcSansLien } from "./groups.js";
import { initSecurite } from "./securite.js";
import { initMasque, rafraichirMasques } from "./masque.js";
import { initMachine, coffreChange } from "./machine.js";
import { stock, brancherSignal, modeStockage, preparerStockage, viderStockage } from "./stockage.js";
// ===== Couche 9 : violations de la CSP =====
// Une violation (Trusted Types compris) est soit un bug de l'UI, soit une tentative
// d'injection ; dans les deux cas une action a été BLOQUÉE. Jamais silencieuse : Journal +
// console à chaque fois, et une notice visible à la première (l'utilisateur doit savoir
// pourquoi rien ne s'est passé). Posé au chargement du module, avant tout init*.
let violationCspSignalee = false;
document.addEventListener("securitypolicyviolation", (e) => {
    const extrait = e.sample ? " « " + e.sample.slice(0, 80) + " »" : "";
    const quoi = e.effectiveDirective + " ← " + (e.blockedURI || "(inline)") + extrait;
    log("⛔ Bloqué par la politique de sécurité : " + quoi);
    console.error("Violation CSP : " + quoi);
    if (!violationCspSignalee) {
        violationCspSignalee = true;
        notifier("⛔ Une action de l'interface a été bloquée par sa politique de sécurité (" +
            e.effectiveDirective +
            "). Détail dans le Journal (Réglages).");
    }
});
// ===== Identité (code permanent / éphémère) =====
function initIdentity() {
    // Mon code : caché par défaut, révélé/masqué via le bouton.
    $("#btnId").onclick = async () => {
        if ($("#myId").value) {
            $("#myId").value = "";
            $("#fpBox").classList.add("hidden");
            $("#btnId").textContent = "✨ Afficher mon code";
            return;
        }
        try {
            if (!S.myCode)
                S.myCode = await invoke("perm_code");
            $("#myId").value = S.myCode;
            showFp(S.myCode);
            $("#btnId").textContent = "🙈 Masquer mon code";
            log("Code ghost affiché.");
        }
        catch (e) {
            log("Erreur code : " + e);
        }
    };
    $("#btnCopyId").onclick = () => {
        if (S.myCode) {
            navigator.clipboard.writeText(S.myCode);
            log("Code permanent copié ✅");
        }
        else {
            log("Code indisponible.");
        }
    };
    $("#btnCopyEph").onclick = () => {
        const v = $("#ephId").value;
        if (v) {
            navigator.clipboard.writeText(v);
            log("Code éphémère copié ✅");
        }
    };
    $("#btnRotateEph").onclick = async () => {
        // Changer de code FERME la session qui passe par l'ancien (net::rotate_eph) : le dire
        // avant, plutôt que de la voir disparaître. Une session avec un ami (code permanent)
        // n'est pas concernée — d'où la question posée à Rust et non un simple S.currentPeer.
        try {
            if ((await invoke("session_is_ephemeral")) &&
                !confirm("Ta session en cours passe par ton code éphémère.\nChanger de code la COUPERA.\n\nContinuer ?")) {
                log("Code éphémère conservé — session en cours préservée.");
                return;
            }
        }
        catch (e) {
            log("Rotation : " + e);
            return;
        }
        $("#btnRotateEph").disabled = true;
        try {
            const c = await invoke("rotate_eph_code");
            $("#ephId").value = c;
            log("🔄 Nouveau code éphémère — l'ancien ne marche plus.");
        }
        catch (e) {
            log("Rotation : " + e);
        }
        finally {
            $("#btnRotateEph").disabled = false;
        }
    };
}
// ===== Mises à jour automatiques =====
async function checkUpdate(silent) {
    if (!silent)
        $("#updateStatus").textContent = "Recherche…";
    try {
        const v = await invoke("check_update");
        if (v) {
            $("#updateStatus").textContent = "🎉 Nouvelle version disponible : " + v;
            $("#updateBox").classList.remove("hidden");
            log("Mise à jour disponible : " + v);
        }
        else if (!silent) {
            $("#updateStatus").textContent = "Tu es à jour ✅";
        }
    }
    catch (e) {
        if (!silent)
            $("#updateStatus").textContent = "Vérification impossible : " + e;
    }
}
function initUpdates() {
    $("#btnCheckUpdate").onclick = () => checkUpdate(false);
    $("#btnInstallUpdate").onclick = async () => {
        $("#btnInstallUpdate").disabled = true;
        S.dlBytes = 0;
        $("#updateStatus").textContent = "Téléchargement…";
        try {
            // L'installeur arrête l'app : écrire d'abord ce qui attend.
            if (!(await viderStockage()) && !confirm(PERTE_A_LA_FERMETURE))
                throw "annulée, tes changements ne sont pas encore écrits.";
            await invoke("install_update");
        }
        catch (e) {
            $("#updateStatus").textContent = "Échec : " + e;
            $("#btnInstallUpdate").disabled = false;
        }
    };
    listen("update-progress", (e) => {
        const { chunk, total } = e.payload || {};
        S.dlBytes += chunk || 0;
        if (total) {
            $("#updateBar").style.width = Math.round((S.dlBytes / total) * 100) + "%";
        }
    });
}
// ===== Réglages (engrenage ⚙️) =====
/** Couche 7 : retire de l'écran et du tampon de rejeu des groupes les messages dont le délai est
 *  passé. Le tampon d'abord : un rendu de groupe déclenché entre les deux ne rejouerait rien
 *  d'expiré. */
function balayerEphemeres() {
    const d = lireDelai(stock.getItem(CLE_EPHEMERE));
    if (!d)
        return;
    const n = maintenant();
    for (const id of Object.keys(S.groupMsgs))
        S.groupMsgs[id] = elaguer(S.groupMsgs[id], n, d);
    balayerBulles($("#chatLog"), n, d);
    balayerBulles($("#groupChatLog"), n, d);
    balayerVisionneuse(n, d);
}
const CLE_AMIS_UNIQUEMENT = "ghostlink_onlyfriends";
/** « Amis uniquement » tel que Rust l'applique : la case le montre, et la copie du carnet le suit. */
async function relireAmisUniquement() {
    const on = await invoke("get_only_friends");
    $("#setOnlyFriends").checked = on;
    // Coffre verrouillé : Rust ferme tout en attendant, ce n'est pas le choix de l'utilisateur.
    // Clé absente et réglage éteint : rien à retenir.
    if (modeStockage() !== "memoire" && (on || stock.getItem(CLE_AMIS_UNIQUEMENT) !== null)) {
        stock.setItem(CLE_AMIS_UNIQUEMENT, on ? "1" : "0");
    }
    return on;
}
function initSettings() {
    $("#btnSettings").onclick = () => $("#settingsWrap").classList.toggle("hidden");
    $("#btnCloseSettings").onclick = () => $("#settingsWrap").classList.add("hidden");
    $("#btnSaveName").onclick = () => {
        stock.setItem("ghostlink_name", $("#setName").value.trim());
        log(modeStockage() === "memoire" ? "Nom d'affichage changé pour cette session seulement : ton coffre n'est pas ouvert." : "Nom d'affichage enregistré.");
    };
    // Dossier de réception : choisi dans la boîte native, jamais tapé (raison : dossier-reception-logique.ts).
    // #setDir ne fait que le montrer.
    $("#btnSaveDir").onclick = async () => {
        try {
            const d = dossierChoisi(await invoke("choisir_dossier_reception"));
            if (d === null)
                return; // annulé : rien ne change
            $("#setDir").value = d;
            log("Dossier de réception : " + d);
        }
        catch (e) {
            log("Dossier : " + e);
            notifier("📂 Dossier de réception non changé : " + e);
        }
    };
    $("#btnResetDir").onclick = async () => {
        try {
            const d = await invoke("reinitialiser_dossier_reception");
            $("#setDir").value = d;
            log("Dossier de réception : " + d + " (par défaut)");
        }
        catch (e) {
            log("Dossier : " + e);
            notifier("📂 Retour au dossier par défaut impossible : " + e);
        }
    };
    $("#setOnlyFriends").onchange = async () => {
        const on = $("#setOnlyFriends").checked;
        await invoke("set_only_friends", { on }).catch((e) => notifier("⚠️ " + e));
        // Refusé (coffre verrouillé) ou appliqué sans être enregistré : la case suit l'état réel.
        try {
            if ((await relireAmisUniquement()) === on)
                log(on ? "Mode « amis uniquement » activé." : "Mode « amis uniquement » désactivé.");
        }
        catch (e) {
            notifier("⚠️ Réglage « amis uniquement » illisible : " + e);
        }
    };
    // Couche 1 : vidéo WebRTC (caméra ; écran si le natif est décoché) COUPÉE par défaut. Tant
    // qu'elle l'est, le partage d'écran natif est forcé (case grisée).
    const majVideo = () => {
        $("#setWebrtc").checked = webrtcActif();
        $("#setNativeVideo").checked = nativeVideoWanted();
        $("#setNativeVideo").disabled = !webrtcActif();
    };
    majVideo();
    $("#setWebrtc").onchange = () => {
        const on = $("#setWebrtc").checked;
        if (on &&
            !confirm("Activer la vidéo WebRTC ?\n\nLa caméra (et le partage d'écran si tu décoches le partage natif) passera par WebRTC : chiffrement DTLS de Chromium, PAS post-quantique, et connexion directe qui expose ton adresse IP aux membres de l'appel (et au serveur STUN si tu en règles un).")) {
            majVideo();
            return;
        }
        stock.setItem("ghostlink_webrtc", on ? "1" : "0");
        if (!on)
            couperWebrtc();
        majVideo();
        log(on ? "📹 Vidéo WebRTC activée (non post-quantique)." : "📵 Vidéo WebRTC coupée : caméra arrêtée, connexions WebRTC fermées.");
    };
    // Vidéo WebRTC : serveur STUN/TURN (vide = réseau local seul, le défaut depuis la couche 1).
    $("#setIce").value = stock.getItem("ghostlink_ice") ?? "";
    $("#btnSaveIce").onclick = () => {
        stock.setItem("ghostlink_ice", $("#setIce").value.trim());
        log("Serveur vidéo enregistré (appliqué au prochain appel vidéo).");
    };
    // Partage d'écran NATIF : appliqué au PROCHAIN partage (case réglée par majVideo ci-dessus).
    $("#setNativeVideo").onchange = () => {
        const on = $("#setNativeVideo").checked;
        stock.setItem("ghostlink_native_video", on ? "1" : "0");
        log(on
            ? "🖥️ Partage d'écran natif activé (appliqué au prochain partage) — sans WebRTC/STUN."
            : "Partage d'écran natif désactivé — retour au partage WebRTC.");
    };
    // Son de notification. ACTIVÉ par défaut (clé absente = activé) ; "0" = désactivé.
    // Cocher joue un bip de confirmation — c'est aussi le seul moyen simple, pour
    // l'utilisateur, de vérifier que le son sort vraiment sur sa machine.
    $("#setSound").checked = stock.getItem("ghostlink_sound") !== "0";
    $("#setSound").onchange = () => {
        const on = $("#setSound").checked;
        stock.setItem("ghostlink_sound", on ? "1" : "0");
        if (on)
            playPing("msg");
        log(on ? "🔔 Son de notification activé." : "Son de notification désactivé.");
    };
    // Couche 7 : messages éphémères à l'écran. Réglage local (pas le carnet), absent = jamais.
    const ephemere = $("#setEphemere");
    ephemere.value = String(lireDelai(stock.getItem(CLE_EPHEMERE)));
    ephemere.onchange = () => {
        const d = lireDelai(ephemere.value);
        if (d)
            stock.setItem(CLE_EPHEMERE, String(d));
        else
            stock.removeItem(CLE_EPHEMERE);
        ephemere.value = String(d);
        log(d ? "⏳ Messages éphémères : ils quittent l'écran après " + ephemere.selectedOptions[0]?.textContent?.toLowerCase() + "." : "Messages éphémères désactivés.");
        balayerEphemeres();
    };
    window.setInterval(balayerEphemeres, PERIODE_BALAYAGE_MS);
    // Couche 9 : fenêtre exclue des captures d'écran. Réglage persisté côté Rust (reglages.rs), qui
    // l'applique dès la création de la fenêtre, avant cette page : ici on ne fait que l'afficher.
    // Couche 6, même mécanisme : trafic de couverture (actif par défaut) et sondes de présence
    // automatiques (coupées par défaut). Tant que Rust n'a pas répondu, l'écran montre les défauts.
    const antiCapture = $("#setAntiCapture");
    const couverture = $("#setCouverture");
    const sondes = $("#setSondesPresence");
    const sansRelais = $("#setSansRelais");
    // Le mode « sans relais » ne vaut qu'au démarrage : on dit quand le choix affiché n'est pas
    // (encore) celui du lancement en cours.
    let sansRelaisEnCours = false;
    const direSansRelais = () => {
        const etat = $("#sansRelaisEtat");
        const voulu = sansRelais.checked;
        etat.textContent =
            voulu === sansRelaisEnCours
                ? sansRelaisEnCours
                    ? "Actif : ce lancement n'utilise aucun relais."
                    : ""
                : voulu
                    ? "⏳ Sera actif au prochain démarrage de ghost link (les relais servent encore pour ce lancement)."
                    : "⏳ Les relais reviendront au prochain démarrage de ghost link.";
        etat.classList.toggle("hidden", !etat.textContent);
    };
    const relireAntiCapture = () => invoke("reglages_securite")
        .then((r) => {
        antiCapture.checked = r.anti_capture;
        couverture.checked = r.couverture;
        sondes.checked = r.sondes_presence;
        S.sondesAuto = r.sondes_presence;
        sansRelais.checked = r.sans_relais;
        direSansRelais();
    })
        .catch((e) => log("Réglages de sécurité illisibles : " + e));
    antiCapture.checked = true;
    couverture.checked = true;
    sondes.checked = false;
    sansRelais.checked = false;
    invoke("sans_relais_actif")
        .then((actif) => {
        sansRelaisEnCours = actif;
        direSansRelais();
    })
        .catch((e) => log("Mode réseau illisible : " + e));
    relireAntiCapture();
    sansRelais.onchange = () => {
        const actif = sansRelais.checked;
        invoke("regler_sans_relais", { actif })
            .then(() => {
            direSansRelais();
            log(actif ? "⚠️ Mode « sans relais » demandé : actif au prochain démarrage." : "Relais rétablis au prochain démarrage.");
        })
            .catch((e) => {
            notifier("Réglage « sans relais » : " + e);
            relireAntiCapture();
        });
    };
    couverture.onchange = () => {
        const actif = couverture.checked;
        invoke("regler_couverture", { actif })
            .then(() => log(actif
            ? "🛡️ Trafic de couverture actif : le rythme et la taille de tes messages sont masqués."
            : "⚠️ Trafic de couverture coupé : le nombre, la taille et le rythme de tes messages se lisent sur le réseau."))
            .catch((e) => {
            notifier("Réglage « trafic de couverture » : " + e);
            relireAntiCapture();
        });
    };
    sondes.onchange = () => {
        const actif = sondes.checked;
        invoke("regler_sondes_presence", { actif })
            .then(() => {
            S.sondesAuto = actif;
            if (actif)
                refreshPresence();
            log(actif ? "⚠️ Présence vérifiée automatiquement, chaque minute." : "🛡️ Présence vérifiée à la demande seulement (⟳).");
        })
            .catch((e) => {
            notifier("Réglage « présence automatique » : " + e);
            relireAntiCapture();
        });
    };
    antiCapture.onchange = () => {
        const actif = antiCapture.checked;
        invoke("regler_anti_capture", { actif })
            .then(() => log(actif ? "🛡️ Fenêtre masquée des captures d'écran." : "⚠️ Fenêtre visible dans les captures d'écran et les partages."))
            .catch((e) => {
            // Rust dit si le réglage a été appliqué sans être enregistré : on réaffiche son état réel.
            notifier("Réglage « masquer des captures » : " + e);
            relireAntiCapture();
        });
    };
    // Soupape des volumes persistés : sans issue de secours VISIBLE, un réglage invisible et
    // durable est un piège. Portée complète — disque, mémoire, backend si un appel tourne, et
    // les curseurs affichés : dans un lot dont le sujet est justement un désync
    // curseur/backend, une réinitialisation partielle recréerait le bug volontairement.
    $("#btnResetGains").onclick = () => {
        const peers = new Set([...Object.keys(S.groupGains), ...Object.keys(S.screenGains)]);
        resetGains();
        if (S.inGroupCall) {
            peers.forEach((c) => {
                invoke("group_call_volume", { peer: c, vol: 1 }).catch(() => { });
                invoke("screen_audio_gain", { peer: c, vol: 1 }).catch(() => { });
            });
        }
        document.querySelectorAll("input[data-vol]").forEach((r) => (r.value = "100"));
        renderGroups();
        log("Volumes par pair réinitialisés.");
    };
    const storedStreams = stock.getItem("ghostlink_streams") ?? "4";
    $("#setStreams").value = storedStreams;
    // #14 : le backend repart toujours de NSTREAMS=4 au démarrage — réappliquer la valeur
    // persistée pour que le réglage soit effectivement en vigueur, pas seulement affiché.
    if (Number(storedStreams) !== 4) {
        invoke("set_streams", { n: Number(storedStreams) }).catch(() => { });
    }
    $("#setStreams").onchange = () => {
        const v = $("#setStreams").value;
        stock.setItem("ghostlink_streams", v);
        invoke("set_streams", { n: Number(v) }).catch(() => { });
        log("Vitesse de transfert : " + v + " flux parallèles.");
    };
    // Thème visuel (data-skin) : 4 identités, défaut « spectral ». Appliqué sur <html>
    // dès le chargement par un script inline (anti-flash) ; ici on synchronise le select.
    const skinSel = $("#setSkin");
    skinSel.value = stock.getItem("ghostlink_skin") ?? "spectral";
    skinSel.onchange = () => {
        const v = skinSel.value;
        stock.setItem("ghostlink_skin", v);
        document.documentElement.setAttribute("data-skin", v);
        log("Thème visuel : " + v + ".");
    };
}
// ===== Onglets =====
function initTabs() {
    const nc = document.getElementById("btnNewConn");
    if (nc)
        nc.onclick = () => showTab("connect");
    const ng = document.getElementById("btnNewGroup");
    if (ng)
        ng.onclick = () => {
            renderGroupFriends();
            renderGroups();
            showTab("newgroup");
        };
}
// ===== Thème jour / nuit =====
function initTheme() {
    const KEY = "ghostlink_theme";
    const mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    const stored = () => stock.getItem(KEY);
    const eff = () => {
        // Défaut = sombre (= maquettes « liquid glass »). Un choix utilisateur enregistré prime.
        return stored() || "dark";
    };
    const apply = () => {
        const e = eff();
        document.documentElement.setAttribute("data-theme", e);
        const b = document.getElementById("themeToggle");
        if (b)
            b.textContent = e === "dark" ? "🌙" : "☀️";
    };
    const tb = document.getElementById("themeToggle");
    if (tb)
        tb.onclick = () => {
            stock.setItem(KEY, eff() === "dark" ? "light" : "dark");
            apply();
        };
    if (mq && mq.addEventListener)
        mq.addEventListener("change", () => {
            if (!stored())
                apply();
        });
    apply();
}
// Reconnecter le maillage des groupes enregistrés, mais ÉTALÉ dans le temps (BUG-4 : éviter la
// tempête de connexions simultanées qui ralentissait tout au lancement). Appelé à l'ouverture du
// coffre ; `open_group` saute les membres déjà connectés ou en cours de connexion. Échec = membre
// hors ligne (normal) ; un refus du tunnel est montré par ghost-tunnel-refus.
function reconnecterGroupes() {
    loadGroups().forEach((g, i) => setTimeout(() => invoke("open_group", { members: friendsOnly(g.members) }).catch((e) => log("Groupe « " + g.name + " » : " + e)), i * 500));
}
// Tampon de build du FRONTEND. Si « UI » diverge de la version Rust (app_version),
// c'est que la WebView sert un ancien frontend en cache (et non le code compilé).
const UI_BUILD = "0.39.0";
// Focus de la fenêtre : pilote les pastilles (un message reçu fenêtre au premier plan ET
// conversation ouverte ne doit rien marquer). Reprendre le focus est AUSSI un point
// d'effacement : sans lui, un message arrivé fenêtre floue sur le groupe DÉJÀ ouvert
// laisserait une pastille que l'utilisateur ne pourrait effacer qu'en naviguant ailleurs
// puis en revenant — alors qu'il est justement en train de le lire.
function setFocused(on) {
    if (S.focused === on)
        return;
    S.focused = on;
    if (!on)
        return;
    // Reprendre le focus n'efface que la conversation RÉELLEMENT affichée : un groupe resté
    // chargé derrière un autre onglet ne doit pas voir sa pastille disparaître juste parce
    // qu'on revient sur la fenêtre (même raison que le bug corrigé dans pushGroupMsg).
    if (clearUnreadIfWatching(S.openGroupId))
        renderGroups();
    const sess = document.querySelector('[data-view="session"]');
    if (sess && !sess.classList.contains("view-hidden") && S.unread1to1) {
        S.unread1to1 = 0;
        paintConvoUnread();
    }
}
const PERTE_A_LA_FERMETURE = "Tes derniers changements (amis, groupes, surnoms…) n'ont pas pu être écrits dans le coffre.\n\nFermer quand même, et les perdre ?";
// ===== Démarrage =====
// Couche 7 : le carnet (amis, groupes, surnoms…) est dans le coffre. Il est chargé AVANT les
// init*() qui le lisent. Coffre verrouillé : ils démarrent sur un carnet vide, et l'ouverture du
// coffre recharge l'UI (securite.ts). Le thème ne dépend pas du carnet : appliqué tout de suite.
initTheme();
brancherSignal((m) => {
    log(m);
    notifier(m);
});
listen("ghost-fermeture", () => {
    surFermeture({
        vider: viderStockage,
        retenir: () => invoke("fermeture_retenir"),
        fermerQuandMeme: () => confirm(PERTE_A_LA_FERMETURE),
        fermer: () => invoke("fermeture_confirmer"),
    }).catch((e) => log("Fermeture : " + e));
});
void preparerStockage().then(demarrer, (e) => {
    log("⚠️ Stockage : " + e);
    demarrer();
});
function demarrer() {
    chargerVolumes();
    initIdentity();
    initUpdates();
    initSettings();
    initTabs();
    initSession();
    initCall();
    initFriends();
    initTransfer();
    initGroups();
    // Couches 2 et 8 : le maillage des groupes passe par le tunnel, qui exige le coffre ouvert. On ne
    // le relance donc qu'à l'ouverture du coffre (et quand un ami qu'il refusait peut de nouveau être
    // relié : nouvelle clé acceptée, appairage) : avant, chaque composition échouerait sur « coffre
    // verrouillé ».
    initSecurite({
        surStatuts: () => {
            renderFriends();
            refreshGroupCounts();
        },
        apresOuverture: () => {
            reconnecterGroupes();
            void rafraichirMasques();
        },
        surCoffre: coffreChange,
        surLiensFermes: couperWebrtcSansLien,
    });
    // Couche 5 : masque jetable du chat à deux (coupé tant qu'aucun masque n'est créé).
    initMasque();
    // Couche 0 : vérification de ce PC (proposée au premier lancement, puis selon le réglage).
    initMachine();
    showTab("connect");
    renderFriends();
    renderGroups();
    loadFingerprints();
    invoke("perm_code")
        .then((code) => {
        S.myCode = code;
    })
        .catch(() => { });
    invoke("eph_code")
        .then((code) => {
        $("#ephId").value = code;
    })
        .catch(() => { });
    $("#setName").value = (stock.getItem("ghostlink_name") || "").trim();
    invoke("app_version")
        .then((v) => {
        $("#appVer").textContent = v + " · UI " + UI_BUILD;
    })
        .catch(() => {
        $("#appVer").textContent = "? · UI " + UI_BUILD;
    });
    invoke("get_download_dir")
        .then((d) => {
        $("#setDir").value = d;
    })
        .catch((e) => log("Dossier de réception illisible : " + e));
    // Couche 7 : des clés n'ont pas pu être verrouillées en mémoire. Le Journal suffit : tout marche pareil.
    const ecoute = listen("ghost-avis-memoire", (e) => {
        log("⚠️ " + e.payload);
    });
    // Avis de démarrage (identité recréée ou temporaire, dossier de réception écarté…) : décidés par Rust
    // AVANT que la WebView existe — on les LIT ici (un événement serait parti dans le vide). Ils doivent
    // se VOIR : sans eux, on ne saurait pas que ce n'est plus la configuration attendue (le Journal est
    // dans les Réglages, fermés par défaut — leçon n° 7). Une seule notice pour tous : `notifier`
    // n'en garde que trois à l'écran. Elles s'empilent, et un avis de plus n'efface pas
    // le précédent.
    // Les lire dit aussi à Rust que la page écoute : pas avant que ce soit vrai (« ghost-avis-memoire »).
    ecoute
        .then(() => invoke("startup_notices"))
        .then((avis) => {
        if (avis.length === 0)
            return;
        for (const a of avis)
            log("⚠️ " + a);
        notifier(avis.map((a) => "⚠️ " + a).join("  "));
    })
        .catch((e) => log("Avis de démarrage illisibles : " + e));
    // Rust est la source de vérité PERSISTÉE (access.json, ou le coffre) : on ne lui impose un choix
    // que s'il vient du stockage local d'un PC sans coffre. Clé absente (première exécution, ou
    // stockage WebView perdu alors que access.json survit) : on RELIT l'état de Rust au lieu de lui
    // imposer « désactivé » + « aucun ami », ce qui rouvrait silencieusement la porte (audit 2026-11).
    pushFriendsAuDemarrage();
    const impose = amisUniquementImpose(modeStockage(), stock.getItem(CLE_AMIS_UNIQUEMENT));
    (impose === null ? Promise.resolve() : invoke("set_only_friends", { on: impose }).catch((e) => notifier("⚠️ " + e)))
        .then(relireAmisUniquement)
        .catch((e) => notifier("⚠️ Réglage « amis uniquement » illisible : " + e));
    // Chromium peut créer un AudioContext « suspended » tant qu'aucun geste utilisateur n'a eu
    // lieu, et l'app ne joue par ailleurs AUCUN son via la WebView (tout passe par cpal côté
    // Rust) : rien ne le déverrouille autrement. On le fait au premier clic réel, une fois.
    document.addEventListener("click", () => unlockAudio(), { once: true, capture: true });
    // TROIS sources pour le même état, délibérément. Les deux premières sont du DOM Chromium
    // pur, donc garanties dans la WebView ; la troisième est l'événement Tauri, que je n'ai pas
    // pu vérifier empiriquement — il vient de `emit_to_window` (cible EventTarget::Window /
    // WebviewWindow), là où les événements de glisser-déposer, eux, passent explicitement par
    // `emit_to(EventTarget::labeled(...))`. Plutôt que de faire reposer les pastilles sur cette
    // asymétrie non élucidée, on prend le signal DOM comme source principale.
    window.addEventListener("focus", () => setFocused(true));
    window.addEventListener("blur", () => setFocused(false));
    document.addEventListener("visibilitychange", () => setFocused(document.visibilityState === "visible"));
    listen("tauri://focus", () => setFocused(true));
    listen("tauri://blur", () => setFocused(false));
    S.focused = document.hasFocus(); // état initial réel, et non un `true` optimiste
    setTimeout(() => checkUpdate(true), 5000);
    // Couche 6 : pas de sonde automatique sans le réglage (`S.sondesAuto`, lu depuis Rust plus haut).
    // Sonder chaque ami chaque minute montre en continu au réseau, au relais et à l'annuaire qui sont
    // tes amis ; par défaut on ne sonde qu'à la demande (⟳), et ce résultat s'efface après 2 min.
    setTimeout(() => {
        if (S.sondesAuto)
            refreshPresence();
    }, 3000);
    setInterval(() => {
        if (S.sondesAuto)
            refreshPresence(); // BUG-4 : 30 s → 60 s (moins de tempête de connexions)
    }, 60000);
    setInterval(() => {
        if (!S.sondesAuto)
            expirerPresences();
    }, 15000);
    log("Prêt. Affiche ton code, ajoute des amis, et ouvre une session.");
}
