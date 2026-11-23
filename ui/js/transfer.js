// Transfert de fichiers 1-à-1 (envoi/réception + accord) + chat texte + glisser-déposer.
import { invoke, listen } from "./tauri.js";
import { $, log, fmt, etaStr, baseName, addImgBubble, clampLabel, playPing, trimTextBubbles, guessImageMime, mimeImageAccepte, versOctets, } from "./dom.js";
import { S, myName, memberName, isDeclaredLabel, loadGroups } from "./state.js";
import { paintConvoUnread } from "./session.js";
/** Notice PERSISTANTE dans la zone des bannières (fermée par OK). Pour tout échec qui doit être
 *  vu : le Journal est dans les Réglages, fermés par défaut, donc un message qui n'y va que
 *  passe pour « rien ne se passe » (leçon n° 7 de CLAUDE.md, retrouvée sur l'envoi de 200 Go). */
export function notifier(texte) {
    $("#noticeText").textContent = texte;
    $("#noticeBanner").classList.remove("hidden");
}
// Images/GIF inline (Task 3.4) : au-delà, pas de chemin fichier disponible pour
// un `File` issu du picker/presse-papiers — repli documenté (log), pas d'échec silencieux.
const MAX_INLINE_IMG = 5 * 1024 * 1024;
/** Octets d'une image DÉPOSÉE sur la fenêtre, bornés à `MAX_INLINE_IMG`.
 *
 *  Rust n'autorise cette lecture que parce que le système lui a signalé le dépôt (registre
 *  `DroppedPaths`) : un chemin que l'utilisateur n'a pas glissé reste illisible. Rust vérifie
 *  la taille AVANT de lire. On distingue « trop grande » (le seul cas où le repli en fichier
 *  a un sens) de toute autre cause, qui est rapportée telle quelle : la v0.37.2 ramenait
 *  TOUT échec à « dépasse 5 Mo », même pour une image de 200 Ko verrouillée ou refusée. */
async function lireImageDeposee(p) {
    try {
        return { ok: true, bytes: versOctets(await invoke("read_image_bytes", { path: p, max: MAX_INLINE_IMG })) };
    }
    catch (e) {
        const raison = String(e);
        return { ok: false, tropGrande: raison.startsWith("TROP_GRANDE"), raison };
    }
}
/** Demande confirmation avant qu'une image trop lourde ne devienne un FICHIER chez le(s)
 *  destinataire(s). C'est le seul cas où un dépôt d'image atterrit sur le disque de
 *  quelqu'un : il ne doit pas se produire dans le dos de l'utilisateur. */
function accepteRepliFichier(nom, groupe) {
    const ok = confirm("« " +
        nom +
        " » dépasse 5 Mo : trop lourde pour s'afficher dans la conversation.\n\n" +
        (groupe
            ? "L'envoyer en fichier ? Chaque membre devra l'accepter, et elle atterrira dans son dossier de réception."
            : "L'envoyer en fichier ? Elle atterrira dans les Téléchargements de ton correspondant."));
    if (!ok)
        log("Envoi annulé — « " + nom + " » n'a pas été envoyée.");
    return ok;
}
/** Image déposée mais illisible pour une AUTRE raison que sa taille : le dire, et préparer
 *  l'envoi en fichier SANS le lancer (déposer n'est pas un ordre d'envoi). */
function imageIllisible(nom, raison, groupe) {
    log("🖼️ « " + nom + " » ne peut pas s'afficher dans la conversation (" + raison + ") — " +
        (groupe ? "prête pour le groupe, clique « 📎 Envoyer »." : "prête à partir en fichier, clique « Envoyer »."));
}
/** Dépôt dans une conversation 1-à-1 : image/GIF → inline, tout le reste → fichier. */
async function deposer1a1(p, mime) {
    if (mime) {
        const r = await lireImageDeposee(p);
        if (r.ok) {
            try {
                await invoke("send_img", { author: myName(), name: baseName(p), mime, data: Array.from(r.bytes) });
                addImgBubble($("#chatLog"), URL.createObjectURL(new Blob([r.bytes], { type: mime })), "me");
            }
            catch (e) {
                log("Image : " + e);
            }
            return;
        }
        if (!r.tropGrande) {
            imageIllisible(baseName(p), r.raison, false);
            setFile(p);
            return;
        }
        // Image trop lourde : l'envoi en fichier vient d'être explicitement confirmé, donc on
        // le lance. On passe par le bouton pour réutiliser toute son UI (débit, annulation).
        if (!accepteRepliFichier(baseName(p), false))
            return;
        setFile(p);
        $("#btnSend").click();
        return;
    }
    // Fichier ordinaire : on PRÉPARE l'envoi, on ne le déclenche pas. Déposer un fichier
    // n'est pas un ordre d'envoi — c'est le clic sur « Envoyer » qui l'est. Seules les images
    // partent d'elles-mêmes, parce qu'elles s'affichent dans la conversation au lieu
    // d'atterrir chez le destinataire.
    setFile(p);
}
/** Dépôt dans un groupe. Même règle, mais `send_gimg` / `send_gfile` — et pas d'import de
 *  groups.ts : tout ce qu'il faut (le groupe ouvert, ses membres) vit déjà dans state.ts. */
async function deposerGroupe(p, mime) {
    const g = loadGroups().find((x) => x.id === S.openGroupId);
    if (!g) {
        log("Ouvre un groupe avant d'y déposer un fichier.");
        return;
    }
    if (mime) {
        const r = await lireImageDeposee(p);
        if (r.ok) {
            try {
                await invoke("send_gimg", {
                    members: g.members,
                    gid: g.id,
                    author: myName(),
                    name: baseName(p),
                    mime,
                    data: Array.from(r.bytes),
                });
                // L'utilisateur a pu changer de groupe pendant les await : ne pas écrire ma bulle
                // dans le journal d'un AUTRE groupe (même garde que sendImageGroup).
                if (S.openGroupId !== g.id)
                    return;
                addImgBubble($("#groupChatLog"), URL.createObjectURL(new Blob([r.bytes], { type: mime })), "me");
            }
            catch (e) {
                log("Image de groupe : " + e);
            }
            return;
        }
        if (!r.tropGrande) {
            imageIllisible(baseName(p), r.raison, true);
            $("#groupFilePath").value = p;
            return;
        }
        // Image trop lourde et envoi confirmé : la confirmation EST l'ordre d'envoi.
        if (!accepteRepliFichier(baseName(p), true))
            return;
        $("#groupFilePath").value = p;
        invoke("send_gfile", { members: g.members, path: p })
            .then((n) => {
            // « proposé », pas « envoyé » : chaque membre doit encore l'accepter (résultat par
            // membre via ghost-gsend-result).
            log("📎 « " + baseName(p) + " » proposé à " + n + " membre(s) en ligne.");
            $("#groupFilePath").value = "";
        })
            .catch((e) => log("Fichier groupe : " + e));
        return;
    }
    // Fichier ordinaire : on PRÉPARE l'envoi, on ne le déclenche pas (cf. deposer1a1).
    $("#groupFilePath").value = p;
    log("📎 « " + baseName(p) + " » prêt pour le groupe — clique « 📎 Envoyer ».");
}
/** Bannière d'offre de fichier : montre la PREMIÈRE offre en attente, sa destination, et
 *  combien d'autres attendent derrière. Cachée quand la file est vide. */
function paintFileOffer() {
    const o = S.fileOffers[0];
    if (!o) {
        $("#fileOfferBanner").classList.add("hidden");
        return;
    }
    const reste = S.fileOffers.length - 1;
    $("#fileOfferText").textContent =
        "📥 « " + o.name + " » (" + fmt(o.size) + ")" + (o.dir ? " → " + o.dir : "") + " — accepter ce fichier ?" +
            (reste ? " (+" + reste + " en attente)" : "");
    $("#fileOfferBanner").classList.remove("hidden");
}
function answerFileOffer(accept) {
    const o = S.fileOffers.shift();
    if (o)
        invoke("respond_file", { id: o.id, accept }).catch((e) => log("Réponse à l'offre de fichier : " + e));
    paintFileOffer();
}
/** Vrai si la section `[data-view="<nom>"]` est actuellement AFFICHÉE.
 *  Même idiome que noteIncoming1to1 et watchingGroup : `view-hidden` = masquée. */
function vueAffichee(nom) {
    const v = document.querySelector(`[data-view="${nom}"]`);
    return !!v && !v.classList.contains("view-hidden");
}
function setFile(path) {
    $("#filePath").value = path;
    // Le nom de fichier est une DONNÉE : il ne doit pas atteindre un parseur HTML. C'était
    // le seul `innerHTML` du dépôt à concaténer une valeur variable — tout le reste du code
    // suit déjà le motif « gabarit statique + textContent ». Sous Windows `<` et `>` sont
    // interdits dans un nom, mais le code est multi-plateforme et rien ne garantit que ce
    // chemin restera alimenté par le seul glisser-déposer local.
    const box = $("#drop");
    box.textContent = "";
    const ico = document.createElement("span");
    ico.className = "big";
    ico.textContent = "📄";
    box.appendChild(ico);
    box.appendChild(document.createTextNode(" " + baseName(path)));
}
// Chat (texte chiffré par le canal iroh)
function addMsg(text, who, author) {
    const c = $("#chatLog");
    const m = document.createElement("div");
    m.className = "msg " + (who === "me" ? "me" : "them");
    if (who !== "me") {
        // ghost-chat ne transporte AUCUNE identité d'expéditeur (net.rs n'émet que
        // { name, text }, et le spawn par flux de run_conn ne clone jamais `peer`). On résout
        // donc depuis S.currentPeer = remote_id AUTHENTIFIÉ de la session.
        // LIMITE ASSUMÉE : lors d'un échange de session (accepter une connexion entrante ferme
        // la précédente), un message encore EN VOL du pair sortant s'afficherait sous le
        // libellé du nouveau pair. Fenêtre étroite — le log est vidé à la déconnexion — et
        // strictement meilleur que l'état antérieur, où le nom affiché était intégralement
        // usurpable. Correctif propre = 3 lignes de Rust, hors de ce lot.
        const peer = S.currentPeer || "";
        const label = peer ? memberName(peer, author) : clampLabel(author);
        if (label) {
            const au = document.createElement("div");
            au.className = "auth" + (peer && isDeclaredLabel(peer, author) ? " unverified" : "");
            au.style.cssText = "font-size:11px;font-weight:700;opacity:.8;margin-bottom:2px";
            if (peer)
                au.dataset.from = peer;
            au.textContent = label;
            m.appendChild(au);
        }
    }
    const b = document.createElement("div");
    b.textContent = text;
    const t = document.createElement("span");
    t.className = "t";
    t.textContent = new Date().toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
    m.appendChild(b);
    m.appendChild(t);
    c.appendChild(m);
    // Le chat 1-à-1 n'avait AUCUN plafond (contrairement au groupe, dont le tampon est
    // borné à 200) : le DOM grandissait indéfiniment. Élaguer AVANT le scroll.
    trimTextBubbles(c);
    c.scrollTop = c.scrollHeight;
}
/** Un message 1-à-1 vient d'arriver : bip, puis compteur de non-lu si je ne suis pas en
 *  train de le regarder (fenêtre au second plan, ou vue « session » masquée). */
function noteIncoming1to1() {
    playPing("msg");
    const sess = document.querySelector('[data-view="session"]');
    const visible = !!sess && !sess.classList.contains("view-hidden");
    if (!S.focused || !visible) {
        S.unread1to1++;
        paintConvoUnread();
    }
}
async function sendChat() {
    const text = $("#chatInput").value.trim();
    if (!text)
        return;
    try {
        await invoke("send_chat", { text, name: myName() });
        addMsg(text, "me");
        $("#chatInput").value = "";
    }
    catch (e) {
        log("Chat : " + e);
    }
}
// Images/GIF inline 1-à-1 : uniquement pour un File issu du picker ou du
// presse-papiers (pas de chemin fichier disponible) — le glisser-déposer garde
// le flux fichier existant (send_file) et se rend inline côté récepteur (repli plus bas).
async function sendImage1to1(f) {
    // BMP, SVG, AVIF, HEIC… (sélecteur « Tous les fichiers », ou copie depuis l'Explorateur) :
    // le destinataire les jette. Le dire ici plutôt qu'afficher une bulle que l'autre ne verra
    // jamais. Rust refuse de toute façon (send_img) — ceci évite juste le détour.
    if (!mimeImageAccepte(f.type)) {
        log("Image « " + (f.type || "type inconnu") + " » non prise en charge — PNG, JPEG, GIF ou WebP uniquement.");
        return;
    }
    if (f.size > MAX_INLINE_IMG) {
        log("Image > 5 Mo — glisse-la sur la fenêtre pour l'envoyer en fichier.");
        return;
    }
    try {
        const buf = new Uint8Array(await f.arrayBuffer());
        await invoke("send_img", { author: myName(), name: f.name, mime: f.type, data: Array.from(buf) });
        addImgBubble($("#chatLog"), URL.createObjectURL(f), "me");
    }
    catch (e) {
        log("Image : " + e);
    }
}
function pickAndSendImage() {
    const inp = document.createElement("input");
    inp.type = "file";
    inp.accept = "image/png,image/jpeg,image/gif,image/webp";
    inp.onchange = () => {
        const f = inp.files?.[0];
        if (f)
            void sendImage1to1(f);
    };
    inp.click();
}
export function initTransfer() {
    // Envoi (avec débit + annulation)
    $("#btnSend").onclick = async () => {
        const path = $("#filePath").value.trim();
        if (!path) {
            log("Glisse un fichier (ou colle son chemin).");
            return;
        }
        S.sT = 0;
        S.sB = 0;
        S.sSpd = 0;
        S.sLast = 0;
        $("#sendBox").classList.remove("hidden");
        $("#btnCancelSend").classList.remove("hidden");
        $("#sendName").textContent = baseName(path);
        $("#sendBar").style.width = "0%";
        $("#sendPct").textContent = "🔎 préparation…";
        $("#btnSend").disabled = true;
        try {
            const name = await invoke("send_file", { path });
            $("#sendBar").style.width = "100%";
            $("#sendPct").textContent = "✅ envoyé";
            log("Fichier envoyé : " + name + " ✅");
        }
        catch (e) {
            const annule = String(e) === "annulé";
            $("#sendPct").textContent = "✗ " + (annule ? "annulé" : "erreur");
            log("Envoi : " + e);
            // Le Journal est dans les Réglages : une erreur d'envoi qui n'allait que là passait pour
            // « rien ne se passe » (vécu sur un envoi de 200 Go refusé pour manque de place chez le pair).
            if (!annule)
                notifier("Envoi de « " + baseName(path) + " » impossible : " + e);
        }
        finally {
            $("#btnSend").disabled = false;
            $("#btnCancelSend").classList.add("hidden");
        }
    };
    $("#btnCancelSend").onclick = () => {
        invoke("cancel_send").catch((e) => log("Annulation : " + e));
        log("Annulation de l'envoi…");
    };
    // Phase 1 (envoyeur) : calcul de l'empreinte. Le destinataire ne voit RIEN pendant ce temps :
    // l'UI affichait « en attente d'acceptation » alors qu'aucune offre n'était partie, d'où
    // « l'autre ne reçoit jamais la proposition » sur un fichier de 200 Go.
    listen("ghost-send-hashing", (e) => {
        const { done, size } = e.payload;
        const p = size ? Math.min(99, Math.floor((done / size) * 100)) : 0;
        $("#sendPct").textContent = "🔎 empreinte " + p + " % — le destinataire sera prévenu ensuite";
    });
    // Phase 2 : l'offre est partie ; la barre reste à 0 % tant que le pair n'a pas accepté (BUG-9).
    listen("ghost-send-await", () => {
        $("#sendPct").textContent = "⏳ en attente de l'acceptation du destinataire…";
    });
    // Phase 3 : tout est parti, le pair relit le fichier pour vérifier l'empreinte (des minutes sur 200 Go).
    listen("ghost-send-verifying", () => {
        $("#sendBar").style.width = "100%";
        $("#sendPct").textContent = "🔎 vérification d'intégrité chez le destinataire…";
    });
    listen("ghost-recv-verifying", (e) => {
        const { done, size } = e.payload;
        const p = size ? Math.min(99, Math.floor((done / size) * 100)) : 0;
        $("#recvBar").style.width = "100%";
        $("#recvPct").textContent = "🔎 vérification " + p + " %";
    });
    // Nettoyage des métadonnées avant envoi (meta.rs) : rendre le résultat VISIBLE —
    // succès rassurant, et surtout jamais d'échec silencieux (confidentialité).
    listen("ghost-meta", (e) => {
        const p = e.payload;
        if (p.status === "cleaned")
            log("🧹 Métadonnées retirées avant envoi : " + p.name);
        else {
            const raison = p.status === "skipped" ? p.info || "format non pris en charge" : "nettoyage échoué : " + (p.info || "?");
            log("⚠️ Métadonnées NON retirées (" + raison + ") — fichier envoyé tel quel : " + p.name);
            // Promesse de confidentialité : l'avertissement doit être VU, et avant que les octets ne
            // partent (ils ne partent qu'après l'acceptation du pair : « Annuler » reste possible).
            // Il n'allait que dans le Journal, rangé dans les Réglages fermés (audit 2026-11).
            notifier("⚠️ « " + p.name + " » : métadonnées (GPS, auteur, appareil…) NON retirées (" + raison +
                "). Le fichier sera envoyé tel quel — clique « Annuler » dans la zone d'envoi si ce n'est pas voulu.");
        }
    });
    listen("ghost-send-progress", (e) => {
        const { sent, size } = e.payload;
        const now = performance.now();
        const p = size ? Math.round((sent / size) * 100) : 0;
        $("#sendBar").style.width = p + "%";
        if (S.sT === 0) {
            S.sT = now;
            S.sB = sent;
            S.sLast = now;
            $("#sendPct").textContent = p + "%";
            return;
        }
        if (now - S.sLast < 400)
            return; // rafraîchir vitesse/ETA au plus 1×/0,4 s
        const dt = (now - S.sT) / 1000;
        const inst = dt > 0 ? (sent - S.sB) / dt : 0;
        S.sSpd = S.sSpd > 0 ? S.sSpd * 0.6 + inst * 0.4 : inst; // lissage (moyenne mobile)
        const eta = S.sSpd > 0 ? (size - sent) / S.sSpd : 0;
        $("#sendPct").textContent = p + "% · " + fmt(S.sSpd) + "/s · ⏳ " + etaStr(eta);
        S.sT = now;
        S.sB = sent;
        S.sLast = now;
    });
    // Réception (avec débit + annulation)
    $("#btnCancelRecv").onclick = () => {
        invoke("cancel_recv").catch((e) => log("Annulation : " + e));
        log("Annulation de la réception…");
    };
    listen("ghost-recv-start", (e) => {
        $("#recvBox").classList.remove("hidden");
        $("#btnCancelRecv").classList.remove("hidden");
        $("#recvName").textContent = e.payload.name;
        $("#recvBar").style.width = "0%";
        $("#recvPct").textContent = "0%";
        S.rT = 0;
        S.rB = 0;
        S.rSpd = 0;
        S.rLast = 0;
        log("⬇️ Réception de « " + e.payload.name + " » (" + fmt(e.payload.size) + ")…");
    });
    listen("ghost-recv-progress", (e) => {
        const { received, size } = e.payload;
        const now = performance.now();
        const p = size ? Math.round((received / size) * 100) : 0;
        $("#recvBar").style.width = p + "%";
        if (S.rT === 0) {
            S.rT = now;
            S.rB = received;
            S.rLast = now;
            $("#recvPct").textContent = p + "%";
            return;
        }
        if (now - S.rLast < 400)
            return;
        const dt = (now - S.rT) / 1000;
        const inst = dt > 0 ? (received - S.rB) / dt : 0;
        S.rSpd = S.rSpd > 0 ? S.rSpd * 0.6 + inst * 0.4 : inst;
        const eta = S.rSpd > 0 ? (size - received) / S.rSpd : 0;
        $("#recvPct").textContent = p + "% · " + fmt(S.rSpd) + "/s · ⏳ " + etaStr(eta);
        S.rT = now;
        S.rB = received;
        S.rLast = now;
    });
    listen("ghost-recv-done", (e) => {
        $("#recvBox").classList.add("hidden");
        const { name, path } = e.payload;
        const empty = $("#recvList").querySelector(".hint");
        if (empty)
            empty.remove();
        const d = document.createElement("div");
        d.className = "xfer";
        d.innerHTML =
            '<span style="font-size:18px">✅</span><div class="meta"><div class="nm"></div><div class="pth"></div></div>';
        d.querySelector(".nm").textContent = name;
        d.querySelector(".pth").textContent = path;
        $("#recvList").prepend(d);
        log("Fichier reçu : " + name);
        // Repli : grosse image (> 5 Mo) reçue via le flux fichier classique → rendu
        // inline dans le chat en plus de l'entrée "fichier reçu" ci-dessus.
        const mime = guessImageMime(name);
        if (mime) {
            invoke("read_image_bytes", { path })
                .then((buf) => {
                const url = URL.createObjectURL(new Blob([versOctets(buf)], { type: mime }));
                addImgBubble($("#chatLog"), url, "them");
            })
                // Un `.catch(() => {})` nu rendait l'échec TOTALEMENT invisible : le fichier
                // arrivait, aucune image n'apparaissait, et rien n'expliquait pourquoi. Le fichier
                // est bien reçu (l'entrée ci-dessus le prouve) — seul l'aperçu manque, donc on
                // informe sans alarmer, mais on ne se tait pas.
                .catch((e) => log("Aperçu de l'image impossible (" + e + ") — le fichier est bien reçu : " + name));
        }
    });
    listen("ghost-recv-cancel", (e) => {
        $("#recvBox").classList.add("hidden");
        log("Réception annulée : " + ((e.payload && e.payload.name) || ""));
    });
    // Multi-flux (0.20.0) : intégrité SHA-256 invalide → fichier rejeté.
    listen("ghost-recv-corrupt", (e) => {
        $("#recvBox").classList.add("hidden");
        log("⚠️ Fichier corrompu (intégrité invalide) — rejeté : " + ((e.payload && e.payload.name) || ""));
    });
    // SEC-2 : espace disque insuffisant → fichier refusé automatiquement.
    // Refus AUTOMATIQUE, avant même d'afficher l'offre : sans notice visible, l'utilisateur ne
    // voyait jamais la proposition ni la raison (le Journal est caché dans les Réglages).
    listen("ghost-recv-nospace", (e) => {
        $("#recvBox").classList.add("hidden");
        const p = e.payload || {};
        const nom = p.name || "fichier";
        log("⚠️ Espace disque insuffisant — fichier refusé : " + nom);
        const besoin = p.size ? " (" + fmt(p.size) + ")" : "";
        const libre = p.free != null ? " : il ne reste que " + fmt(p.free) + " libres" : "";
        const ou = p.dir ? " dans « " + p.dir + " »" : "";
        notifier("Fichier « " + nom + " »" + besoin + " refusé automatiquement" + libre + ou +
            ". Libère de la place ou choisis un autre dossier de réception (Réglages), puis demande-lui de renvoyer.");
    });
    // Acceptation d'un fichier entrant (avant réception)
    // File d'attente des offres : une deuxième offre ne remplace plus la première (dont l'id
    // était perdu — l'expéditeur attendait alors 120 s une réponse qui ne venait jamais).
    listen("ghost-recv-offer", (e) => {
        const p = e.payload;
        if (!p)
            return;
        S.fileOffers.push({ id: p.id, name: p.name || "fichier", size: p.size || 0, dir: p.dir });
        paintFileOffer();
    });
    $("#btnNoticeOk").onclick = () => $("#noticeBanner").classList.add("hidden");
    $("#btnFileAccept").onclick = () => answerFileOffer(true);
    $("#btnFileReject").onclick = () => {
        answerFileOffer(false);
        log("Fichier refusé.");
    };
    listen("ghost-recv-rejected", (e) => {
        $("#recvBox").classList.add("hidden");
        // Refus explicite OU expiration côté Rust (120 s) : retirer l'offre de la file.
        const id = e.payload && e.payload.id;
        if (id != null) {
            S.fileOffers = S.fileOffers.filter((o) => o.id !== id);
            paintFileOffer();
        }
        log("Fichier refusé : " + ((e.payload && e.payload.name) || ""));
    });
    // Fichier ACCEPTÉ mais impossible à créer (1-à-1 et groupe) : un `return` muet côté Rust
    // laissait l'utilisateur — qui venait de cliquer « Accepter » — sans aucune nouvelle.
    listen("ghost-recv-failed", (e) => {
        const p = e.payload || {};
        $("#recvBox").classList.add("hidden");
        log("⚠️ « " + (p.name || "fichier") + " » accepté mais impossible à enregistrer (" + (p.error || "?") +
            ") — vérifie le dossier de réception dans Réglages.");
    });
    // Chat
    $("#btnChat").onclick = sendChat;
    $("#chatInput").onkeydown = (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            sendChat();
        }
    };
    listen("ghost-chat", (e) => {
        noteIncoming1to1();
        addMsg(e.payload.text, "them", e.payload.name);
    });
    // Images/GIF inline : bouton + coller (le glisser-déposer reste sur le flux fichier).
    $("#btnChatImg").onclick = pickAndSendImage;
    $("#chatInput").addEventListener("paste", (e) => {
        const it = e.clipboardData?.items;
        if (!it)
            return;
        for (const x of it) {
            if (x.type.startsWith("image/")) {
                const f = x.getAsFile();
                if (f)
                    void sendImage1to1(f);
            }
        }
    });
    listen("ghost-chat-img", (e) => {
        const p = e.payload;
        noteIncoming1to1();
        const peer = S.currentPeer || "";
        addImgBubble($("#chatLog"), `data:${p.mime};base64,${p.dataB64}`, "them", peer ? memberName(peer, p.author) : clampLabel(p.author), peer || undefined, !!(peer && isDeclaredLabel(peer, p.author)));
    });
    // Une image entrante a été refusée par une limite de ghost link (trop d'images en même temps, trop
    // lente, trop grande…). L'expéditeur n'en est pas prévenu (rien ne part sur le fil) : sans ceci,
    // l'image n'arrivait jamais, sans une ligne nulle part (leçon n° 7). Rust espace les signalements.
    listen("ghost-img-refused", (e) => {
        const msg = "🖼️ Une image de " + memberName(e.payload.from) + " n'a pas été affichée (" + e.payload.reason + "). Demande-lui de la renvoyer.";
        log(msg);
        notifier(msg);
    });
    // Glisser-déposer natif
    listen("tauri://drag-enter", () => $("#drop").classList.add("over"));
    listen("tauri://drag-over", () => $("#drop").classList.add("over"));
    listen("tauri://drag-leave", () => $("#drop").classList.remove("over"));
    listen("tauri://drag-drop", (e) => {
        $("#drop").classList.remove("over");
        const paths = e.payload && e.payload.paths;
        if (!paths || !paths.length)
            return;
        if (paths.length > 1) {
            log("Un seul fichier à la fois — « " + baseName(paths[0]) + " » sélectionné, " + (paths.length - 1) + " ignoré(s).");
        }
        const p = paths[0];
        // Une image ou un GIF déposé s'affiche INLINE, exactement comme un Ctrl+V : il ne part
        // pas en fichier et n'atterrit pas dans les Téléchargements du destinataire. Tout autre
        // type de fichier garde le transfert classique.
        const mime = guessImageMime(p);
        // Le glisser-déposer est GLOBAL à la fenêtre, mais #drop et #filePath vivent dans la
        // section [data-view="session"] (le 1-à-1). Sans ce routage, déposer un fichier alors
        // qu'un groupe est ouvert — ou qu'aucune conversation n'est active — remplissait une
        // zone MASQUÉE : l'événement partait bien, rien n'apparaissait, et l'utilisateur
        // concluait que le glisser-déposer était cassé.
        if (vueAffichee("group")) {
            void deposerGroupe(p, mime);
            return;
        }
        if (vueAffichee("session")) {
            void deposer1a1(p, mime);
            return;
        }
        // Ne jamais absorber un dépôt en silence : dire pourquoi il n'a rien fait.
        log("📄 « " + baseName(p) + " » : ouvre d'abord une conversation ou un groupe pour l'envoyer.");
    });
}
