// Transfert de fichiers 1-à-1 (envoi/réception + accord) + chat texte + glisser-déposer.
import { invoke, listen } from "./tauri.js";
import { $, log, fmt, etaStr, baseName, addImgBubble, playPing, trimTextBubbles, guessImageMime, mimeImageAccepte, versOctets, notifier, horodater, } from "./dom.js";
import { clampLabel } from "./libelle.js";
import { mimeDepuisOctets } from "./mime-octets.js";
import { avisMeta } from "./avis-meta.js";
import { texteClicRefuse, texteOffrePerdue, texteReceptionArretee } from "./consentement-logique.js";
import { INVITE_CHOIX } from "./choix-fichier-logique.js";
import { afficherFichier, choisirFichier } from "./fichier-choisi.js";
import { S, myName, memberName, isDeclaredLabel, loadGroups } from "./state.js";
import { paintConvoUnread } from "./session.js";
import { annoterBulle, deposerMasque, rafraichirMasques } from "./masque.js";
import { TEXTES, dire, doitMarquerNonMasque, compteCommeMasque, texteErreurMasque, texteManquants, ecartHorodatage, } from "./masque-logique.js";
import { coffreVerrouille } from "./securite.js";
import { noteNonEnvoye, notePertes } from "./diffusion-logique.js";
/** Une seule barre sert à toutes les réceptions : celle qui finit ne retire pas la barre, ni « Annuler », d'une autre. */
export function retirerBarreReception(nom) {
    if ($("#recvName").textContent === nom)
        $("#recvBox").classList.add("hidden");
}
/** Ce que l'utilisateur doit savoir d'un fichier arrivé entier. Couche 9 : sans la marque « venu d'Internet » (disque
 *  FAT/exFAT ou partage réseau), Windows ne préviendra pas à l'ouverture. Ou bien il n'a pas pu prendre son nom. */
export function avertirDuFichierRecu(nom, p) {
    if (p.motw === false) {
        log("⚠️ Marque « venu d'Internet » absente sur « " + nom + " » (disque sans flux alternatifs).");
        notifier("⚠️ « " + nom + " » est rangé sur un disque qui ne garde pas la marque « venu d'Internet » " +
            "(clé FAT/exFAT, partage réseau) : Windows ne t'avertira pas à l'ouverture. Ne l'ouvre que si tu " +
            "as confiance en l'expéditeur, ou choisis un dossier de réception sur un disque NTFS.");
    }
    if (p.provisoire) {
        const texte = "⚠️ « " + nom + " » est arrivé entier, mais n'a pas pu prendre son nom : il s'appelle encore « " + baseName(p.path || "") +
            " ». Un autre programme (un antivirus ?) le tient sans doute ouvert : renomme-le quand il l'aura lâché.";
        log(texte);
        notifier(texte);
    }
}
// Images/GIF inline (Task 3.4) : au-delà, pas de chemin fichier disponible pour
// un `File` issu du picker/presse-papiers — repli documenté (log), pas d'échec silencieux.
const MAX_INLINE_IMG = 5 * 1024 * 1024;
/** Couche 9 : une image COLLÉE ou CHOISIE passe par reencodage.rs avant d'être affichée ou
 *  envoyée. Chromium ne décode que des octets produits par nos encodeurs (CVE-2023-4863 : un seul
 *  fichier WebP forgé suffisait). Rend les octets ré-encodés et leur VRAI type. */
export async function imagePropre(f) {
    const octets = versOctets(await invoke("reencoder_image", new Uint8Array(await f.arrayBuffer())));
    const mime = mimeDepuisOctets(octets);
    if (!mime)
        throw new Error("ré-encodage : type de sortie inattendu");
    return { octets, mime };
}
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
    const t = "🖼️ « " + nom + " » ne peut pas s'afficher dans la conversation (" + raison + ") — " +
        (groupe ? "prête pour le groupe, clique « 📎 Envoyer »." : "prête à partir en fichier, clique « 📤 Envoyer le fichier ».");
    log(t);
    notifier(t);
}
/** Dépôt dans une conversation 1-à-1 : image/GIF → inline, tout le reste → fichier. */
async function deposer1a1(p, mime) {
    const pair = S.currentPeer;
    if (mime) {
        const r = await lireImageDeposee(p);
        if (r.ok) {
            // Octets ré-encodés par Rust : leur type peut différer de l'extension (WebP → PNG…).
            const m = mimeDepuisOctets(r.bytes) || mime;
            try {
                await invoke("send_img", { author: myName(), name: baseName(p), mime: m, data: Array.from(r.bytes) });
                addImgBubble($("#chatLog"), URL.createObjectURL(new Blob([r.bytes], { type: m })), "me");
                marquerImage(pair);
            }
            catch (e) {
                log("Image : " + e);
                notifier("🖼️ Image non envoyée : " + e);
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
        const envoyer = $("#btnSend");
        // Désactivé pendant un envoi : un clic n'y ferait rien, sans un mot.
        if (envoyer.disabled)
            notifier("Un envoi est déjà en cours. « " + baseName(p) + " » est prête : clique « Envoyer le fichier » quand il sera fini. Un seul fichier peut attendre : le dernier choisi remplace les autres.");
        else
            envoyer.click();
        return;
    }
    // Fichier ordinaire : on PRÉPARE l'envoi, on ne le déclenche pas. Déposer un fichier
    // n'est pas un ordre d'envoi — c'est le clic sur « Envoyer » qui l'est. Seules les images
    // partent d'elles-mêmes, parce qu'elles s'affichent dans la conversation au lieu
    // d'atterrir chez le destinataire.
    setFile(p);
}
/** Envoie une image, déjà ré-encodée, au groupe. Sa bulle s'affiche sans attendre, comme celle d'un texte, et dit ensuite ce
 *  qu'elle est devenue. */
export async function envoyerImageGroupe(g, nom, octets, mime) {
    // Un AUTRE groupe a pu s'ouvrir pendant le ré-encodage : ne pas écrire ma bulle dans son journal.
    // Le blob reste VIVANT tant que la bulle est à l'écran (la visionneuse plein écran recharge cette même
    // URL au clic) ; addImgBubble l'enregistre et il est révoqué au vidage du log (clearImgBlobs dans
    // renderGroupMsgs).
    const bulle = S.openGroupId === g.id ? addImgBubble($("#groupChatLog"), URL.createObjectURL(new Blob([octets], { type: mime })), "me") : null;
    try {
        const pertes = await invoke("send_gimg", { members: g.members, gid: g.id, author: myName(), name: nom, mime, data: Array.from(octets) });
        const note = notePertes(pertes, memberName);
        if (!note)
            return;
        if (bulle)
            annoterBulle(bulle, note);
        if (bulle?.checkVisibility())
            return;
        const t = "🖼️ Image du groupe « " + g.name + " » : " + note; // sa bulle n'est pas, ou plus, à l'écran
        log(t);
        notifier(t);
    }
    catch (e) {
        if (bulle)
            annoterBulle(bulle, noteNonEnvoye(String(e)));
        log("Image de groupe : " + e);
        notifier("🖼️ Image non envoyée : " + e);
    }
}
/** Dépôt dans un groupe. Même règle, mais `send_gimg` / `send_gfile` — et pas d'import de
 *  groups.ts : tout ce qu'il faut (le groupe ouvert, ses membres) vit déjà dans state.ts. */
async function deposerGroupe(p, mime) {
    const g = loadGroups().find((x) => x.id === S.openGroupId);
    if (!g) {
        const t = "Ouvre un groupe avant d'y déposer un fichier.";
        log(t);
        notifier(t);
        return;
    }
    if (mime) {
        const r = await lireImageDeposee(p);
        if (r.ok) {
            await envoyerImageGroupe(g, baseName(p), r.bytes, mimeDepuisOctets(r.bytes) || mime); // ré-encodé : voir deposer1a1
            return;
        }
        if (!r.tropGrande) {
            imageIllisible(baseName(p), r.raison, true);
            afficherFichier("#groupFilePath", p);
            return;
        }
        // Image trop lourde et envoi confirmé : la confirmation EST l'ordre d'envoi.
        if (!accepteRepliFichier(baseName(p), true))
            return;
        afficherFichier("#groupFilePath", p);
        invoke("send_gfile", { members: g.members, path: p })
            .then((n) => {
            // « proposé », pas « envoyé » : chaque membre doit encore l'accepter (résultat par
            // membre via ghost-gsend-result).
            log("📎 « " + baseName(p) + " » proposé à " + n + " membre(s) relié(s).");
            afficherFichier("#groupFilePath", "");
        })
            .catch((e) => {
            log("Fichier groupe : " + e);
            notifier("📎 Envoi de « " + baseName(p) + " » au groupe impossible : " + e);
        });
        return;
    }
    // Fichier ordinaire : on PRÉPARE l'envoi, on ne le déclenche pas (cf. deposer1a1).
    afficherFichier("#groupFilePath", p);
    log("📎 « " + baseName(p) + " » prêt pour le groupe — clique « 📎 Envoyer ».");
}
/** Id de l'offre que la bannière montre, posé au moment où elle est peinte : le clic ne répond
 *  qu'à elle (voir consentement-logique.ts). */
let offreAffichee;
/** Bannière d'offre de fichier : montre la PREMIÈRE offre en attente, sa destination, et
 *  combien d'autres attendent derrière. Cachée quand la file est vide. */
function paintFileOffer() {
    const o = S.fileOffers.tete();
    offreAffichee = o?.id;
    if (!o) {
        $("#fileOfferBanner").classList.add("hidden");
        return;
    }
    const reste = S.fileOffers.taille - 1;
    $("#fileOfferText").textContent =
        "📥 « " + o.name + " » (" + fmt(o.size) + ")" + (o.dir ? " → " + o.dir : "") + " — accepter ce fichier ?" +
            (reste ? " (+" + reste + " en attente)" : "");
    $("#fileOfferBanner").classList.remove("hidden");
}
/** Répond à l'offre affichée ; rend faux (et le dit) si le clic ne répond à rien — offre expirée
 *  et remplacée sous le curseur, ou apparue à l'instant. */
function answerFileOffer(accept) {
    const p = S.fileOffers.prendre(offreAffichee, Date.now());
    if (!p.ok) {
        notifier(texteClicRefuse(p.raison));
        paintFileOffer();
        return false;
    }
    invoke("respond_file", { id: p.item.id, accept }).catch((e) => {
        const t = "⚠️ Réponse à l'offre de fichier non transmise : " + e;
        log(t);
        notifier(t);
    });
    paintFileOffer();
    return true;
}
/** Vrai si la section `[data-view="<nom>"]` est actuellement AFFICHÉE.
 *  Même idiome que noteIncoming1to1 et watchingGroup : `view-hidden` = masquée. */
function vueAffichee(nom) {
    const v = document.querySelector(`[data-view="${nom}"]`);
    return !!v && !v.classList.contains("view-hidden");
}
function setFile(path) {
    afficherFichier("#filePath", path);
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
/** Couche 5 : une image n'est jamais sous masque. Le dire sur sa bulle (la dernière du journal) dès
 *  que cet ami a un masque où Rust protège le texte, ou que le coffre est fermé. */
function marquerImage(pair) {
    const st = pair ? S.masques[pair]?.statut : undefined;
    if (!(st !== undefined && compteCommeMasque(st)) && !coffreVerrouille())
        return;
    const b = $("#chatLog").lastElementChild;
    if (b instanceof HTMLElement)
        annoterBulle(b, TEXTES["bulle-image"], true);
}
/** Note « non protégé par le masque » d'une bulle (couche 5). */
function noteNonMasque() {
    return TEXTES[coffreVerrouille() ? "bulle-coffre-ferme" : "bulle-non-masque"];
}
// Chat (texte chiffré par le canal iroh). `protection` (couche 5) : "masque" = parti ou reçu sous le
// masque jetable ; "non" = à marquer « non protégé par le masque ».
function addMsg(text, who, author, protection) {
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
    horodater(m);
    if (protection === "masque")
        annoterBulle(m, TEXTES["bulle-masque"]);
    else if (protection === "non")
        annoterBulle(m, noteNonMasque(), true);
    c.appendChild(m);
    // Le chat 1-à-1 n'avait AUCUN plafond (contrairement au groupe, dont le tampon est
    // borné à 200) : le DOM grandissait indéfiniment. Élaguer AVANT le scroll.
    trimTextBubbles(c);
    c.scrollTop = c.scrollHeight;
    return m;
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
    const champ = $("#chatInput");
    const text = champ.value.trim();
    if (!text)
        return;
    // Couche 6 : sous couverture, le message part au prochain créneau (une demi-seconde au plus, davantage
    // s'il est long) et `send_chat` ne répond qu'une fois parti. La bulle s'affiche donc tout de suite ;
    // si l'envoi échoue, elle le dit et le texte revient dans le champ (leçon n° 7 : jamais en silence).
    // Couche 5 : la marque du masque n'est posée qu'à la réponse, une fois la trame remise au réseau.
    const pair = S.currentPeer;
    champ.value = "";
    const bulle = addMsg(text, "me");
    try {
        const r = await invoke("send_chat", { text, name: myName() });
        if (r.protection === "masque") {
            annoterBulle(bulle, TEXTES["bulle-masque"]);
            if (r.numero !== null)
                bulle.dataset.numMasque = String(r.numero);
            void rafraichirMasques();
        }
        else {
            const aMasque = S.aDesMasques ||
                S.masques[pair ?? ""]?.statut === "emission-seule" ||
                S.masques[pair ?? ""]?.statut === "reception-seule";
            if (doitMarquerNonMasque("tunnel", aMasque, coffreVerrouille()))
                annoterBulle(bulle, noteNonMasque(), true);
        }
    }
    catch (e) {
        bulle.classList.add("echec");
        const note = document.createElement("div");
        note.style.cssText = "font-size:11px;font-weight:700;margin-top:2px";
        note.textContent = "⚠️ non envoyé";
        bulle.appendChild(note);
        if (!champ.value)
            champ.value = text;
        // Aucune de ces notices ne propose de se passer du masque.
        const err = String(e);
        const t = err.startsWith("MASQUE_") ? texteErreurMasque(err, memberName(pair ?? "")) : dire("envoi-autre", { e: err });
        log(t);
        notifier(t);
    }
}
// Images/GIF inline 1-à-1, pour un File issu du picker ou du presse-papiers (pas de
// chemin fichier disponible). Une image GLISSÉE passe par deposer1a1 : inline aussi, ou
// en fichier (send_file) si elle est plus lourde, alors rendue inline côté récepteur.
async function sendImage1to1(f) {
    // BMP, SVG, AVIF, HEIC… (sélecteur « Tous les fichiers », ou copie depuis l'Explorateur) :
    // le destinataire les jette. Le dire ici plutôt qu'afficher une bulle que l'autre ne verra
    // jamais. Rust refuse de toute façon (send_img) — ceci évite juste le détour.
    if (!mimeImageAccepte(f.type)) {
        const t = "Image « " + (f.type || "type inconnu") + " » non prise en charge — PNG, JPEG, GIF ou WebP uniquement.";
        log(t);
        notifier(t);
        return;
    }
    if (f.size > MAX_INLINE_IMG) {
        const t = "Image > 5 Mo — glisse-la sur la fenêtre pour l'envoyer en fichier.";
        log(t);
        notifier(t);
        return;
    }
    const pair = S.currentPeer;
    try {
        const p = await imagePropre(f);
        await invoke("send_img", { author: myName(), name: f.name, mime: p.mime, data: Array.from(p.octets) });
        addImgBubble($("#chatLog"), URL.createObjectURL(new Blob([p.octets], { type: p.mime })), "me");
        marquerImage(pair);
    }
    catch (e) {
        log("Image : " + e);
        notifier("🖼️ Image non envoyée : " + e);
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
            log(INVITE_CHOIX);
            notifier(INVITE_CHOIX);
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
    // Sélecteur natif : seul un fichier choisi ou glissé peut partir (plus de chemin tapé ou collé).
    $("#btnChooseFile").onclick = async () => {
        const p = await choisirFichier();
        if (p)
            setFile(p);
    };
    $("#btnCancelSend").onclick = () => {
        invoke("cancel_send").catch((e) => log("Annulation : " + e));
        log("Annulation de l'envoi…");
    };
    // Phase 1 (envoyeur) : l'offre est partie ; la barre reste à 0 % tant que le pair n'a pas accepté (BUG-9).
    listen("ghost-send-await", () => {
        $("#sendPct").textContent = "⏳ en attente de l'acceptation du destinataire…";
    });
    // Phase 2 : l'empreinte se calcule pendant l'envoi. Rust ne l'annonce que si elle finit APRÈS les octets (disque lent, réseau
    // rapide) : sinon la barre resterait pleine sans rien dire.
    listen("ghost-send-hashing", (e) => {
        const { done, size } = e.payload;
        const p = size ? Math.min(99, Math.floor((done / size) * 100)) : 0;
        $("#sendPct").textContent = "🔎 tout est parti, empreinte du fichier : " + p + " %";
    });
    // Phase 3 : tout est arrivé, le pair relit le fichier pour vérifier l'empreinte (des minutes sur 200 Go).
    // « Annuler » n'arrêterait plus rien.
    listen("ghost-send-verifying", () => {
        $("#btnCancelSend").classList.add("hidden");
        $("#sendBar").style.width = "100%";
        $("#sendPct").textContent = "🔎 vérification d'intégrité chez le destinataire…";
    });
    listen("ghost-recv-verifying", (e) => {
        const { done, size } = e.payload;
        const p = size ? Math.min(99, Math.floor((done / size) * 100)) : 0;
        $("#recvBar").style.width = "100%";
        $("#recvPct").textContent = "🔎 vérification " + p + " %";
    });
    // Nettoyage des métadonnées avant envoi (meta.rs) : rendre le résultat VISIBLE — succès rassurant,
    // et surtout jamais d'échec silencieux (confidentialité). Un avertissement va dans la bannière,
    // avant que les octets ne partent (après l'acceptation du pair). Texte : ui/src/avis-meta.ts.
    listen("ghost-meta", (e) => {
        const a = avisMeta(e.payload);
        log(a.journal);
        if (a.bandeau)
            notifier(a.bandeau);
    });
    listen("ghost-send-progress", (e) => {
        const { sent, size } = e.payload;
        const now = performance.now();
        const p = size ? Math.round((sent / size) * 100) : 0;
        $("#sendBar").style.width = p + "%";
        if (sent === size) {
            // Confiés au réseau, pas encore tous arrivés : des dizaines de secondes sur une petite connexion.
            $("#sendPct").textContent = "📡 derniers octets en route…";
            return;
        }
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
        if (received === size) {
            // Tout est là, sauf l'empreinte que l'expéditeur calcule encore : sans elle, rien n'est vérifié ni gardé.
            $("#recvPct").textContent = "🔎 l'expéditeur finit de calculer l'empreinte…";
            return;
        }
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
        const { name, path } = e.payload;
        retirerBarreReception(name);
        const empty = $("#recvList").querySelector(".hint");
        if (empty)
            empty.remove();
        const d = document.createElement("div");
        d.className = "xfer";
        // Construit nœud par nœud : ni attribut style (bloqué par la CSP), ni chaîne HTML.
        const ico = document.createElement("span");
        ico.className = "xfer-ico";
        ico.textContent = "✅";
        const meta = document.createElement("div");
        meta.className = "meta";
        const nm = document.createElement("div");
        nm.className = "nm";
        nm.textContent = name;
        const pth = document.createElement("div");
        pth.className = "pth";
        pth.textContent = path;
        meta.append(nm, pth);
        d.append(ico, meta);
        $("#recvList").prepend(d);
        log("Fichier reçu : " + name);
        avertirDuFichierRecu(name, e.payload);
        // Repli : grosse image (> 5 Mo) reçue via le flux fichier classique → rendu
        // inline dans le chat en plus de l'entrée "fichier reçu" ci-dessus.
        const mime = guessImageMime(name);
        if (mime) {
            invoke("read_image_bytes", { path })
                .then((buf) => {
                const octets = versOctets(buf); // ré-encodé par Rust : type lu dans les octets
                const url = URL.createObjectURL(new Blob([octets], { type: mimeDepuisOctets(octets) || mime }));
                addImgBubble($("#chatLog"), url, "them");
                marquerImage(S.currentPeer);
            })
                // Un `.catch(() => {})` nu rendait l'échec TOTALEMENT invisible : le fichier
                // arrivait, aucune image n'apparaissait, et rien n'expliquait pourquoi. Le fichier
                // est bien reçu (l'entrée ci-dessus le prouve) — seul l'aperçu manque, donc on
                // informe sans alarmer, mais on ne se tait pas.
                .catch((e) => log("Aperçu de l'image impossible (" + e + ") — le fichier est bien reçu : " + name));
        }
    });
    listen("ghost-recv-cancel", (e) => {
        const { name: nom, raison } = e.payload;
        retirerBarreReception(nom);
        if (raison === "annulee") {
            log("Réception annulée : " + nom);
            return;
        }
        // Personne n'a rien annulé ici : sans notice, la réception disparaissait sans raison.
        const t = texteReceptionArretee(nom, raison);
        log(t);
        notifier(t);
    });
    // Multi-flux (0.20.0) : intégrité SHA-256 invalide → fichier rejeté.
    listen("ghost-recv-corrupt", (e) => {
        retirerBarreReception(e.payload.name);
        const t = texteReceptionArretee(e.payload.name, "corrompu");
        log(t);
        notifier(t);
    });
    // SEC-2 : espace disque insuffisant → fichier refusé automatiquement.
    // Refus AUTOMATIQUE, avant même d'afficher l'offre : sans notice visible, l'utilisateur ne
    // voyait jamais la proposition ni la raison (le Journal est caché dans les Réglages).
    listen("ghost-recv-nospace", (e) => {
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
        S.fileOffers.ajouter({ id: p.id, name: p.name || "fichier", size: p.size || 0, dir: p.dir }, Date.now());
        paintFileOffer();
    });
    $("#btnNoticeOk").onclick = () => $("#noticeBanner").classList.add("hidden");
    $("#btnFileAccept").onclick = () => answerFileOffer(true);
    $("#btnFileReject").onclick = () => {
        if (answerFileOffer(false))
            log("Fichier refusé.");
    };
    listen("ghost-recv-rejected", (e) => {
        // Refus, délai écoulé (120 s), envoi annulé ou liaison coupée : retirer l'offre de la file.
        const p = e.payload;
        S.fileOffers.retirer(p.id, Date.now());
        paintFileOffer();
        if (p.refusee) {
            log("Fichier refusé : " + p.name);
            return;
        }
        log("⌛ « " + p.name + " » n'attend plus de réponse.");
        const t = texteOffrePerdue(memberName(p.from));
        log(t);
        notifier(t);
    });
    // Fichier ACCEPTÉ mais impossible à créer (1-à-1 et groupe) : un `return` muet côté Rust
    // laissait l'utilisateur — qui venait de cliquer « Accepter » — sans aucune nouvelle.
    listen("ghost-recv-failed", (e) => {
        const p = e.payload || {};
        const t = "⚠️ « " + (p.name || "fichier") + " » accepté mais impossible à enregistrer (" + (p.error || "?") +
            ") — vérifie le dossier de réception dans Réglages.";
        log(t);
        notifier(t);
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
        const p = e.payload;
        const pair = S.currentPeer ?? "";
        const aMasque = S.aDesMasques || S.masques[pair]?.statut === "emission-seule" || S.masques[pair]?.statut === "reception-seule";
        noteIncoming1to1();
        addMsg(p.text, "them", p.name, doitMarquerNonMasque(p.masque, aMasque, coffreVerrouille()) ? "non" : undefined);
    });
    // Couche 5 : texte reçu sous le masque jetable. Une session déjà remplacée ne l'affiche jamais sous
    // le nom d'un autre ; le nom vient du carnet, jamais du message.
    listen("ghost-chat-masque", (e) => {
        const p = e.payload;
        if (p.peer !== S.currentPeer) {
            const t = dire("autre-session", {}, memberName(p.peer));
            log(t);
            notifier(t);
            return;
        }
        noteIncoming1to1();
        const m = addMsg(p.text, "them", undefined, "masque");
        if (p.manquants > 0)
            annoterBulle(m, texteManquants(p.manquants));
        const ecart = ecartHorodatage(p.envoyeLe, Date.now());
        if (ecart !== null)
            annoterBulle(m, ecart);
        if (!p.marqueEcrite)
            annoterBulle(m, TEXTES["bulle-marque"]);
    });
    // Images/GIF inline : bouton + coller (le glisser-déposer est plus bas).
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
        marquerImage(S.currentPeer);
    });
    // Une image entrante a été refusée par une limite de ghost link (trop d'images en même temps, trop
    // lente, trop grande…). L'expéditeur n'en est pas prévenu (rien ne part sur le fil) : sans ceci,
    // l'image n'arrivait jamais, sans une ligne nulle part (leçon n° 7). Rust espace les signalements.
    listen("ghost-img-refused", (e) => {
        const msg = "🖼️ Une image de " + memberName(e.payload.from) + " n'a pas été affichée (" + e.payload.reason + "). Demande-lui de la renvoyer.";
        log(msg);
        notifier(msg);
    });
    // Même chose pour un fichier refusé d'office : l'expéditeur lit « refusé » sans que personne ici
    // n'ait rien refusé.
    listen("ghost-offer-refused", (e) => {
        const msg = "📄 Un fichier proposé par " + memberName(e.payload.from) + " a été refusé d'office (" + e.payload.reason + "). Réponds à ceux qui sont affichés ou attends deux minutes, puis demande-lui de le renvoyer.";
        log(msg);
        notifier(msg);
    });
    // Glisser-déposer natif
    // Couche 5 : modale du masque ouverte, le dépôt lui revient (et n'est jamais envoyé).
    const modaleMasque = () => !$("#masqueWrap").classList.contains("hidden");
    const survol = () => (modaleMasque() ? $("#masqueDepot") : $("#drop")).classList.add("over");
    const finSurvol = () => {
        $("#drop").classList.remove("over");
        $("#masqueDepot").classList.remove("over");
    };
    listen("tauri://drag-enter", survol);
    listen("tauri://drag-over", survol);
    listen("tauri://drag-leave", finSurvol);
    listen("tauri://drag-drop", (e) => {
        finSurvol();
        const paths = e.payload && e.payload.paths;
        if (!paths || !paths.length)
            return;
        if (paths.length > 1) {
            const t = "Un seul fichier à la fois — « " + baseName(paths[0]) + " » sélectionné, " + (paths.length - 1) + " ignoré(s).";
            log(t);
            notifier(t);
        }
        const p = paths[0];
        // Avant tout routage : une image déposée sur la modale partirait sinon dans la conversation qui est
        // derrière, et un fichier de masque ne doit jamais partir.
        if (modaleMasque() || /\.glmasque$/i.test(p)) {
            deposerMasque(p);
            return;
        }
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
        const t = "📄 « " + baseName(p) + " » : ouvre d'abord une conversation ou un groupe pour l'envoyer.";
        log(t);
        notifier(t);
    });
}
