// Connexion / session 1-à-1 + demande de connexion entrante + onglets.

import { invoke, listen } from "./tauri.js";
import type { Events } from "./tauri.js";
import { $, el, log, shortId, clearImgBlobs, playPing, notifier } from "./dom.js";
import { S, loadFriends, memberName, ensureFpLabel } from "./state.js";
import { setCallUI, hideCallOffer } from "./call.js";
import { suffixeMode } from "./coffre-logique.js";
import { FileConsentement, texteClicRefuse } from "./consentement-logique.js";
import { AIDE_DEPOT } from "./choix-fichier-logique.js";
import { afficherFichier } from "./fichier-choisi.js";

/** Peint (ou retire) la pastille de non-lu sur l'item de conversation du rail, EN PLACE :
 *  l'item est reconstruit par setConnected, on ne va pas le refaire à chaque message. */
export function paintConvoUnread(): void {
  const grow = document.querySelector("#railConvo .item .grow");
  if (!grow) return;
  grow.querySelector(".badge.unread")?.remove();
  const item = grow.closest(".item");
  if (!S.unread1to1) {
    item?.classList.remove("has-unread");
    return;
  }
  item?.classList.add("has-unread");
  const bg = document.createElement("span");
  bg.className = "badge unread";
  bg.textContent = S.unread1to1 > 99 ? "99+" : String(S.unread1to1);
  grow.appendChild(bg);
}

export function showTab(name: string): void {
  // Portée EXPLICITE : entrer dans la vue « session » efface le compteur 1-à-1, et RIEN
  // d'autre. Les compteurs de groupe ne sont effacés que par openGroup — les vider à
  // l'entrée d'onglet effacerait les pastilles de groupes jamais ouverts, ce qui annulerait
  // la fonctionnalité.
  if (name === "session" && S.unread1to1) {
    S.unread1to1 = 0;
    paintConvoUnread();
  }
  document
    .querySelectorAll<HTMLElement>("[data-view]")
    .forEach((el) => el.classList.toggle("view-hidden", el.getAttribute("data-view") !== name));
  const grp = name === "group";
  const members = document.getElementById("membersCol");
  if (members) members.classList.toggle("view-hidden", !grp);
  const layout = document.getElementById("layout");
  if (layout) layout.classList.toggle("no-members", !grp);
}

/** État affiché DANS l'écran de connexion. Le Journal vit dans les Réglages, fermés par
 *  défaut : un échec de connexion qui n'allait que là passait pour « rien ne se passe »
 *  (vécu sur la v0.38.0 — un pair réglé sur « amis uniquement » refusait en silence). */
function setConnStatus(etat: "idle" | "wait" | "err" | "ok", texte: string): void {
  $("#connStatus").className = "conn s-" + etat;
  ($("#connStatus").querySelector(".conn-text") as HTMLElement).textContent = texte;
}

export async function connectTo(addr: string): Promise<void> {
  addr = (addr || "").trim();
  if (!addr) {
    setConnStatus("err", "Colle d'abord le code du pair.");
    return;
  }
  $<HTMLButtonElement>("#btnConnect").disabled = true;
  setConnStatus("wait", "Connexion… en attente de l'acceptation du pair (45 s max).");
  log("Connexion… (en attente de l'acceptation du pair)");
  try {
    await invoke("connect", { addr });
  } catch (e) {
    setConnStatus("err", "Connexion impossible : " + e);
    log("Erreur connexion : " + e);
    $<HTMLButtonElement>("#btnConnect").disabled = false;
  }
}

// Couche 1 : échange de clés de chaque session 1-à-1 (net.rs, `ghost-tls`), pour le libellé.
const tlsSession = new Map<string, Events["ghost-tls"]>();
function libelleTls(peer: string): string {
  const t = tlsSession.get(peer);
  if (!t) return "";
  return t.pq ? " · 🔐 post-quantique" : " · ⚠️ TLS classique (tunnel post-quantique)";
}
function setConnected(peer: string): void {
  S.currentPeer = peer;
  setConnStatus("ok", "Connecté à " + memberName(peer));
  $("#peerLabel").textContent = "Connecté à " + memberName(peer) + libelleTls(peer);
  $("#connectForm").classList.add("hidden");
  $("#sessionBox").classList.remove("hidden");
  $<HTMLButtonElement>("#btnConnect").disabled = false;
  $("#chatCard").classList.remove("hidden");
  showTab("session");
  const convo = document.getElementById("railConvo");
  if (convo) {
    const fr = loadFriends().find((x) => x.code === peer); // encore utilisé pour le tag TEMP
    const label = memberName(peer);
    convo.replaceChildren();
    const it = document.createElement("div");
    it.className = "item active";
    it.append(el("span", "dot on"), el("span", "grow", label));
    if (!fr) {
      const tag = document.createElement("span");
      tag.className = "tag tmp";
      tag.textContent = "TEMP";
      it.appendChild(tag);
    }
    it.onclick = () => showTab("session");
    convo.appendChild(it);
    paintConvoUnread(); // un compteur peut déjà courir (message reçu avant l'affichage)
  }
}
function setDisconnected(): void {
  S.currentPeer = null;
  showTab("connect");
  const convo = document.getElementById("railConvo");
  if (convo) convo.replaceChildren(el("div", "empty", "Aucune session."));
  setConnStatus("idle", "Déconnecté");
  $("#sessionBox").classList.add("hidden");
  $("#connectForm").classList.remove("hidden");
  $<HTMLButtonElement>("#btnConnect").disabled = false;
  $("#sendBox").classList.add("hidden");
  $("#recvBox").classList.add("hidden");
  $("#freqBanner").classList.add("hidden");
  $("#fileOfferBanner").classList.add("hidden");
  // Les offres en attente appartenaient à la session qui se termine : les refuser
  // explicitement plutôt que de les laisser expirer (120 s) sans réponse.
  for (const o of S.fileOffers.vider()) invoke("respond_file", { id: o.id, accept: false }).catch(() => {});
  $("#fileOfferBanner").classList.add("hidden");
  hideCallOffer();
  if (S.inCall) {
    invoke("call_stop", { signal: false }).catch(() => {});
    setCallUI(false);
  }
  $("#chatCard").classList.add("hidden");
  // Libérer les blob: des images du chat avant de vider (sinon ils resteraient alloués
  // pour toute la vie du process, plus aucune référence DOM ne pouvant les libérer).
  clearImgBlobs($("#chatLog"));
  $("#chatLog").replaceChildren();
  $<HTMLInputElement>("#chatInput").value = "";
  afficherFichier("#filePath", "");
  $("#drop").replaceChildren(el("span", "big", "📄"), " " + AIDE_DEPOT);
}

// Demandes de connexion entrantes EN ATTENTE. Avant : un seul emplacement (S.incomingId), écrasé
// par la demande suivante, et un libellé peint en différé (empreinte) qui pouvait réécrire le nom de
// la PREMIÈRE demande alors que le bouton répondait déjà à la seconde. Désormais une file : la
// bannière montre la tête, le libellé est toujours relu depuis la tête, et un clic ne répond qu'à la
// demande affichée (voir consentement-logique.ts).
type Demande = { id: number; peer: string; mode?: string };
const demandes = new FileConsentement<Demande>();
/** Id de la demande que la bannière montre, posé au moment où elle est peinte. */
let demandeAffichee: number | undefined;
function peindreDemande(): void {
  const d = demandes.tete();
  demandeAffichee = d?.id;
  if (!d) {
    $("#incomingBanner").classList.add("hidden");
    return;
  }
  const reste = demandes.taille - 1;
  $("#incomingText").textContent =
    memberName(d.peer) + " veut se connecter à toi" + suffixeMode(d.mode) + "." + (reste ? " (+" + reste + " en attente)" : "");
  $("#incomingBanner").classList.remove("hidden");
}
function texteDemandePerdue(pair: string): string {
  return "⌛ La demande de connexion de " + memberName(pair) + " n'attend plus (délai écoulé, code changé ou pair reparti).";
}
/** Répond à la demande affichée. `dit` ne va au Journal qu'une fois la réponse arrivée à temps ; un clic
 *  qui ne répond à rien se voit dans la bannière. */
async function repondreDemande(accept: boolean, dit: string): Promise<void> {
  const p = demandes.prendre(demandeAffichee, Date.now());
  if (!p.ok) {
    notifier(texteClicRefuse(p.raison));
    peindreDemande();
    return;
  }
  peindreDemande();
  try {
    if (await invoke("respond_incoming", { id: p.item.id, accept })) log(dit);
    // Rust peut l'annoncer aussi (« ghost-incoming-cancel ») : le même texte, donc une seule notice.
    else notifier(texteDemandePerdue(p.item.peer));
  } catch (e) {
    const t = "⚠️ Réponse à la demande de connexion non transmise : " + e;
    log(t);
    notifier(t);
  }
}

export function initSession(): void {
  $<HTMLButtonElement>("#btnConnect").onclick = () => connectTo($<HTMLTextAreaElement>("#peerAddr").value);
  $("#btnDisconnect").onclick = () => invoke("disconnect").catch((e) => log("Déconnexion : " + e));

  // Demande de connexion entrante (accepter / refuser)
  listen("ghost-incoming", (e) => {
    const p = e.payload || ({} as { id?: number; peer?: string });
    if (p.id == null) {
      log("Demande de connexion reçue sans identifiant : impossible d'y répondre.");
      return;
    }
    // Premier barreau PROPRE à ce site : le nom d'ami. Cet événement ne porte AUCUN nom
    // déclaré (payload = { id, peer }). Les barreaux bas sont dans ensureFpLabel.
    const code = p.peer || "";
    // Couche 2 : dire si l'identité a été authentifiée par le tunnel (ami) ou non (code du moment).
    const mode = (e.payload as { mode?: string } | null)?.mode;
    demandes.ajouter({ id: p.id, peer: code, mode }, Date.now());
    peindreDemande();
    // Le rappel repeint la TÊTE de la file, jamais cette demande-ci : une empreinte arrivée après
    // une autre demande ne peut plus réécrire le nom affiché au-dessus des boutons.
    void ensureFpLabel(code, peindreDemande);
    // DURCISSEMENT : ne SONNER que si le pair est un ami. ghost-incoming est émis avant
    // toute AUTORISATION applicative — le pair est bien authentifié cryptographiquement
    // (remote_id), mais le filtre « amis uniquement » est DÉSACTIVÉ par défaut et
    // l'anti-flood de 2 s est indexé sur l'identité, donc contournable en faisant tourner
    // ses clés (c'est gratuit). Sans ce filtre, un inconnu peut mitrailler le haut-parleur.
    // La BANNIÈRE, elle, ne change pas de comportement.
    if (loadFriends().some((x) => x.code === code)) playPing("req");
  });
  $("#btnAccept").onclick = () => {
    // Vérifier AVANT la confirmation : le temps passé dans la boîte modale ne doit pas tenir lieu
    // du délai qui protège d'un clic visant une bannière qui vient de changer.
    const v = demandes.verifier(demandeAffichee, Date.now());
    if (!v.ok) {
      notifier(texteClicRefuse(v.raison));
      peindreDemande();
      return;
    }
    // Si on est déjà connecté, accepter FERME la session en cours : on prévient au lieu
    // de basculer en silence. Refus → on garde la connexion actuelle.
    if (S.currentPeer && !confirm("Tu es déjà connecté à un pair.\nAccepter cette nouvelle connexion FERMERA la session actuelle.\n\nContinuer ?")) {
      void repondreDemande(false, "Nouvelle connexion refusée — session actuelle conservée.");
      return;
    }
    void repondreDemande(true, S.currentPeer ? "Session précédente fermée — nouvelle connexion acceptée." : "Connexion acceptée.");
  };
  $("#btnRefuse").onclick = () => void repondreDemande(false, "Connexion refusée.");
  listen("ghost-incoming-cancel", (e) => {
    // Retirer CETTE demande, et seulement elle : une autre arrivée entre-temps reste affichée (ou
    // passe en tête), et le clic suivant ne répond qu'à celle que la bannière montre alors.
    const id = e.payload && e.payload.id;
    if (id == null) {
      log("Annulation d'une demande de connexion sans identifiant : ignorée.");
      return;
    }
    const d = demandes.retirer(id, Date.now());
    const texte = texteDemandePerdue(d?.peer || e.payload?.peer || "");
    if (!d) {
      // Un clic y a répondu, mais trop tard : Rust n'émet rien après une réponse arrivée à temps.
      notifier(texte);
      return;
    }
    log(texte);
    peindreDemande();
  });

  listen("ghost-connected", (e) => {
    // Avant : imprimait le code brut COMPLET dans le journal.
    log("🔗 Connecté à : " + memberName(e.payload));
    setConnected(e.payload);
  });
  listen("ghost-disconnected", (e) => {
    if (e.payload) tlsSession.delete(e.payload);
    log("Déconnecté.");
    setDisconnected();
  });
  listen("ghost-tls", (e) => {
    const t = e.payload;
    const qui = memberName(t.peer) + (t.portee === "groupe" ? " (groupe)" : "");
    if (t.pq) log("🔐 Échange de clés post-quantique (" + t.groupe + ") avec " + qui + ".");
    else if (t.groupe === "inconnu")
      log("⚠️ Échange de clés illisible avec " + qui + " : impossible de dire s'il est post-quantique.");
    else
      log(
        "⚠️ Échange de clés classique (" +
          t.groupe +
          ") avec " +
          qui +
          " : son app n'offre pas l'échange hybride post-quantique (aucune version publiée de ghost link n'agit ainsi : app modifiée ?). L'enveloppe TLS de cette connexion n'est pas protégée contre un futur ordinateur quantique ; le tunnel garde ses propres clés post-quantiques.",
      );
    if (t.portee !== "session") return;
    tlsSession.set(t.peer, t);
    if (S.currentPeer === t.peer) $("#peerLabel").textContent = "Connecté à " + memberName(t.peer) + libelleTls(t.peer);
  });
  // Journal seulement (pas de bannière) : un inconnu pourrait sinon inonder l'écran. Le
  // COMPOSEUR, lui, lit désormais la raison dans son écran de connexion.
  listen("ghost-refused", (e) =>
    log(
      "⛔ Connexion refusée (« N'accepter que les connexions de mes amis ») : " +
        memberName(e.payload) +
        " — un inconnu, ou un ami qui ne t'a pas encore ajouté de son côté (il compose alors avec son code du moment).",
    ),
  );
}
