//! Connexion QUIC dont tout le trafic applicatif passe par le tunnel (couches 2 et 4).
//!
//! `etablir` mène la poignée de main sur le premier flux bidirectionnel, ouvert par celui qui
//! compose ; `Lien` remplace ensuite `Connection` partout. Chaque sens de chaque flux est chiffré
//! par enregistrements sous une clé liée à l'identifiant QUIC du flux (un flux recopié dans un autre
//! ne se déchiffre pas), chaque datagramme sous la clé de datagrammes de son sens.

#![forbid(unsafe_code)]

use super::cadence::{self, Assembleur, Cadence, Rythme, Trame, CELLULE};
use super::enregistrement::{cle_de_flux, Ecriture, Lecture};
use super::poignee::{self, Connaissance, Contexte, ErreurPoignee, Issue, Mode, Politique, Role, LABEL_EXPORTEUR, TAILLE_EXPORTEUR};
use super::ratchet::{self, ClesEpoque, EtatRatchet, Reglages};
use crate::crypto::identite::IdentitePq;
use crate::crypto::Secret;
#[cfg(test)]
use crate::tunnel::poignee::tests_communs::identite_de_test;
use iroh::endpoint::{Connection, ConnectionError, ReadError, RecvStream, SendDatagramError, SendStream, VarInt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Sens écriture d'un flux du tunnel. `shutdown().await` envoie l'enregistrement de fin.
pub(crate) type Envoi = Ecriture<SendStream>;
/// Sens lecture d'un flux du tunnel.
pub(crate) type Reception = Lecture<RecvStream>;

impl Ecriture<SendStream> {
    /// Abandon du flux (le pair voit une remise à zéro, pas une fin authentifiée).
    pub(crate) fn reset(&mut self, code: VarInt) {
        let _ = self.interieur_mut().reset(code);
    }

    /// Attend que le PC du pair ait reçu tout ce flux, déjà fermé de notre côté : faux si la liaison tombe avant. Rend aussi la
    /// main si le pair l'arrête : la suite de l'échange dira si c'est un échec.
    pub(crate) async fn arrive(&mut self) -> bool {
        self.interieur_mut().stopped().await.is_ok()
    }

    /// Comme `arrive`, pour une image : une erreur si l'application du pair l'a refusée en route (`Reception::refuser`).
    pub(crate) async fn recue(&mut self) -> Result<bool, &'static str> {
        match self.interieur_mut().stopped().await {
            Ok(Some(IMAGE_REFUSEE)) => Err("image refusée par son application"),
            issue => Ok(issue.is_ok()),
        }
    }

    /// Se résout quand le pair cesse de lire ce flux, ou quand la liaison tombe : l'erreur qu'aurait rendue une écriture.
    pub(crate) fn abandonne(&mut self) -> impl std::future::Future<Output = std::io::Error> + Send + 'static {
        let fin = self.interieur_mut().stopped();
        async move { fin.await.map_or(std::io::ErrorKind::NotConnected, |_| std::io::ErrorKind::ConnectionReset).into() }
    }
}

/// Code d'arrêt d'une image refusée par une limite de ghost link : l'expéditeur sait alors qu'elle n'est pas arrivée.
const IMAGE_REFUSEE: VarInt = VarInt::from_u32(1);

impl Lecture<RecvStream> {
    /// Refuse ce qui arrive sur ce flux, sans en lire la suite.
    pub(crate) fn refuser(&mut self) {
        let _ = self.interieur_mut().stop(IMAGE_REFUSEE);
    }
}

/// Attente maximale de l'époque en tête d'un flux entrant : PLUS que l'inactivité QUIC. Un flux dont le premier
/// paquet s'est perdu est annoncé dès qu'un plus récent arrive : le refuser avant la retransmission couperait
/// la session à chaque coupure réseau (une cellule refusée ferme le lien).
const DELAI_ENTETE: Duration = super::ratchet::DELAI_CONTROLE;
/// Flux refusé : époque effacée, inconnue ou jamais annoncée.
const CODE_EPOQUE_REFUSEE: VarInt = VarInt::from_u32(0x6570);

struct Session {
    mode: Mode,
    /// Secret propre à cette session. Aucun usage aujourd'hui : le masque jetable ne dépend d'aucun secret du tunnel.
    #[allow(dead_code)]
    exporteur: Secret<64>,
    ratchet: Arc<EtatRatchet>,
    /// Lâché avec le dernier `Lien` : la tâche du ratchet s'arrête et rend la connexion.
    _arret: tokio::sync::oneshot::Sender<()>,
    /// Cellules et trafic de couverture (couche 6).
    cadence: Arc<Cadence>,
    /// Lâché avec le dernier `Lien` : la tâche d'envoi des cellules s'arrête, elle aussi.
    _arret_cadence: tokio::sync::oneshot::Sender<()>,
}

/// L'ordre des trames reçues : à garder jusqu'à ce que celles rendues avec lui soient traitées, pour
/// que la cellule suivante (lue par une autre tâche) ne passe pas devant.
#[must_use]
pub(crate) struct Ordre<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, Assembleur>);

/// Connexion d'un pair, tunnel établi. Cloner partage la même session (mêmes compteurs).
#[derive(Clone)]
pub struct Lien {
    conn: Connection,
    session: Arc<Session>,
}

impl std::fmt::Debug for Lien {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lien({}, {:?})", self.conn.remote_id(), self.session.mode)
    }
}

fn id_flux(id: iroh::endpoint::StreamId) -> u64 {
    u64::from(id)
}

impl Lien {
    fn new(conn: Connection, issue: &mut Issue, w: SendStream, r: RecvStream, role: Role, reglages: Reglages, rythme: Rythme) -> Self {
        let racine = issue.cles.racine.take().expect("racine prise une seule fois");
        let id = issue.cles.id_session;
        let etat = Arc::new(EtatRatchet::new(ClesEpoque::deriver(role, &racine, &id, 0)));
        let (arret, attente) = tokio::sync::oneshot::channel();
        let (conn2, etat2) = (conn.clone(), Arc::clone(&etat));
        tokio::spawn(async move {
            // Un pair qui raccroche finit souvent ce flux juste avant que sa fermeture nous parvienne.
            let fermee = async { tokio::time::timeout(REPIT, conn2.closed()).await.is_ok() };
            // `w` n'est lâché qu'une fois la panne conclue : sa fin ferait conclure le pair avant nous.
            let mut w = w;
            if let Err(m) = ratchet::mener(role, racine, id, Arc::clone(&etat2), &mut w, r, reglages, attente, fermee).await {
                conclure_panne(&conn2, &etat2, m).await;
            }
        });
        let cadence = Arc::new(Cadence::new(rythme));
        let (arret_cadence, attente_cadence) = tokio::sync::oneshot::channel();
        tokio::spawn(cadence::mener(Arc::clone(&cadence), attente_cadence, emetteur(conn.clone(), Arc::clone(&etat), Arc::clone(&cadence))));
        let session = Session {
            mode: issue.mode,
            exporteur: Secret::<64>::depuis(issue.cles.exporteur.octets()).expect("64 octets"),
            ratchet: etat,
            _arret: arret,
            cadence,
            _arret_cadence: arret_cadence,
        };
        Self { conn, session: Arc::new(session) }
    }

    /// La connexion QUIC nue : pour l'état TLS et les adresses, JAMAIS pour des données.
    pub(crate) fn connexion(&self) -> &Connection {
        &self.conn
    }

    pub fn remote_id(&self) -> iroh::EndpointId {
        self.conn.remote_id()
    }

    pub fn stable_id(&self) -> usize {
        self.conn.stable_id()
    }

    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.conn.close(code, reason)
    }

    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.conn.close_reason()
    }

    pub async fn closed(&self) -> ConnectionError {
        self.conn.closed().await
    }

    pub(crate) fn mode(&self) -> Mode {
        self.session.mode
    }

    /// Secret propre à cette session. Aucun usage aujourd'hui : le masque jetable ne dépend d'aucun secret du tunnel.
    #[allow(dead_code)]
    pub(crate) fn exporteur(&self) -> &Secret<64> {
        &self.session.exporteur
    }

    /// Explication à montrer si la session a été coupée par le tunnel lui-même (panne du ratchet ou suite
    /// de cellules incohérente, détectée ici ou chez le pair) ou par le pair qui n'accepte plus que ses
    /// amis appairés. `None` pour une fermeture ordinaire.
    pub(crate) fn coupure_expliquee(&self) -> Option<&'static str> {
        self.motif_de_coupure().and_then(super::etat::expliquer_du_pair)
    }

    /// Motif court de cette coupure (`ratchet`, `cellules`, `masque`, `appaires-seulement`), tel que le
    /// traduit `etat::expliquer_du_pair`. Les deux derniers ne sont rendus que chez celui qui subit la
    /// coupure : celui qui coupe le sait déjà.
    pub(crate) fn motif_de_coupure(&self) -> Option<&'static str> {
        let du_pair = self.conn.close_reason().as_ref().and_then(motif_du_pair);
        if self.session.ratchet.echec.get().is_some() || du_pair.as_deref() == Some("ratchet") {
            Some("ratchet")
        } else if self.session.cadence.echec.get().is_some() || du_pair.as_deref() == Some(MOTIF_CELLULES) {
            Some(MOTIF_CELLULES)
        } else if du_pair.as_deref() == Some(MOTIF_MASQUE) {
            Some(MOTIF_MASQUE)
        } else if du_pair.as_deref() == Some("appaires-seulement") {
            Some("appaires-seulement")
        } else {
            None
        }
    }

    /// Envoie une petite trame (message, demande d'ami, annonce de groupe) par les cellules de la
    /// couche 6 : sa taille et son instant ne se lisent plus sur la ligne. Rend la main une fois la
    /// dernière cellule remise à QUIC. `conversation` : un message de l'utilisateur, qui lance ou
    /// prolonge le trafic de couverture.
    pub(crate) async fn envoyer_trame(&self, trame: &[u8], conversation: bool) -> Result<(), &'static str> {
        self.session.cadence.envoyer(trame, conversation).await.map(|_| ())
    }

    /// Comme `envoyer_trame`, puis attend que l'application du pair ait lu la trame entière. Faux si la liaison tombe avant :
    /// personne ne sait alors s'il l'a eue. Un aller-retour d'ordinaire ; trois minutes sur une liaison morte que QUIC croit vive.
    pub(crate) async fn envoyer_trame_lue(&self, trame: &[u8], conversation: bool) -> Result<bool, &'static str> {
        let cadence = &self.session.cadence;
        let fin = cadence.envoyer(trame, conversation).await?;
        let mut lues = cadence.lues.subscribe();
        let mut lue = std::pin::pin!(async { lues.wait_for(|n| *n >= fin).await.is_ok() });
        Ok(tokio::select! {
            oui = &mut lue => oui,
            // Une réponse arrivée avec la fermeture se lit encore.
            _ = self.conn.closed() => tokio::time::timeout(Duration::from_secs(1), lue).await.unwrap_or(false),
        })
    }

    /// Met une trame en file sans attendre son départ (`envoyer_trame` l'attend).
    pub(crate) fn deposer_trame(&self, trame: &[u8], conversation: bool) -> Result<tokio::sync::oneshot::Receiver<()>, &'static str> {
        self.session.cadence.deposer(trame, conversation)
    }

    /// Un échange de l'utilisateur passé par un autre chemin (image, fichier, message d'un groupe)
    /// vient d'avoir lieu sur ce lien : le trafic de couverture démarre ou se prolonge.
    pub(crate) fn noter_conversation(&self) {
        self.session.cadence.noter_conversation();
    }

    /// Un échange de l'utilisateur a-t-il lancé la couverture de ce lien ?
    #[cfg(test)]
    pub(crate) fn conversation_notee(&self) -> bool {
        self.session.cadence.conversation_notee()
    }

    /// Lit la cellule d'un flux entrant, dont l'octet de type est déjà lu. Rend les trames qu'elle
    /// complète, dans l'ordre d'envoi, avec l'`Ordre` à garder le temps de les traiter. Une suite
    /// incohérente (doublon, trou qui dure, longueur impossible) ferme le lien, et le dit.
    ///
    /// `retour` est le sens retour du flux : le fermer dit au pair « cellule lue ». Il est fermé dès
    /// la lecture, AVANT tout traitement, pour que le délai de cette réponse soit le même pour un
    /// leurre et pour un message.
    pub(crate) async fn recevoir_cellule(&self, retour: Envoi, recv: &mut Reception) -> Option<(Vec<Trame>, Ordre<'_>)> {
        let mut cellule = Zeroizing::new([0u8; CELLULE - 1]);
        let cadence = &self.session.cadence;
        // Une cellule ne compte qu'entière, suivie de la fin authentifiée du flux. Des octets bruts placés
        // après cette fin sont ignorés : `Lecture` n'en livre jamais rien.
        let entiere = recv.read_exact(&mut cellule[..]).await.is_ok() && matches!(recv.read(&mut [0u8; 1]).await, Ok(0));
        if !entiere {
            // Le pair ne doit pas la croire lue : le lien se ferme, il n'y aura pas de message manquant.
            conclure_faute_cellules(&self.conn, cadence);
            return None;
        }
        drop(retour);
        let mut assembleur = cadence.entree.lock().await;
        match assembleur.recevoir(&cellule) {
            Ok(trames) => Some((trames, Ordre(assembleur))),
            Err(_) => {
                drop(assembleur);
                conclure_faute_cellules(&self.conn, cadence);
                None
            }
        }
    }

    /// Clés des flux et datagrammes que l'on émet maintenant.
    fn cles_emission(&self) -> Arc<ClesEpoque> {
        self.session.ratchet.noter_trafic();
        self.session.ratchet.epoques().emission()
    }

    /// Époque annoncée en tête d'un flux entrant, si elle est encore en mémoire.
    async fn epoque_entrante(&self, r: &mut RecvStream) -> Option<Arc<ClesEpoque>> {
        let mut b = [0u8; 4];
        tokio::time::timeout(DELAI_ENTETE, r.read_exact(&mut b)).await.ok()?.ok()?;
        self.session.ratchet.noter_trafic();
        let cles = self.session.ratchet.epoques().cles(u32::from_be_bytes(b));
        cles
    }

    pub async fn open_bi(&self) -> Result<(Envoi, Reception), ConnectionError> {
        let (s, r) = self.conn.open_bi().await?;
        let ep = self.cles_emission();
        Ok((envoi_ouvert(&ep, s), reception(&ep, r)))
    }

    /// Un flux dont l'époque est refusée est arrêté, et l'attente continue.
    pub async fn accept_bi(&self) -> Result<(Envoi, Reception), ConnectionError> {
        loop {
            let (mut s, mut r) = self.conn.accept_bi().await?;
            match self.epoque_entrante(&mut r).await {
                Some(ep) => return Ok((envoi_accepte(&ep, s), reception(&ep, r))),
                None => {
                    let _ = r.stop(CODE_EPOQUE_REFUSEE);
                    let _ = s.reset(CODE_EPOQUE_REFUSEE);
                }
            }
        }
    }

    pub async fn open_uni(&self) -> Result<Envoi, ConnectionError> {
        let s = self.conn.open_uni().await?;
        Ok(envoi_ouvert(&self.cles_emission(), s))
    }

    pub async fn accept_uni(&self) -> Result<Reception, ConnectionError> {
        loop {
            let mut r = self.conn.accept_uni().await?;
            match self.epoque_entrante(&mut r).await {
                Some(ep) => return Ok(reception(&ep, r)),
                None => {
                    let _ = r.stop(CODE_EPOQUE_REFUSEE);
                }
            }
        }
    }

    /// `[époque u8][datagramme scellé sous la clé de cette époque]`.
    pub fn send_datagram(&self, clair: &[u8]) -> Result<(), SendDatagramError> {
        let ep = self.cles_emission();
        let scelle = ep.dgram_envoi.sceller(clair).ok_or(SendDatagramError::TooLarge)?;
        let mut paquet = Vec::with_capacity(1 + scelle.len());
        paquet.push(ep.numero as u8);
        paquet.extend_from_slice(&scelle);
        self.conn.send_datagram(bytes::Bytes::from(paquet))
    }

    /// Prochain datagramme authentique ; les altérés, rejoués, trop anciens ou d'une époque
    /// effacée sont ignorés.
    pub async fn read_datagram(&self) -> Result<Zeroizing<Vec<u8>>, ConnectionError> {
        loop {
            let d = self.conn.read_datagram().await?;
            let Some((&octet, paquet)) = d.split_first() else {
                continue;
            };
            let ep = { self.session.ratchet.epoques().par_octet(octet) };
            if let Some(clair) = ep.and_then(|ep| ep.dgram_reception.ouvrir(paquet)) {
                self.session.ratchet.noter_trafic();
                return Ok(clair);
            }
        }
    }
}

#[cfg(test)]
impl Lien {
    pub(crate) fn ratchet(&self) -> &Arc<EtatRatchet> {
        &self.session.ratchet
    }

    pub(crate) fn cadence(&self) -> &Arc<Cadence> {
        &self.session.cadence
    }

    pub(crate) fn epoque(&self) -> u32 {
        self.session.ratchet.epoques().emission().numero
    }
}

/// Motif de fermeture d'un lien dont la suite de cellules est incohérente (contrat avec `expliquer`).
const MOTIF_CELLULES: &str = "cellules";
/// Motif de fermeture d'un lien coupé par le masque jetable (`tunnel:masque`).
pub(crate) const MOTIF_MASQUE: &str = "masque";

/// La suite des cellules a un défaut : des messages manqueraient sans que personne le sache. Le lien
/// est fermé, et les deux côtés affichent pourquoi (`tunnel:cellules`).
fn conclure_faute_cellules(conn: &Connection, cadence: &Cadence) {
    let _ = cadence.echec.set(MOTIF_CELLULES);
    conn.close(VarInt::from_u32(0), b"tunnel:cellules");
}

/// Remet une cellule au réseau : un flux par cellule, sous l'époque du moment (une cellule compte
/// comme du trafic pour le ratchet). Au plus `FENETRE` cellules à partir de la première que le pair n'a
/// pas lue : les places se rendent dans l'ordre d'envoi, il n'en voit donc jamais arriver une trop en
/// avance sur celle qui lui manque, si longue que soit la coupure. `Cadence::lues` avance dans le même ordre.
fn emetteur(conn: Connection, etat: Arc<EtatRatchet>, cadence: Arc<Cadence>) -> impl FnMut(Zeroizing<Vec<u8>>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<()>> + Send>> {
    let fenetre = Arc::new(tokio::sync::Semaphore::new(cadence::FENETRE));
    let mut precedente: Option<tokio::sync::oneshot::Receiver<()>> = None;
    move |cellule| {
        let (conn, etat, cadence, fenetre) = (conn.clone(), Arc::clone(&etat), Arc::clone(&cadence), Arc::clone(&fenetre));
        let (rendue, suivante) = tokio::sync::oneshot::channel::<()>();
        let avant = precedente.replace(suivante);
        let jusque = cadence.sortis(); // cette cellule vient d'en sortir
        Box::pin(async move {
            let place = fenetre.acquire_owned().await.ok()?;
            let (s, mut retour) = conn.open_bi().await.ok()?;
            etat.noter_trafic();
            let epoque = etat.epoques().emission();
            let mut envoi = envoi_ouvert(&epoque, s);
            envoi.write_all(&cellule).await.ok()?;
            envoi.shutdown().await.ok()?;
            tokio::spawn(async move {
                let _place = place;
                // Le pair ferme son sens du flux quand il a lu la cellule, et le remet à zéro quand il
                // la refuse (époque effacée, en-tête arrivé trop tard) : elle ne lui parviendra pas,
                // et les messages suivants resteraient bloqués derrière elle.
                let reponse = retour.read(&mut [0u8; 1]).await;
                if let Err(ReadError::Reset(_)) = reponse {
                    conclure_faute_cellules(&conn, &cadence);
                }
                let toutes_avant = match avant {
                    Some(avant) => avant.await.is_ok(),
                    None => true,
                };
                // La place d'après peut se rendre : `rendue` part si tout est lu jusqu'ici, et sinon tombe avec cette tâche.
                if reponse.is_ok() && toutes_avant {
                    cadence.lues.send_replace(jusque);
                    let _ = rendue.send(());
                }
            });
            Some(())
        })
    }
}

/// Flux ouvert ici : l'époque part en tête, les deux sens prennent ses clés.
fn envoi_ouvert(ep: &ClesEpoque, s: SendStream) -> Envoi {
    let cle = cle_de_flux(&ep.flux_envoi, id_flux(s.id()));
    Ecriture::avec_entete(s, &cle, &ep.numero.to_be_bytes())
}

/// Sens retour d'un flux ouvert par le pair : l'époque qu'il a annoncée, sans en-tête.
fn envoi_accepte(ep: &ClesEpoque, s: SendStream) -> Envoi {
    let cle = cle_de_flux(&ep.flux_envoi, id_flux(s.id()));
    Ecriture::new(s, &cle)
}

fn reception(ep: &ClesEpoque, r: RecvStream) -> Reception {
    let cle = cle_de_flux(&ep.flux_reception, id_flux(r.id()));
    Lecture::new(r, &cle)
}

/// Ce qu'il faut pour mener la poignée de main sur une connexion.
pub(crate) struct Demande<'a> {
    pub(crate) role: Role,
    pub(crate) alpn: &'a [u8],
    pub(crate) id_local: [u8; 32],
    pub(crate) ephemere: bool,
    pub(crate) identite: Option<&'a IdentitePq>,
    pub(crate) connu: &'a Connaissance,
    pub(crate) politique: Politique,
    pub(crate) appairage: Option<&'a Secret<32>>,
}

/// Motif de fermeture d'une connexion dont la poignée de main a échoué : le motif court, en ASCII.
pub(crate) fn raison_de_fermeture(e: &ErreurPoignee) -> Vec<u8> {
    let mut m = match e {
        ErreurPoignee::RefusDuPair(_) => "tunnel-refuse".to_string(),
        autre => format!("tunnel:{}", autre.motif()),
    };
    m.truncate(96);
    m.into_bytes()
}

/// Refus que `net.rs` pose AVANT la poignée de main (amis uniquement, anti-spam, trop de demandes)
/// ou juste après (bannière refusée) : un contrat avec `etat::expliquer`, qui les traduit.
pub(crate) const MOTIFS_HORS_TUNNEL: [&str; 4] = ["not-a-friend", "refused", "busy", "rate-limited"];

/// Motif d'une fermeture posée par le pair : `tunnel:<motif>` (`raison_de_fermeture`), ou l'un des
/// `MOTIFS_HORS_TUNNEL`. Sans ce second cas, « ce pair n'accepte que ses amis » devenait une
/// simple coupure pendant l'échange de sécurité.
pub(crate) fn motif_du_pair(e: &ConnectionError) -> Option<String> {
    let ConnectionError::ApplicationClosed(c) = e else {
        return None;
    };
    let r = std::str::from_utf8(c.reason.as_ref()).ok()?;
    if let Some(m) = r.strip_prefix("tunnel:") {
        return Some(m.chars().filter(|c| c.is_ascii_graphic()).take(64).collect());
    }
    MOTIFS_HORS_TUNNEL.contains(&r).then(|| r.to_string())
}

/// Poignée de main sur une connexion fraîche. Échec : la connexion est fermée avec le motif.
pub(crate) async fn etablir(conn: Connection, d: &Demande<'_>, delai: Duration) -> Result<(Lien, Issue), ErreurPoignee> {
    etablir_avec(conn, d, delai, Reglages::par_defaut(), Rythme::par_defaut()).await
}

/// `etablir`, avec les réglages du ratchet et le rythme des cellules donnés (les tests les raccourcissent).
pub(crate) async fn etablir_avec(conn: Connection, d: &Demande<'_>, delai: Duration, reglages: Reglages, rythme: Rythme) -> Result<(Lien, Issue), ErreurPoignee> {
    let res = mener(&conn, d, delai).await;
    match res {
        Ok((mut issue, w, r)) => {
            let lien = Lien::new(conn, &mut issue, w, r, d.role, reglages, rythme);
            Ok((lien, issue))
        }
        Err(e) => {
            // Un refus du pair arrive parfois seulement comme raison de fermeture (la trame REFUS
            // perdue dans la fermeture) : on le rend tel quel.
            let e = match (&e, conn.close_reason().as_ref().and_then(motif_du_pair)) {
                (ErreurPoignee::Io(_), Some(m)) => ErreurPoignee::RefusDuPair(m),
                _ => e,
            };
            conn.close(VarInt::from_u32(0), &raison_de_fermeture(&e));
            Err(e)
        }
    }
}

async fn mener(conn: &Connection, d: &Demande<'_>, delai: Duration) -> Result<(Issue, SendStream, RecvStream), ErreurPoignee> {
    // Une seule échéance : ouverture du flux et poignée de main.
    let echeance = tokio::time::Instant::now() + delai;
    let mut exporteur = Secret::<TAILLE_EXPORTEUR>::zero();
    conn.export_keying_material(exporteur.octets_mut(), LABEL_EXPORTEUR, d.alpn).map_err(|_| ErreurPoignee::Refuse("exporteur"))?;
    let ouverture = async {
        match d.role {
            Role::Initiateur => conn.open_bi().await,
            Role::Repondeur => conn.accept_bi().await,
        }
    };
    let (mut w, mut r) = tokio::time::timeout_at(echeance, ouverture).await.map_err(|_| ErreurPoignee::Delai)?.map_err(|e| ErreurPoignee::Io(std::io::Error::other(e)))?;
    let ctx = Contexte {
        role: d.role,
        alpn: d.alpn,
        id_local: d.id_local,
        id_distant: *conn.remote_id().as_bytes(),
        exporteur: &exporteur,
        ephemere: d.ephemere,
        identite: d.identite,
        connu: d.connu,
        politique: d.politique,
        appairage: d.appairage,
    };
    let reste = echeance.saturating_duration_since(tokio::time::Instant::now());
    let issue = poignee::negocier(&mut w, &mut r, &ctx, reste).await?;
    // Le flux reste ouvert : il devient le canal de contrôle du ratchet (couche 3).
    Ok((issue, w, r))
}

/// Tunnel anonyme entre deux points d'accès locaux (tests des modules qui manipulent des `Lien`).
#[cfg(test)]
pub(crate) async fn relier_anonyme(de: &iroh::Endpoint, vers: &iroh::Endpoint, alpn: &[u8]) -> (Lien, Lien) {
    relier_anonyme_avec(de, vers, alpn, Reglages::par_defaut()).await
}

/// Répit laissé à QUIC pour déclarer morte une connexion dont l'accusé n'est pas venu, ou dont le flux
/// de contrôle vient de finir.
const REPIT: Duration = Duration::from_secs(2);

/// Le ratchet a échoué : coupe la session en le disant (`tunnel:ratchet`, annoncé des deux côtés).
/// Exception : un accusé absent sur une connexion qui meurt pendant le `REPIT`. Au réveil d'une mise
/// en veille, l'inactivité QUIC et l'échéance de l'accusé expirent ensemble, et la tâche du ratchet
/// peut voir la sienne avant que QUIC déclare la connexion morte : c'est une déconnexion ordinaire,
/// pas une perturbation. Les autres motifs (trame altérée, rejouée…) ne dépendent pas du temps.
async fn conclure_panne(conn: &Connection, etat: &EtatRatchet, motif: &'static str) {
    if motif == ratchet::SANS_REPONSE && tokio::time::timeout(REPIT, conn.closed()).await.is_ok() {
        return;
    }
    let _ = etat.echec.set(motif);
    conn.close(VarInt::from_u32(0), b"tunnel:ratchet");
}

#[cfg(test)]
pub(crate) async fn relier_anonyme_avec(de: &iroh::Endpoint, vers: &iroh::Endpoint, alpn: &[u8], reglages: Reglages) -> (Lien, Lien) {
    relier_anonyme_au_rythme(de, vers, alpn, reglages, Rythme::par_defaut()).await
}

#[cfg(test)]
pub(crate) async fn relier_anonyme_au_rythme(de: &iroh::Endpoint, vers: &iroh::Endpoint, alpn: &[u8], reglages: Reglages, rythme: Rythme) -> (Lien, Lien) {
    let composer = async { de.connect(vers.addr(), alpn).await.unwrap() };
    let accepter = async { vers.accept().await.unwrap().await.unwrap() };
    let (ci, cr) = tokio::join!(composer, accepter);
    let connu = Connaissance::default();
    let di = Demande { role: Role::Initiateur, alpn, id_local: *de.id().as_bytes(), ephemere: true, identite: None, connu: &connu, politique: Politique::default(), appairage: None };
    let dr = Demande { role: Role::Repondeur, alpn, id_local: *vers.id().as_bytes(), ephemere: true, identite: None, connu: &connu, politique: Politique::default(), appairage: None };
    let (li, lr) = tokio::join!(etablir_avec(ci, &di, poignee::DELAI, reglages, rythme), etablir_avec(cr, &dr, poignee::DELAI, reglages, rythme));
    (li.expect("tunnel côté initiateur").0, lr.expect("tunnel côté répondeur").0)
}

/// Tunnel identifié entre deux points d'accès locaux : (côté `de`, côté `vers`).
#[cfg(test)]
pub(crate) async fn relier_identifie(de: &iroh::Endpoint, vers: &iroh::Endpoint, alpn: &[u8]) -> (Lien, Lien) {
    let (reglages, rythme) = (Reglages::par_defaut(), Rythme::par_defaut());
    let composer = async { de.connect(vers.addr(), alpn).await.unwrap() };
    let accepter = async { vers.accept().await.unwrap().await.unwrap() };
    let (ci, cr) = tokio::join!(composer, accepter);
    let connu = Connaissance::default();
    let (ii, ir) = (pour("a", *de.id().as_bytes()), pour("b", *vers.id().as_bytes()));
    let di = Demande { role: Role::Initiateur, alpn, id_local: *de.id().as_bytes(), ephemere: false, identite: Some(&ii), connu: &connu, politique: Politique::default(), appairage: None };
    let dr = Demande { role: Role::Repondeur, alpn, id_local: *vers.id().as_bytes(), ephemere: false, identite: Some(&ir), connu: &connu, politique: Politique::default(), appairage: None };
    let (li, lr) = tokio::join!(etablir_avec(ci, &di, poignee::DELAI, reglages, rythme), etablir_avec(cr, &dr, poignee::DELAI, reglages, rythme));
    (li.expect("tunnel identifié côté initiateur").0, lr.expect("tunnel identifié côté répondeur").0)
}

/// Identité de test (générée une fois) ré-émise pour l'identifiant iroh d'un vrai point d'accès.
#[cfg(test)]
pub(crate) fn pour(nom: &str, id: [u8; 32]) -> Arc<IdentitePq> {
    let mut i = IdentitePq::decoder_secret(&identite_de_test(nom).encoder_secret()).expect("identité de test");
    i.reemettre(id);
    Arc::new(i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::poignee::tests_communs::identite_de_test;
    use iroh::endpoint::presets;
    use iroh::protocol::{AcceptError, ProtocolHandler, Router};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ALPN_TEST: &[u8] = b"ghost-link/test-tunnel/1";

    async fn point() -> iroh::Endpoint {
        crate::net::regler_tls(iroh::Endpoint::builder(presets::Minimal)).relay_mode(iroh::RelayMode::Disabled).alpns(vec![ALPN_TEST.to_vec()]).bind().await.unwrap()
    }

    /// Répondeur de test : poignée de main, puis écho de chaque flux et de chaque datagramme.
    #[derive(Clone)]
    struct Echo {
        id_local: [u8; 32],
        ephemere: bool,
        identite: Option<Arc<IdentitePq>>,
        resultat: tokio::sync::mpsc::UnboundedSender<Result<Mode, String>>,
    }

    impl std::fmt::Debug for Echo {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Echo")
        }
    }

    impl ProtocolHandler for Echo {
        async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
            let connu = Connaissance::default();
            let d = Demande { role: Role::Repondeur, alpn: ALPN_TEST, id_local: self.id_local, ephemere: self.ephemere, identite: self.identite.as_deref(), connu: &connu, politique: Politique::default(), appairage: None };
            let lien = match etablir(conn, &d, poignee::DELAI).await {
                Ok((l, issue)) => {
                    let _ = self.resultat.send(Ok(issue.mode));
                    l
                }
                Err(e) => {
                    let _ = self.resultat.send(Err(e.motif()));
                    return Ok(());
                }
            };
            let l2 = lien.clone();
            tokio::spawn(async move {
                while let Ok(d) = l2.read_datagram().await {
                    let _ = l2.send_datagram(&d);
                }
            });
            let l3 = lien.clone();
            tokio::spawn(async move {
                while let Ok(mut r) = l3.accept_uni().await {
                    let l4 = l3.clone();
                    tokio::spawn(async move {
                        let mut v = Vec::new();
                        if r.read_to_end(&mut v).await.is_ok() {
                            if let Ok(mut s) = l4.open_uni().await {
                                let _ = s.write_all(&v).await;
                                let _ = s.shutdown().await;
                            }
                        }
                    });
                }
            });
            while let Ok((mut s, mut r)) = lien.accept_bi().await {
                tokio::spawn(async move {
                    let mut v = Vec::new();
                    if r.read_to_end(&mut v).await.is_ok() {
                        let _ = s.write_all(&v).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
            Ok(())
        }
    }

    type Montage = (iroh::Endpoint, Router, iroh::Endpoint, tokio::sync::mpsc::UnboundedReceiver<Result<Mode, String>>);

    async fn monter(ephemere_r: bool, identite_r: Option<&str>) -> Montage {
        let (ep_r, ep_i) = (point().await, point().await);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let identite = identite_r.map(|n| pour(n, *ep_r.id().as_bytes()));
        let routeur = Router::builder(ep_r.clone()).accept(ALPN_TEST, Echo { id_local: *ep_r.id().as_bytes(), ephemere: ephemere_r, identite, resultat: tx }).spawn();
        (ep_r, routeur, ep_i, rx)
    }

    async fn verifier_echo(lien: &Lien) {
        // Flux bidirectionnel : 300 Ko (plusieurs enregistrements), écho intact.
        let donnees: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let (mut s, mut r) = lien.open_bi().await.unwrap();
        s.write_all(&donnees).await.unwrap();
        s.shutdown().await.unwrap();
        let mut retour = Vec::new();
        r.read_to_end(&mut retour).await.unwrap();
        assert_eq!(retour, donnees);
        // Flux unidirectionnels dans chaque sens.
        let mut u = lien.open_uni().await.unwrap();
        u.write_all(b"vers le pair").await.unwrap();
        u.shutdown().await.unwrap();
        let mut ru = tokio::time::timeout(Duration::from_secs(10), lien.accept_uni()).await.expect("flux jamais accepté").unwrap();
        let mut v = Vec::new();
        ru.read_to_end(&mut v).await.unwrap();
        assert_eq!(v, b"vers le pair");
        // Datagrammes : écho authentifié ; un datagramme brut (non scellé) est ignoré.
        lien.send_datagram(b"voix").unwrap();
        let d = tokio::time::timeout(Duration::from_secs(5), lien.read_datagram()).await.unwrap().unwrap();
        assert_eq!(&d[..], b"voix");
        lien.connexion().send_datagram(bytes::Bytes::from_static(b"brut-non-scelle-0000000000000000")).unwrap();
        lien.send_datagram(b"apres").unwrap();
        let d = tokio::time::timeout(Duration::from_secs(5), lien.read_datagram()).await.unwrap().unwrap();
        assert_eq!(&d[..], b"apres");
    }

    #[tokio::test]
    async fn p5_tunnel_identifie_sur_vraie_connexion_quic() {
        let (ep_r, routeur, ep_i, mut rx) = monter(false, Some("b")).await;
        let moi = pour("a", *ep_i.id().as_bytes());
        let connu = Connaissance::default();
        let d = Demande { role: Role::Initiateur, alpn: ALPN_TEST, id_local: *ep_i.id().as_bytes(), ephemere: false, identite: Some(&moi), connu: &connu, politique: Politique::default(), appairage: None };
        let conn = ep_i.connect(ep_r.addr(), ALPN_TEST).await.unwrap();
        let (lien, issue) = etablir(conn, &d, poignee::DELAI).await.expect("tunnel identifié");
        assert_eq!(issue.mode, Mode::Identifie);
        assert!(issue.cles.racine.is_none(), "la racine du ratchet ne doit pas survivre dans l'Issue gardée par l'appelant");
        assert!(issue.epingler && issue.paquet_recu.is_some(), "premier contact : paquet reçu (1 Mo de McEliece) et épinglé");
        assert_eq!(rx.recv().await.unwrap(), Ok(Mode::Identifie));
        assert_eq!(lien.mode(), Mode::Identifie);
        verifier_echo(&lien).await;

        // Le paquet de test d'origine porte un autre identifiant iroh que celui authentifié par
        // TLS : refusé, sur une vraie connexion aussi.
        let faux = identite_de_test("a");
        let conn = ep_i.connect(ep_r.addr(), ALPN_TEST).await.unwrap();
        let d = Demande { identite: Some(faux), ..d };
        let e = etablir(conn, &d, poignee::DELAI).await.err().expect("paquet d'un autre identifiant iroh");
        assert!(matches!(&e, ErreurPoignee::RefusDuPair(m) if m == "paquet-invalide"), "{e:?}");
        assert_eq!(rx.recv().await.unwrap(), Err("paquet-invalide".into()));

        lien.close(VarInt::from_u32(0), b"fin");
        routeur.shutdown().await.unwrap();
        ep_i.close().await;
    }

    #[tokio::test]
    async fn p5_tunnel_anonyme_sur_vraie_connexion_quic() {
        let (ep_r, routeur, ep_i, mut rx) = monter(true, None).await;
        let (lien, issue) = {
            let connu = Connaissance::default();
            let d = Demande { role: Role::Initiateur, alpn: ALPN_TEST, id_local: *ep_i.id().as_bytes(), ephemere: true, identite: None, connu: &connu, politique: Politique::default(), appairage: None };
            let conn = ep_i.connect(ep_r.addr(), ALPN_TEST).await.unwrap();
            etablir(conn, &d, poignee::DELAI).await.expect("tunnel anonyme")
        };
        assert_eq!(issue.mode, Mode::Anonyme);
        assert_eq!(rx.recv().await.unwrap(), Ok(Mode::Anonyme));
        verifier_echo(&lien).await;

        // Flux ouvert À CÔTÉ du tunnel, en clair : jamais d'écho.
        let (mut s, mut r) = lien.connexion().open_bi().await.unwrap();
        s.write_all(b"\x00\x00\x00\x05bonjour").await.unwrap();
        s.finish().unwrap();
        let lu = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(usize::MAX)).await;
        let v = match lu {
            Ok(Ok(octets)) => octets,
            _ => Vec::new(),
        };
        assert!(v.is_empty(), "un flux non chiffré a reçu une réponse : {v:?}");

        lien.close(VarInt::from_u32(0), b"fin");
        routeur.shutdown().await.unwrap();
        ep_i.close().await;
    }

    fn reglages(grace_ms: u64) -> Reglages {
        Reglages { rythme: Duration::from_secs(3600), grace: Duration::from_millis(grace_ms), delai_controle: Duration::from_secs(30) }
    }

    async fn jusqua(quoi: &str, mut f: impl FnMut() -> bool) {
        let limite = std::time::Instant::now() + Duration::from_secs(30);
        while !f() {
            assert!(std::time::Instant::now() < limite, "jamais arrivé : {quoi}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn pas(la: &Lien, lb: &Lien) {
        let e = la.epoque() + 1;
        la.ratchet().declencheur.notify_one();
        jusqua("pas du ratchet des deux côtés", || la.epoque() == e && lb.epoque() == e).await;
    }

    async fn lire_tout(r: &mut Reception) -> Vec<u8> {
        let mut v = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), r.read_to_end(&mut v)).await.expect("lecture bloquée").expect("lecture");
        v
    }

    async fn datagramme(l: &Lien) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), l.read_datagram()).await.expect("datagramme perdu").unwrap().to_vec()
    }

    /// Les deux sens se parlent : flux bidirectionnel, unidirectionnels, datagrammes.
    async fn tout_passe(la: &Lien, lb: &Lien) {
        let (mut s, mut r) = la.open_bi().await.unwrap();
        s.write_all(b"question").await.unwrap();
        s.shutdown().await.unwrap();
        let (mut sb, mut rb) = tokio::time::timeout(Duration::from_secs(10), lb.accept_bi()).await.expect("flux jamais accepté").unwrap();
        assert_eq!(lire_tout(&mut rb).await, b"question");
        sb.write_all(b"reponse").await.unwrap();
        sb.shutdown().await.unwrap();
        assert_eq!(lire_tout(&mut r).await, b"reponse");
        for (de, vers) in [(la, lb), (lb, la)] {
            let mut u = de.open_uni().await.unwrap();
            u.write_all(b"uni").await.unwrap();
            u.shutdown().await.unwrap();
            assert_eq!(lire_tout(&mut tokio::time::timeout(Duration::from_secs(10), vers.accept_uni()).await.expect("flux jamais accepté").unwrap()).await, b"uni");
            de.send_datagram(b"dgram").unwrap();
            assert_eq!(datagramme(vers).await, b"dgram");
        }
    }

    #[tokio::test]
    async fn p6_le_trafic_traverse_les_pas_sur_vraie_connexion() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_avec(&a, &b, ALPN_TEST, reglages(3_600_000)).await;
        tout_passe(&la, &lb).await;
        // Flux ouverts en époque 0 : l'un a déjà écrit, l'autre écrira seulement après le pas.
        let (mut s1, mut r1) = la.open_bi().await.unwrap();
        s1.write_all(b"avant le pas, ").await.unwrap();
        let (mut sb1, mut rb1) = tokio::time::timeout(Duration::from_secs(10), lb.accept_bi()).await.expect("flux jamais accepté").unwrap();
        let (mut s2, _r2) = la.open_bi().await.unwrap();
        pas(&la, &lb).await;
        s1.write_all(b"apres le pas").await.unwrap();
        s1.shutdown().await.unwrap();
        assert_eq!(lire_tout(&mut rb1).await, b"avant le pas, apres le pas");
        sb1.write_all(b"retour en epoque 0").await.unwrap();
        sb1.shutdown().await.unwrap();
        assert_eq!(lire_tout(&mut r1).await, b"retour en epoque 0");
        s2.write_all(b"ouvert avant, ecrit apres").await.unwrap();
        s2.shutdown().await.unwrap();
        let (_sb2, mut rb2) = tokio::time::timeout(Duration::from_secs(10), lb.accept_bi()).await.expect("flux jamais accepté").unwrap();
        assert_eq!(lire_tout(&mut rb2).await, b"ouvert avant, ecrit apres");
        // Époque 1, puis 2 : tout passe encore, dans les deux sens.
        tout_passe(&la, &lb).await;
        pas(&la, &lb).await;
        tout_passe(&la, &lb).await;
        la.close(VarInt::from_u32(0), b"fin");
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn p6_un_flux_d_une_epoque_effacee_ou_inconnue_est_refuse_sans_bloquer_les_suivants() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_avec(&a, &b, ALPN_TEST, reglages(100)).await;
        pas(&la, &lb).await;
        jusqua("époque 0 effacée des deux côtés", || la.ratchet().epoques().numeros() == vec![1] && lb.ratchet().epoques().numeros() == vec![1]).await;
        for epoque in [0u32, 7] {
            let mut brut = la.connexion().open_uni().await.unwrap();
            brut.write_all(&epoque.to_be_bytes()).await.unwrap();
            brut.write_all(&[0u8; 40]).await.unwrap();
            brut.finish().unwrap();
            la.connexion().send_datagram(bytes::Bytes::from(vec![epoque as u8; 48])).unwrap();
        }
        let mut u = la.open_uni().await.unwrap();
        u.write_all(b"legitime").await.unwrap();
        u.shutdown().await.unwrap();
        let mut ru = tokio::time::timeout(Duration::from_secs(10), lb.accept_uni()).await.expect("accept_uni bloqué par un flux refusé").unwrap();
        assert_eq!(lire_tout(&mut ru).await, b"legitime");
        la.send_datagram(b"legitime").unwrap();
        assert_eq!(datagramme(&lb).await, b"legitime");
        la.close(VarInt::from_u32(0), b"fin");
        a.close().await;
        b.close().await;
    }

    fn scelle_hors_tunnel(l: &Lien, clair: &[u8]) -> bytes::Bytes {
        let ep = l.ratchet().epoques().emission();
        let mut p = vec![ep.numero as u8];
        p.extend(ep.dgram_envoi.sceller(clair).unwrap());
        bytes::Bytes::from(p)
    }

    /// Un datagramme parti juste avant la bascule arrive dans l'époque suivante : lisible pendant
    /// la grâce, ignoré une fois l'ancienne époque effacée.
    #[tokio::test]
    async fn p6_un_datagramme_de_l_epoque_precedente_reste_lisible_pendant_la_grace() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_avec(&a, &b, ALPN_TEST, reglages(1000)).await;
        let (vieux, encore) = (scelle_hors_tunnel(&la, b"vieux"), scelle_hors_tunnel(&la, b"encore"));
        pas(&la, &lb).await;
        la.connexion().send_datagram(vieux).unwrap();
        assert_eq!(datagramme(&lb).await, b"vieux");
        jusqua("époque 0 effacée chez le répondeur", || lb.ratchet().epoques().numeros() == vec![1]).await;
        la.connexion().send_datagram(encore).unwrap();
        la.send_datagram(b"neuf").unwrap();
        assert_eq!(datagramme(&lb).await, b"neuf", "un datagramme d'une époque effacée doit être ignoré");
        la.close(VarInt::from_u32(0), b"fin");
        a.close().await;
        b.close().await;
    }

    async fn calme(l: &Lien, quoi: &str) {
        let e = l.epoque();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(l.epoque(), e, "{quoi} : plus de trafic, plus de pas");
    }

    /// Les pas suivent le trafic réel du lien : émis, reçu par datagramme, reçu par flux.
    #[tokio::test]
    async fn p6_le_trafic_du_lien_declenche_les_pas() {
        let (a, b) = (point().await, point().await);
        let reg = Reglages { rythme: Duration::from_millis(150), grace: Duration::from_secs(60), delai_controle: Duration::from_secs(30) };
        let (la, lb) = relier_anonyme_avec(&a, &b, ALPN_TEST, reg).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!((la.epoque(), lb.epoque()), (0, 0), "session muette : aucun pas");
        la.send_datagram(b"emis").unwrap();
        jusqua("un pas après un envoi de l'initiateur", || la.epoque() == 1 && lb.epoque() == 1).await;
        calme(&la, "après l'envoi").await;
        lb.send_datagram(b"recu").unwrap();
        assert_eq!(datagramme(&la).await, b"recu");
        jusqua("un pas après un datagramme reçu", || la.epoque() == 2 && lb.epoque() == 2).await;
        calme(&la, "après le datagramme reçu").await;
        let mut u = lb.open_uni().await.unwrap();
        u.write_all(b"flux").await.unwrap();
        u.shutdown().await.unwrap();
        assert_eq!(lire_tout(&mut tokio::time::timeout(Duration::from_secs(10), la.accept_uni()).await.expect("flux jamais accepté").unwrap()).await, b"flux");
        jusqua("un pas après un flux reçu", || la.epoque() == 3 && lb.epoque() == 3).await;
        la.close(VarInt::from_u32(0), b"fin");
        a.close().await;
        b.close().await;
    }

    /// La tâche du ratchet tient le flux de contrôle (donc la connexion) : elle doit s'arrêter
    /// avec le dernier `Lien`, sinon une connexion abandonnée ne se fermerait plus jamais.
    #[tokio::test]
    async fn p6_lacher_tous_les_liens_ferme_la_connexion() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme(&a, &b, ALPN_TEST).await;
        tout_passe(&la, &lb).await;
        let copie = la.clone();
        drop(la);
        drop(copie);
        tokio::time::timeout(Duration::from_secs(10), lb.closed()).await.expect("connexion jamais fermée après l'abandon de tous les liens");
        assert!(lb.coupure_expliquee().is_none(), "un pair qui s'en va n'est pas une panne du ratchet");
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn p6_une_panne_du_ratchet_ferme_la_connexion_et_se_dit_des_deux_cotes() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_avec(&a, &b, ALPN_TEST, reglages(3_600_000)).await;
        la.ratchet().sabotage.store(crate::tunnel::ratchet::sabotage::AVANCE_ALTEREE, std::sync::atomic::Ordering::SeqCst);
        la.ratchet().declencheur.notify_one();
        let e = tokio::time::timeout(Duration::from_secs(30), la.closed()).await.expect("connexion jamais fermée");
        assert_eq!(motif_du_pair(&e).as_deref(), Some("ratchet"));
        tokio::time::timeout(Duration::from_secs(10), lb.closed()).await.unwrap();
        assert_eq!(lb.ratchet().echec.get(), Some(&"controle-altere"));
        for l in [&la, &lb] {
            let t = l.coupure_expliquee().expect("la coupure doit être expliquée");
            assert!(t.contains("renouvellement des clés"), "{t}");
        }
        // Une fermeture ordinaire ne parle pas de ratchet.
        let (lc, ld) = relier_anonyme(&a, &b, ALPN_TEST).await;
        lc.close(VarInt::from_u32(0), b"fin");
        tokio::time::timeout(Duration::from_secs(10), ld.closed()).await.unwrap();
        assert!(lc.coupure_expliquee().is_none() && ld.coupure_expliquee().is_none());
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn p6_un_pair_muet_coupe_la_session_au_nom_du_ratchet() {
        let (a, b) = (point().await, point().await);
        let court = Reglages { rythme: Duration::from_secs(3600), grace: Duration::from_secs(120), delai_controle: Duration::from_millis(300) };
        let (la, lb) = relier_anonyme_avec(&a, &b, ALPN_TEST, court).await;
        lb.ratchet().sabotage.store(crate::tunnel::ratchet::sabotage::MUET, std::sync::atomic::Ordering::SeqCst);
        la.ratchet().declencheur.notify_one();
        tokio::time::timeout(Duration::from_secs(30), la.closed()).await.expect("connexion jamais fermée");
        assert_eq!(la.ratchet().echec.get(), Some(&ratchet::SANS_REPONSE));
        let e = tokio::time::timeout(Duration::from_secs(10), lb.closed()).await.unwrap();
        assert_eq!(motif_du_pair(&e).as_deref(), Some("ratchet"));
        assert!(la.coupure_expliquee().is_some() && lb.coupure_expliquee().is_some());
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn p6_une_connexion_qui_meurt_a_l_echeance_n_est_pas_une_panne_du_ratchet() {
        // Réveil après une mise en veille : l'inactivité QUIC et l'échéance de l'accusé expirent
        // ensemble, et la tâche du ratchet peut voir la sienne avant que QUIC déclare la connexion
        // morte. Une connexion qui meurt pendant le répit n'est pas une panne du ratchet.
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme(&a, &b, ALPN_TEST).await;
        let fermeture = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            lb.close(VarInt::from_u32(0), b"fin");
        };
        tokio::join!(super::conclure_panne(&la.conn, la.ratchet(), ratchet::SANS_REPONSE), fermeture);
        assert!(la.ratchet().echec.get().is_none(), "une connexion morte n'est pas une panne du ratchet");
        assert!(la.coupure_expliquee().is_none() && lb.coupure_expliquee().is_none());
        // Connexion vivante : la même échéance est une panne, dite des deux côtés.
        let (lc, ld) = relier_anonyme(&a, &b, ALPN_TEST).await;
        super::conclure_panne(&lc.conn, lc.ratchet(), ratchet::SANS_REPONSE).await;
        assert_eq!(lc.ratchet().echec.get(), Some(&ratchet::SANS_REPONSE));
        tokio::time::timeout(Duration::from_secs(10), ld.closed()).await.unwrap();
        assert!(lc.coupure_expliquee().is_some() && ld.coupure_expliquee().is_some());
        a.close().await;
        b.close().await;
    }

    /// Une seule échéance pour toute la poignée de main, ouverture du flux comprise. Un pair qui ouvrait
    /// son flux au dernier moment puis se taisait tenait sa place deux fois plus longtemps qu'annoncé.
    #[tokio::test]
    async fn le_delai_de_la_poignee_compte_aussi_l_ouverture_du_flux() {
        let (a, b) = (point().await, point().await);
        let accepter = async { b.accept().await.unwrap().await.unwrap() };
        let (ca, cb) = tokio::join!(a.connect(b.addr(), ALPN_TEST), accepter);
        let ca = ca.unwrap();
        let connu = Connaissance::default();
        let d = Demande { role: Role::Repondeur, alpn: ALPN_TEST, id_local: *b.id().as_bytes(), ephemere: true, identite: None, connu: &connu, politique: Politique::default(), appairage: None };
        let debut = std::time::Instant::now();
        let traine = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let mut flux = ca.open_bi().await.unwrap();
            flux.0.write_all(&[1]).await.unwrap(); // le début d'un SALUT, jamais fini
            std::future::pending::<()>().await;
        };
        let res = tokio::select! {
            r = etablir(cb, &d, Duration::from_secs(4)) => r.map(|_| ()),
            _ = traine => unreachable!(),
        };
        assert!(matches!(res, Err(ErreurPoignee::Delai)), "{res:?}");
        // Compté deux fois, le délai donnerait 7 s au moins.
        assert!(debut.elapsed() < Duration::from_millis(6500), "4 s en tout, pas {:?}", debut.elapsed());
        a.close().await;
        b.close().await;
    }

    /// Le lien de `a` face à un pair joué à la main (`b`) : poignée de main faite, il tient sa connexion
    /// et les deux sens bruts du flux de contrôle.
    async fn face_a_un_pair_a_la_main(a: &iroh::Endpoint, b: &iroh::Endpoint, a_compose: bool) -> (Lien, Connection, SendStream, RecvStream) {
        let (de, vers) = if a_compose { (a, b) } else { (b, a) };
        let accepter = async { vers.accept().await.unwrap().await.unwrap() };
        let (compose, accepte) = tokio::join!(de.connect(vers.addr(), ALPN_TEST), accepter);
        let (ca, cb) = if a_compose { (compose.unwrap(), accepte) } else { (accepte, compose.unwrap()) };
        let (ra, rb) = if a_compose { (Role::Initiateur, Role::Repondeur) } else { (Role::Repondeur, Role::Initiateur) };
        let connu = Connaissance::default();
        let demande = |role, ep: &iroh::Endpoint| Demande { role, alpn: ALPN_TEST, id_local: *ep.id().as_bytes(), ephemere: true, identite: None, connu: &connu, politique: Politique::default(), appairage: None };
        let (da, db) = (demande(ra, a), demande(rb, b));
        let (la, main) = tokio::join!(etablir(ca, &da, poignee::DELAI), super::mener(&cb, &db, poignee::DELAI));
        let (_, w, r) = main.expect("tunnel côté pair");
        (la.expect("tunnel côté lien").0, cb, w, r)
    }

    /// Attend que le lien soit coupé, et rend la fermeture lue par `pair`. Plafond en tours (20 s au moins), pas
    /// à l'horloge : ces tests n'ont qu'un fil, qu'une machine chargée peut priver de processeur plus longtemps
    /// que l'échéance. Au réveil, `timeout` la constate passée avant d'avoir rendu la main à la tâche qui coupe.
    async fn coupure(pair: &Connection) -> ConnectionError {
        for _ in 0..400 {
            if let Some(e) = pair.close_reason() {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("session laissée ouverte sans ratchet");
    }

    /// Le flux de contrôle finit (trame tronquée, ou rien du tout) et la connexion reste ouverte : les
    /// clés ne seraient plus jamais renouvelées, et personne ne le saurait. C'est une panne du ratchet,
    /// dite des deux côtés.
    #[tokio::test]
    async fn un_flux_de_controle_fini_sur_une_connexion_vivante_est_une_panne() {
        for (a_compose, dernier) in [(false, &[0u8, 0, 0, 200, 1, 2, 3][..]), (true, &[][..])] {
            let (a, b) = (point().await, point().await);
            let (la, pair, mut w, _r) = face_a_un_pair_a_la_main(&a, &b, a_compose).await;
            w.write_all(dernier).await.unwrap();
            w.finish().unwrap();
            let e = coupure(&pair).await;
            assert_eq!(motif_du_pair(&e).as_deref(), Some("ratchet"));
            assert_eq!(la.ratchet().echec.get(), Some(&"controle-fini"));
            assert!(la.coupure_expliquee().expect("la coupure doit être expliquée").contains("renouvellement des clés"));
            a.close().await;
            b.close().await;
        }
    }

    /// Le pair ne lit plus le flux de contrôle : le pas suivant ne part pas. Même panne, même annonce.
    #[tokio::test]
    async fn un_flux_de_controle_que_le_pair_ne_lit_plus_est_une_panne() {
        let (a, b) = (point().await, point().await);
        let (la, pair, _w, r) = face_a_un_pair_a_la_main(&a, &b, true).await;
        drop(r);
        tokio::time::sleep(Duration::from_millis(500)).await;
        la.ratchet().declencheur.notify_one();
        let e = coupure(&pair).await;
        assert_eq!(motif_du_pair(&e).as_deref(), Some("ratchet"));
        assert_eq!(la.ratchet().echec.get(), Some(&"controle-fini"));
        a.close().await;
        b.close().await;
    }

    /// Un pair qui raccroche finit souvent son flux de contrôle quelques millisecondes avant que la
    /// fermeture de la connexion nous parvienne : fin normale, rien n'est annoncé.
    #[tokio::test]
    async fn un_flux_de_controle_fini_juste_avant_la_fermeture_est_une_fin_normale() {
        let (a, b) = (point().await, point().await);
        let (la, pair, mut w, _r) = face_a_un_pair_a_la_main(&a, &b, false).await;
        w.finish().unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(la.close_reason().is_none(), "la connexion doit encore vivre quand le flux finit");
        pair.close(VarInt::from_u32(0), b"bye");
        tokio::time::timeout(Duration::from_secs(10), la.closed()).await.expect("fermeture jamais reçue");
        tokio::time::sleep(REPIT + Duration::from_millis(500)).await;
        assert!(la.ratchet().echec.get().is_none(), "{:?}", la.ratchet().echec.get());
        assert!(la.coupure_expliquee().is_none());
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn p5_relier_anonyme_donne_deux_liens_qui_se_parlent() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme(&a, &b, ALPN_TEST).await;
        assert_eq!(la.remote_id(), b.id());
        assert_eq!(lb.remote_id(), a.id());
        la.send_datagram(b"ping").unwrap();
        let d = tokio::time::timeout(Duration::from_secs(5), lb.read_datagram()).await.unwrap().unwrap();
        assert_eq!(&d[..], b"ping");
        a.close().await;
        b.close().await;
    }

    // --- Couche 6 : cellules et trafic de couverture sur une vraie connexion.

    fn rythme_court(active: bool) -> Rythme {
        Rythme {
            creneau: Duration::from_millis(20),
            duree: Duration::from_millis(500),
            alea: Duration::ZERO,
            trou: Duration::from_secs(30),
            active: Box::leak(Box::new(std::sync::atomic::AtomicBool::new(active))),
        }
    }

    fn compte(c: &std::sync::atomic::AtomicU64) -> u64 {
        c.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Boucle de réception réduite à l'essentiel : les trames portées par les cellules, dans l'ordre.
    fn recevoir_les_trames(lien: &Lien) -> tokio::sync::mpsc::UnboundedReceiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let lien = lien.clone();
        tokio::spawn(async move {
            while let Ok((s, mut r)) = lien.accept_bi().await {
                let (lien, tx) = (lien.clone(), tx.clone());
                tokio::spawn(async move {
                    let mut kind = [0u8; 1];
                    if r.read_exact(&mut kind).await.is_err() || kind[0] != cadence::KIND_CELLULE {
                        return;
                    }
                    if let Some((trames, _ordre)) = lien.recevoir_cellule(s, &mut r).await {
                        for t in trames {
                            let _ = tx.send(t.to_vec());
                        }
                    }
                });
            }
        });
        rx
    }

    async fn fermeture_expliquee(l: &Lien) -> &'static str {
        tokio::time::timeout(Duration::from_secs(10), l.closed()).await.expect("lien jamais fermé");
        l.coupure_expliquee().expect("la coupure doit être expliquée")
    }

    /// L'aide des tests du masque : deux liens sur les identités permanentes, chacun voit l'autre.
    #[tokio::test]
    async fn p9_relier_identifie_donne_deux_liens_identifies() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_identifie(&a, &b, ALPN_TEST).await;
        assert_eq!(la.mode(), Mode::Identifie);
        assert_eq!(lb.mode(), Mode::Identifie);
        assert_eq!(la.remote_id(), b.id());
        assert_eq!(lb.remote_id(), a.id());
        la.close(VarInt::from_u32(0), b"fin");
        a.close().await;
        b.close().await;
    }

    /// Les trames arrivent entières et dans l'ordre. Celui qui n'écrit pas couvre son sens : des
    /// cellules partent aussi de chez lui, toutes vides. Et la couverture s'arrête d'elle-même.
    #[tokio::test]
    async fn p8_les_messages_passent_par_les_cellules_sur_vraie_connexion() {
        let (a, b) = (point().await, point().await);
        let couvert = Rythme { duree: Duration::from_secs(3), ..rythme_court(true) }; // assez de créneaux même sur un PC chargé
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), couvert).await;
        let (mut chez_b, _chez_a) = (recevoir_les_trames(&lb), recevoir_les_trames(&la));
        let envoyees = [vec![7u8; 5_000], b"salut".to_vec(), Vec::new(), vec![9u8; 1_016]];
        for t in &envoyees {
            la.envoyer_trame(t, true).await.unwrap();
        }
        for t in &envoyees {
            let recue = tokio::time::timeout(Duration::from_secs(10), chez_b.recv()).await.expect("trame jamais arrivée").unwrap();
            assert_eq!(&recue, t);
        }
        lb.noter_conversation();
        jusqua("des cellules de celui qui n'écrit pas", || compte(&lb.cadence().parties) >= 5).await;
        assert_eq!(compte(&lb.cadence().parties), compte(&lb.cadence().leurres), "il n'émet que des leurres");
        jusqua("un leurre de celui qui écrit", || compte(&la.cadence().leurres) >= 1).await;
        // La couverture s'arrête : plus une cellule pendant vingt créneaux.
        let total = || compte(&la.cadence().parties) + compte(&lb.cadence().parties);
        let (mut vu, mut depuis) = (total(), std::time::Instant::now());
        jusqua("la fin de la couverture", || {
            if total() != vu {
                (vu, depuis) = (total(), std::time::Instant::now());
            }
            depuis.elapsed() > Duration::from_millis(400)
        })
        .await;
        assert!(la.coupure_expliquee().is_none() && lb.coupure_expliquee().is_none());
        a.close().await;
        b.close().await;
    }

    /// Une cellule que le pair refuse (époque effacée, en-tête trop lent) ne lui parviendra pas, et
    /// les messages suivants resteraient bloqués derrière elle : le lien se ferme, et les deux côtés
    /// disent pourquoi. Jamais de message perdu en silence.
    #[tokio::test]
    async fn p8_une_cellule_refusee_par_le_pair_ferme_le_lien_et_le_dit() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
        let chez_b = lb.connexion().clone();
        tokio::spawn(async move {
            // Ce que fait `accept_bi` devant une époque qu'il ne connaît plus.
            let (mut s, mut r) = chez_b.accept_bi().await.unwrap();
            let _ = r.stop(CODE_EPOQUE_REFUSEE);
            let _ = s.reset(CODE_EPOQUE_REFUSEE);
        });
        la.envoyer_trame(b"jamais lu", true).await.expect("remis au réseau");
        for l in [&la, &lb] {
            let texte = fermeture_expliquee(l).await;
            assert!(texte.contains("dans l'ordre"), "{texte}");
        }
        assert!(la.envoyer_trame(b"apres", true).await.is_err(), "un envoi sur un lien fermé doit échouer");
        a.close().await;
        b.close().await;
    }

    /// Un message est reçu quand l'application du pair en a lu la dernière cellule et toutes celles d'avant, pas quand il est
    /// parti. La liaison tombe d'ici là : l'expéditeur sait qu'il ne sait pas.
    #[tokio::test]
    async fn un_message_n_est_recu_que_lu_en_entier() {
        let (a, b) = (point().await, point().await);
        for (lues, fermee, attendu) in [(3, false, Some(true)), (3, true, Some(true)), (2, false, None), (2, true, Some(false)), (0, true, Some(false))] {
            let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
            let chez_a = la.clone();
            let mut envoi = tokio::spawn(async move { chez_a.envoyer_trame_lue(&vec![3u8; 2 * cadence::CHARGE_MAX + 10], true).await });
            let mut flux = vec![];
            while flux.len() < 3 {
                flux.push(lb.connexion().accept_bi().await.unwrap());
            }
            // La dernière d'abord : lue seule, elle ne dit rien des autres.
            for (s, r) in flux.iter_mut().rev().take(lues) {
                assert!(!envoi.is_finished());
                r.read_to_end(4 * CELLULE).await.unwrap();
                s.finish().unwrap();
                s.stopped().await.unwrap(); // la réponse est chez l'expéditeur
            }
            if fermee {
                lb.close(0u32.into(), b"fin");
            }
            let issue = tokio::time::timeout(Duration::from_millis(1500), &mut envoi).await.ok().map(|r| r.unwrap().unwrap());
            assert_eq!(issue, attendu, "{lues} cellules lues, fermée : {fermee}");
            envoi.abort();
        }
        // Un flux ordinaire (image) : reçu par le PC du pair, refusé par son application, ou liaison coupée avant.
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
        let (mut w, _r) = la.open_bi().await.unwrap();
        w.write_all(b"image").await.unwrap();
        w.flush().await.unwrap();
        lb.accept_bi().await.unwrap().1.refuser();
        assert_eq!(w.recue().await, Err("image refusée par son application"));
        for coupee in [false, true] {
            let (mut w, _r) = la.open_bi().await.unwrap();
            w.write_all(b"image").await.unwrap();
            w.shutdown().await.unwrap();
            if coupee {
                la.close(0u32.into(), b"fin");
            }
            assert_eq!(w.arrive().await, !coupee);
            assert_eq!(w.recue().await, Ok(!coupee));
        }
        a.close().await;
        b.close().await;
    }

    /// Une cellule rejouée (même numéro), ou suivie d'octets en trop : le lien se ferme et le dit.
    #[tokio::test]
    async fn p8_une_cellule_en_double_ou_mal_terminee_ferme_le_lien() {
        for en_trop in [false, true] {
            let (a, b) = (point().await, point().await);
            let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
            let mut chez_b = recevoir_les_trames(&lb);
            let mut cellule = vec![0u8; CELLULE];
            cellule[0] = cadence::KIND_CELLULE;
            cellule[6] = 5; // numéro 0, cinq octets de charge : une trame d'un octet, « x »
            cellule[7..12].copy_from_slice(&[0, 0, 0, 1, b'x']);
            for tour in 0..2 {
                if let Ok((mut s, _r)) = la.open_bi().await {
                    let _ = s.write_all(&cellule).await;
                    if en_trop {
                        let _ = s.write_all(b"!").await;
                    }
                    let _ = s.shutdown().await;
                }
                if tour == 0 && !en_trop {
                    let recue = tokio::time::timeout(Duration::from_secs(10), chez_b.recv()).await.expect("la première cellule est valable").unwrap();
                    assert_eq!(recue, b"x");
                }
            }
            for l in [&la, &lb] {
                fermeture_expliquee(l).await;
            }
            assert!(chez_b.recv().await.is_none(), "rien d'autre ne doit être livré (octets en trop : {en_trop})");
            a.close().await;
            b.close().await;
        }
    }

    /// La tâche d'envoi tient la connexion : couverture en cours ou non, elle s'arrête avec le
    /// dernier `Lien`, sinon une connexion abandonnée continuerait d'émettre des leurres.
    #[tokio::test]
    async fn p8_lacher_les_liens_arrete_la_couverture_et_ferme_la_connexion() {
        let (a, b) = (point().await, point().await);
        let long = Rythme { duree: Duration::from_secs(600), ..rythme_court(true) };
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), long).await;
        let _chez_b = recevoir_les_trames(&lb);
        la.envoyer_trame(b"un mot", true).await.unwrap();
        jusqua("la couverture", || compte(&la.cadence().leurres) >= 3).await;
        drop(la);
        let fin = tokio::time::timeout(Duration::from_secs(10), lb.closed()).await.expect("connexion jamais fermée après l'abandon de tous les liens");
        // Fermée par celui qui l'abandonne. Tenue par une tâche restée en vie, c'est `lb` qui conclurait à une panne.
        assert!(matches!(fin, ConnectionError::ApplicationClosed(_)), "{fin:?}");
        a.close().await;
        b.close().await;
    }

    /// Un pas du ratchet se voit sur la ligne. S'il ne suivait que les vrais messages, il les
    /// trahirait sous la couverture : les leurres comptent comme du trafic, émis et reçus.
    #[tokio::test]
    async fn p8_les_leurres_comptent_comme_du_trafic_pour_le_ratchet() {
        let (a, b) = (point().await, point().await);
        let reg = Reglages { rythme: Duration::from_millis(150), grace: Duration::from_secs(60), delai_controle: Duration::from_secs(30) };
        let long = Rythme { duree: Duration::from_secs(600), ..rythme_court(true) };
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reg, long).await;
        let (_chez_b, _chez_a) = (recevoir_les_trames(&lb), recevoir_les_trames(&la));
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!((la.epoque(), lb.epoque()), (0, 0), "session muette : aucun pas");
        la.noter_conversation();
        jusqua("des pas sous la seule couverture", || la.epoque() >= 3 && lb.epoque() >= 3).await;
        assert_eq!(compte(&la.cadence().parties), compte(&la.cadence().leurres), "seuls des leurres sont partis");
        assert_eq!(compte(&lb.cadence().parties), 0, "le pair n'a rien émis : ses pas viennent des leurres reçus");
        la.close(VarInt::from_u32(0), b"fin");
        a.close().await;
        b.close().await;
    }

    /// QUIC annonce un flux dont le premier paquet s'est perdu dès qu'un plus récent arrive : son en-tête
    /// suit quand le réseau revient, bien après 5 s. Le refuser entre-temps couperait la session.
    #[tokio::test]
    async fn p8_un_flux_dont_l_en_tete_tarde_est_attendu() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
        let (perdu, _r) = la.connexion().open_bi().await.unwrap();
        let (mut suivant, _r2) = la.open_bi().await.unwrap();
        suivant.write_all(b"2").await.unwrap();
        suivant.shutdown().await.unwrap();
        let premier = tokio::spawn(async move {
            let (_s, mut r) = lb.accept_bi().await.unwrap();
            let mut o = [0u8; 1];
            r.read_exact(&mut o).await.unwrap();
            o[0]
        });
        tokio::time::sleep(Duration::from_secs(6)).await;
        let mut perdu = envoi_ouvert(&la.session.ratchet.epoques().emission(), perdu);
        let _ = perdu.write_all(b"1").await;
        let _ = perdu.shutdown().await;
        assert_eq!(tokio::time::timeout(Duration::from_secs(10), premier).await.expect("rien reçu").unwrap(), b'1', "le flux en retard a été refusé");
        a.close().await;
        b.close().await;
    }

    /// Une cellule que le pair n'a pas lue retient les places de celles d'après, même lues : il n'en voit
    /// jamais arriver une à plus de `FENETRE` de celle qui lui manque (`AVANCE_MAX` serait une faute).
    #[tokio::test]
    async fn p8_jamais_plus_d_une_fenetre_d_avance_sur_la_cellule_qui_manque() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
        let long = vec![3u8; 3 * cadence::FENETRE * cadence::CHARGE_MAX];
        let envoi = tokio::spawn(async move { la.envoyer_trame(&long, false).await });
        let (mut perdue, mut lues) = (None, 0);
        while let Ok(Ok((mut s, mut r))) = tokio::time::timeout(Duration::from_secs(2), lb.connexion().accept_bi()).await {
            if perdue.is_none() {
                perdue = Some((s, r));
                continue;
            }
            r.read_to_end(4 * CELLULE).await.unwrap();
            s.finish().unwrap();
            lues += 1;
        }
        assert_eq!(lues, cadence::FENETRE - 1, "cellules parties après celle qui manque");
        envoi.abort();
        a.close().await;
        b.close().await;
    }

    /// Plus de cellules que la fenêtre d'émission : le pair rend chaque place en fermant son sens du
    /// flux, sinon l'envoi resterait bloqué après `FENETRE` cellules.
    #[tokio::test]
    async fn p8_plus_de_cellules_que_la_fenetre_passent() {
        let (a, b) = (point().await, point().await);
        let (la, lb) = relier_anonyme_au_rythme(&a, &b, ALPN_TEST, reglages(3_600_000), rythme_court(false)).await;
        let mut chez_b = recevoir_les_trames(&lb);
        let long = vec![3u8; 3 * cadence::FENETRE * cadence::CHARGE_MAX];
        tokio::time::timeout(Duration::from_secs(20), la.envoyer_trame(&long, false)).await.expect("envoi bloqué par la fenêtre").unwrap();
        let recue = tokio::time::timeout(Duration::from_secs(10), chez_b.recv()).await.expect("trame jamais arrivée").unwrap();
        assert_eq!(recue, long);
        a.close().await;
        b.close().await;
    }
}
