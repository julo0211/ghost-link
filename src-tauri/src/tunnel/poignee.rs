//! Poignée de main du tunnel v1 (couches 2 et 8). Référence : `docs/securite/tunnel-v1.md`.
//!
//! Générique sur `AsyncRead` / `AsyncWrite` : testée sur `tokio::io::duplex`, utilisée sur le
//! premier flux bidirectionnel QUIC de chaque connexion. Trame : `[type u8][longueur u32 BE]
//! [charge]`, longueur bornée par type AVANT toute allocation.
//!
//! Les secrets d'appairage sont désignés par une empreinte (16 octets) et non par leur numéro
//! d'époque : deux sessions conclues d'un seul côté à la même époque donnent deux `S(e+1)`
//! différents, et un numéro seul ferait choisir deux secrets distincts aux deux pairs, pour
//! toujours.

#![cfg_attr(not(test), forbid(unsafe_code))]

use crate::crypto::codec::{Ecrivain, Lecteur};
use crate::crypto::identite::{h_mceliece, IdentitePq, Paquet, TAILLE_MAX_PAQUET};
use crate::crypto::kem::{self, frodo, mceliece, mlkem, x25519};
use crate::crypto::{alea, kdf, sig, Secret};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const VERSION: u8 = 1;
pub(crate) const DELAI: Duration = Duration::from_secs(30);
/// Étiquette de l'exporteur TLS (RFC 8446 §7.5) ; le contexte est l'ALPN.
pub(crate) const LABEL_EXPORTEUR: &[u8] = b"EXPORTER-ghost-link/tunnel/v1";
pub(crate) const TAILLE_EXPORTEUR: usize = 64;

const T_SALUT: u8 = 1;
const T_PAQUET: u8 = 2;
const T_M1: u8 = 3;
const T_M2: u8 = 4;
const T_M3: u8 = 5;
const T_REFUS: u8 = 6;

/// Borne d'un champ de KEM (les décodeurs vérifient ensuite la longueur exacte).
const MAX_CHAMP_KEM: usize = 32 * 1024;
/// L'initiateur propose tous les secrets d'appairage qu'il garde (voir `appairage::avancer`).
const MAX_PSK_PROPOSES: usize = super::appairage::PSK_GARDES;

pub(crate) fn longueur_max(t: u8) -> Option<usize> {
    Some(match t {
        T_SALUT | T_REFUS => 256,
        T_PAQUET => 1_200_000,
        T_M1 | T_M2 => 64 * 1024,
        T_M3 => 16 * 1024,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Les deux pairs sur leur identité permanente : paquets, McEliece, signatures, PSK si appairés.
    Identifie,
    /// Une extrémité sur son identité éphémère : KEM éphémères + exporteur, confirmés par MAC.
    Anonyme,
    /// Appairage en personne : le secret du code sert de PSK.
    Appairage,
}

impl Mode {
    /// Nom donné à l'interface.
    pub(crate) fn nom(self) -> &'static str {
        match self {
            Self::Identifie => "identifie",
            Self::Anonyme => "anonyme",
            Self::Appairage => "appairage",
        }
    }

    fn octet(self) -> u8 {
        match self {
            Self::Identifie => 0,
            Self::Anonyme => 1,
            Self::Appairage => 2,
        }
    }

    fn depuis(o: u8) -> Option<Self> {
        Some(match o {
            0 => Self::Identifie,
            1 => Self::Anonyme,
            2 => Self::Appairage,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Initiateur,
    Repondeur,
}

/// Secret d'appairage détenu pour un pair, à une époque donnée.
pub(crate) struct Psk {
    pub(crate) epoque: u64,
    pub(crate) secret: Secret<32>,
}

impl Clone for Psk {
    fn clone(&self) -> Self {
        Self { epoque: self.epoque, secret: Secret::depuis(self.secret.octets()).expect("32 octets") }
    }
}

/// Secret que le répondeur retient parmi ceux que l'initiateur propose : le commun de plus grande
/// époque, à égalité le plus petit identifiant. Le choix ne dépend que de l'INTERSECTION des deux
/// listes (l'initiateur propose tout ce qu'il garde) : des sessions concurrentes, dans un sens ou
/// dans l'autre, retiennent le même secret, ce qui garde les deux côtés synchronisés (voir
/// `appairage::avancer`).
pub(crate) fn choisir_psk<'a>(proposes: &[[u8; 16]], tenus: &'a [Psk]) -> Option<&'a Psk> {
    tenus
        .iter()
        .map(|p| (p, id_psk(&p.secret)))
        .filter(|(_, id)| proposes.contains(id))
        .max_by(|(a, id_a), (b, id_b)| a.epoque.cmp(&b.epoque).then_with(|| id_b.cmp(id_a)))
        .map(|(p, _)| p)
}

/// Empreinte publique d'un secret d'appairage (fonction à sens unique du secret).
pub(crate) fn id_psk(s: &Secret<32>) -> [u8; 16] {
    let m = kdf::mac("tunnel/v1/psk-id", s.octets(), &[]);
    m[..16].try_into().expect("32 octets")
}

/// Paquet vérifié d'un pair et sa clé publique McEliece.
#[derive(Clone)]
pub(crate) struct PaquetPair {
    pub(crate) paquet: Paquet,
    pub(crate) mceliece: Arc<[u8]>,
}

impl std::fmt::Debug for PaquetPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PaquetPair({})", crate::crypto::identite::afficher_empreinte(&self.paquet.empreinte()))
    }
}

/// Ce que l'on sait du pair avant la connexion (clé : son identifiant iroh authentifié par TLS).
#[derive(Default)]
pub(crate) struct Connaissance {
    pub(crate) paquet: Option<PaquetPair>,
    pub(crate) racine_epinglee: Option<[u8; sig::TAILLE_RACINE_PUBLIQUE]>,
    /// Secrets d'appairage détenus, du plus récent au plus ancien. Non vide = appairé.
    pub(crate) psk: Vec<Psk>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Politique {
    /// « N'accepter que les amis appairés » (côté répondeur ; l'appairage reste possible).
    pub(crate) appaires_seulement: bool,
}

pub(crate) struct Contexte<'a> {
    pub(crate) role: Role,
    pub(crate) alpn: &'a [u8],
    pub(crate) id_local: [u8; 32],
    pub(crate) id_distant: [u8; 32],
    pub(crate) exporteur: &'a Secret<TAILLE_EXPORTEUR>,
    /// Point d'accès éphémère : toujours anonyme.
    pub(crate) ephemere: bool,
    /// Absente sur le point d'accès permanent = coffre verrouillé : refus.
    pub(crate) identite: Option<&'a IdentitePq>,
    pub(crate) connu: &'a Connaissance,
    pub(crate) politique: Politique,
    /// Initiateur : le secret du code saisi (demande le mode appairage). Répondeur : le secret
    /// du code affiché pour CE pair, s'il y en a un en attente.
    pub(crate) appairage: Option<&'a Secret<32>>,
}

/// Clés de la session, du point de vue de celui qui les détient.
pub(crate) struct Cles {
    /// Racine `R0` du ratchet (couche 3) : les clés de trafic de chaque époque en dérivent.
    /// `Lien` la prend (`take`) : elle ne doit pas survivre dans l'`Issue` gardée par l'appelant.
    pub(crate) racine: Option<Secret<64>>,
    /// Secret propre à cette session. Aucun usage aujourd'hui : le masque jetable ne dépend d'aucun secret du tunnel.
    pub(crate) exporteur: Secret<64>,
    /// `S(e+1)` si la session a utilisé `S(e)`.
    pub(crate) psk_suivant: Secret<32>,
    /// Identifiant public de la session (début de la transcription finale).
    pub(crate) id_session: [u8; 32],
}

impl Cles {
    fn deriver(role: Role, k: &Secret<64>, th: &[u8; 128]) -> Self {
        let d32 = |etiquette: &str| {
            let mut s = Secret::<32>::zero();
            kdf::deriver(etiquette, th, &[&k.octets()[..]], s.octets_mut());
            s
        };
        let psk_suivant = d32("tunnel/v1/cle/psk-suivant");
        let d64 = |etiquette: &str| {
            let mut s = Secret::<64>::zero();
            kdf::deriver(etiquette, th, &[&k.octets()[..]], s.octets_mut());
            s
        };
        // Les clés de sens viennent de la racine, par époque (`ratchet::ClesEpoque`) : le rôle n'y
        // entre plus ici.
        let _ = role;
        Self { racine: Some(d64("tunnel/v1/cle/racine")), exporteur: d64("tunnel/v1/cle/exporteur"), psk_suivant, id_session: th[..32].try_into().expect("128 octets") }
    }
}

/// Issue d'une poignée de main réussie.
pub(crate) struct Issue {
    pub(crate) mode: Mode,
    pub(crate) cles: Cles,
    /// Paquet reçu pendant CETTE poignée de main (à mettre en cache).
    pub(crate) paquet_recu: Option<PaquetPair>,
    /// Racine du pair (modes identifié et appairage).
    pub(crate) racine_pair: Option<[u8; sig::TAILLE_RACINE_PUBLIQUE]>,
    /// À épingler : premier contact (TOFU) ou appairage (qui fait foi et remplace l'épingle).
    pub(crate) epingler: bool,
    /// L'appairage a remplacé une racine épinglée différente (à signaler à l'utilisateur).
    pub(crate) racine_remplacee: bool,
    /// Copie du PSK utilisé (époque 0 = secret du code d'appairage) : `appairage::avancer` le
    /// réinsère même si une session concurrente l'a déjà évincé.
    pub(crate) psk_utilise: Option<Psk>,
    /// Pair jamais rencontré : rien n'est retenu tant que l'utilisateur n'a pas accepté sa demande
    /// (`Securite::retenir_accepte`).
    pub(crate) en_attente: bool,
    /// Pourquoi le trousseau n'a pas retenu cette issue (coffre non réécrit, trousseau plein…).
    pub(crate) non_retenu: Option<String>,
}

#[derive(Debug)]
pub(crate) enum ErreurPoignee {
    /// Le pair a refusé ; motif tel qu'il l'a envoyé (filtré en ASCII imprimable).
    RefusDuPair(String),
    /// Nous avons refusé (le motif est envoyé au pair, au mieux).
    Refuse(&'static str),
    /// La racine du pair n'est pas celle épinglée : refusé. Le nouveau paquet sert à montrer la
    /// nouvelle empreinte, que l'utilisateur acceptera explicitement ou non.
    CleChangee(Box<PaquetPair>),
    Io(std::io::Error),
    Delai,
}

impl From<std::io::Error> for ErreurPoignee {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl ErreurPoignee {
    /// Motif court (journal, raison de fermeture QUIC).
    pub(crate) fn motif(&self) -> String {
        match self {
            Self::RefusDuPair(m) => format!("refus-du-pair:{m}"),
            Self::Refuse(m) => (*m).to_string(),
            Self::CleChangee(_) => "cle-changee".into(),
            Self::Io(e) => format!("io:{e}"),
            Self::Delai => "delai".into(),
        }
    }
}

pub(crate) struct Salut {
    mode: Mode,
    h_mon: [u8; 32],
    h_ton: [u8; 32],
    nonce: [u8; 32],
    psk: Vec<[u8; 16]>,
}

impl Salut {
    pub(crate) fn encoder(&self) -> Vec<u8> {
        let mut e = Ecrivain::new();
        e.u8(VERSION).u8(self.mode.octet()).octets(&self.h_mon).octets(&self.h_ton).octets(&self.nonce);
        e.u8(u8::try_from(self.psk.len()).expect("au plus MAX_PSK_PROPOSES"));
        for id in &self.psk {
            e.octets(id);
        }
        e.fin().to_vec()
    }

    /// La version est lue AVANT le reste : une version future peut changer tout le format.
    pub(crate) fn decoder(b: &[u8]) -> Result<Self, &'static str> {
        let mut l = Lecteur::new(b);
        if l.u8() != Some(VERSION) {
            return Err("version");
        }
        let mode = l.u8().and_then(Mode::depuis).ok_or("mode")?;
        let (Some(h_mon), Some(h_ton), Some(nonce), Some(n)) = (l.tableau(), l.tableau(), l.tableau(), l.u8()) else {
            return Err("format");
        };
        if usize::from(n) > MAX_PSK_PROPOSES {
            return Err("format");
        }
        let psk = (0..n).map(|_| l.tableau::<16>()).collect::<Option<Vec<_>>>().ok_or("format")?;
        if !l.fini() {
            return Err("format");
        }
        Ok(Self { mode, h_mon, h_ton, nonce, psk })
    }
}

/// Transcription : chaque message compte par son empreinte ; `th` les lie aux deux identifiants
/// iroh (authentifiés par TLS) et à l'ALPN.
struct Transcription {
    alpn: Vec<u8>,
    id_i: [u8; 32],
    id_r: [u8; 32],
    entrees: Vec<[u8; 128]>,
}

impl Transcription {
    fn new(alpn: &[u8], id_i: [u8; 32], id_r: [u8; 32]) -> Self {
        Self { alpn: alpn.to_vec(), id_i, id_r, entrees: Vec::new() }
    }

    fn entree(t: u8, charge: &[u8]) -> [u8; 128] {
        kdf::empreinte(&[&[t], charge])
    }

    fn ajouter(&mut self, t: u8, charge: &[u8]) {
        self.entrees.push(Self::entree(t, charge));
    }

    fn calculer(&self, provisoire: Option<[u8; 128]>) -> [u8; 128] {
        let mut m: Vec<&[u8]> = vec![b"tunnel/v1/transcription", &self.alpn, &self.id_i, &self.id_r];
        m.extend(self.entrees.iter().map(|e| &e[..]));
        if let Some(p) = &provisoire {
            m.push(p);
        }
        kdf::empreinte(&m)
    }

    fn th(&self) -> [u8; 128] {
        self.calculer(None)
    }

    /// `th` avec un message de plus, sans l'ajouter (le corps de M2, que R signe).
    fn th_avec(&self, t: u8, charge: &[u8]) -> [u8; 128] {
        self.calculer(Some(Self::entree(t, charge)))
    }
}

async fn ecrire_trame<W: AsyncWrite + Unpin>(w: &mut W, t: u8, charge: &[u8]) -> std::io::Result<()> {
    let n = u32::try_from(charge.len()).map_err(std::io::Error::other)?;
    let mut entete = [0u8; 5];
    entete[0] = t;
    entete[1..].copy_from_slice(&n.to_be_bytes());
    w.write_all(&entete).await?;
    w.write_all(charge).await?;
    w.flush().await
}

/// Lit la trame attendue ; un REFUS du pair devient `RefusDuPair`. Une autre trame est refusée sur son type,
/// avant sa longueur : un PAQUET annoncé à qui attend un SALUT faisait réserver 1,2 Mo.
pub(crate) async fn attendre<R: AsyncRead + Unpin>(r: &mut R, attendu: u8) -> Result<Vec<u8>, ErreurPoignee> {
    let t = r.read_u8().await?;
    let max = longueur_max(t).filter(|_| t == attendu || t == T_REFUS).ok_or(ErreurPoignee::Refuse("format"))?;
    let n = r.read_u32().await? as usize;
    if n > max {
        return Err(ErreurPoignee::Refuse("format"));
    }
    let mut v = vec![0u8; n];
    r.read_exact(&mut v).await?;
    if t == T_REFUS {
        let motif: String = String::from_utf8_lossy(&v).chars().filter(|c| c.is_ascii_graphic()).take(64).collect();
        return Err(ErreurPoignee::RefusDuPair(motif));
    }
    Ok(v)
}

/// Envoie REFUS (au mieux) et rend l'erreur correspondante.
async fn refuser<W: AsyncWrite + Unpin>(w: &mut W, motif: &'static str) -> ErreurPoignee {
    let _ = ecrire_trame(w, T_REFUS, motif.as_bytes()).await;
    ErreurPoignee::Refuse(motif)
}

/// Lit la trame attendue ; une trame locale invalide est aussi signalée au pair.
async fn lire<S: AsyncWrite + Unpin, R: AsyncRead + Unpin>(w: &mut S, r: &mut R, attendu: u8) -> Result<Vec<u8>, ErreurPoignee> {
    match attendre(r, attendu).await {
        Ok(c) => Ok(c),
        Err(ErreurPoignee::Refuse(m)) => Err(refuser(w, m).await),
        Err(e) => Err(e),
    }
}

fn alea32() -> [u8; 32] {
    let mut n = [0u8; 32];
    alea::remplir(&mut n);
    n
}

fn encoder_paquet(identite: &IdentitePq) -> Vec<u8> {
    let mut e = Ecrivain::new();
    e.lp32(identite.paquet().octets()).lp32(identite.mceliece_pk());
    e.fin().to_vec()
}

/// Vérifie un PAQUET reçu : signature de la racine, identifiant iroh = celui authentifié par TLS,
/// empreinte annoncée dans le SALUT, clé McEliece engagée par le paquet.
pub(crate) fn verifier_paquet(charge: &[u8], h_annonce: &[u8; 32], id_iroh: &[u8; 32]) -> Option<PaquetPair> {
    let mut l = Lecteur::new(charge);
    let paquet = Paquet::decoder(l.lp32(TAILLE_MAX_PAQUET)?)?;
    let mc = l.lp32(mceliece::TAILLE_PUBLIQUE)?;
    let ok = l.fini() && mc.len() == mceliece::TAILLE_PUBLIQUE && paquet.id_iroh == *id_iroh && paquet.h() == *h_annonce && paquet.h_mceliece == h_mceliece(mc);
    ok.then(|| PaquetPair { paquet, mceliece: Arc::from(mc) })
}

/// Paquet du pair retenu pour la session : (paquet, reçu maintenant, à épingler, racine remplacée).
type Retenu = (PaquetPair, bool, bool, bool);

/// Épinglage : premier contact = TOFU ; appairage = fait foi ; sinon la racine doit être celle
/// épinglée.
fn controler_pair(mode: Mode, pair: Option<PaquetPair>, recu: bool, connu: &Connaissance) -> Result<Retenu, ErreurPoignee> {
    let pair = pair.ok_or(ErreurPoignee::Refuse("paquet-invalide"))?;
    let (epingler, remplacee) = match (connu.racine_epinglee, mode) {
        (None, _) => (true, false),
        (Some(r), Mode::Appairage) => (true, r != pair.paquet.racine),
        (Some(r), _) if r == pair.paquet.racine => (false, false),
        (Some(_), _) => return Err(ErreurPoignee::CleChangee(Box::new(pair))),
    };
    Ok((pair, recu, epingler, remplacee))
}

/// Clé de session et clés de confirmation, liées à `th2` (transcription jusqu'au corps de M2).
struct Session {
    k: Secret<64>,
    conf_r: Secret<32>,
    conf_i: Secret<32>,
}

/// Ordre des secrets (contrat) : X25519, ML-KEM, FrodoKEM, McEliece→R, McEliece→I, PSK,
/// exporteur TLS. Absents (anonyme, pas de PSK) = chaînes vides, encodées avec leur longueur.
fn session(th2: &[u8; 128], secrets: [&[u8]; 7]) -> Session {
    let k = kem::combiner("tunnel/v1/session", &[&th2[..]], &secrets);
    let conf = |etiquette: &str| {
        let mut s = Secret::<32>::zero();
        kdf::deriver(etiquette, th2, &[&k.octets()[..]], s.octets_mut());
        s
    };
    let (conf_r, conf_i) = (conf("tunnel/v1/confirmation-r"), conf("tunnel/v1/confirmation-i"));
    Session { k, conf_r, conf_i }
}

fn octets_ou_vide<const N: usize>(s: &Option<Secret<N>>) -> &[u8] {
    s.as_ref().map_or(&[], |x| &x.octets()[..])
}

pub(crate) struct M1Lu<'a> {
    pub(crate) x: [u8; 32],
    pub(crate) ek_mlkem: &'a [u8],
    pub(crate) pk_frodo: &'a [u8],
    pub(crate) ct_mc: &'a [u8],
}

pub(crate) fn lire_m1(m1: &[u8]) -> Option<M1Lu<'_>> {
    let mut l = Lecteur::new(m1);
    let x = l.lp32(32)?.try_into().ok()?;
    let lu = M1Lu { x, ek_mlkem: l.lp32(MAX_CHAMP_KEM)?, pk_frodo: l.lp32(MAX_CHAMP_KEM)?, ct_mc: l.lp32(MAX_CHAMP_KEM)? };
    l.fini().then_some(lu)
}

pub(crate) struct M2Lu<'a> {
    pub(crate) x: [u8; 32],
    pub(crate) ct_mlkem: &'a [u8],
    pub(crate) ct_frodo: &'a [u8],
    pub(crate) ct_mc: &'a [u8],
    /// Longueur du corps (ce que R a signé).
    pub(crate) corps: usize,
    pub(crate) signature: &'a [u8],
    pub(crate) mac: [u8; 32],
}

pub(crate) fn lire_m2(m2: &[u8]) -> Option<M2Lu<'_>> {
    let mut l = Lecteur::new(m2);
    let x = l.lp32(32)?.try_into().ok()?;
    let (ct_mlkem, ct_frodo, ct_mc) = (l.lp32(MAX_CHAMP_KEM)?, l.lp32(MAX_CHAMP_KEM)?, l.lp32(MAX_CHAMP_KEM)?);
    let corps = m2.len() - l.reste();
    let signature = l.lp32(sig::TAILLE_SIGNATURE)?;
    let mac = l.tableau()?;
    l.fini().then_some(M2Lu { x, ct_mlkem, ct_frodo, ct_mc, corps, signature, mac })
}

pub(crate) fn lire_m3(m3: &[u8]) -> Option<(&[u8], [u8; 32])> {
    let mut l = Lecteur::new(m3);
    let signature = l.lp32(sig::TAILLE_SIGNATURE)?;
    let mac = l.tableau()?;
    l.fini().then_some((signature, mac))
}

/// Poignée de main complète, bornée par `delai`.
pub(crate) async fn negocier<S, R>(w: &mut S, r: &mut R, ctx: &Contexte<'_>, delai: Duration) -> Result<Issue, ErreurPoignee>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let travail = async {
        match ctx.role {
            Role::Initiateur => initiateur(w, r, ctx).await,
            Role::Repondeur => repondeur(w, r, ctx).await,
        }
    };
    tokio::time::timeout(delai, travail).await.unwrap_or(Err(ErreurPoignee::Delai))
}

fn issue(mode: Mode, cles: Cles, retenu: Option<Retenu>, psk_utilise: Option<Psk>) -> Issue {
    match retenu {
        Some((p, recu, epingler, racine_remplacee)) => Issue {
            mode,
            cles,
            racine_pair: Some(p.paquet.racine),
            paquet_recu: recu.then_some(p),
            epingler,
            racine_remplacee,
            psk_utilise,
            en_attente: false,
            non_retenu: None,
        },
        None => Issue { mode, cles, paquet_recu: None, racine_pair: None, epingler: false, racine_remplacee: false, psk_utilise, en_attente: false, non_retenu: None },
    }
}

async fn initiateur<S, R>(w: &mut S, r: &mut R, ctx: &Contexte<'_>) -> Result<Issue, ErreurPoignee>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut tr = Transcription::new(ctx.alpn, ctx.id_local, ctx.id_distant);
    let mode = if ctx.ephemere {
        Mode::Anonyme
    } else if ctx.appairage.is_some() {
        Mode::Appairage
    } else {
        Mode::Identifie
    };
    if mode == Mode::Anonyme && ctx.connu.racine_epinglee.is_some() {
        return Err(refuser(w, "retrogradation").await);
    }
    let identite = match (mode, ctx.identite) {
        (Mode::Anonyme, _) => None,
        (_, Some(i)) => Some(i),
        (_, None) => return Err(refuser(w, "verrouille").await),
    };
    let proposes: Vec<(u64, &Secret<32>)> = match (mode, ctx.appairage) {
        (Mode::Appairage, Some(s)) => vec![(0, s)],
        (Mode::Identifie, _) => ctx.connu.psk.iter().take(MAX_PSK_PROPOSES).map(|p| (p.epoque, &p.secret)).collect(),
        _ => Vec::new(),
    };
    let salut_i = Salut {
        mode,
        h_mon: identite.map_or([0; 32], |i| i.paquet().h()),
        h_ton: match mode {
            Mode::Anonyme => [0; 32],
            _ => ctx.connu.paquet.as_ref().map_or([0; 32], |p| p.paquet.h()),
        },
        nonce: alea32(),
        psk: proposes.iter().map(|(_, s)| id_psk(s)).collect(),
    };
    let c = salut_i.encoder();
    ecrire_trame(w, T_SALUT, &c).await?;
    tr.ajouter(T_SALUT, &c);

    let c = lire(w, r, T_SALUT).await?;
    let salut_r = match Salut::decoder(&c) {
        Ok(s) => s,
        Err(m) => return Err(refuser(w, m).await),
    };
    tr.ajouter(T_SALUT, &c);
    let final_ = salut_r.mode;
    let transition = matches!(
        (mode, final_),
        (Mode::Identifie, Mode::Identifie | Mode::Anonyme) | (Mode::Appairage, Mode::Appairage) | (Mode::Anonyme, Mode::Anonyme)
    );
    if !transition {
        return Err(refuser(w, "mode").await);
    }
    if final_ == Mode::Anonyme && ctx.connu.racine_epinglee.is_some() {
        return Err(refuser(w, "retrogradation").await);
    }
    let psk = match salut_r.psk.as_slice() {
        [] => None,
        [id] if final_ != Mode::Anonyme => match proposes.iter().find(|(_, s)| id_psk(s) == *id) {
            Some(&(e, s)) => Some((e, s)),
            None => return Err(refuser(w, "mode").await),
        },
        _ => return Err(refuser(w, "mode").await),
    };
    if psk.is_none() && !proposes.is_empty() {
        return Err(refuser(w, "retrogradation").await);
    }

    let mut retenu = None;
    if final_ != Mode::Anonyme {
        let moi = identite.expect("identité exigée hors anonyme");
        let i_envoie = salut_r.h_ton != salut_i.h_mon;
        let r_envoie = salut_i.h_ton != salut_r.h_mon;
        if i_envoie {
            let c = encoder_paquet(moi);
            ecrire_trame(w, T_PAQUET, &c).await?;
            tr.ajouter(T_PAQUET, &c);
        }
        let pair = if r_envoie {
            let c = lire(w, r, T_PAQUET).await?;
            tr.ajouter(T_PAQUET, &c);
            match verifier_paquet(&c, &salut_r.h_mon, &ctx.id_distant) {
                Some(p) => Some(p),
                None => return Err(refuser(w, "paquet-invalide").await),
            }
        } else {
            ctx.connu.paquet.clone().filter(|p| p.paquet.h() == salut_r.h_mon && p.paquet.id_iroh == ctx.id_distant)
        };
        match controler_pair(final_, pair, r_envoie, ctx.connu) {
            Ok(x) => retenu = Some(x),
            Err(ErreurPoignee::CleChangee(p)) => {
                let _ = refuser(w, "cle-changee").await;
                return Err(ErreurPoignee::CleChangee(p));
            }
            Err(ErreurPoignee::Refuse(m)) => return Err(refuser(w, m).await),
            Err(e) => return Err(e),
        }
    }
    let anonyme = retenu.is_none();

    // M1
    let (x_eph, x_pub) = x25519::Ephemere::generer();
    let (mlkem_dk, mlkem_ek) = mlkem::generer();
    let (frodo_dk, frodo_pk) = frodo::generer();
    let (ct_mc_r, ss_mc_r) = match &retenu {
        Some((p, ..)) => match mceliece::encapsuler(&p.mceliece) {
            Some((ct, ss)) => (ct, Some(ss)),
            None => return Err(refuser(w, "paquet-invalide").await),
        },
        None => (Vec::new(), None),
    };
    let mut e = Ecrivain::new();
    e.lp32(&x_pub).lp32(&mlkem_ek).lp32(&frodo_pk).lp32(&ct_mc_r);
    let m1 = e.fin().to_vec();
    ecrire_trame(w, T_M1, &m1).await?;
    tr.ajouter(T_M1, &m1);

    // M2
    let m2 = lire(w, r, T_M2).await?;
    let Some(lu) = lire_m2(&m2) else {
        return Err(refuser(w, "format").await);
    };
    if anonyme != lu.ct_mc.is_empty() || anonyme != lu.signature.is_empty() {
        return Err(refuser(w, "format").await);
    }
    let secrets = (|| {
        let ss_x = x_eph.partager(&lu.x)?;
        let ss_mlkem = mlkem_dk.decapsuler(lu.ct_mlkem)?;
        let ss_frodo = frodo_dk.decapsuler(lu.ct_frodo)?;
        let ss_mc_i = match identite {
            Some(moi) if !anonyme => Some(moi.decapsuler_mceliece(lu.ct_mc)?),
            _ => None,
        };
        Some((ss_x, ss_mlkem, ss_frodo, ss_mc_i))
    })();
    let Some((ss_x, ss_mlkem, ss_frodo, ss_mc_i)) = secrets else {
        return Err(refuser(w, "authentification").await);
    };
    let th2 = tr.th_avec(T_M2, &m2[..lu.corps]);
    let s = session(&th2, [
        ss_x.octets(),
        ss_mlkem.octets(),
        ss_frodo.octets(),
        octets_ou_vide(&ss_mc_r),
        octets_ou_vide(&ss_mc_i),
        psk.map_or(&[][..], |(_, x)| &x.octets()[..]),
        ctx.exporteur.octets(),
    ]);
    let mac_ok = kdf::mac_egal(&kdf::mac("tunnel/v1/mac-r", s.conf_r.octets(), &[&th2[..], lu.signature]), &lu.mac);
    let sig_ok = match &retenu {
        Some((p, ..)) => p.paquet.verification().verifier("tunnel/v1/signature-r", &th2, lu.signature),
        None => true,
    };
    if !mac_ok || !sig_ok {
        return Err(refuser(w, "authentification").await);
    }
    tr.ajouter(T_M2, &m2);

    // M3
    let th3 = tr.th();
    let sig_i = match identite {
        Some(moi) if !anonyme => moi.signer("tunnel/v1/signature-i", &th3),
        _ => Vec::new(),
    };
    let mac_i = kdf::mac("tunnel/v1/mac-i", s.conf_i.octets(), &[&th3[..], &sig_i]);
    let mut e = Ecrivain::new();
    e.lp32(&sig_i).octets(&mac_i);
    let m3 = e.fin().to_vec();
    ecrire_trame(w, T_M3, &m3).await?;
    tr.ajouter(T_M3, &m3);

    let cles = Cles::deriver(Role::Initiateur, &s.k, &tr.th());
    Ok(issue(final_, cles, retenu, psk.map(|(epoque, s)| Psk { epoque, secret: Secret::depuis(s.octets()).expect("32 octets") })))
}

async fn repondeur<S, R>(w: &mut S, r: &mut R, ctx: &Contexte<'_>) -> Result<Issue, ErreurPoignee>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut tr = Transcription::new(ctx.alpn, ctx.id_distant, ctx.id_local);
    let c = lire(w, r, T_SALUT).await?;
    let salut_i = match Salut::decoder(&c) {
        Ok(s) => s,
        Err(m) => return Err(refuser(w, m).await),
    };
    tr.ajouter(T_SALUT, &c);
    // Aucun contrôle d'accès ne précède l'ALPN d'appairage, et tout ce qui y réussit est retenu
    // aussitôt : seul un appairage, donc un code affiché, peut y passer.
    if ctx.alpn == super::etat::APPAIRAGE_ALPN && salut_i.mode != Mode::Appairage {
        return Err(refuser(w, "mode").await);
    }
    let mode = match (salut_i.mode, ctx.ephemere) {
        (Mode::Anonyme, _) if !salut_i.psk.is_empty() => return Err(refuser(w, "mode").await),
        (Mode::Anonyme, _) | (Mode::Identifie, true) => Mode::Anonyme,
        (Mode::Appairage, true) => return Err(refuser(w, "appairage-impossible").await),
        (m, false) => m,
    };
    if mode == Mode::Anonyme && ctx.connu.racine_epinglee.is_some() {
        return Err(refuser(w, "retrogradation").await);
    }
    let identite = match (mode, ctx.identite) {
        (Mode::Anonyme, _) => None,
        (_, Some(i)) => Some(i),
        (_, None) => return Err(refuser(w, "verrouille").await),
    };
    let appaire = !ctx.connu.psk.is_empty();
    if ctx.politique.appaires_seulement && !appaire && mode != Mode::Appairage {
        return Err(refuser(w, "appaires-seulement").await);
    }
    let psk: Option<(u64, &Secret<32>)> = match mode {
        Mode::Anonyme => None,
        Mode::Appairage => {
            let Some(s) = ctx.appairage else {
                return Err(refuser(w, "appairage-non-attendu").await);
            };
            if salut_i.psk.as_slice() != [id_psk(s)] {
                return Err(refuser(w, "code-incorrect").await);
            }
            Some((0, s))
        }
        Mode::Identifie => match (salut_i.psk.is_empty(), appaire) {
            (true, false) => None,
            (true, true) => return Err(refuser(w, "retrogradation").await),
            (false, false) => return Err(refuser(w, "appairage-inconnu").await),
            (false, true) => match choisir_psk(&salut_i.psk, &ctx.connu.psk) {
                Some(p) => Some((p.epoque, &p.secret)),
                None => return Err(refuser(w, "appairage-desynchronise").await),
            },
        },
    };
    let salut_r = Salut {
        mode,
        h_mon: identite.map_or([0; 32], |i| i.paquet().h()),
        h_ton: match mode {
            Mode::Anonyme => [0; 32],
            _ => ctx.connu.paquet.as_ref().map_or([0; 32], |p| p.paquet.h()),
        },
        nonce: alea32(),
        psk: psk.map(|(_, s)| vec![id_psk(s)]).unwrap_or_default(),
    };
    let c = salut_r.encoder();
    ecrire_trame(w, T_SALUT, &c).await?;
    tr.ajouter(T_SALUT, &c);

    let mut retenu = None;
    if mode != Mode::Anonyme {
        let moi = identite.expect("identité exigée hors anonyme");
        let i_envoie = salut_r.h_ton != salut_i.h_mon;
        let r_envoie = salut_i.h_ton != salut_r.h_mon;
        let pair = if i_envoie {
            let c = lire(w, r, T_PAQUET).await?;
            tr.ajouter(T_PAQUET, &c);
            match verifier_paquet(&c, &salut_i.h_mon, &ctx.id_distant) {
                Some(p) => Some(p),
                None => return Err(refuser(w, "paquet-invalide").await),
            }
        } else {
            ctx.connu.paquet.clone().filter(|p| p.paquet.h() == salut_i.h_mon && p.paquet.id_iroh == ctx.id_distant)
        };
        match controler_pair(mode, pair, i_envoie, ctx.connu) {
            Ok(x) => retenu = Some(x),
            Err(ErreurPoignee::CleChangee(p)) => {
                let _ = refuser(w, "cle-changee").await;
                return Err(ErreurPoignee::CleChangee(p));
            }
            Err(ErreurPoignee::Refuse(m)) => return Err(refuser(w, m).await),
            Err(e) => return Err(e),
        }
        if r_envoie {
            let c = encoder_paquet(moi);
            ecrire_trame(w, T_PAQUET, &c).await?;
            tr.ajouter(T_PAQUET, &c);
        }
    }
    let anonyme = retenu.is_none();

    // M1
    let m1 = lire(w, r, T_M1).await?;
    let Some(lu) = lire_m1(&m1) else {
        return Err(refuser(w, "format").await);
    };
    if anonyme != lu.ct_mc.is_empty() {
        return Err(refuser(w, "format").await);
    }
    tr.ajouter(T_M1, &m1);
    let calcul = (|| {
        let ss_mc_r = match identite {
            Some(moi) if !anonyme => Some(moi.decapsuler_mceliece(lu.ct_mc)?),
            _ => None,
        };
        let (x_eph, x_pub) = x25519::Ephemere::generer();
        let ss_x = x_eph.partager(&lu.x)?;
        let (ct_mlkem, ss_mlkem) = mlkem::encapsuler(lu.ek_mlkem)?;
        let (ct_frodo, ss_frodo) = frodo::encapsuler(lu.pk_frodo)?;
        let (ct_mc_i, ss_mc_i) = match &retenu {
            Some((p, ..)) => {
                let (ct, ss) = mceliece::encapsuler(&p.mceliece)?;
                (ct, Some(ss))
            }
            None => (Vec::new(), None),
        };
        let mut e = Ecrivain::new();
        e.lp32(&x_pub).lp32(&ct_mlkem).lp32(&ct_frodo).lp32(&ct_mc_i);
        Some((e.fin().to_vec(), ss_mc_r, ss_x, ss_mlkem, ss_frodo, ss_mc_i))
    })();
    let Some((corps, ss_mc_r, ss_x, ss_mlkem, ss_frodo, ss_mc_i)) = calcul else {
        return Err(refuser(w, "authentification").await);
    };

    // M2
    let th2 = tr.th_avec(T_M2, &corps);
    let s = session(&th2, [
        ss_x.octets(),
        ss_mlkem.octets(),
        ss_frodo.octets(),
        octets_ou_vide(&ss_mc_r),
        octets_ou_vide(&ss_mc_i),
        psk.map_or(&[][..], |(_, x)| &x.octets()[..]),
        ctx.exporteur.octets(),
    ]);
    let sig_r = match identite {
        Some(moi) if !anonyme => moi.signer("tunnel/v1/signature-r", &th2),
        _ => Vec::new(),
    };
    let mac_r = kdf::mac("tunnel/v1/mac-r", s.conf_r.octets(), &[&th2[..], &sig_r]);
    let mut e = Ecrivain::new();
    e.octets(&corps).lp32(&sig_r).octets(&mac_r);
    let m2 = e.fin().to_vec();
    ecrire_trame(w, T_M2, &m2).await?;
    tr.ajouter(T_M2, &m2);

    // M3
    let th3 = tr.th();
    let m3 = lire(w, r, T_M3).await?;
    let Some((sig_i, mac_i)) = lire_m3(&m3) else {
        return Err(refuser(w, "format").await);
    };
    let mac_ok = kdf::mac_egal(&kdf::mac("tunnel/v1/mac-i", s.conf_i.octets(), &[&th3[..], sig_i]), &mac_i);
    let sig_ok = match &retenu {
        Some((p, ..)) => p.paquet.verification().verifier("tunnel/v1/signature-i", &th3, sig_i),
        None => sig_i.is_empty(),
    };
    if !mac_ok || !sig_ok {
        return Err(refuser(w, "authentification").await);
    }
    tr.ajouter(T_M3, &m3);

    let cles = Cles::deriver(Role::Repondeur, &s.k, &tr.th());
    Ok(issue(mode, cles, retenu, psk.map(|(epoque, s)| Psk { epoque, secret: Secret::depuis(s.octets()).expect("32 octets") })))
}

/// Identités et issues de test partagées par les modules du tunnel (une génération McEliece par
/// identité pour toute la suite de tests).
#[cfg(test)]
pub(crate) mod tests_communs {
    use super::*;
    use std::sync::OnceLock;

    pub(crate) const ID_A: [u8; 32] = [1; 32];
    pub(crate) const ID_B: [u8; 32] = [2; 32];
    pub(crate) const ID_C: [u8; 32] = [3; 32];

    /// `autre_b` revendique le même identifiant iroh que `b` avec une autre racine : clé changée.
    pub(crate) fn identite_de_test(quoi: &str) -> &'static IdentitePq {
        static A: OnceLock<IdentitePq> = OnceLock::new();
        static B: OnceLock<IdentitePq> = OnceLock::new();
        static AUTRE_B: OnceLock<IdentitePq> = OnceLock::new();
        static C: OnceLock<IdentitePq> = OnceLock::new();
        match quoi {
            "a" => A.get_or_init(|| IdentitePq::generer(ID_A)),
            "b" => B.get_or_init(|| IdentitePq::generer(ID_B)),
            "autre_b" => AUTRE_B.get_or_init(|| IdentitePq::generer(ID_B)),
            "c" => C.get_or_init(|| IdentitePq::generer(ID_C)),
            // Un nom inconnu rendrait en silence un pair déjà pris sous un autre nom.
            _ => panic!("identité de test inconnue : {quoi}"),
        }
    }

    /// Issue fabriquée (clés aléatoires) : paquet reçu de `paquet_de`, épingle, PSK d'époque donnée.
    pub(crate) fn issue_de_test(mode: Mode, paquet_de: Option<&IdentitePq>, epingler: bool, epoque: Option<u64>) -> Issue {
        let k = Secret::<64>::aleatoire();
        let cles = Cles::deriver(Role::Initiateur, &k, &[7u8; 128]);
        let paquet_recu = paquet_de.map(|i| PaquetPair { paquet: i.paquet().clone(), mceliece: Arc::from(i.mceliece_pk()) });
        Issue {
            mode,
            racine_pair: paquet_recu.as_ref().map(|p| p.paquet.racine),
            paquet_recu,
            epingler,
            racine_remplacee: false,
            psk_utilise: epoque.map(|epoque| Psk { epoque, secret: Secret::aleatoire() }),
            cles,
            en_attente: false,
            non_retenu: None,
        }
    }
}

#[cfg(test)]
mod tests;
