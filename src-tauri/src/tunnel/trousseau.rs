//! Trousseau : ce que garde le coffre (couche 8).
//!
//! Notre identité post-quantique et, pour chaque pair (identifiant iroh permanent) : son paquet
//! signé, sa racine épinglée et ses secrets d'appairage. La clé McEliece d'un pair (1 Mo) vit hors
//! du coffre, dans `paquets/` : elle est publique, mais elle dirait QUI l'utilisateur fréquente, donc
//! nom de fichier et contenu sont illisibles sans le coffre (`CachePairs`). Un fichier absent ou
//! abîmé n'est pas une erreur : le pair renverra son paquet, vérifié contre l'épingle.

#![forbid(unsafe_code)]

use super::appairage::{self, PSK_GARDES};
use super::poignee::{Connaissance, Issue, Mode, PaquetPair, Politique, Psk};
use crate::crypto::aead::Boite;
use crate::crypto::codec::{Ecrivain, Lecteur};
use crate::crypto::identite::{empreinte_identite, h_mceliece, IdentitePq, Paquet, TAILLE_MAX_PAQUET};
use crate::crypto::kem::mceliece;
use crate::crypto::{kdf, sig, Secret};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Identité, « appairés seulement », pairs, contrôle d'accès, carnet de l'UI. La version 1 (sans
/// les deux derniers) n'a existé que pendant le développement. À augmenter pour tout changement de
/// format, celui de l'identité compris : `plus_recent` ne regarde qu'elle.
const VERSION: u8 = 2;
/// Version de la copie de secours (`encoder_secours`), indépendante de celle du coffre.
const VERSION_SECOURS: u8 = 1;
/// Borne du nombre de pairs retenus, à l'écriture (`appliquer`) comme au décodage : un trousseau
/// plein tient sous `coffre::TAILLE_MAX` même avec des paquets de taille maximale.
const MAX_PAIRS: usize = 1024;
/// Bornes du contrôle d'accès gardé dans le coffre (un code ami fait 52 caractères).
pub(crate) const MAX_AMIS: usize = 4096;
pub(crate) const MAX_CODE: usize = 128;
/// Borne du carnet de l'UI (amis, groupes, surnoms… en JSON) : quelques dizaines de Kio en pratique.
pub(crate) const MAX_CARNET: usize = 4 * 1024 * 1024;
const TAILLE_MAX_IDENTITE: usize = 2 * 1024 * 1024;

/// Ce que l'utilisateur voit d'un ami : la pastille.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Statut {
    /// Jamais joint en mode identifié.
    Inconnu,
    /// Racine épinglée au premier contact (TOFU) : non appairé.
    Epingle,
    /// Appairé en personne : un secret d'appairage partagé.
    Appaire,
}

impl Statut {
    pub(crate) fn nom(self) -> &'static str {
        match self {
            Self::Inconnu => "inconnu",
            Self::Epingle => "epingle",
            Self::Appaire => "appaire",
        }
    }
}

/// Pourquoi l'issue d'une poignée de main n'a pas été retenue.
#[derive(Debug)]
pub(crate) enum NonRetenu {
    /// Une autre identité a été épinglée pour ce pair entre la poignée de main et maintenant.
    AutreIdentite,
    /// `MAX_PAIRS` atteint.
    Plein,
    /// Clé du pair non écrite dans le cache.
    Cache(std::io::Error),
    /// Coffre fermé ou non réécrit.
    Coffre(String),
}

impl std::fmt::Display for NonRetenu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AutreIdentite => write!(f, "une autre clé d'identité a été retenue pour ce pair entre-temps : session fermée, comparez vos empreintes en personne"),
            Self::Plein => write!(f, "{MAX_PAIRS} pairs déjà retenus, le maximum : celui-ci ne sera pas reconnu la prochaine fois"),
            Self::Cache(e) => write!(f, "clé du pair non enregistrée : {e}"),
            Self::Coffre(e) => write!(f, "{e}"),
        }
    }
}

/// Entrée d'un pair mise de côté avant une modification (voir `Trousseau::sauvegarder`).
pub(crate) struct Sauvegarde {
    pair: [u8; 32],
    entree: Option<Pair>,
    appaires_seulement: bool,
}

/// Contrôle d'accès (« amis uniquement », codes des amis) : ce que les routeurs appliquent avant
/// même que l'UI existe. Dans le coffre plutôt qu'en clair dans access.json (couche 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Acces {
    pub(crate) seul_amis: bool,
    /// Triés, sans doublon ni code vide, chacun d'au plus `MAX_CODE` octets.
    pub(crate) amis: Vec<String>,
}

impl Acces {
    /// Codes nettoyés, triés, sans doublon ; bornés comme à la relecture du coffre.
    pub(crate) fn nouveau(seul_amis: bool, amis: Vec<String>) -> Result<Self, String> {
        let mut amis: Vec<String> = amis.into_iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
        amis.sort();
        amis.dedup();
        if amis.len() > MAX_AMIS || amis.iter().any(|c| c.len() > MAX_CODE) {
            return Err("liste d'amis trop longue, ou code d'ami invalide.".into());
        }
        Ok(Self { seul_amis, amis })
    }
}

#[derive(Clone, Default)]
struct Pair {
    paquet: Option<Vec<u8>>,
    racine: Option<[u8; sig::TAILLE_RACINE_PUBLIQUE]>,
    psk: Vec<Psk>,
}

pub(crate) struct Trousseau {
    identite: Arc<IdentitePq>,
    pub(crate) appaires_seulement: bool,
    pairs: HashMap<[u8; 32], Pair>,
    /// `None` : jamais enregistré ici (coffre d'avant la couche 7, access.json fait foi).
    pub(crate) acces: Option<Acces>,
    /// Carnet de l'UI (JSON opaque pour Rust), au plus `MAX_CARNET` octets ; vide au départ.
    pub(crate) carnet: Zeroizing<Vec<u8>>,
}

fn copie_psk(p: &Psk) -> Psk {
    Psk { epoque: p.epoque, secret: Secret::depuis(p.secret.octets()).expect("32 octets") }
}

/// Cache, sur le disque, des clés McEliece des pairs. Publiques : le secret n'est pas la clé, c'est
/// de QUI elle est. Le nom du fichier est un MAC de l'identifiant iroh (le code ami), le contenu est
/// chiffré et lié à cet identifiant. Restent lisibles : le nombre de pairs et les dates de contact.
struct CachePairs<'a> {
    noms: Secret<32>,
    contenu: Boite,
    dossier: &'a Path,
}

impl<'a> CachePairs<'a> {
    fn de(identite: &IdentitePq, dossier: &'a Path) -> Self {
        let noms = identite.cle_cache();
        let mut contenu = Secret::zero();
        kdf::deriver("cache-pairs/contenu", b"", &[noms.octets()], contenu.octets_mut());
        Self { noms, contenu: Boite::new(&contenu), dossier }
    }

    fn chemin(&self, pair: &[u8; 32]) -> PathBuf {
        let nom: String = kdf::mac("cache-pairs/nom", self.noms.octets(), &[pair])[..16].iter().map(|o| format!("{o:02x}")).collect();
        self.dossier.join(nom + ".bin")
    }

    /// La clé McEliece du pair, si elle correspond à l'empreinte engagée par son paquet.
    fn lire(&self, pair: &[u8; 32], attendu: &[u8; 32]) -> Option<Arc<[u8]>> {
        let chemin = self.chemin(pair);
        if std::fs::metadata(&chemin).ok()?.len() > mceliece::TAILLE_PUBLIQUE as u64 + 64 {
            return None;
        }
        let octets = self.contenu.ouvrir(pair, &std::fs::read(&chemin).ok()?)?;
        (octets.len() == mceliece::TAILLE_PUBLIQUE && h_mceliece(&octets) == *attendu).then(|| Arc::from(&octets[..]))
    }

    fn ecrire(&self, p: &PaquetPair) -> std::io::Result<()> {
        std::fs::create_dir_all(self.dossier)?;
        let pair = &p.paquet.id_iroh;
        crate::net::ecrire_atomiquement(&self.chemin(pair), &self.contenu.sceller(pair, &p.mceliece))
    }
}

/// Copie, prise sous verrou, de ce qu'une poignée de main avec un pair doit savoir.
pub(crate) struct Instantane {
    pub(crate) identite: Arc<IdentitePq>,
    pub(crate) politique: Politique,
    paquet: Option<Vec<u8>>,
    racine: Option<[u8; sig::TAILLE_RACINE_PUBLIQUE]>,
    psk: Vec<Psk>,
}

impl Instantane {
    /// Hors verrou (vérifie une signature SLH-DSA et lit 1 Mo) : la connaissance du pair. Un
    /// paquet en cache qui ne se vérifie plus, ou dont la clé McEliece manque, est ignoré.
    pub(crate) fn charger(self, pair: &[u8; 32], dossier: &Path) -> (Arc<IdentitePq>, Politique, Connaissance) {
        let paquet = self.paquet.as_deref().and_then(Paquet::decoder).filter(|p| p.id_iroh == *pair && Some(p.racine) == self.racine).and_then(|paquet| {
            let mceliece = CachePairs::de(&self.identite, dossier).lire(pair, &paquet.h_mceliece)?;
            Some(PaquetPair { paquet, mceliece })
        });
        (self.identite, self.politique, Connaissance { paquet, racine_epinglee: self.racine, psk: self.psk })
    }
}

impl Trousseau {
    pub(crate) fn nouveau(identite: IdentitePq) -> Self {
        Self { identite: Arc::new(identite), appaires_seulement: false, pairs: HashMap::new(), acces: None, carnet: Zeroizing::new(Vec::new()) }
    }

    pub(crate) fn identite(&self) -> Arc<IdentitePq> {
        self.identite.clone()
    }

    /// Nouveau paquet pour un autre identifiant iroh permanent (même racine, même empreinte).
    pub(crate) fn reemettre(&mut self, id_iroh: [u8; 32]) {
        let mut i = IdentitePq::decoder_secret(&self.identite.encoder_secret()).expect("identité déjà vérifiée");
        i.reemettre(id_iroh);
        self.identite = Arc::new(i);
    }

    pub(crate) fn instantane(&self, pair: &[u8; 32]) -> Instantane {
        let p = self.pairs.get(pair);
        Instantane {
            identite: self.identite.clone(),
            politique: Politique { appaires_seulement: self.appaires_seulement },
            paquet: p.and_then(|p| p.paquet.clone()),
            racine: p.and_then(|p| p.racine),
            psk: p.map(|p| p.psk.iter().map(copie_psk).collect()).unwrap_or_default(),
        }
    }

    /// Racine épinglée d'un pair (sans charger son paquet) : pour refuser un pair épinglé qui se
    /// présenterait en anonyme sur le point d'accès éphémère.
    pub(crate) fn connaissance_minimale(&self, pair: &[u8; 32]) -> Connaissance {
        Connaissance { paquet: None, racine_epinglee: self.pairs.get(pair).and_then(|p| p.racine), psk: Vec::new() }
    }

    /// Ce pair a-t-il déjà une entrée (épinglé ou appairé) ?
    pub(crate) fn connait(&self, pair: &[u8; 32]) -> bool {
        self.pairs.contains_key(pair)
    }

    pub(crate) fn statut(&self, pair: &[u8; 32]) -> Statut {
        match self.pairs.get(pair) {
            Some(p) if !p.psk.is_empty() => Statut::Appaire,
            Some(p) if p.racine.is_some() => Statut::Epingle,
            _ => Statut::Inconnu,
        }
    }

    /// Empreinte d'identité épinglée pour ce pair (à comparer en personne).
    pub(crate) fn empreinte(&self, pair: &[u8; 32]) -> Option<[u8; 32]> {
        self.pairs.get(pair).and_then(|p| p.racine.as_ref()).map(empreinte_identite)
    }

    /// Enregistre l'issue d'une poignée de main réussie. Rend `true` si le coffre doit être
    /// réécrit. La clé McEliece reçue est écrite AVANT (le coffre la référence).
    pub(crate) fn appliquer(&mut self, pair: [u8; 32], issue: &Issue, dossier: &Path) -> Result<bool, NonRetenu> {
        if issue.mode == Mode::Anonyme {
            return Ok(false);
        }
        match self.pairs.get(&pair) {
            None if self.pairs.len() >= MAX_PAIRS => return Err(NonRetenu::Plein),
            // Seul l'appairage en personne remplace une épingle (`accepter_cle` mis à part).
            Some(e) if issue.mode != Mode::Appairage && issue.epingler && e.racine.is_some() && e.racine != issue.racine_pair => return Err(NonRetenu::AutreIdentite),
            _ => {}
        }
        if let Some(p) = &issue.paquet_recu {
            CachePairs::de(&self.identite, dossier).ecrire(p).map_err(NonRetenu::Cache)?;
        }
        let entree = self.pairs.entry(pair).or_default();
        if let Some(p) = &issue.paquet_recu {
            entree.paquet = Some(p.paquet.octets().to_vec());
        }
        if issue.epingler {
            entree.racine = issue.racine_pair;
        }
        match (issue.mode, &issue.psk_utilise) {
            (Mode::Appairage, _) => entree.psk = appairage::apres_appairage(&issue.cles.psk_suivant),
            (_, Some(u)) => appairage::avancer(&mut entree.psk, u, &issue.cles.psk_suivant),
            _ => {}
        }
        Ok(true)
    }

    /// Copie de l'entrée d'un pair, pour annuler `appliquer` ou `accepter_cle` quand le coffre n'a
    /// pas pu être réécrit : l'état en mémoire ne doit jamais devancer le disque (un secret
    /// d'appairage utilisé puis perdu au redémarrage désynchroniserait les deux côtés).
    pub(crate) fn sauvegarder(&self, pair: &[u8; 32]) -> Sauvegarde {
        Sauvegarde { pair: *pair, entree: self.pairs.get(pair).cloned(), appaires_seulement: self.appaires_seulement }
    }

    pub(crate) fn restaurer(&mut self, s: Sauvegarde) {
        match s.entree {
            Some(e) => {
                self.pairs.insert(s.pair, e);
            }
            None => {
                self.pairs.remove(&s.pair);
            }
        }
        self.appaires_seulement = s.appaires_seulement;
    }

    /// L'utilisateur accepte la nouvelle clé d'un pair après avoir comparé les empreintes :
    /// nouvelle épingle, appairage à refaire.
    pub(crate) fn accepter_cle(&mut self, nouveau: &PaquetPair, dossier: &Path) -> std::io::Result<()> {
        CachePairs::de(&self.identite, dossier).ecrire(nouveau)?;
        let entree = self.pairs.entry(nouveau.paquet.id_iroh).or_default();
        entree.paquet = Some(nouveau.paquet.octets().to_vec());
        entree.racine = Some(nouveau.paquet.racine);
        entree.psk.clear();
        Ok(())
    }

    pub(crate) fn encoder(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Ecrivain::new();
        e.u8(VERSION).lp32(&self.identite.encoder_secret()).u8(u8::from(self.appaires_seulement));
        let mut ids: Vec<&[u8; 32]> = self.pairs.keys().collect();
        ids.sort();
        e.u32(u32::try_from(ids.len()).expect("borné"));
        for id in ids {
            encoder_pair(&mut e, id, &self.pairs[id], true);
        }
        self.encoder_acces_et_carnet(&mut e);
        e.fin()
    }

    // Les bornes sont tenues par ceux qui écrivent (`Securite::enregistrer_acces`,
    // `enregistrer_carnet`) : un trousseau que `decoder` refuserait rendrait le coffre illisible.
    fn encoder_acces_et_carnet(&self, e: &mut Ecrivain) {
        match &self.acces {
            None => {
                e.u8(0);
            }
            Some(a) => {
                debug_assert!(a.amis.len() <= MAX_AMIS && a.amis.iter().all(|c| !c.is_empty() && c.len() <= MAX_CODE));
                e.u8(1).u8(u8::from(a.seul_amis)).u32(u32::try_from(a.amis.len()).expect("borné"));
                for c in &a.amis {
                    e.lp32(c.as_bytes());
                }
            }
        }
        debug_assert!(self.carnet.len() <= MAX_CARNET);
        e.lp32(&self.carnet);
    }

    /// Copie de secours : tout sauf l'identité et les secrets d'appairage. Les épingles (paquet et
    /// racine PUBLICS des amis) y sont : après une restauration, la clé d'un ami reste connue (pas
    /// de nouvelle « première connexion » à la merci d'un intermédiaire) ; l'appairage en
    /// personne, lui, est à refaire.
    pub(crate) fn encoder_secours(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Ecrivain::new();
        e.u8(VERSION_SECOURS).u8(u8::from(self.appaires_seulement));
        let mut ids: Vec<&[u8; 32]> = self.pairs.iter().filter(|(_, p)| p.paquet.is_some() || p.racine.is_some()).map(|(id, _)| id).collect();
        ids.sort();
        e.u32(u32::try_from(ids.len()).expect("borné"));
        for id in ids {
            encoder_pair(&mut e, id, &self.pairs[id], false);
        }
        self.encoder_acces_et_carnet(&mut e);
        e.fin()
    }

    /// Reprend une copie de secours (restauration, trousseau neuf de la même identité) : tout ce
    /// qu'elle porte remplace ce que le trousseau avait.
    pub(crate) fn reprendre(&mut self, c: CopieSecours) {
        self.appaires_seulement = c.appaires_seulement;
        self.pairs = c.pairs;
        self.acces = c.acces;
        self.carnet = c.carnet;
    }

    /// Restauration : la liste d'amis reprise de la sauvegarde s'applique, et « amis uniquement »
    /// reste actif s'il l'était dans la sauvegarde OU sur ce PC (`ici`) : restaurer ne relâche pas
    /// un contrôle d'accès en silence. Rien de repris : l'accès de ce PC. `ici` inconnu et rien de
    /// repris : fermé à tous.
    pub(crate) fn combiner_acces(&mut self, ici: Option<Acces>) {
        self.acces = Some(match (self.acces.take(), ici) {
            (Some(repris), ici) => Acces { seul_amis: repris.seul_amis || ici.is_some_and(|i| i.seul_amis), ..repris },
            (None, Some(ici)) => ici,
            (None, None) => Acces { seul_amis: true, amis: Vec::new() },
        });
    }

    /// `None` : contenu abîmé, ou écrit par une version plus récente (`plus_recent`).
    pub(crate) fn decoder(octets: &[u8]) -> Option<Self> {
        let mut l = Lecteur::new(octets);
        if l.u8()? != VERSION {
            return None;
        }
        let identite = IdentitePq::decoder_secret(l.lp32(TAILLE_MAX_IDENTITE)?)?;
        let appaires_seulement = match l.u8()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let n = l.u32()? as usize;
        if n > MAX_PAIRS {
            return None;
        }
        let pairs = decoder_pairs(&mut l, n)?;
        let acces = decoder_acces(&mut l)?;
        let carnet = Zeroizing::new(l.lp32(MAX_CARNET)?.to_vec());
        l.fini().then(|| Self { identite: Arc::new(identite), appaires_seulement, pairs, acces, carnet })
    }
}

/// Contenu d'un coffre écrit par une version plus récente de ghost link : il n'est pas abîmé, une
/// mise à jour suffit.
pub(crate) fn plus_recent(contenu: &[u8]) -> bool {
    contenu.first().is_some_and(|version| *version > VERSION)
}

/// Ce que le carnet de secours garde du trousseau (couche 7) : tout SAUF l'identité et les
/// secrets d'appairage. Lu en entier et validé avant d'être repris : une copie mal formée ne
/// touche à rien.
pub(crate) struct CopieSecours {
    appaires_seulement: bool,
    pairs: HashMap<[u8; 32], Pair>,
    acces: Option<Acces>,
    carnet: Zeroizing<Vec<u8>>,
}

/// Lit une copie de secours (`Trousseau::encoder_secours`) ; `None` si elle est mal formée, ou si
/// elle porte un secret d'appairage (une copie de secours n'en a jamais).
pub(crate) fn lire_secours(octets: &[u8]) -> Option<CopieSecours> {
    let mut l = Lecteur::new(octets);
    if l.u8()? != VERSION_SECOURS {
        return None;
    }
    let appaires_seulement = match l.u8()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let n = l.u32()? as usize;
    if n > MAX_PAIRS {
        return None;
    }
    let pairs = decoder_pairs(&mut l, n)?;
    if pairs.values().any(|p| !p.psk.is_empty()) {
        return None;
    }
    let acces = decoder_acces(&mut l)?;
    let carnet = Zeroizing::new(l.lp32(MAX_CARNET)?.to_vec());
    l.fini().then_some(CopieSecours { appaires_seulement, pairs, acces, carnet })
}

/// Un pair : `id ‖ drapeaux ‖ [paquet] ‖ [racine] ‖ n_psk ‖ psk…` ; sans les secrets d'appairage
/// (copie de secours), `n_psk` vaut 0.
fn encoder_pair(e: &mut Ecrivain, id: &[u8; 32], p: &Pair, avec_psk: bool) {
    let drapeaux = u8::from(p.paquet.is_some()) | (u8::from(p.racine.is_some()) << 1);
    e.octets(id).u8(drapeaux);
    if let Some(b) = &p.paquet {
        e.lp32(b);
    }
    if let Some(r) = &p.racine {
        e.octets(r);
    }
    let psk: &[Psk] = if avec_psk { &p.psk } else { &[] };
    e.u8(u8::try_from(psk.len()).expect("au plus PSK_GARDES"));
    for s in psk {
        e.u64(s.epoque).octets(s.secret.octets());
    }
}

fn decoder_pairs(l: &mut Lecteur, n: usize) -> Option<HashMap<[u8; 32], Pair>> {
    let mut pairs = HashMap::with_capacity(n);
    for _ in 0..n {
        let id: [u8; 32] = l.tableau()?;
        let drapeaux = l.u8()?;
        if drapeaux & !0b11 != 0 {
            return None;
        }
        let paquet = if drapeaux & 1 != 0 { Some(l.lp32(TAILLE_MAX_PAQUET)?.to_vec()) } else { None };
        let racine = if drapeaux & 2 != 0 { Some(l.tableau()?) } else { None };
        let n_psk = usize::from(l.u8()?);
        if n_psk > PSK_GARDES {
            return None;
        }
        let mut psk = Vec::with_capacity(n_psk);
        for _ in 0..n_psk {
            let epoque = l.u64()?;
            psk.push(Psk { epoque, secret: Secret::depuis(&l.tableau::<32>()?)? });
        }
        if pairs.insert(id, Pair { paquet, racine, psk }).is_some() {
            return None;
        }
    }
    Some(pairs)
}

fn decoder_acces(l: &mut Lecteur) -> Option<Option<Acces>> {
    match l.u8()? {
        0 => Some(None),
        1 => {
            let seul_amis = match l.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let n = l.u32()? as usize;
            if n > MAX_AMIS {
                return None;
            }
            let mut amis = Vec::with_capacity(n);
            for _ in 0..n {
                let code = std::str::from_utf8(l.lp32(MAX_CODE)?).ok()?;
                if code.is_empty() {
                    return None;
                }
                amis.push(code.to_string());
            }
            Some(Some(Acces { seul_amis, amis }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::poignee::tests_communs::{identite_de_test, issue_de_test};

    fn dossier() -> PathBuf {
        let mut n = [0u8; 8];
        crate::crypto::alea::remplir(&mut n);
        let d = std::env::temp_dir().join(format!("gl-trousseau-{}-{}", std::process::id(), u64::from_le_bytes(n)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Contrat entre ceux qui écrivent et ceux qui relisent : un trousseau aussi plein que possible
    /// tient sous les bornes de lecture du coffre et du carnet de secours. Avant, rien ne bornait les
    /// pairs à l'écriture : passé la borne, le coffre s'écrivait et ne s'ouvrait plus jamais.
    #[test]
    fn p7_un_trousseau_plein_se_relit_et_refuse_un_pair_de_plus() {
        let d = dossier();
        let mut t = Trousseau::nouveau(IdentitePq::decoder_secret(&identite_de_test("a").encoder_secret()).unwrap());
        for i in 0..MAX_PAIRS as u32 {
            let mut id = [0xEE; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let psk = (0..PSK_GARDES as u64).map(|epoque| Psk { epoque, secret: Secret::depuis(&[3; 32]).unwrap() }).collect();
            t.pairs.insert(id, Pair { paquet: Some(vec![7; TAILLE_MAX_PAQUET]), racine: Some([9; sig::TAILLE_RACINE_PUBLIQUE]), psk });
        }
        t.acces = Some(Acces { seul_amis: true, amis: (0..MAX_AMIS).map(|i| format!("{i:0>MAX_CODE$}")).collect() });
        t.carnet = Zeroizing::new(vec![b'x'; MAX_CARNET]);

        let octets = t.encoder();
        assert!(octets.len() as u64 + 64 * 1024 <= crate::crypto::coffre::TAILLE_MAX, "{} octets", octets.len());
        assert!(Trousseau::decoder(&octets).is_some());
        let copie = t.encoder_secours();
        assert!(crate::crypto::secours::taille_scellee(copie.len()) as u64 <= crate::crypto::secours::TAILLE_MAX_CARNET);
        assert!(lire_secours(&copie).is_some());

        // Un pair de plus : refusé, rien d'écrit. Un pair déjà retenu passe toujours.
        let pair = identite_de_test("b");
        let id_b = pair.paquet().id_iroh;
        let issue = issue_de_test(Mode::Identifie, Some(&pair), true, None);
        assert!(matches!(t.appliquer(id_b, &issue, &d), Err(NonRetenu::Plein)));
        assert_eq!(t.statut(&id_b), Statut::Inconnu);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "aucune clé de 1 Mo écrite pour un pair refusé");
        let mut connu = [0xEE; 32];
        connu[..4].copy_from_slice(&0u32.to_be_bytes());
        t.pairs.get_mut(&connu).unwrap().racine = issue.racine_pair;
        assert!(t.appliquer(connu, &issue_de_test(Mode::Identifie, Some(&pair), false, None), &d).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L'accord arrive jusqu'à 45 s après la poignée de main : si une AUTRE identité a été épinglée
    /// pour ce pair entre-temps, l'épingle en place l'emporte.
    #[test]
    fn p7_une_epingle_posee_entre_temps_n_est_pas_remplacee() {
        let d = dossier();
        let mut t = Trousseau::nouveau(IdentitePq::decoder_secret(&identite_de_test("a").encoder_secret()).unwrap());
        let (b, c) = (identite_de_test("b"), identite_de_test("c"));
        let id = b.paquet().id_iroh;
        assert!(t.appliquer(id, &issue_de_test(Mode::Identifie, Some(&b), true, None), &d).unwrap());
        let epingle = t.empreinte(&id);
        assert!(matches!(t.appliquer(id, &issue_de_test(Mode::Identifie, Some(&c), true, None), &d), Err(NonRetenu::AutreIdentite)));
        assert_eq!(t.empreinte(&id), epingle, "l'épingle ne bouge pas");
        // L'appairage en personne, lui, fait foi et remplace l'épingle.
        assert!(t.appliquer(id, &issue_de_test(Mode::Appairage, Some(&c), true, None), &d).unwrap());
        assert_ne!(t.empreinte(&id), epingle);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p5_trousseau_aller_retour_et_connaissance_depuis_le_cache() {
        let d = dossier();
        let (moi, pair) = (identite_de_test("a"), identite_de_test("b"));
        let mut t = Trousseau::nouveau(IdentitePq::decoder_secret(&moi.encoder_secret()).unwrap());
        let id_b = pair.paquet().id_iroh;
        assert_eq!(t.statut(&id_b), Statut::Inconnu);
        // Premier contact : paquet reçu et épinglé, pas de PSK.
        let issue = issue_de_test(Mode::Identifie, Some(&pair), true, None);
        assert!(t.appliquer(id_b, &issue, &d).unwrap());
        assert_eq!(t.statut(&id_b), Statut::Epingle);
        assert_eq!(t.empreinte(&id_b), Some(pair.paquet().empreinte()));
        t.appaires_seulement = true;

        let relu = Trousseau::decoder(&t.encoder()).expect("aller-retour");
        assert!(relu.appaires_seulement);
        assert_eq!(relu.statut(&id_b), Statut::Epingle);
        assert_eq!(relu.identite().paquet().h(), moi.paquet().h());
        let (_, politique, connu) = relu.instantane(&id_b).charger(&id_b, &d);
        assert!(politique.appaires_seulement);
        assert_eq!(connu.racine_epinglee, Some(pair.paquet().racine));
        let p = connu.paquet.expect("paquet rechargé du cache");
        assert_eq!(p.paquet.h(), pair.paquet().h());
        assert_eq!(&p.mceliece[..], pair.mceliece_pk());

        // Clé McEliece abîmée : le paquet est ignoré, l'épingle reste.
        let chemin = CachePairs::de(&relu.identite(), &d).chemin(&id_b);
        let mut octets = std::fs::read(&chemin).unwrap();
        octets[100] ^= 1;
        std::fs::write(&chemin, &octets).unwrap();
        let (_, _, connu) = relu.instantane(&id_b).charger(&id_b, &d);
        assert!(connu.paquet.is_none());
        assert_eq!(connu.racine_epinglee, Some(pair.paquet().racine));
        std::fs::remove_file(&chemin).unwrap();
        let (_, _, connu) = relu.instantane(&id_b).charger(&id_b, &d);
        assert!(connu.paquet.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Couche 7 : le cache des clés McEliece ne dit pas QUI sont les pairs. Ni le nom d'un fichier
    /// (l'identifiant iroh est le code ami) ni son contenu (une clé publique désigne son
    /// propriétaire) ne se lisent sans le coffre, et le fichier d'un pair n'en vaut pas un autre.
    #[test]
    fn p7_le_cache_des_cles_ne_dit_pas_qui_sont_les_pairs() {
        let d = dossier();
        let (moi, b, c) = (identite_de_test("a"), identite_de_test("b"), identite_de_test("c"));
        let mut t = Trousseau::nouveau(IdentitePq::decoder_secret(&moi.encoder_secret()).unwrap());
        let fichiers = || -> Vec<PathBuf> {
            let mut v: Vec<PathBuf> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().path()).collect();
            v.sort();
            v
        };
        for pair in [&b, &c] {
            t.appliquer(pair.paquet().id_iroh, &issue_de_test(Mode::Identifie, Some(pair), true, None), &d).unwrap();
        }
        let noms = fichiers();
        assert_eq!(noms.len(), 2);
        for f in &noms {
            let nom = f.file_name().unwrap().to_string_lossy().to_lowercase();
            let octets = std::fs::read(f).unwrap();
            for pair in [&b, &c] {
                let id = pair.paquet().id_iroh;
                let hex: String = id.iter().map(|o| format!("{o:02x}")).collect();
                assert!(!nom.contains(&hex[..8]), "le nom {nom} désigne le pair");
                assert!(!octets.windows(32).any(|w| w == id), "l'identifiant est dans le fichier");
                let pk = pair.mceliece_pk();
                for debut in [0, pk.len() / 2, pk.len() - 32] {
                    assert!(!octets.windows(32).any(|w| w == &pk[debut..debut + 32]), "la clé publique se lit dans le fichier");
                }
            }
        }
        let connu = |pair: &IdentitePq| {
            let id = pair.paquet().id_iroh;
            t.instantane(&id).charger(&id, &d).2.paquet.is_some()
        };
        assert!(connu(&b) && connu(&c));
        // Fichiers échangés : refusés tous les deux.
        let tmp = d.join("tmp");
        std::fs::rename(&noms[0], &tmp).unwrap();
        std::fs::rename(&noms[1], &noms[0]).unwrap();
        std::fs::rename(&tmp, &noms[1]).unwrap();
        assert!(!connu(&b) && !connu(&c));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// La copie de secours garde le graphe social et les épingles, JAMAIS l'identité ni un secret
    /// d'appairage ; reprise dans un trousseau neuf, elle redonne les statuts (un ami appairé
    /// redevient « épinglé ») ; une copie mal formée, ou qui glisserait un secret d'appairage, est
    /// refusée en entier.
    #[test]
    fn p7_la_copie_de_secours_garde_le_graphe_sans_secret() {
        let d = dossier();
        let (moi, b, c) = (identite_de_test("a"), identite_de_test("b"), identite_de_test("c"));
        let neuf = || Trousseau::nouveau(IdentitePq::decoder_secret(&moi.encoder_secret()).unwrap());
        let mut t = neuf();
        let (id_b, id_c) = (b.paquet().id_iroh, c.paquet().id_iroh);
        t.appliquer(id_b, &issue_de_test(Mode::Identifie, Some(&b), true, None), &d).unwrap();
        t.appliquer(id_c, &issue_de_test(Mode::Appairage, Some(&c), true, Some(0)), &d).unwrap();
        assert_eq!(t.statut(&id_c), Statut::Appaire);
        t.appaires_seulement = true;
        t.acces = Some(Acces { seul_amis: true, amis: vec!["code-b".into()] });
        t.carnet = Zeroizing::new(b"{\"ghostlink_groups\":\"[]\"}".to_vec());
        let copie = t.encoder_secours();
        let psk = *t.pairs[&id_c].psk[0].secret.octets();
        assert!(!copie.windows(32).any(|w| w == psk), "le secret d'appairage n'y est pas");
        let secret_id = moi.encoder_secret();
        let milieu = &secret_id[secret_id.len() / 2..secret_id.len() / 2 + 64];
        assert!(!copie.windows(64).any(|w| w == milieu), "l'identité n'y est pas");

        let mut r = neuf();
        r.reprendre(lire_secours(&copie).expect("copie bien formée"));
        assert_eq!(r.statut(&id_b), Statut::Epingle);
        assert_eq!(r.statut(&id_c), Statut::Epingle, "appairé → épinglé : l'appairage est à refaire");
        assert_eq!(r.empreinte(&id_c), t.empreinte(&id_c));
        assert!(r.appaires_seulement);
        assert_eq!(r.acces, t.acces);
        assert_eq!(&r.carnet[..], &t.carnet[..]);
        assert_eq!(Trousseau::decoder(&t.encoder()).unwrap().statut(&id_c), Statut::Appaire, "le coffre, lui, garde l'appairage");

        assert!(lire_secours(&copie[..copie.len() - 1]).is_none(), "tronquée");
        let mut rallongee = copie.to_vec();
        rallongee.push(0);
        assert!(lire_secours(&rallongee).is_none(), "rallongée");
        let mut e = Ecrivain::new();
        e.u8(1).u8(0).u32(1).octets(&id_b).u8(0).u8(1).u64(0).octets(&[7; 32]).u8(0).lp32(b"");
        assert!(lire_secours(&e.fin()).is_none(), "un secret d'appairage glissé dans une copie");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p5_trousseau_appairage_puis_avancee_du_psk_et_acceptation_de_cle() {
        let d = dossier();
        let (moi, pair) = (identite_de_test("a"), identite_de_test("b"));
        let mut t = Trousseau::nouveau(IdentitePq::decoder_secret(&moi.encoder_secret()).unwrap());
        let id_b = pair.paquet().id_iroh;
        let issue = issue_de_test(Mode::Appairage, Some(&pair), true, Some(0));
        t.appliquer(id_b, &issue, &d).unwrap();
        assert_eq!(t.statut(&id_b), Statut::Appaire);
        let (_, _, connu) = t.instantane(&id_b).charger(&id_b, &d);
        assert_eq!(connu.psk.len(), 1);
        assert!(connu.psk[0].secret.egal(&issue.cles.psk_suivant));
        assert_eq!(connu.psk[0].epoque, 1);

        // Session identifiée à l'époque 1 : [S(2), S(1)].
        let mut session = issue_de_test(Mode::Identifie, None, false, Some(1));
        session.psk_utilise = Some(Psk { epoque: 1, secret: Secret::depuis(issue.cles.psk_suivant.octets()).unwrap() });
        t.appliquer(id_b, &session, &d).unwrap();
        let relu = Trousseau::decoder(&t.encoder()).unwrap();
        let (_, _, connu) = relu.instantane(&id_b).charger(&id_b, &d);
        assert_eq!(connu.psk.iter().map(|p| p.epoque).collect::<Vec<_>>(), vec![2, 1]);
        assert!(connu.psk[0].secret.egal(&session.cles.psk_suivant));

        // Une session anonyme ne touche à rien.
        let anonyme = issue_de_test(Mode::Anonyme, None, false, None);
        assert!(!t.appliquer(id_b, &anonyme, &d).unwrap());

        // Nouvelle clé acceptée : épingle remplacée, appairage à refaire.
        let autre = identite_de_test("autre_b");
        let nouveau = PaquetPair { paquet: autre.paquet().clone(), mceliece: Arc::from(autre.mceliece_pk()) };
        t.accepter_cle(&nouveau, &d).unwrap();
        assert_eq!(t.statut(&id_b), Statut::Epingle);
        assert_eq!(t.empreinte(&id_b), Some(autre.paquet().empreinte()));
        let (_, _, connu) = t.instantane(&id_b).charger(&id_b, &d);
        assert_eq!(connu.paquet.unwrap().paquet.h(), autre.paquet().h());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn p5_trousseau_altere_ou_hors_bornes_refuse() {
        let moi = identite_de_test("a");
        let t = Trousseau::nouveau(IdentitePq::decoder_secret(&moi.encoder_secret()).unwrap());
        let octets = t.encoder();
        assert!(Trousseau::decoder(&octets).is_some());
        assert!(Trousseau::decoder(&octets[..octets.len() - 1]).is_none(), "tronqué");
        let mut plus = octets.to_vec();
        plus.push(0);
        assert!(Trousseau::decoder(&plus).is_none(), "octet en trop");
        let mut v = octets.to_vec();
        v[0] = 3;
        assert!(Trousseau::decoder(&v).is_none(), "version");
        // Nombre de pairs hors bornes (les 4 octets avant la queue v2 « pas d'accès, carnet
        // vide » de 5 octets : aucun pair).
        let mut v = octets.to_vec();
        let n = v.len() - QUEUE_V2_VIDE;
        v[n - 4..n].copy_from_slice(&(MAX_PAIRS as u32 + 1).to_be_bytes());
        assert!(Trousseau::decoder(&v).is_none());
        // Option « appairés seulement » ni 0 ni 1.
        let mut v = octets.to_vec();
        v[n - 5] = 2;
        assert!(Trousseau::decoder(&v).is_none());
    }

    /// Un trousseau ou une copie de secours qui annonce un pair de plus que `MAX_PAIRS`, avec les
    /// octets de chacun bien présents, est refusé : seule la borne peut refuser.
    #[test]
    fn p7_un_trousseau_ou_une_copie_au_dela_de_max_pairs_est_refuse() {
        let avec = |n: u32| {
            let mut t = trousseau_de_test();
            for i in 0..n {
                let mut id = [0xEE; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                t.pairs.insert(id, Pair { paquet: None, racine: Some([9; sig::TAILLE_RACINE_PUBLIQUE]), psk: Vec::new() });
            }
            t
        };
        let juste = avec(MAX_PAIRS as u32);
        assert!(Trousseau::decoder(&juste.encoder()).is_some(), "MAX_PAIRS pairs : accepté");
        assert!(lire_secours(&juste.encoder_secours()).is_some(), "MAX_PAIRS pairs : copie acceptée");
        let trop = avec(MAX_PAIRS as u32 + 1);
        assert!(Trousseau::decoder(&trop.encoder()).is_none(), "trousseau de MAX_PAIRS + 1 pairs accepté");
        assert!(lire_secours(&trop.encoder_secours()).is_none(), "copie de MAX_PAIRS + 1 pairs acceptée");
    }

    /// Une clé McEliece relue du cache, de la bonne taille mais qui n'est pas celle engagée par le
    /// paquet du pair (son empreinte), est refusée : le paquet est ignoré, l'épingle reste.
    #[test]
    fn p7_une_cle_mceliece_du_cache_autre_que_celle_du_paquet_est_refusee() {
        let d = dossier();
        let (moi, b, autre) = (identite_de_test("a"), identite_de_test("b"), identite_de_test("autre_b"));
        let mut t = Trousseau::nouveau(IdentitePq::decoder_secret(&moi.encoder_secret()).unwrap());
        let id_b = b.paquet().id_iroh;
        t.appliquer(id_b, &issue_de_test(Mode::Identifie, Some(b), true, None), &d).unwrap();
        assert!(t.instantane(&id_b).charger(&id_b, &d).2.paquet.is_some(), "clé d'origine acceptée");
        // Même pair, même paquet, mais la clé d'une autre identité, scellée correctement.
        assert_ne!(autre.mceliece_pk(), b.mceliece_pk());
        assert_eq!(autre.mceliece_pk().len(), mceliece::TAILLE_PUBLIQUE);
        let faux = PaquetPair { paquet: b.paquet().clone(), mceliece: Arc::from(autre.mceliece_pk()) };
        CachePairs::de(&t.identite(), &d).ecrire(&faux).unwrap();
        let (_, _, connu) = t.instantane(&id_b).charger(&id_b, &d);
        assert!(connu.paquet.is_none(), "clé McEliece d'une autre identité acceptée");
        assert_eq!(connu.racine_epinglee, Some(b.paquet().racine));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Queue v2 d'un trousseau sans accès ni carnet : drapeau 0, carnet de longueur 0.
    const QUEUE_V2_VIDE: usize = 1 + 4;

    fn trousseau_de_test() -> Trousseau {
        Trousseau::nouveau(IdentitePq::decoder_secret(&identite_de_test("a").encoder_secret()).unwrap())
    }

    /// Un trousseau sans accès ni carnet, dont on remplace la queue v2 par `queue`.
    fn avec_queue(queue: &[u8]) -> Vec<u8> {
        let mut v = trousseau_de_test().encoder().to_vec();
        v.truncate(v.len() - QUEUE_V2_VIDE);
        v.extend_from_slice(queue);
        v
    }

    /// Couche 7 : le contrôle d'accès et le carnet de l'UI voyagent dans le coffre.
    #[test]
    fn p7_le_trousseau_garde_l_acces_et_le_carnet() {
        let mut t = trousseau_de_test();
        assert!(t.acces.is_none());
        assert!(t.carnet.is_empty());
        t.acces = Some(Acces { seul_amis: true, amis: vec!["ami-1".into(), "ami-2".into()] });
        t.carnet = Zeroizing::new(br#"{"ghostlink_friends":"[]"}"#.to_vec());
        let relu = Trousseau::decoder(&t.encoder()).expect("aller-retour");
        assert_eq!(relu.acces, t.acces);
        assert_eq!(&relu.carnet[..], &t.carnet[..]);
        assert!(Trousseau::decoder(&avec_queue(&[])).is_none(), "sans sa queue");
        let mut autre = t.encoder().to_vec();
        for version in [1, 3] {
            autre[0] = version;
            assert!(Trousseau::decoder(&autre).is_none(), "version {version}");
        }
    }

    #[test]
    fn p7_acces_et_carnet_hors_bornes_refuses() {
        let fin_vide = [0u8, 0, 0, 0];
        let mut cas: Vec<(&str, Vec<u8>)> = vec![("drapeau d'accès 2", [&[2u8][..], &fin_vide].concat())];
        // Les données annoncées sont là : seule la borne peut refuser (sans elles, le manque
        // d'octets refuserait aussi un décodeur sans borne).
        let mut trop = vec![1u8, 0];
        trop.extend_from_slice(&(MAX_AMIS as u32 + 1).to_be_bytes());
        for _ in 0..=MAX_AMIS {
            trop.extend_from_slice(&1u32.to_be_bytes());
            trop.push(b'x');
        }
        cas.push(("trop d'amis", [&trop[..], &fin_vide].concat()));
        cas.push(("code vide", [&[1u8, 0, 0, 0, 0, 1, 0, 0, 0, 0][..], &fin_vide].concat()));
        cas.push(("code non UTF-8", [&[1u8, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0xff, 0xfe][..], &fin_vide].concat()));
        let mut long = vec![1u8, 0, 0, 0, 0, 1];
        long.extend_from_slice(&(MAX_CODE as u32 + 1).to_be_bytes());
        long.extend(std::iter::repeat_n(b'a', MAX_CODE + 1));
        cas.push(("code trop long", [&long[..], &fin_vide].concat()));
        cas.push(("« amis uniquement » ni 0 ni 1", [&[1u8, 2, 0, 0, 0, 0][..], &fin_vide].concat()));
        let mut carnet = vec![0u8];
        carnet.extend_from_slice(&(MAX_CARNET as u32 + 1).to_be_bytes());
        carnet.resize(carnet.len() + MAX_CARNET + 1, b'{');
        cas.push(("carnet trop grand", carnet));
        cas.push(("octet en trop", vec![0, 0, 0, 0, 0, 0]));
        for (quoi, queue) in cas {
            assert!(Trousseau::decoder(&avec_queue(&queue)).is_none(), "{quoi} accepté");
        }
        // La queue minimale, elle, passe : un ami, un carnet d'un octet.
        let ok = [&[1u8, 1, 0, 0, 0, 1, 0, 0, 0, 1, b'x'][..], &[0, 0, 0, 1, b'{']].concat();
        let t = Trousseau::decoder(&avec_queue(&ok)).expect("queue valide");
        assert_eq!(t.acces, Some(Acces { seul_amis: true, amis: vec!["x".into()] }));
        assert_eq!(&t.carnet[..], b"{");
    }
}
