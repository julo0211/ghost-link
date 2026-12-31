//! TPM 2.0 (couche 7) : scelle un secret de 32 octets sous la clé racine de stockage du TPM de CE
//! PC. Troisième facteur du coffre, avec la phrase de passe (Argon2id) et le compte Windows (DPAPI).
//!
//! Commandes TPM 2.0 brutes via TBS (TPM Base Services) : `TPM2_Create` d'un objet de données
//! scellées (KEYEDHASH, schéma nul) sous la clé racine que Windows provisionne en `0x81000001`, puis
//! `TPM2_Load` + `TPM2_Unseal` + `TPM2_FlushContext` à l'ouverture. Le TPM ne GARDE rien : le blob
//! (`Scelle`) vit dans le fichier du coffre, chiffré par une clé symétrique dérivée de la graine de
//! la clé racine, qui ne quitte jamais la puce. Aucun calcul asymétrique ne protège le secret : un
//! ordinateur quantique qui lirait le disque n'en tirerait rien (au contraire d'un chiffrement RSA
//! par la clé publique d'une clé TPM, dont la clé publique est sur le disque).
//!
//! Attributs : `fixedTPM | fixedParent` (jamais dupliqué ailleurs) et `userWithAuth` : la puce ne
//! rend le secret que contre une autorisation de 32 octets tirée de la phrase de passe (`coffre.rs`).
//! Un disque copié, même avec le mot de passe Windows cassé, ne permet donc pas d'essayer des phrases
//! ailleurs ; et sur ce PC, la puce compte les échecs (pas de `noDA`) et limite les essais.
//!
//! Ce compteur est commun à tout le PC (code PIN Windows Hello, BitLocker). `desceller` le lit avant
//! chaque essai et s'arrête à la moitié du plafond (`Martelage`) : des phrases mal tapées dans ghost
//! link ne verrouillent jamais le reste.
//!
//! Pas de session chiffrée : l'autorisation et le secret passent en clair entre le processus et le
//! TPM (un TPM discret sondé sur sa carte mère les livrerait ; un TPM du firmware comme Intel PTT ou
//! AMD fTPM n'a pas de bus à sonder).

use super::Secret;

/// Clé racine de stockage provisionnée par Windows (RSA 2048) : parent des objets scellés.
const SRK: u32 = 0x8100_0001;
const ST_SANS_SESSION: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_CREATE: u32 = 0x0000_0153;
const CC_LOAD: u32 = 0x0000_0157;
const CC_UNSEAL: u32 = 0x0000_015E;
const CC_FLUSH: u32 = 0x0000_0165;
const CC_READ_PUBLIC: u32 = 0x0000_0173;
const CC_GET_CAPABILITY: u32 = 0x0000_017A;
const RS_PW: u32 = 0x4000_0009;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
/// fixedTPM (bit 1) | fixedParent (4) | userWithAuth (6).
const ATTRIBUTS: u32 = (1 << 1) | (1 << 4) | (1 << 6);
const CAP_TPM_PROPERTIES: u32 = 6;
/// Trois propriétés qui se suivent : échecs comptés, plafond, secondes pour en oublier un.
const PT_LOCKOUT_COUNTER: u32 = 0x20E;
const PT_MAX_AUTH_FAIL: u32 = 0x20F;
const PT_LOCKOUT_INTERVAL: u32 = 0x210;
/// Une puce occupée est redemandée : tant de fois en tout, cette pause entre deux.
const ESSAIS: u32 = 8;
const PAUSE_ESSAI: std::time::Duration = std::time::Duration::from_millis(250);
/// Bornes des blobs rendus par le TPM (TPM2B_PRIVATE / TPM2B_PUBLIC d'un objet scellé : ≈ 100 o).
const MAX_BLOB: usize = 1024;

/// Objet scellé : ce que le coffre garde (rien n'en est secret sans le TPM qui l'a créé).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Scelle {
    pub(crate) public: Vec<u8>,
    pub(crate) prive: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ErreurTpm {
    /// Pas de TPM 2.0 joignable (absent, ou désactivé dans le BIOS).
    Absent,
    /// Le service de Windows qui parle à la puce (TBS) est arrêté ou désactivé.
    Service,
    /// Puce occupée ou à court de place, même après `ESSAIS` : rien n'est perdu.
    Occupee(&'static str, u32),
    /// Autorisation refusée : la phrase de passe n'est pas celle du coffre.
    Autorisation,
    /// Trop d'échecs d'autorisation sur ce PC : secondes à attendre, quand on les connaît.
    Pause(Option<u32>),
    /// L'objet scellé n'est pas, ou plus, celui de cette puce : puce réinitialisée, ou autre PC.
    Etranger(&'static str, u32),
    /// Autre refus : l'étape, et le code de retour TPM ou TBS.
    Refus(&'static str, u32),
    /// Réponse du TPM mal formée (ne devrait jamais arriver).
    Reponse(&'static str),
}

impl std::fmt::Display for ErreurTpm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => write!(f, "pas de TPM 2.0 utilisable sur ce PC"),
            Self::Service => write!(f, "le service TPM de Windows (TBS) est arrêté"),
            Self::Occupee(etape, code) => write!(f, "TPM occupé ({etape}, code 0x{code:08X})"),
            Self::Autorisation => write!(f, "le TPM refuse l'autorisation"),
            Self::Pause(Some(s)) => write!(f, "trop d'échecs : pause de {}", duree(*s)),
            Self::Pause(None) => write!(f, "trop d'échecs : le TPM impose une pause"),
            Self::Etranger(etape, code) => write!(f, "le TPM ne reconnaît pas ce secret ({etape}, code 0x{code:08X})"),
            Self::Refus(etape, code) => write!(f, "le TPM refuse ({etape}, code 0x{code:08X})"),
            Self::Reponse(etape) => write!(f, "réponse du TPM illisible ({etape})"),
        }
    }
}

/// Attente arrondie au-dessus, en minutes puis en heures.
pub(crate) fn duree(secondes: u32) -> String {
    match secondes.div_ceil(60) {
        m @ 0..=90 => format!("{} min", m.max(1)),
        m => format!("{} h", m.div_ceil(60)),
    }
}

/// Trie un code de retour, du service TBS (0x8028_4xxx) ou de la puce (spécification TPM 2.0,
/// partie 2, §6.6). Un code de « format 1 » (bit 7) porte aussi le numéro du paramètre, de la
/// poignée ou de la session en cause : retiré avant de comparer.
fn classer(etape: &'static str, code: u32) -> ErreurTpm {
    match code {
        0x8028_400F => return ErreurTpm::Absent,                                                  // TPM_NOT_FOUND
        0x8028_4008 | 0x8028_4010 => return ErreurTpm::Service,                                   // SERVICE_NOT_RUNNING, _DISABLED
        0x8028_4009 | 0x8028_400A | 0x8028_400B | 0x8028_400D => return ErreurTpm::Occupee(etape, code), // TOO_MANY_TBS_CONTEXTS, _RESOURCES, START_PENDING, COMMAND_CANCELED
        0x8028_4000..=0x8028_4FFF => return ErreurTpm::Refus(etape, code),
        _ => {}
    }
    let puce = if code & 0x80 != 0 { code & 0xBF } else { code & 0xFFF };
    match puce {
        // OBJECT_MEMORY, SESSION_MEMORY, MEMORY, SESSION_HANDLES, OBJECT_HANDLES, YIELDED, CANCELED,
        // TESTING, NV_RATE, RETRY, NV_UNAVAILABLE.
        0x902..=0x906 | 0x908..=0x90A | 0x920 | 0x922 | 0x923 => ErreurTpm::Occupee(etape, code),
        0x921 => ErreurTpm::Pause(None),                                                // LOCKOUT
        0x8E | 0xA2 if etape == DESCELLEMENT => ErreurTpm::Autorisation,                // AUTH_FAIL, BAD_AUTH
        0x9F | 0x8B if etape == CHARGEMENT => ErreurTpm::Etranger(etape, code),         // INTEGRITY, HANDLE
        _ => ErreurTpm::Refus(etape, code),
    }
}

const CHARGEMENT: &str = "chargement";
const DESCELLEMENT: &str = "descellement";

/// Refait `f` tant que la puce se dit occupée.
fn avec_reprises<T>(pause: std::time::Duration, mut f: impl FnMut() -> Result<T, ErreurTpm>) -> Result<T, ErreurTpm> {
    for _ in 1..ESSAIS {
        match f() {
            Err(ErreurTpm::Occupee(..)) => std::thread::sleep(pause),
            r => return r,
        }
    }
    f()
}

/// Anti-martelage de la puce, commun à tout le PC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Martelage {
    echecs: u32,
    plafond: u32,
    /// Secondes au bout desquelles la puce oublie un échec ; 0 : anti-martelage désactivé.
    intervalle: u32,
}

impl Martelage {
    /// Secondes à attendre avant l'essai suivant ; `None` : on peut essayer. Ghost link s'arrête à la
    /// moitié du plafond, le reste est pour le code PIN de l'utilisateur.
    fn pause(&self) -> Option<u32> {
        let seuil = self.plafond.div_ceil(2);
        if self.intervalle == 0 || self.echecs < seuil {
            return None;
        }
        Some((self.echecs - seuil + 1).saturating_mul(self.intervalle))
    }
}

/// Écriture big-endian d'une commande TPM.
struct Commande(Vec<u8>);

impl Commande {
    fn new(tag: u16, code: u32) -> Self {
        let mut c = Self(Vec::with_capacity(256));
        c.u16(tag).u32(0).u32(code);
        c
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    /// TPM2B : taille u16 puis octets.
    fn b(&mut self, o: &[u8]) -> &mut Self {
        self.u16(u16::try_from(o.len()).expect("TPM2B borné"));
        self.0.extend_from_slice(o);
        self
    }
    /// Zone d'autorisation : une session « mot de passe » (TPM_RS_PW).
    fn mot_de_passe(&mut self, acces: &[u8]) -> &mut Self {
        self.u32(9 + acces.len() as u32).u32(RS_PW).u16(0).u8(0x01).b(acces)
    }
    fn fin(mut self) -> Vec<u8> {
        let n = u32::try_from(self.0.len()).expect("commande bornée");
        self.0[2..6].copy_from_slice(&n.to_be_bytes());
        self.0
    }
}

/// Lecture bornée d'une réponse TPM.
struct Reponse<'a> {
    o: &'a [u8],
    etape: &'static str,
}

impl<'a> Reponse<'a> {
    /// Vérifie l'en-tête (taille annoncée = taille reçue, code de retour nul).
    fn new(o: &'a [u8], etape: &'static str) -> Result<Self, ErreurTpm> {
        let mut r = Self { o, etape };
        let _tag = r.u16()?;
        let taille = r.u32()? as usize;
        let code = r.u32()?;
        if taille != o.len() {
            return Err(ErreurTpm::Reponse(etape));
        }
        if code != 0 {
            return Err(classer(etape, code));
        }
        Ok(r)
    }
    fn octets(&mut self, n: usize) -> Result<&'a [u8], ErreurTpm> {
        if self.o.len() < n {
            return Err(ErreurTpm::Reponse(self.etape));
        }
        let (a, b) = self.o.split_at(n);
        self.o = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, ErreurTpm> {
        Ok(self.octets(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ErreurTpm> {
        Ok(u16::from_be_bytes(self.octets(2)?.try_into().expect("2 octets")))
    }
    fn u32(&mut self) -> Result<u32, ErreurTpm> {
        Ok(u32::from_be_bytes(self.octets(4)?.try_into().expect("4 octets")))
    }
    fn b(&mut self, max: usize) -> Result<&'a [u8], ErreurTpm> {
        let n = usize::from(self.u16()?);
        if n > max {
            return Err(ErreurTpm::Reponse(self.etape));
        }
        self.octets(n)
    }
}

fn cmd_create(secret: &Secret<32>, acces: &Secret<32>) -> Vec<u8> {
    let mut sensible = Commande(Vec::with_capacity(2 * (2 + 32)));
    sensible.b(acces.octets()).b(secret.octets());
    let mut public = Commande(Vec::new());
    public.u16(ALG_KEYEDHASH).u16(ALG_SHA256).u32(ATTRIBUTS).b(&[]).u16(ALG_NULL).b(&[]);
    let mut c = Commande::new(ST_SESSIONS, CC_CREATE);
    c.u32(SRK).mot_de_passe(&[]).b(&sensible.0).b(&public.0).b(&[]).u32(0);
    zeroize::Zeroize::zeroize(&mut sensible.0);
    c.fin()
}

fn lire_create(o: &[u8]) -> Result<Scelle, ErreurTpm> {
    let mut r = Reponse::new(o, "création")?;
    let _taille_parametres = r.u32()?;
    let prive = r.b(MAX_BLOB)?.to_vec();
    let public = r.b(MAX_BLOB)?.to_vec();
    if prive.is_empty() || public.is_empty() {
        return Err(ErreurTpm::Reponse("création"));
    }
    Ok(Scelle { public, prive })
}

fn cmd_load(s: &Scelle) -> Vec<u8> {
    let mut c = Commande::new(ST_SESSIONS, CC_LOAD);
    c.u32(SRK).mot_de_passe(&[]).b(&s.prive).b(&s.public);
    c.fin()
}

fn lire_load(o: &[u8]) -> Result<u32, ErreurTpm> {
    let mut r = Reponse::new(o, CHARGEMENT)?;
    let poignee = r.u32()?;
    // Objets transitoires : 0x80xxxxxx.
    if poignee >> 24 != 0x80 {
        return Err(ErreurTpm::Reponse(CHARGEMENT));
    }
    Ok(poignee)
}

fn cmd_unseal(poignee: u32, acces: &Secret<32>) -> Vec<u8> {
    let mut c = Commande::new(ST_SESSIONS, CC_UNSEAL);
    c.u32(poignee).mot_de_passe(acces.octets());
    c.fin()
}

fn lire_unseal(o: &[u8]) -> Result<Secret<32>, ErreurTpm> {
    let mut r = Reponse::new(o, DESCELLEMENT)?;
    let _taille_parametres = r.u32()?;
    let donnees = r.b(128)?;
    Secret::depuis(donnees).ok_or(ErreurTpm::Reponse(DESCELLEMENT))
}

fn cmd_martelage() -> Vec<u8> {
    let mut c = Commande::new(ST_SANS_SESSION, CC_GET_CAPABILITY);
    c.u32(CAP_TPM_PROPERTIES).u32(PT_LOCKOUT_COUNTER).u32(3);
    c.fin()
}

fn lire_martelage(o: &[u8]) -> Result<Martelage, ErreurTpm> {
    const ETAPE: &str = "compteur d'échecs";
    let mut r = Reponse::new(o, ETAPE)?;
    let _suite = r.u8()?;
    if r.u32()? != CAP_TPM_PROPERTIES {
        return Err(ErreurTpm::Reponse(ETAPE));
    }
    let n = r.u32()?;
    let (mut echecs, mut plafond, mut intervalle) = (None, None, None);
    for _ in 0..n.min(3) {
        let (propriete, valeur) = (r.u32()?, r.u32()?);
        match propriete {
            PT_LOCKOUT_COUNTER => echecs = Some(valeur),
            PT_MAX_AUTH_FAIL => plafond = Some(valeur),
            PT_LOCKOUT_INTERVAL => intervalle = Some(valeur),
            _ => {}
        }
    }
    match (echecs, plafond, intervalle) {
        (Some(echecs), Some(plafond), Some(intervalle)) => Ok(Martelage { echecs, plafond, intervalle }),
        _ => Err(ErreurTpm::Reponse(ETAPE)),
    }
}

fn cmd_flush(poignee: u32) -> Vec<u8> {
    let mut c = Commande::new(ST_SANS_SESSION, CC_FLUSH);
    c.u32(poignee);
    c.fin()
}

fn cmd_read_public(poignee: u32) -> Vec<u8> {
    let mut c = Commande::new(ST_SANS_SESSION, CC_READ_PUBLIC);
    c.u32(poignee);
    c.fin()
}

#[cfg(windows)]
mod tbs {
    use super::{classer, ErreurTpm};
    use windows_sys::Win32::System::TpmBaseServices::{
        Tbsi_Context_Create, Tbsip_Context_Close, Tbsip_Submit_Command, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS,
        TBS_CONTEXT_PARAMS2, TBS_CONTEXT_PARAMS2_0, TBS_CONTEXT_PARAMS2_0_0, TBS_CONTEXT_VERSION_TWO,
    };

    /// Contexte TBS, fermé à la destruction.
    pub(super) struct Contexte(*mut core::ffi::c_void);

    impl Contexte {
        pub(super) fn ouvrir() -> Result<Self, ErreurTpm> {
            // includeTpm20 = bit 2 du champ de bits.
            let p = TBS_CONTEXT_PARAMS2 { version: TBS_CONTEXT_VERSION_TWO, Anonymous: TBS_CONTEXT_PARAMS2_0 { Anonymous: TBS_CONTEXT_PARAMS2_0_0 { _bitfield: 1 << 2 } } };
            let mut h = std::ptr::null_mut();
            // SAFETY : `p` vit pendant l'appel ; TBS lit une structure de version 2 par ce pointeur.
            let r = unsafe { Tbsi_Context_Create(&p as *const TBS_CONTEXT_PARAMS2 as *const TBS_CONTEXT_PARAMS, &mut h) };
            match r {
                0 if !h.is_null() => Ok(Self(h)),
                c => Err(classer("contexte", c)),
            }
        }

        pub(super) fn soumettre(&self, commande: &[u8], etape: &'static str) -> Result<Vec<u8>, ErreurTpm> {
            let mut sortie = vec![0u8; 4096];
            let mut n = sortie.len() as u32;
            // SAFETY : la commande et le tampon de sortie vivent pendant l'appel ; TBS écrit au plus
            // `n` octets et y rend la taille réelle.
            let r = unsafe {
                Tbsip_Submit_Command(self.0, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, commande.as_ptr(), commande.len() as u32, sortie.as_mut_ptr(), &mut n)
            };
            if r != 0 {
                return Err(classer(etape, r));
            }
            sortie.truncate(n as usize);
            Ok(sortie)
        }
    }

    impl Drop for Contexte {
        fn drop(&mut self) {
            // SAFETY : poignée obtenue de Tbsi_Context_Create, fermée une seule fois.
            unsafe {
                Tbsip_Context_Close(self.0);
            }
        }
    }
}

/// Objet chargé dans le TPM, libéré (`TPM2_FlushContext`) à la destruction : le TPM n'a que
/// quelques emplacements d'objets transitoires.
#[cfg(windows)]
struct Charge<'a> {
    ctx: &'a tbs::Contexte,
    poignee: u32,
}

#[cfg(windows)]
impl Drop for Charge<'_> {
    fn drop(&mut self) {
        let _ = self.ctx.soumettre(&cmd_flush(self.poignee), "libération");
    }
}

/// Le TPM est-il utilisable pour sceller (TPM 2.0 joignable ET clé racine de Windows présente) ?
#[cfg(windows)]
pub(crate) fn disponible() -> Result<(), ErreurTpm> {
    avec_reprises(PAUSE_ESSAI, || {
        let ctx = tbs::Contexte::ouvrir()?;
        let o = ctx.soumettre(&cmd_read_public(SRK), "clé racine")?;
        Reponse::new(&o, "clé racine").map(|_| ())
    })
}

/// Scelle `secret` dans un objet que seul CE TPM saura rouvrir, et seulement contre `acces`.
#[cfg(windows)]
pub(crate) fn sceller(secret: &Secret<32>, acces: &Secret<32>) -> Result<Scelle, ErreurTpm> {
    avec_reprises(PAUSE_ESSAI, || {
        let ctx = tbs::Contexte::ouvrir()?;
        let mut commande = cmd_create(secret, acces);
        let r = ctx.soumettre(&commande, "création");
        zeroize::Zeroize::zeroize(&mut commande);
        lire_create(&r?)
    })
}

/// Rend le secret de `s` si `acces` est le bon. Une mauvaise autorisation compte un échec dans la
/// puce : pas d'essai si ghost link a déjà pris sa part du plafond.
#[cfg(windows)]
pub(crate) fn desceller(s: &Scelle, acces: &Secret<32>) -> Result<Secret<32>, ErreurTpm> {
    avec_reprises(PAUSE_ESSAI, || {
        let ctx = tbs::Contexte::ouvrir()?;
        let poignee = lire_load(&ctx.soumettre(&cmd_load(s), CHARGEMENT)?)?;
        let objet = Charge { ctx: &ctx, poignee };
        // Compteur illisible : on essaie quand même, la puce applique toujours son propre plafond.
        if let Some(attente) = martelage(&ctx).ok().and_then(|m| m.pause()) {
            return Err(ErreurTpm::Pause(Some(attente)));
        }
        let mut commande = cmd_unseal(objet.poignee, acces);
        let r = ctx.soumettre(&commande, DESCELLEMENT);
        zeroize::Zeroize::zeroize(&mut commande);
        let mut o = r?;
        let r = lire_unseal(&o);
        zeroize::Zeroize::zeroize(&mut o);
        r
    })
}

#[cfg(windows)]
fn martelage(ctx: &tbs::Contexte) -> Result<Martelage, ErreurTpm> {
    lire_martelage(&ctx.soumettre(&cmd_martelage(), "compteur d'échecs")?)
}

#[cfg(not(windows))]
pub(crate) fn disponible() -> Result<(), ErreurTpm> {
    Err(ErreurTpm::Absent)
}

#[cfg(not(windows))]
pub(crate) fn sceller(_secret: &Secret<32>, _acces: &Secret<32>) -> Result<Scelle, ErreurTpm> {
    Err(ErreurTpm::Absent)
}

#[cfg(not(windows))]
pub(crate) fn desceller(_s: &Scelle, _acces: &Secret<32>) -> Result<Secret<32>, ErreurTpm> {
    Err(ErreurTpm::Absent)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Octets exacts de TPM2_Create, relus champ par champ selon la partie 3 de la spécification
    /// TPM 2.0 (§12.1) : une erreur de marshalling se voit ici, pas seulement contre la puce.
    #[test]
    fn p7_commande_create_conforme() {
        let c = cmd_create(&Secret::depuis(&[0xAB; 32]).unwrap(), &Secret::depuis(&[0xCD; 32]).unwrap());
        let mut attendu = vec![0x80, 0x02];
        attendu.extend_from_slice(&(c.len() as u32).to_be_bytes());
        attendu.extend_from_slice(&[0, 0, 0x01, 0x53]); // TPM_CC_Create
        attendu.extend_from_slice(&[0x81, 0, 0, 0x01]); // parent : SRK
        attendu.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0x01, 0, 0]); // TPM_RS_PW, mot de passe vide
        attendu.extend_from_slice(&[0, 68, 0, 32]); // TPM2B_SENSITIVE_CREATE : userAuth 32 o, data 32 o
        attendu.extend_from_slice(&[0xCD; 32]);
        attendu.extend_from_slice(&[0, 32]);
        attendu.extend_from_slice(&[0xAB; 32]);
        // KEYEDHASH, SHA-256, attributs (bit 10 noDA ABSENT : la puce compte les échecs), schéma nul
        attendu.extend_from_slice(&[0, 14, 0, 0x08, 0, 0x0B, 0, 0, 0x00, 0x52, 0, 0, 0, 0x10, 0, 0]);
        attendu.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // outsideInfo vide, aucune sélection de PCR
        assert_eq!(c, attendu);
    }

    /// Octets exacts de TPM2_Unseal (§12.7) et TPM2_GetCapability (§30.2).
    #[test]
    fn p7_commandes_unseal_et_get_capability_conformes() {
        let c = cmd_unseal(0x8000_0001, &Secret::depuis(&[0xCD; 32]).unwrap());
        let mut attendu = vec![0x80, 0x02, 0, 0, 0, 59, 0, 0, 0x01, 0x5E, 0x80, 0, 0, 0x01];
        attendu.extend_from_slice(&[0, 0, 0, 41, 0x40, 0, 0, 0x09, 0, 0, 0x01, 0, 32]); // TPM_RS_PW, autorisation 32 o
        attendu.extend_from_slice(&[0xCD; 32]);
        assert_eq!(c, attendu);
        assert_eq!(cmd_martelage(), [0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A, 0, 0, 0, 6, 0, 0, 0x02, 0x0E, 0, 0, 0, 3]);
    }

    /// Codes de `winerror.h` (TBS_E_*) et de la spécification TPM 2.0 (partie 2, tables 16 à 18).
    #[test]
    fn p7_les_erreurs_de_la_puce_sont_triees() {
        use ErreurTpm::*;
        for (etape, code, attendu) in [
            ("contexte", 0x8028_400F, Absent),
            ("contexte", 0x8028_4008, Service),
            ("contexte", 0x8028_4010, Service),
            ("contexte", 0x8028_4009, Occupee("contexte", 0x8028_4009)),
            (CHARGEMENT, 0x8028_400A, Occupee(CHARGEMENT, 0x8028_400A)),
            ("contexte", 0x8028_400B, Occupee("contexte", 0x8028_400B)),
            (CHARGEMENT, 0x8028_400D, Occupee(CHARGEMENT, 0x8028_400D)),
            (CHARGEMENT, 0x8028_4012, Refus(CHARGEMENT, 0x8028_4012)), // ACCESS_DENIED
            (CHARGEMENT, 0x902, Occupee(CHARGEMENT, 0x902)),           // OBJECT_MEMORY
            (CHARGEMENT, 0x90A, Occupee(CHARGEMENT, 0x90A)),           // TESTING
            (DESCELLEMENT, 0x920, Occupee(DESCELLEMENT, 0x920)),       // NV_RATE
            (DESCELLEMENT, 0x922, Occupee(DESCELLEMENT, 0x922)),       // RETRY
            (DESCELLEMENT, 0x8028_0922, Occupee(DESCELLEMENT, 0x8028_0922)), // le même, en HRESULT
            (DESCELLEMENT, 0x921, Pause(None)),                        // LOCKOUT
            (DESCELLEMENT, 0x98E, Autorisation),                       // AUTH_FAIL, session 1
            (DESCELLEMENT, 0x9A2, Autorisation),                       // BAD_AUTH, session 1
            ("création", 0x98E, Refus("création", 0x98E)),             // l'autorisation de la clé racine, pas la phrase
            (CHARGEMENT, 0x98E, Refus(CHARGEMENT, 0x98E)),
            (CHARGEMENT, 0x1DF, Etranger(CHARGEMENT, 0x1DF)),          // INTEGRITY, paramètre 1
            (CHARGEMENT, 0x18B, Etranger(CHARGEMENT, 0x18B)),          // HANDLE : plus de clé racine
            (DESCELLEMENT, 0x18B, Refus(DESCELLEMENT, 0x18B)),
            (CHARGEMENT, 0x907, Refus(CHARGEMENT, 0x907)),             // LOCALITY
            (CHARGEMENT, 0x101, Refus(CHARGEMENT, 0x101)),             // FAILURE
        ] {
            assert_eq!(classer(etape, code), attendu, "{etape} 0x{code:08X}");
        }
    }

    #[test]
    fn p7_une_puce_occupee_est_redemandee() {
        let zero = std::time::Duration::ZERO;
        let mut n = 0;
        let r = avec_reprises(zero, || {
            n += 1;
            if n < 4 { Err(ErreurTpm::Occupee("x", 0x922)) } else { Ok(n) }
        });
        assert_eq!(r, Ok(4));
        // Toujours occupée : on s'arrête, et on le dit.
        let mut n = 0;
        let r: Result<(), _> = avec_reprises(zero, || {
            n += 1;
            Err(ErreurTpm::Occupee("x", 0x922))
        });
        assert_eq!((r, n), (Err(ErreurTpm::Occupee("x", 0x922)), ESSAIS));
        // Les autres refus ne se redemandent pas : une mauvaise autorisation compterait double.
        for e in [ErreurTpm::Autorisation, ErreurTpm::Pause(None), ErreurTpm::Etranger("x", 1), ErreurTpm::Absent] {
            let mut n = 0;
            let texte = e.to_string();
            let mut e = Some(e);
            let r: Result<(), _> = avec_reprises(zero, || {
                n += 1;
                Err(e.take().expect("un seul essai"))
            });
            assert_eq!((r.unwrap_err().to_string(), n), (texte, 1));
        }
    }

    /// Ghost link prend au plus la moitié des essais que la puce accorde au PC.
    #[test]
    fn p7_ghost_link_s_arrete_avant_de_verrouiller_le_pin() {
        let m = |echecs, plafond, intervalle| Martelage { echecs, plafond, intervalle }.pause();
        assert_eq!(m(0, 32, 7200), None);
        assert_eq!(m(15, 32, 7200), None);
        assert_eq!(m(16, 32, 7200), Some(7200));
        assert_eq!(m(18, 32, 7200), Some(3 * 7200));
        assert_eq!(m(0, 1, 600), None, "plafond de 1 : un essai reste possible");
        assert_eq!(m(1, 3, 600), None);
        assert_eq!(m(2, 3, 600), Some(600));
        assert_eq!(m(0, 0, 600), Some(600), "plafond nul : la puce refuse tout");
        assert_eq!(m(20, 32, 0), None, "anti-martelage désactivé");
        assert_eq!(m(u32::MAX, 2, u32::MAX), Some(u32::MAX), "jamais de débordement");
        assert_eq!([duree(0), duree(61), duree(5400), duree(7200), duree(7201)], ["1 min", "2 min", "90 min", "2 h", "3 h"]);
    }

    #[test]
    fn p7_compteur_d_echecs_lu_dans_la_reponse() {
        let reponse = |corps: &[u8]| {
            let mut v = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
            v.extend_from_slice(corps);
            let n = v.len() as u32;
            v[2..6].copy_from_slice(&n.to_be_bytes());
            v
        };
        let prop = |p: u32, v: u32| [p.to_be_bytes(), v.to_be_bytes()].concat();
        let corps = [&[0u8, 0, 0, 0, 6, 0, 0, 0, 3][..], &prop(0x20E, 2), &prop(0x20F, 32), &prop(0x210, 7200)].concat();
        assert_eq!(lire_martelage(&reponse(&corps)), Ok(Martelage { echecs: 2, plafond: 32, intervalle: 7200 }));
        for coupe in 0..corps.len() {
            assert!(lire_martelage(&reponse(&corps[..coupe])).is_err(), "corps tronqué à {coupe}");
        }
        let mut autre = corps.clone();
        autre[4] = 1; // une autre famille de propriétés
        assert!(lire_martelage(&reponse(&autre)).is_err());
        let sans = [&[0u8, 0, 0, 0, 6, 0, 0, 0, 2][..], &prop(0x20E, 2), &prop(0x20F, 32)].concat();
        assert!(lire_martelage(&reponse(&sans)).is_err(), "propriété manquante");
    }

    #[test]
    fn p7_reponses_hostiles_jamais_de_panique() {
        // En-tête annonçant une taille fausse, code d'erreur, TPM2B plus long que le reste…
        let mut ok = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
        ok.extend_from_slice(&[0, 0, 0, 4, 0, 2, 1, 2, 0, 1, 9]);
        let n = ok.len() as u32;
        ok[2..6].copy_from_slice(&n.to_be_bytes());
        assert_eq!(lire_create(&ok), Ok(Scelle { prive: vec![1, 2], public: vec![9] }));
        let mut erreur = ok.clone();
        erreur[6..10].copy_from_slice(&0x0000_098Bu32.to_be_bytes());
        assert_eq!(lire_create(&erreur), Err(ErreurTpm::Refus("création", 0x98B)));
        let mut graine = 0x2545_f491_4f6c_dd1du64;
        for longueur in 0..300usize {
            let o: Vec<u8> = (0..longueur)
                .map(|_| {
                    graine ^= graine << 13;
                    graine ^= graine >> 7;
                    graine ^= graine << 17;
                    graine as u8
                })
                .collect();
            let _ = lire_create(&o);
            let _ = lire_load(&o);
            let _ = lire_unseal(&o);
            let _ = lire_martelage(&o);
        }
        for coupe in 0..ok.len() {
            assert!(lire_create(&ok[..coupe]).is_err(), "réponse tronquée à {coupe}");
        }
    }

    /// Sur la vraie puce de cette machine. Sans TPM, le test le dit et s'arrête (les tests du
    /// format ci-dessus restent).
    #[cfg(windows)]
    #[test]
    fn p7_sceller_puis_desceller_sur_le_vrai_tpm() {
        if let Err(e) = disponible() {
            eprintln!("TPM indisponible ici ({e}) : test du TPM réel non exécuté");
            return;
        }
        let (secret, acces) = (Secret::<32>::aleatoire(), Secret::<32>::aleatoire());
        let s = sceller(&secret, &acces).expect("scellement");
        for interdit in [secret.octets(), acces.octets()] {
            assert!(!s.prive.windows(32).any(|w| w == interdit), "ni le secret ni l'autorisation en clair dans le blob");
        }
        assert!(desceller(&s, &acces).expect("descellement").egal(&secret));
        // Plusieurs fois : les objets chargés sont bien libérés (sinon le TPM manque d'emplacements).
        for _ in 0..8 {
            assert!(desceller(&s, &acces).unwrap().egal(&secret));
        }
        // Blob altéré : le TPM refuse (intégrité du blob, protégée par la clé racine).
        let mut abime = s.clone();
        let n = abime.prive.len();
        abime.prive[n - 3] ^= 0x40;
        assert!(matches!(desceller(&abime, &acces), Err(ErreurTpm::Etranger(..))), "comme une puce réinitialisée");
        // Partie publique d'un AUTRE objet scellé : refus aussi (le nom lie public et privé).
        let autre = sceller(&Secret::aleatoire(), &acces).unwrap();
        let melange = Scelle { public: autre.public.clone(), prive: s.prive.clone() };
        assert!(desceller(&melange, &acces).is_err());
        eprintln!("anti-martelage : {:?}", martelage(&tbs::Contexte::ouvrir().unwrap()).expect("compteur lisible"));
    }

    /// Une VRAIE mauvaise autorisation, donc un échec dans le compteur du PC (oublié au bout de
    /// l'intervalle) : à la demande seulement.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn p7_le_vrai_tpm_compte_une_mauvaise_autorisation() {
        let lire = || martelage(&tbs::Contexte::ouvrir().unwrap()).unwrap();
        let (secret, acces) = (Secret::<32>::aleatoire(), Secret::<32>::aleatoire());
        let s = sceller(&secret, &acces).expect("scellement");
        let avant = lire();
        assert!(avant.echecs < 4, "compteur déjà entamé ({avant:?}) : réessayer plus tard");
        assert_eq!(desceller(&s, &Secret::aleatoire()).err(), Some(ErreurTpm::Autorisation));
        let apres = lire();
        eprintln!("avant {avant:?}, après {apres:?}");
        assert_eq!(apres.echecs, avant.echecs + 1, "sans ce compteur, la puce se laisserait marteler");
        assert!(desceller(&s, &acces).unwrap().egal(&secret), "la bonne autorisation passe toujours");
    }
}
