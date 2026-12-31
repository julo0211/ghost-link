//! Cellules de taille constante et trafic de couverture (couche 6).
//!
//! Le chiffrement cache le texte d'un message, pas qu'il est parti : qui observe la ligne (opérateur,
//! Wi-Fi, relais) compte les messages, lit leur longueur et le rythme de la conversation. Ici, les
//! petits messages d'un lien forment un flux d'octets `[u32 longueur ‖ trame]…` découpé en cellules
//! toutes identiques vues de dehors : un flux QUIC, une écriture de `CELLULE` octets.
//!
//! Dès le premier message d'une conversation, envoyé ou reçu, une cellule part à chaque créneau dans
//! chaque sens, pleine ou vide (une cellule vide EST un leurre), jusqu'à un temps tiré au hasard
//! après le dernier message. L'observateur voit qu'une conversation a lieu ; pas qui écrit, ni
//! combien, ni quand. Limites dites dans `docs/securite/trafic-v1.md`.
//!
//! Cellule : `type ‖ numéro u32 ‖ n u16 ‖ charge (n octets) ‖ zéros`. Le récepteur lit chaque flux dans
//! sa tâche : c'est le numéro qui rétablit l'ordre. QUIC est fiable, donc un doublon, un trou qui dure
//! ou une longueur impossible viennent d'un pair fautif (ou d'un flux d'une époque effacée) : le lien
//! est fermé et le dit, aucun message ne se perd en silence.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{oneshot, Notify};
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

/// Premier octet d'un flux qui porte une cellule (absent des types 1-à-1 et de groupe de `net.rs`).
pub(crate) const KIND_CELLULE: u8 = 12;
/// Octets écrits par cellule : avec la marque de bourrage, un enregistrement de 1 024.
pub(crate) const CELLULE: usize = 1023;
const ENTETE: usize = 1 + 4 + 2;
pub(crate) const CHARGE_MAX: usize = CELLULE - ENTETE;
/// Plus grande trame admise : un texte de 512 Kio et quelques chaînes de 64 Kio au plus.
pub(crate) const TRAME_MAX: usize = 1 << 20;
/// Octets en attente d'envoi au plus : au-delà, l'envoi est refusé (et se voit).
const FILE_MAX: usize = 8 * TRAME_MAX;
/// Cellules en avance gardées en attendant celle qui manque. Celui qui envoie s'arrête à `FENETRE` de la
/// première que le pair n'a pas lue : un pair honnête reste loin de cette borne.
const AVANCE_MAX: u32 = 512;
/// Cellules envoyées au plus, à partir de la première que le pair n'a pas encore lue.
pub(crate) const FENETRE: usize = 64;
/// Jusqu'à tant de cellules en attente, une par créneau : la longueur d'un message ne se voit pas.
const PATIENCE: usize = 8;
/// Au-delà, tant de cellules par créneau : un long message se voit, mais ne bloque pas la conversation.
const RAFALE: usize = 32;

/// La connexion s'est fermée (ou la tâche d'envoi s'est arrêtée) avant le départ du message.
pub(crate) const FERME: &str = "la connexion s'est fermée avant l'envoi du message";

pub(crate) type Trame = Zeroizing<Vec<u8>>;

/// Réglage de l'utilisateur, lu à chaque créneau.
static COUVERTURE: AtomicBool = AtomicBool::new(true);

/// Active ou coupe le trafic de couverture, liens ouverts compris.
pub fn regler_couverture(active: bool) {
    COUVERTURE.store(active, Ordering::SeqCst);
}

/// Rythme d'un lien (les tests le raccourcissent).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rythme {
    pub(crate) creneau: Duration,
    /// La couverture dure `duree` + un tirage entre 0 et `alea` après le dernier message.
    pub(crate) duree: Duration,
    pub(crate) alea: Duration,
    /// Attente maximale d'une cellule manquante : PLUS que l'inactivité QUIC, ou une simple coupure réseau
    /// passerait pour une perturbation (même règle que `ratchet::DELAI_CONTROLE`).
    pub(crate) trou: Duration,
    pub(crate) active: &'static AtomicBool,
}

impl Rythme {
    pub(crate) fn par_defaut() -> Self {
        let (duree, alea) = if crate::profil::profil_jetable() { (20, 5) } else { (600, 300) };
        Self { creneau: Duration::from_millis(500), duree: Duration::from_secs(duree), alea: Duration::from_secs(alea), trou: super::ratchet::DELAI_CONTROLE, active: &COUVERTURE }
    }
}

/// Octets en clair qui attendent : ajoutés à la fin, pris au début, effacés dès qu'ils sont pris.
#[derive(Default)]
struct Tampon {
    octets: Zeroizing<Vec<u8>>,
    debut: usize,
}

impl Tampon {
    fn reste(&self) -> usize {
        self.octets.len() - self.debut
    }

    fn voir(&self) -> &[u8] {
        &self.octets[self.debut..]
    }

    fn ajouter(&mut self, morceaux: &[&[u8]]) {
        let ajout: usize = morceaux.iter().map(|m| m.len()).sum();
        if self.octets.len() + ajout > self.octets.capacity() {
            // Laisser `Vec` s'agrandir abandonnerait l'ancien tampon, en clair, dans la mémoire rendue.
            let mut neuf = Zeroizing::new(Vec::with_capacity((self.reste() + ajout).next_power_of_two()));
            neuf.extend_from_slice(self.voir());
            *self = Self { octets: neuf, debut: 0 };
        }
        for m in morceaux {
            self.octets.extend_from_slice(m);
        }
    }

    /// Efface les `n` premiers octets ; un tampon vidé rend sa mémoire.
    fn avancer(&mut self, n: usize) {
        let fin = self.debut + n;
        self.octets[self.debut..fin].zeroize();
        self.debut = fin;
        if self.debut == self.octets.len() {
            *self = Self::default();
        }
    }

    fn prendre(&mut self, n: usize) -> Trame {
        let pris = Zeroizing::new(self.voir()[..n].to_vec());
        self.avancer(n);
        pris
    }
}

/// Octets en attente d'envoi, découpés en cellules.
#[derive(Default)]
struct File {
    tampon: Tampon,
    numero: u32,
    /// Octets entrés et sortis depuis l'ouverture du lien.
    entres: u64,
    sortis: u64,
}

impl File {
    /// Met une trame en file ; rend la position de son dernier octet.
    fn pousser(&mut self, trame: &[u8]) -> u64 {
        self.tampon.ajouter(&[&(trame.len() as u32).to_be_bytes(), trame]);
        self.entres += 4 + trame.len() as u64;
        self.entres
    }

    /// Cellules qu'il faut pour vider la file.
    fn cellules(&self) -> usize {
        self.tampon.reste().div_ceil(CHARGE_MAX)
    }

    /// La cellule suivante, vide si rien n'attend ; `None` une fois les numéros épuisés.
    fn suivante(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let numero = self.numero;
        self.numero = numero.checked_add(1)?;
        let n = self.tampon.reste().min(CHARGE_MAX);
        let mut c = Zeroizing::new(vec![0u8; CELLULE]);
        c[0] = KIND_CELLULE;
        c[1..5].copy_from_slice(&numero.to_be_bytes());
        c[5..ENTETE].copy_from_slice(&(n as u16).to_be_bytes());
        c[ENTETE..ENTETE + n].copy_from_slice(&self.tampon.voir()[..n]);
        self.tampon.avancer(n);
        self.sortis += n as u64;
        Some(c)
    }
}

/// Pair fautif : le lien ne peut pas continuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Faute {
    Format,
    Doublon,
    TropLoin,
    Longueur,
    /// Une cellule manque depuis trop longtemps alors que les suivantes arrivent.
    Trou,
}

/// Remet les cellules reçues dans l'ordre et en extrait les trames.
pub(crate) struct Assembleur {
    prochain: u32,
    avance: BTreeMap<u32, Zeroizing<Vec<u8>>>,
    tampon: Tampon,
    patience: Duration,
    /// La cellule qui manque, et depuis quand on le sait.
    trou_depuis: Option<(u32, Instant)>,
}

impl Default for Assembleur {
    fn default() -> Self {
        Self::new(super::ratchet::DELAI_CONTROLE)
    }
}

impl Assembleur {
    pub(crate) fn new(patience: Duration) -> Self {
        Self { prochain: 0, avance: BTreeMap::new(), tampon: Tampon::default(), patience, trou_depuis: None }
    }

    /// Une cellule, sans son octet de type. Rend les trames qu'elle complète, dans l'ordre d'envoi.
    pub(crate) fn recevoir(&mut self, cellule: &[u8; CELLULE - 1]) -> Result<Vec<Trame>, Faute> {
        let numero = u32::from_be_bytes([cellule[0], cellule[1], cellule[2], cellule[3]]);
        let n = usize::from(u16::from_be_bytes([cellule[4], cellule[5]]));
        let charge = &cellule[ENTETE - 1..];
        if n > CHARGE_MAX || charge[n..].iter().any(|&o| o != 0) {
            return Err(Faute::Format);
        }
        if numero < self.prochain || self.avance.contains_key(&numero) {
            return Err(Faute::Doublon);
        }
        if numero - self.prochain >= AVANCE_MAX {
            return Err(Faute::TropLoin);
        }
        let mut trames = Vec::new();
        if numero == self.prochain {
            self.avaler(&charge[..n], &mut trames)?;
            while let Some(c) = self.avance.remove(&self.prochain) {
                self.avaler(&c, &mut trames)?;
            }
        } else {
            self.avance.insert(numero, Zeroizing::new(charge[..n].to_vec()));
        }
        let maintenant = Instant::now();
        match self.trou_depuis {
            _ if self.avance.is_empty() => self.trou_depuis = None,
            Some((k, depuis)) if k == self.prochain => {
                if maintenant.duration_since(depuis) > self.patience {
                    return Err(Faute::Trou);
                }
            }
            _ => self.trou_depuis = Some((self.prochain, maintenant)),
        }
        Ok(trames)
    }

    /// Ajoute la charge de la cellule attendue et sort les trames complètes.
    fn avaler(&mut self, charge: &[u8], trames: &mut Vec<Trame>) -> Result<(), Faute> {
        self.prochain = self.prochain.checked_add(1).ok_or(Faute::TropLoin)?;
        self.tampon.ajouter(&[charge]);
        loop {
            let vu = self.tampon.voir();
            let Some(longueur) = vu.first_chunk::<4>() else {
                return Ok(());
            };
            let longueur = u32::from_be_bytes(*longueur) as usize;
            if longueur > TRAME_MAX {
                return Err(Faute::Longueur);
            }
            if vu.len() < 4 + longueur {
                return Ok(());
            }
            self.tampon.avancer(4);
            trames.push(self.tampon.prendre(longueur));
        }
    }

    /// Numéro de la cellule qui manque, si d'autres attendent derrière elle.
    #[cfg(test)]
    pub(crate) fn trou(&self) -> Option<u32> {
        (!self.avance.is_empty()).then_some(self.prochain)
    }
}

struct Sortie {
    file: File,
    /// Position de fin de chaque trame en file, et qui prévenir quand elle est partie.
    attentes: VecDeque<(u64, oneshot::Sender<()>)>,
    fin_couverture: Option<Instant>,
    arretee: bool,
}

enum Action {
    /// Tant de cellules, tout de suite.
    Emettre(usize),
    /// Jusqu'au prochain créneau ; sans créneau, jusqu'au prochain message.
    Attendre(Option<Instant>),
}

/// État partagé entre un lien et sa tâche d'envoi.
pub(crate) struct Cadence {
    sortie: Mutex<Sortie>,
    reveil: Notify,
    pub(crate) entree: tokio::sync::Mutex<Assembleur>,
    pub(crate) rythme: Rythme,
    /// Motif de la faute qui a fermé le lien, s'il y en a une.
    pub(crate) echec: OnceLock<&'static str>,
    /// Cellules parties, et combien étaient des leurres (diagnostic, jamais envoyé).
    pub(crate) parties: AtomicU64,
    pub(crate) leurres: AtomicU64,
    /// Jusqu'à quelle position de la file l'application du pair a tout lu (`emetteur`).
    pub(crate) lues: tokio::sync::watch::Sender<u64>,
}

impl Cadence {
    pub(crate) fn new(rythme: Rythme) -> Self {
        Self {
            sortie: Mutex::new(Sortie { file: File::default(), attentes: VecDeque::new(), fin_couverture: None, arretee: false }),
            reveil: Notify::new(),
            entree: tokio::sync::Mutex::new(Assembleur::new(rythme.trou)),
            rythme,
            echec: OnceLock::new(),
            parties: AtomicU64::new(0),
            leurres: AtomicU64::new(0),
            lues: tokio::sync::watch::Sender::new(0),
        }
    }

    fn sortie(&self) -> std::sync::MutexGuard<'_, Sortie> {
        self.sortie.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Position de la file atteinte par la dernière cellule partie.
    pub(crate) fn sortis(&self) -> u64 {
        self.sortie().file.sortis
    }

    /// Envoie une trame ; rend la main quand sa dernière cellule est remise à QUIC. Rend la position de sa fin dans la file :
    /// le pair a lu la trame entière quand `lues` l'atteint.
    pub(crate) async fn envoyer(&self, trame: &[u8], conversation: bool) -> Result<u64, &'static str> {
        let (fin, partie) = self.placer(trame, conversation)?;
        partie.await.map(|()| fin).map_err(|_| FERME)
    }

    /// Met une trame en file sans attendre : sa place est prise au retour. Le récepteur se résout quand
    /// sa dernière cellule est remise à QUIC, ou échoue si le lien se ferme avant. `conversation` : un
    /// message de l'utilisateur, qui lance ou prolonge la couverture.
    pub(crate) fn deposer(&self, trame: &[u8], conversation: bool) -> Result<oneshot::Receiver<()>, &'static str> {
        self.placer(trame, conversation).map(|(_, partie)| partie)
    }

    fn placer(&self, trame: &[u8], conversation: bool) -> Result<(u64, oneshot::Receiver<()>), &'static str> {
        if trame.len() > TRAME_MAX {
            return Err("message trop long pour être envoyé");
        }
        let place = {
            let mut s = self.sortie();
            if s.arretee {
                return Err(FERME);
            }
            if s.file.tampon.reste() + 4 + trame.len() > FILE_MAX {
                return Err("trop de messages attendent déjà leur envoi : réessaie dans un instant");
            }
            let fin = s.file.pousser(trame);
            let (tx, rx) = oneshot::channel();
            s.attentes.push_back((fin, tx));
            if conversation {
                self.prolonger(&mut s);
            }
            (fin, rx)
        };
        self.reveil.notify_one();
        Ok(place)
    }

    /// Un message de conversation est parti ou arrivé : la couverture dure encore un moment.
    pub(crate) fn noter_conversation(&self) {
        {
            let mut s = self.sortie();
            if s.arretee {
                return;
            }
            self.prolonger(&mut s);
        }
        self.reveil.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn conversation_notee(&self) -> bool {
        self.sortie().fin_couverture.is_some()
    }

    /// La fin est retirée au hasard à chaque message : elle ne dépend ni de leur nombre ni de qui écrit.
    fn prolonger(&self, s: &mut Sortie) {
        let mut tirage = [0u8; 4];
        crate::crypto::alea::remplir(&mut tirage);
        let part = f64::from(u32::from_le_bytes(tirage)) / f64::from(u32::MAX);
        s.fin_couverture = Some(Instant::now() + self.rythme.duree + self.rythme.alea.mul_f64(part));
    }

    fn prochaine_action(&self, creneau: &mut Option<Instant>) -> Action {
        let s = self.sortie();
        let maintenant = Instant::now();
        let attente = s.file.cellules();
        let reglage = self.rythme.active.load(Ordering::SeqCst);
        let couvert = reglage && s.fin_couverture.is_some_and(|fin| maintenant < fin);
        // Couverture finie : ce qui attend encore garde ses créneaux, sinon sa fin daterait un envoi.
        if !(couvert || reglage && creneau.is_some() && attente > 0) {
            *creneau = None;
            return if attente > 0 { Action::Emettre(1) } else { Action::Attendre(None) };
        }
        let quand = *creneau.get_or_insert(maintenant);
        if maintenant < quand {
            return Action::Attendre(Some(quand));
        }
        // Créneaux à heure fixe ; après un long retard (veille du PC), on repart d'ici sans rattrapage.
        let suivant = quand + self.rythme.creneau;
        *creneau = Some(if suivant > maintenant { suivant } else { maintenant + self.rythme.creneau });
        Action::Emettre(if attente > PATIENCE { attente.min(RAFALE) } else { 1 })
    }

    fn suivante(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut s = self.sortie();
        let leurre = s.file.cellules() == 0;
        let cellule = s.file.suivante()?;
        self.parties.fetch_add(1, Ordering::Relaxed);
        if leurre {
            self.leurres.fetch_add(1, Ordering::Relaxed);
        }
        Some(cellule)
    }

    /// Prévient les envois dont la dernière cellule vient de partir.
    fn prevenir(&self) {
        let mut s = self.sortie();
        let sortis = s.file.sortis;
        while s.attentes.front().is_some_and(|(fin, _)| *fin <= sortis) {
            if let Some((_, tx)) = s.attentes.pop_front() {
                let _ = tx.send(());
            }
        }
    }
}

/// Fin de la tâche d'envoi, quelle qu'en soit la cause : les envois en attente échouent (leur
/// émetteur est lâché), et ce qui restait en file est effacé.
struct Fin(Arc<Cadence>);

impl Drop for Fin {
    fn drop(&mut self) {
        let mut s = self.0.sortie();
        s.arretee = true;
        s.attentes.clear();
        s.file = File::default();
    }
}

/// Tâche d'envoi d'un lien : `emettre` remet une cellule au réseau, `None` si le lien est mort.
/// S'arrête avec le lien (`arret` lâché) ; les envois en attente échouent alors.
pub(crate) async fn mener<E, F>(cadence: Arc<Cadence>, mut arret: oneshot::Receiver<()>, mut emettre: E)
where
    E: FnMut(Zeroizing<Vec<u8>>) -> F,
    F: Future<Output = Option<()>>,
{
    let _fin = Fin(Arc::clone(&cadence));
    let mut creneau = None;
    loop {
        match cadence.prochaine_action(&mut creneau) {
            Action::Emettre(n) => {
                for _ in 0..n {
                    let Some(cellule) = cadence.suivante() else {
                        return;
                    };
                    let partie = tokio::select! {
                        biased;
                        _ = &mut arret => return,
                        p = emettre(cellule) => p,
                    };
                    if partie.is_none() {
                        return;
                    }
                    cadence.prevenir();
                }
            }
            Action::Attendre(quand) => {
                let creneau_venu = async {
                    match quand {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    biased;
                    _ = &mut arret => return,
                    _ = creneau_venu => {}
                    _ = cadence.reveil.notified(), if quand.is_none() => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corps(c: &[u8]) -> [u8; CELLULE - 1] {
        assert_eq!((c.len(), c[0]), (CELLULE, KIND_CELLULE));
        c[1..].try_into().unwrap()
    }

    fn cellule(numero: u32, charge: &[u8]) -> [u8; CELLULE - 1] {
        let mut c = [0u8; CELLULE - 1];
        c[..4].copy_from_slice(&numero.to_be_bytes());
        c[4..6].copy_from_slice(&(charge.len() as u16).to_be_bytes());
        c[6..6 + charge.len()].copy_from_slice(charge);
        c
    }

    fn trame(n: usize, graine: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(31) ^ graine).collect()
    }

    /// Plusieurs messages courts partagent une cellule, un long en prend plusieurs, et une cellule
    /// vide est un leurre qui ne livre rien.
    #[test]
    fn p8_les_trames_traversent_les_cellules() {
        let envoyees: Vec<Vec<u8>> = [1usize, 3, 0, CHARGE_MAX - 4, CHARGE_MAX, 5_000, 1].iter().enumerate().map(|(i, &n)| trame(n, i as u8)).collect();
        let (mut f, mut a) = (File::default(), Assembleur::default());
        let mut recues = Vec::new();
        assert!(a.recevoir(&corps(&f.suivante().unwrap())).unwrap().is_empty(), "leurre");
        for t in &envoyees[..3] {
            f.pousser(t);
        }
        assert_eq!(f.cellules(), 1, "trois messages courts, une cellule");
        recues.extend(a.recevoir(&corps(&f.suivante().unwrap())).unwrap());
        assert_eq!(recues.len(), 3);
        for t in &envoyees[3..] {
            f.pousser(t);
        }
        while f.cellules() > 0 {
            recues.extend(a.recevoir(&corps(&f.suivante().unwrap())).unwrap());
        }
        assert!(a.recevoir(&corps(&f.suivante().unwrap())).unwrap().is_empty());
        assert_eq!(recues.iter().map(|t| t.to_vec()).collect::<Vec<_>>(), envoyees);
        assert_eq!(f.entres, f.sortis);
        assert_eq!((f.tampon.reste(), a.tampon.reste()), (0, 0));
    }

    #[test]
    fn p8_les_cellules_arrivees_dans_le_desordre_sont_remises_en_ordre() {
        let mut f = File::default();
        let envoyees = [trame(3_000, 1), trame(10, 2), trame(2_000, 3)];
        for t in &envoyees {
            f.pousser(t);
        }
        let mut cellules: Vec<_> = (0..f.cellules()).map(|_| corps(&f.suivante().unwrap())).collect();
        cellules.reverse();
        let mut a = Assembleur::default();
        let mut recues = Vec::new();
        let n = cellules.len();
        for (i, c) in cellules.iter().enumerate() {
            recues.extend(a.recevoir(c).unwrap());
            assert_eq!(a.trou(), (i + 1 < n).then_some(0), "la cellule 0 arrive en dernier");
        }
        assert_eq!(recues.iter().map(|t| t.to_vec()).collect::<Vec<_>>(), envoyees);
    }

    #[test]
    fn p8_les_cellules_hostiles_sont_refusees() {
        let frais = Assembleur::default;
        let mut a = frais();
        a.recevoir(&cellule(0, b"")).unwrap();
        assert_eq!(a.recevoir(&cellule(0, b"")), Err(Faute::Doublon), "déjà livrée");
        let mut a = frais();
        a.recevoir(&cellule(5, b"")).unwrap();
        assert_eq!(a.recevoir(&cellule(5, b"")), Err(Faute::Doublon), "déjà en attente");
        assert!(frais().recevoir(&cellule(AVANCE_MAX - 1, b"")).is_ok());
        assert_eq!(frais().recevoir(&cellule(AVANCE_MAX, b"")), Err(Faute::TropLoin));
        assert_eq!(frais().recevoir(&cellule(u32::MAX, b"")), Err(Faute::TropLoin));
        let mut c = cellule(0, &[]);
        c[4..6].copy_from_slice(&((CHARGE_MAX + 1) as u16).to_be_bytes());
        assert_eq!(frais().recevoir(&c), Err(Faute::Format), "charge plus longue que la cellule");
        let mut c = cellule(0, b"");
        c[CELLULE - 2] = 1;
        assert_eq!(frais().recevoir(&c), Err(Faute::Format), "octet après la charge");
        assert_eq!(frais().recevoir(&cellule(0, &(TRAME_MAX as u32 + 1).to_be_bytes())), Err(Faute::Longueur));
        assert!(frais().recevoir(&cellule(0, &(TRAME_MAX as u32).to_be_bytes())).is_ok(), "la plus grande trame admise");
    }

    /// Suites de cellules d'un pair hostile : numéros, longueurs et bourrages abîmés. La dernière cellule d'une
    /// graine perd ses zéros (le lecteur les remet) : les mutations tombent sur son en-tête.
    #[test]
    fn c9_fuzz_cellules() {
        let graine = |tailles: &[usize]| {
            let mut f = File::default();
            for (i, &n) in tailles.iter().enumerate() {
                f.pousser(&trame(n, i as u8));
            }
            let n = f.cellules().max(1);
            let mut suite: Vec<u8> = (0..n).flat_map(|_| corps(&f.suivante().unwrap())).collect();
            suite.truncate(suite.iter().rposition(|&o| o != 0).map_or(6, |i| i + 1));
            suite
        };
        let graines = [graine(&[]), graine(&[1, 3, 0, 40]), graine(&[CHARGE_MAX - 4, 10]), graine(&[2_500, 7])];
        let n = |x: usize| x as u64;
        let bornes = [n(CHARGE_MAX), n(CHARGE_MAX) + 1, n(TRAME_MAX), n(TRAME_MAX) + 1, u64::from(AVANCE_MAX) - 1, u64::from(AVANCE_MAX)];
        crate::lecteurs::campagne("cellules", 0x72_65_73_05, &graines, 200_000, &bornes);
    }

    /// Une coupure réseau plus courte que l'inactivité QUIC laisse la connexion en vie : elle ne doit ni couper
    /// la session, ni passer pour une perturbation (même règle que `ratchet::DELAI_CONTROLE`).
    #[test]
    fn p8_une_coupure_reseau_n_est_pas_un_trou() {
        let mini = crate::net::INACTIVITE_MAX_QUIC + Duration::from_secs(30);
        let r = Rythme::par_defaut();
        assert!(r.trou >= mini, "{:?} : une coupure de moins de {:?} couperait la session", r.trou, crate::net::INACTIVITE_MAX_QUIC);
        assert_eq!(Assembleur::default().patience, r.trou);
    }

    /// Une cellule manquante est attendue un moment, pas indéfiniment : passé le délai, c'est une faute,
    /// et le lien se ferme au lieu de retenir pour toujours les messages suivants.
    #[tokio::test(start_paused = true)]
    async fn p8_une_cellule_manquante_trop_longtemps_est_une_faute() {
        let mut a = Assembleur::new(Duration::from_secs(30));
        assert!(a.recevoir(&cellule(1, b"")).unwrap().is_empty());
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(a.recevoir(&cellule(2, b"")).is_ok(), "encore dans le délai");
        // Le trou se comble : le suivant a droit à un délai entier.
        a.recevoir(&cellule(0, b"")).unwrap();
        a.recevoir(&cellule(4, b"")).unwrap();
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(a.recevoir(&cellule(5, b"")).is_ok());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(a.recevoir(&cellule(6, b"")), Err(Faute::Trou));
    }

    /// Suites valides abîmées au hasard (ordre, doublon, octet retourné, cellule perdue) : des trames
    /// ou une faute, jamais de panique, et la mémoire reste bornée.
    #[test]
    fn p8_cellules_abimees_jamais_de_panique() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut alea = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let (mut livrees, mut fautes) = (0usize, 0usize);
        for _ in 0..400 {
            let mut f = File::default();
            for _ in 0..alea(6) {
                f.pousser(&trame(alea(3_000), alea(256) as u8));
            }
            let mut cellules: Vec<_> = (0..f.cellules() + alea(3)).map(|_| corps(&f.suivante().unwrap())).collect();
            for _ in 0..alea(4) {
                if cellules.is_empty() {
                    break;
                }
                let (i, j) = (alea(cellules.len()), alea(cellules.len()));
                match alea(4) {
                    0 => cellules.swap(i, j),
                    1 => {
                        let c = cellules[i];
                        cellules.insert(j, c);
                    }
                    2 => cellules[i][alea(CELLULE - 1)] ^= 1 << alea(8),
                    _ => {
                        cellules.remove(i);
                    }
                }
            }
            let mut a = Assembleur::default();
            for c in &cellules {
                match a.recevoir(c) {
                    Ok(t) => livrees += t.len(),
                    Err(_) => {
                        fautes += 1;
                        break;
                    }
                }
                assert!(a.tampon.reste() <= 4 + TRAME_MAX && a.avance.len() < AVANCE_MAX as usize);
            }
        }
        assert!(livrees > 200 && fautes > 50, "{livrees} trames, {fautes} fautes : le générateur ne couvre plus les deux cas");
    }

    // --- Cadence : temps simulé, aucun réseau.

    fn rythme(active: bool) -> Rythme {
        Rythme {
            creneau: Duration::from_millis(500),
            duree: Duration::from_secs(60),
            alea: Duration::ZERO,
            trou: Duration::from_secs(30),
            active: Box::leak(Box::new(AtomicBool::new(active))),
        }
    }

    /// Ce que voit un observateur : l'instant (en ms) et la taille de chaque cellule.
    type Vu = Arc<Mutex<Vec<(u128, Vec<u8>)>>>;

    fn lancer(r: Rythme) -> (Arc<Cadence>, oneshot::Sender<()>, Vu) {
        let c = Arc::new(Cadence::new(r));
        let (arret, attente) = oneshot::channel();
        let vu: Vu = Arc::default();
        let (debut, v) = (Instant::now(), vu.clone());
        tokio::spawn(mener(c.clone(), attente, move |cellule| {
            v.lock().unwrap().push((debut.elapsed().as_millis(), cellule.to_vec()));
            std::future::ready(Some(()))
        }));
        (c, arret, vu)
    }

    fn silhouette(vu: &Vu) -> Vec<(u128, usize)> {
        vu.lock().unwrap().iter().map(|(t, c)| (*t, c.len())).collect()
    }

    fn livrees(vu: &Vu) -> Vec<Vec<u8>> {
        let mut a = Assembleur::default();
        vu.lock().unwrap().iter().flat_map(|(_, c)| a.recevoir(&corps(c)).unwrap()).map(|t| t.to_vec()).collect()
    }

    /// LA propriété de la couche : un message ou trente, l'observateur voit la même chose.
    #[tokio::test(start_paused = true)]
    async fn p8_un_message_ou_trente_meme_silhouette() {
        // Discret : un message à t = 0, un autre à t = 40 s.
        let (c, _a, vu1) = lancer(rythme(true));
        c.envoyer(b"oui", true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(40)).await;
        c.envoyer(b"non", true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(100)).await;
        // Bavard : trente messages de toutes tailles, à des instants quelconques, le dernier à 40 s.
        let (c, _a, vu2) = lancer(rythme(true));
        let debut = Instant::now();
        let mut textes = Vec::new();
        for i in 0..30u64 {
            let t = trame(1 + (i as usize * 97) % 900, i as u8);
            textes.push(t.clone());
            let c = c.clone();
            let quand = debut + Duration::from_millis(if i == 0 { 0 } else if i == 29 { 40_000 } else { 137 + i * 1_310 });
            tokio::spawn(async move {
                tokio::time::sleep_until(quand).await;
                c.envoyer(&t, true).await.unwrap();
            });
        }
        tokio::time::sleep(Duration::from_secs(140)).await;
        assert_eq!(livrees(&vu1), [b"oui".to_vec(), b"non".to_vec()]);
        assert_eq!(livrees(&vu2), textes, "dans l'ordre, rien de perdu");
        assert_eq!(silhouette(&vu1), silhouette(&vu2));
        // Une cellule tous les 500 ms, de 0 à 40 s + 60 s de couverture.
        let s = silhouette(&vu1);
        assert!(s.windows(2).all(|w| w[1].0 - w[0].0 == 500), "créneaux irréguliers");
        assert!((s.len() as i64 - 200).abs() <= 1, "{} cellules", s.len());
    }

    /// Le pair écrit, nous non : notre sens est couvert quand même, sinon la ligne dirait qui parle.
    #[tokio::test(start_paused = true)]
    async fn p8_un_message_recu_couvre_aussi_notre_sens() {
        let (c, _a, vu) = lancer(rythme(true));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(vu.lock().unwrap().is_empty(), "rien avant la conversation");
        c.noter_conversation();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let n = vu.lock().unwrap().len();
        assert!((20..=21).contains(&n), "{n} leurres en 10 s");
        assert_eq!(c.leurres.load(Ordering::SeqCst), n as u64);
        assert!(livrees(&vu).is_empty());
    }

    /// Une trame de service (liste des membres…) ne lance pas dix minutes de couverture ; pendant une
    /// conversation, elle prend un créneau comme le reste.
    #[tokio::test(start_paused = true)]
    async fn p8_une_trame_de_service_ne_lance_pas_la_couverture() {
        let (c, _a, vu) = lancer(rythme(true));
        c.envoyer(&trame(3_000, 1), false).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(silhouette(&vu), [(0, CELLULE); 3], "partie d'un coup, puis silence");
        c.envoyer(b"salut", true).await.unwrap();
        c.envoyer(b"membres", false).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let s = silhouette(&vu);
        assert!(s[3..].windows(2).all(|w| w[1].0 - w[0].0 == 500) && s.len() > 10, "{s:?}");
        assert_eq!(livrees(&vu)[1..], [b"salut".to_vec(), b"membres".to_vec()]);
    }

    /// Réglage coupé : mêmes cellules, tout de suite, sans leurre. Coupé en route : les leurres cessent.
    #[tokio::test(start_paused = true)]
    async fn p8_sans_couverture_aucun_leurre() {
        let r = rythme(false);
        let (c, _a, vu) = lancer(r);
        for t in [&b"a"[..], b"b"] {
            c.envoyer(t, true).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(silhouette(&vu), [(0, CELLULE); 2]);
        r.active.store(true, Ordering::SeqCst);
        c.envoyer(b"c", true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(c.leurres.load(Ordering::SeqCst) >= 9);
        r.active.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let n = vu.lock().unwrap().len();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(vu.lock().unwrap().len(), n);
    }

    /// Un long message accélère au lieu de bloquer la conversation plusieurs minutes.
    #[tokio::test(start_paused = true)]
    async fn p8_un_long_message_part_plus_vite() {
        let (c, _a, vu) = lancer(rythme(true));
        let t0 = Instant::now();
        c.envoyer(&trame(CHARGE_MAX * PATIENCE - 4, 1), true).await.unwrap();
        assert_eq!(t0.elapsed(), Duration::from_millis(500 * (PATIENCE as u64 - 1)), "une par créneau jusqu'à {PATIENCE}");
        assert!(silhouette(&vu).windows(2).all(|w| w[1].0 - w[0].0 == 500));
        let t0 = Instant::now();
        c.envoyer(&trame(512 * 1024, 2), true).await.unwrap();
        assert!(t0.elapsed() <= Duration::from_secs(15), "512 Kio en {:?}", t0.elapsed());
        assert_eq!(livrees(&vu).len(), 2);
    }

    /// L'échec d'un envoi se voit : réseau qui refuse, lien fermé, file pleine, trame démesurée.
    #[tokio::test(start_paused = true)]
    async fn p8_un_envoi_qui_echoue_le_dit() {
        let c = Arc::new(Cadence::new(rythme(true)));
        let (_arret, attente) = oneshot::channel();
        let mut restantes = 2;
        tokio::spawn(mener(c.clone(), attente, move |_| {
            restantes -= 1;
            std::future::ready((restantes >= 0).then_some(()))
        }));
        assert!(c.envoyer(&trame(10, 1), true).await.is_ok());
        assert!(c.envoyer(&trame(5 * CHARGE_MAX, 2), true).await.is_err(), "le réseau a refusé la troisième cellule");
        assert!(c.envoyer(b"x", true).await.is_err(), "tâche arrêtée");

        let (c, arret, vu) = lancer(rythme(true));
        c.envoyer(b"x", true).await.unwrap();
        let c2 = c.clone();
        let en_cours = tokio::spawn(async move { c2.envoyer(&trame(6 * CHARGE_MAX, 3), true).await });
        tokio::time::sleep(Duration::from_millis(700)).await;
        drop(arret);
        assert!(en_cours.await.unwrap().is_err(), "lien fermé en plein envoi");
        let n = vu.lock().unwrap().len();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(vu.lock().unwrap().len(), n, "plus rien après la fermeture");

        let c = Cadence::new(rythme(true));
        let gros = vec![0u8; TRAME_MAX + 1];
        assert!(c.envoyer(&gros, true).await.is_err(), "au-delà de la plus grande trame");
        for _ in 0..7 {
            let attente = c.envoyer(&gros[1..], false);
            assert!(tokio::time::timeout(Duration::from_millis(1), attente).await.is_err(), "en file");
        }
        assert!(c.envoyer(&gros[1..], false).await.is_err(), "file pleine");
    }

    /// La couverture s'arrête à un instant tiré au hasard : sa fin ne date pas le dernier message.
    #[tokio::test(start_paused = true)]
    async fn p8_la_fin_de_la_couverture_est_tiree_au_hasard() {
        let mut durees = std::collections::BTreeSet::new();
        for _ in 0..12 {
            let (c, _a, vu) = lancer(Rythme { alea: Duration::from_secs(60), ..rythme(true) });
            c.envoyer(b"x", true).await.unwrap();
            tokio::time::sleep(Duration::from_secs(150)).await;
            let fin = vu.lock().unwrap().last().unwrap().0;
            assert!((59_000..=120_500).contains(&fin), "{fin} ms");
            durees.insert(fin / 2_000);
        }
        assert!(durees.len() >= 5, "{durees:?}");
    }

    /// La couverture qui s'arrête au milieu d'un message ne lâche pas le reste d'un coup : sa fin
    /// daterait un envoi. Ce qui attend encore garde ses créneaux.
    #[tokio::test(start_paused = true)]
    async fn p8_un_message_en_cours_garde_ses_creneaux_apres_la_couverture() {
        let (c, _a, vu) = lancer(Rythme { duree: Duration::from_secs(1), ..rythme(true) });
        c.envoyer(&trame(CHARGE_MAX * PATIENCE - 4, 1), true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let s = silhouette(&vu);
        assert_eq!(s.len(), PATIENCE, "{s:?}");
        assert!(s.windows(2).all(|w| w[1].0 - w[0].0 == 500), "le reste est parti d'un coup : {s:?}");
    }

    /// Le rythme réel est celui annoncé : un créneau de 500 ms, 600 s de couverture plus 0 à 300 s
    /// tirées au hasard (20 s + 0 à 5 s dans un profil jetable), et chaque lien lit le réglage de
    /// l'utilisateur, pas une copie prise à son ouverture.
    #[test]
    fn p8_le_rythme_par_defaut_est_celui_annonce() {
        let r = Rythme::par_defaut();
        assert_eq!(r.creneau, Duration::from_millis(500));
        let attendu = match crate::profil::profil_jetable() {
            true => (20, 5),
            false => (600, 300),
        };
        assert_eq!((r.duree.as_secs(), r.alea.as_secs()), attendu);
        assert!(std::ptr::eq(r.active, &COUVERTURE), "le réglage COUVERTURE doit piloter chaque lien");
    }

    /// Un envoi refusé l'est sur-le-champ, jamais par une attente sans fin : trame démesurée, file
    /// pleine, tâche d'envoi arrêtée avant ou pendant l'envoi. Et ce qui attendait en clair est
    /// effacé quand la tâche s'arrête.
    #[tokio::test(start_paused = true)]
    async fn p8_un_envoi_refuse_ne_reste_jamais_en_attente() {
        let vite = Duration::from_secs(5);
        let c = Cadence::new(rythme(true));
        let gros = vec![0u8; TRAME_MAX + 1];
        let r = tokio::time::timeout(vite, c.envoyer(&gros, true)).await.expect("trame démesurée : refus immédiat attendu");
        assert!(r.is_err());
        for _ in 0..7 {
            // Mise en file au premier appel, puis abandon de l'attente : la trame reste en file.
            assert!(tokio::time::timeout(Duration::from_millis(1), c.envoyer(&gros[1..], false)).await.is_err());
        }
        let r = tokio::time::timeout(vite, c.envoyer(&gros[1..], false)).await.expect("file pleine : refus immédiat attendu");
        assert!(r.is_err());

        let (c, arret, _vu) = lancer(rythme(true));
        c.envoyer(b"x", true).await.unwrap();
        let c2 = c.clone();
        let en_cours = tokio::spawn(async move { c2.envoyer(&trame(6 * CHARGE_MAX, 3), true).await });
        tokio::time::sleep(Duration::from_millis(700)).await;
        drop(arret);
        let r = tokio::time::timeout(vite, en_cours).await.expect("lien fermé en plein envoi : l'envoi doit échouer, pas attendre").unwrap();
        assert_eq!(r, Err(FERME));
        assert_eq!(c.sortie().file.tampon.reste(), 0, "le reste du message est resté en clair dans la file");
        let r = tokio::time::timeout(vite, c.envoyer(b"y", true)).await.expect("tâche arrêtée : refus immédiat attendu");
        assert_eq!(r, Err(FERME));
    }

    /// Le masque décide de l'ordre de ses trames sous un verrou qu'il ne peut pas garder pendant un envoi :
    /// `deposer` prend la place dans la file sur-le-champ, l'attente du départ se fait après.
    #[tokio::test(start_paused = true)]
    async fn p9_deposer_prend_sa_place_sans_attendre_le_depart() {
        let (c, arret, vu) = lancer(rythme(true));
        let longue = trame(3 * CHARGE_MAX, 1);
        let mut departs = vec![c.deposer(&longue, true).unwrap(), c.deposer(b"deux", false).unwrap(), c.deposer(b"trois", true).unwrap()];
        assert!(vu.lock().unwrap().is_empty(), "rien n'est encore parti : la tâche d'envoi n'a pas tourné");
        assert!(departs.iter_mut().all(|d| d.try_recv().is_err()), "aucun départ annoncé trop tôt");
        c.envoyer(b"quatre", true).await.unwrap();
        assert!(departs.iter_mut().all(|d| d.try_recv().is_ok()), "tout ce qui était devant est parti");
        assert_eq!(livrees(&vu), [longue, b"deux".to_vec(), b"trois".to_vec(), b"quatre".to_vec()], "dans l'ordre des dépôts");

        // Un départ que personne n'attend ne retient rien ; lien fermé : l'attente échoue, le dépôt aussi.
        drop(c.deposer(b"cinq", true).unwrap());
        c.envoyer(b"six", true).await.unwrap();
        assert_eq!(livrees(&vu).len(), 6);
        let perdu = c.deposer(&trame(6 * CHARGE_MAX, 3), true).unwrap();
        drop(arret);
        assert!(perdu.await.is_err(), "lien fermé avant le départ");
        assert_eq!(c.deposer(b"x", true).unwrap_err(), FERME);

        // Mêmes refus que `envoyer`, et un refus ne met rien en file.
        let c = Cadence::new(rythme(true));
        let gros = vec![0u8; TRAME_MAX + 1];
        assert!(c.deposer(&gros, true).is_err());
        assert_eq!(c.sortie().file.tampon.reste(), 0);
        let depots: Vec<_> = (0..7).map(|_| c.deposer(&gros[1..], false).unwrap()).collect();
        let en_file = || {
            let s = c.sortie();
            (s.file.tampon.reste(), s.attentes.len())
        };
        let avant = en_file();
        assert_eq!(avant.1, depots.len());
        assert!(c.deposer(&gros[1..], false).is_err(), "file pleine");
        assert_eq!(en_file(), avant);
    }

    /// Un long message accélère, mais jamais plus de `RAFALE` cellules par créneau.
    #[tokio::test(start_paused = true)]
    async fn p8_une_rafale_ne_depasse_jamais_son_plafond() {
        let (c, _a, vu) = lancer(rythme(true));
        c.envoyer(&trame(100 * CHARGE_MAX, 2), true).await.unwrap();
        let mut par_creneau = BTreeMap::<u128, usize>::new();
        for (t, _) in silhouette(&vu) {
            *par_creneau.entry(t).or_default() += 1;
        }
        assert!(par_creneau.values().all(|&n| n <= RAFALE), "{par_creneau:?}");
        assert!(par_creneau.values().any(|&n| n == RAFALE), "la rafale n'a pas servi : {par_creneau:?}");
        assert_eq!(livrees(&vu).len(), 1);
    }

    /// Après un long retard (veille du PC, réseau lent), les créneaux repartent de là sans rattraper
    /// d'un coup ceux qui ont manqué : une salve dirait l'instant du réveil.
    #[tokio::test(start_paused = true)]
    async fn p8_un_retard_ne_se_rattrape_pas_en_salve() {
        let c = Arc::new(Cadence::new(rythme(true)));
        let (_arret, attente) = oneshot::channel();
        let vu: Vu = Arc::default();
        let (debut, v) = (Instant::now(), vu.clone());
        let mut n = 0;
        tokio::spawn(mener(c.clone(), attente, move |cellule| {
            v.lock().unwrap().push((debut.elapsed().as_millis(), cellule.to_vec()));
            n += 1;
            let lent = n == 2;
            async move {
                if lent {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Some(())
            }
        }));
        c.noter_conversation();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let s = silhouette(&vu);
        assert_eq!((s[0].0, s[1].0, s[2].0), (0, 500, 5_500), "{s:?}");
        assert!(s[2..].windows(2).all(|w| w[1].0 - w[0].0 == 500), "salve après le retard : {s:?}");
    }
}
