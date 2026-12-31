//! Règles d'état du masque, pures : ni disque, ni réseau, ni horloge, ni verrou.
//!
//! L'invariant de toute la couche : un octet de masque ne sert qu'UNE fois. Côté émission, chaque
//! position allouée est consommée pour toujours, que le message soit parti ou non (`reserve_texte` ne
//! fait que monter, `reserve_etat` que descendre). Côté réception, une position acceptée ne l'est plus
//! jamais (`marque_r`, `plancher_etat_r`). Si l'ami prouve, sous le sceau, qu'il a accepté de moi des
//! octets que mon état croit libres, mon état a reculé (profil restauré, copié) : ma moitié est
//! BRÛLÉE et n'émet plus rien, car continuer réemploierait ces octets.

#![forbid(unsafe_code)]

use super::format::{zone_etat, Annonce, Refus, ANNONCE, BLOC, CLE, L_ETAT, TEXTE_MIN};
use crate::crypto::codec::Lecteur;
use std::ops::Range;
use zeroize::Zeroizing;

/// Bits de `Etat::presentes`.
pub(crate) const EMISSION: u8 = 0b001;
pub(crate) const RECEPTION: u8 = 0b010;
/// La moitié d'émission est créée, mais pas encore sûrement écrite sur la clé USB.
pub(crate) const EXPORT: u8 = 0b100;

const VERSION: u8 = 1;
/// Clair de l'état sur le disque, octets.
pub(crate) const L_CLAIR_ETAT: usize = 118;
/// Bornes de bon sens sur les numéros annoncés par l'ami.
pub(crate) const NUM_RECU_MARGE: u64 = 1 << 32;
pub(crate) const NUM_ENVOI_MARGE: u64 = 1 << 20;

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Etat {
    /// +1 à chaque écriture TENTÉE ; jamais en arrière.
    pub(crate) compteur: u64,
    pub(crate) id: [u8; 16],
    /// 0 : j'ai créé ce masque ; 1 : j'en suis le destinataire.
    pub(crate) sens_emission: u8,
    pub(crate) presentes: u8,
    pub(crate) exiger: bool,
    /// Ne revient jamais à `false`.
    pub(crate) brule: bool,
    /// D'où vient ma moitié d'émission (`tirage::Qualite`) ; 0 si elle est absente.
    pub(crate) qualite: u8,
    pub(crate) taille_e: u64,
    pub(crate) taille_r: u64,
    /// Ma prochaine position de texte : tout ce qui est dessous est consommé. Ne fait que monter.
    pub(crate) reserve_texte: u64,
    /// Ma dernière position d'annonce ; `taille_e` si aucune. Ne fait que descendre.
    pub(crate) reserve_etat: u64,
    pub(crate) num_envoi: u64,
    /// Fin du dernier texte de l'ami accepté. Ne fait que monter.
    pub(crate) marque_r: u64,
    pub(crate) num_recu: u64,
    /// Blocs de tête déjà écrasés sur le disque.
    pub(crate) efface_e: u64,
    pub(crate) efface_r: u64,
    pub(crate) cree_le: u64,
    /// Plus basse annonce de l'ami acceptée ; `taille_r` si aucune. Ne fait que descendre.
    pub(crate) plancher_etat_r: u64,
}

/// Où tombe une trame reçue, dans la moitié de l'ami.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Zone {
    Texte,
    Annonce,
    /// Position d'annonce déjà acceptée une fois : profil de l'ami restauré, ou copie du masque.
    AnnonceReemployee,
}

/// Ce qu'apprend une annonce appliquée. `manquants` : textes de l'ami jamais arrivés ici ;
/// `non_recus` : mes textes jamais arrivés là-bas ; `ami_restaure` : il dit en avoir envoyé moins que
/// je n'en ai reçu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IssueAnnonce {
    Normale { manquants: u64, non_recus: u64, ami_restaure: bool },
    Brule { manquants: u64, non_recus: u64, ami_restaure: bool },
    ZoneReemployee,
}

/// Fin de la zone texte d'une moitié ; `None` si elle est absente.
fn fin_texte(taille: u64) -> Option<u64> {
    taille.checked_sub(zone_etat(taille))
}

impl Etat {
    fn neuf(id: [u8; 16], sens_emission: u8, presentes: u8, cree_le: u64) -> Self {
        Self {
            compteur: 0,
            id,
            sens_emission,
            presentes,
            exiger: true,
            brule: false,
            qualite: 0,
            taille_e: 0,
            taille_r: 0,
            reserve_texte: 0,
            reserve_etat: 0,
            num_envoi: 0,
            marque_r: 0,
            num_recu: 0,
            efface_e: 0,
            efface_r: 0,
            cree_le,
            plancher_etat_r: 0,
        }
    }

    pub(crate) fn nouveau_createur(id: [u8; 16], taille_e: u64, qualite: u8, maintenant: u64) -> Self {
        Self { qualite, taille_e, reserve_etat: taille_e, ..Self::neuf(id, 0, EMISSION | EXPORT, maintenant) }
    }

    /// `sens_recu` : sens de la moitié importée (0 ou 1, vérifié à la lecture du fichier).
    pub(crate) fn nouveau_destinataire(id: [u8; 16], sens_recu: u8, taille_r: u64, maintenant: u64) -> Self {
        Self { taille_r, plancher_etat_r: taille_r, ..Self::neuf(id, 1 - sens_recu, RECEPTION, maintenant) }
    }

    pub(crate) fn ajouter_emission(&mut self, taille_e: u64, qualite: u8) {
        assert!(self.presentes == RECEPTION && !self.brule, "une moitié déjà là n'est jamais remplacée");
        self.presentes |= EMISSION | EXPORT;
        (self.taille_e, self.qualite) = (taille_e, qualite);
        (self.reserve_texte, self.reserve_etat, self.num_envoi, self.efface_e) = (0, taille_e, 0, 0);
    }

    pub(crate) fn ajouter_reception(&mut self, taille_r: u64) {
        assert!(self.presentes == EMISSION && !self.brule, "une moitié déjà là n'est jamais remplacée");
        self.presentes |= RECEPTION;
        (self.taille_r, self.plancher_etat_r) = (taille_r, taille_r);
        (self.marque_r, self.num_recu, self.efface_r) = (0, 0, 0);
    }

    /// Le fichier de ma moitié est sur la clé, synchronisé.
    pub(crate) fn export_fini(&mut self) {
        self.presentes &= !EXPORT;
    }

    /// Export interrompu ou raté : ma moitié n'a jamais été remise, elle est oubliée. Rend `false` s'il
    /// ne reste rien à garder.
    pub(crate) fn retirer_emission(&mut self) -> bool {
        if self.presentes & RECEPTION == 0 {
            return false;
        }
        self.presentes = RECEPTION;
        (self.taille_e, self.qualite) = (0, 0);
        (self.reserve_texte, self.reserve_etat, self.num_envoi, self.efface_e) = (0, 0, 0, 0);
        true
    }

    /// Ce que la suppression inscrit dans `importes` : les DEUX sens, pour que ni le fichier resté sur
    /// ma clé ni celui de l'ami ne puisse revenir.
    pub(crate) fn a_inscrire(&self) -> [([u8; 16], u8); 2] {
        [(self.id, self.sens_emission), (self.id, 1 - self.sens_emission)]
    }

    /// Les deux moitiés sont là, et rien n'est en cours d'export.
    pub(crate) fn complet(&self) -> bool {
        self.presentes == EMISSION | RECEPTION
    }

    pub(crate) fn fin_texte_e(&self) -> Option<u64> {
        fin_texte(self.taille_e)
    }

    pub(crate) fn fin_texte_r(&self) -> Option<u64> {
        fin_texte(self.taille_r)
    }

    // ---- Émission ----

    /// Prend la place d'un clair bourré de `l` octets : `(position, numéro)`. Définitif : un envoi qui
    /// échoue ensuite ne rend pas la position. L'état s'écrit sur le disque AVANT de lire le masque.
    pub(crate) fn allouer_texte(&mut self, l: usize) -> Result<(u64, u64), Refus> {
        if self.brule {
            return Err(Refus::Brule);
        }
        let place = |fin_zone: u64| {
            let fin = self.reserve_texte.checked_add(CLE as u64)?.checked_add(l as u64)?;
            (fin <= fin_zone).then_some(fin)
        };
        let Some(fin) = self.fin_texte_e().and_then(place) else {
            return Err(if self.reste_envoi() >= TEXTE_MIN { Refus::TropLong } else { Refus::Epuise });
        };
        let position = std::mem::replace(&mut self.reserve_texte, fin);
        self.num_envoi += 1;
        Ok((position, self.num_envoi))
    }

    /// Prend la place d'une annonce, à rebours depuis la fin de la moitié.
    pub(crate) fn allouer_annonce(&mut self) -> Result<u64, Refus> {
        if self.brule {
            return Err(Refus::Brule);
        }
        let position = self.fin_texte_e().and_then(|bas| self.reserve_etat.checked_sub(ANNONCE).filter(|p| *p >= bas));
        self.reserve_etat = position.ok_or(Refus::ZoneEtatEpuisee)?;
        Ok(self.reserve_etat)
    }

    /// À construire APRÈS l'allocation, sur l'état écrit.
    pub(crate) fn annonce(&self, defi: [u8; 16]) -> Annonce {
        Annonce {
            defi,
            marque: self.marque_r,
            num_recu: self.num_recu,
            num_envoi: self.num_envoi,
            reserve_texte: self.reserve_texte,
            plancher_etat: self.plancher_etat_r,
        }
    }

    pub(crate) fn reste_envoi(&self) -> u64 {
        let fin = if self.brule { None } else { self.fin_texte_e() };
        fin.unwrap_or(0).saturating_sub(self.reserve_texte)
    }

    /// Estimation, en messages courts.
    pub(crate) fn messages_restants(&self) -> u64 {
        self.reste_envoi() / TEXTE_MIN
    }

    pub(crate) fn annonces_restantes(&self) -> u64 {
        let bas = if self.brule { None } else { self.fin_texte_e() };
        bas.map_or(0, |b| self.reserve_etat.saturating_sub(b) / ANNONCE)
    }

    /// Moins de 10 % de la zone texte.
    pub(crate) fn reste_bas(&self) -> bool {
        !self.brule && self.fin_texte_e().is_some_and(|fin| self.reste_envoi() * 10 < fin)
    }

    /// Moins de 10 % de la zone d'état.
    pub(crate) fn etat_bas(&self) -> bool {
        !self.brule && self.fin_texte_e().is_some() && self.annonces_restantes() * 10 < zone_etat(self.taille_e) / ANNONCE
    }

    // ---- Réception ----

    /// La plage d'une trame 13, au format déjà vérifié, est-elle recevable ? Ne change rien, ne lit rien
    /// du masque. `plancher_texte` : position minimale d'un texte, fixée par l'annonce de l'ami dans cet
    /// échange ; `None` tant qu'elle n'est pas arrivée.
    pub(crate) fn controler_reception(&self, position: u64, l: usize, plancher_texte: Option<u64>) -> Result<Zone, Refus> {
        if !self.complet() {
            return Err(Refus::HorsZone);
        }
        let bas = self.fin_texte_r().ok_or(Refus::HorsZone)?;
        let fin = position.checked_add(CLE as u64).and_then(|f| f.checked_add(l as u64)).ok_or(Refus::HorsZone)?;
        if l == L_ETAT {
            if position < bas || fin > self.taille_r {
                return Err(Refus::HorsZone);
            }
            return Ok(if fin <= self.plancher_etat_r { Zone::Annonce } else { Zone::AnnonceReemployee });
        }
        let plancher = plancher_texte.ok_or(Refus::SousLaMarque)?;
        if fin > bas {
            return Err(Refus::HorsZone);
        }
        if position < self.marque_r.max(plancher) {
            return Err(Refus::SousLaMarque);
        }
        Ok(Zone::Texte)
    }

    /// Texte accepté, de numéro déjà vérifié (`numero > num_recu`). Rend le nombre de textes sautés que
    /// personne n'a encore signalés (`signales` : plus haut numéro déjà annoncé comme manquant).
    pub(crate) fn accepter_texte(&mut self, fin: u64, numero: u64, signales: u64) -> u64 {
        let manquants = numero.saturating_sub(1).saturating_sub(self.num_recu.max(signales));
        (self.marque_r, self.num_recu) = (fin, numero);
        manquants
    }

    /// Les valeurs d'un défi sont-elles possibles ? Faux : le défi est ignoré.
    pub(crate) fn defi_dans_les_bornes(&self, plancher: u64, marque: u64) -> bool {
        self.fin_texte_e().is_some_and(|bas| {
            (bas..=self.taille_e).contains(&plancher) && (self.taille_e - plancher) % ANNONCE == 0 && marque <= bas
        })
    }

    /// L'ami dit avoir accepté de moi plus que je ne crois avoir émis. Dans un défi (non scellé), cela
    /// s'annonce seulement ; dans une annonce scellée, cela brûle la moitié.
    pub(crate) fn recul_annonce(&self, plancher: u64, marque: u64) -> bool {
        plancher < self.reserve_etat || marque > self.reserve_texte
    }

    /// Applique une annonce dont le sceau, le clair et le défi sont vérifiés. `num_recu` et `marque_r` ne
    /// sont JAMAIS relevés ici : une annonce contrefaite condamnerait sinon la réception.
    pub(crate) fn appliquer_annonce(&mut self, position: u64, zone: Zone, a: &Annonce, signales: u64) -> Result<IssueAnnonce, Refus> {
        if zone == Zone::AnnonceReemployee {
            return Ok(IssueAnnonce::ZoneReemployee);
        }
        let bas = self.fin_texte_e().ok_or(Refus::ClairMalForme)?;
        let dans_les_bornes = self.defi_dans_les_bornes(a.plancher_etat, a.marque)
            && a.num_recu <= self.num_envoi.saturating_add(NUM_RECU_MARGE)
            && a.num_envoi <= self.num_recu.saturating_add(NUM_ENVOI_MARGE);
        if !dans_les_bornes {
            return Err(Refus::ClairMalForme);
        }
        let recul = self.recul_annonce(a.plancher_etat, a.marque);
        if recul {
            self.brule = true;
            (self.reserve_texte, self.reserve_etat) = (bas, bas);
        }
        self.plancher_etat_r = position;
        let manquants = a.num_envoi.saturating_sub(self.num_recu.max(signales));
        let non_recus = self.num_envoi.saturating_sub(a.num_recu);
        let ami_restaure = a.num_envoi < self.num_recu;
        Ok(if recul {
            IssueAnnonce::Brule { manquants, non_recus, ami_restaure }
        } else {
            IssueAnnonce::Normale { manquants, non_recus, ami_restaure }
        })
    }

    // ---- Effacement ----

    /// Blocs de ma moitié d'émission entièrement consommés et pas encore écrasés.
    pub(crate) fn blocs_e_a_effacer(&self) -> Range<u64> {
        a_effacer(self.efface_e, self.reserve_texte)
    }

    /// Blocs de la moitié de l'ami entièrement consommés et pas encore écrasés.
    pub(crate) fn blocs_r_a_effacer(&self) -> Range<u64> {
        a_effacer(self.efface_r, self.marque_r)
    }

    // ---- Encodage ----

    pub(crate) fn encoder(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(Vec::with_capacity(L_CLAIR_ETAT));
        b.push(VERSION);
        b.extend_from_slice(&self.compteur.to_be_bytes());
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&[self.sens_emission, self.presentes, self.exiger.into(), self.brule.into(), self.qualite]);
        for v in [
            self.taille_e,
            self.taille_r,
            self.reserve_texte,
            self.reserve_etat,
            self.num_envoi,
            self.marque_r,
            self.num_recu,
            self.efface_e,
            self.efface_r,
            self.cree_le,
            self.plancher_etat_r,
        ] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        b
    }

    /// `None` : copie abîmée.
    pub(crate) fn decoder(b: &[u8]) -> Option<Self> {
        let mut l = Lecteur::new(b);
        if l.u8()? != VERSION {
            return None;
        }
        let booleen = |v: u8| (v <= 1).then_some(v == 1);
        let e = Self {
            compteur: l.u64()?,
            id: l.tableau()?,
            sens_emission: l.u8().filter(|v| *v <= 1)?,
            presentes: l.u8().filter(|v| *v <= EMISSION | RECEPTION | EXPORT)?,
            exiger: booleen(l.u8()?)?,
            brule: booleen(l.u8()?)?,
            qualite: l.u8()?,
            taille_e: l.u64()?,
            taille_r: l.u64()?,
            reserve_texte: l.u64()?,
            reserve_etat: l.u64()?,
            num_envoi: l.u64()?,
            marque_r: l.u64()?,
            num_recu: l.u64()?,
            efface_e: l.u64()?,
            efface_r: l.u64()?,
            cree_le: l.u64()?,
            plancher_etat_r: l.u64()?,
        };
        l.fini().then_some(e)
    }
}

/// Un bloc entamé reste : seuls les blocs ENTIÈREMENT sous `consomme` sont effaçables.
fn a_effacer(deja: u64, consomme: u64) -> Range<u64> {
    let fin = consomme / BLOC;
    deja.min(fin)..fin
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::format::{longueur_texte, MOITIES};

    const ID: [u8; 16] = [7; 16];
    const T: u64 = MOITIES[0]; // 512 Kio
    const BAS: u64 = 491_520; // fin de la zone texte d'une moitié de 512 Kio

    /// Un masque complet, les deux moitiés de 512 Kio, rien d'employé.
    fn complet() -> Etat {
        let mut e = Etat::nouveau_createur(ID, T, 1, 1_700_000_000);
        e.export_fini();
        e.ajouter_reception(T);
        e
    }

    /// L'annonce normale d'un ami qui n'a encore rien envoyé ni reçu.
    fn annonce_neuve() -> Annonce {
        Annonce { defi: [1; 16], marque: 0, num_recu: 0, num_envoi: 0, reserve_texte: 0, plancher_etat: T }
    }

    struct Xorshift(u64);
    impl Xorshift {
        fn n(&mut self, borne: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % borne
        }
    }

    // ---- Création, import, export, suppression ----

    /// Table 3.8 : chaque passage d'un état à l'autre, champ par champ.
    #[test]
    fn p9_creation_import_export_champ_par_champ() {
        let vide = Etat {
            compteur: 0, id: ID, sens_emission: 0, presentes: 0, exiger: true, brule: false, qualite: 0, taille_e: 0, taille_r: 0,
            reserve_texte: 0, reserve_etat: 0, num_envoi: 0, marque_r: 0, num_recu: 0, efface_e: 0, efface_r: 0, cree_le: 99, plancher_etat_r: 0,
        };
        let mut a = Etat::nouveau_createur(ID, T, 3, 99);
        assert_eq!(a, Etat { presentes: EMISSION | EXPORT, qualite: 3, taille_e: T, reserve_etat: T, ..vide.clone() });
        assert!(!a.complet(), "export en cours");
        a.export_fini();
        assert_eq!(a, Etat { presentes: EMISSION, qualite: 3, taille_e: T, reserve_etat: T, ..vide.clone() });
        assert!(!a.complet(), "il manque la moitié de l'ami");
        (a.marque_r, a.num_recu, a.efface_r) = (1, 2, 3); // une moitié neuve part toujours de zéro
        a.ajouter_reception(MOITIES[1]);
        assert_eq!(
            a,
            Etat { presentes: EMISSION | RECEPTION, qualite: 3, taille_e: T, reserve_etat: T, taille_r: MOITIES[1], plancher_etat_r: MOITIES[1], ..vide.clone() }
        );
        assert!(a.complet());

        let mut b = Etat::nouveau_destinataire(ID, 0, T, 99);
        assert_eq!(b, Etat { presentes: RECEPTION, sens_emission: 1, taille_r: T, plancher_etat_r: T, ..vide.clone() });
        assert_eq!(Etat::nouveau_destinataire(ID, 1, T, 99).sens_emission, 0, "l'autre sens que la moitié reçue");
        assert!(!b.complet());
        b.ajouter_emission(MOITIES[1], 2);
        assert_eq!(
            b,
            Etat {
                presentes: EMISSION | RECEPTION | EXPORT, sens_emission: 1, taille_r: T, plancher_etat_r: T, qualite: 2, taille_e: MOITIES[1],
                reserve_etat: MOITIES[1], ..vide
            }
        );
        assert!(!b.complet(), "export en cours : jamais complet");
        b.export_fini();
        assert!(b.complet());
    }

    /// Une moitié déjà là n'est jamais remplacée, une moitié brûlée n'est jamais complétée.
    #[test]
    fn p9_une_moitie_deja_la_n_est_jamais_remplacee() {
        let refuse = |f: fn(&mut Etat), mut e: Etat| std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || f(&mut e))).is_err();
        assert!(refuse(|e| e.ajouter_reception(T), complet()));
        assert!(refuse(|e| e.ajouter_emission(T, 1), complet()));
        assert!(refuse(|e| e.ajouter_reception(T), Etat::nouveau_createur(ID, T, 1, 0)), "export pas fini");
        assert!(refuse(|e| e.ajouter_emission(T, 1), Etat::nouveau_createur(ID, T, 1, 0)));
        assert!(refuse(|e| e.ajouter_reception(T), Etat::nouveau_destinataire(ID, 0, T, 0)));
        let mut brulee = Etat::nouveau_createur(ID, T, 1, 0);
        brulee.export_fini();
        brulee.brule = true;
        assert!(refuse(|e| e.ajouter_reception(T), brulee));
        let mut brulee = Etat::nouveau_destinataire(ID, 0, T, 0);
        brulee.brule = true;
        assert!(refuse(|e| e.ajouter_emission(T, 1), brulee));
    }

    /// Export interrompu : la moitié d'émission n'a jamais été remise, on l'oublie. Ce qui reste est
    /// l'état d'avant, ou rien.
    #[test]
    fn p9_export_interrompu_retire_la_moitie_d_emission() {
        let mut seule = Etat::nouveau_createur(ID, T, 1, 5);
        assert!(!seule.retirer_emission(), "rien à garder");
        let mut b = Etat::nouveau_destinataire(ID, 0, T, 5);
        b.compteur = 4;
        let avant = b.clone();
        b.ajouter_emission(T, 2);
        assert!(b.retirer_emission());
        assert_eq!(b, avant, "champ par champ, compteur compris");
    }

    #[test]
    fn p9_suppression_inscrit_les_deux_sens() {
        for (e, sens) in [(complet(), 0), (Etat::nouveau_destinataire(ID, 0, T, 0), 1)] {
            assert_eq!(e.a_inscrire(), [(ID, sens), (ID, 1 - sens)]);
        }
    }

    // ---- Encodage ----

    #[test]
    fn p9_etat_encode_relu_a_l_identique_et_bornes() {
        // Une valeur distincte par champ : deux champs échangés se verraient.
        let e = Etat {
            compteur: 0x0102_0304_0506_0708, id: std::array::from_fn(|i| 0x40 + i as u8), sens_emission: 1, presentes: 0b101, exiger: false, brule: true,
            qualite: 4, taille_e: 11, taille_r: 12, reserve_texte: 13, reserve_etat: 14, num_envoi: 15, marque_r: 16, num_recu: 17, efface_e: 18,
            efface_r: 19, cree_le: 20, plancher_etat_r: 21,
        };
        let b = e.encoder();
        assert_eq!(b.len(), L_CLAIR_ETAT);
        assert_eq!(b.capacity(), L_CLAIR_ETAT, "alloué à sa taille finale");
        // Décalages de la spécification, champ par champ.
        assert_eq!((b[0], &b[1..9], &b[9..25]), (1, &e.compteur.to_be_bytes()[..], &e.id[..]));
        assert_eq!(b[25..30], [1, 0b101, 0, 1, 4]);
        for (i, v) in (11u64..=21).enumerate() {
            assert_eq!(b[30 + 8 * i..38 + 8 * i], v.to_be_bytes(), "champ {i}");
        }
        assert!(Etat::decoder(&b) == Some(e.clone()));
        for n in 0..L_CLAIR_ETAT {
            assert!(Etat::decoder(&b[..n]).is_none(), "{n} octets");
        }
        assert!(Etat::decoder(&[&b[..], &[0]].concat()).is_none());
        for (i, v) in [(0, 0), (0, 2), (25, 2), (26, 0b1000), (27, 2), (28, 2)] {
            let mut x = b.to_vec();
            x[i] = v;
            assert!(Etat::decoder(&x).is_none(), "octet {i} = {v}");
        }
        let mut en_export = Etat::nouveau_destinataire(ID, 1, T, 2);
        en_export.ajouter_emission(T, 1);
        for etat in [complet(), Etat::nouveau_createur(ID, T, 1, 2), Etat::nouveau_destinataire(ID, 1, T, 2), en_export] {
            assert!(Etat::decoder(&etat.encoder()) == Some(etat));
        }
    }

    // ---- Émission ----

    /// 20 000 allocations au hasard : aucun octet de masque n'est donné deux fois, texte et annonces
    /// confondus, et chaque numéro ne sert qu'une fois.
    #[test]
    fn p9_positions_d_envoi_jamais_reutilisees() {
        let mut r = Xorshift(0x9e37_79b9_7f4a_7c15);
        for taille in MOITIES {
            let mut e = complet();
            (e.taille_e, e.reserve_etat) = (taille, taille);
            let (mut bas, mut haut, mut dernier) = (0u64, taille, 0u64);
            for _ in 0..20_000 {
                if r.n(4) == 0 {
                    if let Ok(p) = e.allouer_annonce() {
                        assert!(p + ANNONCE <= haut && p >= e.fin_texte_e().unwrap());
                        haut = p;
                    }
                } else {
                    let l = longueur_texte(r.n(3_000) as usize);
                    if let Ok((p, numero)) = e.allouer_texte(l) {
                        assert_eq!((p, numero), (bas, dernier + 1));
                        bas = p + (CLE + l) as u64;
                        dernier = numero;
                        assert!(bas <= e.fin_texte_e().unwrap());
                    }
                }
                assert!(bas <= haut, "les deux zones ne se rejoignent jamais");
                assert_eq!((e.reserve_texte, e.reserve_etat), (bas, haut));
            }
        }
    }

    #[test]
    fn p9_epuisement_de_la_zone_texte() {
        let mut e = complet();
        assert_eq!((e.reste_envoi(), e.messages_restants()), (BAS, 1_706));
        for i in 0..1_706 {
            assert_eq!(e.allouer_texte(256), Ok((i * 288, i + 1)));
        }
        assert_eq!(e.reste_envoi(), BAS - 1_706 * 288, "192 octets : plus un seul message");
        let avant = e.clone();
        assert_eq!(e.allouer_texte(256), Err(Refus::Epuise));
        assert!(e == avant, "un refus ne change rien");
        assert!(e.allouer_annonce().is_ok(), "les annonces ont leur propre zone");
    }

    /// Un texte trop long pour ce qui reste n'est pas un masque épuisé : un plus court passe encore.
    #[test]
    fn p9_trop_long_n_est_pas_epuise() {
        let mut e = complet();
        e.reserve_texte = BAS - 600;
        let avant = e.clone();
        assert_eq!(e.allouer_texte(768), Err(Refus::TropLong));
        assert!(e == avant);
        assert_eq!(e.allouer_texte(256), Ok((BAS - 600, 1)));
        assert_eq!(e.reste_envoi(), 312);
        assert_eq!(e.allouer_texte(512), Err(Refus::TropLong), "288 octets suffisent encore à un message court");
        assert_eq!(e.allouer_texte(256), Ok((BAS - 312, 2)));
        assert_eq!(e.allouer_texte(256), Err(Refus::Epuise));
        // Exactement au ras de la zone : le dernier octet sert.
        let mut e = complet();
        e.reserve_texte = BAS - 288;
        assert!(e.allouer_texte(256).is_ok());
        assert_eq!(e.reserve_texte, BAS);
        let mut e = complet();
        e.reserve_texte = BAS - 288;
        assert_eq!(e.allouer_texte(512), Err(Refus::TropLong), "il reste tout juste un message court");
        e.reserve_texte += 1;
        assert_eq!(e.allouer_texte(256), Err(Refus::Epuise));
    }

    #[test]
    fn p9_zone_d_etat_a_rebours_puis_epuisee() {
        let mut e = complet();
        assert_eq!(e.annonces_restantes(), 341);
        for i in 1..=341 {
            assert_eq!(e.allouer_annonce(), Ok(T - 96 * i));
        }
        assert_eq!(e.reserve_etat, 491_552, "la plus basse position d'annonce de 512 Kio");
        assert_eq!(e.annonces_restantes(), 0);
        let avant = e.clone();
        assert_eq!(e.allouer_annonce(), Err(Refus::ZoneEtatEpuisee));
        assert!(e == avant);
        assert!(e.allouer_texte(256).is_ok(), "les textes ont leur propre zone");
        e.reserve_etat = BAS + 96;
        assert_eq!((e.allouer_annonce(), e.allouer_annonce()), (Ok(BAS), Err(Refus::ZoneEtatEpuisee)), "au ras de la zone");
        for (t, n, bas) in [(MOITIES[1], 2_730, 3_932_224), (MOITIES[2], 21_845, 31_457_312)] {
            let mut e = complet();
            (e.taille_e, e.reserve_etat) = (t, t);
            assert_eq!(e.annonces_restantes(), n);
            while e.allouer_annonce().is_ok() {}
            assert_eq!(e.reserve_etat, bas);
        }
    }

    /// L'annonce se construit sur l'état tel qu'il vient d'être écrit.
    #[test]
    fn p9_annonce_prise_dans_l_etat() {
        let mut e = complet();
        (e.marque_r, e.num_recu, e.num_envoi, e.reserve_texte, e.plancher_etat_r) = (1, 2, 3, 4, 5);
        assert_eq!(
            e.annonce([9; 16]),
            Annonce { defi: [9; 16], marque: 1, num_recu: 2, num_envoi: 3, reserve_texte: 4, plancher_etat: 5 }
        );
    }

    /// Une moitié brûlée n'émet plus rien, ni texte ni annonce, et ne se plaint plus d'être presque vide.
    #[test]
    fn p9_une_moitie_brulee_n_emet_plus_rien() {
        let mut e = complet();
        e.brule = true;
        let avant = e.clone();
        assert_eq!(e.allouer_texte(256), Err(Refus::Brule));
        assert_eq!(e.allouer_texte(usize::MAX), Err(Refus::Brule), "quelle que soit la demande");
        assert_eq!(e.allouer_annonce(), Err(Refus::Brule));
        assert!(e == avant);
        assert_eq!((e.reste_envoi(), e.messages_restants(), e.annonces_restantes()), (0, 0, 0));
        assert!(!e.reste_bas() && !e.etat_bas());
    }

    #[test]
    fn p9_alertes_sous_dix_pour_cent() {
        let mut e = complet();
        assert!(!e.reste_bas() && !e.etat_bas());
        e.reserve_texte = BAS - BAS / 10;
        assert!(!e.reste_bas(), "10 % tout juste");
        e.reserve_texte += 1;
        assert!(e.reste_bas());
        // 341 annonces : 35 restent → 350 >= 341, pas d'alerte ; 34 → 340 < 341, alerte.
        e.reserve_etat = BAS + 35 * 96;
        assert_eq!((e.annonces_restantes(), e.etat_bas()), (35, false));
        e.reserve_etat -= 96;
        assert_eq!((e.annonces_restantes(), e.etat_bas()), (34, true));
        // 4 Mio : 2 730 annonces, donc un dixième juste.
        (e.taille_e, e.reserve_etat) = (MOITIES[1], MOITIES[1] - zone_etat(MOITIES[1]) + 273 * 96);
        assert_eq!((e.annonces_restantes(), e.etat_bas()), (273, false));
        e.reserve_etat -= 96;
        assert_eq!((e.annonces_restantes(), e.etat_bas()), (272, true));
        let sans_emission = Etat::nouveau_destinataire(ID, 0, T, 0);
        assert!(!sans_emission.reste_bas() && !sans_emission.etat_bas(), "pas de moitié, pas d'alerte");
        assert_eq!((sans_emission.reste_envoi(), sans_emission.annonces_restantes()), (0, 0));
    }

    // ---- Réception ----

    #[test]
    fn p9_reception_refuse_sous_la_marque_et_le_chevauchement() {
        let mut e = complet();
        e.marque_r = 1_000;
        let recoit = |e: &Etat, p: u64, plancher| e.controler_reception(p, 256, plancher);
        assert_eq!(recoit(&e, 5_000, None), Err(Refus::SousLaMarque), "aucune annonce de l'ami dans cet échange");
        assert_eq!(recoit(&e, 1_000, Some(0)), Ok(Zone::Texte));
        assert_eq!(recoit(&e, 999, Some(0)), Err(Refus::SousLaMarque), "chevauche d'un octet");
        assert_eq!(recoit(&e, 0, Some(0)), Err(Refus::SousLaMarque), "rejeu");
        assert_eq!(recoit(&e, 1_999, Some(2_000)), Err(Refus::SousLaMarque), "message d'avant l'annonce");
        assert_eq!(recoit(&e, 2_000, Some(2_000)), Ok(Zone::Texte));
        assert_eq!(recoit(&e, 1_000, Some(500)), Ok(Zone::Texte), "le plus haut des deux planchers compte");
    }

    #[test]
    fn p9_reception_refuse_hors_zone() {
        let e = complet();
        let texte = |p: u64, l: usize| e.controler_reception(p, l, Some(0));
        assert_eq!(texte(BAS - 288, 256), Ok(Zone::Texte), "au ras de la zone texte");
        assert_eq!(texte(BAS - 287, 256), Err(Refus::HorsZone), "un octet dans la zone d'état");
        assert_eq!(texte(BAS, 256), Err(Refus::HorsZone));
        assert_eq!(texte(T, 256), Err(Refus::HorsZone));
        let annonce = |p: u64| e.controler_reception(p, L_ETAT, None);
        assert_eq!(annonce(T - 96), Ok(Zone::Annonce), "une annonce n'attend aucun plancher de texte");
        assert_eq!(annonce(T - 95), Err(Refus::HorsZone), "dépasse la moitié");
        assert_eq!(annonce(BAS), Ok(Zone::Annonce));
        assert_eq!(annonce(BAS - 1), Err(Refus::HorsZone), "un octet dans la zone texte");
        // Masque incomplet : refus avant tout calcul, quelles que soient les valeurs.
        let mut sans_emission = Etat::nouveau_destinataire(ID, 0, T, 0);
        assert_eq!(sans_emission.controler_reception(0, 256, Some(0)), Err(Refus::HorsZone));
        sans_emission.ajouter_emission(T, 1);
        assert_eq!(sans_emission.controler_reception(0, 256, Some(0)), Err(Refus::HorsZone), "export en cours");
        let mut sans_reception = Etat::nouveau_createur(ID, T, 1, 0);
        sans_reception.export_fini();
        assert_eq!(sans_reception.controler_reception(0, L_ETAT, Some(0)), Err(Refus::HorsZone));
    }

    /// Une annonce à une position déjà acceptée n'est pas un refus : elle se CLASSE à part.
    #[test]
    fn p9_zone_d_annonce_reemployee_classee() {
        let mut e = complet();
        e.plancher_etat_r = T - 960;
        assert_eq!(e.controler_reception(T - 960 - 96, L_ETAT, None), Ok(Zone::Annonce));
        for p in [T - 960 - 95, T - 960, T - 96] {
            assert_eq!(e.controler_reception(p, L_ETAT, None), Ok(Zone::AnnonceReemployee), "position {p}");
        }
    }

    /// Aucune addition ne déborde, aucune soustraction ne passe sous zéro, quelles que soient les
    /// valeurs reçues.
    #[test]
    fn p9_arithmetique_verifiee_pres_de_u64_max() {
        let mut e = complet();
        for p in [u64::MAX, u64::MAX - 32, u64::MAX - 95, u64::MAX - 96, u64::MAX - 288, 1 << 63] {
            for l in [L_ETAT, 256] {
                assert_eq!(e.controler_reception(p, l, Some(0)), Err(Refus::HorsZone), "{p} + {l}");
            }
            for v in [0, 1, u64::MAX] {
                assert!(!e.defi_dans_les_bornes(p, v) && !e.defi_dans_les_bornes(v, p));
                let _ = e.recul_annonce(p, v);
            }
        }
        assert_eq!(e.allouer_texte(usize::MAX), Err(Refus::TropLong));
        assert_eq!(e.allouer_texte(usize::MAX - 32), Err(Refus::TropLong));
        let extremes = [0, 1, u64::MAX - 1, u64::MAX];
        for marque in extremes {
            for plancher in extremes {
                for n in extremes {
                    let a = Annonce { defi: [0; 16], marque, num_recu: n, num_envoi: n, reserve_texte: n, plancher_etat: plancher };
                    let avant = e.clone();
                    assert_eq!(e.appliquer_annonce(T - 96, Zone::Annonce, &a, u64::MAX), Err(Refus::ClairMalForme));
                    assert!(e == avant);
                }
            }
        }
        assert_eq!(complet().accepter_texte(288, u64::MAX, 0), u64::MAX - 1);
        assert_eq!(complet().accepter_texte(288, 0, 0), 0);
        // Un état lu sur le disque avec des valeurs absurdes ne fait pas paniquer non plus.
        let mut x = complet();
        (x.num_envoi, x.num_recu) = (u64::MAX, u64::MAX);
        let a = Annonce { num_recu: u64::MAX, num_envoi: u64::MAX, ..annonce_neuve() };
        assert_eq!(x.appliquer_annonce(T - 96, Zone::Annonce, &a, 0), Ok(IssueAnnonce::Normale { manquants: 0, non_recus: 0, ami_restaure: false }));
        (x.reserve_texte, x.reserve_etat) = (BAS + 1, BAS - 1);
        assert_eq!((x.reste_envoi(), x.messages_restants(), x.annonces_restantes()), (0, 0, 0));
        (x.taille_e, x.taille_r, x.reserve_etat) = (5, 5, 0);
        assert_eq!((x.fin_texte_e(), x.reste_envoi(), x.annonces_restantes()), (None, 0, 0));
        assert_eq!(x.allouer_annonce(), Err(Refus::ZoneEtatEpuisee));
        assert_eq!(x.allouer_texte(256), Err(Refus::Epuise));
        assert_eq!(x.controler_reception(0, 256, Some(0)), Err(Refus::HorsZone));
    }

    /// Numéros : ceux qui manquent sont comptés une seule fois, annonce et texte confondus.
    #[test]
    fn p9_numeros_manquants_comptes_une_seule_fois() {
        let mut e = complet();
        assert_eq!(e.accepter_texte(288, 1, 0), 0);
        assert_eq!((e.marque_r, e.num_recu), (288, 1));
        assert_eq!(e.accepter_texte(2_000, 5, 0), 3, "2, 3 et 4 ne sont jamais arrivés");
        assert_eq!((e.marque_r, e.num_recu), (2_000, 5));
        assert_eq!(e.accepter_texte(3_000, 9, 7), 1, "6 et 7 déjà signalés par une annonce, reste 8");
        assert_eq!(e.accepter_texte(4_000, 11, 20), 0, "tous déjà signalés");
        assert_eq!((e.marque_r, e.num_recu), (4_000, 11));
    }

    // ---- Annonces reçues ----

    #[test]
    fn p9_annonce_normale_compte_les_non_recus() {
        let mut e = complet();
        for _ in 0..5 {
            e.allouer_texte(256).unwrap();
        }
        (e.num_recu, e.marque_r) = (4, 1_152);
        let a = Annonce { marque: 3 * 288, num_recu: 3, num_envoi: 6, reserve_texte: 6 * 288, ..annonce_neuve() };
        let avant = e.clone();
        assert_eq!(
            e.appliquer_annonce(T - 96, Zone::Annonce, &a, 0),
            Ok(IssueAnnonce::Normale { manquants: 2, non_recus: 2, ami_restaure: false })
        );
        assert!(e == Etat { plancher_etat_r: T - 96, ..avant.clone() }, "seul le plancher des annonces descend : ni num_recu ni marque_r");
        // Manquants déjà signalés : pas deux fois.
        assert_eq!(
            e.appliquer_annonce(T - 192, Zone::Annonce, &a, 5),
            Ok(IssueAnnonce::Normale { manquants: 1, non_recus: 2, ami_restaure: false })
        );
        assert_eq!(e.plancher_etat_r, T - 192);
        // L'ami dit avoir envoyé moins que ce que j'ai reçu : SON profil a reculé.
        let a = Annonce { num_envoi: 3, ..a };
        assert_eq!(
            e.appliquer_annonce(T - 288, Zone::Annonce, &a, 0),
            Ok(IssueAnnonce::Normale { manquants: 0, non_recus: 2, ami_restaure: true })
        );
        assert!(!e.brule, "son recul à lui ne brûle pas ma moitié");
    }

    /// Recul prouvé : l'ami a accepté des octets que je crois libres. Ma moitié est brûlée, ses deux
    /// zones fermées, et le plancher des annonces de l'ami descend quand même.
    #[test]
    fn p9_recul_prouve_brule_la_moitie() {
        let depart = || {
            let mut e = complet();
            e.allouer_texte(256).unwrap();
            e.allouer_annonce().unwrap();
            e
        };
        let juste = Annonce { marque: 288, num_recu: 1, plancher_etat: T - 96, ..annonce_neuve() };
        let mut e = depart();
        assert!(matches!(e.appliquer_annonce(T - 96, Zone::Annonce, &juste, 0), Ok(IssueAnnonce::Normale { .. })), "à l'octet près : pas de recul");
        assert!(!e.brule);
        for (quoi, a) in [
            ("texte accepté au-delà de ma réserve", Annonce { marque: 289, num_recu: 2, ..juste.clone() }),
            ("annonce acceptée sous ma réserve", Annonce { plancher_etat: T - 192, ..juste.clone() }),
        ] {
            let mut e = depart();
            let avant = e.clone();
            assert_eq!(
                e.appliquer_annonce(T - 96, Zone::Annonce, &a, 0),
                Ok(IssueAnnonce::Brule { manquants: 0, non_recus: 0, ami_restaure: false }),
                "{quoi}"
            );
            assert!(e == Etat { brule: true, reserve_texte: BAS, reserve_etat: BAS, plancher_etat_r: T - 96, ..avant }, "{quoi}");
            assert_eq!((e.allouer_texte(256), e.allouer_annonce()), (Err(Refus::Brule), Err(Refus::Brule)), "{quoi}");
        }
    }

    /// Une annonce à une position déjà employée ne change RIEN, même si ses champs crient au recul.
    #[test]
    fn p9_zone_reemployee_ne_change_rien() {
        let mut e = complet();
        e.plancher_etat_r = T - 960;
        let avant = e.clone();
        let a = Annonce { marque: u64::MAX, plancher_etat: 0, num_envoi: u64::MAX, ..annonce_neuve() };
        assert_eq!(e.appliquer_annonce(T - 96, Zone::AnnonceReemployee, &a, 0), Ok(IssueAnnonce::ZoneReemployee));
        assert!(e == avant);
    }

    /// Bornes des champs d'une annonce, chacune à un près. Hors bornes : rien ne change, rien ne brûle.
    #[test]
    fn p9_annonce_hors_bornes_refusee_sans_bruler() {
        let mut e = complet();
        (e.num_envoi, e.num_recu, e.reserve_texte, e.reserve_etat) = (10, 20, BAS, BAS + 32);
        e.marque_r = 5_000;
        let bonne = Annonce { num_recu: 10, num_envoi: 20, plancher_etat: T, ..annonce_neuve() };
        let essai = |a: &Annonce| {
            let mut x = e.clone();
            let r = x.appliquer_annonce(T - 96, Zone::Annonce, a, 0);
            if r.is_err() {
                assert!(x == e, "un refus ne change rien");
            } else {
                assert!(!x.brule, "à la borne même, aucun recul : {a:?}");
            }
            r.map(|_| ())
        };
        let refus = Err(Refus::ClairMalForme);
        let mut sans_emission = Etat::nouveau_destinataire(ID, 0, T, 0);
        assert_eq!(sans_emission.appliquer_annonce(T - 96, Zone::Annonce, &bonne, 0), Err(Refus::ClairMalForme));
        assert_eq!(essai(&bonne), Ok(()));
        assert_eq!(essai(&Annonce { marque: BAS, ..bonne.clone() }), Ok(()));
        assert_eq!(essai(&Annonce { marque: BAS + 1, ..bonne.clone() }), refus);
        assert_eq!(essai(&Annonce { num_recu: 10 + (1 << 32), ..bonne.clone() }), Ok(()));
        assert_eq!(essai(&Annonce { num_recu: 11 + (1 << 32), ..bonne.clone() }), refus);
        assert_eq!(essai(&Annonce { num_envoi: 20 + (1 << 20), ..bonne.clone() }), Ok(()));
        assert_eq!(essai(&Annonce { num_envoi: 21 + (1 << 20), ..bonne.clone() }), refus);
        assert_eq!(essai(&Annonce { plancher_etat: BAS + 32, ..bonne.clone() }), Ok(()), "la plus basse annonce possible");
        for p in [BAS, BAS - 64, BAS + 31, BAS + 33, T - 95, T + 96, T + 1] {
            assert_eq!(essai(&Annonce { plancher_etat: p, ..bonne.clone() }), refus, "plancher {p}");
        }
    }

    // ---- Défi reçu ----

    #[test]
    fn p9_defi_dans_les_bornes() {
        let mut e = complet();
        assert!(e.defi_dans_les_bornes(T, 0) && e.defi_dans_les_bornes(T - 96, BAS) && e.defi_dans_les_bornes(BAS + 32, 0));
        for (p, m) in [(T, BAS + 1), (T + 96, 0), (BAS - 64, 0), (BAS, 0), (T - 95, 0), (T - 97, 0), (0, 0)] {
            assert!(!e.defi_dans_les_bornes(p, m), "plancher {p}, marque {m}");
        }
        e.presentes = RECEPTION;
        (e.taille_e, e.reserve_etat) = (0, 0);
        assert!(!e.defi_dans_les_bornes(0, 0), "sans moitié d'émission, rien n'est dans les bornes");
    }

    /// Le recul vu dans un défi (non scellé) est seulement annoncé ; à un octet près, dans les deux zones.
    #[test]
    fn p9_recul_vu_dans_un_defi() {
        let mut e = complet();
        e.allouer_texte(256).unwrap();
        e.allouer_annonce().unwrap();
        assert!(!e.recul_annonce(T, 0) && !e.recul_annonce(T - 96, 288));
        assert!(e.recul_annonce(T - 97, 288) && e.recul_annonce(T - 192, 0));
        assert!(e.recul_annonce(T, 289));
        assert!(!e.brule);
    }

    // ---- Effacement ----

    /// Un bloc n'est effacé que s'il est ENTIÈREMENT consommé, jamais deux fois, et jamais dans la zone
    /// d'état.
    #[test]
    fn p9_blocs_consommes_effaces_et_seulement_eux() {
        let mut e = complet();
        assert!(e.blocs_e_a_effacer().is_empty() && e.blocs_r_a_effacer().is_empty());
        (e.reserve_texte, e.marque_r) = (BLOC - 1, BLOC);
        assert_eq!((e.blocs_e_a_effacer(), e.blocs_r_a_effacer()), (0..0, 0..1));
        (e.reserve_texte, e.marque_r, e.efface_e, e.efface_r) = (3 * BLOC + 5, 4 * BLOC - 1, 1, 3);
        assert_eq!((e.blocs_e_a_effacer(), e.blocs_r_a_effacer()), (1..3, 3..3));
        e.efface_e = 5;
        assert!(e.blocs_e_a_effacer().is_empty(), "jamais d'intervalle à l'envers");
        // Après une brûlure, toute la zone texte (les blocs entiers) devient effaçable.
        let mut e = complet();
        let a = Annonce { marque: 1, ..annonce_neuve() };
        assert!(matches!(e.appliquer_annonce(T - 96, Zone::Annonce, &a, 0), Ok(IssueAnnonce::Brule { .. })));
        assert_eq!(e.blocs_e_a_effacer(), 0..BAS / BLOC);
        assert!(e.blocs_e_a_effacer().end * BLOC <= BAS);
    }

    // ---- Deux amis ----

    /// Deux amis qui s'écrivent au hasard, avec des pertes : chacun n'accepte un texte qu'à la position
    /// et au numéro où l'autre l'a émis, jamais deux fois, et les deux sens ne se mélangent pas.
    #[test]
    fn p9_deux_sens_independants_sous_pertes() {
        let mut r = Xorshift(42);
        let mut a = complet();
        let mut b = complet();
        b.sens_emission = 1;
        let mut recus = [0u64; 2];
        let mut manquants = [0u64; 2];
        for _ in 0..1_500 {
            let vers_b = r.n(2) == 0;
            let (de, vers, i) = if vers_b { (&mut a, &mut b, 1) } else { (&mut b, &mut a, 0) };
            let l = longueur_texte(r.n(400) as usize);
            let Ok((p, numero)) = de.allouer_texte(l) else { continue };
            if r.n(5) == 0 {
                continue; // perdu en route : la position reste consommée
            }
            assert_eq!(vers.controler_reception(p, l, Some(0)), Ok(Zone::Texte));
            assert!(numero > vers.num_recu);
            manquants[i] += vers.accepter_texte(p + (CLE + l) as u64, numero, 0);
            recus[i] += 1;
            assert_eq!(vers.controler_reception(p, l, Some(0)), Err(Refus::SousLaMarque), "le rejeu est refusé");
        }
        assert_eq!((recus[1] + manquants[1], recus[0] + manquants[0]), (b.num_recu, a.num_recu));
        assert!(recus[0] > 100 && recus[1] > 100 && manquants[0] > 10 && manquants[1] > 10, "{recus:?} {manquants:?}");
    }

    /// Profil restauré : l'ami annonce ce qu'il a accepté, la moitié reculée est brûlée avant d'avoir
    /// réemployé un seul octet.
    #[test]
    fn p9_profil_restaure_jamais_un_octet_deux_fois() {
        let (mut a, mut b) = (complet(), complet());
        b.sens_emission = 1;
        a.allouer_texte(256).unwrap();
        b.accepter_texte(288, 1, 0);
        let sauvegarde = a.clone();
        for i in 1..4 {
            let (p, n) = a.allouer_texte(256).unwrap();
            assert_eq!(b.accepter_texte(p + 288, n, 0), 0, "message {i}");
        }
        let mut a = sauvegarde; // restauration : A croit libres des octets que B a déjà acceptés
        let position = b.allouer_annonce().unwrap();
        let annonce = b.annonce([3; 16]);
        assert!(a.recul_annonce(b.plancher_etat_r, b.marque_r), "déjà visible dans le défi de B");
        assert!(matches!(a.appliquer_annonce(position, Zone::Annonce, &annonce, 0), Ok(IssueAnnonce::Brule { .. })));
        assert_eq!(a.allouer_texte(256), Err(Refus::Brule));
    }
}
