//! Réglages de sécurité persistés côté Rust.
//!
//! Ils doivent s'appliquer avant que la WebView ne soit chargée (fenêtre exclue des captures dès
//! sa création, routeurs iroh qui acceptent dès `setup()`), donc ils ne peuvent pas vivre dans le
//! localStorage. Chaque valeur par défaut est la plus protectrice, sauf `sans_relais` : sans le choix de
//! l'utilisateur, les connexions peuvent passer par les relais. Un fichier absent (première exécution)
//! donne les défauts en silence ; abîmé ou impossible à relire, il les donne aussi, mais un avis de
//! démarrage le dit, et il n'est jamais remplacé avant d'avoir été relu ou copié de côté.

use crate::crypto::coffre::rien_ici;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReglagesSecurite {
    /// Couche 9 : fenêtre exclue des captures d'écran (`WDA_EXCLUDEFROMCAPTURE`).
    pub anti_capture: bool,
    /// Couche 6 : trafic de couverture du chat (cellules à rythme fixe et leurres,
    /// `tunnel/cadence.rs`). Coupé, le nombre, la taille et le rythme des messages se lisent.
    pub couverture: bool,
    /// Couche 6 : sondes de présence automatiques (une connexion par ami, chaque minute). Coupées
    /// par défaut : elles montrent en continu au réseau, au relais et à l'annuaire qui sont les
    /// amis. Le bouton ⟳ sonde à la demande.
    pub sondes_presence: bool,
    /// Couche 6 : mode « sans relais » (`net::sans_relais_n0`). Faux par défaut : sans relais, deux
    /// pairs derrière un routeur ne se joignent plus, et les adresses IP sont publiées. Lu une
    /// seule fois, au démarrage.
    pub sans_relais: bool,
    /// Couche 0 : vérifier le PC (`machine.rs`) à chaque démarrage. `None` tant que l'utilisateur
    /// n'a pas répondu à la proposition du premier lancement (fichier absent, ou écrit avant cette
    /// couche) ; `Some(false)` : jamais d'office (le bouton « Vérifier maintenant » reste).
    pub verification_machine: Option<bool>,
}

impl Default for ReglagesSecurite {
    fn default() -> Self {
        Self { anti_capture: true, couverture: true, sondes_presence: false, sans_relais: false, verification_machine: None }
    }
}

pub fn chemin() -> PathBuf {
    crate::profil::donnees_roaming().join("ghost-link").join("securite.json")
}

/// « Absent », « abîmé » et « illisible » sont trois cas : seul le premier est une première exécution.
enum Lecture {
    Absent,
    Lu(ReglagesSecurite),
    Abime,
    Illisible(std::io::Error),
}

/// Un antivirus ou une sauvegarde peut tenir le fichier un instant : cinq essais, comme pour l'identité.
fn lire(p: &Path) -> Lecture {
    let mut essais = 5;
    loop {
        match std::fs::read(p) {
            Ok(brut) => return serde_json::from_slice(&brut).map_or(Lecture::Abime, Lecture::Lu),
            Err(_) if rien_ici(p) => return Lecture::Absent,
            Err(e) if essais == 1 => return Lecture::Illisible(e),
            Err(_) => essais -= 1,
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Les réglages de ce lancement, et l'avis à montrer si ce ne sont pas ceux que le fichier gardait.
pub fn au_demarrage(p: &Path) -> (ReglagesSecurite, Option<String>) {
    let avis = match lire(p) {
        Lecture::Lu(r) => return (r, None),
        Lecture::Absent => None,
        Lecture::Abime => {
            let ancien = match crate::net::mettre_de_cote(p) {
                Ok(copie) => format!("L'ancien fichier est gardé ici : {}", copie.display()),
                Err(e) => format!("Il n'a pas pu être mis de côté ({e}) : {}", p.display()),
            };
            Some(format!(
                "⚠️ Tes réglages de sécurité étaient abîmés : ils sont revenus aux valeurs d'origine. Si tu avais coché \
                 « Ne plus passer par les relais », tes connexions peuvent de nouveau y passer : recoche-le dans les \
                 Réglages, puis relance ghost link. {ancien}"
            ))
        }
        Lecture::Illisible(e) => Some(format!(
            "⚠️ Tes réglages de sécurité n'ont pas pu être relus ({} : {e}). Les valeurs d'origine servent pour ce \
             lancement, et rien n'a été modifié sur le disque. Si tu avais coché « Ne plus passer par les relais », tes \
             connexions peuvent y passer en attendant : ferme puis relance ghost link.",
            p.display()
        )),
    };
    (ReglagesSecurite::default(), avis)
}

/// Change un réglage : dans la session, puis dans le fichier, à partir de ce que le FICHIER contient. Après
/// un démarrage sur les valeurs d'origine, les autres choix de l'utilisateur y sont donc toujours. Un
/// fichier qu'on n'arrive pas à relire n'est pas remplacé : l'erreur est rendue.
pub fn changer(p: &Path, session: &mut ReglagesSecurite, changement: impl Fn(&mut ReglagesSecurite)) -> std::io::Result<()> {
    changement(session);
    let mut gardes = match lire(p) {
        Lecture::Lu(r) => r,
        Lecture::Absent => session.clone(),
        Lecture::Abime => {
            crate::net::copier_de_cote(p, "illisible")?;
            session.clone()
        }
        Lecture::Illisible(e) => return Err(e),
    };
    changement(&mut gardes);
    enregistrer_dans(p, &gardes)
}

fn enregistrer_dans(p: &Path, r: &ReglagesSecurite) -> std::io::Result<()> {
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::net::ecrire_atomiquement(p, &serde_json::to_vec_pretty(r).map_err(std::io::Error::other)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dossier_de_test::DossierDeTest;

    fn fichier(nom: &str) -> PathBuf {
        let d = std::env::temp_dir().join("gl-reglages");
        std::fs::create_dir_all(&d).unwrap();
        d.join(nom)
    }

    /// Les réglages que `setup()` applique à la session.
    fn charger_depuis(p: &Path) -> ReglagesSecurite {
        au_demarrage(p).0
    }

    /// « Ne plus passer par les relais » choisi, « Non merci » répondu à la vérification du PC : les deux
    /// choix que les valeurs d'origine ne gardent pas.
    fn choisis() -> ReglagesSecurite {
        ReglagesSecurite { sans_relais: true, verification_machine: Some(false), ..ReglagesSecurite::default() }
    }

    /// Les entrées du dossier, triées.
    fn entrees(d: &Path) -> Vec<String> {
        let mut noms: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        noms.sort();
        noms
    }

    #[test]
    fn premiere_execution_toutes_les_protections_actives() {
        let p = fichier("absent.json");
        let _ = std::fs::remove_file(&p);
        let r = charger_depuis(&p);
        assert!(r.anti_capture);
        assert!(r.couverture, "couche 6 : couverture active sans rien régler");
        assert!(!r.sondes_presence, "couche 6 : aucune sonde automatique sans rien régler");
        assert!(!r.sans_relais, "couche 6 : les relais restent tant que l'utilisateur n'a rien choisi");
        assert_eq!(r.verification_machine, None, "couche 0 : la proposition du premier lancement n'a pas eu de réponse");
    }

    #[test]
    fn un_fichier_illisible_ne_retire_aucune_protection() {
        let p = fichier("corrompu.json");
        std::fs::write(&p, b"{\"anti_capture\": fa").unwrap();
        assert_eq!(charger_depuis(&p), ReglagesSecurite::default());
        std::fs::write(&p, b"[1,2,3]").unwrap();
        assert_eq!(charger_depuis(&p), ReglagesSecurite::default());
        for copie in entrees(p.parent().unwrap()).iter().filter(|n| n.starts_with("corrompu.json")) {
            let _ = std::fs::remove_file(p.with_file_name(copie));
        }
    }

    /// Un antivirus ou une sauvegarde tient le fichier fermé au démarrage. Les choix de l'utilisateur étaient
    /// alors lus comme absents, sans un mot, et le premier réglage changé ensuite les effaçait pour de bon.
    #[cfg(windows)]
    #[test]
    fn un_fichier_tenu_ferme_au_demarrage_n_est_ni_oublie_ni_reecrit() {
        let d = DossierDeTest::neuf("gl-reglages-tenu");
        let p = d.0.join("securite.json");
        enregistrer_dans(&p, &choisis()).unwrap();
        let avant = std::fs::read(&p).unwrap();
        let tenu = crate::dossier_de_test::verrouiller(&p);
        let (mut session, avis) = au_demarrage(&p);
        assert_eq!(session, ReglagesSecurite::default(), "valeurs d'origine pour ce lancement");
        let avis = avis.expect("rien n'est dit");
        for dit in ["n'ont pas pu être relus", "Ne plus passer par les relais", "rien n'a été modifié", &p.display().to_string()] {
            assert!(avis.contains(dit), "« {dit} » absent : {avis}");
        }
        // Toujours tenu : le réglage vaut pour la session, l'enregistrement échoue et le dit, le fichier est intact.
        assert!(changer(&p, &mut session, |r| r.couverture = false).is_err(), "écrit par-dessus un fichier qu'on n'a pas lu");
        assert!(!session.couverture);
        drop(tenu);
        assert_eq!((std::fs::read(&p).unwrap(), entrees(&d.0)), (avant, vec!["securite.json".to_string()]));
        // Relâché : seul le réglage changé bouge sur le disque, et la session garde ses valeurs.
        changer(&p, &mut session, |r| r.sondes_presence = true).unwrap();
        assert_eq!(charger_depuis(&p), ReglagesSecurite { sondes_presence: true, ..choisis() });
        assert_eq!(session, ReglagesSecurite { couverture: false, sondes_presence: true, ..ReglagesSecurite::default() });
    }

    /// Le verrou d'un antivirus dure souvent moins d'une seconde : une nouvelle lecture suffit.
    #[cfg(windows)]
    #[test]
    fn un_verrou_bref_au_demarrage_ne_change_rien() {
        let d = DossierDeTest::neuf("gl-reglages-bref");
        let p = d.0.join("securite.json");
        enregistrer_dans(&p, &choisis()).unwrap();
        assert!(crate::dossier_de_test::malgre_un_verrou_bref(&p, || au_demarrage(&p) == (choisis(), None)));
    }

    /// Lu mais abîmé (coupure de courant, disque) : l'ancien fichier est gardé de côté, et c'est dit. Au
    /// lancement suivant il n'y a plus rien à dire.
    #[test]
    fn un_fichier_abime_est_garde_de_cote_et_c_est_dit() {
        for abime in [&b"{\"sans_relais\": tr"[..], b"", b"\0\0\0\0", b"[1,2,3]", b"{\"sans_relais\": \"oui\"}", b"\xFF\xFE"] {
            let d = DossierDeTest::neuf("gl-reglages-abime");
            let p = d.0.join("securite.json");
            std::fs::write(&p, abime).unwrap();
            let (mut session, avis) = au_demarrage(&p);
            assert_eq!(session, ReglagesSecurite::default());
            let noms = entrees(&d.0);
            assert!(noms.len() == 1 && noms[0].starts_with("securite.json.illisible-"), "{noms:?}");
            let copie = d.0.join(&noms[0]);
            assert_eq!(std::fs::read(&copie).unwrap(), abime);
            let avis = avis.expect("rien n'est dit");
            for dit in ["abîmés", "valeurs d'origine", "Ne plus passer par les relais", &copie.display().to_string()] {
                assert!(avis.contains(dit), "« {dit} » absent : {avis}");
            }
            assert_eq!(au_demarrage(&p), (ReglagesSecurite::default(), None), "dit une fois");
            changer(&p, &mut session, |r| r.sans_relais = true).unwrap();
            assert!(charger_depuis(&p).sans_relais && copie.exists());
        }
    }

    /// Abîmé pendant que l'application tourne : copié de côté avant d'être remplacé, jamais écrasé sans copie.
    #[test]
    fn un_fichier_abime_en_cours_de_session_n_est_remplace_qu_apres_copie() {
        let d = DossierDeTest::neuf("gl-reglages-session");
        let p = d.0.join("securite.json");
        let mut session = choisis();
        std::fs::write(&p, b"abim").unwrap();
        changer(&p, &mut session, |r| r.couverture = false).unwrap();
        assert_eq!(charger_depuis(&p), ReglagesSecurite { couverture: false, ..choisis() }, "la session a les bons réglages");
        let noms = entrees(&d.0);
        assert!(noms.len() == 2 && noms[1].starts_with("securite.json.illisible-"), "{noms:?}");
        assert_eq!(std::fs::read(d.0.join(&noms[1])).unwrap(), b"abim");
    }

    /// Un lien vers un disque débranché se lit « introuvable », mais son nom est pris : ce n'est pas une
    /// première exécution, et il n'est pas remplacé.
    #[cfg(windows)]
    #[test]
    fn un_lien_rompu_n_est_pas_une_premiere_execution() {
        let d = DossierDeTest::neuf("gl-reglages-lien");
        let p = d.0.join("securite.json");
        crate::dossier_de_test::lien_rompu(&p);
        let (mut session, avis) = au_demarrage(&p);
        assert!(avis.is_some(), "rien n'est dit");
        assert!(changer(&p, &mut session, |r| r.couverture = false).is_err());
        assert!(p.read_link().is_ok(), "le lien n'est plus là");
    }

    /// Disque débranché, partage pas encore remonté, lien symbolique rompu : la lecture dit « introuvable », comme au
    /// premier lancement. L'utilisateur est prévenu.
    #[cfg(windows)]
    #[test]
    fn un_disque_debranche_n_est_pas_une_premiere_execution() {
        let d = DossierDeTest::neuf("gl-reglages-debranche");
        let symbolique = d.0.join("symbolique.json");
        let mut chemins = vec![crate::dossier_de_test::lecteur_absent().join("ghost-link").join("securite.json")];
        match std::os::windows::fs::symlink_file(d.0.join("disque-absent"), &symbolique) {
            Ok(()) => chemins.push(symbolique),
            Err(_) => eprintln!("liens symboliques indisponibles pour ce compte : cas non joué"),
        }
        for p in chemins {
            assert_eq!(std::fs::read(&p).unwrap_err().kind(), std::io::ErrorKind::NotFound);
            let (mut session, avis) = au_demarrage(&p);
            assert!(avis.is_some_and(|a| a.contains("n'ont pas pu être relus")), "{p:?} : rien n'est dit");
            assert!(changer(&p, &mut session, |r| r.couverture = false).is_err(), "{p:?}");
        }
    }

    /// Même écriture que les autres fichiers du projet : le temporaire est créé en exclusivité, et un lien posé
    /// à sa place n'est pas suivi.
    #[test]
    fn le_temporaire_des_reglages_ne_suit_pas_un_lien_pose_la() {
        let d = DossierDeTest::neuf("gl-reglages-temporaire");
        let (p, victime) = (d.0.join("securite.json"), d.0.join("victime.txt"));
        std::fs::write(&victime, b"INTACT").unwrap();
        if std::fs::hard_link(&victime, d.0.join("securite.json.tmp")).is_err() {
            eprintln!("liens physiques indisponibles sur ce volume : test non concluant");
            return;
        }
        enregistrer_dans(&p, &choisis()).unwrap();
        assert_eq!((std::fs::read(&victime).unwrap(), charger_depuis(&p)), (b"INTACT".to_vec(), choisis()));
    }

    #[test]
    fn un_choix_explicite_est_relu_et_les_champs_inconnus_ignores() {
        let p = fichier("choix.json");
        let r = ReglagesSecurite { anti_capture: false, couverture: false, sondes_presence: true, sans_relais: true, verification_machine: Some(true) };
        enregistrer_dans(&p, &r).unwrap();
        assert_eq!(charger_depuis(&p), r);
        // Un fichier écrit par une version plus récente garde ce qu'on comprend.
        std::fs::write(&p, br#"{"anti_capture": false, "reglage_futur": 7}"#).unwrap();
        assert!(!charger_depuis(&p).anti_capture);
        // Un champ manquant prend sa valeur protectrice.
        std::fs::write(&p, b"{}").unwrap();
        assert!(charger_depuis(&p).anti_capture);
        // Un fichier d'avant la couche 6 : les deux réglages neufs prennent leur valeur protectrice.
        std::fs::write(&p, br#"{"anti_capture": false}"#).unwrap();
        assert_eq!(
            charger_depuis(&p),
            ReglagesSecurite { anti_capture: false, couverture: true, sondes_presence: false, sans_relais: false, verification_machine: None }
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn p10_verification_machine_absente_ou_nulle_vaut_sans_reponse() {
        let p = fichier("p10-verif-absente.json");
        std::fs::write(&p, br#"{"verification_machine": null}"#).unwrap();
        assert_eq!(charger_depuis(&p).verification_machine, None);
        std::fs::write(&p, b"{}").unwrap();
        assert_eq!(charger_depuis(&p).verification_machine, None);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn p10_verification_machine_un_refus_explicite_est_garde() {
        let p = fichier("p10-verif-refus.json");
        for choix in [Some(false), Some(true), None] {
            let r = ReglagesSecurite { verification_machine: choix, ..ReglagesSecurite::default() };
            enregistrer_dans(&p, &r).unwrap();
            assert_eq!(charger_depuis(&p), r, "{choix:?}");
        }
        std::fs::write(&p, br#"{"verification_machine": false}"#).unwrap();
        assert_eq!(charger_depuis(&p).verification_machine, Some(false), "« Non merci » ne redevient pas « sans réponse »");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn p10_un_fichier_d_avant_la_couche_0_garde_ses_autres_reglages() {
        let p = fichier("p10-avant-couche-0.json");
        std::fs::write(&p, br#"{"anti_capture": false, "couverture": false, "sondes_presence": true, "sans_relais": true}"#).unwrap();
        assert_eq!(
            charger_depuis(&p),
            ReglagesSecurite { anti_capture: false, couverture: false, sondes_presence: true, sans_relais: true, verification_machine: None }
        );
        let _ = std::fs::remove_file(&p);
    }
}
