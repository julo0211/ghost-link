//! Couche 0 : vérification du PC qui porte les clés.
//!
//! Toutes les autres couches supposent que le PC tient : disque chiffré, mémoire pas recopiée en
//! clair sur le disque, coffre créé. ghost link ne durcit PAS le PC à la place de l'utilisateur :
//! il REGARDE, en lecture seule, sans droits d'administrateur et sans lancer de processus, puis dit
//! ce qu'il voit, pourquoi ça compte et où le changer dans Windows.
//!
//! Deux moitiés : `relever` lit (registre, attributs de fichiers, jeton du processus) et ne fait
//! que ça ; `evaluer` est PURE et se teste sans système. Règle de sûreté : une lecture manquante
//! donne `Inconnu`, jamais `Ok`, et un constat ne dit que ce que la lecture prouve.

use serde::Serialize;
use std::path::Path;

/// Lectures brutes. `None` : lecture impossible, ou valeur absente.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Releve {
    /// `BitLockerStatus\BootStatus` : 1 = volume de démarrage protégé par BitLocker, 0 = non.
    pub bitlocker_demarrage: Option<u32>,
    /// Le dossier de données de l'application est-il sur le volume de Windows ? (volumes réels, pas les lettres)
    pub donnees_sur_lecteur_systeme: Option<bool>,
    /// `Control\Power\HibernateEnabled` : 0 = mise en veille prolongée coupée.
    pub hibernation: Option<u32>,
    /// `<lecteur système>\hiberfil.sys` existe-t-il ? (à défaut de la valeur précédente)
    pub hiberfil_present: Option<bool>,
    /// `Control\FileSystem\NtfsEncryptPagingFile` : 1 = fichier d'échange chiffré.
    pub echange_chiffre: Option<u32>,
    /// `Memory Management\ClearPageFileAtShutdown` : 1 = vidé à l'arrêt de Windows.
    pub echange_vide_a_l_arret: Option<u32>,
    /// `SecureBoot\State\UEFISecureBootEnabled` : 1 = démarrage sécurisé actif.
    pub demarrage_securise: Option<u32>,
    /// `CrashControl\CrashDumpEnabled` : 1 = vidage complet de la mémoire.
    pub vidage: Option<u32>,
    /// Cette image va-t-elle sur le volume de Windows ? (`DumpFile`, et `DedicatedDumpFile` s'il y en a un)
    pub vidage_sur_lecteur_systeme: Option<bool>,
    /// `EnableFirewall` des trois profils (domaine, privé, public), réglage local.
    pub pare_feu: [Option<u32>; 3],
    /// Même chose imposée par une stratégie de groupe : prioritaire sur le réglage local.
    pub pare_feu_strategie: [Option<u32>; 3],
    /// Le jeton du processus est-il élevé (droits d'administrateur) ?
    pub eleve: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Etat {
    Ok,
    Alerte,
    Info,
    Inconnu,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Constat {
    /// Identifiant stable, lu par l'UI.
    pub id: &'static str,
    pub etat: Etat,
    pub titre: &'static str,
    /// Ce qui a été vu, en une phrase.
    pub detail: String,
    /// Pourquoi ça compte, et où le changer.
    pub conseil: String,
}

fn constat(id: &'static str, etat: Etat, titre: &'static str, detail: impl Into<String>, conseil: impl Into<String>) -> Constat {
    Constat { id, etat, titre, detail: detail.into(), conseil: conseil.into() }
}

/// `coffre` : `"absent"`, `"verrouille"`, `"ouvert"` (ou `"illisible:<raison>"`, `"plus-recent"`), comme
/// `Securite::etat`. `protection` : `"tpm"`, `"sans-tpm:<raison>"`, ou `None` (coffre pas
/// ouvert), comme `Securite::protection`. `puce` : une puce TPM 2.0 est-elle utilisable par le coffre ?
pub fn evaluer(r: &Releve, coffre: &str, protection: Option<&str>, puce: Option<bool>) -> Vec<Constat> {
    let chiffre = disque_chiffre(r);
    vec![
        constat_disque(r, chiffre),
        constat_hibernation(r, chiffre),
        constat_echange(r, chiffre),
        constat_demarrage(r),
        constat_puce(puce),
        constat_coffre(coffre, protection, puce),
        constat_vidage(r, chiffre),
        constat_pare_feu(r),
        constat_droits(r),
    ]
}

/// Le volume système est-il chiffré par BitLocker ? Toute autre valeur que 0 ou 1 : on ne sait pas.
fn disque_chiffre(r: &Releve) -> Option<bool> {
    oui_non(r.bitlocker_demarrage)
}

/// Un interrupteur de Windows : 1 = oui, 0 = non. Toute autre valeur n'est pas documentée pour
/// ces réglages : on ne la devine pas (règle de sûreté), elle compte comme une lecture manquante.
fn oui_non(v: Option<u32>) -> Option<bool> {
    match v {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    }
}

const OU_BITLOCKER: &str = "Paramètres → Confidentialité et sécurité → Chiffrement de l'appareil, ou Panneau de configuration → Chiffrement de lecteur BitLocker";

fn constat_disque(r: &Releve, chiffre: Option<bool>) -> Constat {
    let ailleurs = match r.donnees_sur_lecteur_systeme {
        Some(false) => " Ton dossier de données ghost link est sur un autre lecteur, que cette vérification ne sait pas lire.",
        _ => "",
    };
    match (chiffre, r.donnees_sur_lecteur_systeme) {
        (Some(false), _) => constat(
            "disque",
            Etat::Alerte,
            "Disque système non chiffré",
            format!("BitLocker ne protège pas le volume de démarrage de Windows.{ailleurs}"),
            format!(
                "Quiconque prend le PC ou son disque lit sans mot de passe ce qui est sur ce volume : le fichier de veille prolongée, en \
                 général le fichier d'échange et, s'il y est, ton dossier de données ghost link. Active le chiffrement : {OU_BITLOCKER}."
            ),
        ),
        (Some(true), Some(true)) => constat(
            "disque",
            Etat::Ok,
            "Disque système chiffré",
            "Windows indique que BitLocker protège le volume de démarrage, où se trouve ton dossier de données.",
            format!(
                "Vérifie une fois que la protection n'y est pas « suspendue » ({OU_BITLOCKER}) : suspendue, la clé du disque est \
                 lisible. Garde la clé de récupération hors de ce PC (papier, ou ton compte Microsoft). Le type de protecteur n'est pas \
                 lu ici : un code PIN au démarrage, en plus de la puce, est conseillé (Windows Pro et au-delà)."
            ),
        ),
        (Some(true), Some(false)) => constat(
            "disque",
            Etat::Inconnu,
            "Dossier de données sur un autre lecteur",
            format!("BitLocker protège le volume de démarrage.{ailleurs}"),
            format!("Vérifie que ce lecteur est chiffré aussi : {OU_BITLOCKER}."),
        ),
        (Some(true), None) => constat(
            "disque",
            Etat::Inconnu,
            "Emplacement des données inconnu",
            "BitLocker protège le volume de démarrage, mais le lecteur de ton dossier de données n'a pas pu être comparé au lecteur système.",
            format!("Vérifie que le lecteur qui porte ton profil Windows est chiffré : {OU_BITLOCKER}."),
        ),
        (None, _) => constat(
            "disque",
            Etat::Inconnu,
            "Chiffrement du disque inconnu",
            "L'état de BitLocker n'a pas pu être lu.",
            format!("Vérifie toi-même : {OU_BITLOCKER}. Un disque non chiffré se lit sans mot de passe."),
        ),
    }
}

fn constat_hibernation(r: &Releve, chiffre: Option<bool>) -> Constat {
    // Une valeur autre que 0 ou 1 n'est pas devinée : c'est alors le fichier qui décide.
    let (active, vu) = match (oui_non(r.hibernation), r.hiberfil_present) {
        (Some(v), _) => (Some(v), if v { "La mise en veille prolongée est active" } else { "La mise en veille prolongée est désactivée." }),
        (None, Some(true)) => (Some(true), "Le fichier hiberfil.sys est présent"),
        (None, Some(false)) => (Some(false), "Il n'y a pas de fichier hiberfil.sys : la mise en veille prolongée est coupée."),
        (None, None) => (None, ""),
    };
    let ecrite = " : à chaque veille prolongée, la mémoire, clés déverrouillées comprises, est écrite dans hiberfil.sys.";
    match (active, chiffre) {
        (None, _) => constat(
            "hibernation",
            Etat::Inconnu,
            "Veille prolongée inconnue",
            "L'état de la mise en veille prolongée n'a pas pu être lu.",
            "Vérifie-le : la commande « powercfg /a » (sans droits particuliers) dit si « Veille prolongée » est disponible.",
        ),
        (Some(false), _) => constat(
            "hibernation",
            Etat::Ok,
            "Veille prolongée coupée",
            vu,
            "Rien à faire : la mémoire n'est pas recopiée sur le disque quand le PC se met en veille.",
        ),
        (Some(true), Some(false)) => constat(
            "hibernation",
            Etat::Alerte,
            "Veille prolongée sur disque non chiffré",
            format!("{vu}{ecrite}"),
            "Sur un disque non chiffré, ce fichier se lit en démarrant le PC sur une clé USB, et il peut contenir ton coffre ouvert. \
             Chiffre le disque, ou coupe la veille prolongée (« powercfg /h off » dans un terminal ouvert en administrateur).",
        ),
        (Some(true), Some(true)) => constat(
            "hibernation",
            Etat::Info,
            "Veille prolongée sur disque chiffré",
            format!("{vu}{ecrite}"),
            "Le disque est chiffré, ce fichier aussi. Pour qu'il ne contienne jamais tes clés, quitte ghost link avant la mise en veille.",
        ),
        (Some(true), None) => constat(
            "hibernation",
            Etat::Inconnu,
            "Veille prolongée, disque à vérifier",
            format!("{vu}{ecrite}"),
            "Le chiffrement du disque n'a pas pu être lu : vérifie-le, sinon coupe la veille prolongée (« powercfg /h off » dans un \
             terminal ouvert en administrateur).",
        ),
    }
}

fn constat_echange(r: &Releve, chiffre: Option<bool>) -> Constat {
    let vide = if oui_non(r.echange_vide_a_l_arret) == Some(true) { " Il est vidé à l'arrêt de Windows." } else { "" };
    // L'emplacement du fichier d'échange n'est pas lu (Windows peut le mettre sur un autre
    // lecteur) : le chiffrement du volume système ne le couvre que « s'il y est ».
    match (oui_non(r.echange_chiffre), chiffre) {
        (Some(true), _) => constat(
            "echange",
            Etat::Ok,
            "Fichier d'échange chiffré",
            "Windows chiffre le fichier d'échange (NtfsEncryptPagingFile).",
            "Rien à faire : les pages de mémoire envoyées sur le disque n'y sont pas lisibles.",
        ),
        (lu, Some(true)) => constat(
            "echange",
            Etat::Info,
            "Fichier d'échange sur disque chiffré",
            if lu == Some(false) {
                "Windows ne chiffre pas le fichier d'échange lui-même ; le volume système, où il se trouve d'habitude, est chiffré par BitLocker."
            } else {
                "Le chiffrement propre au fichier d'échange n'a pas pu être lu ; le volume système, où il se trouve d'habitude, est chiffré par BitLocker."
            },
            "Des pages de mémoire de ghost link peuvent y être écrites ; BitLocker les protège quand le PC est éteint. Si ton fichier \
             d'échange est sur un autre lecteur, vérifie que ce lecteur est chiffré aussi.",
        ),
        (Some(false), Some(false)) => constat(
            "echange",
            Etat::Alerte,
            "Fichier d'échange en clair",
            format!("Windows ne chiffre pas le fichier d'échange, et le volume système n'est pas chiffré.{vide}"),
            "Des pages de mémoire de ghost link, clés comprises, peuvent y être écrites puis lues sur le disque (le vidage à l'arrêt ne vaut \
             qu'après un arrêt normal). Chiffre le disque, ou chiffre le fichier d'échange : « fsutil behavior set encryptpagingfile 1 » \
             dans un terminal ouvert en administrateur, puis redémarre.",
        ),
        _ => constat(
            "echange",
            Etat::Inconnu,
            "Fichier d'échange inconnu",
            "Le chiffrement du fichier d'échange ou du disque n'a pas pu être lu.",
            "Vérifie-le : « fsutil behavior query encryptpagingfile » dit si le fichier d'échange est chiffré.",
        ),
    }
}

fn constat_demarrage(r: &Releve) -> Constat {
    match r.demarrage_securise {
        Some(1) => constat(
            "demarrage",
            Etat::Ok,
            "Démarrage sécurisé actif",
            "Le démarrage sécurisé (Secure Boot) est actif.",
            "Rien à faire : le micrologiciel refuse de lancer un chargeur de démarrage non signé.",
        ),
        Some(0) => constat(
            "demarrage",
            Etat::Alerte,
            "Démarrage sécurisé coupé",
            "Le démarrage sécurisé (Secure Boot) est désactivé.",
            "Un programme glissé avant Windows (bootkit) peut alors tout voir, y compris ta phrase de passe. Il s'active dans le \
             micrologiciel du PC (UEFI/BIOS, rubrique « Secure Boot ») ; vérifie ensuite dans Informations système (msinfo32).",
        ),
        _ => constat(
            "demarrage",
            Etat::Inconnu,
            "Démarrage sécurisé inconnu",
            "L'état du démarrage sécurisé n'a pas pu être lu (PC sans UEFI, ou valeur absente).",
            "Vérifie dans Informations système (msinfo32) : ligne « État du démarrage sécurisé ».",
        ),
    }
}

fn constat_puce(puce: Option<bool>) -> Constat {
    match puce {
        Some(true) => constat(
            "puce",
            Etat::Ok,
            "Puce de sécurité utilisable",
            "Une puce TPM 2.0 est utilisable par le coffre sur ce PC.",
            "Un coffre créé avec elle a un troisième facteur et ne s'ouvre que sur ce PC ; coffre ouvert, la ligne « Coffre » plus haut \
             dans ces réglages dit si le tien s'en sert. Garde ta copie de secours papier.",
        ),
        Some(false) => constat(
            "puce",
            Etat::Alerte,
            "Pas de puce de sécurité utilisable",
            "Aucune puce TPM 2.0 n'est utilisable par ghost link sur ce PC.",
            "Le coffre n'a alors que deux facteurs, ta phrase de passe et ta session Windows : qui obtient ta session (ou ton mot de \
             passe Windows) et une copie du coffre peut essayer des phrases sans limite. Si le PC a une puce (TPM, Intel PTT, AMD fTPM), \
             active-la dans le micrologiciel (UEFI/BIOS) ; « tpm.msc » dit ce que Windows en voit.",
        ),
        None => constat(
            "puce",
            Etat::Inconnu,
            "Puce de sécurité inconnue",
            "La puce TPM n'a pas pu être interrogée (occupée, ou réponse illisible).",
            "Refais la vérification dans un moment ; « tpm.msc » dit ce que Windows voit de la puce.",
        ),
    }
}

const COFFRE_CREE: &str = "Il garde ton identité post-quantique, tes secrets d'appairage et ton carnet sous ta phrase de passe. Ta clé \
     permanente reste aussi dans identity.key, sous ta session Windows : la copie de secours papier (les parts) contient ces deux clés \
     et remplace toute sauvegarde en clair ; n'en garde aucune autre.";

/// Verrouillé, le coffre ne dit pas s'il est scellé par la puce : rien n'en est dit. Ouvert, la
/// protection (`Securite::protection`) le dit ; une forme inattendue ne fait rien affirmer.
fn constat_coffre(coffre: &str, protection: Option<&str>, puce: Option<bool>) -> Constat {
    let sans_puce = match (coffre, protection) {
        ("ouvert", Some(p)) => p.strip_prefix("sans-tpm:"),
        _ => None,
    };
    match coffre {
        "ouvert" if protection == Some("tpm") => {
            constat("coffre", Etat::Ok, "Coffre créé", "Ton coffre existe ; il est ouvert et scellé par la puce TPM de ce PC.", COFFRE_CREE)
        }
        "ouvert" if sans_puce.is_some() && puce == Some(true) => {
            let raison = sans_puce.map(str::trim).filter(|r| !r.is_empty()).unwrap_or("non donnée");
            constat(
                "coffre",
                Etat::Alerte,
                "Coffre ouvert sans la puce",
                format!("Ton coffre est ouvert, mais il n'est pas scellé par une puce TPM. Raison : {raison}"),
                "Le coffre n'a alors que deux facteurs, ta phrase de passe et ta session Windows, alors que ce PC a une puce \
                 utilisable. ghost link réessaie de le sceller à chaque ouverture du coffre : verrouille-le puis rouvre-le. Si l'échec \
                 se répète, la raison affichée ici dit pourquoi.",
            )
        }
        // Puce non utilisable ou inconnue : le constat « puce » porte déjà l'alerte ou l'inconnu.
        "ouvert" if sans_puce.is_some() => {
            constat("coffre", Etat::Ok, "Coffre créé", "Ton coffre existe et il est ouvert ; il n'est pas scellé par une puce TPM.", COFFRE_CREE)
        }
        "absent" => constat(
            "coffre",
            Etat::Alerte,
            "Pas de coffre",
            "Aucun coffre n'a été créé sur ce PC.",
            "Ta clé permanente (identity.key) n'est alors protégée que par ta session Windows (DPAPI) : tout programme lancé dans ta \
             session peut la déchiffrer, et quiconque a une copie de ton profil et ton mot de passe Windows aussi. Sans coffre, tu n'as ni identité post-quantique, ni \
             appairage, ni copie de secours : crée-le (bannière en haut de la fenêtre, ou Réglages → Sécurité).",
        ),
        "verrouille" | "ouvert" => constat(
            "coffre",
            Etat::Ok,
            "Coffre créé",
            if coffre == "ouvert" { "Ton coffre existe et il est ouvert." } else { "Ton coffre existe ; il est verrouillé." },
            COFFRE_CREE,
        ),
        e if e.starts_with("illisible") => constat(
            "coffre",
            Etat::Alerte,
            "Coffre illisible",
            "Le fichier du coffre existe mais ne se lit pas.",
            "Ouvre la bannière du coffre : tu peux le mettre de côté, puis restaurer ton identité depuis ta copie de secours papier.",
        ),
        "plus-recent" => constat(
            "coffre",
            Etat::Alerte,
            "Coffre d'une version plus récente",
            "Le fichier du coffre existe et il est intact, mais il vient d'une version plus récente de ghost link : celle-ci ne sait pas le lire.",
            "Mets ghost link à jour (Réglages → Mises à jour), puis ouvre ton coffre. D'ici là, tes amis ne peuvent pas te joindre.",
        ),
        _ => constat(
            "coffre",
            Etat::Inconnu,
            "Coffre inconnu",
            "L'état du coffre n'a pas pu être lu.",
            "Regarde la ligne « Coffre » de Réglages → Sécurité.",
        ),
    }
}

fn constat_vidage(r: &Releve, chiffre: Option<bool>) -> Constat {
    // 1 : image complète (ou « active » si FilterPages vaut 1 : la mémoire en usage, celle de
    // ghost link comprise). Valeurs documentées sans la mémoire des applications : 0 (aucune),
    // 2 (noyau), 3 (petite), 7 (automatique, image du noyau). Toute autre : on ne devine pas.
    let complet = "En cas d'écran bleu, Windows écrit la mémoire des programmes, clés déverrouillées comprises, dans MEMORY.DMP.";
    let ou = "Paramètres système avancés → Démarrage et récupération → Écriture des informations de débogage";
    // Seul le chiffrement du volume de Windows est lu : il ne couvre l'image que si elle y va.
    match (r.vidage, chiffre) {
        (None, _) => constat(
            "vidage",
            Etat::Inconnu,
            "Image mémoire inconnue",
            "Le type d'image mémoire écrite après un écran bleu n'a pas pu être lu.",
            format!("Vérifie dans {ou} : « Image mémoire complète » recopie toute la mémoire sur le disque."),
        ),
        (Some(1), Some(false)) => constat(
            "vidage",
            Etat::Alerte,
            "Image mémoire complète, disque système non chiffré",
            complet,
            format!("Sur un disque non chiffré, ce fichier se lit sans mot de passe. Choisis « Image mémoire automatique » ou « Petite image mémoire » : {ou}."),
        ),
        (Some(1), _) if r.vidage_sur_lecteur_systeme == Some(false) => constat(
            "vidage",
            Etat::Inconnu,
            "Image mémoire complète sur un autre lecteur",
            "En cas d'écran bleu, Windows écrit la mémoire des programmes, clés déverrouillées comprises, sur un autre lecteur que le \
             sien, que cette vérification ne sait pas lire.",
            format!("Vérifie que ce lecteur est chiffré : {OU_BITLOCKER}. Sinon, choisis « Image mémoire automatique » : {ou}."),
        ),
        (Some(1), Some(true)) => constat(
            "vidage",
            Etat::Info,
            "Image mémoire complète, disque système chiffré",
            complet,
            if r.vidage_sur_lecteur_systeme == Some(true) {
                format!("Le disque est chiffré, ce fichier aussi ; ne l'envoie à personne. Pour l'éviter : {ou}.")
            } else {
                format!(
                    "Le disque système est chiffré, et ce fichier aussi s'il y est ; son emplacement n'a pas pu être lu. Vérifie-le, ou \
                     choisis « Image mémoire automatique » : {ou}. Ne l'envoie à personne."
                )
            },
        ),
        (Some(1), None) => constat(
            "vidage",
            Etat::Inconnu,
            "Image mémoire complète, disque à vérifier",
            complet,
            format!("Le chiffrement du disque n'a pas pu être lu : vérifie-le, ou choisis « Image mémoire automatique » : {ou}."),
        ),
        (Some(v @ (0 | 2 | 3 | 7)), _) => constat(
            "vidage",
            Etat::Ok,
            "Pas d'image mémoire complète",
            format!(
                "Après un écran bleu, Windows écrit {}.",
                match v {
                    0 => "aucune image mémoire",
                    3 => "une petite image mémoire",
                    7 => "une image mémoire automatique (celle du noyau)",
                    _ => "une image mémoire du noyau",
                }
            ),
            "Rien à faire : la mémoire de ghost link n'est pas recopiée dans MEMORY.DMP.",
        ),
        (Some(v), _) => constat(
            "vidage",
            Etat::Inconnu,
            "Image mémoire inconnue",
            format!("Le type d'image mémoire écrite après un écran bleu a une valeur inattendue ({v})."),
            format!("Vérifie dans {ou} : « Image mémoire complète » recopie toute la mémoire sur le disque."),
        ),
    }
}

fn constat_pare_feu(r: &Releve) -> Constat {
    const PROFILS: [&str; 3] = ["domaine", "privé", "public"];
    // Une stratégie d'une valeur inattendue ne cède pas la place au réglage local : elle compte
    // comme une lecture manquante (on ne sait pas laquelle des deux Windows applique).
    let effectif: Vec<Option<bool>> = (0..3)
        .map(|i| match r.pare_feu_strategie[i] {
            Some(v) => oui_non(Some(v)),
            None => oui_non(r.pare_feu[i]),
        })
        .collect();
    let coupes: Vec<&str> = (0..3).filter(|&i| effectif[i] == Some(false)).map(|i| PROFILS[i]).collect();
    let ou = "Sécurité Windows → Pare-feu et protection du réseau";
    if !coupes.is_empty() {
        constat(
            "pare-feu",
            Etat::Alerte,
            "Pare-feu coupé",
            format!("Le pare-feu Windows est coupé pour le profil {}.", coupes.join(", ")),
            format!(
                "Tout service de ce PC à l'écoute devient joignable depuis le réseau. Réactive-le dans {ou} ; si un autre pare-feu le \
                 remplace, vérifie qu'il est bien actif."
            ),
        )
    } else if effectif.iter().all(|e| *e == Some(true)) {
        constat(
            "pare-feu",
            Etat::Ok,
            "Pare-feu activé",
            "Le pare-feu Windows est activé dans les réglages des trois profils (domaine, privé, public).",
            format!("Rien à faire. Seul le réglage est lu : {ou} confirme qu'il tourne."),
        )
    } else {
        constat(
            "pare-feu",
            Etat::Inconnu,
            "Pare-feu inconnu",
            "L'état du pare-feu Windows n'a pas pu être lu (ou a une valeur inattendue) pour au moins un profil.",
            format!("Vérifie dans {ou}."),
        )
    }
}

fn constat_droits(r: &Releve) -> Constat {
    match r.eleve {
        Some(true) => constat(
            "droits",
            Etat::Alerte,
            "ghost link tourne en administrateur",
            "ghost link a été lancé avec des droits d'administrateur.",
            "Ce n'est pas nécessaire, et un défaut de l'application aurait alors tous les droits sur le PC. Relance-la sans « Exécuter en \
             tant qu'administrateur ». Si cette alerte revient, c'est ta session Windows qui donne ces droits à tous tes programmes \
             (compte « Administrateur » intégré, ou contrôle de compte d'utilisateur coupé) : sers-toi d'un compte ordinaire.",
        ),
        Some(false) => constat(
            "droits",
            Etat::Ok,
            "Droits ordinaires",
            "ghost link tourne sans droits d'administrateur.",
            "Rien à faire.",
        ),
        None => constat(
            "droits",
            Etat::Inconnu,
            "Droits inconnus",
            "Les droits de ghost link n'ont pas pu être lus.",
            "Vérifie que tu ne le lances pas par « Exécuter en tant qu'administrateur ».",
        ),
    }
}

/// Lit l'état du PC. Jamais d'écriture, jamais de processus lancé, jamais de panique : une
/// lecture qui échoue donne `None`.
pub fn relever(dossier_donnees: &Path) -> Releve {
    #[cfg(windows)]
    {
        lecture::relever(dossier_donnees)
    }
    #[cfg(not(windows))]
    {
        let _ = dossier_donnees;
        Releve::default()
    }
}

/// Une stratégie Windows donne-t-elle un texte à cette valeur du registre, pour le PC (HKLM) ou pour le
/// compte (HKCU) ? Lecture seule ; une lecture refusée compte pour non.
pub(crate) fn strategie_posee(cle: &str, valeur: &str) -> bool {
    #[cfg(windows)]
    {
        lecture::strategie_posee(cle, valeur)
    }
    #[cfg(not(windows))]
    {
        let _ = (cle, valeur);
        false
    }
}

/// Le lecteur de `chemin` (`C:`), s'il en a un. Un chemin réseau (`\\serveur\…`) n'en a pas.
#[cfg_attr(not(windows), allow(dead_code))]
fn lecteur_de(chemin: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    match chemin.components().next()? {
        Component::Prefix(p) => match p.kind() {
            Prefix::Disk(l) | Prefix::VerbatimDisk(l) => Some(format!("{}:", char::from(l).to_ascii_uppercase())),
            _ => None,
        },
        _ => None,
    }
}

/// `chemin` est-il sur le même volume que Windows ? Les lettres ne suffisent pas : une jonction
/// (`C:\Users` vers `D:\Users`), un disque monté dans un dossier ou `subst` mènent à un autre volume que
/// celui de la lettre. `volume` rend le volume réel d'un chemin ; s'il ne se lit pas, deux lettres
/// différentes se disent encore, une même lettre ne prouve rien.
#[cfg_attr(not(windows), allow(dead_code))]
fn sur_le_volume_de_windows(windows: &Path, chemin: &Path, volume: impl Fn(&Path) -> Option<String>) -> Option<bool> {
    let meme_lettre = lecteur_de(windows)? == lecteur_de(chemin)?;
    match (volume(windows), volume(chemin)) {
        (Some(w), Some(c)) => Some(w == c),
        _ => (!meme_lettre).then_some(false),
    }
}

#[cfg(windows)]
mod lecture {
    use super::{lecteur_de, sur_le_volume_de_windows, Releve};
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    const CTRL: &str = r"SYSTEM\CurrentControlSet\Control";
    const PARE_FEU: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    const STRATEGIE: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";

    pub(super) fn relever(dossier_donnees: &Path) -> Releve {
        // Le dossier de Windows, d'après la variable que Windows pose pour chaque processus.
        let windows = std::env::var_os("SystemRoot").map(PathBuf::from);
        let systeme = windows.as_deref().and_then(lecteur_de);
        let sur_systeme = |chemin: &Path| sur_le_volume_de_windows(windows.as_deref()?, chemin, volume);
        // Le dossier de l'image mémoire, pas son fichier : il n'existe qu'après un écran bleu.
        let image = |valeur: &str, absente: Option<bool>| match texte(HKEY_LOCAL_MACHINE, &format!(r"{CTRL}\CrashControl"), valeur) {
            Ok(fichier) => Path::new(&fichier).parent().and_then(sur_systeme),
            Err(ERROR_FILE_NOT_FOUND) => absente,
            Err(_) => None,
        };
        let strategie = |profils: &[&str]| profils.iter().find_map(|p| dword(&format!(r"{STRATEGIE}\{p}"), "EnableFirewall"));
        Releve {
            bitlocker_demarrage: dword(&format!(r"{CTRL}\BitLockerStatus"), "BootStatus"),
            donnees_sur_lecteur_systeme: sur_systeme(dossier_donnees),
            hibernation: dword(&format!(r"{CTRL}\Power"), "HibernateEnabled"),
            hiberfil_present: systeme.as_ref().and_then(|s| fichier_present(&format!(r"{s}\hiberfil.sys"))),
            echange_chiffre: dword(&format!(r"{CTRL}\FileSystem"), "NtfsEncryptPagingFile"),
            echange_vide_a_l_arret: dword(&format!(r"{CTRL}\Session Manager\Memory Management"), "ClearPageFileAtShutdown"),
            demarrage_securise: dword(&format!(r"{CTRL}\SecureBoot\State"), "UEFISecureBootEnabled"),
            vidage: dword(&format!(r"{CTRL}\CrashControl"), "CrashDumpEnabled"),
            // Un fichier dédié, s'il y en a un, reçoit l'image avant `DumpFile` : les deux comptent.
            vidage_sur_lecteur_systeme: match (image("DumpFile", None), image("DedicatedDumpFile", Some(true))) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            pare_feu: ["DomainProfile", "StandardProfile", "PublicProfile"].map(|p| dword(&format!(r"{PARE_FEU}\{p}"), "EnableFirewall")),
            // Une stratégie de groupe écrit le profil privé sous `PrivateProfile` (l'ancien nom,
            // `StandardProfile`, est aussi lu).
            pare_feu_strategie: [strategie(&["DomainProfile"]), strategie(&["PrivateProfile", "StandardProfile"]), strategie(&["PublicProfile"])],
            eleve: jeton_eleve(),
        }
    }

    pub(super) fn strategie_posee(cle: &str, valeur: &str) -> bool {
        [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER].into_iter().any(|racine| match texte(racine, cle, valeur) {
            Ok(t) => !t.is_empty(),
            Err(code) => code == ERROR_MORE_DATA, // trop long pour `texte`, donc posé
        })
    }

    fn large(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Volume réel d'un chemin (l'identifiant de `\\?\Volume{…}\`), jonctions, dossiers montés et `subst` suivis.
    /// Un dossier absent compte pour le premier dossier qui existe au-dessus de lui ; sur un lecteur absent, rien
    /// ne mène ailleurs, la lettre suffit. Le dossier est ouvert sans droit de lire ni d'écrire ; un chemin
    /// sans lettre (réseau, relatif) ne l'est pas.
    fn volume(chemin: &Path) -> Option<String> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_OPENED, VOLUME_NAME_GUID};
        let lettre = lecteur_de(chemin)?;
        // Sans suivre les liens : une jonction vers un disque absent existe, elle ; l'ouvrir échoue, et rien n'est dit.
        let absent = |d: &Path| matches!(d.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        let Some(dossier) = chemin.ancestors().find(|d| !absent(d)) else { return Some(lettre) };
        let ouvert = std::fs::OpenOptions::new().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(dossier).ok()?;
        let mut nom = vec![0u16; 1 << 15]; // le plus long chemin de Windows
        // SAFETY : la poignée vit pendant l'appel ; la taille de la sortie est passée, en caractères.
        let n = unsafe { GetFinalPathNameByHandleW(ouvert.as_raw_handle(), nom.as_mut_ptr(), nom.len() as u32, VOLUME_NAME_GUID | FILE_NAME_OPENED) };
        let nom = String::from_utf16_lossy(nom.get(..n as usize)?);
        Some(nom.strip_prefix(r"\\?\Volume{")?.split_once('}')?.0.to_string())
    }

    /// Texte sous `racine`, en lecture seule ; Windows remplace les variables d'un REG_EXPAND_SZ. `Err` : le code de
    /// Windows (`ERROR_FILE_NOT_FOUND` : clé ou valeur absente).
    fn texte(racine: HKEY, cle: &str, valeur: &str) -> Result<String, u32> {
        use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY};
        let (cle, valeur) = (large(cle), large(valeur));
        let mut donnee = [0u16; 1024];
        let mut taille = std::mem::size_of_val(&donnee) as u32;
        // SAFETY : comme `dword` ; la sortie est un tableau dont la taille est passée, en octets.
        let r = unsafe {
            RegGetValueW(
                racine,
                cle.as_ptr(),
                valeur.as_ptr(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                std::ptr::null_mut(),
                donnee.as_mut_ptr().cast(),
                &mut taille,
            )
        };
        match r {
            0 => Ok(String::from_utf16_lossy(donnee.split(|c| *c == 0).next().unwrap_or_default())),
            code => Err(code),
        }
    }

    /// Valeur REG_DWORD sous HKLM, en lecture seule. `None` : clé ou valeur absente, autre type,
    /// accès refusé.
    fn dword(cle: &str, valeur: &str) -> Option<u32> {
        use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD, RRF_SUBKEY_WOW6464KEY};
        let (cle, valeur) = (large(cle), large(valeur));
        let mut donnee: u32 = 0;
        let mut taille = std::mem::size_of::<u32>() as u32;
        // SAFETY : chaînes terminées par un zéro et vivantes pendant l'appel ; la sortie est un u32
        // dont la taille est passée. RegGetValueW n'ouvre la clé qu'en lecture (KEY_QUERY_VALUE),
        // et RRF_RT_REG_DWORD lui fait refuser toute valeur d'un autre type.
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                cle.as_ptr(),
                valeur.as_ptr(),
                RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                std::ptr::null_mut(),
                std::ptr::from_mut(&mut donnee).cast(),
                &mut taille,
            )
        };
        (r == 0 && taille == 4).then_some(donnee)
    }

    /// Le fichier existe-t-il ? On le cherche dans la liste de son dossier (`FindFirstFileW`) :
    /// hiberfil.sys, tenu par Windows, refuse même la lecture de ses attributs
    /// (`GetFileAttributesW` y rend un conflit de partage, vu sur ce PC). Introuvable :
    /// `Some(false)` ; toute autre erreur : on ne sait pas.
    fn fichier_present(chemin: &str) -> Option<bool> {
        use windows_sys::Win32::Foundation::{ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};
        let large: Vec<u16> = std::ffi::OsStr::new(chemin).encode_wide().chain(Some(0)).collect();
        // SAFETY : chaîne terminée par un zéro, vivante pendant l'appel ; la sortie est une
        // WIN32_FIND_DATAW (que des entiers et des tableaux : zéro est une valeur valide). La
        // poignée de recherche rendue est fermée une seule fois.
        unsafe {
            let mut trouve: WIN32_FIND_DATAW = std::mem::zeroed();
            let h = FindFirstFileW(large.as_ptr(), &mut trouve);
            if h != INVALID_HANDLE_VALUE {
                let _ = FindClose(h);
                return Some(true);
            }
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(e) if e == ERROR_FILE_NOT_FOUND as i32 || e == ERROR_PATH_NOT_FOUND as i32 => Some(false),
            _ => None,
        }
    }

    /// Le jeton de ce processus est-il élevé ? Pseudo-poignée du jeton du processus courant
    /// (`GetCurrentProcessToken()`, une macro des en-têtes qui vaut -4, Windows 8 et suivants) :
    /// rien à ouvrir ni à fermer.
    fn jeton_eleve() -> Option<bool> {
        use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION};
        let jeton = -4isize as windows_sys::Win32::Foundation::HANDLE;
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut rendu = 0u32;
        // SAFETY : la sortie est une TOKEN_ELEVATION dont la taille est passée ; la pseudo-poignée
        // n'a pas à être fermée.
        let ok = unsafe {
            GetTokenInformation(jeton, TokenElevation, std::ptr::from_mut(&mut e).cast(), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut rendu)
        };
        (ok != 0).then_some(e.TokenIsElevated != 0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Recoupé avec une autre lecture de Windows. Un dossier qui n'existe pas encore compte pour le volume où il
        /// serait créé ; un chemin sans lettre n'est pas ouvert.
        #[test]
        fn p10_volume_d_un_chemin() {
            use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
            let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let mut nom = [0u16; 64];
            let racine = large(&format!(r"{}\", lecteur_de(&windows).unwrap()));
            // SAFETY : chaîne terminée par un zéro, vivante pendant l'appel ; la taille de la sortie est passée.
            assert_ne!(unsafe { GetVolumeNameForVolumeMountPointW(racine.as_ptr(), nom.as_mut_ptr(), nom.len() as u32) }, 0);
            let nom = String::from_utf16_lossy(&nom);
            let lu = volume(&windows).expect("le volume de Windows se lit");
            assert!(!lu.is_empty() && nom.contains(&lu), "« {lu} » dans {nom}");
            assert_eq!(volume(&windows.join(r"pas-la\ni-la")), Some(lu));
            for sans_lettre in [r"\\serveur\partage\x", r"\Windows", "Windows", ""] {
                assert_eq!(volume(Path::new(sans_lettre)), None, "{sans_lettre}");
            }
        }

        /// « Introuvable » (le fichier, ou son dossier) est une réponse ; toute autre erreur n'en est
        /// pas une : la prendre pour « absent » donnerait une veille prolongée « coupée », donc un OK.
        #[test]
        fn p10_fichier_present_ne_devine_pas() {
            let d = std::env::temp_dir().join("gl-p10-fichier-present");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("veille.sys"), b"x").unwrap();
            let present = |nom: &str| fichier_present(d.join(nom).to_str().unwrap());
            assert_eq!(present("veille.sys"), Some(true));
            assert_eq!(present("pas-la.sys"), Some(false));
            assert_eq!(present(r"dossier-absent\veille.sys"), Some(false), "le dossier non plus n'existe pas");
            assert_eq!(present("veille|.sys"), None, "nom refusé par Windows : ni présent, ni absent");
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: [&str; 9] = ["disque", "hibernation", "echange", "demarrage", "puce", "coffre", "vidage", "pare-feu", "droits"];

    /// Protections du coffre telles que `Securite::protection` les rend, plus une forme inattendue.
    const PROTECTIONS: [Option<&str>; 4] = [None, Some("tpm"), Some("sans-tpm:la puce a refusé"), Some("autre chose")];

    fn etat(r: &Releve, id: &str) -> Etat {
        etat_avec(r, "ouvert", Some(true), id)
    }

    fn etat_avec(r: &Releve, coffre: &str, puce: Option<bool>, id: &str) -> Etat {
        let protection = (coffre == "ouvert" && puce == Some(true)).then_some("tpm");
        evaluer(r, coffre, protection, puce).into_iter().find(|c| c.id == id).unwrap_or_else(|| panic!("constat {id} absent")).etat
    }

    /// Le constat « coffre » seul.
    fn coffre_avec(coffre: &str, protection: Option<&str>, puce: Option<bool>) -> Constat {
        evaluer(&Releve::default(), coffre, protection, puce).remove(5)
    }

    /// Disque système chiffré (`Some(true)`), en clair (`Some(false)`) ou inconnu, données dessus.
    fn disque(chiffre: Option<bool>) -> Releve {
        Releve { bitlocker_demarrage: chiffre.map(u32::from), donnees_sur_lecteur_systeme: Some(true), ..Releve::default() }
    }

    #[test]
    fn p10_ids_stables_et_dans_l_ordre() {
        for coffre in ["absent", "verrouille", "ouvert", "illisible:x", "plus-recent"] {
            for puce in [None, Some(true), Some(false)] {
                for protection in PROTECTIONS {
                    let ids: Vec<_> = evaluer(&Releve::default(), coffre, protection, puce).iter().map(|c| c.id).collect();
                    assert_eq!(ids, IDS);
                }
            }
        }
    }

    #[test]
    fn p10_un_releve_vide_ne_donne_aucun_ok() {
        for coffre in ["absent", "verrouille", "ouvert"] {
            for puce in [None, Some(true), Some(false)] {
                for protection in PROTECTIONS {
                    for c in evaluer(&Releve::default(), coffre, protection, puce) {
                        if c.id != "puce" && c.id != "coffre" {
                            assert_eq!(c.etat, Etat::Inconnu, "{} sans lecture", c.id);
                        }
                    }
                }
            }
        }
        // Puce et coffre non plus, quand l'application ne les connaît pas.
        assert_eq!(etat_avec(&Releve::default(), "absent", None, "puce"), Etat::Inconnu);
        assert_eq!(etat_avec(&Releve::default(), "", None, "coffre"), Etat::Inconnu);
    }

    #[test]
    fn p10_disque() {
        assert_eq!(etat(&disque(Some(true)), "disque"), Etat::Ok);
        assert_eq!(etat(&disque(Some(false)), "disque"), Etat::Alerte);
        assert_eq!(etat(&disque(None), "disque"), Etat::Inconnu);
        let bizarre = Releve { bitlocker_demarrage: Some(7), donnees_sur_lecteur_systeme: Some(true), ..Releve::default() };
        assert_eq!(etat(&bizarre, "disque"), Etat::Inconnu, "valeur inattendue : pas de supposition");
        // Données sur un autre lecteur : le volume système chiffré ne prouve rien pour elles.
        let ailleurs = Releve { donnees_sur_lecteur_systeme: Some(false), ..disque(Some(true)) };
        let c = evaluer(&ailleurs, "ouvert", None, None).remove(0);
        assert_eq!(c.etat, Etat::Inconnu);
        assert!(c.detail.contains("autre lecteur"), "{}", c.detail);
        let inconnu = Releve { donnees_sur_lecteur_systeme: None, ..disque(Some(true)) };
        assert_eq!(etat(&inconnu, "disque"), Etat::Inconnu);
        // Système en clair : alerte où que soient les données (échange et veille y vivent).
        let ailleurs = Releve { donnees_sur_lecteur_systeme: Some(false), ..disque(Some(false)) };
        let c = evaluer(&ailleurs, "ouvert", None, None).remove(0);
        assert_eq!(c.etat, Etat::Alerte);
        assert!(c.detail.contains("autre lecteur"), "{}", c.detail);
    }

    #[test]
    fn p10_hibernation_croisee_avec_le_disque() {
        for (valeur, fichier, chiffre, attendu) in [
            (Some(0), None, None, Etat::Ok),
            (Some(0), Some(true), Some(false), Etat::Ok),
            (Some(1), None, Some(false), Etat::Alerte),
            (Some(1), None, Some(true), Etat::Info),
            (Some(1), None, None, Etat::Inconnu),
            // Valeur absente : le fichier hiberfil.sys décide.
            (None, Some(true), Some(false), Etat::Alerte),
            (None, Some(true), Some(true), Etat::Info),
            (None, Some(false), Some(false), Etat::Ok),
            (None, None, Some(false), Etat::Inconnu),
            (None, None, Some(true), Etat::Inconnu),
        ] {
            let r = Releve { hibernation: valeur, hiberfil_present: fichier, ..disque(chiffre) };
            assert_eq!(etat(&r, "hibernation"), attendu, "{valeur:?} {fichier:?} {chiffre:?}");
        }
    }

    #[test]
    fn p10_echange_croise_avec_le_disque() {
        for (chiffre_echange, vide, chiffre, attendu) in [
            (Some(1), None, None, Etat::Ok),
            (Some(1), None, Some(false), Etat::Ok),
            (Some(0), None, Some(true), Etat::Info),
            (None, None, Some(true), Etat::Info),
            (Some(0), None, Some(false), Etat::Alerte),
            (Some(0), Some(1), Some(false), Etat::Alerte),
            (None, None, Some(false), Etat::Inconnu),
            (Some(0), None, None, Etat::Inconnu),
        ] {
            let r = Releve { echange_chiffre: chiffre_echange, echange_vide_a_l_arret: vide, ..disque(chiffre) };
            assert_eq!(etat(&r, "echange"), attendu, "{chiffre_echange:?} {vide:?} {chiffre:?}");
        }
        let r = Releve { echange_chiffre: Some(0), echange_vide_a_l_arret: Some(1), ..disque(Some(false)) };
        let c = evaluer(&r, "ouvert", None, None).remove(2);
        assert!(c.detail.contains("arrêt"), "le vidage à l'arrêt est dit : {}", c.detail);
    }

    #[test]
    fn p10_demarrage_securise() {
        for (v, attendu) in [(Some(1), Etat::Ok), (Some(0), Etat::Alerte), (None, Etat::Inconnu), (Some(2), Etat::Inconnu)] {
            assert_eq!(etat(&Releve { demarrage_securise: v, ..Releve::default() }, "demarrage"), attendu, "{v:?}");
        }
    }

    #[test]
    fn p10_puce() {
        let r = Releve::default();
        assert_eq!(etat_avec(&r, "ouvert", Some(true), "puce"), Etat::Ok);
        assert_eq!(etat_avec(&r, "ouvert", Some(false), "puce"), Etat::Alerte);
        assert_eq!(etat_avec(&r, "ouvert", None, "puce"), Etat::Inconnu);
    }

    #[test]
    fn p10_coffre() {
        let r = Releve::default();
        assert_eq!(etat_avec(&r, "absent", None, "coffre"), Etat::Alerte);
        assert_eq!(etat_avec(&r, "verrouille", None, "coffre"), Etat::Ok);
        assert_eq!(etat_avec(&r, "ouvert", None, "coffre"), Etat::Ok);
        assert_eq!(etat_avec(&r, "illisible:entête", None, "coffre"), Etat::Alerte);
        assert_eq!(etat_avec(&r, "plus-recent", None, "coffre"), Etat::Alerte);
        assert_eq!(etat_avec(&r, "autre", None, "coffre"), Etat::Inconnu);
        let absent = evaluer(&r, "absent", None, None).remove(5);
        assert!(absent.conseil.contains("DPAPI"), "{}", absent.conseil);
        // Ouvert et scellé par la puce.
        let c = coffre_avec("ouvert", Some("tpm"), Some(true));
        assert_eq!(c.etat, Etat::Ok);
        assert!(c.detail.contains("ouvert") && c.detail.contains("scellé par la puce"), "{}", c.detail);
        // Ouvert sans la puce, sur un PC dont la puce n'est pas utilisable ou pas connue : le
        // constat « puce » porte l'alerte ou l'inconnu ; ici, Ok, mais sans rien cacher.
        for puce in [Some(false), None] {
            let c = coffre_avec("ouvert", Some("sans-tpm:la puce a refusé"), puce);
            assert_eq!(c.etat, Etat::Ok, "{puce:?}");
            assert!(c.detail.contains("pas scellé par une puce"), "{puce:?} : {}", c.detail);
        }
        // Ouvert, protection inconnue ou d'une forme inattendue : rien d'affirmé sur la puce.
        for protection in [None, Some("autre chose"), Some("tpm-ou-pas")] {
            for puce in [Some(true), Some(false), None] {
                let c = coffre_avec("ouvert", protection, puce);
                assert_eq!(c.etat, Etat::Ok, "{protection:?} {puce:?}");
                let tout = format!("{} {} {}", c.titre, c.detail, c.conseil);
                assert!(!tout.contains("puce") && !tout.contains("scellé"), "{protection:?} {puce:?} : {tout}");
            }
        }
        // Tant que le coffre est créé et qu'il n'y a pas d'alerte, la copie de secours papier est rappelée.
        for (protection, puce) in [(None, None), (Some("tpm"), Some(true)), (Some("sans-tpm:x"), Some(false)), (Some("sans-tpm:x"), None)] {
            let c = coffre_avec("ouvert", protection, puce);
            assert!(c.conseil.contains("parts"), "la copie de secours papier est rappelée : {}", c.conseil);
        }
    }

    #[test]
    fn p10_coffre_ouvert_sans_la_puce_utilisable_est_une_alerte() {
        let c = coffre_avec("ouvert", Some("sans-tpm:la puce a refusé (0x921)"), Some(true));
        assert_eq!(c.etat, Etat::Alerte);
        assert_eq!(c.titre, "Coffre ouvert sans la puce");
        assert!(c.detail.contains("la puce a refusé (0x921)"), "la raison telle quelle : {}", c.detail);
        assert!(!c.detail.contains("sans-tpm"), "le préfixe interne n'est pas montré : {}", c.detail);
        for attendu in ["deux facteurs", "phrase de passe", "session Windows", "puce utilisable", "verrouille", "rouvre", "raison"] {
            assert!(c.conseil.contains(attendu), "« {attendu} » dans le conseil : {}", c.conseil);
        }
        // Raison vide : le détail ne se termine pas sur rien.
        let c = coffre_avec("ouvert", Some("sans-tpm:"), Some(true));
        assert_eq!(c.etat, Etat::Alerte);
        assert!(!c.detail.trim_end().ends_with(':'), "{}", c.detail);
    }

    /// Coffre verrouillé (ou absent) : on ne sait pas s'il est scellé, aucune phrase n'en parle,
    /// quoi qu'on passe comme protection ou comme puce.
    #[test]
    fn p10_coffre_verrouille_ne_dit_rien_de_la_puce() {
        for coffre in ["verrouille", "absent"] {
            let reference = coffre_avec(coffre, None, None);
            for protection in PROTECTIONS {
                for puce in [Some(true), Some(false), None] {
                    let c = coffre_avec(coffre, protection, puce);
                    assert_eq!(c, reference, "{coffre} {protection:?} {puce:?}");
                    let tout = format!("{} {} {}", c.titre, c.detail, c.conseil);
                    assert!(!tout.contains("puce") && !tout.contains("TPM") && !tout.contains("scellé"), "{coffre} : {tout}");
                }
            }
        }
        assert_eq!(coffre_avec("verrouille", Some("sans-tpm:x"), Some(true)).etat, Etat::Ok);
    }

    #[test]
    fn p10_vidage_croise_avec_le_disque() {
        for (v, chiffre, attendu) in [
            (Some(1), Some(false), Etat::Alerte),
            (Some(1), Some(true), Etat::Info),
            (Some(1), None, Etat::Inconnu),
            (Some(7), Some(false), Etat::Ok),
            (Some(2), None, Etat::Ok),
            (Some(0), Some(false), Etat::Ok),
            (None, Some(true), Etat::Inconnu),
        ] {
            assert_eq!(etat(&Releve { vidage: v, ..disque(chiffre) }, "vidage"), attendu, "{v:?} {chiffre:?}");
        }
    }

    /// L'image mémoire n'est dite chiffrée que si elle va sur le lecteur système : « Le disque est chiffré, ce fichier
    /// aussi » était dit sans avoir lu où elle va.
    #[test]
    fn p10_vidage_dit_ou_va_l_image() {
        let vidage = |chiffre, ou| {
            let c = evaluer(&Releve { vidage: Some(1), vidage_sur_lecteur_systeme: ou, ..disque(chiffre) }, "ouvert", None, None).remove(6);
            (c.etat, format!("{} {} {}", c.titre, c.detail, c.conseil))
        };
        let affirme = "Le disque est chiffré, ce fichier aussi";
        let (etat, tout) = vidage(Some(true), Some(true));
        assert!(etat == Etat::Info && tout.contains(affirme), "{etat:?} {tout}");
        // Emplacement pas lu : au conditionnel, comme pour le fichier d'échange.
        let (etat, tout) = vidage(Some(true), None);
        assert!(etat == Etat::Info && !tout.contains(affirme) && tout.contains("s'il y est"), "{etat:?} {tout}");
        // Autre lecteur : on ne sait pas s'il est chiffré, quoi qu'il en soit du disque système.
        for chiffre in [Some(true), None] {
            let (etat, tout) = vidage(chiffre, Some(false));
            assert_eq!(etat, Etat::Inconnu, "{tout}");
            assert!(tout.contains("autre lecteur") && !tout.contains(affirme) && !tout.contains("disque chiffré"), "{tout}");
        }
        // Disque système en clair : une alerte où que l'image aille, sans dire qu'elle est dessus.
        for ou in [Some(true), Some(false), None] {
            let (etat, tout) = vidage(Some(false), ou);
            assert!(etat == Etat::Alerte && !tout.contains("sur disque non chiffré"), "{ou:?} : {etat:?} {tout}");
        }
    }

    #[test]
    fn p10_pare_feu_et_strategie() {
        let local = |p: [Option<u32>; 3]| Releve { pare_feu: p, ..Releve::default() };
        assert_eq!(etat(&local([Some(1); 3]), "pare-feu"), Etat::Ok);
        assert_eq!(etat(&local([Some(1), Some(0), Some(1)]), "pare-feu"), Etat::Alerte);
        assert_eq!(etat(&local([Some(1), None, Some(1)]), "pare-feu"), Etat::Inconnu);
        assert_eq!(etat(&local([Some(0), None, None]), "pare-feu"), Etat::Alerte, "un profil coupé suffit");
        // La stratégie l'emporte sur le réglage local, dans les deux sens.
        let r = Releve { pare_feu: [Some(1); 3], pare_feu_strategie: [None, None, Some(0)], ..Releve::default() };
        assert_eq!(etat(&r, "pare-feu"), Etat::Alerte);
        let c = evaluer(&r, "ouvert", None, None).remove(7);
        assert!(c.detail.contains("public"), "{}", c.detail);
        let r = Releve { pare_feu: [Some(0), None, Some(1)], pare_feu_strategie: [Some(1), Some(1), None], ..Releve::default() };
        assert_eq!(etat(&r, "pare-feu"), Etat::Ok);
    }

    /// Règle de sûreté, valeurs d'un sens non documenté : jamais lues comme « tout va bien ».
    /// (Une valeur d'un autre TYPE que REG_DWORD est refusée par `RRF_RT_REG_DWORD` et arrive ici
    /// comme `None`, déjà couvert par le relevé vide.)
    #[test]
    fn p10_une_valeur_inattendue_ne_donne_jamais_ok() {
        for v in [2, 5, 0xFFFF_FFFF] {
            // Fichier d'échange : une valeur inconnue n'est pas « chiffré ».
            let r = Releve { echange_chiffre: Some(v), ..disque(Some(false)) };
            assert_eq!(etat(&r, "echange"), Etat::Inconnu, "echange {v}");
            // Veille prolongée : la valeur inconnue est ignorée, le fichier décide.
            let r = Releve { hibernation: Some(v), hiberfil_present: None, ..disque(Some(false)) };
            assert_eq!(etat(&r, "hibernation"), Etat::Inconnu, "hibernation {v}");
            let r = Releve { hibernation: Some(v), hiberfil_present: Some(true), ..disque(Some(false)) };
            assert_eq!(etat(&r, "hibernation"), Etat::Alerte, "hibernation {v}, fichier présent");
            // Pare-feu : ni le réglage local, ni une stratégie d'une valeur inconnue.
            let r = Releve { pare_feu: [Some(1), Some(v), Some(1)], ..Releve::default() };
            assert_eq!(etat(&r, "pare-feu"), Etat::Inconnu, "pare-feu local {v}");
            let r = Releve { pare_feu: [Some(1); 3], pare_feu_strategie: [None, Some(v), None], ..Releve::default() };
            assert_eq!(etat(&r, "pare-feu"), Etat::Inconnu, "pare-feu stratégie {v}");
            // Disque et démarrage sécurisé.
            assert_eq!(etat(&Releve { bitlocker_demarrage: Some(v), ..disque(None) }, "disque"), Etat::Inconnu);
            assert_eq!(etat(&Releve { demarrage_securise: Some(v), ..Releve::default() }, "demarrage"), Etat::Inconnu);
        }
        // Image mémoire : seules les valeurs documentées sans la mémoire des programmes sont Ok.
        for v in [4, 5, 6, 8, 0xFFFF_FFFF] {
            assert_eq!(etat(&Releve { vidage: Some(v), ..disque(Some(false)) }, "vidage"), Etat::Inconnu, "vidage {v}");
        }
        // Vidage à l'arrêt d'une valeur inconnue : pas annoncé.
        let r = Releve { echange_chiffre: Some(0), echange_vide_a_l_arret: Some(2), ..disque(Some(false)) };
        assert!(!evaluer(&r, "ouvert", None, None).remove(2).detail.contains("arrêt"));
    }

    /// Le dossier de données hors du volume système : aucun texte ne dit qu'il est sur le disque
    /// chiffré, ni que « le disque » (tous les lecteurs) est chiffré.
    #[test]
    fn p10_aucune_phrase_ne_dit_plus_que_la_lecture() {
        let ailleurs = Releve { donnees_sur_lecteur_systeme: Some(false), ..disque(Some(true)) };
        for c in evaluer(&ailleurs, "ouvert", Some("tpm"), Some(true)) {
            let tout = format!("{} {}", c.detail, c.conseil);
            assert!(!tout.contains("où se trouve ton dossier"), "{}: {tout}", c.id);
            assert!(!tout.contains("ton disque est chiffré"), "{}: {tout}", c.id);
        }
        // Le coffre ne se dit scellé par la puce que si le coffre ouvert le dit, et ne dit que ce
        // PC a une puce utilisable que si la puce a répondu qu'elle l'est.
        for coffre in ["absent", "verrouille", "ouvert", "illisible:x", "plus-recent", ""] {
            for protection in PROTECTIONS {
                for puce in [Some(true), Some(false), None] {
                    let c = coffre_avec(coffre, protection, puce);
                    let tout = format!("{} {} {}", c.titre, c.detail, c.conseil);
                    let ouvert = coffre == "ouvert";
                    let sans = protection.is_some_and(|p| p.starts_with("sans-tpm:"));
                    assert_eq!(tout.contains("scellé par la puce"), ouvert && protection == Some("tpm"), "{coffre} {protection:?} {puce:?} : {tout}");
                    assert_eq!(tout.contains("puce utilisable"), ouvert && sans && puce == Some(true), "{coffre} {protection:?} {puce:?} : {tout}");
                    assert_eq!(tout.contains("pas scellé"), ouvert && sans, "{coffre} {protection:?} {puce:?} : {tout}");
                }
            }
        }
        // Le fichier d'échange peut être sur un autre lecteur : le texte le dit au conditionnel.
        let c = evaluer(&disque(Some(true)), "ouvert", None, None).remove(2);
        assert_eq!(c.etat, Etat::Info);
        assert!(c.conseil.contains("autre lecteur"), "{}", c.conseil);
        // Le pare-feu « activé » : seul le réglage est lu, pas le service.
        let c = evaluer(&Releve { pare_feu: [Some(1); 3], ..Releve::default() }, "ouvert", None, None).remove(7);
        assert!(c.conseil.contains("Seul le réglage est lu"), "{}", c.conseil);
    }

    #[test]
    fn p10_droits() {
        for (v, attendu) in [(Some(true), Etat::Alerte), (Some(false), Etat::Ok), (None, Etat::Inconnu)] {
            assert_eq!(etat(&Releve { eleve: v, ..Releve::default() }, "droits"), attendu);
        }
        // Sur une session où TOUT est élevé (compte Administrateur intégré), relancer ne change rien :
        // le conseil doit le dire, sinon il tourne en rond.
        let c = evaluer(&Releve { eleve: Some(true), ..Releve::default() }, "ouvert", None, None).remove(8);
        assert!(c.conseil.contains("compte « Administrateur » intégré") && c.conseil.contains("compte ordinaire"), "{}", c.conseil);
    }

    #[test]
    fn p10_textes_remplis_et_sans_emoji() {
        let pleins = Releve {
            bitlocker_demarrage: Some(0),
            donnees_sur_lecteur_systeme: Some(true),
            hibernation: Some(1),
            hiberfil_present: Some(true),
            echange_chiffre: Some(0),
            echange_vide_a_l_arret: Some(0),
            demarrage_securise: Some(0),
            vidage: Some(1),
            vidage_sur_lecteur_systeme: Some(true),
            pare_feu: [Some(0); 3],
            pare_feu_strategie: [None; 3],
            eleve: Some(true),
        };
        for r in [Releve::default(), pleins, disque(Some(true))] {
            for coffre in ["absent", "verrouille", "ouvert", "illisible:x", "plus-recent", ""] {
                for protection in PROTECTIONS {
                    for puce in [Some(true), Some(false), None] {
                        for c in evaluer(&r, coffre, protection, puce) {
                            assert!(!c.titre.is_empty() && !c.detail.is_empty() && !c.conseil.is_empty(), "{c:?}");
                            let tout = format!("{}{}{}", c.titre, c.detail, c.conseil);
                            assert!(tout.chars().all(|ch| !matches!(ch as u32, 0x2600..=0x27BF | 0x1F000..)), "pas d'emoji : {tout}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn p10_serialisation_etat_en_minuscules() {
        let c = constat("disque", Etat::Alerte, "Titre", "vu", "conseil");
        let v: serde_json::Value = serde_json::to_value(&c).unwrap();
        assert_eq!(v, serde_json::json!({ "id": "disque", "etat": "alerte", "titre": "Titre", "detail": "vu", "conseil": "conseil" }));
        for (e, s) in [(Etat::Ok, "ok"), (Etat::Info, "info"), (Etat::Inconnu, "inconnu")] {
            assert_eq!(serde_json::to_value(e).unwrap(), s);
        }
    }

    /// Ce que tout Windows garantit d'un vrai relevé : le jeton du processus se lit, et le lecteur
    /// du dossier de données se compare à `SystemRoot`. Le reste (BootStatus, hiberfil.sys, …)
    /// dépend de la machine : affiché par `p10_relever_sur_ce_pc`, jamais exigé.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn garanti_par_le_systeme(r: &Releve) -> Result<(), String> {
        let exiges = [
            (r.eleve.is_some(), "le jeton du processus se lit toujours"),
            (r.donnees_sur_lecteur_systeme.is_some(), "l'emplacement des données se compare au lecteur système"),
        ];
        match exiges.iter().find(|(ok, _)| !ok) {
            Some((_, quoi)) => Err(format!("{quoi} : {r:?}")),
            None => Ok(()),
        }
    }

    /// Un autre PC, où BootStatus n'existe pas et où hiberfil.sys ne se liste pas : le test sur la
    /// vraie machine ne doit pas y devenir rouge sans défaut du code.
    #[test]
    fn p10_relever_n_exige_que_ce_que_windows_garantit() {
        let autre_pc = Releve { eleve: Some(false), donnees_sur_lecteur_systeme: Some(true), ..Releve::default() };
        assert_eq!(garanti_par_le_systeme(&autre_pc), Ok(()));
        assert!(garanti_par_le_systeme(&Releve { eleve: None, ..autre_pc.clone() }).is_err());
        assert!(garanti_par_le_systeme(&Releve { donnees_sur_lecteur_systeme: None, ..autre_pc }).is_err());
    }

    /// Lecture seule sur la vraie machine : ne panique pas, et donne neuf constats.
    #[test]
    fn p10_relever_sur_ce_pc() {
        let r = relever(&std::env::temp_dir());
        // Visible avec `--nocapture`. La comparaison avec les commandes de lecture de Windows
        // (`reg query`, `powercfg /a`, `fsutil behavior query`) se fait à la main : checklist.
        eprintln!("relevé de ce PC : {r:?}");
        #[cfg(windows)]
        if let Err(e) = garanti_par_le_systeme(&r) {
            panic!("{e}");
        }
        #[cfg(not(windows))]
        assert_eq!(r, Releve::default());
        assert_eq!(evaluer(&r, "absent", None, None).len(), IDS.len());
    }

    // ---- Ajouts de la campagne de mutation de la couche 0 (2026-12-19) : chacun de ces tests tue au moins un
    // mutant que les précédents laissaient passer. ----

    /// Règle de sûreté, côté phrase : une lecture manquante se dit (« n'a pas pu être… »), elle ne se
    /// raconte ni comme un oui ni comme un non.
    #[test]
    fn p10_une_lecture_manquante_est_dite_comme_telle() {
        for c in evaluer(&Releve::default(), "", None, None) {
            assert_eq!(c.etat, Etat::Inconnu, "{}", c.id);
            assert!(c.detail.contains("pas pu être"), "{} sans lecture : {}", c.id, c.detail);
        }
        // Disque chiffré, lecteur des données pas comparé : ni « dessus », ni « ailleurs ».
        let r = Releve { donnees_sur_lecteur_systeme: None, ..disque(Some(true)) };
        let c = evaluer(&r, "ouvert", None, None).remove(0);
        let tout = format!("{} {}", c.titre, c.detail);
        assert!(c.detail.contains("pas pu être comparé"), "{tout}");
        assert!(!tout.contains("où se trouve ton dossier") && !tout.contains("autre lecteur"), "{tout}");
        // Fichier d'échange sur disque chiffré : « pas lu » et « pas chiffré » ne se confondent pas.
        for (lu, dit, tait) in [
            (Some(0), "ne chiffre pas", "pas pu être lu"),
            (None, "pas pu être lu", "ne chiffre pas"),
            (Some(2), "pas pu être lu", "ne chiffre pas"),
        ] {
            let c = evaluer(&Releve { echange_chiffre: lu, ..disque(Some(true)) }, "ouvert", None, None).remove(2);
            assert!(c.detail.contains(dit) && !c.detail.contains(tait), "{lu:?} : {}", c.detail);
        }
    }

    /// Un interrupteur lu « oui » ou « non » : la phrase dit le sens de la lecture, jamais l'autre.
    #[test]
    fn p10_le_detail_dit_le_sens_de_la_lecture() {
        let vide = Releve::default;
        for (r, id, dit, tait) in [
            (disque(Some(true)), "disque", "BitLocker protège", "ne protège pas"),
            (disque(Some(false)), "disque", "ne protège pas", "BitLocker protège"),
            (Releve { hibernation: Some(1), ..disque(Some(false)) }, "hibernation", "est active", "désactivée"),
            (Releve { hibernation: Some(0), ..disque(Some(false)) }, "hibernation", "désactivée", "est active"),
            (Releve { hiberfil_present: Some(true), ..disque(Some(false)) }, "hibernation", "est présent", "pas de fichier"),
            (Releve { hiberfil_present: Some(false), ..disque(Some(false)) }, "hibernation", "pas de fichier", "est présent"),
            (Releve { demarrage_securise: Some(1), ..vide() }, "demarrage", "est actif", "désactivé"),
            (Releve { demarrage_securise: Some(0), ..vide() }, "demarrage", "désactivé", "est actif"),
            (Releve { eleve: Some(true), ..vide() }, "droits", "avec des droits d'administrateur", "sans droits"),
            (Releve { eleve: Some(false), ..vide() }, "droits", "sans droits d'administrateur", "avec des droits"),
        ] {
            let d = evaluer(&r, "ouvert", None, None).into_iter().find(|c| c.id == id).unwrap().detail;
            assert!(d.contains(dit) && !d.contains(tait), "{id} : « {dit} », pas « {tait} » : {d}");
        }
        // Coffre : « illisible » n'est pas « jamais créé » (le fichier est là), et « verrouillé » n'est
        // pas « ouvert ».
        for (coffre, dit, tait) in [
            ("absent", "Aucun coffre", "existe"),
            ("illisible:entête", "existe", "Aucun coffre"),
            ("plus-recent", "version plus récente", "ne se lit pas"),
            ("verrouille", "verrouillé", "ouvert"),
            ("ouvert", "ouvert", "verrouillé"),
        ] {
            let d = coffre_avec(coffre, None, None).detail;
            assert!(d.contains(dit) && !d.contains(tait), "{coffre} : « {dit} », pas « {tait} » : {d}");
        }
    }

    /// La veille prolongée et, en général, l'échange vivent sur le volume système : en clair, c'est une
    /// alerte où que soient les données, et même si on ne sait pas où elles sont.
    #[test]
    fn p10_disque_en_clair_est_une_alerte_ou_que_soient_les_donnees() {
        for ou in [Some(true), Some(false), None] {
            let r = Releve { donnees_sur_lecteur_systeme: ou, ..disque(Some(false)) };
            assert_eq!(etat(&r, "disque"), Etat::Alerte, "données : {ou:?}");
        }
    }

    /// `BootStatus` à 1 ne dit pas si la protection est « suspendue » (la clé du disque est alors
    /// lisible) : le seul constat qui dit « chiffré » demande de le vérifier. Il ne dit pas non plus ce
    /// qui déverrouille le disque : le conseil le dit, et recommande un code PIN en plus de la puce.
    #[test]
    fn p10_disque_chiffre_fait_verifier_la_protection_suspendue() {
        let c = evaluer(&disque(Some(true)), "ouvert", None, None).remove(0);
        assert_eq!(c.etat, Etat::Ok);
        assert!(c.conseil.contains("suspendue"), "{}", c.conseil);
        for dit in ["type de protecteur", "n'est pas lu", "code PIN au démarrage", "en plus de la puce"] {
            assert!(c.conseil.contains(dit), "« {dit} » absent : {}", c.conseil);
        }
    }

    /// Les quatre valeurs sans la mémoire des programmes sont OK et nommées chacune pour ce qu'elle
    /// est ; une valeur inattendue est montrée, pour qu'on puisse la chercher.
    #[test]
    fn p10_vidage_nomme_l_image_ecrite() {
        let vidage = |v: u32| evaluer(&Releve { vidage: Some(v), ..disque(Some(false)) }, "ouvert", None, None).remove(6);
        for (v, nom) in [(0, "aucune image"), (2, "image mémoire du noyau"), (3, "petite image"), (7, "image mémoire automatique")] {
            let c = vidage(v);
            assert_eq!(c.etat, Etat::Ok, "{v}");
            assert!(c.detail.contains(nom), "{v} : « {nom} » dans : {}", c.detail);
        }
        for v in [4, 0xFFFF_FFFF] {
            assert!(vidage(v).detail.contains(&v.to_string()), "{v} : {}", vidage(v).detail);
        }
    }

    /// Le détail nomme chaque profil coupé, et aucun autre, pour toutes les combinaisons.
    #[test]
    fn p10_pare_feu_nomme_chaque_profil_coupe() {
        for coupes in 1u32..8 {
            let coupe = |i: u32| coupes & (1 << i) != 0;
            let r = Releve { pare_feu: [0, 1, 2].map(|i| Some(u32::from(!coupe(i)))), ..Releve::default() };
            let c = evaluer(&r, "ouvert", None, None).remove(7);
            assert_eq!(c.etat, Etat::Alerte, "{coupes:03b}");
            for (i, nom) in (0..).zip(["domaine", "privé", "public"]) {
                assert_eq!(c.detail.contains(nom), coupe(i), "{coupes:03b}, {nom} : {}", c.detail);
            }
        }
    }

    /// La raison est rognée, et une raison blanche vaut « non donnée » : le détail ne finit pas sur rien.
    #[test]
    fn p10_coffre_sans_puce_la_raison_est_rognee() {
        for blanche in ["", " ", " \t\r\n"] {
            let c = coffre_avec("ouvert", Some(&format!("sans-tpm:{blanche}")), Some(true));
            assert!(c.detail.ends_with("Raison : non donnée"), "{blanche:?} : {:?}", c.detail);
        }
        let c = coffre_avec("ouvert", Some("sans-tpm: la puce a refusé \n"), Some(true));
        assert!(c.detail.ends_with("Raison : la puce a refusé"), "{:?}", c.detail);
    }

    #[cfg(windows)]
    #[test]
    fn p10_lecteur_d_un_chemin() {
        for (chemin, attendu) in [
            (r"C:\Users\x", Some("C:")),
            (r"c:\users\x", Some("C:")),
            (r"\\?\d:\x", Some("D:")),
            ("e:relatif", Some("E:")),
            // Pas de lettre, pas de lecteur : rien n'est supposé.
            (r"\\serveur\partage\x", None),
            (r"\\?\UNC\serveur\partage\x", None),
            (r"\Users\x", None),
            (r"Users\x", None),
            ("", None),
        ] {
            assert_eq!(lecteur_de(Path::new(chemin)).as_deref(), attendu, "{chemin}");
        }
    }

    /// Profil déplacé par une jonction, disque monté dans un dossier, `subst` : la lettre d'un chemin ne dit pas son
    /// volume. Le volume lu décide ; quand il ne se lit pas, une même lettre ne prouve rien.
    #[cfg(windows)]
    #[test]
    fn p10_le_volume_decide_pas_la_lettre() {
        let windows = Path::new(r"C:\Windows");
        let vu = |donnees: &str, volume: Option<&str>| {
            sur_le_volume_de_windows(windows, Path::new(donnees), |p| if p == windows { Some("V1".into()) } else { volume.map(str::to_string) })
        };
        let profil = r"C:\Users\moi\AppData\Local\ghost-link";
        for (donnees, volume, attendu) in [
            (profil, Some("V1"), Some(true)),
            (profil, Some("V2"), Some(false)), // C:\Users mène à D:\Users
            (r"X:\ghost-link", Some("V1"), Some(true)), // subst X: C:\…
            (r"D:\ghost-link", Some("V2"), Some(false)),
            (r"D:\ghost-link", None, Some(false)),
            (profil, None, None),
            (r"\\serveur\partage\ghost-link", Some("V1"), None),
        ] {
            assert_eq!(vu(donnees, volume), attendu, "{donnees} {volume:?}");
        }
        // Jusqu'au constat : des données sur l'autre disque ne donnent pas « OK ».
        let r = Releve { donnees_sur_lecteur_systeme: vu(profil, Some("V2")), ..disque(Some(true)) };
        let c = evaluer(&r, "ouvert", None, None).remove(0);
        assert_eq!((c.etat, c.titre), (Etat::Inconnu, "Dossier de données sur un autre lecteur"));
    }

    /// Sur ce PC, volumes compris. Un chemin sans lettre n'est pas ouvert ; un lecteur absent n'est pas celui de Windows.
    #[cfg(windows)]
    #[test]
    fn p10_relever_compare_le_lecteur_des_donnees_a_celui_de_windows() {
        let windows = std::env::var("SystemRoot").unwrap();
        let sur = |chemin: &str| relever(Path::new(chemin)).donnees_sur_lecteur_systeme;
        assert_eq!(sur(&windows), Some(true));
        assert_eq!(sur(&windows.to_lowercase()), Some(true), "la casse de la lettre ne compte pas");
        let autre = if windows.to_uppercase().starts_with("D:") { r"E:\ghost-link" } else { r"D:\ghost-link" };
        assert_eq!(sur(autre), Some(false));
        for sans_lettre in [r"\\serveur\partage\ghost-link", "ghost-link"] {
            assert_eq!(sur(sans_lettre), None, "{sans_lettre}");
        }
    }

    /// Recoupé avec la liste du dossier, lue par la bibliothèque standard.
    #[cfg(windows)]
    #[test]
    fn p10_relever_voit_hiberfil_comme_la_liste_du_lecteur() {
        let racine = format!(r"{}\", &std::env::var("SystemRoot").unwrap()[..2]);
        let Ok(liste) = std::fs::read_dir(&racine) else { return };
        let present = liste.flatten().any(|e| e.file_name().eq_ignore_ascii_case("hiberfil.sys"));
        assert_eq!(relever(Path::new(&racine)).hiberfil_present, Some(present));
    }

    /// Recoupé avec une autre lecture du même jeton : Windows donne l'intégrité « haute » (0x3000) à un
    /// jeton élevé et « moyenne » (0x2000) à un jeton ordinaire. Un autre niveau ne conclut rien.
    #[cfg(windows)]
    #[test]
    fn p10_relever_dit_les_droits_comme_le_niveau_d_integrite() {
        use windows_sys::Win32::Security::{GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel, TOKEN_MANDATORY_LABEL};
        let mut sortie = [0u64; 16];
        let mut rendu = 0u32;
        // SAFETY : la sortie, alignée sur 8 octets, a la place de l'étiquette (16 octets) et de son SID
        // (12 octets) ; sa taille est passée. Le SID lu ensuite pointe dans cette sortie, toujours vivante.
        let niveau = unsafe {
            let taille = std::mem::size_of_val(&sortie) as u32;
            assert_ne!(GetTokenInformation(-4isize as _, TokenIntegrityLevel, sortie.as_mut_ptr().cast(), taille, &mut rendu), 0);
            let sid = (*sortie.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            *GetSidSubAuthority(sid, u32::from(*GetSidSubAuthorityCount(sid)) - 1)
        };
        let eleve = match niveau {
            0x3000 => true,
            0x2000 => false,
            _ => return,
        };
        assert_eq!(relever(&std::env::temp_dir()).eleve, Some(eleve), "niveau d'intégrité {niveau:#x}");
    }

    /// `relever` face à un registre FACTICE : chaque réglage est lu à sa place et avec son type. Une
    /// stratégie de groupe, un réglage absent ou d'un autre type ne se rencontrent pas sur n'importe
    /// quel PC, et un nom de clé faux ne donnerait qu'un « Inconnu » muet.
    ///
    /// Rien n'est écrit dans le registre du PC : le registre factice est une ruche privée au processus
    /// (`RegLoadAppKeyW` : un fichier du dossier temporaire). Toutes les écritures passent par SA
    /// poignée ; `RegOverridePredefKey` la met ensuite à la place de HKLM, pour ce processus seulement.
    /// Les autres tests lisent le vrai registre au même moment : ceux-ci tournent donc chacun dans un
    /// processus à part, relancé par le test lui-même.
    #[cfg(windows)]
    mod registre_factice {
        use super::*;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegLoadAppKeyW, RegOverridePredefKey, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, REG_BINARY,
            REG_DWORD, REG_EXPAND_SZ, REG_PROCESS_APPKEY, REG_QWORD, REG_SZ,
        };

        /// Le dossier des ruches. Posée, cette variable dit aussi au test qu'il est le processus à part.
        const DOSSIER: &str = "GHOSTLINK_TEST_RUCHES";

        /// Clé, valeur, type, octets.
        type Valeur = (String, &'static str, u32, Vec<u8>);

        /// Relance CE test, seul, dans un processus à part. Rend `true` dans ce processus-là, `false`
        /// dans le premier une fois l'autre terminé avec succès.
        fn dans_un_processus_a_part(nom: &str) -> bool {
            if std::env::var_os(DOSSIER).is_some() {
                return true;
            }
            let dossier = std::env::temp_dir().join(format!("gl-p10-ruches-{}-{nom}", std::process::id()));
            std::fs::create_dir_all(&dossier).unwrap();
            let test = format!("{}::{nom}", module_path!().split_once("::").unwrap().1);
            let o = std::process::Command::new(std::env::current_exe().unwrap()).args([&test, "--exact", "--nocapture"]).env(DOSSIER, &dossier).output().unwrap();
            let _ = std::fs::remove_dir_all(&dossier);
            let dit = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            assert!(o.status.success() && dit.contains("1 passed"), "processus à part : {dit}");
            false
        }

        fn large(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(Some(0)).collect()
        }

        /// Ce que `relever` tire du registre quand HKLM ne contient QUE `valeurs`.
        fn lu_dans(valeurs: &[Valeur]) -> Releve {
            let donnees = std::env::temp_dir();
            let r = avec(HKEY_LOCAL_MACHINE, valeurs, || relever(&donnees));
            // Ce qui ne vient pas du registre a ses propres tests.
            Releve { donnees_sur_lecteur_systeme: None, hiberfil_present: None, eleve: None, ..r }
        }

        /// Ce que rend `lire` quand `racine` (HKLM ou HKCU) ne contient QUE `valeurs`.
        fn avec<T>(racine: HKEY, valeurs: &[Valeur], lire: impl FnOnce() -> T) -> T {
            static NUMERO: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let numero = NUMERO.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let fichier = large(Path::new(&std::env::var_os(DOSSIER).unwrap()).join(format!("ruche-{numero}")).to_str().unwrap());
            let mut ruche: HKEY = std::ptr::null_mut();
            // SAFETY : chaînes terminées par un zéro et vivantes pendant chaque appel. Les écritures ne
            // visent que `ruche`, vérifiée non nulle ; `racine` est rendue avant de la fermer.
            unsafe {
                assert_eq!(RegLoadAppKeyW(fichier.as_ptr(), &mut ruche, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0), 0);
                assert!(!ruche.is_null());
                for (cle, valeur, type_, octets) in valeurs {
                    let pose = RegSetKeyValueW(ruche, large(cle).as_ptr(), large(valeur).as_ptr(), *type_, octets.as_ptr().cast(), octets.len() as u32);
                    assert_eq!(pose, 0, "{cle} {valeur}");
                }
                assert_eq!(RegOverridePredefKey(racine, ruche), 0);
                let r = lire();
                assert_eq!(RegOverridePredefKey(racine, std::ptr::null_mut()), 0);
                RegCloseKey(ruche);
                r
            }
        }

        fn dword(cle: &str, valeur: &'static str, v: u32) -> Valeur {
            (cle.to_string(), valeur, REG_DWORD, v.to_le_bytes().to_vec())
        }

        fn pare_feu(cle: &str, v: u32) -> Valeur {
            dword(&format!(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{cle}"), "EnableFirewall", v)
        }

        fn strategie(cle: &str, v: u32) -> Valeur {
            dword(&format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{cle}"), "EnableFirewall", v)
        }

        #[test]
        fn p10_relever_lit_chaque_reglage_a_sa_place() {
            if !dans_un_processus_a_part("p10_relever_lit_chaque_reglage_a_sa_place") {
                return;
            }
            let ctrl = |cle: &str, valeur: &'static str, v: u32| dword(&format!(r"SYSTEM\CurrentControlSet\Control\{cle}"), valeur, v);
            // Une valeur différente à chaque place : deux lectures échangées se voient.
            let tout = [
                ctrl("BitLockerStatus", "BootStatus", 11),
                ctrl("Power", "HibernateEnabled", 12),
                ctrl("FileSystem", "NtfsEncryptPagingFile", 13),
                ctrl(r"Session Manager\Memory Management", "ClearPageFileAtShutdown", 14),
                ctrl(r"SecureBoot\State", "UEFISecureBootEnabled", 15),
                ctrl("CrashControl", "CrashDumpEnabled", 16),
                pare_feu("DomainProfile", 21),
                pare_feu("StandardProfile", 22),
                pare_feu("PublicProfile", 23),
                strategie("DomainProfile", 31),
                strategie("PrivateProfile", 32),
                strategie("PublicProfile", 33),
            ];
            let attendu = Releve {
                bitlocker_demarrage: Some(11),
                hibernation: Some(12),
                echange_chiffre: Some(13),
                echange_vide_a_l_arret: Some(14),
                demarrage_securise: Some(15),
                vidage: Some(16),
                pare_feu: [Some(21), Some(22), Some(23)],
                pare_feu_strategie: [Some(31), Some(32), Some(33)],
                ..Releve::default()
            };
            assert_eq!(lu_dans(&tout), attendu);
            // Registre vide : aucune valeur n'est inventée (un 0 se lirait « veille prolongée coupée »).
            // Et un 0 écrit est une valeur, pas une absence : c'est lui qui donne les alertes.
            assert_eq!(lu_dans(&[]), Releve::default());
            assert_eq!(lu_dans(&[ctrl("BitLockerStatus", "BootStatus", 0)]), Releve { bitlocker_demarrage: Some(0), ..Releve::default() });
            // Autre type que REG_DWORD, même de la taille d'un DWORD : pas lu. Windows rend alors une
            // erreur, mais remplit quand même la sortie.
            for (type_, octets) in [(REG_BINARY, &[1u8, 0, 0, 0][..]), (REG_SZ, &[b'1', 0, 0, 0]), (REG_QWORD, &[1, 0, 0, 0, 0, 0, 0, 0])] {
                let autres: Vec<Valeur> = tout.iter().map(|(cle, valeur, ..)| (cle.clone(), *valeur, type_, octets.to_vec())).collect();
                assert_eq!(lu_dans(&autres), Releve::default(), "type {type_}");
            }
        }

        /// Le profil privé d'une stratégie s'appelle `PrivateProfile` ; l'ancien nom ne sert qu'à défaut.
        #[test]
        fn p10_relever_strategie_du_profil_prive_ancien_et_nouveau_nom() {
            if !dans_un_processus_a_part("p10_relever_strategie_du_profil_prive_ancien_et_nouveau_nom") {
                return;
            }
            let prive = |v: &[Valeur]| lu_dans(v).pare_feu_strategie;
            assert_eq!(prive(&[strategie("PrivateProfile", 41)]), [None, Some(41), None]);
            assert_eq!(prive(&[strategie("StandardProfile", 42)]), [None, Some(42), None]);
            assert_eq!(prive(&[strategie("StandardProfile", 42), strategie("PrivateProfile", 41)]), [None, Some(41), None]);
        }

        /// Où va l'image mémoire : `DumpFile`, et le fichier dédié s'il y en a un. Un chemin qui ne se lit pas ne dit
        /// rien ; un seul des deux sur un autre lecteur suffit à le dire.
        #[test]
        fn p10_relever_lit_ou_va_l_image_memoire() {
            if !dans_un_processus_a_part("p10_relever_lit_ou_va_l_image_memoire") {
                return;
            }
            let windows = std::env::var("SystemRoot").unwrap();
            // SAFETY : sans argument ; rend les lettres déjà prises, un bit par lettre.
            let prises = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
            let libre = (b'D'..=b'Z').rev().find(|l| prises & (1 << (l - b'A')) == 0).map(char::from).expect("une lettre de lecteur libre");
            let (ici, ailleurs) = (format!(r"{windows}\MEMORY.DMP"), format!(r"{libre}:\image.dmp"));
            let lu = |fichier: Option<(u32, &str)>, dedie: Option<(u32, &str)>| {
                let valeur = |nom: &'static str, lue: Option<(u32, &str)>| {
                    lue.map(|(type_, v)| (r"SYSTEM\CurrentControlSet\Control\CrashControl".to_string(), nom, type_, large(v).iter().flat_map(|c| c.to_le_bytes()).collect()))
                };
                let valeurs: Vec<Valeur> = [valeur("DumpFile", fichier), valeur("DedicatedDumpFile", dedie)].into_iter().flatten().collect();
                lu_dans(&valeurs).vidage_sur_lecteur_systeme
            };
            let developpe = Some((REG_EXPAND_SZ, r"%SystemRoot%\MEMORY.DMP")); // la valeur d'origine de Windows
            for (fichier, dedie, attendu) in [
                (developpe, None, Some(true)),
                (Some((REG_SZ, ici.as_str())), None, Some(true)),
                (Some((REG_SZ, ailleurs.as_str())), None, Some(false)),
                (developpe, Some((REG_SZ, ici.as_str())), Some(true)),
                (developpe, Some((REG_SZ, ailleurs.as_str())), Some(false)),
                (Some((REG_BINARY, ici.as_str())), Some((REG_SZ, ailleurs.as_str())), Some(false)),
                // Rien d'affirmé : valeur absente, autre type, variable inconnue, chemin sans lettre.
                (None, None, None),
                (None, Some((REG_SZ, ici.as_str())), None),
                (Some((REG_BINARY, ici.as_str())), None, None),
                (developpe, Some((REG_BINARY, ici.as_str())), None),
                (Some((REG_EXPAND_SZ, r"%GL_PAS_DEFINIE%\MEMORY.DMP")), None, None),
                (Some((REG_SZ, r"\\serveur\partage\image.dmp")), None, None),
                (Some((REG_SZ, "")), None, None),
            ] {
                assert_eq!(lu(fichier, dedie), attendu, "{fichier:?} {dedie:?}");
            }
        }

        /// Le lecteur de Windows vient de `SystemRoot`, il n'est pas supposé être « C: ». Sur une lettre
        /// libre, hiberfil.sys est introuvable ; sans `SystemRoot`, rien n'est affirmé.
        #[test]
        fn p10_relever_prend_le_lecteur_de_windows_dans_systemroot() {
            if !dans_un_processus_a_part("p10_relever_prend_le_lecteur_de_windows_dans_systemroot") {
                return;
            }
            // SAFETY : sans argument ; rend les lettres déjà prises, un bit par lettre.
            let prises = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
            let libre = (b'D'..=b'Z').rev().find(|l| prises & (1 << (l - b'A')) == 0).map(char::from).expect("une lettre de lecteur libre");
            let (ici, la) = (std::env::temp_dir(), format!(r"{libre}:\ghost-link"));
            let vu = |chemin: &Path| {
                let r = relever(chemin);
                (r.donnees_sur_lecteur_systeme, r.hiberfil_present)
            };
            std::env::set_var("SystemRoot", format!(r"{libre}:\Windows"));
            assert_eq!(vu(Path::new(&la)), (Some(true), Some(false)));
            assert_eq!(vu(&ici), (Some(false), Some(false)));
            std::env::remove_var("SystemRoot");
            assert_eq!(vu(&ici), (None, None));
        }

        /// Une stratégie de WebView2 est lue là où le chargeur la lit : pour le PC ou pour le compte, sous « * »
        /// ou sous le nom de l'exécutable. Une valeur vide, d'un autre type ou posée pour une autre application n'en
        /// est pas une.
        #[test]
        fn une_strategie_de_webview2_est_lue_pour_le_pc_et_pour_le_compte() {
            if !dans_un_processus_a_part("une_strategie_de_webview2_est_lue_pour_le_pc_et_pour_le_compte") {
                return;
            }
            let exe = std::env::current_exe().unwrap().file_name().unwrap().to_str().unwrap().to_string();
            let exe: &'static str = Box::leak(exe.into_boxed_str());
            let texte = |t: &str| large(t).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
            let pose = |reglage: &str, nom, type_, octets| (format!(r"Software\Policies\Microsoft\Edge\WebView2\{reglage}"), nom, type_, octets);
            // Les deux ruches sont remplacées à chaque lecture : celles de ce PC ne comptent jamais.
            let imposee = |pc: &[Valeur], compte: &[Valeur], reglage: &str| avec(HKEY_LOCAL_MACHINE, pc, || avec(HKEY_CURRENT_USER, compte, || crate::webview::imposee(reglage)));
            let reglages = ["UserDataFolder", "AdditionalBrowserArguments", "BrowserExecutableFolder"];
            for reglage in reglages {
                assert!(!imposee(&[], &[], reglage));
                for nom in ["*", exe] {
                    let v = [pose(reglage, nom, REG_SZ, texte(r"D:\Profils"))];
                    assert!(imposee(&v, &[], reglage) && imposee(&[], &v, reglage), "{reglage} {nom}");
                    for autre in reglages.iter().filter(|r| **r != reglage) {
                        assert!(!imposee(&v, &v, autre), "{autre} : seul {reglage} est posé");
                    }
                }
            }
            let dossier = |nom, type_, octets| imposee(&[pose("UserDataFolder", nom, type_, octets)], &[], "UserDataFolder");
            assert!(dossier("*", REG_EXPAND_SZ, texte(r"%TEMP%\Profils")));
            assert!(dossier("*", REG_SZ, texte(&"x".repeat(5000))), "une valeur très longue est posée quand même");
            assert!(!dossier("*", REG_SZ, texte("")) && !dossier("*", REG_DWORD, vec![1, 0, 0, 0]) && !dossier("autre.exe", REG_SZ, texte("D:")));
        }
    }
}
