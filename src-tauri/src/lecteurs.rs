//! Tout ce qui lit des octets choisis par un pair, hors net.rs (ses campagnes : net_fuzz.rs) : un lecteur
//! par entrée de `LECTEURS`. Chacun appelle le code de PRODUCTION sur une entrée en mémoire et rend `Err`
//! si une propriété qui doit tenir pour TOUTE entrée est violée ; une entrée refusée proprement est `Ok`.
//!
//! Partagé par deux programmes, jamais par l'application livrée :
//! - `cargo test` : une campagne déterministe par lecteur (`c9_fuzz_*`), dans le module qui sait en
//!   écrire de vrais messages ;
//! - la cible libFuzzer `reseau` (`src-tauri/fuzz`), où le premier octet choisit le lecteur.

use crate::crypto::aead::{Boite, TAILLE_NONCE, TAILLE_TAG};
use crate::crypto::codec::Lecteur as Champs;
use crate::crypto::identite::{IdentitePq, Paquet, TAILLE_MAX_PAQUET};
use crate::crypto::kem::mceliece;
use crate::crypto::{kdf, sig, Secret};
use crate::datagramme_audio::{self, Recu, CALL_PING, OPUS_FRAME, SCREEN_TAG, VOICE_TAG};
use crate::fuzz::{executer, pic_tenu, plus_grande_allocation};
use crate::tunnel::cadence::{Assembleur, CELLULE, TRAME_MAX as TRAME_DE_CELLULES_MAX};
use crate::tunnel::datagramme::Recepteur;
use crate::tunnel::enregistrement::{Lecture, CLAIR_MAX};
use crate::tunnel::poignee::{self, Connaissance, Contexte, ErreurPoignee, Politique, Role, Salut};
use crate::tunnel::ratchet::{self, Controle};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::AsyncReadExt;

pub(crate) struct Lecteur {
    pub(crate) nom: &'static str,
    pub(crate) lire: fn(&[u8]) -> Result<(), String>,
    /// Plus grande allocation unitaire admise, quelle que soit l'entrée.
    pub(crate) plafond: usize,
}

/// Ce que FrodoKEM réserve pour sa matrice à chaque calcul (3,6 Mo, toujours les mêmes), et une marge.
const FRODO: usize = 4 << 20;

/// L'ordre fixe le premier octet des entrées déjà trouvées par libFuzzer : ajouter à la fin.
pub(crate) const LECTEURS: [Lecteur; 14] = [
    Lecteur { nom: "audio", lire: audio, plafond: 64 * 1024 },
    Lecteur { nom: "datagramme", lire: datagrammes, plafond: 64 * 1024 },
    Lecteur { nom: "poignee-trame", lire: trame_de_poignee, plafond: 1_200_000 },
    Lecteur { nom: "poignee-salut", lire: salut, plafond: 4 * 1024 },
    Lecteur { nom: "poignee-m1", lire: m1, plafond: 4 * 1024 },
    Lecteur { nom: "poignee-m2", lire: m2, plafond: 4 * 1024 },
    Lecteur { nom: "poignee-m3", lire: m3, plafond: 4 * 1024 },
    Lecteur { nom: "paquet", lire: paquet, plafond: 1_200_000 },
    Lecteur { nom: "repondeur", lire: repondeur, plafond: FRODO },
    Lecteur { nom: "initiateur", lire: initiateur, plafond: FRODO },
    Lecteur { nom: "controle", lire: controle, plafond: FRODO },
    Lecteur { nom: "enregistrements", lire: enregistrements, plafond: 256 * 1024 },
    // Le flux que ce lecteur scelle suit la longueur de l'entrée ; `lire_flux` mesure la lecture à part.
    Lecteur { nom: "enregistrements-forges", lire: enregistrements_forges, plafond: 16 << 20 },
    Lecteur { nom: "cellules", lire: cellules, plafond: 4 * TRAME_DE_CELLULES_MAX },
];

/// Campagne déterministe du lecteur `nom`, sous son plafond. `GL_GRAINES_FUZZ=<dossier>` écrit en plus ses
/// graines dans ce dossier, au format de la cible `reseau` : un corpus de départ de vrais messages.
#[cfg(test)]
pub(crate) fn campagne(nom: &str, graine: u64, graines: &[Vec<u8>], n: usize, bornes: &[u64]) -> crate::fuzz::Bilan {
    let i = LECTEURS.iter().position(|l| l.nom == nom).unwrap_or_else(|| panic!("lecteur inconnu : {nom}"));
    if let Some(dossier) = std::env::var_os("GL_GRAINES_FUZZ") {
        for (j, g) in graines.iter().enumerate() {
            std::fs::write(std::path::Path::new(&dossier).join(format!("{nom}-{graine:x}-{j}")), [&[i as u8][..], g].concat()).unwrap();
        }
    }
    crate::fuzz::campagne(nom, graine, graines, n, bornes, LECTEURS[i].plafond, LECTEURS[i].lire)
}

fn exige(vrai: bool, quoi: impl FnOnce() -> String) -> Result<(), String> {
    if vrai {
        Ok(())
    } else {
        Err(quoi())
    }
}

/// Clé des flux et des datagrammes lus ici : les graines sont scellées avec elle.
pub(crate) fn cle() -> Secret<32> {
    Secret::depuis(&[9; 32]).expect("32 octets")
}

/// Nonce du tunnel : le compteur sur les 8 premiers octets, petit-boutiste.
fn nonce(compteur: u64) -> [u8; TAILLE_NONCE] {
    let mut n = [0u8; TAILLE_NONCE];
    n[..8].copy_from_slice(&compteur.to_le_bytes());
    n
}

/// Datagrammes d'un pair pendant un appel, à la suite : `[longueur u16 BE][datagramme]…`. Les décodeurs
/// sont neufs à chaque entrée (elle se rejoue seule) et gardés d'un datagramme au suivant, comme pendant
/// un appel. Chaque datagramme est lu deux fois : comme en groupe, et comme à deux.
fn audio(o: &[u8]) -> Result<(), String> {
    let neuf = || datagramme_audio::decodeur().map_err(|e| format!("décodeur : {e:?}"));
    let (mut voix, mut ecran, mut a_deux) = (neuf()?, neuf()?, neuf()?);
    let mut pcm = vec![0f32; OPUS_FRAME];
    let mut l = Champs::new(o);
    while let Some(n) = l.tableau::<2>() {
        let dg = l.octets(usize::from(u16::from_be_bytes(n)).min(l.reste())).expect("borné à ce qui reste");
        let etiquette = dg.first().copied();
        match datagramme_audio::lire(dg, &mut voix, Some(&mut ecran), &mut pcm) {
            None => {}
            Some(Recu::Balise) => exige(dg == [CALL_PING], || format!("balise lue dans {dg:?}"))?,
            Some(Recu::Son { ecran, pcm }) => {
                exige(etiquette == Some(if ecran { SCREEN_TAG } else { VOICE_TAG }), || format!("étiquette {etiquette:?} prise pour écran = {ecran}"))?;
                exige(pcm.len() <= OPUS_FRAME && pcm.iter().all(|s| s.is_finite()), || format!("{} échantillons, tous finis ?", pcm.len()))?;
            }
        }
        if let Some(Recu::Son { ecran, .. }) = datagramme_audio::lire(dg, &mut a_deux, None, &mut pcm) {
            exige(!ecran && etiquette == Some(VOICE_TAG), || format!("à deux, étiquette {etiquette:?} jouée"))?;
        }
    }
    Ok(())
}

/// Datagrammes du tunnel. L'entrée brute d'abord, comme de n'importe qui sur le réseau : sans la clé, rien
/// ne passe. Puis `[compteur u64 BE][longueur u8][clair]…`, scellés comme par un pair authentifié qui
/// choisit ses compteurs : chacun n'est accepté qu'une fois, et rend ce qui a été scellé.
fn datagrammes(o: &[u8]) -> Result<(), String> {
    let (cle, mut acceptes) = (cle(), std::collections::BTreeSet::new());
    let (boite, r) = (Boite::new(&cle), Recepteur::new(&cle));
    // QUIC borne un datagramme à un paquet UDP : c'est ce que son déchiffrement réserve.
    let brut = &o[..o.len().min(usize::from(u16::MAX))];
    exige(r.ouvrir(brut).is_none(), || "accepté sans la clé".into())?;
    let mut l = Champs::new(o);
    while let (Some(c), Some(n)) = (l.u64(), l.u8()) {
        let clair = l.octets(usize::from(n).min(l.reste())).expect("borné à ce qui reste");
        let scelle = [&c.to_be_bytes()[..], &boite.sceller_avec(&nonce(c), &[], clair)].concat();
        for _ in 0..2 {
            if let Some(lu) = r.ouvrir(&scelle) {
                exige(lu[..] == *clair, || "clair changé".into())?;
                exige(acceptes.insert(c), || format!("compteur {c} accepté deux fois"))?;
            }
        }
    }
    Ok(())
}

/// Le premier octet choisit la trame que l'on attend, la suite est ce que le pair envoie. Il peut ne s'être
/// pas encore présenté : il ne fait réserver que ce que cette trame-là permet (ou un REFUS), jamais ce que
/// permet celle qu'il annonce.
fn trame_de_poignee(o: &[u8]) -> Result<(), String> {
    let Some((&choix, flux)) = o.split_first() else { return Ok(()) };
    let attendu = 1 + choix % 5; // de SALUT à M3
    let max = poignee::longueur_max(attendu).ok_or("trame inconnue")?;
    let (lu, pic) = plus_grande_allocation(|| executer(poignee::attendre(&mut &flux[..], attendu)));
    exige(pic <= max.max(1024), || format!("{pic} octets réservés en attendant une trame {attendu} de {max} au plus"))?;
    match lu {
        Ok(v) => exige(v.len() <= max && flux[0] == attendu && flux[5..].starts_with(&v), || format!("trame {attendu} de {} octets mal lue", v.len())),
        Err(ErreurPoignee::RefusDuPair(m)) => exige(m.len() <= 64 && m.bytes().all(|c| c.is_ascii_graphic()), || format!("motif du pair non filtré : {m:?}")),
        Err(ErreurPoignee::Refuse("format") | ErreurPoignee::Io(_)) => Ok(()),
        Err(e) => Err(format!("refus inattendu : {}", e.motif())),
    }
}

/// Une seule écriture par message : la transcription compte les octets reçus.
fn salut(o: &[u8]) -> Result<(), String> {
    match Salut::decoder(o) {
        Ok(s) => exige(s.encoder() == o, || "SALUT lu sous une forme que l'encodeur n'écrit pas".into()),
        Err(m) => exige(["version", "mode", "format"].contains(&m), || format!("motif inattendu : {m}")),
    }
}

fn m1(o: &[u8]) -> Result<(), String> {
    let Some(m) = poignee::lire_m1(o) else { return Ok(()) };
    let lus = 4 * 4 + m.x.len() + m.ek_mlkem.len() + m.pk_frodo.len() + m.ct_mc.len();
    exige(lus == o.len(), || format!("{lus} octets lus sur {}", o.len()))
}

fn m2(o: &[u8]) -> Result<(), String> {
    let Some(m) = poignee::lire_m2(o) else { return Ok(()) };
    let corps = 4 * 4 + m.x.len() + m.ct_mlkem.len() + m.ct_frodo.len() + m.ct_mc.len();
    let lus = m.corps + 4 + m.signature.len() + m.mac.len();
    exige(corps == m.corps && lus == o.len(), || format!("corps {corps} / {}, {lus} octets lus sur {}", m.corps, o.len()))
}

fn m3(o: &[u8]) -> Result<(), String> {
    let Some((signature, mac)) = poignee::lire_m3(o) else { return Ok(()) };
    let lus = 4 + signature.len() + mac.len();
    exige(lus == o.len(), || format!("{lus} octets lus sur {}", o.len()))
}

/// PAQUET (paquet d'identité, puis clé McEliece). Un pair hostile annonce l'empreinte de ce qu'il envoie, et
/// son identifiant iroh est celui de son paquet : ces deux contrôles-là ne l'arrêtent pas. Tous les champs
/// ont une taille fixe : rien d'accepté n'est plus long ni plus court.
fn paquet(o: &[u8]) -> Result<(), String> {
    let Some(brut) = Champs::new(o).lp32(TAILLE_MAX_PAQUET) else {
        return exige(poignee::verifier_paquet(o, &[0; 32], &[0; 32]).is_none(), || "PAQUET sans paquet accepté".into());
    };
    let h: [u8; 32] = kdf::empreinte(&[b"paquet/v1", brut])[..32].try_into().expect("128 octets");
    let id: [u8; 32] = brut.get(9..41).and_then(|i| i.try_into().ok()).unwrap_or_default();
    let taille = 9 + 32 + sig::TAILLE_RACINE_PUBLIQUE + 4 + sig::TAILLE_VERIFICATION + 32 + 8 + 4 + sig::TAILLE_SIGNATURE_RACINE;
    let seul = Paquet::decoder(brut);
    exige(seul.as_ref().is_none_or(|p| brut.len() == taille && p.octets() == brut && p.h() == h && p.id_iroh == id), || {
        format!("paquet de {} octets accepté", brut.len())
    })?;
    match poignee::verifier_paquet(o, &h, &id) {
        Some(p) => exige(seul.is_some() && o.len() == 4 + taille + 4 + mceliece::TAILLE_PUBLIQUE && p.mceliece[..] == o[8 + taille..], || {
            format!("PAQUET de {} octets accepté", o.len())
        }),
        None => Ok(()),
    }
}

/// Identité de celui qui lit (lente à générer : une fois par programme).
pub(crate) fn moi() -> &'static IdentitePq {
    #[cfg(test)]
    return crate::tunnel::poignee::tests_communs::identite_de_test("b");
    #[cfg(not(test))]
    {
        static MOI: OnceLock<IdentitePq> = OnceLock::new();
        MOI.get_or_init(|| IdentitePq::depuis_graine(&cle(), [2; 32]))
    }
}

/// `negocier` arme un délai : il lui faut l'horloge de tokio.
fn horloge() -> &'static tokio::runtime::Runtime {
    static HORLOGE: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    HORLOGE.get_or_init(|| tokio::runtime::Builder::new_current_thread().enable_time().build().expect("runtime de test"))
}

/// Toute la poignée de main, dans l'ordre de la production, face à un pair (`[1; 32]`, jamais rencontré) qui
/// envoie ces octets. Elle n'aboutit jamais : ce qu'elle tire au hasard change à chaque fois, donc ni le MAC
/// ni la signature d'octets enregistrés ne sont les bons.
fn poignee_entiere(role: Role, o: &[u8]) -> Result<(), String> {
    let (connu, exporteur) = (Connaissance::default(), Secret::depuis(&[5; poignee::TAILLE_EXPORTEUR]).expect("64 octets"));
    let ctx = Contexte {
        role,
        alpn: b"ghost-link/file/1",
        id_local: [2; 32],
        id_distant: [1; 32],
        exporteur: &exporteur,
        ephemere: false,
        identite: Some(moi()),
        connu: &connu,
        politique: Politique::default(),
        appairage: None,
    };
    let _dans = horloge().enter();
    match executer(poignee::negocier(&mut Vec::new(), &mut &o[..], &ctx, Duration::from_secs(3600))) {
        Ok(_) => Err("poignée de main aboutie avec des octets enregistrés".into()),
        Err(ErreurPoignee::Delai) => Err("délai dépassé".into()),
        Err(_) => Ok(()),
    }
}

fn repondeur(o: &[u8]) -> Result<(), String> {
    poignee_entiere(Role::Repondeur, o)
}

fn initiateur(o: &[u8]) -> Result<(), String> {
    poignee_entiere(Role::Initiateur, o)
}

/// Flux de contrôle du renouvellement des clés : des trames `[longueur u32 BE][contenu]`, puis le contenu,
/// tel qu'un pair authentifié peut l'écrire (la production le déchiffre entre les deux). Un message bien
/// formé va jusqu'au calcul qu'il déclenche : des clés et des chiffrés choisis par le pair.
fn controle(o: &[u8]) -> Result<(), String> {
    let (racine, id) = (Secret::<64>::depuis(&[3; 64]).expect("64 octets"), [4u8; 32]);
    let mut r = o;
    // Chaque tour consomme un en-tête : au-delà, la lecture tournerait à vide.
    for _ in 0..=o.len() / 4 {
        let ((suite, lu), pic) = plus_grande_allocation(|| executer(ratchet::lire_trame(r)));
        exige(pic <= ratchet::TRAME_MAX, || format!("{pic} octets réservés pour une trame"))?;
        r = suite;
        let t = match lu {
            Ok(Some(t)) => t,
            Ok(None) | Err("controle-trop-long") => return Ok(()),
            Err(m) => return Err(format!("motif inattendu : {m}")),
        };
        let m = match Controle::decoder(&t) {
            Ok(m) => m,
            Err("controle-illisible") => continue,
            Err(m) => return Err(format!("motif inattendu : {m}")),
        };
        exige(m.encoder() == t, || "message de contrôle lu autrement qu'il n'est écrit".into())?;
        match m {
            Controle::Avance { epoque, .. } => {
                let _ = ratchet::repondre(&racine, &id, epoque, &m);
            }
            Controle::Accuse { epoque, .. } => {
                let (en_cours, _) = ratchet::preparer(epoque);
                exige(ratchet::conclure(&racine, &id, en_cours, &m).is_err(), || "accusé d'un autre pas accepté".into())?;
            }
            Controle::Bascule { epoque, .. } => exige(ratchet::verifier_bascule(&racine, epoque, &m).is_err(), || "bascule fausse acceptée".into())?,
        }
    }
    Err("lecture sans fin".into())
}

/// Tout ce qu'un flux chiffré rend, ou l'erreur propre qui le ferme. Lu par morceaux : aussi long que soit
/// le flux, sa lecture ne réserve jamais plus d'un enregistrement.
fn lire_flux(o: &[u8]) -> Result<Option<Vec<u8>>, String> {
    use std::io::ErrorKind::{InvalidData, UnexpectedEof};
    let (mut lecture, mut morceau, mut v) = (Lecture::new(o, &cle()), [0u8; 4096], Vec::new());
    loop {
        let (lu, pic) = plus_grande_allocation(|| executer(lecture.read(&mut morceau)));
        exige(pic <= CLAIR_MAX + TAILLE_TAG, || format!("{pic} octets réservés pour un enregistrement"))?;
        match lu {
            Ok(0) => return Ok(Some(v)),
            Ok(n) => v.extend_from_slice(&morceau[..n]),
            Err(e) => return exige(matches!(e.kind(), InvalidData | UnexpectedEof), || format!("erreur inattendue : {e}")).map(|()| None),
        }
        exige(v.len() <= o.len(), || format!("{} octets rendus pour {} reçus", v.len(), o.len()))?;
    }
}

/// Enregistrements d'un flux, octets bruts : en-tête, longueur, chiffré, fin.
fn enregistrements(o: &[u8]) -> Result<(), String> {
    lire_flux(o).map(|_| ())
}

/// Les mêmes, scellés par un pair authentifié qui écrit ce qu'il veut dedans : `[fin u8][longueur u16
/// BE][clair]…`. Un flux accepté rend les données de ses enregistrements, sans leur bourrage, jusqu'à la
/// première fin ; un bourrage faux, une fin qui porte des octets ou une fin absente font tout refuser.
fn enregistrements_forges(o: &[u8]) -> Result<(), String> {
    let (boite, mut flux, mut compteur) = (Boite::new(&cle()), Vec::new(), 0);
    let (mut donnees, mut bien_forme, mut fini) = (Vec::new(), true, false);
    let mut l = Champs::new(o);
    while let (Some(fin), Some(n)) = (l.u8().map(|f| f & 1), l.tableau::<2>()) {
        let clair = l.octets(usize::from(u16::from_be_bytes(n)).min(l.reste())).expect("borné à ce qui reste");
        let scelle = boite.sceller_avec(&nonce(compteur), &[fin], clair);
        flux.extend_from_slice(&(scelle.len() as u32 | u32::from(fin) << 31).to_be_bytes());
        flux.extend_from_slice(&scelle);
        compteur += 1;
        match clair.iter().rposition(|&o| o != 0) {
            _ if fini => {}
            None if fin == 1 && clair.is_empty() => fini = true,
            Some(i) if fin == 0 && clair[i] == 0x80 && clair.len() >= 256 => donnees.extend_from_slice(&clair[..i]),
            _ => bien_forme = false,
        }
    }
    let lu = lire_flux(&flux)?;
    exige(lu.is_none_or(|v| bien_forme && fini && v == donnees), || "flux mal formé accepté, ou données changées".into())
}

/// Suite de cellules (couche 6) d'un pair authentifié : une par morceau de `CELLULE - 1` octets, le dernier
/// complété par des zéros. Elle rend des trames bornées, jusqu'à la première faute, qui ferme le lien. La
/// mémoire suit ce qui est arrivé, pas les longueurs annoncées.
fn cellules(o: &[u8]) -> Result<(), String> {
    let recus = o.len().next_multiple_of(CELLULE - 1);
    let (rendus, tenus) = pic_tenu(|| {
        let mut a = Assembleur::new(Duration::from_secs(3600));
        let mut rendus = 0;
        for morceau in o.chunks(CELLULE - 1) {
            let mut c = [0u8; CELLULE - 1];
            c[..morceau.len()].copy_from_slice(morceau);
            let Ok(trames) = a.recevoir(&c) else { break };
            for t in trames {
                rendus += 4 + t.len();
                exige(t.len() <= TRAME_DE_CELLULES_MAX, || format!("trame de {} octets", t.len()))?;
            }
        }
        Ok::<_, String>(rendus)
    });
    let rendus = rendus?;
    exige(rendus <= recus && tenus <= 4096 + 8 * recus, || format!("{rendus} octets rendus et {tenus} tenus pour {recus} reçus"))
}
