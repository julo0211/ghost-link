//! Fuzzing déterministe des lecteurs de fil de net.rs (couche 9). Harness : `crate::fuzz`.
//! Chaque cible appelle le lecteur de PRODUCTION sur une entrée en mémoire. Les graines sont
//! écrites avec le vrai encodeur (`trame`, celui des envois) quand il existe.

use super::*;
use crate::fuzz::{campagne, executer};
use std::path::Component;

/// Entrées mutées par campagne : ~20 000 tiennent en quelques secondes en debug.
const N: usize = 20_000;

/// Les campagnes d'images réservent du budget GLOBAL (`IMG_INFLIGHT`) : elles passent une à une
/// avec les tests qui en dépendent, sinon ces derniers deviendraient aléatoires.
pub(super) static VERROU_BUDGET_IMAGES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn lp16(v: &mut Vec<u8>, s: &str) {
    v.extend_from_slice(&super::trame(0, &[Champ::Court(s)]).unwrap()[1..]);
}
fn lp32(v: &mut Vec<u8>, s: &str) {
    v.extend_from_slice(&super::trame(0, &[Champ::Long(s)]).unwrap()[1..]);
}
fn trame(premier: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut v = premier.to_vec();
    f(&mut v);
    v
}

/// Une longueur annoncée ne fait plus allouer ce qu'elle annonce : la mémoire suit les octets
/// REÇUS. Avant, 4 octets d'en-tête lp32 faisaient réserver 512 Kio, et un pair qui ouvrait
/// 100 flux sans rien envoyer d'autre faisait réserver 50 Mio par connexion.
#[test]
fn c9_une_longueur_annoncee_n_alloue_pas_d_avance() {
    use crate::fuzz::plus_grande_allocation;
    let dix = |mut v: Vec<u8>| {
        v.extend([b'x'; 10]);
        v
    };
    let lp32_menteur = dix((512u32 * 1024).to_be_bytes().to_vec());
    let lp16_menteur = dix(u16::MAX.to_be_bytes().to_vec());
    let chat_menteur = dix(trame(&[], |v| {
        lp16(v, "Bob");
        v.extend((CHAT_MAX as u32).to_be_bytes());
    }));
    let nom_de_chat_menteur = lp16_menteur.clone();
    let offre_menteuse = dix(trame(&7u64.to_be_bytes(), |v| v.extend(u16::MAX.to_be_bytes())));
    let code_d_ami_menteur = dix(trame(&[], |v| {
        lp16(v, "Bob");
        v.extend(u16::MAX.to_be_bytes());
    }));
    let cas: [(&str, &dyn Fn() -> bool); 7] = [
        ("lp32", &|| executer(read_lp32(&mut &lp32_menteur[..])).is_err()),
        ("lp16", &|| executer(read_lp16(&mut &lp16_menteur[..])).is_err()),
        ("texte de chat", &|| executer(lire_chat(&mut &chat_menteur[..])).is_err()),
        ("nom de chat", &|| executer(lire_chat(&mut &nom_de_chat_menteur[..])).is_err()),
        ("nom d'offre", &|| executer(lire_entete_offre(&mut &offre_menteuse[..])).is_err()),
        ("nom d'ami", &|| executer(lire_demande_ami(&mut &lp16_menteur[..])) == (String::new(), String::new())),
        ("code d'ami", &|| executer(lire_demande_ami(&mut &code_d_ami_menteur[..])) == ("Bob".into(), String::new())),
    ];
    for (nom, lire) in cas {
        let (refuse, pic) = plus_grande_allocation(lire);
        assert!(refuse, "{nom} : une annonce non tenue doit échouer comme avant");
        assert!(pic < 32 * 1024, "{nom} : {pic} octets alloués pour une dizaine d'octets reçus");
    }
    // Un message complet se lit toujours, borne comprise, sans dépasser la borne en mémoire.
    let plein = trame(&[], |v| lp32(v, &"y".repeat(512 * 1024)));
    let (lu, pic) = plus_grande_allocation(|| executer(read_lp32(&mut &plein[..])));
    assert_eq!(lu.unwrap().len(), 512 * 1024);
    assert!(pic <= 512 * 1024, "{pic} octets pour un message de 512 Kio");
}

/// Toutes les longueurs de format que les mutations doivent essayer, et leurs voisines.
fn bornes() -> Vec<u64> {
    let mut b = Vec::new();
    for x in [CHAT_MAX as u64, 512 * 1024, MAX_IMG_WIRE as u64, VIDEO_FRAME_MAX as u64, u16::MAX as u64] {
        b.extend([x - 1, x, x + 1]);
    }
    b
}

/// Ce qu'un nom de fichier venu d'un pair doit être APRÈS `sanitize`, quoi que le pair envoie.
fn nom_sur(nom: &str) -> Result<(), String> {
    if nom.is_empty() || nom.len() > 201 {
        return Err(format!("longueur {} hors de 1..=201", nom.len()));
    }
    if let Some(c) = nom.chars().find(|c| c.is_control() || est_trompeur(*c) || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
        return Err(format!("caractère interdit {c:?}"));
    }
    if nom.ends_with(['.', ' ']) {
        return Err("point ou espace final (ignoré par Windows)".into());
    }
    if est_peripherique_dos(nom) {
        return Err("nom de périphérique DOS".into());
    }
    let comps: Vec<_> = Path::new(nom).components().collect();
    if !matches!(comps[..], [Component::Normal(_)]) {
        return Err(format!("composants {comps:?}"));
    }
    Ok(())
}

#[test]
fn c9_fuzz_messages_de_groupe() {
    let graines = vec![
        trame(&[GKIND_CHAT], |v| {
            lp16(v, "g-7f3a");
            lp16(v, "Alice");
            lp32(v, "salut 👋 <b>gras</b>");
        }),
        trame(&[GKIND_INVITE], |v| {
            lp16(v, "g-7f3a");
            lp16(v, "Les potes");
            lp32(v, r#"["a1b2","c3d4"]"#);
        }),
        trame(&[GKIND_CALL], |v| lp16(v, "g-7f3a")),
        trame(&[GKIND_SIGNAL], |v| lp32(v, r#"{"type":"offer","sdp":"v=0"}"#)),
        trame(&[GKIND_GMEMBERS], |v| {
            lp16(v, "g-7f3a");
            lp16(v, "Les potes");
            lp32(v, r#"["a1b2"]"#);
        }),
        trame(&[GKIND_KICK], |v| {
            lp16(v, "g-7f3a");
            lp16(v, "cible");
            lp16(v, "votant");
        }),
        trame(&[GKIND_VOICE], |v| {
            lp16(v, "g-7f3a");
            v.push(1);
        }),
    ];
    let simple = |k: u8| matches!(k, GKIND_CHAT | GKIND_INVITE | GKIND_CALL | GKIND_SIGNAL | GKIND_GMEMBERS | GKIND_KICK | GKIND_VOICE);
    let b = campagne("messages-groupe", 0x6e_65_74_01, &graines, N, &bornes(), 4 << 20, |o| {
        let Some((&kind, mut reste)) = o.split_first() else { return Ok(()) };
        // La mémoire suit les octets REÇUS, quelles que soient les longueurs annoncées.
        let (lu, pic) = crate::fuzz::plus_grande_allocation(|| executer(lire_message_groupe(kind, &mut reste)));
        if pic > (16 * 1024).max(2 * o.len()) {
            return Err(format!("{pic} octets alloués pour {} reçus", o.len()));
        }
        match lu {
            None if simple(kind) => Err("type simple non lu".into()),
            None if reste.len() != o.len() - 1 => Err("un type non simple a consommé des octets".into()),
            None | Some(Err(_)) => Ok(()),
            Some(Ok(m)) => {
                let (ev, v) = evenement_groupe(m, "pair-authentifie");
                let porte_pair = v.get("from").or_else(|| v.get("code")).and_then(|x| x.as_str()) == Some("pair-authentifie");
                if !porte_pair {
                    return Err(format!("{ev} sans l'identité authentifiée"));
                }
                Ok(())
            }
        }
    });
    assert!(b.entrees > N);
    assert!(b.pic <= 512 * 1024, "borne lp32 : {} o", b.pic);
}

/// Contrat avec l'UI : la factorisation ne doit changer ni le nom ni la forme des événements.
#[test]
fn c9_evenements_de_groupe_inchanges() {
    let s = |x: &str| x.to_string();
    let cas = [
        (MessageGroupe::Chat { gid: s("g"), auteur: s("a"), texte: s("t") }, "ghost-gchat", r#"{"author":"a","from":"P","group":"g","text":"t"}"#),
        (MessageGroupe::Invitation { gid: s("g"), nom: s("n"), membres: s("[]") }, "ghost-ginvite", r#"{"from":"P","id":"g","members":"[]","name":"n"}"#),
        (MessageGroupe::Appel { gid: s("g") }, "ghost-gcall", r#"{"from":"P","group":"g"}"#),
        (MessageGroupe::Signal { donnees: s("d") }, "ghost-signal", r#"{"data":"d","from":"P"}"#),
        (MessageGroupe::Membres { gid: s("g"), nom: s("n"), membres: s("[]") }, "ghost-gmembers", r#"{"from":"P","group":"g","members":"[]","name":"n"}"#),
        (MessageGroupe::Exclusion { gid: s("g"), cible: s("c"), votant: s("v") }, "ghost-kick", r#"{"from":"P","group":"g","target":"c","voter":"v"}"#),
        (MessageGroupe::PresenceVocale { gid: s("g"), en_appel: true }, "ghost-voice-presence", r#"{"code":"P","group":"g","inCall":true}"#),
    ];
    for (m, ev, json) in cas {
        let (e, v) = evenement_groupe(m, "P");
        assert_eq!(e, ev);
        assert_eq!(v.to_string(), json, "{ev}");
    }
    // Lecture de bout en bout d'un vote d'exclusion écrit par les vrais encodeurs.
    let o = trame(&[], |v| {
        lp16(v, "g");
        lp16(v, "cible");
        lp16(v, "votant");
    });
    let lu = executer(lire_message_groupe(GKIND_KICK, &mut &o[..])).unwrap().unwrap();
    assert_eq!(lu, MessageGroupe::Exclusion { gid: s("g"), cible: s("cible"), votant: s("votant") });
    // Un type inconnu ne lit rien (compatibilité ascendante).
    let mut r = &o[..];
    assert!(executer(lire_message_groupe(200, &mut r)).is_none());
    assert_eq!(r.len(), o.len());
}

fn offre(nom: &[u8], taille: u64) -> Vec<u8> {
    let mut v = 42u64.to_be_bytes().to_vec();
    v.extend((nom.len() as u16).to_be_bytes());
    v.extend(nom);
    v.extend(taille.to_be_bytes());
    v.push(4);
    v
}

#[test]
fn c9_fuzz_entete_d_offre_et_noms_de_fichier() {
    let noms: [&[u8]; 9] = [
        b"photo.jpg",
        b"../../../Users/Public/evil.exe",
        b"C:\\Windows\\System32\\drivers\\etc\\hosts",
        b"CON",
        "facture\u{202E}gpj.exe".as_bytes(),
        b"  ..  ",
        "名前 — été.txt".as_bytes(),
        b"\xff\xfe\x00nul\x00.txt",
        &[b'a'; 300],
    ];
    let graines: Vec<_> = noms.iter().map(|n| offre(n, 1 << 20)).collect();
    // Les graines elles-mêmes, sans mutation : chaque nom piégé doit déjà sortir propre.
    for g in &graines {
        let e = executer(lire_entete_offre(&mut &g[..])).expect("graine valide");
        assert_eq!((e.id, e.taille), (42, 1 << 20));
        nom_sur(&e.nom).unwrap_or_else(|m| panic!("{:?} → {:?} : {m}", String::from_utf8_lossy(&g[10..g.len() - 9]), e.nom));
    }
    campagne("entete-offre", 0x6e_65_74_02, &graines, N, &bornes(), 1 << 20, |o| match executer(lire_entete_offre(&mut &o[..])) {
        Ok(e) => nom_sur(&e.nom).map_err(|m| format!("nom {:?} : {m}", e.nom)),
        Err(_) => Ok(()),
    });
}

/// L'empreinte qui suit un fichier : acceptée seulement entière et annoncée, quel que soit le nombre de signes de vie d'avant.
#[test]
fn c9_fuzz_empreinte_d_un_fichier() {
    let annonce = |signes: usize| [vec![0; signes], vec![1], vec![0xAB; 32]].concat();
    for signes in [0, 1, 300] {
        let vus = AtomicU64::new(0);
        assert_eq!(executer(lire_empreinte(&mut &annonce(signes)[..], &vus)).unwrap(), [0xAB; 32]);
        assert_eq!(vus.into_inner(), signes as u64);
    }
    // Des signes de vie sans fin ne retiennent personne.
    assert!(executer(lire_empreinte(&mut &annonce(SIGNES_AU_PLUS as usize)[..], &AtomicU64::new(0))).is_ok());
    assert!(executer(lire_empreinte(&mut &annonce(SIGNES_AU_PLUS as usize + 1)[..], &AtomicU64::new(0))).is_err());
    campagne("empreinte", 0x6e_65_74_0f, &[annonce(0), annonce(3)], N, &bornes(), 256, |o| {
        let debut = o.iter().position(|x| *x != 0).unwrap_or(o.len());
        let voulue = (o.get(debut) == Some(&1)).then(|| o.get(debut + 1..debut + 33)).flatten();
        match executer(lire_empreinte(&mut &o[..], &AtomicU64::new(0))).ok() {
            lue if lue.as_ref().map(|h| &h[..]) == voulue => Ok(()),
            lue => Err(format!("{lue:?} au lieu de {voulue:?}")),
        }
    });
}

#[test]
fn c9_fuzz_entete_de_donnees_sans_allocation() {
    let g = [7u64, 0, 256 * 1024].iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>();
    // Lire trois entiers ne doit RIEN allouer de plus qu'une erreur (quelques octets).
    campagne("entete-donnees", 0x6e_65_74_03, &[g], N, &bornes(), 256, |o| {
        let _ = executer(lire_entete_donnees(&mut &o[..]));
        Ok(())
    });
}

#[test]
fn c9_fuzz_chat_et_demande_d_ami() {
    let chat = trame(&[], |v| {
        lp16(v, "Bob");
        v.extend(12u32.to_be_bytes());
        v.extend(b"bonjour \xF0\x9F\x91");
    });
    campagne("chat-1a1", 0x6e_65_74_04, &[chat], N, &bornes(), 4 << 20, |o| match executer(lire_chat(&mut &o[..])) {
        Ok((nom, texte)) if nom.len() > 3 * 65_535 || texte.len() > 3 * CHAT_MAX => Err(format!("{} / {} octets", nom.len(), texte.len())),
        _ => Ok(()),
    });
    let ami = trame(&[], |v| {
        lp16(v, "Carol");
        lp16(v, "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00");
    });
    let ancien = trame(&[], |v| lp16(v, "Dave")); // pair < 0.14.1 : pas de code
    campagne("demande-ami", 0x6e_65_74_05, &[ami, ancien], N, &bornes(), 1 << 20, |o| {
        let (nom, code) = executer(lire_demande_ami(&mut &o[..]));
        if nom.len() > 3 * 65_535 || code.len() > 3 * 65_535 {
            return Err("champ hors borne".into());
        }
        Ok(())
    });
}

#[test]
fn c9_fuzz_images_inline() {
    let _verrou = VERROU_BUDGET_IMAGES.blocking_lock();
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
    let img = |gid: Option<&str>| {
        trame(&[], |v| {
            if let Some(g) = gid {
                lp16(v, g);
            }
            lp16(v, "Alice");
            lp16(v, "chat.png");
            lp16(v, "image/png");
            v.extend((png.len() as u32).to_be_bytes());
            v.extend(&png);
        })
    };
    let quota = Arc::new(AtomicU64::new(0));
    // Plafond : l'image elle-même (8 Mio) plus de quoi décoder les champs texte.
    let plafond = MAX_IMG_WIRE + (1 << 20);
    let b = campagne("image-1a1", 0x6e_65_74_06, &[img(None)], N / 4, &bornes(), plafond, |o| {
        if let Ok((_, _, mime, data, _b)) = rt.block_on(lire_image_1a1(&mut &o[..], &quota)) {
            if !mime_ok(&mime) || data.is_empty() || data.len() > MAX_IMG_WIRE {
                return Err(format!("acceptée : mime {mime:?}, {} octets", data.len()));
            }
        }
        Ok(())
    });
    campagne("image-groupe", 0x6e_65_74_07, &[img(Some("g-7f3a"))], N / 4, &bornes(), plafond, |o| {
        if let Ok((_, _, _, mime, data, _b)) = rt.block_on(lire_image_groupe(&mut &o[..], &quota)) {
            if !mime_ok(&mime) || data.is_empty() || data.len() > MAX_IMG_WIRE {
                return Err(format!("acceptée : mime {mime:?}, {} octets", data.len()));
            }
        }
        Ok(())
    });
    assert_eq!(b.pic, MAX_IMG_WIRE, "les mutations atteignent la borne de 8 Mio sans la dépasser");
    assert_eq!(quota.load(std::sync::atomic::Ordering::SeqCst), 0, "tout le budget de la connexion est rendu");
}

#[test]
fn c9_fuzz_trames_video() {
    let recues: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::new(StdMutex::new(Vec::new()));
    let r2 = recues.clone();
    let canal = tauri::ipc::Channel::<tauri::ipc::InvokeResponseBody>::new(move |corps| {
        if let tauri::ipc::InvokeResponseBody::Raw(m) = corps {
            r2.lock().unwrap().push(m);
        }
        Ok(())
    });
    let video_rx = VideoRx { canal: Arc::new(StdMutex::new(Some(canal))), ..Default::default() };
    let image = |id: u64, cle: bool, n: usize| {
        let mut v = id.to_be_bytes().to_vec();
        v.push(cle as u8);
        v.extend((n as u32).to_be_bytes());
        v.extend(std::iter::repeat_n(0x55u8, n));
        v
    };
    let pair = "a1b2c3d4";
    let relayer = |o: &[u8]| {
        let budget: RelayBudget = Arc::new(StdMutex::new((RELAY_BURST, std::time::Instant::now())));
        recues.lock().unwrap().clear();
        executer(recv_video_frames(pair, &mut &o[..], &video_rx, &budget));
    };
    // Bornes explicites : une trame annoncée à VIDEO_FRAME_MAX est lue, une de plus coupe le
    // flux SANS allouer (borne vérifiée avant l'allocation).
    let entete = |n: u32| [&9u64.to_be_bytes()[..], &[1], &n.to_be_bytes()].concat();
    let ((), pic) = crate::fuzz::plus_grande_allocation(|| relayer(&entete(VIDEO_FRAME_MAX as u32 + 1)));
    assert!(pic < 4096, "annonce hors borne : {pic} o alloués");
    for n in [0u32, u32::MAX] {
        let ((), pic) = crate::fuzz::plus_grande_allocation(|| relayer(&entete(n)));
        assert!(pic < 4096, "annonce {n} : {pic} o alloués");
    }
    let ((), pic) = crate::fuzz::plus_grande_allocation(|| relayer(&entete(VIDEO_FRAME_MAX as u32)));
    assert!(pic >= VIDEO_FRAME_MAX, "annonce à la borne : lue ({pic} o)");
    let flux = [image(1, true, 900), image(2, false, 300), image(3, false, 40)].concat();
    // Graines courtes : les mutations tombent alors souvent sur les champs d'en-tête.
    let graines = vec![flux, image(1, true, 1), entete(64)];
    let b = campagne("trames-video", 0x6e_65_74_08, &graines, N / 4, &bornes(), VIDEO_FRAME_MAX + 4096, |o| {
        relayer(o);
        for m in recues.lock().unwrap().iter() {
            let pl = pair.len();
            let bien_forme = m.len() > 10 + pl && m[0] as usize == pl && &m[1..1 + pl] == pair.as_bytes() && m.len() - (10 + pl) <= VIDEO_FRAME_MAX;
            if !bien_forme {
                return Err(format!("message relayé mal formé ({} octets)", m.len()));
            }
        }
        Ok(())
    });
    assert!(b.pic > 1 << 20, "les mutations doivent atteindre de grosses annonces ({} o)", b.pic);
}
