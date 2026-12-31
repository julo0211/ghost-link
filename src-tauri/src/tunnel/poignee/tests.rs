use super::*;
use std::sync::OnceLock;
use tokio::io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const ALPN: &[u8] = b"ghost-link/file/1";
const DELAI_TEST: Duration = Duration::from_secs(60);
use super::tests_communs::{identite_de_test as ident, ID_A, ID_B};

fn secret(octet: u8) -> Secret<32> {
    Secret::depuis(&[octet; 32]).unwrap()
}

fn exporteur(octet: u8) -> Secret<TAILLE_EXPORTEUR> {
    Secret::depuis(&[octet; TAILLE_EXPORTEUR]).unwrap()
}

struct Cote {
    id: [u8; 32],
    identite: Option<&'static IdentitePq>,
    ephemere: bool,
    connu: Connaissance,
    politique: Politique,
    appairage: Option<Secret<32>>,
    exporteur: Secret<TAILLE_EXPORTEUR>,
}

impl Cote {
    fn permanent(quoi: &str) -> Self {
        let i = ident(quoi);
        Self { id: i.paquet().id_iroh, identite: Some(i), ephemere: false, connu: Connaissance::default(), politique: Politique::default(), appairage: None, exporteur: exporteur(5) }
    }

    fn ephemere(id: [u8; 32]) -> Self {
        Self { id, identite: None, ephemere: true, connu: Connaissance::default(), politique: Politique::default(), appairage: None, exporteur: exporteur(5) }
    }

    /// Paquet du pair en cache et racine épinglée.
    fn connait(mut self, pair: &IdentitePq) -> Self {
        self.connu.paquet = Some(PaquetPair { paquet: pair.paquet().clone(), mceliece: Arc::from(pair.mceliece_pk()) });
        self.connu.racine_epinglee = Some(pair.paquet().racine);
        self
    }

    fn epingle(mut self, racine: [u8; 64]) -> Self {
        self.connu.racine_epinglee = Some(racine);
        self
    }

    fn psk(mut self, liste: &[(u64, u8)]) -> Self {
        self.connu.psk = liste.iter().map(|&(epoque, o)| Psk { epoque, secret: secret(o) }).collect();
        self
    }

    fn contexte(&self, role: Role, id_distant: [u8; 32]) -> Contexte<'_> {
        Contexte {
            role,
            alpn: ALPN,
            id_local: self.id,
            id_distant,
            exporteur: &self.exporteur,
            ephemere: self.ephemere,
            identite: self.identite,
            connu: &self.connu,
            politique: self.politique,
            appairage: self.appairage.as_ref(),
        }
    }
}

type Resultat = Result<Issue, ErreurPoignee>;

/// Un côté de la poignée de main ; ferme son sens d'écriture en sortant pour que l'autre côté
/// ne reste pas suspendu (un `WriteHalf` lâché ne ferme pas un `DuplexStream` partagé).
async fn cote<T: AsyncRead + AsyncWrite>(flux: T, ctx: Contexte<'_>) -> Resultat {
    let (mut r, mut w) = split(flux);
    let res = negocier(&mut w, &mut r, &ctx, DELAI_TEST).await;
    let _ = w.shutdown().await;
    res
}

/// A (initiateur) compose `vers` ; B répond en voyant l'identifiant de A.
async fn executer_vers(a: &Cote, b: &Cote, vers: [u8; 32]) -> (Resultat, Resultat) {
    let (ta, tb) = duplex(64 * 1024);
    tokio::join!(cote(ta, a.contexte(Role::Initiateur, vers)), cote(tb, b.contexte(Role::Repondeur, a.id)))
}

async fn executer(a: &Cote, b: &Cote) -> (Resultat, Resultat) {
    executer_vers(a, b, b.id).await
}

fn ok(r: Resultat) -> Issue {
    match r {
        Ok(i) => i,
        Err(e) => panic!("poignée de main refusée : {}", e.motif()),
    }
}

fn motif(r: Resultat) -> String {
    match r {
        Ok(_) => panic!("poignée de main acceptée à tort"),
        Err(e) => e.motif(),
    }
}

fn racine(i: &Issue) -> &Secret<64> {
    i.cles.racine.as_ref().expect("racine du ratchet")
}

/// Les deux côtés ont les mêmes secrets ; les clés de l'époque 0 en dérivent, croisées par sens.
fn memes_cles(a: &Issue, b: &Issue) {
    assert!(racine(a).egal(racine(b)));
    assert!(a.cles.exporteur.egal(&b.cles.exporteur));
    assert!(a.cles.psk_suivant.egal(&b.cles.psk_suivant));
    assert_eq!(a.cles.id_session, b.cles.id_session);
    assert!(!racine(a).egal(&a.cles.exporteur), "racine et exporteur indépendants");
    use crate::tunnel::ratchet::ClesEpoque;
    let ka = ClesEpoque::deriver(Role::Initiateur, racine(a), &a.cles.id_session, 0);
    let kb = ClesEpoque::deriver(Role::Repondeur, racine(b), &b.cles.id_session, 0);
    assert!(ka.flux_envoi.egal(&kb.flux_reception) && ka.flux_reception.egal(&kb.flux_envoi));
    assert!(!ka.flux_envoi.egal(&ka.flux_reception), "un sens = une clé");
}

#[tokio::test]
async fn p5_poignee_identifiee_premier_contact_echange_et_epingle_les_paquets() {
    let (a, b) = (Cote::permanent("a"), Cote::permanent("b"));
    let (ra, rb) = executer(&a, &b).await;
    let (ia, ib) = (ok(ra), ok(rb));
    memes_cles(&ia, &ib);
    assert_eq!((ia.mode, ib.mode), (Mode::Identifie, Mode::Identifie));
    assert_eq!(ia.racine_pair, Some(ident("b").paquet().racine));
    assert_eq!(ib.racine_pair, Some(ident("a").paquet().racine));
    assert!(ia.epingler && ib.epingler, "premier contact : TOFU");
    assert!(ia.paquet_recu.is_some() && ib.paquet_recu.is_some());
    assert_eq!(ia.paquet_recu.as_ref().unwrap().mceliece.len(), mceliece::TAILLE_PUBLIQUE);
    assert_eq!((ia.psk_utilise.as_ref().map(|u| u.epoque), ib.psk_utilise.as_ref().map(|u| u.epoque)), (None, None));
    // Deux sessions entre les mêmes pairs n'ont jamais les mêmes clés.
    let (ra2, _) = executer(&a, &b).await;
    assert!(!racine(&ok(ra2)).egal(racine(&ia)));
}

#[tokio::test]
async fn p5_poignee_identifiee_avec_paquets_en_cache_n_echange_aucun_paquet() {
    let a = Cote::permanent("a").connait(ident("b"));
    let b = Cote::permanent("b").connait(ident("a"));
    let (ra, rb) = executer(&a, &b).await;
    let (ia, ib) = (ok(ra), ok(rb));
    memes_cles(&ia, &ib);
    assert!(ia.paquet_recu.is_none() && ib.paquet_recu.is_none(), "rien de lourd quand le cache est à jour");
    assert!(!ia.epingler && !ib.epingler, "déjà épinglés");
}

#[tokio::test]
async fn p5_poignee_anonyme_depuis_l_identite_ephemere() {
    let a = Cote::ephemere([7; 32]);
    let b = Cote::permanent("b");
    let (ra, rb) = executer(&a, &b).await;
    let (ia, ib) = (ok(ra), ok(rb));
    memes_cles(&ia, &ib);
    assert_eq!((ia.mode, ib.mode), (Mode::Anonyme, Mode::Anonyme));
    assert!(ia.racine_pair.is_none() && ib.racine_pair.is_none(), "aucune identité révélée");
    // Le répondeur sur son éphémère rétrograde une demande identifiée en anonyme.
    let a = Cote::permanent("a");
    let b = Cote::ephemere([8; 32]);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!((ok(ra).mode, ok(rb).mode), (Mode::Anonyme, Mode::Anonyme));
}

#[tokio::test]
async fn p5_un_pair_epingle_n_est_jamais_joint_en_anonyme() {
    // B répond depuis son éphémère alors que A l'a épinglé sous cet identifiant.
    let a = Cote::permanent("a").epingle(ident("b").paquet().racine);
    let b = Cote::ephemere(ID_B);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(ra), "retrogradation");
    assert_eq!(motif(rb), "refus-du-pair:retrogradation");
    // A se présente en anonyme sous un identifiant que B a épinglé.
    let a = Cote::ephemere(ID_A);
    let b = Cote::permanent("b").epingle(ident("a").paquet().racine);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "retrogradation");
    assert_eq!(motif(ra), "refus-du-pair:retrogradation");
}

#[tokio::test]
async fn p5_une_cle_changee_est_detectee_et_refusee() {
    let a = Cote::permanent("a").connait(ident("b"));
    let mut b = Cote::permanent("b");
    b.identite = Some(ident("autre_b"));
    let (ra, rb) = executer(&a, &b).await;
    match ra {
        Err(ErreurPoignee::CleChangee(p)) => assert_eq!(p.paquet.racine, ident("autre_b").paquet().racine, "nouvelle empreinte à montrer"),
        Err(e) => panic!("attendu cle-changee, obtenu {}", e.motif()),
        Ok(_) => panic!("clé changée acceptée"),
    }
    assert_eq!(motif(rb), "refus-du-pair:cle-changee");
    // Même refus côté répondeur.
    let mut a = Cote::permanent("b");
    a.identite = Some(ident("autre_b"));
    let b = Cote::permanent("a").connait(ident("b"));
    let (ra, rb) = executer(&a, &b).await;
    assert!(matches!(rb, Err(ErreurPoignee::CleChangee(_))));
    assert_eq!(motif(ra), "refus-du-pair:cle-changee");
}

#[tokio::test]
async fn p5_une_signature_qui_ne_correspond_pas_au_paquet_est_refusee() {
    static FAUX_B: OnceLock<IdentitePq> = OnceLock::new();
    static FAUX_A: OnceLock<IdentitePq> = OnceLock::new();
    // Le répondeur signe avec une clé que son paquet ne certifie pas.
    let a = Cote::permanent("a").connait(ident("b"));
    let mut b = Cote::permanent("b").connait(ident("a"));
    b.identite = Some(FAUX_B.get_or_init(|| ident("b").avec_cle_de_signature_etrangere()));
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(ra), "authentification");
    assert_eq!(motif(rb), "refus-du-pair:authentification");
    // L'initiateur aussi.
    let mut a = Cote::permanent("a").connait(ident("b"));
    a.identite = Some(FAUX_A.get_or_init(|| ident("a").avec_cle_de_signature_etrangere()));
    let b = Cote::permanent("b").connait(ident("a"));
    let (_, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "authentification");
}

#[tokio::test]
async fn p5_un_initiateur_appaire_refuse_une_reponse_sans_son_psk() {
    // A détient un PSK pour ce pair ; le répondeur (sur son éphémère) répond en anonyme, sans PSK.
    let a = Cote::permanent("a").psk(&[(1, 0x11)]);
    let b = Cote::ephemere(ID_B);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(ra), "retrogradation");
    assert_eq!(motif(rb), "refus-du-pair:retrogradation");
}

#[tokio::test]
async fn p5_poignee_appairee_utilise_le_psk_et_derive_le_suivant() {
    let a = Cote::permanent("a").connait(ident("b")).psk(&[(3, 0x33)]);
    let b = Cote::permanent("b").connait(ident("a")).psk(&[(3, 0x33)]);
    let (ra, rb) = executer(&a, &b).await;
    let (ia, ib) = (ok(ra), ok(rb));
    memes_cles(&ia, &ib);
    assert_eq!((ia.psk_utilise.as_ref().map(|u| u.epoque), ib.psk_utilise.as_ref().map(|u| u.epoque)), (Some(3), Some(3)));
}

#[tokio::test]
async fn p5_un_cran_de_desynchronisation_du_psk_se_rattrape() {
    // A a conclu une session que B n'a pas vue finir (M3 perdu).
    let a = Cote::permanent("a").connait(ident("b")).psk(&[(4, 0x44), (3, 0x33)]);
    let b = Cote::permanent("b").connait(ident("a")).psk(&[(3, 0x33), (2, 0x22)]);
    let (ra, rb) = executer(&a, &b).await;
    let (ia, ib) = (ok(ra), ok(rb));
    memes_cles(&ia, &ib);
    assert_eq!((ia.psk_utilise.as_ref().map(|u| u.epoque), ib.psk_utilise.as_ref().map(|u| u.epoque)), (Some(3), Some(3)));
    // Même numéro d'époque, secrets différents (deux sessions conclues d'un seul côté) : c'est
    // l'empreinte du secret qui tranche, pas le numéro.
    let a = Cote::permanent("a").connait(ident("b")).psk(&[(4, 0x44), (3, 0x33)]);
    let b = Cote::permanent("b").connait(ident("a")).psk(&[(4, 0x99), (3, 0x33)]);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!((ok(ra).psk_utilise.as_ref().map(|u| u.epoque), ok(rb).psk_utilise.as_ref().map(|u| u.epoque)), (Some(3), Some(3)));
}

/// Le répondeur retient le secret commun de plus grande époque (à égalité le plus petit
/// identifiant), quel que soit l'ordre proposé et quel que soit le sens de la connexion : deux
/// sessions concurrentes retiennent le même.
#[tokio::test]
async fn p5_le_secret_d_appairage_retenu_est_le_meme_dans_les_deux_sens() {
    let la = [(2, 0x22), (3, 0x33), (4, 0x44)];
    let lb = [(3, 0x33), (4, 0x99), (2, 0x22)];
    for (i, r) in [("a", "b"), ("b", "a")] {
        let (li, lr) = if i == "a" { (&la, &lb) } else { (&lb, &la) };
        let ini = Cote::permanent(i).connait(ident(r)).psk(li);
        let rep = Cote::permanent(r).connait(ident(i)).psk(lr);
        let (ri, rr) = executer(&ini, &rep).await;
        let (ii, ir) = (ok(ri), ok(rr));
        memes_cles(&ii, &ir);
        assert_eq!(ii.psk_utilise.as_ref().map(|u| u.epoque), Some(3), "initiateur {i}");
        assert!(ii.psk_utilise.as_ref().unwrap().secret.egal(&secret(0x33)) && ir.psk_utilise.as_ref().unwrap().secret.egal(&secret(0x33)));
    }
    // À égalité d'époque, le plus petit identifiant, dans les deux sens.
    let attendu = [secret(0x51), secret(0x52)].into_iter().min_by_key(|s| id_psk(s)).unwrap();
    for (i, r) in [("a", "b"), ("b", "a")] {
        let ini = Cote::permanent(i).connait(ident(r)).psk(&[(5, 0x51), (5, 0x52)]);
        let rep = Cote::permanent(r).connait(ident(i)).psk(&[(5, 0x52), (5, 0x51)]);
        let (ri, rr) = executer(&ini, &rep).await;
        let (ii, ir) = (ok(ri), ok(rr));
        memes_cles(&ii, &ir);
        assert!(ii.psk_utilise.as_ref().unwrap().secret.egal(&attendu), "initiateur {i}");
    }
}

#[tokio::test]
async fn p5_sans_secret_d_appairage_commun_la_poignee_est_refusee() {
    let a = Cote::permanent("a").connait(ident("b")).psk(&[(5, 0x55)]);
    let b = Cote::permanent("b").connait(ident("a")).psk(&[(5, 0x66)]);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "appairage-desynchronise");
    assert_eq!(motif(ra), "refus-du-pair:appairage-desynchronise");
}

#[tokio::test]
async fn p5_un_pair_appaire_ne_peut_pas_etre_retrograde() {
    // B est appairé à A ; A se présente sans secret.
    let a = Cote::permanent("a").connait(ident("b"));
    let b = Cote::permanent("b").connait(ident("a")).psk(&[(1, 0x11)]);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "retrogradation");
    assert_eq!(motif(ra), "refus-du-pair:retrogradation");
    // A est appairé à B ; B ne connaît pas l'appairage.
    let a = Cote::permanent("a").connait(ident("b")).psk(&[(1, 0x11)]);
    let b = Cote::permanent("b").connait(ident("a"));
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "appairage-inconnu");
    assert_eq!(motif(ra), "refus-du-pair:appairage-inconnu");
}

#[tokio::test]
async fn p5_appairage_en_personne_epingle_et_fait_foi() {
    let mut a = Cote::permanent("a");
    a.appairage = Some(secret(0x77));
    // B avait épinglé une autre racine pour A (premier contact détourné, par exemple).
    let mut b = Cote::permanent("b").epingle(ident("autre_b").paquet().racine);
    b.appairage = Some(secret(0x77));
    let (ra, rb) = executer(&a, &b).await;
    let (ia, ib) = (ok(ra), ok(rb));
    memes_cles(&ia, &ib);
    assert_eq!((ia.mode, ib.mode), (Mode::Appairage, Mode::Appairage));
    assert_eq!((ia.psk_utilise.as_ref().map(|u| u.epoque), ib.psk_utilise.as_ref().map(|u| u.epoque)), (Some(0), Some(0)));
    assert!(ia.epingler && ib.epingler);
    assert!(ib.racine_remplacee, "l'appairage remplace l'épingle et le dit");
    assert_eq!(ib.racine_pair, Some(ident("a").paquet().racine));
}

#[tokio::test]
async fn p5_appairage_refuse_sans_le_bon_code() {
    let mut a = Cote::permanent("a");
    a.appairage = Some(secret(0x77));
    let mut b = Cote::permanent("b");
    b.appairage = Some(secret(0x78));
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "code-incorrect");
    assert_eq!(motif(ra), "refus-du-pair:code-incorrect");
    let b = Cote::permanent("b");
    let (_, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "appairage-non-attendu");
    let b = Cote::ephemere(ID_B);
    let (_, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "appairage-impossible");
}

/// Sur l'ALPN d'appairage, un autre mode est refusé dès le SALUT : le répondeur n'envoie que son
/// refus, et ne lit pas le paquet du pair (1 Mo).
#[tokio::test]
async fn l_alpn_d_appairage_refuse_un_autre_mode_avant_l_echange_des_paquets() {
    let b = Cote::permanent("b");
    for mode in [Mode::Identifie, Mode::Anonyme] {
        let salut = Salut { mode, h_mon: [1; 32], h_ton: [0; 32], nonce: [2; 32], psk: Vec::new() }.encoder();
        let (mut ta, tb) = duplex(64 * 1024);
        ecrire_trame(&mut ta, T_SALUT, &salut).await.unwrap();
        ta.shutdown().await.unwrap();
        let ctx = Contexte { alpn: crate::tunnel::etat::APPAIRAGE_ALPN, ..b.contexte(Role::Repondeur, ID_A) };
        assert_eq!(motif(cote(tb, ctx).await), "mode", "{mode:?}");
        let mut recu = Vec::new();
        ta.read_to_end(&mut recu).await.unwrap();
        assert_eq!(recu, [&[T_REFUS, 0, 0, 0, 4], &b"mode"[..]].concat(), "{mode:?} : le refus, et rien d'autre");
    }
}

#[tokio::test]
async fn p5_appaires_seulement_refuse_les_autres_sauf_l_appairage() {
    let a = Cote::permanent("a");
    let mut b = Cote::permanent("b");
    b.politique.appaires_seulement = true;
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "appaires-seulement");
    assert_eq!(motif(ra), "refus-du-pair:appaires-seulement");
    let mut a = Cote::permanent("a");
    a.appairage = Some(secret(0x42));
    b.appairage = Some(secret(0x42));
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!((ok(ra).mode, ok(rb).mode), (Mode::Appairage, Mode::Appairage));
    let mut b = Cote::permanent("b").connait(ident("a")).psk(&[(2, 0x22)]);
    b.politique.appaires_seulement = true;
    let a = Cote::permanent("a").connait(ident("b")).psk(&[(2, 0x22)]);
    let (ra, rb) = executer(&a, &b).await;
    let _ = (ok(ra), ok(rb));
}

#[tokio::test]
async fn p5_coffre_verrouille_refuse_le_mode_identifie() {
    let a = Cote::permanent("a");
    let mut b = Cote::permanent("b");
    b.identite = None;
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(rb), "verrouille");
    assert_eq!(motif(ra), "refus-du-pair:verrouille");
}

#[tokio::test]
async fn p5_un_paquet_d_un_autre_identifiant_iroh_est_refuse() {
    // B présente un paquet émis pour ID_B alors que TLS a authentifié l'identifiant [9; 32].
    let a = Cote::permanent("a");
    let mut b = Cote::permanent("b");
    b.id = [9; 32];
    let (ra, rb) = executer_vers(&a, &b, [9; 32]).await;
    assert_eq!(motif(ra), "paquet-invalide");
    assert_eq!(motif(rb), "refus-du-pair:paquet-invalide");
}

#[tokio::test]
async fn p5_des_exporteurs_differents_trahissent_un_mitm_tls() {
    let a = Cote::permanent("a").connait(ident("b"));
    let mut b = Cote::permanent("b").connait(ident("a"));
    b.exporteur = exporteur(6);
    let (ra, rb) = executer(&a, &b).await;
    assert_eq!(motif(ra), "authentification");
    assert_eq!(motif(rb), "refus-du-pair:authentification");
    // En anonyme aussi : l'exporteur est la seule liaison, elle doit tenir.
    let a = Cote::ephemere([7; 32]);
    let mut b = Cote::permanent("b");
    b.exporteur = exporteur(6);
    let (ra, _) = executer(&a, &b).await;
    assert_eq!(motif(ra), "authentification");
}

/// Relais entre A et B qui altère un octet du premier message de type `cible` dans un sens.
/// Position négative : depuis la fin (-1 = dernier octet).
async fn relayer<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut de: R, mut vers: W, cible: Option<(u8, isize)>) {
    let mut fait = false;
    loop {
        let mut e = [0u8; 5];
        if de.read_exact(&mut e).await.is_err() {
            break;
        }
        let n = u32::from_be_bytes([e[1], e[2], e[3], e[4]]) as usize;
        let mut v = vec![0u8; n];
        if de.read_exact(&mut v).await.is_err() {
            break;
        }
        if let Some((t, i)) = cible {
            if !fait && e[0] == t && n > 0 {
                let pos = if i >= 0 { (i as usize).min(n - 1) } else { n.saturating_sub(i.unsigned_abs()) };
                v[pos] ^= 0x01;
                fait = true;
            }
        }
        if vers.write_all(&e).await.is_err() || vers.write_all(&v).await.is_err() {
            break;
        }
    }
    let _ = vers.shutdown().await;
}

async fn executer_altere(a: &Cote, b: &Cote, vers_r: Option<(u8, isize)>, vers_i: Option<(u8, isize)>) -> (Resultat, Resultat) {
    let (ta, ra_relais) = duplex(64 * 1024);
    let (tb, rb_relais) = duplex(64 * 1024);
    let (lire_a, ecrire_a) = split(ra_relais);
    let (lire_b, ecrire_b) = split(rb_relais);
    let (res_a, res_b, (), ()) = tokio::join!(
        cote(ta, a.contexte(Role::Initiateur, b.id)),
        cote(tb, b.contexte(Role::Repondeur, a.id)),
        relayer(lire_a, ecrire_b, vers_r),
        relayer(lire_b, ecrire_a, vers_i),
    );
    (res_a, res_b)
}

#[tokio::test]
async fn p5_toute_alteration_en_vol_fait_echouer_la_poignee() {
    let a = Cote::permanent("a");
    let b = Cote::permanent("b");
    // (sens, type, position) : SALUT (nonce), PAQUET (paquet puis clé McEliece), M1 (X25519,
    // FrodoKEM, McEliece), M2 (corps, signature, MAC), M3 (signature, MAC).
    let cas: &[(bool, u8, isize)] = &[
        (true, T_SALUT, 70),
        (false, T_SALUT, 70),
        (false, T_SALUT, 3),
        (true, T_PAQUET, 100),
        (true, T_PAQUET, 500_000),
        (false, T_PAQUET, 30_000),
        (true, T_M1, 10),
        (true, T_M1, 5_000),
        (true, T_M1, -1),
        (false, T_M2, 10),
        (false, T_M2, 25_000),
        (false, T_M2, -40),
        (false, T_M2, -1),
        (true, T_M3, 100),
        (true, T_M3, -1),
    ];
    for &(vers_r, t, i) in cas {
        let alteration = Some((t, i));
        let (ra, rb) = if vers_r { executer_altere(&a, &b, alteration, None).await } else { executer_altere(&a, &b, None, alteration).await };
        // L'initiateur conclut après avoir ENVOYÉ M3 : seule une altération de M3 peut le laisser
        // conclure, et le répondeur refuse alors.
        if t != T_M3 {
            assert!(ra.is_err(), "initiateur : altération acceptée (type {t}, octet {i})");
        }
        assert!(rb.is_err(), "répondeur : altération acceptée (type {t}, octet {i})");
    }
    // Sans altération, le même relais laisse passer.
    let (ra, rb) = executer_altere(&a, &b, None, None).await;
    memes_cles(&ok(ra), &ok(rb));
}

#[tokio::test]
async fn p5_trames_hostiles_refusees_sans_allocation() {
    let b = Cote::permanent("b");
    for (octets, attendu) in [
        (vec![99u8, 0, 0, 0, 0], "format"),
        (vec![T_SALUT, 0x7f, 0xff, 0xff, 0xff], "format"),
        (vec![T_M1, 0, 0, 0, 0], "format"),
        ([vec![T_SALUT, 0, 0, 0, 3], vec![2, 0, 0]].concat(), "version"),
        ([vec![T_SALUT, 0, 0, 0, 3], vec![VERSION, 9, 0]].concat(), "mode"),
        ([vec![T_SALUT, 0, 0, 0, 3], vec![VERSION, 0, 0]].concat(), "format"),
        // Un secret d'appairage de plus que ce que l'initiateur peut proposer.
        ([vec![T_SALUT, 0, 0, 0, 99 + 16 * (MAX_PSK_PROPOSES as u8 + 1)], vec![VERSION, 0], vec![0; 96], vec![MAX_PSK_PROPOSES as u8 + 1], vec![0; 16 * (MAX_PSK_PROPOSES + 1)]].concat(), "format"),
    ] {
        let (mut ta, tb) = duplex(64 * 1024);
        ta.write_all(&octets).await.unwrap();
        let res = cote(tb, b.contexte(Role::Repondeur, ID_A)).await;
        assert_eq!(motif(res), attendu, "trame {octets:?}");
        // Le refus a été envoyé au pair.
        let mut recu = Vec::new();
        let _ = ta.shutdown().await;
        let _ = ta.read_to_end(&mut recu).await;
        assert_eq!(recu.first(), Some(&T_REFUS));
    }
}

/// Octets que chaque côté envoie pendant une poignée de main réussie : (initiateur, répondeur).
async fn transcription(a: &Cote, b: &Cote) -> (Vec<u8>, Vec<u8>) {
    async fn copier<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut de: R, mut vers: W) -> Vec<u8> {
        let (mut tout, mut morceau) = (Vec::new(), vec![0u8; 64 * 1024]);
        loop {
            let n = de.read(&mut morceau).await.unwrap();
            if n == 0 {
                let _ = vers.shutdown().await;
                return tout;
            }
            tout.extend_from_slice(&morceau[..n]);
            let _ = vers.write_all(&morceau[..n]).await;
        }
    }
    let ((ta, ra), (tb, rb)) = (duplex(64 * 1024), duplex(64 * 1024));
    let ((lire_a, ecrire_a), (lire_b, ecrire_b)) = (split(ra), split(rb));
    let (res_a, res_b, de_a, de_b) = tokio::join!(
        cote(ta, a.contexte(Role::Initiateur, b.id)),
        cote(tb, b.contexte(Role::Repondeur, a.id)),
        copier(lire_a, ecrire_b),
        copier(lire_b, ecrire_a),
    );
    memes_cles(&ok(res_a), &ok(res_b));
    (de_a, de_b)
}

/// Les trames `[type][longueur][charge]` d'une transcription, entières.
fn trames(mut o: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    while !o.is_empty() {
        let (t, reste) = o.split_at(5 + u32::from_be_bytes(o[1..5].try_into().unwrap()) as usize);
        v.push(t);
        o = reste;
    }
    v
}

/// Tout ce que la poignée de main lit d'un pair, sur de vrais messages abîmés : chaque trame, chaque message,
/// le paquet d'identité, puis la poignée entière des deux côtés (lente, donc peu d'entrées).
#[tokio::test]
async fn c9_fuzz_poignee_de_main() {
    use crate::lecteurs::campagne;
    // `b` est l'identité de celui qui lit (`lecteurs::moi`), `a` son pair.
    let (a, b) = (Cote::permanent("a"), Cote::permanent("b"));
    let (i, _) = transcription(&a, &b).await;
    let (_, r) = transcription(&b, &a).await;
    let (i_anonyme, _) = transcription(&Cote::ephemere(ID_A), &b).await;
    let (_, r_anonyme) = transcription(&b, &Cote::ephemere(ID_A)).await;
    let types = |o: &[u8]| trames(o).iter().map(|t| t[0]).collect::<Vec<_>>();
    assert_eq!((types(&i), types(&r)), (vec![T_SALUT, T_PAQUET, T_M1, T_M3], vec![T_SALUT, T_PAQUET, T_M2]));
    assert_eq!((types(&i_anonyme), types(&r_anonyme)), (vec![T_SALUT, T_M1, T_M3], vec![T_SALUT, T_M2]));

    let n = |x: usize| x as u64;
    let bornes: Vec<u64> = [256, 1_200_000, 64 * 1024, 16 * 1024, MAX_CHAMP_KEM, TAILLE_MAX_PAQUET, mceliece::TAILLE_PUBLIQUE, sig::TAILLE_SIGNATURE, sig::TAILLE_SIGNATURE_RACINE]
        .iter()
        .flat_map(|&x| [n(x), n(x) + 1])
        .collect();
    let [salut_i, paquet, m1, m3] = trames(&i)[..] else { unreachable!() };
    let m2 = trames(&r)[2];
    // Le premier octet choisit la trame attendue ; un PAQUET n'est ici que son en-tête et son début.
    let refus = [&[T_REFUS, 0, 0, 0, 7][..], b"version"].concat();
    let attendues: Vec<Vec<u8>> = [(T_SALUT, salut_i), (T_PAQUET, &paquet[..300]), (T_M1, m1), (T_M2, m2), (T_M3, m3), (T_SALUT, &refus[..])]
        .iter()
        .map(|(t, trame)| [&[t - 1][..], trame].concat())
        .collect();
    campagne("poignee-trame", 0x72_65_73_08, &attendues, 20_000, &bornes);
    let trois_psk = Salut { mode: Mode::Identifie, h_mon: [1; 32], h_ton: [2; 32], nonce: [3; 32], psk: vec![[4; 16]; 3] }.encoder();
    campagne("poignee-salut", 0x72_65_73_09, &[salut_i[5..].to_vec(), trames(&i_anonyme)[0][5..].to_vec(), trois_psk], 100_000, &bornes);
    campagne("poignee-m1", 0x72_65_73_0a, &[m1[5..].to_vec(), trames(&i_anonyme)[1][5..].to_vec()], 100_000, &bornes);
    campagne("poignee-m2", 0x72_65_73_0b, &[m2[5..].to_vec(), trames(&r_anonyme)[1][5..].to_vec()], 100_000, &bornes);
    campagne("poignee-m3", 0x72_65_73_0c, &[m3[5..].to_vec(), trames(&i_anonyme)[2][5..].to_vec()], 100_000, &bornes);
    // Sans sa clé McEliece (tel quel, puis avec un octet de trop), puis entier (1 Mio : peu d'entrées).
    let sans_mceliece = paquet[5..].len() - mceliece::TAILLE_PUBLIQUE - 4;
    let seul = paquet[5..][..sans_mceliece].to_vec();
    let trop_long = [&(sans_mceliece as u32 - 4 + 1).to_be_bytes()[..], &seul[4..], &[0]].concat();
    campagne("paquet", 0x72_65_73_0d, &[seul, trop_long], 2_000, &bornes);
    campagne("paquet", 0x72_65_73_0e, &[paquet[5..].to_vec()], 100, &bornes);
    campagne("repondeur", 0x72_65_73_0f, &[i_anonyme, i], 100, &bornes);
    campagne("initiateur", 0x72_65_73_10, &[r_anonyme, r], 100, &bornes);
}

#[tokio::test]
async fn p5_le_delai_borne_la_poignee() {
    let b = Cote::permanent("b");
    let (_ta, tb) = duplex(1024);
    let (mut r, mut w) = split(tb);
    let res = negocier(&mut w, &mut r, &b.contexte(Role::Repondeur, ID_A), Duration::from_millis(200)).await;
    assert!(matches!(res, Err(ErreurPoignee::Delai)));
}

/// Pile engagée par le thread courant (Windows : les pages de pile sont engagées à la demande et
/// jamais rendues, c'est donc le maximum atteint depuis le début du thread).
#[cfg(windows)]
fn pile_engagee() -> usize {
    use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT};
    use windows_sys::Win32::System::Threading::GetCurrentThreadStackLimits;
    let (mut bas, mut haut) = (0usize, 0usize);
    // SAFETY : écrit deux usize ; VirtualQuery lit seulement l'état des pages de notre pile.
    unsafe { GetCurrentThreadStackLimits(&mut bas, &mut haut) };
    let (mut engage, mut adr) = (0usize, bas);
    while adr < haut {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let n = unsafe { VirtualQuery(adr as *const core::ffi::c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) };
        if n == 0 {
            break;
        }
        let fin = (mbi.BaseAddress as usize + mbi.RegionSize).min(haut);
        if mbi.State == MEM_COMMIT {
            engage += fin - adr;
        }
        adr = fin;
    }
    engage
}

/// Exécute `f` sur un thread neuf à très grande réserve et rend la pile qu'il a réellement engagée.
#[cfg(windows)]
fn pile_de<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> (T, usize) {
    std::thread::Builder::new().stack_size(256 << 20).spawn(move || (f(), pile_engagee())).unwrap().join().unwrap()
}

/// Garde-fou : une poignée de main tourne sur un thread tokio (2 Mio de pile). Un débordement tue
/// le processus (pas de panique rattrapable). Mesuré en build de développement, le pire cas.
#[cfg(windows)]
#[test]
fn p5_la_poignee_tient_dans_la_pile_d_un_thread_tokio() {
    let _ = (ident("a"), ident("b"));
    let ko = |n: usize| n / 1024;
    {
        use std::mem::size_of;
        let a = Cote::permanent("a");
        let ctx = a.contexte(Role::Initiateur, ID_B);
        let (ta, _tb) = duplex(16);
        let (mut r, mut w) = split(ta);
        let fut_i = initiateur(&mut w, &mut r, &ctx);
        eprintln!(
            "size_of : Paquet {} | CleVerification {} | PaquetPair {} | IdentitePq {} | frodo::Dechiffreur {} | mlkem::Dechiffreur {} | Connaissance {} | futur initiateur {}",
            size_of::<Paquet>(),
            size_of::<sig::CleVerification>(),
            size_of::<PaquetPair>(),
            size_of::<IdentitePq>(),
            size_of::<frodo::Dechiffreur>(),
            size_of::<mlkem::Dechiffreur>(),
            size_of::<Connaissance>(),
            std::mem::size_of_val(&fut_i)
        );
        assert!(size_of::<sig::CleVerification>() < 1024, "clé ML-DSA de nouveau en ligne ?");
        assert!(std::mem::size_of_val(&fut_i) < 16 * 1024, "futur de poignée trop gros");
        drop(fut_i);
    }
    let (_, vide) = pile_de(|| ());
    eprintln!("thread vide : {} Kio", ko(vide));
    let (_, p) = pile_de(|| mlkem::generer().1.len());
    eprintln!("ML-KEM generer : {} Kio", ko(p));
    let (_, p) = pile_de(|| frodo::generer().1.len());
    eprintln!("Frodo generer : {} Kio", ko(p));
    let (_, ek) = frodo::generer();
    let (_, p) = pile_de(move || frodo::encapsuler(&ek).is_some());
    eprintln!("Frodo encapsuler : {} Kio", ko(p));
    let (dk, ek) = frodo::generer();
    let (ct, _) = frodo::encapsuler(&ek).unwrap();
    let (_, p) = pile_de(move || dk.decapsuler(&ct).is_some());
    eprintln!("Frodo decapsuler : {} Kio", ko(p));
    let pk = Arc::<[u8]>::from(ident("b").mceliece_pk());
    let (_, p) = pile_de(move || mceliece::encapsuler(&pk).is_some());
    eprintln!("McEliece encapsuler : {} Kio", ko(p));
    let (ct, _) = mceliece::encapsuler(ident("b").mceliece_pk()).unwrap();
    let (_, p) = pile_de(move || ident("b").decapsuler_mceliece(&ct).is_some());
    eprintln!("McEliece decapsuler : {} Kio", ko(p));
    let (_, p) = pile_de(|| ident("a").signer("t", b"m"));
    eprintln!("ML-DSA + Ed25519 signer : {} Kio", ko(p));
    let s = ident("a").signer("t", b"m");
    let (_, p) = pile_de(move || ident("a").paquet().verification().verifier("t", b"m", &s));
    eprintln!("ML-DSA + Ed25519 verifier : {} Kio", ko(p));
    let o = ident("a").paquet().octets().to_vec();
    let (_, p) = pile_de(move || Paquet::decoder(&o).is_some());
    eprintln!("Paquet::decoder (SLH-DSA) : {} Kio", ko(p));
    // Les deux côtés d'une poignée de main identifiée complète, chacun sur son thread.
    let (ta, tb) = duplex(64 * 1024);
    let i = std::thread::spawn(move || {
        pile_de(move || {
            let a = Cote::permanent("a");
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(cote(ta, a.contexte(Role::Initiateur, ID_B))).is_ok()
        })
    });
    let (ok_r, pile_r) = pile_de(move || {
        let b = Cote::permanent("b");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(cote(tb, b.contexte(Role::Repondeur, ID_A))).is_ok()
    });
    let (ok_i, pile_i) = i.join().unwrap();
    assert!(ok_i && ok_r);
    eprintln!("poignee initiateur : {} Kio, repondeur : {} Kio", ko(pile_i), ko(pile_r));
    const PLAFOND: usize = 1024 * 1024;
    assert!(pile_i < PLAFOND && pile_r < PLAFOND, "poignée de main : plus de la moitié de la pile d'un thread tokio");
}

/// Chacun des sept secrets compte dans la clé de session et les clés de confirmation : une
/// régression qui en retirerait un DES DEUX côtés passerait tous les tests de bout en bout.
#[test]
fn p5_chaque_secret_compte_dans_la_cle_de_session() {
    let th2 = [3u8; 128];
    let base: [Vec<u8>; 7] = [vec![1; 32], vec![2; 32], vec![3; 32], vec![4; 32], vec![5; 32], vec![6; 32], vec![7; 64]];
    let calculer = |s: &[Vec<u8>; 7]| session(&th2, [&s[0], &s[1], &s[2], &s[3], &s[4], &s[5], &s[6]]);
    let reference = calculer(&base);
    for i in 0..7 {
        let mut s = base.clone();
        s[i][0] ^= 1;
        let autre = calculer(&s);
        assert!(!autre.k.egal(&reference.k), "le secret n°{i} ne compte pas dans la clé");
        assert!(!autre.conf_r.egal(&reference.conf_r) && !autre.conf_i.egal(&reference.conf_i));
        // Absent (chaîne vide) ≠ présent : le mode anonyme ne se confond pas avec un autre.
        let mut s = base.clone();
        s[i].clear();
        assert!(!calculer(&s).k.egal(&reference.k), "secret n°{i} vide");
    }
    assert!(!session(&[4u8; 128], [&base[0], &base[1], &base[2], &base[3], &base[4], &base[5], &base[6]]).k.egal(&reference.k), "la transcription compte");
    assert!(!reference.conf_r.egal(&reference.conf_i), "confirmations séparées par rôle");
}
