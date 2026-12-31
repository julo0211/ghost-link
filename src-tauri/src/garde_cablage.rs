//! Garde de câblage, exécutée à chaque `cargo test`. L'accueil des sessions et des groupes, le démarrage du
//! réseau, `main` et quelques commandes ne tournent que dans l'application lancée : aucun test ne les joue.
//! Les contrôles qu'ils appellent ont leurs propres tests, sauf `couper_session`, qui demande elle aussi
//! l'application ; ici, on lit la source pour savoir s'ils y sont toujours appelés, et dans l'ordre.
//! `run_conn` et `send_file` ont en plus leurs essais, sur de vraies liaisons (`net.rs`) : ils ne voient pas tout
//! ce qui est lu ici, une annulation pendant la relecture d'un fichier par exemple.
//!
//! Un test qui tombe dit quelle garantie n'est plus tenue, et par quel code elle l'était. Si le code a
//! seulement changé de forme, c'est la liste ci-dessous qu'il faut mettre à jour, en connaissance de cause.
//! La mise en page ne compte pas : espaces, retours à la ligne, virgules finales, lignes de commentaire.

/// Le début d'une fonction (ou d'un `impl`), puis ses contrôles dans l'ordre : le code, et ce qu'il garantit.
type Cablage = (&'static str, &'static [(&'static str, &'static str)]);

const RESEAU: &[Cablage] = &[
    (
        "impl ProtocolHandler for Ghost {",
        &[
            (
                "if refuser_session(&self.app, &self.settings, &self.securite, &connection) { return Ok(()); }",
                "« amis uniquement » et le coffre verrouillé filtrent les sessions, avant toute autre chose",
            ),
            (
                "self.securite.accueillir(&self.app, connection, ALPN, self.id_local, self.eph, PremierContact::ApresAccord)",
                "l'identité d'un inconnu n'est pas retenue avant l'accord de l'utilisateur",
            ),
            ("let parti = async { lien.closed().await; };", "la demande d'un pair qui raccroche se retire de l'écran"),
            ("demander_l_accord(&self.app, &self.incoming, &peer, issue.mode.nom(), parti).await", "l'utilisateur accepte chaque session"),
            (
                r#"if accepte != Some(true) { lien.close(0u32.into(), if accepte.is_some() { b"refused" } else { b"busy" }); return Ok(()); }"#,
                "sans l'accord de l'utilisateur, la session n'ouvre pas",
            ),
            (
                r#"if !self.securite.retenir_accepte(&self.app, pair, &issue).await { lien.close(0u32.into(), b"tunnel:cle-changee"); return Ok(()); }"#,
                "l'accord ne vaut que pour l'identité que la bannière a montrée",
            ),
            (
                "if reparti(&self.app, &self.securite, &lien) || refuser_non_appaire(&self.app, &self.securite, &lien).await { return Ok(()); }",
                "un pair reparti ne remplace pas la session en cours, et « appairés seulement » vaut même allumé pendant l'attente",
            ),
            ("run_conn(", "la session n'ouvre qu'après tous ces contrôles"),
        ],
    ),
    (
        "impl ProtocolHandler for GroupHandler {",
        &[
            ("if self.settings.refuser(&connection, true).is_some() { return Ok(()); }", "le maillage de groupe n'accepte que des amis, coffre ouvert"),
            (
                r#"if issue.mode != Mode::Identifie { lien.close(0u32.into(), b"tunnel:mode"); return Ok(()); }"#,
                "le maillage n'admet que des identités vérifiées",
            ),
            (
                "match admettre_membre(&self.securite, &self.settings, &self.mesh, &peer, &lien, false, &self.me).await {",
                "l'amitié et « appairés seulement » sont relus après la poignée de main",
            ),
            ("run_mesh_conn(", "le lien ne sert qu'après tous ces contrôles"),
        ],
    ),
    (
        "async fn run_conn(",
        &[
            (
                "if !offre.conclure(reponse, offre_retiree(&lien, &mut recv), &mut send).await { let _ = send.shutdown().await; return; }",
                "un fichier n'est reçu qu'accepté, et son offre se retire si l'expéditeur s'en va",
            ),
            ("cancel.store(false, Ordering::SeqCst);", "l'annulation d'un transfert n'est levée que par l'accord donné au suivant, pas par le pair"),
            (
                "let arrive = attendre_les_octets(&inb, &lien, &mut recv, &cancel,",
                "« Annuler », un expéditeur qui renonce et une liaison coupée arrêtent la réception",
            ),
            ("inbounds.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);", "un transfert fini est oublié : ses octets en trop ne vont nulle part"),
            (
                "verifier_le_recu(&provisoire, &name, &hash, &cancel, relecture).await",
                "un fichier n'est gardé, et ne prend son nom, que relu ; « Annuler » arrête aussi cette relecture",
            ),
            (r#""motw": marque,"#, "l'utilisateur sait si la marque « venu d'Internet » n'a pas pu être posée"),
            ("let (ev, donnees) = fin_sans_fichier(&name, raison);", "l'utilisateur apprend pourquoi le fichier n'est pas arrivé"),
        ],
    ),
    (
        "async fn recv_gfile<",
        &[(r#""motw": marque,"#, "au groupe aussi, l'utilisateur sait si la marque « venu d'Internet » n'a pas pu être posée")],
    ),
    (
        "pub async fn send_file(",
        &[
            ("refuser_fichier_de_masque(path).await?;", "une moitié de masque ne passe jamais par le réseau"),
            ("attendre_l_accord(&mut recv).await", "l'offre attend la réponse du pair"),
            (
                "if let Err(e) = sauf_annulation(send_cancel, accord).await { send.reset(0u32.into()); return Err(e); }",
                "rien ne part sans cet accord, et « Annuler » retire l'offre chez lui",
            ),
            ("send_one_part(", "les octets ne partent qu'ensuite"),
            (
                "let donnee = sauf_annulation(send_cancel, empreinte.donner(&mut send, avance));",
                "« Annuler » arrête aussi le calcul de l'empreinte, et l'interface le sait",
            ),
            (
                "if let Err(e) = clore(&mut send, send_cancel).await { send.reset(0u32.into()); return Err(e); }",
                "le pair sait que tout est parti, et « Annuler » vaut encore s'il n'absorbe plus rien",
            ),
        ],
    ),
    (
        "fn prendre_son_nom(",
        &[("match crate::crypto::coffre::renommer_sans_remplacer(provisoire, &dest) {", "aucun fichier vide ne réserve le nom : fermée à ce moment, l'application le laisserait")],
    ),
    (
        "pub async fn start(",
        &[
            ("startup_notices.extend(avis_dossier);", "l'utilisateur apprend que son dossier de réception a été écarté, ou n'a pas pu être relu"),
            ("if dossier.is_some() { poser_dossier_en_memoire(&settings, dossier); }", "les fichiers reçus vont dans le dossier choisi"),
            (
                r#"acces_au_demarrage(&settings, securite.etat().await != "absent", &access_path());"#,
                "avec un coffre, l'accès est fermé à tous jusqu'à son ouverture",
            ),
            ("startup_notices.extend(avis);", "l'utilisateur apprend que son identité a été mise de côté, ou n'est que temporaire"),
            ("build_router(&perm,", "personne n'est accueilli avant que l'accès soit réglé"),
        ],
    ),
    (
        "pub async fn connect(",
        &[
            (
                "let ep = if is_friend { net.perm.clone() } else { net.eph.lock().await.endpoint.clone() };",
                "un inconnu ne voit que le code du moment, jamais le code permanent",
            ),
            (
                "let allumages = net.securite.appaires_allumages();",
                "lu avant de composer : « appairés seulement » allumé pendant l'appel le ferme, déjà allumé non",
            ),
            ("composer_quic(&ep,", "la connexion part bien de l'identité choisie"),
            ("Some(allumages)).await", "la session sait que c'est l'utilisateur qui a appelé, et depuis quand"),
        ],
    ),
    (
        "async fn diffuser_image(",
        &[("flux.recue().await", "une image que l'application d'un membre a refusée n'est pas dite reçue")],
    ),
    (
        "async fn envoyer_aux_membres(",
        &[("taille_lisible(a_lire.chemin()).await?", "un fichier que ce PC ne peut pas lire n'est proposé à personne")],
    ),
    (
        "async fn send_one_gfile(",
        &[(
            "tout_est_parti(tasks, empreinte.donner(&mut send, |_| {})).await",
            "au groupe aussi, un envoi perdu pendant le calcul de l'empreinte s'arrête aussitôt",
        )],
    ),
];

const APPLICATION: &[Cablage] = &[
    (
        "fn main() {",
        &[
            ("plantage::exclure_le_tas_des_rapports();", "les rapports de plantage de Windows ne copient pas le tas, où passent des clés"),
            ("webview::ecarter_l_environnement();", "aucune variable d'environnement ne choisit la WebView ni son profil"),
            ("tauri::Builder::default()", "Tauri, qui cherche la WebView dès sa construction, ne vient qu'après"),
            (
                "if chargement.event() == tauri::webview::PageLoadEvent::Started { couper_session(webview.app_handle()); }",
                "une page rechargée ne laisse pas un appel, micro ouvert, sans bouton pour l'arrêter",
            ),
            ("let (reglages, avis_reglages) = reglages::au_demarrage(&reglages::chemin());", "les réglages appliqués sont ceux que l'utilisateur a choisis"),
            ("tunnel::cadence::regler_couverture(reglages.couverture);", "la couverture choisie vaut dès le premier lien"),
            ("net::regler_sans_relais(reglages.sans_relais);", "le mode « sans relais » choisi vaut dès le premier point d'accès"),
            ("net::start(handle)", "le réseau ne démarre qu'une fois ces réglages posés"),
            ("net.startup_notices.extend(captures::regler(&w, reglages.anti_capture).err());", "le choix sur les captures d'écran s'applique, ou son refus se dit"),
            (
                "dire_le_refus_de_verrou(crypto::memoire::premier_refus(), &page.0, dire).await;",
                "l'utilisateur apprend que des clés vivent hors des pages verrouillées",
            ),
        ],
    ),
    (
        "async fn send_file(",
        &[
            ("state.send_cancel.store(false, Ordering::SeqCst);", "un « Annuler » cliqué pendant que le disque se réveille n'est pas effacé"),
            ("fichier_a_envoyer(&path, deposes.inner(),", "seul part un fichier que l'utilisateur a désigné, et le disque n'est lu qu'ensuite"),
        ],
    ),
    (
        "fn startup_notices(",
        &[
            ("page.0.notify_one();", "l'avis sur les pages verrouillées est redit à une page rechargée"),
            ("state.securite.page_neuve();", "un refus de groupe déjà dit est redit à une page rechargée"),
        ],
    ),
    (
        "async fn set_appaires_seulement(",
        &[
            ("state.securite.set_appaires_seulement(on).await?;", "le réglage vaut avant qu'on trie les liens ouverts"),
            ("net::couper_les_non_appaires(&state.mesh, &state.slot, &state.securite).await", "« appairés seulement » ferme aussi les liens déjà ouverts"),
        ],
    ),
    (
        "async fn set_friends(",
        &[
            ("net::regler_acces(&state.settings, &state.securite, &net::chemin_acces(), None, Some(codes)).await", "la liste d'amis change avant qu'on trie les liens ouverts"),
            ("net::couper_maillage_non_amis(state.inner());", "un ami retiré perd aussi son lien de groupe ouvert"),
        ],
    ),
    (
        "async fn coffre_creer(",
        &[
            ("activer_masques(&app, state.inner()).await", "les masques et la session ouverte coffre fermé sont vus dès la création"),
            ("net::acces_vers_le_coffre(&state.settings, &state.securite, &net::chemin_acces()).await", "la liste d'amis entre dans le coffre créé et quitte le disque"),
        ],
    ),
    (
        "async fn coffre_ouvrir(",
        &[
            ("activer_masques(&app, state.inner()).await", "les masques et la session ouverte coffre fermé sont vus dès l'ouverture"),
            ("net::acces_apres_ouverture(&state.settings, &state.securite, &net::chemin_acces()).await", "l'accès gardé par le coffre s'applique dès l'ouverture"),
        ],
    ),
    (
        "async fn activer_masques(",
        &[(
            "if let Some(pair) = net::fermer_session_anonyme(&net.slot, &net.securite).await {",
            "une session ouverte coffre fermé, sans identité vérifiée, ne continue pas",
        )],
    ),
];

/// Le code sans sa mise en page. rustfmt ajoute une virgule finale quand il coupe une liste d'arguments.
fn code_seul(source: &str) -> String {
    let code = source.lines().filter(|l| !l.trim_start().starts_with("//"));
    let code: String = code.flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    code.replace(",)", ")")
}

/// Ce qui n'est plus branché, en clair ; vide si chaque contrôle est là, après le précédent.
fn garanties_perdues(source: &str, cablages: &[Cablage]) -> String {
    let source = source.replace("\r\n", "\n");
    let mut dits = String::new();
    for (fonction, controles) in cablages {
        let Some(debut) = source.find(&format!("\n{fonction}")) else {
            dits += &format!("« {fonction} » est introuvable : ses contrôles ne sont plus vérifiés.\n");
            continue;
        };
        let corps = &source[debut + 1..];
        let corps = code_seul(&corps[..corps.find("\n}").unwrap_or(corps.len())]);
        let mut ici = 0;
        for (code, garantie) in *controles {
            let attendu = code_seul(code);
            if let Some(i) = corps[ici..].find(&attendu) {
                ici += i + attendu.len();
            } else {
                let quoi = if corps.contains(&attendu) { "n'est plus à sa place" } else { "a disparu" };
                dits += &format!("« {fonction} » : {garantie}. Ce code {quoi} :\n    {code}\n");
            }
        }
    }
    dits
}

#[test]
fn l_accueil_et_le_demarrage_du_reseau_gardent_leurs_controles() {
    let perdues = garanties_perdues(include_str!("net.rs"), RESEAU);
    assert!(perdues.is_empty(), "net.rs ne garantit plus :\n{perdues}");
}

#[test]
fn les_protections_de_l_application_restent_branchees() {
    let perdues = garanties_perdues(include_str!("main.rs"), APPLICATION);
    assert!(perdues.is_empty(), "main.rs ne garantit plus :\n{perdues}");
}

/// La garde elle-même : un contrôle retiré, ignoré, mis en commentaire ou déplacé se voit et se nomme ; un
/// reformatage ne fait rien tomber.
#[test]
fn la_garde_voit_un_controle_retire_ou_deplace_pas_un_reformatage() {
    const PORTE: &[Cablage] = &[("fn ouvrir(", &[("if refuser(a, b) { return; }", "les inconnus sont refusés"), ("servir(a);", "on ne sert qu'ensuite")])];
    let perdues = |corps: &str| garanties_perdues(&format!("//\nfn ouvrir() {{\n{corps}\n}}\n\nfn autre() {{\n    if refuser(a, b) {{ return; }}\n    servir(a);\n}}\n"), PORTE);
    assert_eq!(perdues("    if refuser(a, b) { return; }\n    autre();\n    servir(a);"), "");
    assert_eq!(perdues("    if refuser(\r\n        a,\r\n        // le pair\r\n        b,\r\n    ) {\r\n        return;\r\n    }\r\n    servir(a);"), "");
    for (corps, dit) in [
        ("    servir(a);", "les inconnus sont refusés. Ce code a disparu"),
        ("    let _ = refuser(a, b);\n    servir(a);", "les inconnus sont refusés. Ce code a disparu"),
        ("    // if refuser(a, b) { return; }\n    servir(a);", "les inconnus sont refusés. Ce code a disparu"),
        ("    servir(a);\n    if refuser(a, b) { return; }", "on ne sert qu'ensuite. Ce code n'est plus à sa place"),
    ] {
        assert!(perdues(corps).contains(dit), "{corps}\n{}", perdues(corps));
    }
    assert!(garanties_perdues("fn renommee() {}\n", PORTE).contains("introuvable"));
}
