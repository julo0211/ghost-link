# Tunnel ghost link v1 (couches 2, 3, 4, 6 et 8)

Référence du protocole implémenté dans `src-tauri/src/tunnel/` et `src-tauri/src/crypto/`.
Toute modification du format casse l'interopérabilité : nouvelle version, nouvelle ALPN. Exception
tant que le lot n'est pas publié : les couches 3 et 6 ont changé le format (époque en tête des
flux, bourrage des enregistrements, cellules) sous la même ALPN `/1` ; toutes les machines d'un test
doivent avoir exactement la même build. Ce que la couche 6 cache et ne cache pas : `trafic-v1.md`.

## But

Une seule clé de session, dérivée de TOUS les secrets ci-dessous ; elle reste secrète tant qu'UN
seul d'entre eux tient :

| Secret | Hypothèse |
|---|---|
| secret d'appairage échangé en personne (256 bits), qui avance à chaque session | aucune (canal physique) |
| X25519 éphémère | logarithme discret (courbes) |
| ML-KEM-1024 éphémère | réseaux modulaires (MLWE) |
| FrodoKEM-1344-SHAKE éphémère | réseaux non structurés (LWE) |
| Classic McEliece 6688128, dans les deux sens, vers la clé STATIQUE de chacun | codes de Goppa |
| exporteur TLS de la connexion QUIC (couche 1, X25519MLKEM768) | lie le tunnel à CETTE connexion |

L'authentification exige, en plus du secret d'appairage s'il existe : la signature Ed25519 ET
ML-DSA-87 de chaque pair sur la transcription, ses clés certifiées par sa racine SLH-DSA-SHA2-256s
épinglée, et la capacité de décapsuler McEliece (clé statique).

## ALPN

| ALPN | Rôle | Servie sur |
|---|---|---|
| `ghost-link/file/1` | session 1-à-1 | identité permanente et éphémère |
| `ghost-link/group/1` | maillage de groupe, mode identifié exigé | identité permanente seulement |
| `ghost-link/appairage/1` | appairage en personne, tout autre mode refusé dès le SALUT, puis fermeture par celui qui affiche le code | identité permanente seulement |
| `ghost-link/presence/0` | présence, aucune donnée, hors tunnel | les deux |

Les versions `/0` de `file` et `group` (sans tunnel) ne sont plus servies. La dernière version
publiée sans ce lot est la 0.38.x : elle ne sert que `file/0`, `group/0` et `presence/0`, et ne
partage donc plus avec cette version que la présence. Aucune session ni aucun lien de groupe ne
passe entre elles, dans aucun sens. (Aucune 0.39 sans tunnel n'a été publiée : le lot est la
0.39.0.) Divergence volontaire avec 0.38 : `group` n'est plus servie sur l'identité éphémère (un
groupe n'a de sens qu'entre identités épinglées).

Sur la présence, seul ALPN commun, l'échange de clés TLS retombe sur X25519 face à une 0.38 (elle
n'offre pas l'hybride), sans HelloRetryRequest, qu'un client iroh 0.98 ne supporte pas (tests
`t1_` de `net.rs`). La présence ne porte aucune donnée. Entre deux pairs de cette version,
l'échange est toujours X25519MLKEM768 ; un échange classique sur `/1` ne peut venir que d'un
client modifié, et l'interface le signale (`ghost-tls`).

Composer un pair d'une autre version échoue dans la poignée de main TLS, de deux façons :

- un pair de la même génération d'iroh (1.x) répond par l'alerte 120 (`no_application_protocol`) ;
  `net::version_incompatible` la reconnaît à son code QUIC (`0x100 | 120`, jamais au texte) ;
- un vrai 0.38 (iroh 0.98) ne renvoie RIEN à notre ClientHello post-quantique, qui tient sur deux
  paquets (mesuré le 2026-12-19, en direct et par relais). `net::composer_alpn` lance donc, sur la
  fin du délai de composition (30 s pour une session, 8 s pour un groupe), une sonde de présence
  vers le même pair, en parallèle de la composition qui continue : toutes les versions servent la
  présence. Qu'elle réponde prouve seulement que le pair est là MAINTENANT : un ami à jour qui
  vient de lancer ou de relancer son appli (nouvelle adresse), ou dont le premier contact est lent,
  y répond aussi. Le pair est alors recomposé sur le protocole d'origine, au plus 3 s
  (`RECOMPOSITION`) : si cela passe, on garde cette connexion ; seule une recomposition restée
  muette donne « sa version est sans doute plus ancienne ». Personne ne répond : l'échec tombe au
  bout du délai annoncé, pas plus tard. Avec un vrai 0.38, le verdict arrive vers 28 s pour une
  session et 7 s pour un groupe (sonde 5 s puis 4 s avant la fin, recomposition de 3 s), au plus
  délai + 3 s si la présence répond tard.

La session 1-à-1 le dit dans `#connStatus`, au lieu de « pair hors ligne » ; le maillage, qui
compose en tâche de fond, par un `ghost-tunnel-refus` de motif `version-incompatible`, dit une fois par
membre comme tout refus de groupe (voir « Interface », plus bas), sans prendre la fenêtre de 10 s des
refus du tunnel ; un membre simplement hors ligne reste silencieux. L'alerte 120 sur un groupe ou un
appairage a une autre cause, que le texte nomme : l'ami a été enregistré sous son code du moment,
dont l'identité éphémère ne sert que la session et la présence. L'appairage (15 s) reconnaît
l'alerte 120 et, sans réponse, rappelle que l'appli d'en face doit être ouverte et à jour. Dans
l'autre sens (une 0.38 qui compose cette version), la connexion meurt dans iroh avant tout code
applicatif : rien n'arrive à notre interface, l'ancien client affiche sa propre erreur.

## Identité post-quantique (`crypto/identite.rs`)

- Racine SLH-DSA-SHA2-256s : rarement utilisée, certifie le paquet de clés.
- Clé de signature : Ed25519 + ML-DSA-87 (graines de 32 octets).
- Clé McEliece 6688128 statique (clé publique de 1 044 992 octets).
- **Paquet** (public) : `GLPAQUET`, version, identifiant iroh permanent (32), racine publique (64),
  clé de vérification (32 + 2592), empreinte de la clé McEliece (32), date (u64), puis la
  signature SLH-DSA de tout ce qui précède. La clé McEliece voyage à côté, vérifiée par son
  empreinte. Si l'identifiant iroh permanent change (identité iroh recréée), le paquet est
  ré-émis à l'ouverture du coffre : même racine, même empreinte.
- **Empreinte d'identité** (couche 8, 256 bits) : les 32 premiers octets de
  `empreinte(["identite/v1", racine publique])` (SHA-512 ‖ SHA3-512). Elle ne change que si la
  racine change.

## Poignée de main (`tunnel/poignee.rs`)

Sur le premier flux bidirectionnel, ouvert par celui qui compose (I). Trame : `[type u8][longueur
u32 BE][charge]`, longueur bornée par type AVANT allocation ; une trame d'un autre type que celui
attendu, REFUS excepté, est refusée sans en lire la suite. Délai global : 30 s, ouverture du flux
comprise.

```
I → R  SALUT   version, mode (identifié | anonyme | appairage), h(mon paquet),
               h(ton paquet connu), nonce, identifiants des secrets d'appairage proposés (≤ 4)
R → I  SALUT   version, mode, h(mon paquet), h(ton paquet connu), nonce,
               identifiant du secret retenu (0 ou 1)                    (ou REFUS motif)
I → R  PAQUET  si R ne connaît pas le paquet de I            ┐ dans cet ordre,
R → I  PAQUET  si I ne connaît pas le paquet de R            ┘ jamais simultanés
I → R  M1      X25519, ML-KEM ek, FrodoKEM pk, McEliece ct → R
R → I  M2      X25519, ML-KEM ct, FrodoKEM ct, McEliece ct → I, signature R, MAC R
I → R  M3      signature I, MAC I
```

- **Identifiant d'un secret d'appairage** : 16 premiers octets de
  `mac("tunnel/v1/psk-id", secret)`. Il ne révèle rien du secret et ne dit pas son époque.
- **Transcription** : chaque message compte par `empreinte([type, charge])` ; `th` =
  `empreinte(["tunnel/v1/transcription", ALPN, id iroh de I, id iroh de R, messages…])`.
- **Clé de session** (64 o) : `combiner("tunnel/v1/session", [th jusqu'au corps de M2],
  [X25519, ML-KEM, FrodoKEM, McEliece→R, McEliece→I, PSK, exporteur TLS])`. Secret absent (pas de
  PSK, anonyme) = chaîne vide, encodée avec sa longueur.
- **Signatures** : R signe `th` (corps de M2) ; I signe `th` (M2 complet). Signature hybride :
  les deux doivent être valides.
- **MAC** : HMAC (SHA-512 et SHA3-512, combinés) sous une clé de confirmation dérivée de la clé de
  session, sur `th` ‖ signature. Comparés à temps constant.
- **Secrets de session** (dérivés de la clé de session et du `th` final) : la racine `R0` du
  ratchet (couche 3), d'où dérivent les clés de trafic de chaque époque ; un exporteur de 64 o
  (secret propre à cette session ; aucun usage aujourd'hui : le masque jetable de la couche 5 ne
  dépend d'aucun secret du tunnel) ; le PSK suivant.

Mode **anonyme** (une extrémité sur son identité éphémère) : pas de paquet, pas de McEliece, pas
de signature (champs vides, exigés vides), pas de PSK ; X25519 + ML-KEM + FrodoKEM + exporteur,
confirmés par MAC. Un pair épinglé ne peut JAMAIS être joint en anonyme. Transitions acceptées
par I : identifié → identifié ou anonyme (R éphémère), appairage → appairage, anonyme → anonyme.

**Motifs de refus** (fermeture `tunnel:<motif>`, ou `tunnel-refuse` quand le pair a déjà refusé) :
`version`, `format`, `mode`, `verrouille` (coffre fermé), `retrogradation`, `appaires-seulement`,
`appairage-non-attendu`, `code-incorrect`, `appairage-desynchronise`, `appairage-inconnu`,
`appairage-impossible` (appairage vers une identité éphémère), `cle-changee`, `paquet-invalide`,
`authentification`, `exporteur`, `croise` (voir « Une poignée de main à la fois ») ; `masque`,
posé APRÈS le tunnel par la couche 5 (trop de messages sous masque altérés, refusés ou restés sans
réponse sur ce lien : `masque-v1.md`), comme `appaires-seulement` quand cette option s'allume alors que
le lien est ouvert ; localement
`delai`, `tour-occupe` (nos propres poignées de main avec ce pair occupent son tour : il n'a pas été
composé), `reparti` (il a raccroché entre l'accord de l'utilisateur et l'ouverture de la session) et
les erreurs d'E/S. Les refus posés AVANT le tunnel par `net.rs` (`not-a-friend`,
`busy`, `rate-limited`) et après lui (`refused`, `busy`) sont des fermetures sans préfixe :
`lien::motif_du_pair` les reconnaît aussi (`MOTIFS_HORS_TUNNEL`). Tant qu'un coffre existe sans être
ouvert, la liste d'amis est fermée avec lui : `net.rs` refuse alors toute demande de session ou de
groupe, d'un ami ou non, avec `tunnel:verrouille` et non `not-a-friend` (`Settings::refuser`).
Chaque motif a une explication en français (`tunnel::etat::expliquer`, testée motif par motif),
affichée dans l'interface ; un croisement perdu (`croise`) ne l'est que si la seconde tentative
échoue aussi (voir plus bas).
Quatre motifs changent de sens selon qui refuse et ont un texte propre quand c'est le PAIR qui les
pose (`etat::expliquer_du_pair`) : `cle-changee` reçu signifie que c'est NOTRE clé que le pair ne
reconnaît plus, `verrouille` reçu que c'est SON coffre qui est fermé, `appaires-seulement` reçu que
c'est LUI qui n'accepte que ses amis appairés, `retrogradation` reçu qu'il attendait notre secret
d'appairage.

**Pile** : les fils tokio ont 2 Mio de pile. Les gros types (clé de vérification ML-DSA-87 :
74 Kio en ligne) sont en boîte ; la génération McEliece tourne sur un fil de 32 Mio, celle de
l'identité et Argon2id sur un fil de 64 Mio. Un test borne la pile d'une poignée de main.

**Secrets laissés dans la pile** : classic-mceliece-rust laisse des copies du secret partagé
McEliece dans la pile qu'il libère (une après l'encapsulation, une après la décapsulation, mesuré
en release), hors de portée de son option `zeroize` ; celle de sha3 0.10, qu'il emploie, en
laisse davantage et reste coupée. `kem::mceliece` fait le calcul dans une fonction jamais
inlinée, puis écrase 64 Kio de pile à la même profondeur. C'est une atténuation au mieux, pas
une garantie : elle dépend du code machine produit et ne couvre ni les registres sauvés ailleurs
ni ce que le système aurait déjà paginé. Mesure (pas une porte) : test ignoré
`t19_mceliece_pile_apres_le_calcul`, à lancer en `--release` (0 copie après chaque appel le
2026-12-20, contre 1 sans le lavage).

## Épinglage et appairage (couche 8)

- Premier contact identifié : la racine du pair est épinglée (TOFU), statut **épinglé, non
  appairé** (orange). Un pair INCONNU qui nous joint n'est épinglé qu'une fois sa demande acceptée
  dans la bannière (`PremierContact::ApresAccord`) : une demande refusée ou ignorée n'écrit rien dans
  le coffre. Au plus 1 024 pairs. Une racine différente ensuite = **clé changée** : connexion refusée
  (`cle-changee`), l'interface montre l'ancienne et la nouvelle empreinte. L'utilisateur peut
  accepter la nouvelle clé après comparaison des empreintes en personne (une voix s'imite) : nouvelle
  épingle, secrets d'appairage effacés (il faut se ré-appairer). L'accord vaut pour l'empreinte AFFICHÉE, transmise avec lui
  (`accepter_nouvelle_cle`) : si le pair a présenté une autre clé pendant la comparaison, rien n'est
  accepté, et la bannière montre la nouvelle empreinte à comparer. L'appairage en personne remplace
  aussi l'épingle.
- **Clé changée chez un ami appairé** : pas de bannière « clé changée », et c'est voulu. Le
  composeur propose ses secrets d'appairage dans SALUT ; le pair qui a recréé son coffre n'en a
  plus et refuse avant tout échange de paquet (`appairage-inconnu`), et dans l'autre sens le
  côté appairé refuse un SALUT sans secret (`retrogradation`). Les deux textes nomment le cas
  légitime (coffre recréé, réinstallation) et demandent de refaire l'appairage en personne, qui
  remplace l'épingle (« Sa clé précédente a été remplacée par celle-ci »). Accepter la nouvelle
  clé à distance ferait retomber un ami appairé au rang d'épinglé sur la seule foi du réseau :
  quelqu'un qui détiendrait la clé iroh du pair sans son coffre pourrait alors provoquer la
  bannière et compter sur un clic.
- **Appairage en personne** : A affiche pour B un code de 56 symboles (Crockford base32, 14
  groupes de 4 : 256 bits de secret + 20 bits de contrôle ; casse, espaces, tirets, O/0 et I/L/1
  tolérés), valable 10 minutes et une fois. B le saisit ; la poignée de main en mode appairage (ALPN
  dédiée) utilise ce secret comme PSK d'époque 0 : réussie, les deux épinglent le paquet de
  l'autre, statut **appairé** (vert), et gardent `S(1)`. Aucun contrôle d'accès ne précède cette
  ALPN et tout ce qui y réussit est retenu : le répondeur y refuse tout autre mode dès le SALUT
  (`mode`), avant l'échange des paquets. C'est A qui ferme, dès qu'il a conclu : le dernier message, M3,
  vient de B, et fermer une connexion QUIC jette ce qui n'est pas encore remis. La raison `appaire` dit
  l'appairage RETENU. B attend cette fermeture, 15 s au plus ; sans `appaire` (connexion perdue, refus
  tardif, coffre de A qui n'a rien pu retenir), il lit que l'appairage est enregistré chez lui mais que A
  ne l'a pas confirmé, et quoi vérifier. Un côté dont le coffre n'a rien pu retenir (écriture impossible,
  trousseau plein) annonce un échec et sa cause, et le code qu'il affichait reste valable : on
  recommence avec lui. A ferme alors sans raison : avec `appaire`, B annonçait un appairage réussi que la
  session suivante démentait (`appairage-inconnu`).
- **PSK qui avance** : après chaque session, `S' = KDF(clé de session)` (le PSK utilisé et les
  KEM de la session y entrent). Règles (`tunnel/appairage.rs`) :
  - chaque côté garde au plus 4 secrets par pair ; I les propose TOUS ;
  - R retient le secret commun de plus grande époque, à égalité le plus petit identifiant
    (`poignee::choisir_psk`) : le choix ne dépend que de l'intersection des deux listes, donc deux
    sessions démarrées sur le même état retiennent le même secret, dans un sens comme dans
    l'autre ;
  - après une session qui a utilisé `U` et dérivé `N` : `[N, U, autres par époque décroissante]`,
    sans ceux d'époque inférieure à celle de `U`. `U` est réinséré depuis la copie portée par
    l'issue, même si une session concurrente l'avait évincé ;
  - une session conclue en retard (son `U` est plus ancien que l'ancre, le secret utilisé par une
    session conclue depuis) ne déplace ni la tête ni l'ancre ;
  - une seule poignée de main à la fois par pair, dans les deux sens, enregistrement du coffre
    compris (voir ci-dessous) ;
  - l'état en mémoire ne devance jamais le disque : si le coffre ne peut pas être réécrit,
    l'entrée du pair est restaurée (une session conclue d'un seul côté est tolérée, un état perdu
    au redémarrage après avoir servi ne l'est pas).
  Pourquoi les deux côtés gardent un secret commun : un côté qui conclut garde `U` (commun au
  début de la session), un côté qui ne conclut pas n'a rien changé. Vérifié par deux simulations
  (pertes aléatoires de M3, longues séries de pertes d'un côté, conclusions dans un ordre
  quelconque) : pas à pas (200 graines × 400 pas, 1 à 3 sessions concurrentes) et entrelacée
  (sessions qui démarrent pendant qu'une autre n'est conclue que d'un côté).
- **Une poignée de main à la fois** (`tunnel/etat.rs`, `Pupitre` et `Tour`). La règle des PSK ne
  tolère pas un nombre quelconque de sessions concurrentes : la simulation entrelacée
  (`simuler_sessions_entrelacees`, 120 graines × 3000 événements) désynchronise 0 graine sur 120
  avec 1 ou 2 sessions en vol, 6 avec 3, 80 avec 4 et 120 avec 6 (mesure du 2026-12-13). D'où :
  - chaque pair a un verrou ; une poignée de main le tient de la lecture du trousseau à
    l'écriture du coffre, qu'elle soit sortante ou entrante. Les identités éphémères (mode
    anonyme, sans PSK) n'en prennent pas ;
  - celui qui compose prend son tour AVANT d'ouvrir la connexion QUIC (`tour_sortant`). Le prendre
    après crée un cycle entre deux pairs qui se composent mutuellement (R_P tient le verrou de P et
    attend I_G, qui attend le verrou de G, tenu par R_G, qui attend I_P, qui attend le verrou de
    P) : mesuré, 30 s de blocage jusqu'au délai ;
  - croisement (les deux se composent au même instant) : le répondeur dont l'identifiant est le
    PLUS PETIT n'attend jamais derrière sa propre poignée de main sortante vers ce pair, il refuse
    `croise` ; le plus grand attend la fin de la sienne. La composition du plus petit identifiant
    passe donc, des deux côtés, comme la règle du maillage (`mesh_admit`, leçon n° 10) : une règle
    que les deux côtés évaluent à l'identique. Mesuré sur 8 tours de croisements réels : 8
    croisements perdus côté grand identifiant, 0 côté petit, chaque tour sous 20 s ;
  - le maillage de groupe (`net::rejoindre_maillage`) traite `croise` : il attend jusqu'à 5 s que
    la connexion gagnante entre dans le maillage, sinon recompose une fois ;
  - la session 1-à-1 (`net::connect`) aussi : la connexion gagnante peut être celle du maillage, et
    non une session. Elle recompose une fois, 2,2 s plus tard (après la limite de 2 s entre deux
    tentatives), sauf si le pair a lui-même demandé la session entre-temps (sa demande est à l'écran)
    ou si la session existe déjà ;
  - admission des poignées de main entrantes (`Securite::accueillir`) : 64 en attente au plus
    (au-delà : `busy` immédiat), 4 au plus par pair (celle qui tient son tour et trois qui
    l'attendent, les nôtres vers lui comprises), 16 en cours au plus, 5 s d'attente d'une
    place (sinon `busy`). Une poignée de main échange plusieurs dizaines de Kio (FrodoKEM seul :
    21 520 o de clé publique + 21 696 o de chiffré) et vérifie des signatures post-quantiques : la
    file borne ce qu'un pair hostile peut faire calculer. Les pairs qu'on ne connaît pas (ni épinglés,
    ni appairés) ont leurs propres places, 16 en attente et 4 en cours : muets ou lents, ils ne prennent
    jamais celle d'un ami. Le tour par pair se prend avant la place : qui l'attend n'en occupe aucune ;
  - l'appairage n'ouvre sa porte que le temps d'un code affiché, et au seul pair pour qui il l'est
    (`Securite::accueillir_appairage`) : tout autre est refusé avant de prendre une place
    (`appairage-non-attendu`), et l'écran n'en dit rien ;
  - une session est relue une fois inscrite (`net::run_conn`) : si le coffre s'est ouvert pendant sa
    poignée de main anonyme avec un ami épinglé, ou si l'option ci-dessous s'est allumée, elle se ferme
    aussitôt et le dit. La coupure qui suit ces deux gestes ne la trouvait pas encore.
- Un pair appairé qui se présente sans secret est refusé (`retrogradation`) ; sans secret commun :
  `appairage-desynchronise`, il faut se ré-appairer en personne.
- Option « n'accepter que les amis appairés », gardée dans le coffre. Elle vaut des deux côtés :
  - les autres sont refusés (sauf l'appairage lui-même), y compris une session anonyme vers le code du
    moment ;
  - l'application n'appelle plus d'elle-même un membre de groupe non appairé (`net::composer_membre`,
    avant toute connexion) ;
  - l'allumer ferme les liens déjà ouverts avec des pairs non appairés, session et groupes
    (`net::couper_les_non_appaires`) ; le motif `appaires-seulement` leur dit pourquoi. La vidéo WebRTC,
    si elle est activée, ne passe pas par le tunnel : l'interface ferme la leur (`couperWebrtcSansLien`) ;
  - elle est relue, sous le verrou du coffre, au moment d'entrer au maillage (`net::admettre_membre`) et,
    pour une session, une fois la demande acceptée (`net::refuser_non_appaire`) : une poignée de main ou
    une bannière commencée avant qu'on l'allume n'y échappe pas.
  Appeler soi-même un ami non appairé (`net::connect`) reste possible : c'est un geste volontaire, et la
  session reste ouverte, sauf si on allume l'option après avoir appelé (`Securite::appaires_allumages`).
  La présence (en ligne, hors ligne) n'en dépend pas.

## Interface (`ui/src/securite.ts`, `ui/src/coffre-logique.ts`)

- À chaque lancement, une modale demande la phrase de passe (ou la création du coffre). « Plus
  tard » la ferme ; une bannière reste tant que le coffre n'est pas ouvert, car les amis ne peuvent
  pas joindre un coffre fermé. La phrase est normalisée en NFC avant l'envoi (même texte saisi sur
  deux claviers = mêmes octets) ; 12 caractères au moins pour une nouvelle phrase, comptés en
  caractères des deux côtés.
- Coffre illisible ou phrase perdue : « mettre de côté » copie le coffre (rien n'est effacé) puis
  permet d'en créer un nouveau. Les amis qui t'avaient seulement épinglé verront « clé changée » ;
  ceux avec qui tu étais appairé verront un refus qui demande de refaire l'appairage en personne.
- Coffre écrit par une version plus récente de ghost link : la modale et la bannière demandent de
  mettre ghost link à jour, sans rien proposer d'autre (ni phrase, ni mise de côté, ni restauration).
- Le maillage des groupes n'est relancé qu'à l'ouverture du coffre, et quand un ami écarté peut de
  nouveau être relié (nouvelle clé acceptée ; appairage réussi alors qu'on n'accepte que ses amis
  appairés ; cette option éteinte) : avant, chaque composition échouerait sur `verrouille`.
- Option « n'accepter que les amis appairés » : la question posée avant de l'allumer dit ses effets, puis la
  bannière nomme les pairs dont les liens viennent d'être fermés. Dans le panneau d'un groupe, un membre
  qu'elle laisse non relié porte le badge « non appairé ».
- Badges d'ami : appairé (vert), épinglé (orange), jamais vu (gris), clé changée (rouge) ;
  empreinte épinglée en info-bulle. Dialogue d'appairage par ami (🤝) : afficher un code (compte à
  rebours de 10 minutes) ou taper celui de l'ami. Un échec qui arrive une fois ce dialogue fermé se lit
  dans la bannière.
- Événements : `ghost-tunnel-refus` (notice + Journal, voir le point suivant ; un
  refus `verrouille` dû à notre propre coffre n'est que journalisé, la bannière le dit déjà),
  `ghost-appairage` (seulement si le coffre a retenu l'appairage, et, chez celui qui a saisi le code, une
  fois que l'autre a confirmé), `ghost-cle-changee` (bannière
  rouge, une clé à la fois, file bornée à 32). `ghost-incoming` porte le mode du tunnel : la
  bannière dit si l'identité est authentifiée. `ghost-incoming-cancel` retire une demande restée
  sans réponse (45 s, code du moment changé, ou composeur reparti).
- Combien de fois un refus se dit. Une session ou un appairage est un geste de l'utilisateur : chaque
  essai répond, au plus une fois par pair toutes les 10 s. Un groupe compose ses membres tout seul, et
  une invitation en attente repart toutes les 60 s : son refus se dit une fois par pair et par motif, chez
  celui qui est refusé comme chez celui qui refuse, jusqu'à une liaison réussie avec ce pair, session
  comprise (`Securite::dire_une_fois`). De même, un groupe n'annonce une clé changée qu'une fois : après
  « Refuser », la bannière ne revient que pour une session avec ce pair, ou s'il présente une autre clé. Une page
  rechargée, dont les notices et le Journal sont vides, repart de zéro (`Securite::page_neuve`). Le même refus
  chez plusieurs pairs tient en une notice, qui en nomme dix au plus ; les autres sont au Journal
  (`ajouterRefus`, `notices.ts`). La bannière ne garde que trois notices : une par membre aurait chassé les
  premières, qu'un groupe ne redit pas.

## Enregistrements (couche 4, `tunnel/enregistrement.rs`)

Chaque flux commence par l'époque du ratchet choisie par celui qui l'ouvre (u32 BE, en clair dans
QUIC) ; les deux sens du flux prennent les clés de cette époque. Clé par flux et par sens :
`deriver("tunnel/v1/flux", identifiant QUIC du flux (u64 BE), [clé de sens de l'époque])`.
L'identifiant du flux est le même des deux côtés : un flux recopié dans un autre flux ne se
déchiffre pas, même si la couche QUIC tombait. Enregistrement : `[en-tête u32 BE][XChaCha20-
Poly1305(clé, nonce = compteur, ad = octet de drapeaux, clair bourré ≤ 64 Kio)]`. Dans l'en-tête,
le bit 31 est le drapeau « fin » et les bits 0 à 30 la longueur du chiffré (bornée à 16 octets au
moins, 64 Kio + 16 au plus, AVANT allocation). Le dernier enregistrement porte « fin » et un clair
vide : une fin de flux sans lui est une troncature, refusée ; un enregistrement « fin » non vide est
refusé. Rien de ce qui suit cette fin authentifiée n'est jamais livré : des octets bruts placés après
elle sur le flux QUIC sont ignorés. La clé d'un flux est effacée avec lui.

**Bourrage (couche 6)** : le clair d'un enregistrement ordinaire est `données ‖ 0x80 ‖ 0x00…`
(`MARQUE`, ISO/CEI 7816-4), porté à 256 octets au moins (`PALIER`) puis au palier de Padmé
au-dessus (`taille_bourree` : la longueur L des données et de la marque, portée à 256 au moins,
garde après son bit de tête ses ⌊log2 ⌊log2 L⌋⌋ + 1 bits suivants, le reste est arrondi
au-dessus). Surcoût : 12 % au plus au-delà de 256 octets ; 129 tailles de clair
possibles de 256 octets à 64 Kio. Une écriture porte au plus 64 Kio − 1 octet de données
(`DONNEES_MAX`) : la marque prend au moins un octet. À la lecture, seul le bourrage canonique est
accepté (`debourrer` : dernier octet non nul = `0x80`, et taille du clair = `taille_bourree` des
données) ; tout autre est refusé comme un enregistrement altéré. L'enregistrement « fin », toujours
vide, n'est pas bourré : il a toujours la même taille (4 + 16 octets). Un message écrit en
plusieurs fois fait plusieurs enregistrements, dont le nombre se voit : `net.rs` construit chaque
petit message en entier avant de l'écrire.

Une écriture n'est rapportée à l'appelant qu'une fois l'enregistrement remis au flux QUIC (comme
un flux nu) : « écrire la requête puis attendre la réponse » ne peut pas laisser la requête en
mémoire.

Datagrammes : `[époque u8][compteur u64 BE][XChaCha20-Poly1305]` (octet de poids faible de
l'époque : deux époques au plus sont en mémoire, il suffit à les distinguer), clé par sens et par
époque, fenêtre anti-rejeu de 4096 par époque, vérifiée avant ET après déchiffrement (deux arrivées
simultanées du même datagramme n'en acceptent qu'une). Le compteur `u64::MAX`, jamais émis, est
refusé : l'accepter ferait repartir la fenêtre de zéro.

**Cascade (couche 4)** : QUIC chiffre dehors, XChaCha20-Poly1305 dedans, sous des clés
indépendantes (celles du tunnel viennent de ses propres échanges de clés, l'exporteur TLS n'en est
qu'une entrée) et un KDF qui mêle SHA-2 et SHA-3. Le dehors est toujours AES : `fournisseur_tls`
n'offre que AES-256-GCM puis AES-128-GCM, jamais ChaCha20, donc les deux couches sont de familles
différentes. Entre pairs du lot, AES-256-GCM est négocié (premier choix des deux côtés). Il n'est
pas EXIGÉ : noq n'expose pas la suite négociée, et QUIC a besoin d'AES-128-GCM pour ses paquets
Initial, qu'iroh ne permet pas de séparer de la liste négociée. Une troisième passe AES
n'ajouterait rien (même famille).

## Cellules (couche 6, `tunnel/cadence.rs`, `tunnel/lien.rs`)

Les petits messages d'un lien ne partent plus chacun sur son flux : leurs trames, mises bout à bout,
forment un flux d'octets `[u32 BE longueur ‖ trame]…`, découpé en cellules de taille constante. Le
rythme d'envoi (trafic de couverture, leurres) est décrit dans `trafic-v1.md`.

**Une cellule** = un flux QUIC bidirectionnel du tunnel (époque en tête, enregistrements comme
ci-dessus) qui porte UNE écriture de 1 023 octets (`CELLULE`), puis l'enregistrement « fin » :

```
octet 0        KIND_CELLULE (12)
octets 1-4     numéro de la cellule (u32 BE), 0 pour la première du lien, +1 à chaque cellule
octets 5-6     n = octets de charge (u16 BE), n ≤ 1 016 (CHARGE_MAX)
octets 7…      charge (n octets), puis des zéros jusqu'à 1 023 octets
```

Avec la marque de bourrage, le clair fait 1 024 octets, déjà un palier de Padmé : toutes les
cellules donnent le même enregistrement. Une cellule vide (n = 0) est un leurre. Les charges, mises
bout à bout dans l'ordre des numéros, redonnent le flux `[u32 longueur ‖ trame]…` ; une cellule
peut porter la fin d'une trame et le début de la suivante.

**Constantes** :

| Nom | Valeur | Rôle |
|---|---|---|
| `CELLULE` | 1 023 octets | taille de l'écriture d'une cellule |
| `CHARGE_MAX` | 1 016 octets | charge au plus (`CELLULE` − 7 octets d'en-tête) |
| `TRAME_MAX` | 1 Mio | plus grande trame, à l'envoi comme à la réception |
| `FILE_MAX` | 8 Mio | octets en attente d'envoi au plus ; au-delà, l'envoi est refusé |
| `AVANCE_MAX` | 512 | cellules en avance gardées en attendant celle qui manque |
| `FENETRE` | 64 | cellules envoyées au plus, à partir de la première que le pair n'a pas encore lue |
| `PATIENCE` | 8 | jusque-là, une cellule par créneau |
| `RAFALE` | 32 | au-delà de `PATIENCE` cellules en attente, cellules par créneau |

**Fenêtre** (`lien::emetteur`) : chaque cellule envoyée prend un permis sur `FENETRE`. Le récepteur
ferme le sens RETOUR du flux dès que la cellule est lue en entier, AVANT de la traiter (le délai de
cette réponse est le même pour un leurre et pour un message). Les permis se libèrent dans l'ordre
d'envoi : une cellule lue garde le sien tant qu'une plus ancienne ne l'est pas. Un pair honnête, même
pendant une coupure réseau, ne voit donc jamais arriver une cellule à plus de `FENETRE` numéros de celle qui lui
manque, loin de `AVANCE_MAX`.

**Ordre** (`Assembleur`) : chaque flux est lu dans sa propre tâche, c'est le numéro qui rétablit
l'ordre. Une cellule en avance attend celle qui manque ; les trames sont rendues dans l'ordre d'envoi,
avec un `Ordre` (verrou de l'assembleur) gardé le temps de les traiter, pour que la cellule suivante
ne passe pas devant.

**Coupure** : QUIC est fiable, donc une suite incohérente vient d'un pair fautif ou d'une cellule
perdue pour le tunnel. Le lien est fermé avec le motif `tunnel:cellules` (`conclure_faute_cellules`)
quand :
- une cellule n'arrive pas entière (1 023 octets suivis de la fin authentifiée ; ce qui viendrait
  après cette fin est ignoré, voir « Enregistrements ») ;
- n > `CHARGE_MAX`, ou un octet non nul suit la charge ;
- un numéro est déjà livré ou déjà en attente (doublon) ;
- un numéro est à `AVANCE_MAX` ou plus de celui qui manque ;
- une longueur de trame dépasse `TRAME_MAX` ;
- une cellule manque depuis plus de 210 s (`Rythme::trou`) alors que les suivantes arrivent (vérifié
  à l'arrivée de chaque cellule). C'est plus que l'inactivité QUIC : une coupure réseau n'est pas une
  faute, soit la connexion s'en remet et retransmet la cellule, soit elle meurt avant ce délai ;
- le pair remet à zéro (Reset) le sens retour d'une cellule envoyée : il l'a refusée (époque
  effacée, en-tête arrivé après 210 s), et les messages suivants resteraient bloqués derrière elle.

`Lien::motif_de_coupure` rend `cellules` (localement, ou lu chez le pair par `motif_du_pair`) ;
`Lien::coupure_expliquee` donne le texte de `etat::expliquer_du_pair` (« une partie des messages n'a pas pu
être remise dans l'ordre … »), annoncé des deux côtés par `ghost-tunnel-refus`, motif `cellules`.
Aucun message ne se perd en silence. Après la coupure, les envois en attente échouent
(« la connexion s'est fermée avant l'envoi du message », `cadence::FERME`).

**API** (`Lien`) : `envoyer_trame(trame, conversation)` rend la main quand la dernière cellule de la
trame est remise à QUIC ; `conversation` = vrai pour un message de l'utilisateur, qui lance ou
prolonge la couverture. `envoyer_trame_lue` attend en plus que le pair ait lu cette cellule et toutes
celles d'avant (`Cadence::lues`), et rend « faux » si la liaison tombe d'ici là : la réponse « cellule
lue » de la fenêtre sert d'accusé, rien de plus ne part sur le fil. `noter_conversation()` lance ou prolonge la couverture sans rien envoyer
(message reçu, image, fichier). `recevoir_cellule(retour, recv)` lit une cellule dont l'octet de type
est déjà lu. `motif_de_coupure()` et `coupure_expliquee()` : voir plus haut.

**Ce qui passe par les cellules** (`net.rs`) :

| Chemin | Par les cellules | Sur leur propre flux (en une écriture, sauf les fichiers et la vidéo) |
|---|---|---|
| Session 1-à-1 | `KIND_CHAT`, `KIND_FREQ`, `KIND_FACCEPT`, `KIND_CALL_START`, `KIND_CALL_STOP` ; trames du masque jetable (couche 5, `masque-v1.md`) : `KIND_MASQUE` (13), `KIND_MASQUE_DEFI` (14), `KIND_MASQUE_STATUT` (15), sur une session identifiée seulement | `KIND_IMG`, `KIND_FILE`, `KIND_FDATA`, `KIND_HELLO` |
| Groupe | `GKIND_CHAT`, `GKIND_INVITE`, `GKIND_CALL`, `GKIND_GMEMBERS`, `GKIND_KICK`, `GKIND_VOICE` | `GKIND_GIMG`, `GKIND_SIGNAL`, `GKIND_GFILE`, `GKIND_GFDATA` ; `GKIND_VIDEO` sur un flux unidirectionnel |

La réception aiguille sur le premier octet du flux : `KIND_CELLULE` va à `accueillir_cellule`, qui
rend chaque trame à `traiter_trame_session` ou `traiter_trame_groupe`. Les événements envoyés à
l'interface sont ceux d'avant la couche 6. Un type « à cellules » reçu sur un flux direct est ignoré
comme un type inconnu, et `GKIND_SIGNAL` reçu dans une cellule aussi : un seul chemin par type. Un
envoi de groupe (`diffuser`) part sur le lien de chaque membre relié en même temps ; c'est une
erreur seulement si AUCUN d'eux n'a reçu la trame. Personne de relié : rien à faire pour une trame de
service ; pour un message de l'utilisateur (texte ou image), c'est une erreur, sinon il s'afficherait
comme envoyé. `send_gchat` et `send_gimg` rendent la main quand chaque membre relié a répondu, et la
bulle, affichée sans attendre, dit alors « non reçu par … » (le lien de ce membre a refusé l'envoi : rien
n'est parti) ou « peut-être pas reçu par … » (c'est parti, et sa liaison est tombée avant sa réponse :
trois minutes au plus sur une connexion perdue dont QUIC ne sait encore rien). Un texte est reçu quand
l'application du membre l'a lu, une image quand son PC en a tous les octets ; refusée en route par une limite
de son application (trop d'images à la fois, trop lente : le flux s'arrête avec le code 1), elle est dite « non reçu ».
Un membre malveillant peut prétendre avoir lu. À deux, rien de tel par message : la session perdue s'affiche. Un fichier, lui, est accepté par chaque membre : `ghost-gsend-result` donne l'issue
de chacun, et une seule notice nomme ceux qui ne l'ont pas.

« Relié » n'est pas « en ligne » : un membre dont la pastille de présence est verte peut ne pas l'être
(autre version, amitié à sens unique, « n'accepter que les amis appairés » chez l'un des deux). Les textes
d'un groupe disent donc « relié », effectif du panneau compris. Quand rien ne part faute de membre relié
(message, image, fichier, appel, partage d'écran ou son), le texte est le même partout
(`net::personne_reliee`), et il nomme notre propre réglage s'il écarte des amis du groupe.

## Ratchet de session (couche 3, `tunnel/ratchet.rs`)

But : pendant une session, une compromission de la mémoire à l'instant T ne doit livrer ni le
trafic d'avant (confidentialité persistante, à l'échelle de l'époque), ni celui d'après le pas
suivant (sécurité qui revient après compromission), même si une famille de problèmes tombe.

- **Racine** : `R0 = deriver("tunnel/v1/cle/racine", transcription, [clé de session])`. Les clés
  de l'époque `e` (flux et datagrammes, un jeu par sens) dérivent de `Re` et du numéro `e`.
- **Un pas** (`e → e+1`), toujours lancé par l'initiateur de la session, sur le flux de la poignée
  de main gardé ouvert (trames `[longueur u32 BE][XChaCha20-Poly1305(clé de contrôle du sens,
  nonce = compteur)]` ; la clé de contrôle dérive de `R0` et ne change pas : les trames ne portent
  que des clés publiques et des chiffrés) :
  1. `AVANCE(e+1)`, I → R : clés publiques éphémères X25519, ML-KEM-1024 et FrodoKEM-1344 ;
  2. `ACCUSE(e+1)`, R → I : clé publique éphémère X25519, chiffrés ML-KEM et FrodoKEM, et une
     confirmation `deriver("tunnel/v1/ratchet/accuse", e+1, [R(e+1)])`. R calcule
     `R(e+1) = combiner("tunnel/v1/ratchet", liaison = [identifiant de session, e+1, clés
     publiques, chiffrés], secrets = [Re, X25519, ML-KEM, FrodoKEM])`, efface `Re` et son
     éphémère, et sait DÉCHIFFRER l'époque `e+1` avant même d'envoyer l'accusé ;
  3. I fait le même calcul, vérifie la confirmation (un chiffré altéré donne, par le rejet
     implicite des KEM, une autre racine : sans elle, la session se désynchroniserait en
     silence), efface `Re` et ses éphémères, émet désormais en `e+1`, puis envoie
     `BASCULE(e+1)` avec sa propre confirmation (`…/bascule`) ; R la vérifie et émet en `e+1`.
  Chacun n'émet dans une époque qu'une fois sûr que l'autre la connaît : la réception n'attend
  jamais. McEliece n'entre pas dans les pas : sa clé est statique, elle ne rend rien après une
  compromission de l'appareil.
- **Effacement** : deux époques au plus en mémoire ; l'ancienne est effacée 120 s après la
  bascule, ou dès qu'une troisième arrive. Un flux ou un datagramme d'une époque effacée (ou
  inconnue) est refusé. La clé d'un flux ouvert avant le pas reste celle du flux jusqu'à sa fin.
- **Rythme** : un pas toutes les 60 s s'il y a eu du trafic depuis le précédent ; une session
  muette n'en fait pas (rien à protéger), et la dernière rafale avant un silence est couverte par
  le pas qui suit. Les leurres de la couche 6 comptent comme du trafic, émis et reçus : sous la
  couverture, les pas continuent même sans vrai message, et ne trahissent donc pas les messages.
  Coût : environ 46 Kio par pas (FrodoKEM : 21 520 + 21 696 octets). En profil jetable (e2e),
  toutes les 5 s.
- **Groupes** : chaque lien du maillage est un tunnel à deux, avec son propre ratchet : le
  chiffrement de groupe est par paire (MLS supposerait un serveur qui ordonne les changements).
- **D'une session à l'autre** : la continuité est la chaîne des secrets d'appairage (couche 8) ;
  chaque session repart d'échanges éphémères frais.
- **Limites** : la confidentialité persistante est à l'échelle de l'époque (au plus 60 s
  d'activité plus 120 s de grâce), pas du message ; un flux long (transfert de fichier, partage
  d'écran) garde la clé de son ouverture jusqu'à sa fin. Une compromission ACTIVE, où l'attaquant
  garde la main et casse aussi QUIC, n'est couverte par aucun ratchet.
- **Pannes** : une trame de contrôle illisible, rejouée, inattendue, hors séquence, plus longue
  que 64 Kio, une confirmation fausse, un accusé absent après 210 s, ou un flux de contrôle qui finit
  (même au milieu d'une trame) ou que le pair ne lit plus alors que la connexion vit, ferment la
  connexion (`tunnel:ratchet`). Les deux côtés le disent (`ghost-tunnel-refus`, motif `ratchet`), au
  lieu d'un simple « déconnecté ». Le délai de l'accusé dépasse l'inactivité QUIC de l'app (180 s,
  `net::INACTIVITE_MAX_QUIC`) : pendant une coupure réseau, la connexion meurt d'inactivité
  d'abord, et c'est une déconnexion ordinaire. Au réveil d'une mise en veille les deux échéances
  expirent ensemble : une connexion qui meurt dans les 2 s qui suivent l'échéance de l'accusé
  n'est pas une panne du ratchet (`lien::conclure_panne`). De même, un pair qui raccroche finit
  souvent ce flux juste avant que sa fermeture nous parvienne : la fin du flux n'est une panne que si
  la connexion vit encore 2 s après. Un flux entrant dont l'en-tête d'époque n'arrive pas en 210 s (là aussi
  plus que l'inactivité QUIC : un flux est annoncé avant que ses données perdues soient retransmises), ou
  désigne une époque effacée ou inconnue, est arrêté (code `0x6570`) et l'attente du flux suivant
  continue.
- **Fin** : la tâche du ratchet tient le flux de contrôle, donc la connexion. Elle s'arrête avec
  le dernier `Lien` ; sans cela, une connexion abandonnée ne se fermerait plus jamais.

## Coffre (`crypto/coffre.rs`, `tunnel/etat.rs`)

Format, facteurs (compte Windows, phrase de passe, puce TPM), contrôle d'accès et carnet de l'UI :
voir `donnees-au-repos-v1.md`. Argon2id : 1 Gio, t = 2 (≈ 1 s en release) ; 64 Mio seulement pour un
profil de développement jetable.

États : **absent** (créer), **verrouillé** (saisir la phrase ; d'ici là les amis ne peuvent pas
se joindre en identifié : `verrouille`), **illisible** (jamais remplacé ; mis de côté sur demande,
copie conservée), **plus récent** (`plus-recent` : lui ou son contenu a été écrit par une version
plus récente de ghost link ; l'ouvrir, en créer un autre, le mettre de côté et restaurer une
sauvegarde sont refusés, il reste intact jusqu'à la mise à jour), **ouvert**. La version du FORMAT se
lit sans la phrase (`coffre::plus_recent`) : elle est connue dès le démarrage, et relue avant toute mise
de côté ou restauration. Celle du CONTENU est chiffrée avec lui : un coffre au format connu, mais au
contenu plus récent, passe pour verrouillé jusqu'à la bonne phrase, et peut donc être mis de côté d'ici
là (une copie est gardée).

Le coffre contient l'identité post-quantique et le trousseau (épingles, paquets, secrets d'appairage,
option « appairés seulement ») ; les clés McEliece des pairs sont dans `paquets/`, sous des noms et des
contenus illisibles sans le coffre (`donnees-au-repos-v1.md`), vérifiées par l'empreinte du paquet.

## Coûts mesurés

En local, sur un seul PC et dans un seul processus : les deux bouts se partagent le processeur, sans carte
réseau entre eux. Ces chiffres disent ce que le tunnel ajoute, pas le débit entre deux PC. Intel Core
i7-14700K, Windows 11, le 2026-12-23 ; médiane de trois passages, machine calme, du test
`perf_debit_tunnel` (`net.rs`) :

    cargo test --release --locked -- perf_debit_tunnel --ignored --nocapture

| | QUIC seul | avec le tunnel |
|---|---|---|
| 1 Gio envoyé comme un fichier (4 flux, tranches de 256 Kio) | 434 Mio/s | 389 Mio/s (10 % de moins) |
| un datagramme de voix (étiquette et 80 octets d'Opus) | 81 octets | 106 octets ; 1,1 µs pour le sceller, 1,1 µs pour l'ouvrir |

Même connexion et mêmes réglages QUIC (`net::reglages_quic`) des deux côtés du tableau. Le disque et le
SHA-256 d'un vrai transfert n'y sont pas : ils coûtent autant avec ou sans tunnel. À 50 datagrammes par
seconde, la voix d'un pair demande moins de 0,1 ms de calcul par seconde dans chaque sens.
