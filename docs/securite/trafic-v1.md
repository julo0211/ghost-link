# Analyse de trafic ghost link v1 (couche 6)

Ce que la couche 6 cache à qui regarde passer les paquets, et ce qu'elle ne cache pas. Code :
`src-tauri/src/tunnel/cadence.rs` (cellules et couverture), `tunnel/enregistrement.rs` (bourrage),
`tunnel/lien.rs` (envoi et réception des cellules), `net.rs` (ce qui passe par les cellules, mode
« sans relais »), `audio.rs` (sourdine), `reglages.rs` (réglages), `ui/src/presence-logique.ts`
(présence à la demande). Format exact des enregistrements et des cellules : `tunnel-v1.md`.

## But et adversaire

Le tunnel (couches 2 à 4) chiffre le contenu. Il ne cache pas qu'un message est parti. Sans la
couche 6, qui observe la ligne compte les messages, lit leur longueur à quelques octets près et
voit le rythme de la conversation : qui écrit, quand, combien.

L'adversaire est un **observateur du réseau** qui ne casse pas le chiffrement :

- le fournisseur d'accès, ou quiconque est sur le même Wi-Fi ;
- l'opérateur d'un relais n0 (le relais par lequel passent les paquets quand la connexion directe
  échoue, et la mise en relation) ;
- l'opérateur de l'annuaire n0 (pkarr et DNS : il dit à quelle adresse joindre un code).

Hors sujet ici : un pair malveillant (il lit ce qu'on lui envoie), un logiciel espion sur le PC.

## Mécanismes

### 1. Bourrage des enregistrements (`tunnel/enregistrement.rs`)

Tout ce qui passe dans un flux du tunnel est découpé en enregistrements chiffrés. Depuis la couche
6, le clair de chaque enregistrement est bourré avant chiffrement :

- forme : `données ‖ 0x80 ‖ 0x00…` (`MARQUE`, bourrage ISO/CEI 7816-4) ;
- taille : au moins 256 octets (`PALIER`), puis arrondie au palier de Padmé au-dessus
  (`taille_bourree`). La longueur L (données et marque, 256 au moins) garde, après son bit de
  tête, ses ⌊log2 ⌊log2 L⌋⌋ + 1 bits suivants ; le reste est arrondi au-dessus ;
- surcoût : 12 % au plus au-delà de 256 octets ; de 256 octets à 64 Kio, il n'y a que 129 tailles
  possibles (test `p8_paliers_de_padme`) ;
- de 1 à 255 octets de données, l'enregistrement a la même taille sur la ligne ;
- une seule forme de bourrage est acceptée (`debourrer`) : un pair ne peut pas marquer ses
  enregistrements par un bourrage à lui.

L'enregistrement « fin » (dernier enregistrement d'un flux) a un clair toujours vide : il a donc
toujours la même taille et n'est pas bourré.

Un message écrit en plusieurs fois fait plusieurs enregistrements, et leur NOMBRE se voit. C'est
pourquoi `net.rs` construit chaque petit message en entier avant de l'envoyer (`fn trame`,
`MessageGroupe::trame`, `trame_image`).

### 2. Cellules (`tunnel/cadence.rs`)

Les petits messages ne partent plus chacun sur son flux. Ils sont mis bout à bout dans un flux
d'octets `[u32 longueur ‖ trame]…`, découpé en **cellules** toutes identiques vues de dehors :

- une cellule = un flux QUIC bidirectionnel qui porte UNE écriture de 1 023 octets (`CELLULE`) ;
- 1 023 octets plus la marque de bourrage font un clair de 1 024 octets, déjà un palier de Padmé :
  chaque cellule donne le même enregistrement ;
- une cellule porte au plus 1 016 octets de charge (`CHARGE_MAX`) ; une cellule sans charge est un
  **leurre** ;
- plusieurs messages courts partagent une cellule, un long en prend plusieurs.

Format octet par octet, fenêtre, ordre et coupure : `tunnel-v1.md`, section « Cellules ».

Sur la ligne, une cellule fait 1 068 octets de données de flux avant l'enveloppe QUIC : 4 octets
d'époque, l'enregistrement (4 + 1 024 + 16) et l'enregistrement « fin » (4 + 16).

Passent par les cellules (`net.rs`) :

- session 1-à-1 : chat (`KIND_CHAT`), demande d'ami (`KIND_FREQ`), acceptation (`KIND_FACCEPT`),
  début et fin d'appel (`KIND_CALL_START`, `KIND_CALL_STOP`), et les trames du masque jetable
  (couche 5, `masque-v1.md`) : texte ou annonce sous masque (`KIND_MASQUE`, 13), défi
  (`KIND_MASQUE_DEFI`, 14), statut (`KIND_MASQUE_STATUT`, 15) ;
- groupe : chat (`GKIND_CHAT`), invitation (`GKIND_INVITE`), appel (`GKIND_CALL`), liste des
  membres (`GKIND_GMEMBERS`), vote d'exclusion (`GKIND_KICK`), présence vocale (`GKIND_VOICE`).

Restent hors cellules, chacun sur son propre flux : images (`KIND_IMG`, `GKIND_GIMG`),
signalisation WebRTC (`GKIND_SIGNAL`) et poignée de main applicative (`KIND_HELLO`), chacune en
une écriture ; fichiers (`KIND_FILE`, `KIND_FDATA`, `GKIND_GFILE`, `GKIND_GFDATA` : en-tête puis
morceaux de 256 Kio, donc plusieurs écritures) ; vidéo native (`GKIND_VIDEO`, flux
unidirectionnel). Un type « à cellules » reçu sur un flux direct est ignoré, comme un type inconnu :
il n'y a qu'un chemin.

### 3. Trafic de couverture (`Cadence`, `Rythme::par_defaut`)

- **Créneau** : 500 ms (`Rythme::creneau`).
- **Démarrage** : au premier message de CONVERSATION envoyé ou reçu sur un lien. Ensuite, une
  cellule part à chaque créneau dans chaque sens, pleine ou vide.
- **Durée** : jusqu'à 600 s plus un tirage entre 0 et 300 s après le dernier message de
  conversation (`Rythme::duree`, `Rythme::alea`). Chaque nouveau message retire la fin au hasard
  (`Cadence::prolonger`) : elle ne date pas le dernier message. Dans un profil jetable de test
  (`profil::profil_jetable`) : 20 s plus 0 à 5 s.
- **Les deux sens** : un message reçu lance aussi la couverture de notre sens
  (`noter_conversation`). Sinon la ligne dirait lequel des deux écrit.
- **Ce qui compte comme conversation** :
  - envoyé avec `conversation = vrai` : chat 1-à-1, demande et acceptation d'ami, chat de groupe ;
  - `noter_conversation()` : les mêmes messages reçus ; une image envoyée ou reçue (1-à-1 et
    groupe) ; un fichier envoyé (`send_file`, `send_one_gfile`) ou une offre de fichier reçue
    (`KIND_FILE`, `GKIND_GFILE`). Une offre compte dès sa réception, avant l'analyse de son
    en-tête : une offre invalide prolonge donc aussi la couverture (rien de neuf pour le pair, qui
    peut déjà la lancer par un message) ;
  - en groupe, un message ou une image reçus d'un membre connu prolongent la couverture vers TOUS
    les membres en ligne (`couvrir_groupe` → `net::couvrir_le_groupe`), après le contrôle
    d'appartenance de l'interface. Un message de groupe envoyé part sur le lien de chaque membre en
    ligne, donc les couvre tous.
- **Trames de service** (début et fin d'appel, appel de groupe, invitation, liste des membres, vote,
  présence vocale) : elles ne lancent pas la couverture. Si elle tourne, elles prennent les créneaux
  comme le reste ; sinon elles partent aussitôt.
- **Long message** : jusqu'à 8 cellules en attente (`PATIENCE`), une par créneau ; au-delà, jusqu'à
  32 par créneau (`RAFALE`). Un message de plus de 8 Kio environ (8 × 1 016 octets) se voit donc,
  mais ne bloque pas la conversation : 512 Kio partent en 15 s au plus (test
  `p8_un_long_message_part_plus_vite`, en temps simulé, sans réseau ni fenêtre `FENETRE`).
- **Fin de couverture** : ce qui attend encore garde ses créneaux, sinon sa fin daterait un envoi.
- **Veille du PC** : après un long retard, les créneaux repartent de l'instant présent, sans
  rattrapage.
- **Réglage coupé** : mêmes cellules, envoyées aussitôt les unes après les autres, sans aucun
  leurre. Le réglage est un statique `COUVERTURE` (`regler_couverture`) relu à chaque décision de la
  tâche d'envoi (`prochaine_action`) : le couper arrête les leurres des liens déjà ouverts au
  créneau suivant. Le rétablir ne réveille pas une tâche qui dort sans créneau : les leurres
  reprennent au message suivant, envoyé ou reçu (ou à la prochaine trame de service).
- **Coût** : 2 cellules par seconde, soit environ 2,1 Ko par seconde de données de flux (un peu
  plus avec l'enveloppe QUIC et les accusés), par correspondant et dans chaque sens, pendant la
  couverture.
- **Bornes** : une trame fait au plus 1 Mio (`TRAME_MAX`) ; au-delà de 8 Mio en attente
  (`FILE_MAX`), l'envoi est refusé avec un message d'erreur.
- **Ratchet** : les leurres comptent comme du trafic pour le ratchet (couche 3), émis et reçus.
  Sinon les pas du ratchet, visibles sur la ligne, ne suivraient que les vrais messages.

La tâche d'envoi s'arrête avec le dernier `Lien` : une connexion abandonnée n'émet plus de leurres.

### 4. Réglages (`reglages.rs` → `securite.json`)

Fichier `%APPDATA%\ghost-link\securite.json` (`reglages::chemin`), lu au démarrage AVANT le réseau
(`main.rs`, `setup`). Un champ manquant prend sa valeur par défaut. Pour le fichier entier :

- **absent** (premier lancement) : les valeurs par défaut, sans avis ;
- **illisible** (un autre programme le tient, droits, disque débranché ou partage injoignable) : cinq essais en moins d'une seconde, puis les valeurs
  par défaut pour la session et un avis de démarrage. Le fichier n'est pas touché ; un réglage changé
  ensuite n'est enregistré que si le fichier se laisse relire ;
- **abîmé** : les valeurs par défaut et un avis de démarrage. Avant d'être remplacé, il est copié à côté
  (`securite.json.illisible-<horodatage>`) ; sans copie possible, il n'est pas remplacé.

Ces défauts sont les réglages les plus protecteurs, SAUF « sans relais » : coupé, l'application repasse
par les relais n0. Les deux avis le disent. Un réglage changé s'écrit par-dessus ce que le FICHIER
contient (`reglages::changer`), jamais par-dessus des défauts pris faute d'avoir pu le lire. Écriture
par un temporaire créé en exclusif, puis renommage.

| Nom affiché (Réglages → Sécurité) | Clé | Défaut | Effet | Quand il s'applique |
|---|---|---|---|---|
| « Masquer le rythme de mes messages (trafic de couverture) » | `couverture` | vrai | cellules à rythme fixe et leurres (section 3) ; coupé : mêmes cellules, aussitôt, sans leurre | coupé : tout de suite, liens ouverts compris (`regler_couverture`) ; rétabli : au message suivant (section 3) |
| « Vérifier automatiquement qui est en ligne » | `sondes_presence` | faux | vrai : une sonde de tous les amis à l'activation, 3 s après le lancement (si le réglage est déjà relu depuis Rust) puis toutes les 60 s ; faux : sonde à la demande seulement (section 5). La sonde qui suit une composition restée muette ne dépend pas de ce réglage (section 5) | tout de suite (`regler_sondes_presence`, puis l'interface met `S.sondesAuto` à jour) |
| « Ne plus passer par les relais (mode direct, pour utilisateurs avertis) » | `sans_relais` | faux | aucun relais n0 (section 7) | au prochain démarrage seulement (`regler_sans_relais`) ; `sans_relais_actif` dit le mode du lancement en cours |

Le même fichier porte `anti_capture` (couche 9). Sous la case « sans relais », l'interface dit
quand le choix affiché n'est pas encore celui du lancement en cours (`#sansRelaisEtat`).

### 5. Présence à la demande (`ui/src/friends.ts`, `ui/src/presence-logique.ts`)

Une sonde de présence est une connexion vers l'ami (ALPN `ghost-link/presence/0`, hors tunnel).
Sonder chaque ami chaque minute montre en continu au réseau, au relais et à l'annuaire qui sont les
amis.

- Par défaut, aucune sonde automatique (`sondes_presence` faux).
- Le bouton ⟳ sonde tous les amis, par lots de 3 (`refreshPresence`).
- Sondes automatiques coupées, un résultat est oublié après 2 minutes (`VALIDITE_PRESENCE_MS` =
  120 000 ms ; balayage toutes les 15 s, `expirerPresences`). La pastille redevient « présence non
  vérifiée (⟳ pour vérifier) » (`libellePresence`). Une horloge revenue en arrière périme aussi.
- Ouvrir une session ou un groupe contacte toujours les pairs concernés.
- Une composition (session ou lien de groupe) restée sans réponse ajoute une sonde de présence vers
  le pair qu'elle vise, et vers lui seul, quel que soit `sondes_presence` : `net::composer_alpn` la
  lance 5 s avant la fin du délai de composition (4 s pour un groupe, délai de 8 s), en parallèle
  de la composition. Elle part de la même identité que la composition (permanente vers un ami,
  éphémère vers un inconnu) et par le même point d'accès (aucun relais en mode « sans relais »). Si
  elle répond, une recomposition de 3 s au plus suit sur le protocole d'origine. Les compositions
  sans geste de la liste « Ce qui reste visible » en font partir aussi. Fuite ajoutée faible : le
  même pair vient d'être composé.

### 6. Sourdine (`audio.rs`, `paquet_voix`)

En sourdine, le micro n'envoie pas « rien » : il envoie du silence encodé. La trame captée est mise
à zéro AVANT l'encodeur, donc aucun son capté ne part. La voix est en Opus à débit constant
(32 kb/s, `DEBIT_VOIX`, couche 1) : le paquet de silence a la taille et le rythme d'un paquet de
voix : 1 + 80 octets toutes les 20 ms (test
`p8_la_sourdine_envoie_du_silence_de_la_taille_de_la_voix`). La ligne ne dit plus à quel moment le
micro est coupé ni rouvert. Celui qui reçoit décode du silence et n'allume pas « parle ».

### 7. Mode « sans relais » (`net::sans_relais_n0`)

Posé une fois au démarrage (`net::regler_sans_relais`, lu par `net::sans_relais`) : iroh ne sait
pas retirer le transport relais d'un point d'accès vivant. Dans ce mode :

- plus aucun paquet par les relais n0, pas même la mise en relation (`RelayMode::Disabled`) ;
- l'annuaire n0 publie nos adresses IP à la place de l'URL du relais : l'éditeur pkarr utilise le
  filtre `AddrFilter::ip_only()`. Le filtre par défaut (`relay_only`) publierait un enregistrement
  vide, et personne ne nous trouverait par notre code ;
- pas de percée de NAT (elle passe par une connexion déjà établie) : il faut que l'un des deux
  pairs soit joignable directement. Lu dans les sources d'iroh 1.7, ce qui marche :
  - les deux PC sur le même réseau local ;
  - une box qui ouvre un port toute seule : à chaque lancement, et dans les deux modes, iroh lui
    demande par UPnP d'en ouvrir un vers chacun de nos deux points d'accès (« iroh-portmap » dans la
    page de la box), puis le renouvelle toutes les heures ; l'adresse obtenue est publiée. Sans effet si
    UPnP est coupé, ou si l'opérateur partage l'adresse IPv4 entre abonnés. En mode « sans relais », une
    demande qui échoue n'est pas refaite avant le lancement suivant ;
  - un PC qui porte lui-même une adresse publique (IPv6 surtout), si le pare-feu de la box laisse entrer.

  Une redirection de port réglée à la main dans la box ne suffit pas : `build_endpoint` ne fixe aucun
  port, Windows en donne un nouveau à chaque lancement ; et sans relais iroh n'apprend pas l'adresse
  publique de la box, donc ne la publie pas ;
- on ne joint plus un pair resté en mode normal (il ne publie que son relais) ; lui peut encore
  nous joindre, si nous sommes joignables directement ;
- un échec d'ouverture de session 1-à-1 le dit : `texte_injoignable_selon` ajoute la cause propre
  à ce mode au texte « pair injoignable ». Le maillage de groupe, qui compose en tâche de fond,
  n'affiche pas ce texte ;
- la composition d'une session 1-à-1 a son propre délai, dans les deux modes : `net::composer_quic`
  abandonne après `DELAI_COMPOSITION` (30 s), sonde de présence comprise (section 5), et rend
  « pair injoignable : aucune réponse en 30 s », suivi de la cause propre à ce mode. Si la sonde
  répond, la recomposition peut porter l'issue à 33 s au plus. Sans ce délai, un pair qui ne répond pas (hors ligne avec une
  adresse encore publiée ou, en mode « sans relais », resté en mode normal) faisait attendre
  l'inactivité QUIC (`INACTIVITE_MAX_QUIC`, 180 s) sous un écran qui annonce 45 s.

## Ce qui reste visible

Ces limites sont voulues ou pas encore traitées. Elles ne sont pas couvertes par la couche 6.

- **Images, fichiers, voix, vidéo et signalisation WebRTC ne sont pas masqués.** Leur taille (au
  palier de Padmé près pour les images), leur volume et leur rythme se voient.
- **Qui ouvre une conversation, et le fait qu'une conversation est en cours, restent visibles.** La
  couverture démarre au premier message : son début montre qu'une conversation commence, et le
  sens du premier paquet montre qui l'a ouverte. Sa présence montre qu'elle dure.
- **Un long message (plus de 8 Kio) se voit** : au-delà de `PATIENCE` cellules en attente, les
  cellules partent en rafale.
- **La taille de la poignée de main montre le mode et un premier contact** : un premier contact
  identifié échange le paquet d'identité et la clé publique McEliece (environ 1 Mio) ; le mode
  anonyme n'a ni paquet, ni McEliece, ni signature.
- **Le NOMBRE de datagrammes trahit l'audio d'un partage d'écran** : le son d'écran ne part que
  quand il porte du signal (porte de silence `SILENCE_PEAK`, maintien de 500 ms), alors que la voix
  part toutes les 20 ms.
- **Ouvrir un groupe ou se connecter contacte toujours les pairs concernés.** Quatre contacts
  partent sans geste immédiat de l'utilisateur, et ne dépendent pas du réglage des sondes :
  - l'ouverture du coffre compose vers les membres amis de tous les groupes, un groupe toutes les
    500 ms (`ui/src/main.ts`, `reconnecterGroupes`) ;
  - une invitation de groupe restée en attente (membre hors ligne à la création ou à l'ajout) est
    retentée toutes les 60 s jusqu'à sa remise : chaque essai cherche ce membre dans l'annuaire et
    tente de le joindre (`ui/src/groups.ts`, réessai des invitations en attente) ;
  - recevoir d'un membre connu une liste de membres qui change la nôtre fait composer vers ceux de
    ces membres qui sont nos amis (`ghost-gmembers` → `open_group`) ;
  - accepter une invitation compose vers les membres amis du groupe.

  Chacune de ces compositions, restée sans réponse, ajoute une sonde de présence vers le même pair
  (section 5).
- **L'ordre de deux messages envoyés au même instant n'est pas garanti** (comme avant la couche 6).
- **L'annuaire n0 voit toujours qui cherche qui**, dans les deux modes.
- **En mode « sans relais », les adresses IP (réseau local compris) sont publiées**, lisibles par
  quiconque a l'un de nos codes, et le code du moment et le code permanent publient la même
  adresse IP, ce qui les relie.
- Réglage `couverture` coupé : le nombre, la taille au palier près et le rythme des messages se
  lisent (cellules envoyées aussitôt).
- Réglage `sondes_presence` activé : la liste des amis se lit dans les sondes, chaque minute.

## Ce que voit chaque tiers

Ce tableau reprend ce que disent le code et ses commentaires (`net::sans_relais_n0`, `reglages.rs`,
textes de Réglages → Sécurité). Il ne décrit pas le fonctionnement interne d'iroh au-delà.

| Tiers | Mode normal | Mode « sans relais » |
|---|---|---|
| Relais n0 | la présence (connexion à son relais), qui joint qui, les volumes de ce qu'il relaie ; pendant une conversation, des cellules de taille fixe à rythme fixe | rien : aucun paquet ne lui parvient |
| Annuaire n0 | l'URL du relais publiée pour chaque code ; qui cherche quel code | nos adresses IP (réseau local compris) publiées pour chaque code, la même adresse IP pour le code du moment et le code permanent ; qui cherche quel code |
| Observateur local (fournisseur d'accès, Wi-Fi) | les adresses jointes (relais, ou pair en direct) ; tailles et instants des paquets : cellules de taille fixe pendant une conversation, images, fichiers, voix et vidéo tels qu'ils sont | les adresses IP des pairs, joints en direct ; mêmes tailles et instants qu'en mode normal |

## Trafic propre de la WebView (`additionalBrowserArgs`)

La fenêtre `main` de `src-tauri/tauri.conf.json` porte ses arguments de WebView2 :

```
--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --autoplay-policy=no-user-gesture-required --disable-component-update --disable-background-networking
```

Avec wry 0.55.1, une chaîne fournie **remplace** tous les arguments par défaut. Les trois valeurs
de `--disable-features` posées par Tauri et la lecture automatique sont donc reprises telles
quelles. Les deux derniers arguments sont l'ajout :

- `--disable-background-networking` : sans lui, la WebView contacte d'elle-même, au repos,
  `config.edge.skype.com` (environ 0,3 s après le lancement) puis `edge.microsoft.com` (environ
  60 s) ;
- `--disable-component-update` : sans lui, elle télécharge une mise à jour de ses composants sur un
  CDN, en clair sur le port 80, entre 61 et 67 s après le lancement (environ 5,35 Mo).

**Mesuré sur un poste** avec la chaîne complète : aucune connexion TCP distante des processus de la
WebView sur deux lancements neufs de 100 s, une relance de 100 s et un lancement de 900 s. La
non-régression passe : la fenêtre charge, les Réglages s'ouvrent, une image `blob:` s'affiche,
aucune erreur de console ni violation de CSP.

**Limites :**

- une seule machine, un seul réseau, une seule version du moteur (159.0.4402.55) ;
- les contrôles périodiques au-delà de 15 minutes ne sont pas couverts ;
- ne se coupent pas par là : le service de mise à jour d'Edge du système, la télémétrie de Windows,
  les requêtes DNS, et le trafic propre de `ghost-link.exe` (relais et annuaire iroh, vérification
  de mise à jour) ;
- `--disable-component-update` fige les listes de révocation livrées avec le moteur. Cela ne
  compte que pour une connexion TLS faite par la WebView elle-même, c'est-à-dire un serveur TURN en
  `turns:` (vidéo WebRTC, coupée par défaut).

Garde : `la_webview_garde_ses_arguments_sans_rien_qui_l_affaiblisse` (`main.rs`) exige une seule
liste `--disable-features` avec les trois valeurs de Tauri, les trois autres arguments, et
l'absence de tout argument qui affaiblit la vue ou détourne son trafic (débogage distant, y compris
`--remote-debugging-address`, `--remote-allow-origins`, `--disable-web-security`, `--no-sandbox`,
`--disable-gpu-sandbox`, `--ignore-certificate-errors`, `--allow-running-insecure-content`,
`--disable-site-isolation-trials`, `--proxy-server`, `--proxy-pac-url`, `--load-extension`).

## Pourquoi l'annuaire n0, et pas la DHT BitTorrent

Étudié en décembre 2026, non intégré. Chercher ses amis dans la DHT « mainline » supprimerait le
tiers unique qui voit toutes les recherches, mais :

- c'est changer d'observateur, pas s'en passer : les adresses IP seraient rangées en clair chez une
  vingtaine de nœuds inconnus, renouvelées chaque heure, et lisibles par quiconque vise un code
  précis ; les nœuds d'amorçage verraient chaque démarrage ;
- la surface d'attaque grandirait : environ 11 600 lignes de code réseau de plus, et un socket qui
  décode les datagrammes de n'importe quel nœud d'Internet ;
- la connexion n'y gagnerait rien : la DHT ne remplace pas le relais, et un ami resté sur
  l'annuaire n0 deviendrait introuvable ;
- le trafic se reconnaîtrait comme du BitTorrent, avec une activité de fond permanente.

Si ce choix est repris un jour : une option coupée par défaut, sous « sans relais » seulement, sans y
publier le code du moment, et avec les seules adresses publiques.

## Ce qui est vérifié

**Tests Rust** : les tests `p8_` de :

- `tunnel/enregistrement.rs` : paliers de Padmé, 1 à 255 octets donnent le même enregistrement,
  bourrage non canonique refusé, enregistrement de fin non vide refusé ;
- `tunnel/cadence.rs` : trames qui traversent les cellules, remise en ordre, cellules hostiles
  (doublon, trop loin, longueur, octet après la charge), cellule manquante trop longtemps, cellules
  abîmées au hasard sans panique, même silhouette pour un message ou trente, message reçu qui couvre
  notre sens, trame de service qui ne lance pas la couverture, réglage coupé sans leurre, long
  message plus rapide, échecs d'envoi signalés, fin de couverture tirée au hasard, message en cours
  qui garde ses créneaux après la fin de la couverture, rythme par défaut égal à celui annoncé,
  envoi refusé qui ne reste jamais en attente (trame démesurée, file pleine, lien fermé), rafale
  jamais au-delà de son plafond, retard jamais rattrapé en salve ;
- `tunnel/lien.rs`, sur de vraies connexions QUIC locales : messages par les cellules, cellule
  refusée par le pair, cellule en double ou mal terminée, couverture arrêtée avec le dernier lien,
  leurres comptés par le ratchet, plus de cellules que la fenêtre ;
- `net.rs` : messages de la session et du groupe par les cellules, trames de groupe relues à
  l'identique, message de groupe qui couvre tous les liens du groupe, membre injoignable qui ne
  fait pas échouer la diffusion, chaque message de conversation reçu ou envoyé qui lance la
  couverture (et aucune trame de service), en groupe seul un chat reçu la lance, composition d'un
  pair muet abandonnée dans son délai ;
- `audio.rs` : `p8_la_sourdine_envoie_du_silence_de_la_taille_de_la_voix`.

Hors préfixe `p8_` : texte d'échec propre au mode « sans relais » (dans
`un_pair_d_avant_le_tunnel_est_annonce_comme_version_incompatible`, `net.rs`) ; `reglages.rs` :
valeurs par défaut, fichier tenu fermé, abîmé, fichier d'avant la couche 6.

**Tests UI** : `tests-ui/presence-logique.test.mjs`.

**Mutation (18 décembre 2026)** : 82 mutants, 82 tués, chacun par un test nommé. La première campagne (60 mutants)
laissait 8 survivants, tous des trous de tests : six tests ajoutés. Une critique de complétude a
ajouté 19 mutants sur des décisions que rien n'attaquait, et cinq tests. Trois mutants de plus
visent le délai de composition. Aucun défaut du code n'est sorti de la campagne.

**Bout en bout (18 décembre 2026)** : scénario `l6-trafic`, deux instances réelles, 50 vérifications : réglages par
défaut et relus après relance, dix messages par sens dans l'ordre, borne `CHAT_MAX` (un message de
262 144 octets passe, un octet de plus est refusé avec un avis et revient dans le champ), demande
d'ami, appel proposé puis refusé, groupe, couverture coupée, présence à la demande puis sondes
automatiques, mode « sans relais » (annoncé, actif après relance, aucune connexion TCP tenue, deux
pairs dans ce mode qui se joignent), et l'échec en 30 s d'une composition vers un pair resté en
mode normal. Le scénario ne regarde pas les paquets : la couverture elle-même, la sourdine à débit
constant et la silhouette d'une conversation se vérifient à la main (checklist, section
« Couche 6 »).

Non vérifié par un test automatique : le comportement d'iroh en mode « sans relais » (publication
des adresses, absence de percée de NAT) ; il se vérifie à la main, à deux PC (checklist, section
« Couche 6 »).
