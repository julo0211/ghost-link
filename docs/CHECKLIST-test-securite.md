# Checklist de test ghost link : lot sécurité (couches 0 à 9)

> À dérouler sur deux PC différents (trois pour les groupes) avec une build du lot, AVANT toute
> publication. Deux instances sur le même PC partagent la même identité (`identity.key`) et ne
> testent donc pas un vrai pair. Un PC reste sur la dernière version publiée (0.38.x). Un pair du
> lot ne lui ouvre ni session ni groupe, dans aucun sens : seule la présence reste commune. Ce PC
> ne sert donc qu'au cas « version incompatible » (couches 2 et 8) et aux pastilles de présence.
> Aucune 0.39 sans ce lot n'a été publiée : le lot EST la 0.39.0, il n'y a pas d'autre « 0.39 »
> à mettre en face.
>
> Chaque section dit d'abord ce que les tests automatiques ont déjà vérifié sur une seule machine.
> Ne reste à la main que ce qu'ils ne couvrent pas : deux vraies machines, deux réseaux, l'oreille
> et l'œil. Une famille de tests se rejoue par son préfixe (`cargo test --locked p8_`, depuis
> `src-tauri`), ceux de l'interface par `npm test`.

## Couche 0 : vérification du PC

> **Ce qui change :** (détail et limites : `docs/securite/machine-v1.md`)
> - ghost link **regarde** le PC qui porte les clés, en lecture seule, sans droits d'administrateur
>   et sans lancer de processus. Il ne change aucun réglage de Windows : il dit ce qu'il voit et où
>   corriger.
> - Neuf constats, dans Réglages → Sécurité → « Ce PC (couche 0) » : chiffrement du disque système,
>   veille prolongée, fichier d'échange, démarrage sécurisé, puce TPM, coffre, image mémoire après un
>   écran bleu, pare-feu, droits de l'application. Chacun est « Alerte », « Inconnu », « Info » ou
>   « OK ». Une lecture manquante ou une valeur inattendue donne « Inconnu », jamais « OK ».
> - Veille prolongée, fichier d'échange et image mémoire sont croisés avec le chiffrement du disque :
>   en clair, alerte ; disque chiffré, info.
> - Coffre ouvert qui n'est pas scellé par la puce alors que ce PC en a une utilisable : alerte
>   « Coffre ouvert sans la puce », avec la raison.
> - Au **premier lancement**, une bannière propose la vérification à chaque démarrage (« Activer la
>   vérification » / « Non merci »). La réponse est gardée dans `securite.json` (clé
>   `verification_machine`) ; la bannière ne revient plus.
> - Vérification active : à chaque démarrage, UN seul avis s'il y a au moins une alerte. Le bouton
>   « Vérifier maintenant » marche toujours, même après « Non merci ».
> - Coffre créé, ouvert ou mis de côté pendant que la liste est affichée : elle est refaite toute seule.
>
> **Déjà vérifié sur une machine :** tests `p10_` de `machine.rs` (neuf constats dans
> l'ordre pour tous les états du coffre, de la puce et de la protection ; relevé vide ou valeur
> inattendue sans aucun OK ; chaque constat et ses croisements avec le disque ; stratégie de pare-feu
> prioritaire dans les deux sens ; coffre ouvert sans la puce, raison telle quelle ; coffre verrouillé
> muet sur la puce ; aucune phrase qui dit plus que la lecture ; textes sans emoji ; chaque réglage lu
> à sa place, sur un registre factice ; relevé réel sur la machine de test sans panique) et de
> `reglages.rs` (réponse absente, refus gardé, fichier d'avant la couche 0) ; tests UI de
> `machine-logique.ts`. Constats du 20 décembre 2026 : 284 défauts posés exprès, tous arrêtés ; 183
> vérifications en 97 s par un scénario de bout en bout qui vit hors de ce dépôt, sur six profils
> jetables, vrai binaire et vrais clics (premier lancement, réponses, liste face à une lecture
> indépendante du registre, aucun processus lancé, jeton sans droits d'administrateur).

Toutes les commandes ci-dessous **lisent** seulement. Les lancer dans un terminal ordinaire (pas en
administrateur), sauf mention. Ne rien corriger sur le PC pendant le test : on compare.

### Premier lancement

- [ ] **Proposition** : profil neuf (ou `securite.json` sans `verification_machine`). Au lancement,
      la bannière « ghost link peut vérifier, à chaque démarrage et en lecture seule, que ce PC
      protège tes clés … Il ne change rien au PC. » s'affiche, avec « Activer la vérification » et
      « Non merci ». Le bloc « Ce PC » de Réglages est vide et sa case décochée.
- [ ] **« Non merci »** : la bannière disparaît ; aucune vérification, aucun avis ; la case reste
      décochée. `securite.json` contient `"verification_machine": false`. Relancer : pas de
      bannière, pas de vérification. « Vérifier maintenant » remplit quand même la liste.
- [ ] **« Activer la vérification »** (autre profil neuf) : la bannière disparaît, la case se coche,
      la liste se remplit. S'il y a au moins une alerte, UNE notice : « Vérification de ce PC :
      N alerte(s). Détail et corrections dans Réglages → Sécurité → Ce PC. » ; sans alerte, aucune
      notice. `securite.json` contient `"verification_machine": true`. Relancer : pas de bannière,
      la vérification repart seule et l'avis (s'il y a une alerte) revient une fois.
- [ ] **Réponse par la case** : profil neuf, ne pas toucher la bannière, cocher la case dans
      Réglages : la bannière disparaît, aucune vérification tout de suite ; au lancement suivant,
      pas de bannière et la vérification part.

### Bloc de Réglages

- [ ] **Liste** : neuf lignes, les « Alerte » en haut, puis « Inconnu », « Info », « OK ». Chaque
      ligne a un titre, ce qui a été vu et un conseil qui dit où changer le réglage. Aucun emoji dans
      les textes des constats.
- [ ] **Synthèse** sous la liste : « Aucune alerte sur N points lus » ou « N alerte(s) sur
      N points lus », suivi de « ; N point(s) n'a/n'ont pas pu être lu(s). » s'il y a des
      « Inconnu ». Le total lus + illisibles fait 9. Jamais le mot « vérifiés ».
- [ ] **Bouton** : « Vérifier maintenant » est grisé pendant la vérification (« Vérification… »),
      puis la liste est remplacée (pas de doublon). Aucune notice, même avec des alertes. Le Journal
      reçoit une ligne « Vérification de ce PC : … ».
- [ ] **Rien n'a changé sur le PC** : relancer chaque commande de la section suivante après
      plusieurs vérifications : mêmes valeurs qu'avant.

### Chaque constat face à une lecture indépendante de Windows

- [ ] **Disque** :
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\BitLockerStatus" /v BootStatus`
      et Panneau de configuration → Chiffrement de lecteur BitLocker. `0x0` : « Disque système non
      chiffré » (Alerte). `0x1` avec le profil sur C: : « Disque système chiffré » (OK). Valeur
      absente : « Chiffrement du disque inconnu ». Le Panneau de configuration doit dire la même
      chose que la ligne.
- [ ] **Veille prolongée** :
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled`,
      `powercfg /a`, et `dir /a C:\hiberfil.sys` (dans `cmd`). `HibernateEnabled` à `0x0` :
      « Veille prolongée coupée ». À `0x1` (ou valeur absente et `hiberfil.sys` listé) : « Veille
      prolongée … » en Alerte sur disque en clair, en Info sur disque chiffré. Valeur absente et pas
      de `hiberfil.sys` : « coupée ». Noter ce que dit `powercfg /a` à côté (limite connue : un
      fichier réduit, démarrage rapide seul, compte comme « active »).
- [ ] **Fichier d'échange** :
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v NtfsEncryptPagingFile`,
      `fsutil behavior query encryptpagingfile` (si la commande refuse sans droits, s'en tenir à
      `reg query`) et
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v ClearPageFileAtShutdown`.
      `NtfsEncryptPagingFile` à `0x1` : « Fichier d'échange chiffré » (OK). À `0x0` sur disque en
      clair : « Fichier d'échange en clair » (Alerte), avec « Il est vidé à l'arrêt de Windows. » si
      `ClearPageFileAtShutdown` vaut `0x1`. Sur disque chiffré : « Fichier d'échange sur disque
      chiffré » (Info). Noter aussi l'emplacement :
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v PagingFiles`
      (non lu par ghost link : s'il est hors de C:, le constat ne le sait pas).
- [ ] **Démarrage sécurisé** :
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State" /v UEFISecureBootEnabled`
      et `msinfo32`, ligne « État du démarrage sécurisé ». `0x1` / « Activé » : « Démarrage
      sécurisé actif » ; `0x0` / « Désactivé » : « Démarrage sécurisé coupé » (Alerte) ; valeur
      absente / « Non pris en charge » : « Démarrage sécurisé inconnu ».
- [ ] **Puce** : `tpm.msc` (« Gestion du module de plateforme sécurisée »). « Le module TPM est
      prêt à être utilisé », version 2.0 : « Puce de sécurité utilisable » (OK). « Aucun module TPM
      compatible » : « Pas de puce de sécurité utilisable » (Alerte). La vérification ne doit rien
      ajouter au compteur d'échecs de la puce (même page, « Informations de verrouillage du TPM »,
      avant et après dix vérifications).
- [ ] **Coffre** : comparer à la ligne « Coffre : … » plus haut dans Réglages → Sécurité. Coffre
      ouvert scellé par la puce : « Coffre créé », « … scellé par la puce TPM de ce PC ». Coffre
      verrouillé (« Plus tard » au démarrage) : « Coffre créé », « … il est verrouillé. », aucun mot
      sur la puce. Profil sans coffre : « Pas de coffre » (Alerte) ; créer alors le coffre, liste
      affichée : la ligne passe à « Coffre créé » sans toucher au bouton.
- [ ] **Image mémoire** :
      `reg query "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl"` (valeurs `CrashDumpEnabled`,
      `DumpFile`, `DedicatedDumpFile`)
      et `sysdm.cpl` → Paramètres système avancés → Démarrage et récupération → Paramètres, menu
      « Écriture des informations de débogage ». `0x7` : « Pas d'image mémoire complète », « … une
      image mémoire automatique (celle du noyau) » ; `0x3` : « … une petite image mémoire » ; `0x2` :
      « … une image mémoire du noyau » ; `0x0` : « … aucune image mémoire » ; `0x1` (« Image mémoire
      complète » ou « active ») : Alerte sur disque en clair, Info sur disque chiffré. Sur disque
      chiffré, si `DumpFile` ou `DedicatedDumpFile` désigne un autre disque : « Image mémoire complète
      sur un autre lecteur » (Inconnu).
- [ ] **Pare-feu** : pour chaque profil,
      `reg query "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile" /v EnableFirewall`
      (puis `StandardProfile`, puis `PublicProfile`), la stratégie
      `reg query "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall" /s`, et
      `netsh advfirewall show allprofiles state`. Trois profils à `0x1` sans stratégie : « Pare-feu
      activé », conseil « Seul le réglage est lu ». Sécurité Windows → Pare-feu et protection du
      réseau doit dire « activé » pour les trois.
- [ ] **Droits** : Gestionnaire des tâches → Détails, colonne « Élevé » (à ajouter par clic droit
      sur les en-têtes) sur le processus de ghost link. « Non » : « Droits ordinaires » (OK).

### Cas qui demandent un autre PC (ou une machine de test)

- [ ] **Disque chiffré par BitLocker** (Windows Pro) : `BootStatus` doit valoir `0x1`, et la ligne
      dire « Disque système chiffré » (OK). Veille prolongée, fichier d'échange non chiffré et image
      complète passent en Info, plus en Alerte. **Premier contrôle de la valeur 1 sur un vrai disque
      chiffré** : noter ce que donne `reg query`.
- [ ] **BitLocker suspendu** (Panneau de configuration → « Suspendre la protection », sur une
      machine de test) : noter `BootStatus` et ce que dit la ligne « Disque ». Si elle dit encore
      « chiffré », c'est la limite documentée : le conseil doit parler de la protection
      « suspendue ». Reprendre la protection ensuite.
- [ ] **Windows Famille avec « Chiffrement de l'appareil »** : noter `BootStatus` et la ligne
      « Disque » ; Paramètres → Confidentialité et sécurité → Chiffrement de l'appareil doit dire la
      même chose. Si la valeur est absente : « Chiffrement du disque inconnu », jamais « OK ».
- [ ] **PC sans puce** (ou TPM coupé dans l'UEFI d'un PC de test) : « Pas de puce de sécurité
      utilisable » (Alerte). Coffre ouvert créé sans puce : « Coffre créé », « … il n'est pas scellé
      par une puce TPM », en OK (pas une deuxième alerte).
- [ ] **Coffre ouvert sans la puce sur un PC qui en a une** (coffre créé avec le TPM coupé, puis TPM
      réactivé, ajout raté) : « Coffre ouvert sans la puce » (Alerte), « Raison : … » lisible, sans
      « sans-tpm » ; le conseil dit de verrouiller puis rouvrir le coffre. Après une ouverture où la
      puce entre dans le coffre, la ligne repasse à « … scellé par la puce TPM de ce PC ».
- [ ] **Lancement en administrateur** (clic droit → « Exécuter en tant qu'administrateur ») :
      « ghost link tourne en administrateur » (Alerte), et l'avis du démarrage le compte. Colonne
      « Élevé » du Gestionnaire des tâches : « Oui ». Même alerte, même en lançant l'application
      normalement, sur une session du compte « Administrateur » intégré : le conseil doit le dire et
      renvoyer vers un compte ordinaire.
- [ ] **Pare-feu coupé par stratégie** (PC de domaine, ou `gpedit.msc` sur une machine de test :
      profil public « Désactivé ») : `reg query "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall" /s`
      montre `EnableFirewall` à `0x0` sous `PublicProfile` ; la ligne dit « Pare-feu coupé »,
      « … pour le profil public », même si le réglage local vaut `0x1`.
- [ ] **Dossier de données sur un autre lecteur** (profil Windows déplacé sur D:, y compris par une
      jonction de `C:\Users` vers D:) : avec C: chiffré, « Dossier de données sur un autre lecteur »
      (Inconnu), jamais « OK ».

## Couche 1 : transport post-quantique

> **Ce qui change :** l'échange de clés TLS est hybride, X25519MLKEM768 (ML-KEM-768 + X25519,
> implémentation pure Rust de noq sur RustCrypto `ml-kem`). Deux pairs du lot le négocient
> toujours ; face à un client qui n'offre pas l'hybride (la 0.38, sur la présence, seul protocole
> encore commun), l'échange retombe sur X25519 sans aller-retour de plus.
> AES-256-GCM d'abord ; AES-128-GCM reste négociable, au deuxième rang, parce que QUIC en a besoin
> pour ses paquets Initial (seul un pair modifié pourrait le faire choisir). Pas de cache de
> session TLS (`max_tls_tickets(0)`). Opus en débit constant : 32 kb/s pour la voix, 64 kb/s pour
> le son d'écran. Vidéo WebRTC (caméra) coupée par défaut, aucun serveur STUN par défaut, partage
> d'écran natif par défaut.
>
> **Déjà vérifié sur une machine :** tests `t1_` à `t6_` et `l1_` de `net.rs` (connexions QUIC
> locales réelles : hybride des deux côtés entre pairs du lot, X25519 face au fournisseur de la 0.38
> et à un fournisseur sans hybride, dans les deux sens, PQ seul refusé par un serveur classique, ami
> qui passe en post-quantique
> rejoint sans indice de groupe périmé) ; banc mixte `experiences-migration-iroh-1.6`
> (`jouer.ps1 -Cible 1.7 -Fournisseur pq`) face à de vrais binaires iroh 0.98 ; e2e `l1-tls`
> (deux instances de l'app, X25519MLKEM768 et « 🔐 post-quantique » des deux côtés) et `l1-video`
> (réglages vidéo) ; test `l1_opus_voix_et_son_d_ecran_en_debit_constant`.
>
> **Face à une 0.38.x :** plus de session ni de groupe depuis la couche 2 (cas « version
> incompatible », section suivante). Le seul échange de clés classique qui reste est celui de la
> présence, qui ne porte aucune donnée et n'écrit rien au Journal. Un « ⚠️ Échange de clés
> classique » sur une session ou un lien de groupe ne peut venir que d'une app modifiée ; sur une
> session, le libellé dit alors « ⚠️ TLS classique (tunnel post-quantique) ».

- [ ] **Lot ↔ lot, deux réseaux différents** (via relais) : Journal « 🔐 Échange de clés
      post-quantique (X25519MLKEM768) » des deux côtés ; libellé de session « 🔐 post-quantique ».
      Chat, fichier, voix.
- [ ] **Présence face à une 0.38.x, dans les deux sens** : ⟳ chez chacun montre l'autre en ligne ;
      aucune ligne « Échange de clés » au Journal (la présence n'ouvre ni session ni tunnel).
      « Se connecter » échoue : c'est le cas « Version incompatible » des couches 2 et 8.
- [ ] **Ami mis à jour pendant que l'autre tourne** : B est en 0.38.x ; A (lot), déjà lancé, le
      sonde (⟳). B passe au lot et redémarre ; A clique « Se connecter » SANS redémarrer : la
      session passe, le Journal dit « post-quantique » (pas d'indice de groupe périmé).
- [ ] **Groupe de trois** dont un pair 0.38.x : entre les deux pairs du lot, une ligne « (groupe) »
      post-quantique au Journal, appel de groupe et partage natif ; pour l'ancien, aucune ligne
      « Échange de clés », une seule notice « version » (couches 2 et 8).
- [ ] **Voix à débit constant** : parole, rires, chuchotements et silence restent corrects à
      32 kb/s ; musique partagée (son d'écran) correcte à 64 kb/s.
- [ ] **Build signée** (l'installeur produit par `.\scripts\build-signed.ps1`, pas `cargo tauri
      dev`) : un appel 1-à-1 entre deux PC, les deux s'entendent (Opus est compilé depuis les
      sources livrées dans `src-tauri/vendor`).
- [ ] **Caméra coupée par défaut** : 📹 affiche une bannière « 📵 … WebRTC … » ; Réglages →
      « 📹 Vidéo WebRTC » demande une confirmation qui dit « PAS post-quantique » ; une fois
      activée, la caméra fonctionne ; décocher arrête la caméra et ferme les connexions WebRTC.
- [ ] **Partage d'écran natif par défaut** (case cochée et grisée tant que WebRTC est coupé) :
      visible chez les autres membres du groupe.
- [ ] **Un pair qui envoie de la vidéo WebRTC** : dans un groupe, A active « 📹 Vidéo WebRTC » et
      allume sa caméra ; chez B, qui l'a laissée coupée : UNE bannière « 📵 … envoie de la vidéo
      WebRTC … », pas de vignette, pas de boîte de confirmation.
- [ ] **Aucun STUN** : avec WebRTC activé et le champ STUN vide, la caméra fonctionne entre deux PC
      du même réseau local ; aucune requête vers `stun.l.google.com` (moniteur réseau, Resmon ou
      Wireshark).

## Couches 2 et 8 : tunnel post-quantique, coffre, appairage en personne

> **Ce qui change :**
> - Un **coffre** chiffré par la phrase de passe (Argon2id 1 Gio, t = 2, puis DPAPI) garde
>   l'identité post-quantique (racine SLH-DSA-SHA2-256s, Ed25519 + ML-DSA-87, clé McEliece
>   6688128 statique), les épingles et les secrets d'appairage. Une modale le demande à chaque
>   lancement ; tant qu'il est fermé, aucun ami ne peut te joindre et les groupes ne se
>   reconnectent pas.
> - Chaque session 1-à-1 et chaque lien de groupe passent par un **tunnel** au-dessus de TLS
>   (ALPN `/1`) : X25519 + ML-KEM-1024 + FrodoKEM-1344 + Classic McEliece, signatures Ed25519 ET
>   ML-DSA-87, lié à l'exporteur TLS et, entre amis appairés, à un secret d'appairage qui avance
>   après chaque session.
> - **Statut de chaque ami** : jamais vu, épinglé (au premier contact), appairé (en personne),
>   clé changée. **Appairage en personne** par un code de 56 symboles, valable 10 minutes et une
>   fois. Option « appairés seulement ».
> - **Rupture de protocole** : plus de session ni de groupe avec un pair 0.38.x, annoncé comme
>   « version incompatible ». La présence (`/0`, hors tunnel) ne change pas.
>
> **Déjà vérifié sur une machine :** tests `p5_` de `tunnel/` et `crypto/`, plus une mesure
> Argon2id et une campagne longue ignorées par défaut (poignées de main
> sur de vraies connexions QUIC locales dans les trois modes, chaque motif de refus et son texte
> selon qui refuse, secret d'appairage qui avance sous sessions concurrentes et pertes, croisement
> des composeurs, file d'admission, coffre altéré, tronqué ou aux paramètres hors bornes, pile
> d'un thread tokio) ; une campagne de mutation sur la poignée de main (17 mutants, 17 tués) ;
> `un_pair_d_avant_le_tunnel_est_annonce_comme_version_incompatible` et
> `le_maillage_signale_un_membre_d_une_autre_version_une_fois_par_fenetre` (vraies alertes TLS
> 120) et `un_pair_muet_mais_present_est_annonce_comme_autre_version` (un vrai 0.38 se tait au lieu
> de répondre : mesuré sur le banc mixte avec iroh 0.98, pas encore entre deux applis) ; les
> `t19_` de `net.rs` et `tunnel/etat.rs` (ami à jour qui relance son appli pendant la composition,
> session et groupe : connecté sans notice ; membre muet : une notice ; pair éteint : échec dans le
> délai annoncé ; code du moment composé pour un groupe ou un appairage ; notice « version » dite une
> fois, redite après une connexion réussie) ; tests UI de `coffre-logique.ts` et du contrat DOM ; e2e `l2-coffre` (deux instances de
> l'app, profils jetables, 58 vérifications : coffre, session identifiée, clé changée d'un ami
> épinglé puis d'un ami appairé, appairage par un code tapé en minuscules, redémarrage,
> « appairés seulement ») et `c9-tt` (groupe créé entre deux coffres ouverts). Chaque e2e vérifie
> que l'identité réelle de la machine n'est pas touchée. Mutants et vérifications : comptes du 13
> décembre 2026.

- [ ] **Mise à jour d'un PC existant** : au premier lancement, la modale « Crée ton coffre »
      s'ouvre ; le code permanent (Réglages) est le MÊME qu'avant la mise à jour, les amis n'ont
      rien à refaire. Sur le PC le plus modeste disponible, noter la durée de création et le pic
      de mémoire (Argon2id réserve 1 Gio).
- [ ] **Redémarrage** : la phrase est demandée ; une mauvaise phrase donne « incorrecte » et la
      modale reste ouverte ; la bonne redonne la même empreinte post-quantique. Noter la durée
      d'ouverture (≈ 1 s attendue en release).
- [ ] **Coffre laissé fermé** (« Plus tard ») : bannière « coffre verrouillé » ; un ami qui
      compose lit « le pair n'a pas ouvert son coffre » ; chez soi, une simple ligne au Journal.
      Ouvrir le coffre reconnecte les groupes sans redémarrer.
- [ ] **Premier contact, deux réseaux différents** (via relais) : la bannière de celui qui reçoit
      dit « identité post-quantique authentifiée » ; badges « épinglé » des deux côtés. Mesurer le
      temps entre « Se connecter » et la bannière : le premier contact échange environ 1 Mio par
      sens (clé publique McEliece). Chat, fichier, voix et partage natif dans la session.
- [ ] **Inconnu** : quelqu'un qui n'est pas ami compose le code du moment ; la bannière dit
      « code du moment : identité non vérifiée ».
- [ ] **Appairage en personne** : A affiche le code (🤝 puis « Afficher »), B le lit sur l'écran
      de A et le tape. Succès des deux côtés ; l'empreinte affichée chez B est celle des Réglages
      de A, comparée côte à côte, et inversement ; badges « appairé », verts et lisibles dans les
      quatre habillages, de jour comme de nuit. Un code expiré (attendre
      10 minutes) puis un code déjà utilisé sont refusés avec une explication. Refaire l'appairage cinq
      fois sur un réseau médiocre (partage de connexion d'un téléphone, loin de l'antenne) : jamais
      « appairé » chez B seul sans que B lise « ton ami ne l'a pas confirmé ».
- [ ] **Sessions appairées successives** : dix sessions en alternant qui compose, dont une coupée
      en pleine poignée de main (débrancher le réseau) ; la suivante passe toujours, jamais de
      « secrets d'appairage ne correspondent plus ».
- [ ] **Croisement** : A et B cliquent « Se connecter » au même instant (décompte à voix haute),
      cinq fois : une session s'établit chaque fois en moins de 20 s.
- [ ] **Clé changée, ami épinglé** : B met son coffre de côté et en crée un neuf ; A compose.
      Chez A : bannière rouge avec l'ancienne et la nouvelle empreinte, `#connStatus` dit que la
      clé de B a changé ; chez B : notice « ta clé d'identité n'est plus celle qu'il a retenue ».
      Comparer côte à côte la nouvelle empreinte avec les Réglages de B puis accepter : badge
      « épinglé », la session passe. Refuser : la bannière part, la connexion reste bloquée ; un groupe
      commun ne la rouvre pas, « Se connecter » la rouvre.
- [ ] **Clé changée, ami appairé** : même manipulation après un appairage. AUCUNE bannière ; A lit
      « secrets d'appairage ne correspondent plus … refaites l'appairage en personne », et B, s'il
      compose, « il attendait votre secret d'appairage ». Le ré-appairage affiche « Sa clé
      précédente a été remplacée par celle-ci », badge « appairé », la session passe.
- [ ] **Appairés seulement** (Réglages, avec confirmation) : un ami seulement épinglé est refusé
      avec « n'accepte que ses amis appairés », sans bannière chez celui qui a l'option ; un ami
      appairé passe ; un inconnu est refusé, sur le code permanent comme sur le code du moment.
- [ ] **Appairés seulement, liens déjà ouverts** : A est en session avec B (épinglé) et dans un groupe avec
      B et C (appairé). A allume l'option : la session et le lien de groupe avec B tombent aussitôt (et leur
      vidéo WebRTC, si elle est activée), la bannière de A nomme B, celle de B dit « ce pair n'accepte que
      ses amis appairés » ; C reste relié.
      Dans le panneau du groupe de A, B porte le badge « non appairé » ; rouvrir le groupe n'appelle pas B.
      A clique « Se connecter » vers B : la session s'ouvre et reste ouverte. Appairer A et B (🤝) : B revient dans le
      groupe sans rouvrir l'appli. Éteindre l'option : un membre épinglé revient aussi.
- [ ] **Groupe de trois PC du lot** : chat, images, appel, partage natif ; un membre qui ferme
      l'appli puis la relance et n'ouvre son coffre qu'une minute plus tard rejoint le groupe sans
      que les autres redémarrent.
- [ ] **Version incompatible** (lot ↔ 0.38.x) : le lot compose l'ancien ; au bout d'une demi-minute
      environ (33 s au plus), `#connStatus` dit « pair joignable, mais il ne répond pas sur le
      protocole de session … sans doute plus ancienne que la tienne », pas « hors ligne » ; un
      groupe qui contient l'ancien pair donne UNE notice « version », qui nomme les membres dans ce cas
      (dix au plus), pour tout le lancement, même avec une invitation en attente retentée chaque minute
      (fermer la bannière : elle ne revient pas) ; quand l'ancien compose le lot, seul l'ancien
      affiche une erreur. La pastille de présence reste juste dans les deux sens.
- [ ] **Refus de groupe, dit une fois** : A crée un groupe avec B, qui ne l'a pas encore ajouté en ami.
      A lit une notice « ajoutez-vous MUTUELLEMENT en amis » ; il la ferme : elle ne revient pas dans les
      cinq minutes, alors que l'invitation repart chaque minute. B ajoute A : l'invitation arrive à
      l'essai suivant. Même essai avec le coffre de B resté fermé (« le pair n'a pas ouvert son
      coffre »), puis avec B qui n'accepte que ses amis appairés, sans être appairé avec A : une notice
      chez A et une chez B, pas davantage. Pendant ce temps, « Se connecter » répond à chaque clic.
- [ ] **Ami à jour qui relance son appli** : A clique « Se connecter » vers B (même version), B
      ferme son appli puis la relance 10 à 25 s plus tard. La session passe ou, si B a relancé
      trop tard, « pair injoignable » : jamais « sa version est sans doute plus ancienne ». Même
      essai avec un groupe : A ouvre son coffre, B relance son appli 3 à 7 s après ; aucune notice
      « version ». Refaire les deux en mode « sans relais » (sur le même réseau), puis en mode
      normal sur deux réseaux différents (via relais).
- [ ] **Premier contact lent dans un groupe** (deux réseaux, via relais, profils neufs) : A crée un
      groupe avec B qu'il n'a encore jamais joint. Si le premier lien échoue (délai de 8 s), aucune
      notice « version » ; le groupe se rejoint ensuite tout seul par les essais suivants
      (invitation retentée chaque minute) : chat et appel passent sans redémarrer.
- [ ] **Demande sur le code du moment, code changé** : B compose A sur son code du moment ; avant de
      répondre, A change de code du moment (« 🔄 Changer »). La bannière « … veut se connecter à
      toi » de A disparaît d'elle-même, sans clic, et le Journal dit « ⌛ La demande de connexion
      de … n'attend plus (délai écoulé, code changé ou pair reparti). » ; une demande suivante de B
      s'affiche normalement. Refaire l'essai avec A déjà en session avec C, et B (qui n'a pas A dans
      ses amis) qui change SON code du moment pendant que sa demande attend : même disparition chez
      A, et la session avec C continue.
- [ ] **Accepter trop tard** : B compose A, puis ferme son appli à l'instant où A clique sur
      « Accepter » (recommencer jusqu'à tomber dans la fenêtre). Chez A, une seule notice : « ⌛ La
      demande de connexion de … n'attend plus … », et le Journal ne dit PAS « Connexion acceptée. » ;
      ou, un instant plus tôt, « le pair a raccroché avant l'ouverture de la session. ».
- [ ] **Appel accepté sans micro** : débrancher les micros de B (ou les désactiver dans les paramètres
      de son de Windows), A appelle B, B accepte : notice chez B « 📞 Appel accepté, mais impossible à
      démarrer : aucun micro détecté », et chez A l'appel s'arrête tout de suite (Journal « Le pair a
      raccroché. »).
- [ ] **Deux demandes à la suite** : B compose A, puis C compose A. La bannière montre la première, avec « (+1 en attente) ». Ne pas répondre : au
      bout de 45 s elle disparaît et la seconde s'affiche ; un clic immédiat sur « Accepter » est
      refusé avec « La demande affichée vient de changer : relis-la, puis clique de nouveau. » ; un
      clic une seconde plus tard répond bien à la seconde. Le nom affiché ne change pas tout seul
      pendant ce temps.
- [ ] **Code du moment** : A ajoute B en ami avec le code du moment de B (pas le permanent), puis
      l'invite dans un groupe, et tente l'appairage. Le texte dit que la version diffère OU que le
      code enregistré est son code du moment, et qu'il faut son code permanent.
- [ ] **Acceptation d'ami perdue** : B compose le code permanent de A, lui envoie une demande d'ami,
      puis ferme son appli à l'instant où A clique sur « Accepter » (recommencer jusqu'à tomber dans la
      fenêtre : trop tôt, la bannière part avec la session ; trop tard, l'acceptation est arrivée). Chez
      A : notice « 🤝 … est dans tes amis, mais ne le sait pas … », et le Journal ne dit PAS « Demande
      d'ami acceptée. ». B relance son appli, A le joint depuis sa liste d'amis, B accepte la connexion :
      Journal de A « … : acceptation envoyée. », et A paraît dans les amis de B sans autre clic.
      Refaire la même perte, mais c'est B qui rappelle A : l'acceptation NE repart PAS (B, sans A dans
      ses amis, compose depuis son code du moment). B renvoie sa demande, A accepte, et A paraît chez B.
- [ ] **Coffre illisible** (sur un PC de test, après une copie du dossier
      `%LOCALAPPDATA%\ghost-link`) : remplacer `coffre.bin` par une version tronquée. La modale
      dit « Coffre illisible » avec la raison ; « Mettre de côté » garde la copie (chemin affiché)
      et permet d'en créer un neuf ; rien n'est effacé.

## Couches 3 et 4 : ratchet de session et cascade

> **Ce qui change :**
> - Pendant une session 1-à-1, et sur chaque lien d'un groupe, les **clés changent toutes les
>   60 s** tant qu'il y a du trafic. Chaque « pas » mélange la clé courante avec trois échanges de
>   clés neufs (X25519, ML-KEM-1024, FrodoKEM-1344) ; l'ancienne clé est effacée de la mémoire
>   120 s après le pas. Quelqu'un qui volerait plus tard la mémoire de l'appareil ne relit pas le
>   trafic enregistré avant (fenêtre d'au plus ≈ 3 minutes). Un fichier ou un partage d'écran
>   garde la clé de son ouverture jusqu'à sa fin.
> - Rien n'est visible quand tout va bien. Un pas coûte ≈ 46 Kio (23 Kio dans chaque sens). Sans
>   trafic, pas de pas. Mais les leurres de la couche 6 (coché par défaut) comptent comme du
>   trafic : les pas continuent donc 10 à 15 minutes après le dernier message, puis s'arrêtent.
> - Un pas qui échoue (message altéré, rejoué, hors séquence, ou aucun accusé en 210 s alors que
>   la connexion vit) coupe la session, et les deux côtés lisent « connexion coupée : le
>   renouvellement des clés de la session a échoué … ». Une simple coupure réseau reste une
>   déconnexion ordinaire.
> - **Cascade (couche 4)** : dehors, QUIC/TLS en AES-GCM (AES-256 préféré entre pairs du lot) ;
>   dedans, le tunnel en XChaCha20-Poly1305 avec ses propres clés. Il faut casser les deux.
> - Le format du tunnel a changé (époque en tête de chaque flux et de chaque datagramme) : toutes
>   les machines du test doivent avoir **exactement la même build** du lot.
>
> **Déjà vérifié sur une machine :** tests `p6_` de `tunnel/` et `net.rs` (un pas donne la
> même racine des deux côtés et chaque secret ou donnée publique y compte ; deux époques au plus
> et effacement après la grâce ; canal de contrôle authentifié, ordonné, sans rejeu ; trames
> altérées, géantes, rejouées, hors séquence ou fausses refusées ; pair muet ; trafic à travers
> les pas, datagramme de l'époque précédente pendant la grâce, flux d'une époque effacée refusé
> sans bloquer les suivants, sur de vraies connexions QUIC locales ; coupure annoncée des deux
> côtés, fermeture ordinaire jamais ; délai de l'accusé plus long que l'inactivité QUIC ;
> connexion qui meurt à l'échéance, comme au réveil d'une veille, jamais prise pour une panne) ;
> `l4_sans_aes_128_gcm_quic_ne_demarre_pas`. Le 13 décembre 2026 : campagne de mutation (28 mutants,
> 28 tués) ; e2e `l3-ratchet` (deux instances de l'app, 14 vérifications : 16 messages en 22 s à
> travers 4 pas des deux côtés, époques consécutives, image reçue après 4 pas, aucun pas pendant le
> silence, reprise dans les deux sens) ; les sept scénarios e2e précédents repassaient avec un pas
> toutes les 5 s (profil jetable).

- [ ] **Session longue, tout à la fois** (deux réseaux, via relais si possible) : 10 minutes de
      chat dans les deux sens, un appel vocal continu et le partage natif d'écran en 1080p60.
      Aucune coupure, aucun craquement ni gel qui reviendrait chaque minute, aucune notice
      « renouvellement des clés ».
- [ ] **Gros transfert à travers les pas** : un fichier dont l'envoi dure plus de 5 minutes ; il
      arrive entier (contrôle d'intégrité de l'appli), sans ralentissement visible chaque minute.
- [ ] **Groupe de trois PC** : 5 minutes de chat, images, appel de groupe et partage natif ; rien
      ne coupe (chacun des trois liens fait ses propres pas).
- [ ] **Coupure réseau** : en plein appel, couper le réseau d'un PC 90 s puis le rétablir : la
      session reprend (QUIC tient 180 s). Recommencer avec 4 minutes : déconnexion ORDINAIRE des
      deux côtés, jamais « renouvellement des clés … a échoué ».
- [ ] **Session silencieuse** : après un message, laisser la session ouverte 20 minutes sans rien
      faire (la couverture s'arrête entre 10 et 15 minutes, voir couche 6, et les pas avec elle),
      puis écrire : le message passe.
- [ ] **Consommation** (optionnel, connexion à quota) : une heure de chat léger via relais
      consomme ≈ 2,7 Mio de plus qu'avant le lot (un pas par minute).
- [ ] **Suite AES** (optionnel, Wireshark) : sur une session directe, la ServerHello (paquet
      Initial, que Wireshark déchiffre) annonce `TLS_AES_256_GCM_SHA384`.

## Couche 5 : masque jetable du chat à deux

> **Ce qui change :**
> - Entre deux amis **appairés en personne** (🤝), le **texte** du chat à deux peut être chiffré par
>   un masque jetable (coupé par défaut, ami par ami) : bouton 🎭 à côté du nom de l'ami. Chacun
>   crée SA moitié (512 Kio, 4 Mio ou 32 Mio) sur une **clé USB** et la donne à l'autre en main
>   propre, avec un code de 28 caractères affiché une seule fois. Le fichier
>   (`ghost-link-masque-<8 hex>.glmasque`) n'est écrit que sur un support amovible, et ghost link
>   refuse de l'envoyer.
> - Une fois les deux moitiés importées, la pastille de session dit « 🎭 <reste> · environ N
>   messages ». Avec « Exiger » (coché par défaut), un texte part sous masque ou ne part pas, et un
>   texte non protégé de cet ami est refusé. Images, fichiers, voix, vidéo et groupes ne sont jamais
>   sous masque.
> - Un profil restauré ou copié pendant qu'un masque sert est détecté dès que l'ami a reçu quelque
>   chose d'après la copie : la moitié est désactivée (« masque à refaire »). Une seule instance de
>   ghost link utilise les masques d'un profil (verrou).
> - Ce que la couche protège et ne protège pas : `docs/securite/masque-v1.md`.
>
> **Déjà vérifié sur une machine :** tests `p9_` (formats et sceau contre une référence Python
> indépendante, règles de position, tirage, fichiers réels et verrou sur NTFS, code de transfert,
> gestionnaire de session et simulation de deux pairs sous pertes, câblage réseau sur de vraies
> connexions QUIC locales, commandes) ; tests UI de `masque-logique.test.mjs`, d'autres sur la vraie
> page dans Edge sans fenêtre (`masque-page.test.mjs`) et le contrat des ids.
>
> La campagne de mutation est finie : les mutants nommés sont tous tués, chacun par son test désigné.
>
> **Pas encore joué**, à faire avant toute publication et à reporter ici : l'e2e `l5-masque` (deux
> instances sur un PC, la clé USB simulée par un dossier).
>
> **Préparation :** deux PC, deux comptes Windows, ghost link du lot sur chacun, coffres ouverts, A
> et B amis l'un de l'autre et **appairés en personne** (bouton 🤝 à côté du nom de l'ami, dans la
> liste d'amis). Une vraie clé USB (vue comme amovible par Windows), une seconde clé avec un verrou
> d'écriture physique (ou une carte SD avec son verrou), un disque USB que Windows voit comme fixe
> (boîtier SSD ou disque dur USB), un lecteur de cartes USB vide. Garder la clé USB sous la main de
> bout en bout : elle ne passe JAMAIS par un dossier synchronisé ni par Internet.

- [ ] **Création et import par une vraie clé, glisser-déposer réel.** Sur A : 🎭 à côté de B,
      taille 512 Kio, choisir la clé USB dans la liste, « Créer ma moitié sur la clé ». Le code
      s'affiche (7 groupes de 4) ; B le lit à l'écran de A (ne jamais le photographier). « J'ai
      fini » : le code disparaît. Éjecter la clé (« Retirer le périphérique en toute sécurité »), la
      brancher sur B. Sur B : 🎭 à côté de A, glisser le fichier `.glmasque` depuis l'Explorateur
      SUR LA FENÊTRE de ghost link (pas de chemin tapé), taper le code, « Importer » : « Moitié de A
      importée … Fichier écrasé puis supprimé de la clé » ; le fichier n'est plus sur la clé. B crée
      sa moitié sur la même clé, A l'importe de même. Sans reconnexion, les deux pastilles passent à
      « 🎭 480 Kio · environ 1 700 messages ». Un texte dans chaque sens porte la note « 🎭 ».
      Glisser ensuite un `.glmasque` sur la conversation (modale fermée) : « ouvre d'abord 🎭 … Il n'a
      pas été envoyé », et rien n'arrive chez l'autre.
- [ ] **Clé retirée pendant l'écriture.** Sur A (masque supprimé au préalable des deux côtés, ou
      autre ami), 🎭 → taille **32 Mio** (l'écriture dure plus longtemps) → « Créer ma moitié sur la
      clé », et arracher la clé pendant « Création… ». Attendu : « fichier non écrit sur la clé : … ;
      rien n'a été gardé », aucun code affiché. Fermer ghost link, le relancer, ouvrir le coffre :
      🎭 dit « aucun » masque avec cet ami (création et import proposés), aucune pastille.
- [ ] **Clé protégée en écriture.** Verrou d'écriture de la clé (ou de la carte SD) mis, clé branchée,
      ↻ dans la liste des clés : soit elle n'est pas dans la liste (Windows la déclare en lecture
      seule), soit elle y est, et « Créer ma moitié sur la clé » répond « la clé refuse l'écriture
      (protégée ou verrouillée) ». Dans les deux cas : aucun tirage (aucune attente de création),
      aucun code, rien n'est gardé.
- [ ] **Disque USB vu comme fixe.** Brancher le disque USB « fixe » (vérifier dans l'Explorateur qu'il
      est listé sous « Lecteurs » et non « Périphériques amovibles »), ↻ : il n'est PAS dans la
      liste ; le texte sous la modale (« Les disques USB que Windows voit comme des disques fixes ne
      sont pas proposés ») le dit.
- [ ] **Lecteur de cartes vide.** Brancher un lecteur de cartes USB sans carte, ouvrir 🎭 puis ↻
      plusieurs fois : aucune boîte système « Insérez un disque dans le lecteur … » n'apparaît, et le
      lecteur n'est pas proposé.
- [ ] **Restauration par une vraie sauvegarde.** Masque complet entre A et B. Fermer ghost link sur
      A, sauvegarder `%LOCALAPPDATA%\ghost-link` ENTIER (copie de dossier, ou point de restauration
      / Historique des fichiers). Relancer A, ouvrir la session, échanger dix textes dans chaque sens
      (tous notés « 🎭 », dans l'ordre, sans note « message manquant »). Fermer ghost link sur A,
      remettre la sauvegarde, relancer, ouvrir le coffre et la session. Attendu chez A : avis « Ton
      profil a été restauré ou copié … », pastille « ⚠️ masque à refaire », un texte tapé ne part pas
      (« ta moitié du masque … est désactivée »). Chez B : avis « Selon l'appli de A, son profil a
      été restauré ou copié : supprimez ce masque tous les deux … », ses textes ne partent pas.
      Supprimer le masque des deux côtés ; en refaire un fonctionne.
- [ ] **PC sans RDSEED.** Sur un PC sans l'instruction (processeur ancien) ou une machine virtuelle
      qui la masque (vérifier son absence avec un outil d'inventaire du processeur avant de
      commencer) : 🎭 → le texte du tirage dit que le générateur du
      processeur est absent et que le masque serait CALCULATOIRE ; « Créer » est refusé tant que la
      case « Continuer avec le générateur du système seul (masque calculatoire) » n'est pas cochée ;
      cochée, la création aboutit et « Ta moitié est CALCULATOIRE … » s'affiche. Chez l'ami qui
      importe cette moitié, rien ne la présente comme inconditionnelle.
- [ ] **Capture pendant l'affichage du code**, anti-capture DÉCOCHÉ dans Réglages : Win+Maj+S,
      l'Outil Capture et un partage d'écran (Teams, Discord) ne montrent pas ghost link tant que le
      code est affiché (on voit ce qui est derrière) ; Échap ne ferme pas la modale ; après « J'ai fini », la fenêtre redevient
      capturable.
- [ ] **Session remplacée** (trois PC : A, B et C ; A est ami de B et de C, dans les deux sens ;
      masque complet entre A et B) : B a sa session ouverte avec A et lui envoie un texte sous masque
      au moment où A ouvre une session avec C (A clique sur C pendant que B appuie sur Entrée ;
      recommencer jusqu'à tomber dans la fenêtre). Attendu chez A : le texte n'est JAMAIS affiché
      dans la conversation de C ; la notification « Message sous masque de B arrivé après la fin de
      sa session : non affiché. » apparaît.

Comportement admis, sans geste à faire (la fenêtre est trop courte pour la main) : tant que le coffre
de A n'est pas ouvert, B ne peut pas le joindre ; un texte ordinaire de B reçu entre l'ouverture du
coffre et la lecture des masques est refusé (B voit « refusé par A », A un avis), parce qu'on ne sait
pas encore si « exiger » est posé.

## Couche 6 : analyse de trafic

> **Ce qui change :** (détail et limites : `docs/securite/trafic-v1.md`)
> - Chaque enregistrement du tunnel est **bourré** (256 octets au moins, puis paliers de Padmé) :
>   la taille exacte d'un message ne se lit plus.
> - Chat, demandes d'ami, signaux d'appel, et en groupe chat, invitation, appel, liste des membres,
>   vote et présence vocale partent en **cellules** : un flux de 1 023 octets par cellule, toutes
>   identiques vues de dehors. Images, fichiers, signalisation WebRTC et vidéo restent à part.
> - **Trafic de couverture** : dès le premier message d'une conversation, envoyé ou reçu, une
>   cellule toutes les 500 ms dans chaque sens, vrai message ou leurre, jusqu'à 10 à 15 minutes
>   après le dernier message (≈ 2 Ko/s par correspondant et par sens). Un message attend son
>   créneau (500 ms au plus quand rien d'autre n'attend). Au-delà d'environ 8 Kio, un message
>   part plus vite et se voit.
>   Réglages → Sécurité, « Masquer le rythme de mes messages », coché par défaut.
> - Une suite de cellules incohérente coupe la session des deux côtés : « une partie des messages
>   n'a pas pu être remise dans l'ordre … ».
> - **Présence à la demande** : plus aucune sonde automatique par défaut ; ⟳ sonde, et le résultat
>   s'efface après 2 minutes. Case « Vérifier automatiquement qui est en ligne » pour l'ancien
>   comportement (une sonde par ami chaque minute).
> - **Sourdine** : le micro envoie du silence encodé, de la taille et au rythme de la voix.
> - **Mode « sans relais »** (décoché par défaut, vaut au prochain démarrage) : aucun relais n0 ;
>   les adresses IP, réseau local compris, sont publiées dans l'annuaire ; pas de percée de NAT ;
>   on ne joint plus un ami resté en mode normal, lui peut nous joindre.
> - Le format du tunnel a encore changé : toutes les machines du test doivent avoir **exactement
>   la même build** du lot.
>
> **Déjà vérifié sur une machine :** tests `p8_` de `tunnel/` (bourrage et paliers de
> Padmé, bourrage non canonique refusé ; cellules remises en ordre, hostiles ou abîmées refusées
> sans panique, cellule manquante trop longtemps ; même silhouette pour un message ou trente en temps
> simulé, message reçu qui couvre notre sens, trame de service sans couverture, réglage coupé sans
> leurre, long message plus rapide, fin de couverture tirée au hasard ; sur de vraies connexions
> QUIC locales : messages par les cellules, cellule refusée, en double ou mal terminée, coupure dite
> des deux côtés, couverture arrêtée avec le dernier lien, leurres comptés par le ratchet), de
> `net.rs` (session et groupe par les cellules, trames de groupe relues à l'identique, message de
> groupe qui couvre tous les liens du groupe, seuls les messages de conversation lancent la
> couverture, composition d'un pair muet abandonnée en 30 s) et `audio.rs` (sourdine) ; tests de
> `reglages.rs` et texte d'échec « sans relais » ; tests UI. Le 18 décembre 2026 : 82 mutants, 82 tués
> (60 d'abord, dont 8 survivants tués par six tests ajoutés ; puis 19 mutants et cinq tests venus
> d'une critique de complétude ; puis 3 pour le délai de composition) ; e2e `l6-trafic`
> (50 vérifications).

- [ ] **Silhouette d'une conversation** (Wireshark sur A, session directe sur le même réseau) : A
      écrit un message, puis trente messages de toutes tailles une minute plus tard. Pendant toute
      la conversation, un paquet de même taille toutes les 500 ms dans CHAQUE sens, y compris de B
      qui n'écrit rien ; impossible de compter les messages de A. Tout arrive, dans l'ordre.
- [ ] **Fin de la couverture** : après le dernier message, noter quand les paquets réguliers
      cessent : entre 10 et 15 minutes plus tard (deux essais, deux durées différentes).
- [ ] **Délai d'un message** : pendant la couverture, chaque message arrive chez l'autre en moins
      d'une seconde ; hors couverture, le premier part tout de suite.
- [ ] **Long message** : coller un texte d'environ 200 Kio dans le chat : il arrive entier en
      quelques secondes, et un message court écrit juste après arrive juste après lui.
- [ ] **Réglage coupé** : décocher « Masquer le rythme de mes messages » chez A et B en pleine
      conversation : les paquets réguliers cessent en une seconde ; les messages passent toujours,
      sans délai. Recocher : la couverture reprend au message suivant (envoyé ou reçu), pas avant.
- [ ] **Coupure réseau sous couverture** : en pleine conversation, couper le réseau d'un PC 60 s
      puis le rétablir : la session reprend, les messages écrits pendant la coupure arrivent, et
      AUCUNE notice « remise dans l'ordre ».
- [ ] **Groupe de trois PC** : A écrit dans le groupe ; les paquets réguliers apparaissent sur les
      liens A-B et A-C, et aussi sur le lien B-C. Chat, images, invitation, ajout de membre, vote
      et appel de groupe fonctionnent.
- [ ] **Présence à la demande** : au lancement, aucune sonde (infobulle des pastilles : « présence
      non vérifiée (⟳ pour vérifier) ») ;
      ⟳ affiche en ligne ou hors ligne ; deux minutes plus tard, la pastille redevient « présence non
      vérifiée ». Cocher « Vérifier automatiquement » : les pastilles se mettent à jour chaque
      minute ; décocher : elles s'effacent de nouveau après deux minutes.
- [ ] **Sourdine** : en appel, se mettre en sourdine : l'autre n'entend plus rien et l'indicateur
      « parle » ne s'allume pas ; dans Wireshark, le débit de paquets de A ne change pas entre
      parole, sourdine et reprise.
- [ ] **Sans relais, même réseau** : cocher la case chez A et B ; le texte dit « Sera actif au
      prochain démarrage » ; relancer : « Actif : ce lancement n'utilise aucun relais. » Session,
      chat, fichier et appel passent entre les deux. Wireshark : aucune connexion vers un relais n0.
- [ ] **Sans relais, deux réseaux** (A derrière une box, B ailleurs, UPnP coupé sur les deux box) : la
      composition échoue avec un texte qui parle du mode « sans relais » et de « joignable
      directement ». Rediriger un port de la box vers A n'y change rien. Activer UPnP sur la box de A
      et relancer ghost link : « iroh-portmap » paraît dans la page de la box, et B joint A (sauf si
      l'opérateur partage l'adresse IPv4 de A entre plusieurs abonnés).
- [ ] **Sans relais face au mode normal** : A sans relais, B en mode normal. A ne joint pas B :
      l'échec arrive en 30 s environ (« aucune réponse en 30 s », puis la phrase sur le mode « sans
      relais »), pas au bout de trois minutes ; B joint A s'il peut le joindre directement (même
      réseau). Décocher chez A et relancer : tout redevient comme avant.
- [ ] **Réglages de sécurité abîmés** (un seul PC) : « sans relais » coché, fermer ghost link, remplacer le
      contenu de `%APPDATA%\ghost-link\securite.json` par « abc », relancer : une notice dit que les
      réglages sont revenus aux valeurs d'origine, que les connexions peuvent de nouveau passer par les
      relais, et où est la copie de l'ancien fichier. Relancer encore : plus de notice.
- [ ] **Pair éteint** (mode normal) : composer le code permanent d'un ami dont le PC vient d'être
      éteint : l'échec arrive en 30 s au plus, avec un texte qui dit « pair injoignable ».
- [ ] **Consommation** (optionnel, connexion à quota) : dix minutes de conversation légère
      consomment ≈ 2 Ko/s par sens de plus qu'avant la couche 6, puis plus rien après la fin de la
      couverture.

## Couche 7 : données au repos

> **Ce qui change :**
> - Le **coffre** demande trois facteurs : le compte Windows (DPAPI), la phrase de passe (Argon2id)
>   et un secret de 256 bits scellé par la **puce TPM 2.0 de ce PC**. Sans puce utilisable, il est
>   créé sans elle et Réglages → Sécurité dit pourquoi ; une puce qui répond à un lancement suivant y
>   entre, avec un avis (« une copie faite à partir de maintenant ne s'ouvre sur aucun autre PC »).
> - La puce **compte les mauvaises phrases**, avec le même compteur que le code PIN de Windows :
>   ghost link s'arrête à la moitié de la limite et dit combien de temps attendre.
> - **Sauvegarde de secours** (Réglages → Sécurité) : trois parts de 116 caractères à recopier à la
>   main, deux suffisent. La refaire redonne les MÊMES trois parts. **Restauration** depuis l'écran du
>   coffre non ouvert, sur ce PC ou un autre : même code ami, même empreinte. Les appairages en
>   personne sont à refaire.
> - **Carnet de secours** : amis, groupes, surnoms et épingles sont recopiés à côté du coffre, dans
>   `%LOCALAPPDATA%\ghost-link\carnet-secours-….bin`, qui ne s'ouvre qu'avec deux parts. Sur le même
>   PC la restauration le reprend seule ; sur un autre, il faut y copier ce fichier d'abord.
> - Le cache des clés des amis (`paquets\`) ne porte plus leur code ami en nom de fichier.
> - Le **graphe social** quitte le disque en clair : contrôle d'accès et carnet de l'interface
>   (amis, groupes, surnoms, votes, invitations, volumes par pair) dans le coffre, `access.json`
>   supprimé. Coffre verrouillé : liste cachée, personne ne te joint, et ce qui change pendant la
>   session n'est pas enregistré.
> - Un coffre mis de côté laisse l'accès **fermé à tous** (« amis uniquement » coché, sans ami)
>   jusqu'à ce que tu le changes. Un `access.json` illisible ferme aussi.
> - Le **profil de la WebView** est effacé au premier lancement qui suit la création du coffre : ses
>   fichiers gardaient l'ancienne liste d'amis. Thème et réglages d'affichage sont rendus.
> - Les rapports de plantage de Windows ne joignent plus la mémoire du processus, et un plantage de
>   l'interface n'écrit plus de vidage sur le disque.
> - **Fermer** la fenêtre enregistre d'abord ce qui attendait (3 s au plus) ; si l'enregistrement
>   échoue, une question le dit. Recharger l'interface coupe la session en cours, et l'annonce.
> - Les copies nettoyées des fichiers envoyés (`%TEMP%\ghostlink-clean`) disparaissent à la fin de
>   l'envoi, même si l'app est tuée.
> - **Messages éphémères à l'écran** (Réglages → Sécurité : jamais, 1 minute, 5 minutes, 1 heure),
>   chez soi seulement.
>
> **Déjà vérifié sur une machine :** tests `p7_` : `crypto/` (coffre à trois facteurs avec
> une puce simulée honnête, menteuse, occupée, absente ou réinitialisée, compteur d'échecs, Shamir et
> parts : fautes de frappe, mélange, tolérance de saisie ; parts, clé du coffre et identité croisées
> avec une référence Python indépendante), `tunnel/` (sauvegarde puis restauration, carnet de secours,
> un inconnu n'entre dans le coffre qu'après accord, échec d'écriture sans effet en mémoire),
> `net.rs` (access.json entre dans le coffre et n'en ressort pas), `webview.rs`, `fermeture.rs`,
> `meta.rs` et `plantage.rs`, dont un scellement sur la vraie puce de la machine de test (Intel
> PTT) ; tests UI. Le 18 décembre 2026 : 99 mutants, 90 tués au premier passage, les 9 autres par cinq
> tests ajoutés ensuite (99 sur 99) ; e2e `l7-coffre` (83 vérifications) et `l7-webview` (32) ;
> les huit scénarios précédents repassaient (159).

- [ ] **PC sans TPM** (ou TPM désactivé dans le BIOS, sur un PC de test) : la création aboutit, et une
      notice dit aussitôt « … deux facteurs au lieu de trois … » avec la raison ; Réglages →
      « Coffre : ouvert · sans puce TPM (raison) » ; la raison se comprend. Restaurer une sauvegarde sur
      ce même PC : la même notice paraît à la première ouverture du coffre, après le redémarrage, et
      pas aux suivantes.
- [ ] **Sauvegarde recopiée à la main** : trois parts sur papier, vérification d'un groupe par part ;
      une copie fausse est nommée (« part N, groupe n° K ») ; mesurer le temps de recopie. La refaire
      plus tard : les trois parts affichées sont celles du papier.
- [ ] **Capture pendant l'affichage des parts**, anti-capture DÉCOCHÉ : Win+Maj+S, l'Outil Capture
      et un partage d'écran (Teams, Discord) ne montrent pas ghost link (on voit ce qui est derrière) ;
      après « Fermer », la fenêtre redevient capturable. Ctrl+A puis Ctrl+C dans la modale ne copie aucune part.
- [ ] **Restauration sur un AUTRE PC** : deux parts recopiées depuis le papier (une en minuscules),
      nouvelle phrase ; l'app redémarre seule ; après ouverture, code ami et empreinte du premier
      PC. Un ami épinglé joint ce PC SANS bannière « clé changée » ; un ami appairé doit refaire
      l'appairage. Fermer ghost link sur le premier PC : une même identité sur deux PC à la fois
      n'est pas prévue. Deux passages : sans copier `carnet-secours-….bin`, la liste d'amis est vide ;
      en le copiant d'abord dans `%LOCALAPPDATA%\ghost-link`, amis, groupes et « amis uniquement »
      reviennent.
- [ ] **Phrase oubliée, sur le même PC** : restaurer deux parts depuis l'écran de déverrouillage, sans
      rien copier : identité, amis et groupes reviennent. Puis, sur un profil sans sauvegarde,
      « Mettre de côté » : la confirmation annonce la perte des amis et des groupes AVANT de le faire ;
      ensuite « amis uniquement » est coché et personne ne te joint.
- [ ] **Mauvaises phrases répétées** (OPTIONNEL : le compteur est celui du code PIN de Windows et met
      des heures à redescendre) : après la moitié de la limite de la puce, ghost link refuse d'essayer
      et annonce l'attente ; le code PIN de Windows Hello marche encore.
- [ ] **Puce réinitialisée** (OPTIONNEL, sur un PC de test sans BitLocker ni Windows Hello à garder :
      effacer la puce efface aussi leurs clés) : la bonne phrase donne « la puce TPM de ce PC n'ouvre
      plus ce coffre … Restaure ta sauvegarde de secours », le fichier n'est pas modifié, la
      restauration rend l'identité.
- [ ] **Démarrage verrouillé** (« Plus tard ») : amis et groupes cachés, bannière ; ajouter un ami
      affiche « ton coffre est verrouillé … » ; ouvrir le coffre recharge l'interface avec la vraie
      liste, sans l'ami ajouté pendant le verrouillage.
- [ ] **Messages éphémères, deux PC** : « 1 minute » chez A seulement ; chez A, chaque bulle (texte,
      image, envoyée ou reçue, 1-à-1 et groupe) part après une minute, chez B tout reste. Mettre A
      en veille cinq minutes avec un message à l'écran : au réveil, il part en 5 s au plus. Reculer
      l'horloge de Windows d'une heure : les messages expirent quand même.

## Couche 9 : surface d'attaque

> **Ce qui change :**
> - Toute image affichée est d'abord **décodée par des décodeurs écrits en Rust puis réécrite**
>   (PNG, JPEG ou GIF), qu'on l'envoie, qu'on la reçoive ou qu'on l'affiche depuis un fichier. Le
>   format est lu dans les octets, pas dans le nom ni dans le type annoncé. Les métadonnées ne
>   sortent pas. Les images démesurées sont refusées sur leur en-tête (48 millions de pixels,
>   16 384 de côté au plus). Le fichier reçu sur le disque n'est pas modifié.
> - L'interface a une politique de contenu stricte (CSP) avec **Trusted Types** : pas de script
>   venu d'ailleurs, pas de texte injecté comme du HTML. Une action bloquée s'écrit au Journal, et la
>   première de chaque lancement donne une notice.
> - La WebView n'a que deux permissions (écouter et ne plus écouter les événements). Voir
>   « WebView : permissions et trafic propre », plus bas.
> - Un fichier reçu porte la marque **« venu d'Internet »** dès sa création. C'est Windows et les
>   applications qui avertissent ensuite à l'ouverture : ghost link n'ajoute pas d'avertissement à
>   lui selon le type du fichier. Si le disque ne garde pas la marque, ghost link le dit.
> - La fenêtre est **exclue des captures d'écran** dès sa création (réglage coché par défaut).
>
> **Déjà vérifié sur une machine :** tests `c9_` de `reencodage.rs` (formats, orientation,
> animations, bombes refusées sur l'en-tête, données tronquées ou altérées sans panique, mémoire
> réservée), de `surface.rs` et `net.rs` (marque posée avant le premier octet, jamais sur un fichier
> absent), de `net_fuzz.rs` et `meta_fuzz.rs` (lecteurs du réseau et nettoyeurs face à des entrées
> abîmées), de `garde_dependances.rs` (voir `docs/securite/dependances-v1.md`) ; tests de `main.rs`
> (fenêtre exclue des captures à la création, permissions, arguments de la WebView) ; test UI
> `mime-octets.test.mjs`. Les cibles libFuzzer de `src-tauri/fuzz` se lancent à la main. Scénarios
> de bout en bout hors de ce dépôt : `c9` (captures, réglage gardé, aucune violation de la CSP),
> `c9-img` (image collée réécrite des deux côtés, bombe refusée de façon visible, type annoncé
> ignoré), `c9-acces` et `c9-tt`.

### Images

- [ ] **Envoi et réception** (deux PC), avec des images de moins de 5 Mo : une photo de téléphone
      prise en portrait, un PNG transparent, un GIF animé et un WebP animé, collés (copier le FICHIER
      dans l'Explorateur, puis Ctrl+V), choisis par 🖼️, puis glissés.
      Chez les deux, l'image s'affiche, dans le bon sens ; la transparence reste ; les animations
      bougent. En 1-à-1 puis dans un groupe.
- [ ] **Faux fichier image** : renommer un fichier texte en `faux.png`. Glissé sur une
      conversation : notice « ne peut pas s'afficher dans la conversation (FORMAT_INCONNU: …) », et
      le fichier est prêt à partir en fichier, sans partir tout seul. Choisi par 🖼️ : « Image non
      envoyée : FORMAT_INCONNU: … ». Rien n'arrive chez l'autre.
- [ ] **Image trop grande** : la fabriquer en PowerShell,
      `Add-Type -AssemblyName System.Drawing; $b = [System.Drawing.Bitmap]::new(9000,9000); $b.Save("$env:TEMP\grande.png", [System.Drawing.Imaging.ImageFormat]::Png); $b.Dispose()`,
      puis la glisser sur une conversation : notice « (DEMESUREE: image démesurée (9000×9000)) »,
      l'appli reste fluide. Cliquer « 📤 Envoyer le fichier » (en groupe : « 📎 Envoyer ») : chez l'autre, le fichier arrive entier, aucun
      aperçu, et le Journal dit « Aperçu de l'image impossible … le fichier est bien reçu ».
- [ ] **Image piégée** : l'appli d'origine réécrit avant d'envoyer, elle ne peut donc pas en
      produire chez l'autre. Ce cas est couvert par les tests et par `c9-img` ; rien à faire à la main.

### Politique de contenu et Trusted Types

- [ ] **Aucun blocage en usage normal** : pendant toute la liste de contrôle, aucune notice « ⛔ Une
      action de l'interface a été bloquée » ni ligne « ⛔ Bloqué par la politique de sécurité » au
      Journal.
- [ ] **Le blocage marche** (build de développement, `cargo tauri dev`, outils de développement de
      la fenêtre → Console) : `document.body.innerHTML = "<b>x</b>"` lève une `TypeError`
      (TrustedHTML) et la page ne change pas ; la notice « ⛔ … » paraît.
      `fetch("https://example.com")` est refusé ; le Journal ajoute une ligne « connect-src ».
      Recharger la fenêtre ensuite.

### Marque « venu d'Internet »

- [ ] **Posée** (deux PC, dossier de réception sur un disque NTFS) : recevoir un `.docx` et un `.exe`,
      en 1-à-1 puis en groupe. Dans le dossier de réception,
      `Get-Content .\<fichier> -Stream Zone.Identifier` montre `ZoneId=3`. Le `.docx` s'ouvre en mode
      protégé. Le `.exe` déclenche l'avertissement de Windows (SmartScreen), selon ses réglages.
- [ ] **Impossible à poser** : choisir comme dossier de réception une clé USB en FAT32 ou exFAT, puis
      recevoir un fichier : il arrive, et une notice dit qu'il « est rangé sur un disque qui ne garde
      pas la marque « venu d'Internet » ».

### Captures d'écran

- [ ] **Par défaut** : case « Masquer la fenêtre des captures d'écran » cochée ; avec Win+Maj+S,
      l'Outil Capture et un partage d'écran (Teams, Discord), ghost link n'apparaît pas sur l'image.
      À l'écran, il reste visible.
- [ ] **Décochée** : la fenêtre apparaît dans les captures, tout de suite et après relance.
      Recocher : elle disparaît de nouveau des captures.
- Affichage des parts de secours et du code de masque : voir les couches 7 et 5.

## Nettoyage des documents Office et OpenDocument

> **Ce qui change :**
> - Le genre d'un document vient de son **contenu** : un .odt renommé .docx est nettoyé comme un
>   ODF, un .dotm ou un .ott est nettoyé, une simple archive ZIP part avec un avis exact.
> - Images, sons et documents incorporés sont trouvés **où qu'ils soient** (media/ à la racine,
>   Media/ de LibreOffice, Object N d'un sous-document).
> - L'avis de réserve **compte** tous les éléments gardés tels quels et en nomme cinq au plus ; un
>   élément illisible ne fait plus échouer tout le document : il est recopié et nommé.
> - Chemin du classeur (x15ac:absPath, nom du compte Windows) vidé. Signalés sans être modifiés :
>   réglages d'imprimante, auteurs des modifications (ppt/changesInfos), modèle attaché, versions
>   antérieures d'un ODF, parties d'un ODF protégé par mot de passe.
> - Un document **signé** n'est plus réécrit (avis « document signé »). Un ancien format Office (.pps,
>   .dot, .msg, sans extension…) ou un .fodt est signalé.
> - Dans un sous-document ODF, settings.xml garde la zone visible et les réglages de formule.
> - Pour un envoi de **groupe**, l'avis ne parle plus d'un bouton « Annuler » qui n'existe pas.
>
> **Déjà vérifié sans Office :** tests Rust `t19_` (documents fabriqués dans les tests), tests
> UI `t19_` (avis-meta), graines hostiles ajoutées au fuzzing de `meta_fuzz.rs`.

- [ ] **Word** : un .docx avec photo, équation, tableau Excel et vidéo, envoyé à soi-même : la copie
      reçue s'ouvre sans réparation ; l'avis nomme la vidéo et l'équation.
- [ ] **Excel** : un classeur enregistré dans `C:\Users\<compte>\Desktop` ; la copie reçue s'ouvre
      sans réparation (attribut url de x15ac:absPath vide).
- [ ] **LibreOffice** : un .odt avec un tableau Calc incorporé qui montre les lignes 200 à 220 et une
      formule en corps 20 ; la copie reçue montre la même zone et la même taille.
- [ ] **ODF protégé par mot de passe** : l'avis parle des parties protégées ; la copie s'ouvre avec
      le mot de passe.
- [ ] **Document signé** (Word ou LibreOffice) : avis « document signé » ; chez le destinataire, la
      signature est toujours valide.
- [ ] **Paquet signé non Office** (un .msix, .vsix ou .nupkg) : avis « archive ZIP qui n'est ni un
      document Office ni un OpenDocument » ; chez le destinataire, la signature est toujours valide.
- [ ] **Groupe** : envoyer un .pptx avec une vidéo à un groupe ; l'avis dit de demander aux membres de
      refuser, sans parler d'« Annuler ». En 1-à-1, le même fichier parle d'« Annuler ».
- [ ] **Documents Office ordinaires** : un .docx, un .xlsx, un .pptx et, si possible, un .vsdx
      enregistrés par Office, sans élément incorporé : Journal « 🧹 Métadonnées retirées avant
      envoi : … » pour chacun, et chaque copie reçue s'ouvre sans réparation.
- [ ] **Image de chat dans un groupe** : coller (Ctrl+V) une image dans le chat d'un groupe, puis en
      1-à-1. Aucun avis de métadonnées ne doit paraître : l'image est ré-encodée avant l'envoi et
      n'a plus rien à retirer ; au plus, le Journal dit « 🧹 Métadonnées retirées avant envoi : … ».
      Le texte de l'avis d'une image non nettoyée (ni « Annuler » ni refus par les membres)
      ne se provoque pas à la main : il est couvert par le test UI `avis-meta.test.mjs`.

## Groupes : vote d'exclusion, appel en cours, offres

> **Ce qui change :** un membre exclu au vote est retiré de l'appel en cours par ceux qui
> appliquent l'exclusion (voix, son d'écran, partage natif, vidéo WebRTC) ; une réinvitation l'y
> réadmet avec ses volumes. M'exclure MOI demande 60 % de TOUS les membres ; 60 % des seuls membres
> que je vois en ligne ne donne qu'un avis, une fois par tour de vote. Un même pair ne peut pas
> laisser plus de 16 offres de fichier de groupe sans réponse. Un texte, une image ou un fichier qui
> manque un membre relié le dit (« non reçu par … ») ; parti chez personne, il est dit non envoyé. Si la
> liaison d'un membre meurt avant sa réponse, le texte ou l'image dit « peut-être pas reçu par … ». Les
> textes d'un groupe disent « relié », pas « en ligne » : un membre en ligne peut ne pas l'être.
>
> **Déjà vérifié sur une machine :** tests UI de `exclusion-logique.ts`, `consentement-logique.ts` et
> `diffusion-logique.ts`, tests Rust de l'appel de groupe (`audio.rs`), du plafond d'offres et des
> envois manqués (`net.rs`). Rien n'a tourné entre trois vraies instances.

Le vote se lance par le bouton 🚫 qui apparaît au survol de la pastille d'un membre (confirmation
« Voter pour exclure … »). Réinviter : « ➕ Membres », cocher, « Ajouter ».

- [ ] **L'exclu reste dans l'appel, muet pour ceux qui ont voté** (trois PC, groupe de cinq dont deux
      membres hors ligne : A, B et C en ligne, D et E éteints) : appel de groupe en cours, B partage
      son écran en natif avec le son (et sa caméra si « 📹 Vidéo WebRTC » est activée chez tous).
      A puis C votent contre B. Chez A et C : Journal « 📵 B retiré de l'appel en cours. », ses
      vignettes (native et caméra) se ferment, on ne l'entend plus, le son de son partage n'arrive
      plus, sa pastille « en appel » s'éteint, aucune ligne « … ne reçoit plus le partage d'écran
      (connexion interrompue) ». Chez B : son appli reste dans l'appel (pas de raccrochage), il
      n'entend plus A ni C ; bannière « 🗳️ 2 membres ont voté ton exclusion du groupe « … ». …
      t'ont peut-être déjà retiré de l'appel en cours … » avec « Quitter le groupe » et « Garder le
      groupe ». Si A partage en natif, le flux vers B se ferme et C continue de voir. B reste
      joignable dans un autre groupe commun.
- [ ] **Même vote hors appel** : la bannière de B paraît sans la phrase sur l'appel en cours.
- [ ] **Réinvitation pendant le même appel** : avant le vote, régler chez A le volume de B à 30 % et
      celui de son partage à 50 %. Après l'exclusion, A puis C réinvitent B. Chez A : « 🔊 B réadmis
      dans l'appel en cours. » ; A, B et C s'entendent de nouveau, B aux volumes réglés (30 % et
      50 %). Un NOUVEAU partage natif de A parvient à B ; celui qui était déjà en cours ne le reprend
      pas (limite connue). Si A a sa caméra en WebRTC, B la reçoit.
- [ ] **Appel suivant** : raccrocher, puis lancer un appel dans un autre groupe dont B est membre : B y
      est normalement (entend, est entendu).
- [ ] **Avis d'auto-exclusion, une fois par tour** (groupe de six, dont deux seulement sont mes amis
      en ligne, les trois autres éteints) : ces deux-là votent contre moi. Le groupe est gardé ; la
      bannière « 🗳️ 2 membres ont voté ton exclusion du groupe « … » … » paraît UNE fois ;
      « Garder le groupe » la ferme, et un nouveau vote du même tour ne la rouvre pas. Au tour
      suivant (votes expirés après 5 minutes, puis revotés), « Quitter le groupe » quitte bien CE
      groupe et pas un autre.
- [ ] **Départ d'office à trois** : groupe de trois, les deux autres votent contre moi : notice
      « 🚫 Tu as été exclu du groupe « … » (vote de 2 membres). », le groupe disparaît de ma liste.
- [ ] **Personne de relié** : groupe dont tous les autres membres sont éteints. Le panneau dit « aucun
      relié à toi ». Envoyer un texte, puis coller une image, puis envoyer un fichier : une notice pour
      chacun (« personne d'autre n'est relié à toi »). La bulle du texte dit « ⚠️ personne d'autre n'est
      relié à toi : non envoyé », et le texte revient dans le champ ; l'image n'apparaît pas dans le chat.
- [ ] **Ami en ligne, mais pas relié** : A n'accepte que ses amis appairés ; B, seulement épinglé et en
      ligne (pastille verte après ⟳), est le seul autre membre du groupe. Chez A, le panneau dit « 2 membres ·
      aucun relié à toi » et B porte le badge « non appairé ». Texte, image, fichier et appel disent tous
      « personne d'autre n'est relié à toi ; tu n'acceptes que tes amis appairés (Réglages), et un membre
      ne l'est pas ». Éteindre l'option : B revient, le panneau dit « 1 relié à toi », et tout part.
- [ ] **Fichier reçu par certains** (trois PC au moins) : envoyer un fichier au groupe ; un membre
      accepte, les autres refusent. Celui qui a accepté le reçoit, et UNE seule notice nomme les autres
      (« 📎 « … » non reçu par … (refusé par le pair) »).
- [ ] **Exclusion ordinaire** : dans un groupe de trois, A et C excluent B (quorum des membres en
      ligne) : Journal « 🚫 B exclu du groupe « … » (vote atteint). » chez A et C ; puis A réinvite
      B, qui reçoit l'invitation et revient dans le groupe.
- [ ] **Partage coupé puis repris** (deux PC) : B regarde le partage natif 1440p60 de A ; débrancher
      le réseau de A quelques secondes puis le rebrancher : l'image revient chez B dès la reprise,
      sans rester noire plusieurs secondes.
- [ ] **Trop d'offres sans réponse** : B envoie 17 fichiers au groupe d'affilée sans que A réponde,
      en moins de 2 minutes (une offre expire à 120 s ; glisser les fichiers, pas des images, sur
      la vue du groupe va plus vite que la boîte de « 📂 Choisir un fichier »). Les
      16 premiers attendent dans la bannière de A (« (+15 en attente) ») ; pour le 17e, une notice
      chez A : « 📄 Un fichier proposé par B a été refusé d'office (16 de ses propositions sont
      restées sans réponse en deux minutes). Réponds à ceux qui sont affichés ou attends deux minutes,
      puis demande-lui de le renvoyer. »
- [ ] **Offres à la suite** : B envoie trois fichiers au groupe. Chez A, un double-clic rapide sur
      « Accepter » n'accepte que le premier ; le second clic est refusé avec « La demande affichée
      vient de changer … ». Laisser expirer l'offre suivante (120 s) : la troisième s'affiche, et un
      clic immédiat est refusé de la même façon.
- [ ] **Offre dont l'expéditeur part** (au groupe, puis en session à deux) : B propose un fichier, puis
      ferme ghost link avant que A réponde. Chez A, la bannière s'en va d'elle-même et une notice dit
      « ⌛ Un fichier proposé par B n'attend plus de réponse (délai écoulé, envoi annulé ou connexion coupée) … » ; le
      Journal nomme le fichier. La même notice paraît quand on laisse passer les 120 s ; un « Refuser »,
      lui, n'en donne pas. Au groupe, refaire en acceptant un gros fichier, puis fermer ghost link chez B
      pendant la réception : une dizaine de secondes plus tard, notice « ⌛ Réception de « … » (de B)
      abandonnée : la connexion s'est coupée. … », et rien n'en reste dans le dossier de réception.
- [ ] **ghost link fermé pendant une réception** (session à deux, puis au groupe) : A accepte un gros fichier et
      ferme ghost link au milieu. Son dossier de réception contient `<nom>.incomplet`, et pas `<nom>` : rien
      n'y a l'air entier. Relancer et redemander le fichier : il arrive sous son vrai nom ; l'ancien
      `.incomplet` reste, à supprimer à la main.
- [ ] **Envoi annulé avant la réponse** (session à deux) : B propose un gros fichier et clique « Annuler »
      pendant « 🔎 empreinte … % » : « ✗ annulé » tout de suite, sans bannière d'erreur, et A ne voit rien. Refaire
      pendant « ⏳ en attente de l'acceptation du destinataire… » : même chose chez B ; chez A, la proposition s'en
      va d'elle-même, avec la notice du point précédent.
- [ ] **Envoi annulé en cours** (session à deux) : A accepte, B clique « Annuler » pendant le transfert. Chez A,
      aussitôt : « ⌛ Réception de « … » abandonnée : l'expéditeur a arrêté l'envoi. Demande-lui de le renvoyer. »,
      et rien ne reste dans le dossier de réception. Refaire avec un fichier de 30 Mo et 4 flux (le réglage
      d'origine), par une connexion lente : « 📡 derniers octets en route… » vient vite, et « Annuler » marche
      encore. Laisser ensuite un envoi aller au bout : pendant « 🔎 vérification d'intégrité chez le
      destinataire… », le bouton « Annuler » n'est plus là.
      Dernier passage : pendant le transfert, mettre le PC de A en veille, attendre que la barre de B n'avance plus,
      puis cliquer « Annuler » chez B : « ✗ annulé » tout de suite, sans attendre que la connexion se coupe.
- [ ] **Invitation et présence vocale** : une invitation à un groupe neuf arrive toujours (bannière
      d'invitation chez l'invité), et la pastille « dans le vocal » d'un membre en appel s'allume
      chez les autres, même s'ils n'ont pas rejoint l'appel.

## Fichiers : choix, glisser-déposer, dossier de réception

> **Ce qui change :** un fichier ne part que s'il a été désigné par l'utilisateur : choisi dans la
> boîte native (« 📂 Choisir un fichier ») ou glissé sur la fenêtre. Un chemin tapé ou collé est
> refusé, les champs sont en lecture seule. Le dossier de réception se choisit aussi dans une boîte
> native, jamais au clavier.
>
> **Déjà vérifié sur une machine :** tests Rust du registre des fichiers désignés et du dossier
> interdit (`main.rs`), du réglage du dossier (`net.rs`) ; tests UI de `choix-fichier-logique.ts` et
> `dossier-reception-logique.ts`. Aucun test n'ouvre la boîte native.

- [ ] **Boîte de fichier** (1-à-1) : « 📂 Choisir un fichier » ouvre une boîte native, MODALE (la
      fenêtre derrière ne reçoit plus de clics) ; pendant qu'elle est ouverte, les messages et
      l'appel continuent de passer. « Annuler » dans la boîte : rien ne change, aucun message.
- [ ] **Une seule boîte à la fois** : double-clic rapide sur « 📂 Choisir un fichier », ou clic sur
      celui de l'autre vue (ou sur « 📂 Choisir un dossier » des Réglages) pendant qu'une boîte est
      ouverte : une seule boîte, et la bannière « une fenêtre de choix de fichier est déjà ouverte :
      termine-la d'abord ».
- [ ] **Envoi d'un fichier choisi** : 1-à-1, choisir puis « 📤 Envoyer le fichier » : le pair reçoit
      l'offre sous le bon nom et le fichier arrive intact. En groupe, « 📂 Choisir un fichier » puis
      « 📎 Envoyer » : chaque membre reçoit l'offre.
- [ ] **Champs en lecture seule** : on ne peut ni taper ni coller dans le champ du fichier (1-à-1 :
      « Aucun fichier choisi » ; groupe : « Aucun fichier choisi — glisse-le sur la fenêtre ou
      choisis-le »).
- [ ] **Glisser-déposer** : un fichier glissé dans la vue 1-à-1, puis dans la vue groupe, s'affiche
      et part comme avant ; une image glissée s'affiche en ligne. Le bouton 🖼️ et Ctrl+V marchent.
- [ ] **Dépôt ou collage qui ne part pas** : glisser un fichier sur l'écran de connexion, plusieurs
      fichiers à la fois dans une conversation, puis coller un `.bmp` et une image de plus de 5 Mo :
      à chaque fois, une notice dit pourquoi.
- [ ] **Réception abandonnée** (session à deux) : pendant un gros envoi de A à B, fermer ghost link chez
      A. Une dizaine de secondes plus tard, notice chez B : « ⌛ Réception de « … » abandonnée : la
      connexion s'est coupée. Demande-lui de le renvoyer. », et rien n'en reste dans le dossier de
      réception. Refaire en coupant seulement le réseau de A : la même notice, un peu plus de 3 minutes
      après. Une réception que B annule lui-même ne laisse chez lui qu'une ligne au Journal ; A lit « Envoi
      de « … » impossible : le pair a arrêté la réception ».
- [ ] **Disque qui lâche pendant une réception** : dossier de réception de B sur une clé USB. Pendant un
      gros envoi de A, débrancher la clé. Notice chez B : « ⌛ Réception de « … » abandonnée : ce PC n'a
      pas pu l'enregistrer (disque plein ou débranché ?). Vérifie le dossier de réception, puis demande-lui
      de le renvoyer. » Refaire au groupe : la même, avec le nom de l'expéditeur.
- [ ] **Dossier de réception sur un disque en veille** (disque dur externe) : laisser le disque s'arrêter, puis
      accepter un gros fichier de A : il arrive entier, même si le disque met plusieurs secondes à repartir.
- [ ] **« Annuler » pendant la vérification** (session à deux) : B reçoit un fichier de plusieurs Go et
      clique « Annuler » pendant « 🔎 vérification … % » : la barre disparaît aussitôt, le Journal dit
      « Réception annulée », et rien ne reste dans le dossier de réception.
- [ ] **Un fichier énorme est proposé tout de suite** (50 Go ou plus, à deux puis au groupe) : B voit l'offre
      dans la seconde, sans attendre le calcul de l'empreinte chez A ; il arrive entier et vérifié. Sur un
      disque lent, A peut lire « 🔎 tout est parti, empreinte du fichier : … % » et B « 🔎 l'expéditeur finit
      de calculer l'empreinte… » avant la vérification.
- [ ] **PC débranché en plein groupe** : A, B et C dans un groupe ; couper le réseau de C, puis A écrit un
      texte et envoie une image. Trois minutes plus tard au plus, les deux bulles de A disent « ⚠️ peut-être
      pas reçu par C (liaison coupée avant la réponse) » ; celles que B et C ont lues n'ont pas de note.
- [ ] **Beaucoup de petits fichiers à la suite** : A en envoie une vingtaine au groupe, B les accepte un
      par un : tous arrivent, et aucun n'est annoncé « non reçu » chez A.
- [ ] **Le fichier affiché reste envoyable toute la session** : choisir (ou glisser) un fichier A ;
      puis, pendant la session, glisser plus de 32 IMAGES (elles partent en ligne et ne remplacent
      pas le champ) ou des fichiers dans l'AUTRE vue, recevoir des fichiers, laisser passer une
      demi-heure ; enfin « Envoyer » : A, toujours affiché dans le champ, part toujours. Même essai
      avec un fichier glissé. (La garantie porte sur le fichier encore affiché : glisser un autre
      fichier ordinaire dans la même vue le remplace.)
- [ ] **Fichier déplacé** : choisir un fichier, le renommer ou le supprimer dans l'Explorateur, puis
      Envoyer : message visible « fichier introuvable ou illisible (déplacé, supprimé ?) … ».
- [ ] **Partage réseau** : un fichier choisi sur un partage (`\\nas\…`) ou un lecteur réseau mappé
      part, en 1-à-1 et en groupe ; glissé depuis le partage aussi. Une image glissée depuis un
      lecteur mappé s'affiche et part.
- [ ] **Déconnexion** : en fin de session 1-à-1, le champ se vide et la zone de dépôt redit « Glisse
      un fichier ici, ou clique « Choisir un fichier » ».
- [ ] **Lisibilité** : thèmes clair et sombre, quatre habillages : boutons et champs restent lisibles,
      sans débordement de la ligne d'envoi ni de la ligne d'actions du groupe.
- [ ] **Boîte de dossier** : Réglages → « 📂 Choisir un dossier » ouvre une boîte de choix de
      DOSSIER, titrée « Choisir le dossier de réception », modale. « Annuler » : le champ ne change
      pas, aucun message.
- [ ] **Dossier ordinaire** (par exemple `D:\Reçus`) : le champ l'affiche, Journal « Dossier de
      réception : … » ; un fichier envoyé par un autre PC affiche cette destination dans l'offre et
      y arrive ; le dossier est gardé après relance.
- [ ] **Dossiers refusés** : `C:\Windows`, puis le dossier Démarrage
      (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`) : bannière « 📂 Dossier de
      réception non changé : dossier refusé : … », champ inchangé.
- [ ] **Dossier sur un NAS** (`\\nas\partage\recus` ou lecteur mappé) : accepté, affiché ; un
      fichier venu d'un autre PC y arrive ; une image de plus de 5 Mo reçue par transfert s'affiche en
      ligne et s'ouvre dans la visionneuse, en 1-à-1 et en groupe.
- [ ] **« Par défaut »** : le champ montre le dossier Téléchargements, Journal « Dossier de réception :
      … (par défaut) » ; le fichier reçu suivant y arrive. Le champ est en lecture seule.
- [ ] **Dossier de réception supprimé** : application ouverte, supprimer dans l'Explorateur le dossier de
      réception choisi, puis accepter un fichier : notice « ⚠️ « … » accepté mais impossible à enregistrer
      (…) — vérifie le dossier de réception dans Réglages. », et le dossier n'est pas recréé (sur une clé USB
      remplacée par une autre, le fichier y partirait). Téléchargements, lui, est recréé.
- [ ] **Fichier en cours d'arrivée** : pendant qu'un gros fichier arrive, l'Explorateur refuse de supprimer ou
      de renommer son `<nom>.incomplet`.
- [ ] **Profil injoignable** (machine de test, ghost link fermé) : remplacer le dossier
      `%LOCALAPPDATA%\computer.ghostlink.app` par un fichier du même nom, puis lancer ghost link. Un
      message de Windows dit que son dossier est inaccessible, donne le chemin, et ghost link s'arrête
      quand on le ferme. Remettre le dossier : amis et conversations n'ont pas changé.
- [ ] **Réglage non enregistrable** (profil de test) : mettre `%APPDATA%\ghost-link\download_dir.txt` en
      lecture seule, puis choisir un dossier : bannière « 📂 Dossier de réception non changé :
      réglage non enregistré (…) », champ inchangé ; « Par défaut » : bannière « 📂 Retour au
      dossier par défaut impossible : … ».
- [ ] **Réglage d'une version antérieure** (profil de test, application fermée) : écrire
      `D:\Reçus` (dossier existant) seul dans `download_dir.txt`, relancer : aucun avis, le champ
      l'affiche, et le fichier commence maintenant par « ghost-link dossier-de-reception v1 ». Puis
      écrire `\\gl-test.invalid\partage` : au lancement, avis « … n'a pas été ouvert. Retour au
      dossier Téléchargements ; choisis de nouveau ton dossier dans les Réglages … », champ sur
      Téléchargements, fichier vidé ; si possible, aucun trafic SMB vers cet hôte (moniteur
      réseau).

## WebView : permissions et trafic propre

> **Ce qui change :** la vue n'a plus que les permissions `core:event:allow-listen` et
> `allow-unlisten`. Ses arguments de démarrage coupent le trafic qu'elle faisait d'elle-même au
> repos (`docs/securite/trafic-v1.md`, « Trafic propre de la WebView »).
>
> **Déjà vérifié sur une machine :** tests de garde de `main.rs` (permissions, arguments de la
> WebView) ; mesure sur un poste : aucune connexion distante des processus de la WebView en 100 s
> et en 900 s.

- [ ] **Événements reçus** (deux PC) : glisser-déposer, « 🔗 Connecté à … », progression d'un
      transfert, bannière de demande entrante et vignette d'un partage natif reçu arrivent tous à
      l'interface. Rien ne reste figé ; en build de développement, aucun « not allowed by ACL »
      dans la console.
- [ ] **Trafic au repos** : lancer ghost link, ne rien toucher 5 minutes ; Moniteur de ressources →
      Réseau → Connexions TCP, filtrer `msedgewebview2.exe` : aucune adresse distante (seul
      `ghost-link.exe` parle aux relais et à l'annuaire).
- [ ] **Variable d'une autre application** (build de production seulement) : dans PowerShell,
      `$env:WEBVIEW2_USER_DATA_FOLDER = "$env:TEMP\essai-webview"`, puis lancer `ghost-link.exe` depuis
      cette console : amis, thème et réglages sont là, et le dossier `essai-webview` n'est pas créé.
- [ ] **Stratégie Windows sur la WebView** (OPTIONNEL, build de production, PC de test, terminal
      administrateur) : `reg add HKLM\Software\Policies\Microsoft\Edge\WebView2\UserDataFolder /v * /d
      C:\essai-webview`, puis lancer ghost link : une notice dit qu'un administrateur a changé le
      navigateur intégré et ce que ça change. Supprimer la clé (`reg delete` sur le même chemin, `/f`) et
      relancer : plus de notice.
