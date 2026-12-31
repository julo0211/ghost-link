# Checklist de test ghost link v0.39.0 (avec des amis)

> **Ordre des listes de contrôle.** La 0.39.0 porte deux choses : la migration de la base
> (cette liste) et le lot sécurité (`docs/CHECKLIST-test-securite.md`). **Jouer celle-ci
> d'abord** : relais, DNS, WebView et mise à jour sont le socle sur lequel repose chaque cas de
> l'autre liste ; s'ils cassent, les cas de sécurité échoueraient pour une mauvaise raison et on
> chercherait au mauvais endroit. Deux exceptions d'ordre : garder un PC en **0.38.4** intact
> jusqu'à ce que les cas « Version incompatible » et « Présence face à une 0.38.x » de l'autre
> liste soient joués, et ne faire la mise à niveau d'une 0.38.4 (§4, §7) que sur un autre PC ou en
> dernier : elle consomme l'installation 0.38.4.
>
> **Ce que change la v0.39 :** iroh 0.98 → 1.7.0 (transport QUIC, relais, DNS), tauri 2.11.6,
> zip 9.9.0 et lopdf 0.48 (nettoyage des métadonnées), et le lot sécurité. Le lot change le
> protocole de l'appli : sessions et groupes passent par un tunnel post-quantique (ALPN `/1`).
> **Un pair 0.39 ne parle PLUS à un pair 0.38.4**, dans aucun sens : seule la présence (`/0`)
> reste commune. Les cas entre versions sont dans `CHECKLIST-test-securite.md` (« Version
> incompatible », « Présence face à une 0.38.x »). Toutes les machines du test doivent avoir
> exactement la même build 0.39.
>
> **Déjà vérifié sur une seule machine :** le banc `experiences-migration-iroh-1.6` (hors dépôt,
> binaires iroh 0.98.2 et iroh 1.6/1.7 face à face) a vérifié le TRANSPORT seul : connexion
> directe, par relais et par code seul, dans les quatre sens ; refus `not-a-friend` lu ;
> croisement de connexions ; fermeture d'endpoint vue par le pair. Cette interopérabilité ne vaut
> plus que pour la présence : au-dessus, le tunnel du lot refuse tout pair sans `/1`. La porte
> (`cargo build`, `cargo test`, `npm test`) passe. **Rien n'a encore tourné entre deux vraies
> instances, ni à travers deux réseaux différents.** À faire AVANT `.\scripts\release.ps1`.
>
> **Piège corrigé à surveiller :** avec rustls 0.23.49, un endpoint qui proposait P-384 forçait un
> HelloRetryRequest à toute la flotte 0.38 ; un client iroh 0.98 n'y survit pas (la connexion meurt
> pendant la poignée de main). La 0.39 n'annonce que X25519MLKEM768, X25519 et P-256
> (`net::fournisseur_tls`, tests `t1_` et `t5_`). C'est ce qui garde la présence entre une 0.38.4 et
> la 0.39 : si la pastille d'une 0.39 reste fausse chez une 0.38.4 alors que l'inverse marche, c'est
> ce piège qui revient (cas « Présence face à une 0.38.x » de l'autre liste) : noter le message et
> ne pas publier.
>
> **Prérequis :** deux (idéalement trois) PC différents ; deux instances sur le même PC partagent la
> même identité. Réglages → « ghost link 0.39.0 · UI 0.39.0 » sur chacun. Un PC en **0.38.4** pour
> les §4 et §7 (mise à niveau).

## 1. Base : 0.39 ↔ 0.39 (2 personnes, chaque cas dans les deux sens)
- [ ] Connexion par **code permanent**, puis par **code éphémère** (A compose vers B, puis B vers A).
- [ ] Chat texte, **image inline** (≤ 5 Mo), **petit fichier**, **gros fichier** (> 1 Go) : arrivée,
      intégrité, débit noté (à comparer à celui de deux 0.38.4 sur le même réseau).
- [ ] **Appel 1-à-1** : les deux s'entendent, raccrocher prévient l'autre.
- [ ] **Groupe** (3 personnes si possible, toutes en 0.39) : appel, partage d'écran **natif**
      (actif par défaut), images inline dans le chat.
- [ ] **Présence « amis uniquement »** : B coche l'option ; A a ajouté B, B n'a pas ajouté A : A
      sonde (⟳) et voit B hors ligne ; B ajoute A, A sonde de nouveau → B en ligne.
- [ ] **Rotation du code éphémère** pendant une session qui passe par lui → les DEUX voient
      « Déconnecté » tout de suite.
- [ ] **Refus motivé** : B (« amis uniquement ») refuse A → A lit le motif dans l'écran de connexion
      en moins d'une seconde.

## 2. Relais, sur deux réseaux (2 personnes, 0.39 des deux côtés)
- [ ] A sur sa box, B en **partage de connexion 4G** : connexion, chat, fichier, appel, dans les
      deux sens de composition.
      Attendu : la connexion aboutit, sinon une erreur **affichée avec sa cause** (jamais un silence).

## 3. DNS : aucun résolveur public (bac à sable Windows)
- [ ] Dans le bac à sable : régler le DNS de la carte réseau sur `192.0.2.1` (adresse de
      documentation, injoignable).
- [ ] Lancer `pktmon start --capture` puis tenter une connexion **par code** ; arrêter avec
      `pktmon stop`, convertir avec `pktmon etl2txt`.
- [ ] Attendu : la connexion échoue **de façon visible**, et **aucun** paquet ne part vers les
      résolveurs de secours d'iroh (`n0-dns-resolver` 0.1.2, `public_resolvers.rs`) :
      `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`,
      `2606:4700:4700::1111`, `2606:4700:4700::1001`, `2001:4860:4860::8888`,
      `2001:4860:4860::8844`, `2620:fe::fe`, `2620:fe::9`.
- [ ] Contre-épreuve : DNS remis en automatique → la connexion par code passe.

## 4. Identité : mise à niveau d'une 0.38.4 déjà utilisée
- [ ] Sur un PC qui a une 0.38.4 avec des amis, des groupes et « amis uniquement » coché : installer
      la 0.39 par-dessus. Au premier lancement, la modale « Crée ton coffre » s'ouvre ; créer le
      coffre.
- [ ] Attendu : **même code permanent**, mêmes amis, mêmes groupes, « amis uniquement » toujours
      coché, aucun avis « identité illisible » au démarrage. Les amis restés en 0.38.4 ne se
      joignent plus (version incompatible) ; ceux en 0.39 joignent ce PC sans rien refaire.

## 5. Documents réels (nettoyage des métadonnées)
- [ ] Un **PDF** produit par Word, un autre par LibreOffice, avec auteur renseigné : envoyés, ouverts
      côté récepteur → plus d'auteur dans les propriétés, ou un avertissement visible.
- [ ] Un **docx** Word et un **odt** LibreOffice contenant une photo avec GPS : propriétés vidées,
      GPS retiré de la photo intégrée, document lisible.
- [ ] Un **pptx** avec un graphique et un **docx** avec un tableau Excel incorporé : ouverts chez le
      destinataire sans message de réparation, le graphique s'ouvre (« Modifier les données »), et
      l'auteur n'est visible ni dans le document ni dans le classeur incorporé
- [ ] Un **odt protégé par mot de passe** (LibreOffice) : s'ouvre chez le destinataire avec ce mot de passe
- [ ] Un **docx** contenant une photo **TIFF** : l'expéditeur voit « métadonnées retirées, SAUF dans un
      élément incorporé »
- [ ] Un **zip/docx aux noms accentués** créé par l'explorateur Windows (« Envoyer vers → Dossier
      compressé »), dont les noms ne sont pas en UTF-8 : le document part nettoyé ou avec un
      avertissement visible, jamais de plantage (test unitaire `t3_`).

## 6. WebView (tauri 2.11.6)
- [ ] **Glisser-déposer** un fichier en vue session ET en vue groupe : il arrive dans la vue affichée.
- [ ] **Badges non lus** et notification sonore quand la fenêtre n'a pas le focus.
- [ ] **Visionneuse d'images** : clic sur une image du chat → plein écran, fermeture.
- [ ] **CSP** : les images inline (`blob:`/`data:`) s'affichent ; rien d'autre dans la console.
- [ ] **Décodage WebCodecs** du partage natif : image fluide chez le spectateur.

## 7. Mise à jour (bac à sable Windows)
- [ ] Une build 0.39 à version **abaissée** (jamais commitée) détecte la dernière release publiée, la
      télécharge, vérifie la signature, l'installe et redémarre dessus.
- [ ] L'installeur NSIS 0.39 s'installe **par-dessus une 0.38.4**, en mode passif, sans perdre
      l'identité (voir §4).

## 8. Mesures
- [ ] Taille de l'installeur 0.39, comparée à celle de la 0.38.4.
- [ ] Temps de connexion direct et par relais entre deux 0.39 (Journal), comparés à ceux de deux
      0.38.4 (le premier contact échange en plus ≈ 1 Mio par sens, clé McEliece).
