# ghost link 👻

**Partage de fichiers et messagerie, directement d'un appareil à l'autre — chiffré de bout en bout, sans serveur.**

Tes fichiers ne passent jamais en clair par un serveur : la connexion va **de toi à ton ami, directement**. Quand une connexion directe est impossible, le trafic transite par un **relais public opéré par [number0](https://n0.computer)** : il ne peut **pas** lire ce qui passe (chiffré de bout en bout), mais il voit ton adresse IP et ton identité publique. Ton identité, ce sont des clés qui restent sur ton appareil.

---

## Installation

### Windows
1. Va dans **[Releases](https://github.com/julo0211/ghost-link/releases/latest)**.
2. Télécharge `ghost-link_x.y.z_x64-setup.exe`.
3. Lance-le et suis l'installation.

L'application **vérifie toute seule** s'il existe une nouvelle version et te la propose dans **⚙️ Réglages → Mises à jour** (aucune alerte ne s'affiche à l'écran, va y jeter un œil). Cette vérification contacte GitHub, qui voit ton adresse IP.

*(Linux : une version AppImage pourra être proposée plus tard.)*

### Tu viens d'une version 0.38 ? Mettez-vous tous à jour

Une 0.39 **ne parle plus aux 0.38** : ni session, ni groupe. Seule la pastille « en ligne » fonctionne encore entre les deux. Demande à tes amis de mettre à jour. Ton code ghost ne change pas.

---

## Premiers pas

1. **Crée ton coffre.** Au premier lancement, choisis une **phrase de passe** (12 caractères au moins). Elle est **demandée à chaque ouverture**. Tant que le coffre est fermé, tes amis ne peuvent pas te joindre et tes groupes ne se reconnectent pas.

2. **Fais ta sauvegarde de secours** (**⚙️ Réglages → 🧩 Sauvegarde de secours**). Voir plus bas : sans elle, une phrase oubliée ou un PC perdu ne se rattrape pas.

3. **Ton code ghost.** Sur l'écran de connexion, tu as deux codes. Le **code permanent** (bouton « Afficher ») est ton identité : donne-le seulement à tes amis. Le **code du moment** sert à un premier contact ponctuel : tu peux le changer quand tu veux.

4. **Ajoute un ami.** En bas de la liste **Amis** : un nom, son code permanent, puis **＋**.

5. **Appairez-vous en personne** (bouton **🤝** à côté de son nom). L'un affiche un code, l'autre le tape. Le code est valable 10 minutes, une seule fois.

6. **Connecte-toi.** Clique sur un ami (ou colle un code), puis **🔌 Se connecter**. L'autre accepte.

7. **Envoie un fichier.** **Glisse-le** sur la fenêtre ou clique **📂 Choisir un fichier**, puis **📤 Envoyer le fichier**. Un chemin tapé ou collé n'est pas accepté. L'autre doit accepter. Les fichiers reçus arrivent dans ton dossier **Téléchargements** (modifiable dans les réglages). **Attention :** une image ou un GIF (PNG, JPEG, GIF ou WebP, 5 Mo au plus) glissé sur une conversation ou un groupe part **tout de suite** dans le chat, sans autre clic ni accord.

8. **Discute.** Une fois connectés : messages, images, appel vocal. **➕ Ajouter en ami** envoie une demande, que l'autre accepte ou refuse ; les amis confirmés des deux côtés ont un **✓**.

---

## Confidentialité & sécurité

### Deux niveaux de confiance pour un ami

- **Épinglé** : sa clé a été retenue à la première connexion, sans vérification en personne. Si elle change ensuite, la connexion est bloquée et tu dois comparer les empreintes. Coffre ouvert, survole son badge « épinglé » pour lire l'empreinte retenue et la comparer en personne.
- **Appairé** : vous avez échangé un code en personne. Vos clés sont liées par un secret que le réseau n'a jamais vu. C'est la protection la plus forte, et elle est nécessaire pour le masque jetable.

Tu peux aussi comparer en personne l'**empreinte post-quantique** affichée sur l'écran de connexion.

### Ce que fait l'application

- **Deux couches de chiffrement.** La connexion est chiffrée par QUIC / TLS 1.3 (échange de clés hybride X25519 + ML-KEM). Par-dessus, les sessions et les groupes passent dans un **second tunnel hybride post-quantique** (X25519, ML-KEM, FrodoKEM, Classic McEliece), avec ses propres clés, renouvelées pendant la session. Il est conçu pour que ce qui est enregistré aujourd'hui reste illisible si l'une de ces méthodes, ou TLS, est cassée un jour. Entre deux codes permanents, coffres ouverts, il vérifie aussi l'identité post-quantique du pair. Avec un **code du moment** (ou coffre fermé), il chiffre (sans Classic McEliece) mais **ne vérifie pas cette identité**.
- **Masque jetable** (🎭, en option, **éteint par défaut**) : entre deux amis appairés, le **texte du chat à deux** est chiffré avec des octets au hasard, échangés de la main à la main sur une clé USB. Ni les images, ni les fichiers, ni la voix, ni les groupes. Il ne survit ni à une réinstallation de Windows, ni à un changement de PC : il est alors à refaire.
- **Rythme des messages masqué** (coché par défaut) : pendant une conversation, et encore 10 à 15 minutes après le dernier message, des paquets de taille fixe partent à intervalle régulier. Ça coûte environ 2 Kio/s par correspondant et par sens. Ça ne cache ni les images, ni les fichiers, ni la voix, ni la vidéo, ni le fait que vous discutez.
- **Messages éphémères** (désactivés par défaut ; au choix : 1 minute, 5 minutes, 1 heure) : ils quittent ton écran, **chez toi seulement**. Aucun historique n'est écrit sur le disque.
- **Captures d'écran** : la fenêtre est exclue des captures et des partages d'écran (réglage coché par défaut). Ça ne protège ni d'une photo de l'écran, ni d'un logiciel malveillant installé sur ce PC.
- **Vérification de ton PC** (proposée au premier lancement) : ghost link lit quelques réglages de Windows (chiffrement du disque, pare-feu…) et te dit ce qu'il voit. Il ne change rien.
- **Présence à la demande** : par défaut, ghost link ne sonde pas qui est en ligne. Le bouton **⟳** le fait à la demande, et le résultat s'efface après 2 minutes. Un réglage remet la vérification chaque minute. Tes groupes, eux, contactent quand même leurs membres (seulement ceux avec qui tu es appairé, si tu as coché « N'accepter que mes amis appairés en personne ») : ils se reconnectent dès que tu ouvres ton coffre, et une invitation en attente est retentée.
- **Métadonnées retirées avant envoi** : les formats courants (photos JPEG, PNG, WebP et GIF, vidéos MP4 et MOV, sons MP3 et WAV, PDF, documents Office et OpenDocument) sont **nettoyés** avant de partir, sans toucher à l'original. Un **avis** s'affiche au moment de l'envoi quand le nettoyage échoue ou reste partiel, et pour les formats connus qu'il ne sait pas nettoyer (HEIC d'iPhone, TIFF, MKV, ancien .doc…) : le fichier part alors quand même. Les formats qu'il ne reconnaît pas (7z, RAR…) partent tels quels **sans avis**. Le nom du fichier et le contenu lui-même (commentaires, révisions) ne sont pas modifiés.
- **Images reçues réécrites** : avant d'être affichée, une image est redécodée puis réécrite par l'application. Un fichier reçu sur le disque, lui, n'est pas modifié ; il porte la marque « venu d'Internet » de Windows quand le disque le permet (sinon, tu es prévenu).
- **Aucun contenu stocké sur un serveur.**

### La sauvegarde de secours

Ton identité tient en **trois parts à recopier sur papier**. **Deux suffisent** pour la retrouver (même code, même empreinte) sur un autre PC, après une phrase oubliée ou un PC réinstallé : bouton **🧩 Restaurer ma sauvegarde de secours…**, dans la fenêtre du coffre tant qu'il n'est pas ouvert. Range-les à trois endroits différents : **qui en a deux peut se faire passer pour toi**. Refaire une sauvegarde redonne les trois mêmes parts : deux parts volées restent bonnes à vie, et le seul remède est une nouvelle identité.

Tes amis et tes groupes sont à part, dans un **carnet de secours chiffré** (`carnet-secours-….bin`, dans `%LOCALAPPDATA%\ghost-link`), qui ne s'ouvre qu'avec deux parts. Pour les retrouver sur un autre PC ou après une réinstallation, copie de temps en temps ce fichier sur une clé USB, et remets-le dans ce dossier avant de restaurer. Après une restauration, les appairages en personne sont à refaire.

### Ce qu'il faut savoir (les limites, dites franchement)

- **Un PC déjà infecté** : un logiciel malveillant sous ton compte, coffre ouvert, lit tout. ghost link n'y peut rien.
- **Un ami qui trahit** garde, copie ou photographie ce que tu lui envoies.
- **Ton adresse IP est visible de ton pair.** C'est le propre du pair-à-pair : les deux appareils essaient de se joindre directement, même quand le relais sert.
- **Des tiers voient des métadonnées.** Les relais et l'annuaire publics de number0 ne voient **pas le contenu**, mais ils apprennent ton adresse IP, ton identité publique, quand tu es en ligne et qui cherche à joindre qui. Un mode « sans relais » existe pour les utilisateurs avertis ; il a des contreparties, et l'annuaire reste nécessaire.
- **La vidéo par caméra est coupée par défaut.** Elle passe par WebRTC : chiffrement de Chromium, **pas post-quantique**, hors du second tunnel, et **ton IP est visible** des membres de l'appel. L'activer dans les réglages demande une confirmation. Aucun serveur STUN n'est réglé par défaut (réseau local seulement) ; si tu en ajoutes un, il voit ton IP. Le **partage d'écran natif** (le défaut) passe, lui, par le tunnel, sans WebRTC ni STUN.
- **Ton code permanent ne se change pas depuis l'application.** Qui l'a peut savoir quand tu es en ligne. « N'accepter que les connexions de mes amis » te fait apparaître hors ligne à ceux qui ne sont pas tes amis, s'ils ont l'application normale, mais pas s'ils ont un client modifié.
- **Le vote d'exclusion d'un groupe est indicatif.** Sans serveur, personne ne peut forcer un client malveillant à se retirer : les clients honnêtes l'ignorent, c'est tout.
- **Sans sauvegarde de secours**, perdre ton PC ou ta phrase de passe, c'est perdre ton identité.
- **Aucun audit de sécurité externe** à ce jour.

Le détail, avec toutes les limites : [tunnel](docs/securite/tunnel-v1.md), [masque jetable](docs/securite/masque-v1.md), [analyse de trafic](docs/securite/trafic-v1.md), [données au repos](docs/securite/donnees-au-repos-v1.md), [ton PC](docs/securite/machine-v1.md), [dépendances](docs/securite/dependances-v1.md).

---

## Réglages ⚙️

Bouton **engrenage** en haut à droite : thème visuel, dossier de réception, « N'accepter que les connexions de mes amis », « N'accepter que mes amis appairés en personne », sécurité (captures, rythme des messages, présence, relais), messages éphémères, coffre et sauvegarde, vérification du PC, vitesse de transfert, micro et haut-parleur, remise à zéro des volumes, vidéo, son de notification, mises à jour et Journal. Ton **nom d'affichage** se règle sur l'écran de connexion. Le bouton 🌙 passe du thème sombre au thème clair.

---

## Fonctionnalités

- **Transfert de fichiers** volumineux avec vérification d'intégrité ; à deux, en multi-flux, avec débit et annulation. Dans un groupe, un envoi ne peut pas être annulé.
- **Chat** texte et **images/GIF** en ligne (bouton 🖼️, glisser-déposer ou Ctrl+V).
- **Appel vocal** 1-à-1 et **en groupe**.
- **Partage d'écran ou de fenêtre** pendant un appel de groupe, en natif, avec choix du nombre d'images par seconde et de la résolution. Il demande une carte ou une puce graphique capable d'encoder en H.264.
- **Groupes** décentralisés : chat, appel, invitations, exclusion par vote. Dans un groupe, tu n'es relié qu'aux membres que tu as ajoutés en amis et qui t'ont ajouté.
- **Thèmes** clair/sombre et quatre identités visuelles.

---

## À propos

ghost link est une application native pour Windows, construite avec Tauri et iroh.
Le code de ce dépôt est public. *(Pour compiler le projet ou publier une version, voir [`docs/maintenance.md`](docs/maintenance.md).)*

Licence : à définir.
