# Checklist de test ghost link v0.38.x (avec des amis)

> Lot issu de l'audit du 2026-09-22 (`../../AUDIT-2026-09-22.md`). Tout est **compilé + testé
> unitairement** et quatre constats ont été reproduits puis corrigés sur banc
> (`../../experiences-audit-2026-09-22/`) — mais **rien n'a encore tourné entre deux vraies
> instances**. À faire AVANT `.\scripts\release.ps1`.
>
> **Prérequis :** deux (idéalement trois) PC différents — deux instances sur le même PC partagent
> la même identité (`identity.key`). Tout le monde sur la même build 0.38.0 : Réglages →
> « ghost link 0.38.0 · UI 0.38.0 ».
>
> **Plan :** §1–§7 = lot v0.38.0 · §8 = correctifs de l'audit 2026-11 (v0.38.3) · §9 = lot v0.38.4.
> Chaque section se teste avec la build qui la contient (Réglages → numéro de version).

## 1. Appel de groupe — le plus important (3 personnes : A, B, C)
- [ ] A et B démarrent un appel de groupe. **C lance l'appli APRÈS**, puis rejoint l'appel →
      les trois s'entendent (avant : C n'entendait personne et personne ne l'entendait).
      Le Journal de A et B affiche « 🔊 C rattaché à l'appel en cours ».
- [ ] En plein appel, **B ferme puis relance l'appli**, rejoint → A et B s'entendent à nouveau sans
      que A ait raccroché.
- [ ] Régler le volume de B à 150 % chez A, puis B se reconnecte → le curseur ET le son restent à 150 %.
- [ ] A partage son écran **avec le son** ; C arrive ensuite dans l'appel → C entend le son du partage.
      (La VIDÉO native, elle, reste figée au démarrage du partage : relancer ⏹️ puis 🖥️ — limite connue.)
- [ ] **Débrancher le casque** en plein appel de groupe → message « 🎧 Appel de groupe coupé… »,
      l'appel se termine proprement, la pastille « dans le vocal » s'éteint chez les autres.
- [ ] Même test en appel **1-à-1** → message « 🎧 Appel coupé… », le pair voit l'appel se terminer.

## 2. Session 1-à-1 et code éphémère (2 personnes)
- [ ] **(v0.38.1)** B coche « N'accepter que les connexions de mes amis » ; A (pas encore ami)
      se connecte au code de B → A lit TOUT DE SUITE, dans l'écran de connexion, « ce pair n'accepte
      que les connexions de ses amis… » (avant : rien ne se passait, l'erreur n'allait que dans le
      Journal caché des Réglages). Puis A et B s'ajoutent mutuellement → la connexion passe.
- [ ] **(v0.38.1)** B relance son appli (son code du moment change), A compose l'ANCIEN code →
      message « pair injoignable… ce code n'est plus valable », pas de silence.
- [ ] B donne son **code éphémère** à A ; A s'y connecte ; B clique « 🔄 Nouveau code » →
      confirmation « Ta session en cours passe par ton code éphémère… ». Si B confirme : **les deux**
      voient « Déconnecté » tout de suite (avant : session morte en silence, messages perdus).
- [ ] A (non-ami de B) se connecte au code **permanent** de B, puis A tourne SON code éphémère →
      même comportement côté A.
- [ ] Entre deux **amis** (code permanent), tourner le code éphémère → aucune question, la session
      n'est PAS coupée.
- [ ] En appel 1-à-1 avec A, B accepte une connexion entrante de C → l'appel avec A se termine
      (micro coupé), l'historique de A disparaît, la conversation avec C s'ouvre vide.
- [ ] Deux demandes de connexion entrantes d'affilée : la première expire (45 s) → la bannière de la
      seconde reste affichée et acceptable.

## 3. Présence « amis uniquement » (2 personnes)
- [ ] A coche « amis uniquement » et retire B de ses amis → dans la liste d'amis de B, A apparaît
      **hors ligne** (avant : toujours « en ligne »).
- [ ] A décoche → B revoit A en ligne au rafraîchissement suivant.

## 4. Maillage de groupe (2 personnes)
- [ ] Lancer les deux applis **au même moment** (compter « 3, 2, 1 »), plusieurs fois → le groupe
      finit toujours avec l'autre « en ligne » (avant : 9 fois sur 10 les deux connexions mouraient).

## 5. Fichiers et images (2–3 personnes)
- [ ] Glisser une image de **200 Ko** verrouillée ou sur un lecteur réseau inaccessible → message avec
      la VRAIE raison, fichier « prêt » mais pas envoyé (avant : « dépasse 5 Mo »).
- [ ] Glisser une photo de **20 Mo** → la question de repli apparaît sans gel de la fenêtre.
- [ ] Glisser une image de 20 Mo **dans un groupe**, confirmer → les membres ayant ce groupe ouvert
      voient l'image dans la conversation ; tous voient le CHEMIN dans le Journal.
- [ ] Fichier de groupe refusé par un membre → l'expéditeur lit « ⛔ … non reçu par X : refusé »
      (avant : « Fichier envoyé au groupe » quoi qu'il arrive).
- [ ] Deux membres envoient un fichier en même temps → les DEUX offres s'affichent l'une après
      l'autre (« +1 en attente »), aucune n'est refusée en silence.
- [ ] Recevoir deux fois « photo.jpg » → « photo (1).jpg » puis « photo (2).jpg », l'original intact.
- [ ] Débrancher la clé USB choisie comme dossier de réception, accepter un fichier → message
      « accepté mais impossible à enregistrer ».
- [ ] La bannière d'offre affiche le dossier de destination (« → C:\…\Downloads »).
- [ ] Réglages → dossier de réception = dossier Démarrage (`shell:startup`) → **refusé**.
- [ ] Coller un `.bmp` ou `.svg` copié depuis l'Explorateur → « non prise en charge », rien n'est envoyé.
- [ ] Envoyer une photo **HEIF `.HIF`** (ou sans extension) → avertissement « métadonnées non
      nettoyables », et la photo s'ouvre chez le destinataire (avant : détruite).

## 6. Groupes : exclusion et roster (3 personnes)
- [ ] Après exclusion de C par vote, C lance un appel dans le groupe → A et B ne reçoivent **ni
      bannière ni sonnerie**.
- [ ] C (exclu, toujours ami) propose un fichier « de groupe » → refusé avec un message, sans bannière.
- [ ] B envoie une demande d'ami à A en déclarant le code d'un ami existant de A → le nom de cet ami
      n'est PAS modifié chez A.

## 7. Release
- [ ] `.\scripts\release.ps1` sur une version déjà publiée (sans monter la version) → refus immédiat,
      AVANT la compilation signée.
- [ ] Depuis une 0.37.3 installée, la mise à jour vers 0.38.0 est proposée et s'installe.

## 8. Correctifs de l'audit 2026-11 (v0.38.3) — à vérifier à deux instances
Chacun a un test unitaire quand c'était possible ; ces cas, eux, n'en ont pas.
- [ ] **Annuler une réception** : B envoie un gros fichier à A, A accepte puis clique « Annuler ». Le fichier
      doit s'arrêter et disparaître (avant : un pair pouvait défaire l'annulation avec des flux parasites).
- [ ] **Demande d'ami** : pendant que la bannière « veut t'ajouter en ami » de A est ouverte, B renvoie une
      demande ; A clique Accepter → c'est le code/l'empreinte AFFICHÉS qui entrent (la 2ᵉ demande est ignorée,
      visible dans le Journal).
- [ ] **« Amis uniquement » au démarrage** : activer la case, fermer l'appli, vider le stockage de la WebView
      (dossier `%LOCALAPPDATA%\computer.ghostlink.app`) mais PAS `%APPDATA%\ghost-link`, relancer → la case reste
      cochée (relue depuis Rust) et le filtre reste actif.
- [ ] **Retirer un ami en groupe** : A et B dans un groupe, connectés. A retire B de ses amis → B passe « hors
      ligne » chez A tout de suite, et ne reçoit plus les messages de groupe de A.
- [ ] **Envoi d'un `.heic` / `.tif` / `.docx` avec photo** : bannière visible « métadonnées NON retirées »
      (heic/tif) ; pour le .docx, la photo reçue n'a plus de GPS (tester avec un outil EXIF).
- [ ] **Mises à jour** : rien à tester à la main (test unitaire) ; vérifier seulement qu'une vraie mise à jour
      est toujours proposée et installée depuis 0.38.2.

## 9. Lot v0.38.4 (aucun changement du protocole : un pair 0.38.x reste compatible)
Tout le monde en 0.38.4 (Réglages → « ghost link 0.38.4 · UI 0.38.4 »). Les quatre premiers cas ne
demandent qu'une instance.
- [ ] **Identité abîmée** — ⚠️ sur un PC ou un compte de TEST, jamais sur l'identité qu'on veut garder.
      Ferme l'appli, copie `%LOCALAPPDATA%\ghost-link\identity.key` ailleurs, ajoute quelques octets au
      fichier, relance → bannière « Ton fichier d'identité n'a pas pu être déchiffré… », un NOUVEAU code
      permanent, et `identity.key.illisible-<nombre>` à côté (l'ancien fichier, octet pour octet).
      Relance encore : plus d'avis, même code. Remets ta copie pour retrouver l'ancienne identité.
      (Avant : l'ancien fichier était écrasé en silence, sans retour possible.)
- [ ] **Dossier de réception sur clé USB** — choisis un dossier sur une clé USB, ferme l'appli, débranche
      la clé, relance → le dossier est CONSERVÉ (Réglages), la bannière d'offre l'affiche, et accepter un
      fichier donne « accepté mais impossible à enregistrer ». Rebranche la clé : ça refonctionne.
- [ ] **Dossier de réception interdit au démarrage** — ferme l'appli, écris `C:\Windows` dans
      `%APPDATA%\ghost-link\download_dir.txt`, relance → bannière « Ton dossier de réception … est
      refusé », retour à Téléchargements, fichier vidé.
- [ ] **Formes UNC** — Réglages → dossier de réception = `\\localhost\C$\Users\<toi>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`
      → refusé, comme le dossier Démarrage saisi directement. Un dossier réseau ordinaire
      (`\\nas\partage`) reste accepté.
- [ ] **Images en rafale** (2 personnes) — A envoie à B trois photos de 4-5 Mo d'affilée, en 1-à-1 puis
      dans un groupe. B les reçoit toutes, OU voit « Une image de A n'a pas été affichée (trop d'images
      en vol)… » : jamais une perte sans trace. (Quota par connexion : 24 Mio, soit environ 8 Mo d'images
      en même temps ; l'expéditeur ne l'apprend qu'au groupe, et si elle est refusée en route : « non reçu par … ».)
- [ ] **Invite de confidentialité vidéo** (2 personnes, appel de groupe) — chez B, efface la clé
      `ghostlink_video_ok` (ou installation neuve). A allume puis coupe sa caméra plusieurs fois en une
      minute → B ne voit qu'UNE boîte de confidentialité. Si B refuse : aucune autre boîte pendant
      60 s ; cliquer SA propre caméra la fait réapparaître. (Avant : une boîte par signal.)
- [ ] **Mise à jour** — depuis une 0.38.2 ou 0.38.3 installée, la mise à jour vers 0.38.4 est proposée
      et s'installe : la vue n'a plus la permission `updater:default`, tout passe par les commandes Rust.
