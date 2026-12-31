# Vérification du PC v1 (couche 0)

Ce que ghost link regarde sur le PC qui porte les clés, d'où vient chaque lecture et ce qu'il en
conclut. Code : `src-tauri/src/machine.rs` (`relever` lit, `evaluer` conclut), `reglages.rs`
(réglage `verification_machine`), `main.rs` (commandes `verifier_machine`,
`regler_verification_machine`, fonction `puce_utilisable`) ; côté UI `ui/src/machine.ts` (bloc
« Ce PC » et proposition du premier lancement) et `ui/src/machine-logique.ts` (tri, synthèse,
avis). Le coffre et la puce sont décrits dans `donnees-au-repos-v1.md`.

## But

Toutes les autres couches supposent que le PC tient : disque chiffré, mémoire pas recopiée en clair
sur le disque, coffre créé. Un `pagefile.sys`, un `hiberfil.sys` ou un `MEMORY.DMP` en clair peut
contenir le coffre ouvert, quoi que fasse le reste de l'application : seule une partie des clés est
tenue hors de `pagefile.sys`, et aucune hors des deux autres (voir « Clés en mémoire » de
`donnees-au-repos-v1.md`).

La couche 0 **regarde** quelques réglages de Windows qui décident si les clés peuvent fuir sur le
disque, dit ce qu'elle voit, pourquoi ça compte et où le changer dans Windows. C'est l'utilisateur
qui change les réglages.

## Ce que la couche ne fait pas

- Elle ne durcit pas le PC : aucun réglage de Windows n'est modifié, aucune commande de correction
  n'est lancée. Les commandes citées dans les conseils (`powercfg /h off`,
  `fsutil behavior set encryptpagingfile 1`) sont à taper par l'utilisateur.
- Aucun droit d'administrateur n'est demandé.
- Aucun processus n'est lancé : tout passe par des appels de Windows dans le processus de
  l'application (`RegGetValueW`, `FindFirstFileW`, `GetTokenInformation`, `GetFinalPathNameByHandleW`
  sur un dossier ouvert sans droit de lire ni d'écrire, et la puce par TBS).
- Aucune écriture, sauf la réponse de l'utilisateur dans `securite.json` (`reglages::changer`).
  Le relevé n'est écrit nulle part : il est montré dans Réglages et résumé dans le Journal.
- Elle ne voit pas tout : ni le verrouillage de la session, ni un logiciel malveillant, ni les mises à
  jour de Windows (texte du bloc « Ce PC » dans `ui/index.html`). Une ligne « OK » n'est pas une
  garantie.

## D'où vient chaque lecture (`machine::lecture`)

Toutes les clés de ce relevé sont sous `HKEY_LOCAL_MACHINE`, lues par `RegGetValueW` avec `RRF_RT_REG_DWORD` (une
valeur d'un autre type est refusée) et `RRF_SUBKEY_WOW6464KEY` (vue 64 bits du registre). Les deux
chemins de l'image mémoire sont lus en `RRF_RT_REG_SZ` : Windows en remplace les variables.
`RegGetValueW` n'ouvre la clé qu'en lecture. Une clé ou une valeur absente, un autre type, un accès
refusé : `None`. `CTRL` = `SYSTEM\CurrentControlSet\Control`. Hors relevé, le module lit aussi, sous HKLM et
HKCU, la stratégie Windows qui vise WebView2 (`strategie_posee` ; voir `donnees-au-repos-v1.md`).

| Constat | Source exacte | 1 | 0 | Autre valeur | Absente ou illisible |
|---|---|---|---|---|---|
| disque | `CTRL\BitLockerStatus`, valeur `BootStatus` | volume de démarrage chiffré | non chiffré | inconnu | inconnu |
| disque | volume réel de `%LOCALAPPDATA%\ghost-link` comparé à celui du dossier de Windows (variable d'environnement `SystemRoot`) : `volume`, `sur_le_volume_de_windows` | même volume, ou autre volume | | | un volume illisible : autre lecteur si les lettres diffèrent, inconnu sinon ; chemin sans lettre (réseau) ou variable absente : inconnu |
| hibernation | `CTRL\Power`, valeur `HibernateEnabled` | veille prolongée active | coupée | ignorée : le fichier décide | le fichier décide |
| hibernation | présence de `<lecteur système>\hiberfil.sys`, cherchée dans la liste du dossier (`FindFirstFileW`) | | | | présent : active ; « introuvable » (`ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`) : coupée ; autre erreur : inconnu |
| echange | `CTRL\FileSystem`, valeur `NtfsEncryptPagingFile` | fichier d'échange chiffré | non chiffré | inconnu | inconnu |
| echange | `CTRL\Session Manager\Memory Management`, valeur `ClearPageFileAtShutdown` | « vidé à l'arrêt » ajouté au détail | rien | rien | rien |
| demarrage | `CTRL\SecureBoot\State`, valeur `UEFISecureBootEnabled` | actif | coupé | inconnu | inconnu |
| puce | la puce TPM 2.0 par TBS (`puce_utilisable` → `crypto::tpm::disponible`) | voir le constat « puce » | | | |
| coffre | `Securite::etat` et `Securite::protection` (état connu de l'application) | voir le constat « coffre » | | | |
| vidage | `CTRL\CrashControl`, valeur `CrashDumpEnabled` | image complète (ou « active ») | aucune image : OK | 2, 3, 7 : OK ; toute autre : inconnu | inconnu |
| vidage | `CTRL\CrashControl`, valeurs `DumpFile` et `DedicatedDumpFile` : volume réel de leur dossier, comparé à celui de Windows | même volume, ou autre volume | | | `DumpFile` absente, volume illisible : emplacement inconnu ; `DedicatedDumpFile` absente : pas de fichier dédié |
| pare-feu | `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{DomainProfile, StandardProfile, PublicProfile}`, valeur `EnableFirewall` | profil activé | profil coupé | inconnu | inconnu |
| pare-feu | stratégie de groupe : `SOFTWARE\Policies\Microsoft\WindowsFirewall\{DomainProfile, PrivateProfile puis StandardProfile, PublicProfile}`, valeur `EnableFirewall` | profil activé | profil coupé | inconnu (ne cède pas la place au réglage local) | le réglage local décide |
| droits | jeton du processus (`GetTokenInformation(TokenElevation)` sur la pseudo-poignée `GetCurrentProcessToken()`, -4) | élevé | ordinaire | | appel en échec : inconnu |

Notes :

- Le volume d'un dossier est celui où il mène vraiment, pas celui de sa lettre : un profil déplacé par
  une jonction (`C:\Users` vers `D:\Users`), un disque monté dans un dossier ou une lettre `subst`
  sont suivis. Un dossier qui n'existe pas encore compte pour le premier dossier existant au-dessus de
  lui ; un lecteur absent, pour un autre lecteur.
- `hiberfil.sys` est cherché dans la liste de son dossier parce que Windows le tient ouvert :
  `GetFileAttributesW` y rend un conflit de partage (commentaire de `fichier_present`).
- Pour l'image mémoire, `1` vaut « complète », ou « active » si `FilterPages` vaut 1 (la mémoire en
  usage, celle de ghost link comprise). `FilterPages` n'est pas lu : les deux cas donnent le même
  constat. Valeurs documentées sans la mémoire des applications : 0 (aucune), 2 (noyau), 3 (petite),
  7 (automatique, image du noyau).
- La puce n'est interrogée que si le coffre ouvert ne dit pas déjà qu'il s'en sert (`protection` =
  `tpm` : puce utilisable, sans question à la puce). Sinon `tpm::disponible` lit la partie publique
  de la clé racine, sans autorisation : rien ne compte dans l'anti-martelage. Une puce occupée est
  redemandée (8 essais, 250 ms entre deux). Réponse : `Ok` → utilisable ; puce occupée ou réponse
  mal formée → inconnu ; toute autre erreur (absente, service TBS arrêté, refus) → pas utilisable.
  Profil jetable de test avec `GHOSTLINK_SANS_TPM=1` : pas utilisable, sans question à la puce.
- Hors Windows, `relever` rend un relevé vide : tout ce qui vient du PC est « inconnu ».

## Règle de sûreté

- Une lecture manquante donne « inconnu », jamais « OK ».
- Une valeur que Windows ne documente pas pour ces réglages (autre que 0 ou 1, `oui_non`) compte
  comme une lecture manquante. Elle n'est jamais devinée.
- Un constat ne dit que ce que la lecture prouve :
  - le volume système chiffré ne dit rien d'un dossier de données ni d'une image mémoire posés sur un
    autre lecteur, et une même lettre ne prouve pas un même lecteur ;
  - l'image mémoire n'est dite chiffrée que si son emplacement a été lu ; sinon « s'il y est » ;
  - le fichier d'échange n'est couvert par BitLocker que « s'il y est » (son emplacement n'est pas
    lu) : le texte le dit au conditionnel ;
  - le pare-feu « activé » veut dire « activé dans les réglages » : le texte le dit (« Seul le
    réglage est lu ») ;
  - un coffre verrouillé ne dit pas s'il est scellé par la puce : aucun texte n'en parle ;
  - un coffre ne se dit scellé par la puce que si le coffre ouvert le dit (`tpm`), et le texte ne dit
    que ce PC a une puce utilisable que si la puce a répondu qu'elle l'est.
- Côté UI, un état que l'interface ne connaît pas est rangé, marqué et compté comme « inconnu »
  (`machine-logique.ts`, `rang`).

## Les neuf constats

`evaluer(releve, coffre, protection, puce)` est une fonction pure. Elle rend toujours neuf constats,
dans cet ordre : `disque`, `hibernation`, `echange`, `demarrage`, `puce`, `coffre`, `vidage`,
`pare-feu`, `droits`. Chaque constat a un identifiant stable, un état (`ok`, `alerte`, `info`,
`inconnu`), un titre, un détail (ce qui a été vu) et un conseil (pourquoi ça compte, où le changer).
« Disque chiffré » ci-dessous veut dire `BootStatus` = 1, « en clair » `BootStatus` = 0, « inconnu »
tout le reste.

### 1. `disque` : chiffrement du volume système

| Disque | Dossier de données | État | Titre |
|---|---|---|---|
| en clair | n'importe où | Alerte | « Disque système non chiffré » (si le dossier est ailleurs, le détail ajoute qu'il est sur un autre lecteur, que la vérification ne sait pas lire) |
| chiffré | sur le lecteur système | OK | « Disque système chiffré » ; le conseil demande de vérifier une fois que la protection n'est pas « suspendue » et de garder la clé de récupération hors du PC ; il dit que le type de protecteur n'est pas lu, et recommande un code PIN au démarrage en plus de la puce |
| chiffré | sur un autre lecteur | Inconnu | « Dossier de données sur un autre lecteur » |
| chiffré | non comparé | Inconnu | « Emplacement des données inconnu » |
| inconnu | n'importe où | Inconnu | « Chiffrement du disque inconnu » |

### 2. `hibernation` : veille prolongée

La veille prolongée est active si `HibernateEnabled` = 1 ; coupée si 0. Sinon (absente ou autre
valeur), `hiberfil.sys` décide : présent = active, introuvable = coupée, autre erreur = inconnu.

| Veille prolongée | Disque | État | Titre |
|---|---|---|---|
| coupée | n'importe lequel | OK | « Veille prolongée coupée » |
| active | en clair | Alerte | « Veille prolongée sur disque non chiffré » ; conseil : chiffrer le disque ou `powercfg /h off` en administrateur |
| active | chiffré | Info | « Veille prolongée sur disque chiffré » ; conseil : quitter ghost link avant la mise en veille |
| active | inconnu | Inconnu | « Veille prolongée, disque à vérifier » |
| inconnue | n'importe lequel | Inconnu | « Veille prolongée inconnue » ; conseil : `powercfg /a` |

### 3. `echange` : fichier d'échange

| `NtfsEncryptPagingFile` | Disque | État | Titre |
|---|---|---|---|
| 1 | n'importe lequel | OK | « Fichier d'échange chiffré » |
| 0, absent ou autre | chiffré | Info | « Fichier d'échange sur disque chiffré » ; le conseil dit de vérifier l'autre lecteur si le fichier d'échange y est |
| 0 | en clair | Alerte | « Fichier d'échange en clair » ; conseil : chiffrer le disque ou `fsutil behavior set encryptpagingfile 1` en administrateur, puis redémarrer |
| autres cas | | Inconnu | « Fichier d'échange inconnu » ; conseil : `fsutil behavior query encryptpagingfile` |

`ClearPageFileAtShutdown` = 1 ajoute « Il est vidé à l'arrêt de Windows. » au détail de l'alerte,
sans changer l'état : le conseil rappelle que ce vidage ne vaut qu'après un arrêt normal.

### 4. `demarrage` : démarrage sécurisé

`UEFISecureBootEnabled` = 1 : OK (« Démarrage sécurisé actif ») ; 0 : Alerte (« Démarrage
sécurisé coupé », bootkit qui verrait la phrase de passe ; il s'active dans l'UEFI) ; absent ou autre
valeur : Inconnu (« Démarrage sécurisé inconnu », PC sans UEFI ou valeur absente ; vérifier dans
`msinfo32`).

### 5. `puce` : puce TPM 2.0

Utilisable : OK (« Puce de sécurité utilisable »). Pas utilisable : Alerte (« Pas de puce de
sécurité utilisable » ; le coffre n'a que deux facteurs, phrase de passe et session Windows ; activer
TPM, Intel PTT ou AMD fTPM dans l'UEFI, `tpm.msc`). Pas de réponse (occupée, réponse illisible) :
Inconnu (« Puce de sécurité inconnue »).

### 6. `coffre`

`coffre` est l'état rendu par `Securite::etat` (`absent`, `verrouille`, `ouvert`,
`illisible:<raison>`, `plus-recent`) ; `protection` celui de `Securite::protection` (`tpm`,
`sans-tpm:<raison>`, ou rien quand le coffre n'est pas ouvert). `verifier_machine` lit la protection
une seule fois et la passe telle quelle.

| Coffre | Protection | Puce | État | Titre et détail |
|---|---|---|---|---|
| ouvert | `tpm` | | OK | « Coffre créé » ; « il est ouvert et scellé par la puce TPM de ce PC » |
| ouvert | `sans-tpm:<raison>` | utilisable | **Alerte** | « Coffre ouvert sans la puce » ; « Ton coffre est ouvert, mais il n'est pas scellé par une puce TPM. Raison : <raison> » (raison vide : « non donnée ») |
| ouvert | `sans-tpm:<raison>` | pas utilisable, ou inconnue | OK | « Coffre créé » ; « il n'est pas scellé par une puce TPM » (le constat « puce » porte déjà l'alerte ou l'inconnu) |
| ouvert | rien, ou forme inattendue | | OK | « Coffre créé » ; « Ton coffre existe et il est ouvert. », sans un mot sur la puce |
| verrouillé | n'importe laquelle | | OK | « Coffre créé » ; « Ton coffre existe ; il est verrouillé. », sans un mot sur la puce |
| absent | | | Alerte | « Pas de coffre » ; la clé permanente n'est protégée que par DPAPI ; pas d'identité post-quantique, d'appairage ni de copie de secours |
| `illisible:…` | | | Alerte | « Coffre illisible » ; renvoie à la bannière du coffre et à la copie de secours papier |
| `plus-recent` | | | Alerte | « Coffre d'une version plus récente » ; il est intact, une mise à jour de ghost link suffit |
| autre | | | Inconnu | « Coffre inconnu » |

**Coffre ouvert sans la puce.** Ce PC a une puce utilisable, mais le coffre ouvert n'est pas
scellé par elle (création sans puce, ou ajout de la puce raté : voir `donnees-au-repos-v1.md`,
`tpmAjoute`). Le conseil dit que le coffre n'a alors que deux facteurs, que ghost link réessaie de le
sceller à chaque ouverture (verrouiller puis rouvrir) et que la raison affichée dit pourquoi si
l'échec se répète. La raison est montrée telle quelle, sans le préfixe interne `sans-tpm:`.

Tous les cas « Coffre créé » ont le même conseil (`COFFRE_CREE`), qui rappelle la copie de secours
papier.

### 7. `vidage` : image mémoire après un écran bleu

| `CrashDumpEnabled` | Disque | Où va l'image | État | Titre |
|---|---|---|---|---|
| 1 | en clair | n'importe où | Alerte | « Image mémoire complète, disque système non chiffré » |
| 1 | chiffré ou inconnu | autre lecteur | Inconnu | « Image mémoire complète sur un autre lecteur » ; conseil : vérifier que ce lecteur est chiffré |
| 1 | chiffré | lecteur système | Info | « Image mémoire complète, disque système chiffré » ; « Le disque est chiffré, ce fichier aussi » |
| 1 | chiffré | inconnu | Info | même titre ; le conseil parle au conditionnel : « et ce fichier aussi s'il y est » |
| 1 | inconnu | lecteur système ou inconnu | Inconnu | « Image mémoire complète, disque à vérifier » |
| 0, 2, 3, 7 | n'importe lequel | | OK | « Pas d'image mémoire complète » ; le détail nomme l'image écrite |
| autre | n'importe lequel | | Inconnu | « Image mémoire inconnue » ; le détail donne la valeur |
| absent | n'importe lequel | | Inconnu | « Image mémoire inconnue » |

« Où va l'image » : `DumpFile`, et `DedicatedDumpFile` s'il y en a un. Un seul des deux sur un autre
lecteur suffit pour « autre lecteur » ; un seul illisible, pour « inconnu ».

### 8. `pare-feu`

Pour chaque profil (domaine, privé, public), la stratégie de groupe l'emporte sur le réglage local,
dans les deux sens. Une stratégie d'une valeur inattendue compte comme une lecture manquante.

- Au moins un profil coupé : Alerte (« Pare-feu coupé » ; le détail nomme le ou les profils), même si
  d'autres profils sont illisibles.
- Les trois profils activés : OK (« Pare-feu activé » ; « Seul le réglage est lu »).
- Sinon : Inconnu (« Pare-feu inconnu »).

### 9. `droits`

Jeton élevé : Alerte (« ghost link tourne en administrateur »). Le conseil : relancer sans « Exécuter en
tant qu'administrateur » ; si l'alerte revient, c'est la session Windows qui donne ces droits à tous les
programmes (compte « Administrateur » intégré, ou contrôle de compte d'utilisateur coupé), et il faut un
compte ordinaire. La couche ne lit pas lequel des deux cas s'applique. Ordinaire : OK (« Droits
ordinaires »). Illisible : Inconnu (« Droits inconnus »).

## Réglage, proposition et avis

### Le réglage `verification_machine` (`reglages.rs` → `securite.json`)

Fichier `%APPDATA%\ghost-link\securite.json`, le même que les réglages des couches 6 et 9.

| Valeur | Sens | Effet au démarrage |
|---|---|---|
| absente ou `null` | pas encore de réponse (premier lancement, ou fichier écrit avant la couche 0) | la proposition `#machineOffre` s'affiche |
| `true` | « vérifier à chaque démarrage » | vérification, et un avis s'il y a au moins une alerte |
| `false` | « Non merci » | rien d'office ; le bouton « Vérifier maintenant » reste |

Un fichier absent, abîmé ou illisible donne « pas de réponse », comme les autres réglages donnent leur
défaut ; les deux derniers cas sont dits (`trafic-v1.md`, section 4). Un `false` relu reste `false` : la
proposition ne revient pas. Le réglage passe par
`regler_verification_machine`, qui l'enregistre (`regler_et_enregistrer`).

### Premier lancement

Tant que le réglage n'a pas de réponse, la bannière `#machineOffre` propose : « ghost link peut
vérifier, à chaque démarrage et en lecture seule, que ce PC protège tes clés (…). Il ne change rien
au PC. », avec deux boutons :

- **Activer la vérification** : enregistre `true`, coche la case de Réglages, puis vérifie, avec
  l'avis du démarrage ;
- **Non merci** : enregistre `false`, ne vérifie rien.

Dans les deux cas la bannière disparaît. Si la réponse ne s'enregistre pas, la case redevient ce
qu'elle était et le Journal dit que la proposition reviendra au prochain démarrage. Cocher ou décocher la
case de Réglages vaut aussi réponse : la bannière disparaît. La case seule enregistre le choix et ne
lance pas de vérification ; elle vaut pour le démarrage suivant.

### Vérification au démarrage et avis unique

Réglage à `true` : l'UI appelle `verifier_machine` dès son initialisation. Le résultat remplit le
bloc « Ce PC » et une ligne du Journal. S'il y a au moins une alerte, UN seul avis dans la bannière
des notices (`texteAvis`) : « Vérification de ce PC : N alerte(s). Détail et corrections dans
Réglages → Sécurité → Ce PC. » Pas d'alerte (seulement OK, Info, Inconnu) : aucun avis. Une
vérification qui échoue au démarrage donne un avis « Vérification de ce PC impossible : … ».

### Le bloc « Ce PC (couche 0) » de Réglages → Sécurité

- Un texte qui dit ce qui est regardé et ce qui ne l'est pas.
- La case « Vérifier ce PC à chaque démarrage » (`#setVerifMachine`).
- Le bouton « Vérifier maintenant » (`#btnVerifierMachine`), grisé pendant la vérification ; il ne
  donne jamais d'avis, seulement la liste.
- La liste (`#machineListe`) : une ligne par constat, marque en tête (« Alerte », « Inconnu »,
  « Info », « OK »), titre, détail, conseil. Les alertes d'abord, puis l'inconnu, l'info et l'OK ; à
  égalité, l'ordre de Rust. Les textes viennent de Rust et sont posés par `textContent`.
- Quand l'état du coffre change (créé, ouvert, mis de côté), une liste déjà affichée est refaite
  d'elle-même, sans avis : sinon elle garderait « Pas de coffre » à côté d'un coffre ouvert. Un
  changement pendant une vérification la fait refaire une fois, à la fin. Sans liste affichée, rien
  n'est vérifié d'office.
- La synthèse (`#machineSynthese`, `phraseSynthese`) compte les points LUS (total moins les
  inconnus) : « Aucune alerte sur 8 points lus ; 1 point n'a pas pu être lu. ». Rien de lu :
  « Aucun point n'a pu être lu : vérifie ce PC à la main. » Elle ne dit jamais « aucune alerte » sur
  des points illisibles.

## Limites

- **`BootStatus` n'a pas été confirmé sur un PC réellement chiffré.** La valeur 1 n'a été vue ni
  avec BitLocker actif, ni avec BitLocker suspendu (où la clé du disque est lisible), ni avec le
  « chiffrement de l'appareil » de Windows Famille. Un BitLocker suspendu peut donc être annoncé
  « chiffré » : le conseil du constat OK demande de le vérifier une fois à la main.
- **Un fichier de veille réduit compte comme une veille prolongée active.** Avec le seul démarrage
  rapide, `HibernateEnabled` vaut 1 et `hiberfil.sys` existe : le constat dit « veille prolongée
  active ». Le type du fichier n'est pas lu. En principe, ce fichier réduit ne garde que la mémoire
  du noyau (la session est fermée avant), pas celle de ghost link : l'alerte serait alors plus forte
  que le risque. Ce point n'a pas été mesuré.
- **L'emplacement réel du fichier d'échange n'est pas lu.** Windows peut le mettre sur un autre
  lecteur ; le constat « echange » ne s'appuie sur BitLocker que pour le volume système, et le dit au
  conditionnel.
- **Le lecteur système est déduit de la variable `SystemRoot`.** Cette variable vient de
  l'environnement du processus : un programme qui lance ghost link avec un autre `SystemRoot` fausse
  les comparaisons de volumes et l'endroit où `hiberfil.sys` est cherché.
- **Seul le dossier `%LOCALAPPDATA%\ghost-link` est comparé au lecteur système.** C'est là que vivent
  le coffre et `identity.key` ; `%APPDATA%\ghost-link` (`securite.json`, `access.json`) n'est pas
  comparé. Le dossier compte en bloc : un fichier ou un sous-dossier que lui-même mènerait ailleurs
  par un lien n'est pas vu.
- **Un volume peut ne pas se lire** (accès refusé, jonction vers un disque absent, pilote de disque
  virtuel sans identifiant de volume). Avec la même lettre que Windows, le constat dit alors
  « inconnu », jamais « OK ».
- **Le chiffrement des autres lecteurs n'est pas lu.** Des données ou une image mémoire sur un autre
  lecteur donnent « Inconnu » : c'est à vérifier dans Windows.
- **Le type de protecteur du disque n'est pas lu.** « Chiffré » ne dit pas ce qui déverrouille le
  disque. Avec la puce seule, il s'ouvre sans rien demander à chaque démarrage, y compris pour qui a volé
  le PC. Un code PIN au démarrage, en plus de la puce, est conseillé (Windows Pro et au-delà).
- **Les copies en clair hors du PC ne sont pas vues.** Une sauvegarde sur un disque externe, un NAS ou un
  service en ligne part d'un disque déverrouillé : elle est en clair, sauf si elle est chiffrée à part.
- **Pare-feu : seul le réglage est lu, pas le service.** Un service du pare-feu arrêté avec des
  réglages à 1 donne « Pare-feu activé ». Un autre pare-feu qui remplace celui de Windows n'est pas
  vu.
- **Image mémoire : `FilterPages` n'est pas lu.** « Complète » et « active » donnent le même constat.
- **Un programme déjà présent dans la session peut fausser ces lectures** (registre virtualisé ou
  intercepté, environnement modifié, mémoire du processus). La couche 0 parle à un PC sain ; elle ne
  détecte pas un PC compromis.
- **La vérification ne remplace pas un PC sain.** Elle ne voit ni le verrouillage de la session, ni
  un logiciel malveillant, ni les mises à jour de Windows, ni une clé de récupération BitLocker mal
  rangée. Une ligne « OK » n'est pas une garantie.
- **La puce dit « utilisable », pas « saine ».** Elle répond à une lecture publique de sa clé racine ;
  rien n'est vérifié de son micrologiciel.

## Ce qui est vérifié

**Tests Rust** : les tests `p10_` de :

- `machine.rs`, sans système (`evaluer`) :
  - neuf constats, toujours dans le même ordre, pour tous les états du coffre, de la puce et de la
    protection (`p10_ids_stables_et_dans_l_ordre`) ;
  - un relevé vide ne donne aucun OK (`p10_un_releve_vide_ne_donne_aucun_ok`), et une valeur
    inattendue non plus (`p10_une_valeur_inattendue_ne_donne_jamais_ok`) ;
  - chaque constat et ses croisements avec le disque : `p10_disque`,
    `p10_hibernation_croisee_avec_le_disque`, `p10_echange_croise_avec_le_disque`,
    `p10_vidage_croise_avec_le_disque`, `p10_vidage_dit_ou_va_l_image`,
    `p10_le_volume_decide_pas_la_lettre` (volumes donnés par le test : profil déplacé par jonction,
    `subst`, volume illisible), `p10_demarrage_securise`, `p10_puce`,
    `p10_pare_feu_et_strategie` (la stratégie l'emporte dans les deux sens), `p10_droits` ;
  - le coffre : `p10_coffre`, `p10_coffre_ouvert_sans_la_puce_utilisable_est_une_alerte` (raison
    telle quelle, sans préfixe interne, raison vide), `p10_coffre_verrouille_ne_dit_rien_de_la_puce` ;
  - aucune phrase ne dit plus que la lecture (`p10_aucune_phrase_ne_dit_plus_que_la_lecture`), une
    lecture manquante se dit comme telle (`p10_une_lecture_manquante_est_dite_comme_telle`) et le
    détail dit le sens de la lecture, jamais l'autre (`p10_le_detail_dit_le_sens_de_la_lecture`) ;
  - ce que chaque phrase doit nommer : `p10_disque_en_clair_est_une_alerte_ou_que_soient_les_donnees`,
    `p10_disque_chiffre_fait_verifier_la_protection_suspendue`, `p10_vidage_nomme_l_image_ecrite`,
    `p10_pare_feu_nomme_chaque_profil_coupe` (les sept combinaisons),
    `p10_coffre_sans_puce_la_raison_est_rognee` ;
  - textes jamais vides et sans emoji (`p10_textes_remplis_et_sans_emoji`), états sérialisés en
    minuscules pour l'UI (`p10_serialisation_etat_en_minuscules`) ;
- `machine.rs`, sur la vraie machine : `p10_relever_sur_ce_pc` (lecture seule, pas de panique, neuf
  constats ; n'exige que ce que tout Windows garantit : le jeton et la comparaison des lecteurs ; le
  reste est affiché avec `--nocapture`), et `p10_relever_n_exige_que_ce_que_windows_garantit` (ce
  test ne devient pas rouge sur un PC sans `BootStatus` ni `hiberfil.sys`) ; le lecteur d'un chemin,
  son volume, la présence d'un fichier et les droits recoupés par une autre lecture
  (`p10_lecteur_d_un_chemin`, `p10_volume_d_un_chemin`, `p10_fichier_present_ne_devine_pas`,
  `p10_relever_voit_hiberfil_comme_la_liste_du_lecteur`,
  `p10_relever_compare_le_lecteur_des_donnees_a_celui_de_windows`,
  `p10_relever_dit_les_droits_comme_le_niveau_d_integrite`) ;
- `machine.rs`, sur un registre FACTICE (une ruche privée au processus de test, mise à la place de HKLM
  pour lui seul ; rien n'est écrit dans le registre du PC) : chaque réglage lu à sa place et avec son
  type, stratégie de groupe comprise (`p10_relever_lit_chaque_reglage_a_sa_place`), ancien et nouveau
  nom du profil privé (`p10_relever_strategie_du_profil_prive_ancien_et_nouveau_nom`), lecteur de
  Windows pris dans `SystemRoot` (`p10_relever_prend_le_lecteur_de_windows_dans_systemroot`),
  emplacement de l'image mémoire (`p10_relever_lit_ou_va_l_image_memoire`) ;
- `reglages.rs` : `p10_verification_machine_absente_ou_nulle_vaut_sans_reponse`,
  `p10_verification_machine_un_refus_explicite_est_garde`,
  `p10_un_fichier_d_avant_la_couche_0_garde_ses_autres_reglages`.

**Tests UI** : `tests-ui/machine-logique.test.mjs` (tri, état inconnu jamais rangé comme
OK, une marque et une couleur par état, synthèse sur les points lus, proposition tant qu'il n'y a
pas de réponse, avis unique seulement s'il y a une alerte).

**Mutation (20 décembre 2026)** : 213 défauts posés un par un dans `machine.rs`, le réglage de `reglages.rs`,
`machine-logique.ts` et les classes d'`index.html`, tous arrêtés par un test nommé ; 71 autres posés
dans l'interface servie à l'application, dans les réponses de Rust ou dans le scénario lui-même,
tous arrêtés par le scénario de bout en bout ci-dessous.

**Bout en bout, constat du 20 décembre 2026** : 183 vérifications en 97 s, sur six profils jetables,
vrai binaire et vrais clics. Le scénario (`l0-machine`) vit hors de ce dépôt : il ne se rejoue pas
d'ici, et ce résultat ne vaut que pour le binaire de ce jour-là. Il a recoupé les lignes affichées
avec une lecture indépendante du registre, de `hiberfil.sys` et du jeton du processus (PowerShell),
tracé les processus créés pendant les vérifications (aucun autre que ceux de la WebView), relancé
l'application avec un jeton sans droits d'administrateur, et vérifié à la fin que les réglages de
Windows n'avaient pas bougé.

Non vérifié par un test automatique : ce que Windows affiche lui-même dans ses propres écrans, et les
PC dans un autre état que la machine de test (disque chiffré, BitLocker suspendu, Windows Famille,
sans puce, pare-feu coupé par stratégie, profil ou image mémoire sur un autre disque). Ils se
vérifient à la main (checklist, section « Couche 0 »).
