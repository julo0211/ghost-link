# Données au repos v1 (couche 7)

Référence de ce que ghost link écrit sur le disque et de la façon dont c'est protégé. Code :
`src-tauri/src/crypto/coffre.rs`, `crypto/tpm.rs`, `crypto/identite.rs`, `crypto/secours.rs`,
`crypto/shamir.rs`, `crypto/memoire.rs`, `tunnel/etat.rs`, `tunnel/trousseau.rs`, le contrôle d'accès
de `net.rs`, `webview.rs`, `fermeture.rs`, `plantage.rs`, les copies nettoyées de `meta.rs` ; côté UI
`ui/src/carnet-logique.ts`, `stockage.ts`, `fermeture.ts`, `ephemere.ts`, `secours-logique.ts`. Le
tunnel des couches 2 et 8 est dans `tunnel-v1.md` ; les fichiers du masque jetable (couche 5), cités
ici, sont décrits octet par octet dans `masque-v1.md`.

## But

Un disque lu hors de la session de l'utilisateur (PC volé éteint, image disque, sauvegarde, profil
itinérant) ne livre ni l'identité, ni les clés des amis, ni la liste d'amis et de groupes. Le coffre
demande trois facteurs :

| Facteur | Ce qu'il faut pour le lever | Ce qu'il arrête seul |
|---|---|---|
| DPAPI (compte Windows) | la session Windows de l'utilisateur, ou son mot de passe | une copie du fichier lue sous un autre compte |
| Argon2id (phrase de passe) | la phrase ; 1 Gio et t = 2 par essai | une session Windows ouverte laissée sans surveillance |
| Puce TPM 2.0 (secret scellé de 256 bits) | ce PC précis, et la bonne phrase | une copie du fichier et des clés DPAPI emportée ailleurs : sans la puce, essayer des phrases hors de ce PC est impossible ; sur ce PC, la puce compte les essais |

Limite assumée : un logiciel malveillant qui tourne sous le compte de l'utilisateur peut demander
lui-même le descellement à la puce, et lit la mémoire une fois le coffre ouvert. La puce protège
contre l'exfiltration suivie d'une attaque ailleurs, pas contre un poste compromis. Elle ne protège
que les copies faites APRÈS son entrée dans le coffre : un `coffre.bin` copié quand il n'avait pas
de puce s'attaque toujours par la phrase seule (et le compte Windows).

## Fichiers

| Fichier | Contenu | Protection |
|---|---|---|
| `%LOCALAPPDATA%\ghost-link\coffre.bin` | identité post-quantique (graine et clés), trousseau (épingles, paquets, secrets d'appairage, « appairés seulement »), contrôle d'accès, carnet de l'UI | DPAPI + Argon2id + puce |
| `%LOCALAPPDATA%\ghost-link\identity.key` | clé iroh permanente (le code ami) | DPAPI, jamais remplacée en silence (leçon n° 12) ; si DPAPI refuse, rien n'est écrit : identité temporaire et avis, jamais une clé en clair |
| `%LOCALAPPDATA%\ghost-link\carnet-secours-<16 hex>.bin` | copie des épingles, du contrôle d'accès et du carnet de l'UI ; ni identité, ni secret d'appairage | chiffré sous une clé tirée de la graine : coffre ouvert, ou deux parts de la sauvegarde |
| `%LOCALAPPDATA%\ghost-link\paquets\<32 hex>.bin` | clés publiques McEliece des pairs (1 Mo chacune) | nom et contenu illisibles sans le coffre : une clé publique ou un nom tiré du code ami dirait qui l'utilisateur fréquente |
| `%LOCALAPPDATA%\ghost-link\masques\` : `verrou`, `importes`, et par ami `<nom>.e`, `.r`, `.0`, `.1` (`.tmp` pendant une écriture) | moitiés des masques jetables, leur état, liste des masques déjà importés (voir `masque-v1.md`) | moitiés chiffrées sous une clé tirée de l'identité du coffre ; état et liste de même, plus DPAPI ; noms illisibles sans le coffre ; `verrou` est vide |
| `ghost-link-masque-<8 hex>.glmasque`, sur une clé USB seulement | une moitié de masque, le temps de la remettre en main propre | chiffré sous un code de 130 bits affiché une fois (Argon2id) ; écrasé puis supprimé après l'import, au mieux : une clé USB garde souvent l'ancien contenu |
| `%APPDATA%\ghost-link\access.json` | contrôle d'accès, seulement tant qu'aucun coffre n'existe | aucune ; supprimé dès que le contrôle d'accès entre dans le coffre |
| `%LOCALAPPDATA%\computer.ghostlink.app\EBWebView\` (profil de la WebView) | stockage local : apparence, périphériques audio, réglages techniques, `ghostlink_ephemere` | aucune ; effacé en entier au premier lancement qui suit l'entrée du carnet dans le coffre (voir « Profil de la WebView ») |
| `%LOCALAPPDATA%\ghost-link\webview-*.json` | préférences non sensibles, le temps de cette purge | aucune ; supprimé dès que l'UI les a reprises |
| `%LOCALAPPDATA%\ghost-link\coffre-restaure` | rien (témoin vide) : le coffre vient d'être restauré et n'a pas encore été ouvert | aucune ; supprimé à la première ouverture |
| `%TEMP%\ghostlink-clean\` | copie nettoyée (sans métadonnées) d'un fichier en cours d'envoi | aucune ; supprimée à la fin de l'envoi, par Windows si l'app est tuée |
| `%APPDATA%\ghost-link\securite.json` | réglages de sécurité : anti-capture, trafic de couverture, sondes de présence, sans relais, vérification du PC au démarrage | aucune (pas un secret) |
| `%APPDATA%\ghost-link\download_dir.txt` | dossier de réception choisi | aucune ; le chemin peut contenir le nom de la session Windows |
| à côté de l'original : `<nom>.illisible-<horodatage>`, `identity.key.avant-restauration-<horodatage>` | copie d'un fichier mis de côté (coffre, identité, carnet de secours, liste des masques importés, `securite.json` abîmé) | celle de l'original ; ghost link ne la supprime jamais |

Les fichiers reçus sont en clair dans le dossier de réception (Téléchargements par défaut). Un fichier
n'y prend son nom qu'une fois complet et vérifié ; avant, il s'appelle `<nom>.incomplet`, et Windows
refuse qu'on le supprime ou le renomme tant qu'il arrive. Il peut en
rester un, que ghost link ne reprend ni ne supprime : si l'app s'arrête pendant la réception, ou si elle
n'a pas pu l'effacer après une réception arrêtée (disque débranché, fichier tenu par un autre
programme), il lui manque des octets ; si un autre programme l'a empêché de prendre son nom, il est
entier, et une notice le dit. Aucun historique de messages n'est écrit sur le disque.

## Coffre v2 (`crypto/coffre.rs`)

```
DPAPI( GLCOFFRE | version u8 = 2 | m u32 | t u32 | p u32 | sel 32
       | facteur u8 (0 : sans puce, 1 : puce) | [lp32 public | lp32 privé], chacun ≤ 1024 o
       | nonce 24 | XChaCha20-Poly1305(u32 LE longueur | contenu | zéros), en-tête en données associées )
argon = Argon2id(phrase, sel)
accès = KDF("coffre/v2/puce-acces", sel, [argon])
clé   = KDF("coffre/v2/cle", sel, [argon, T ou vide])
```

- `T` : 32 octets tirés au hasard, scellés par la puce (TBS) sous la clé racine de stockage,
  attributs `fixedTPM | fixedParent | userWithAuth`. La puce ne le rend que contre `accès`, tiré de
  la phrase. Le scellement est relu aussitôt : une puce qui ne rendrait pas le même secret n'est
  pas utilisée.
- **Essais comptés.** Pas de `noDA` : chaque mauvaise phrase compte dans l'anti-martelage de la
  puce. Ce compteur est commun à tout le PC (code PIN Windows Hello, BitLocker) ; ghost link le lit
  avant chaque essai et s'arrête à la moitié du plafond, en disant combien de temps attendre. Des
  phrases mal tapées ici ne verrouillent donc jamais le reste (valeurs courantes : plafond 32, un
  échec oublié toutes les 2 h).
- Ouverture : Argon2id, puis la puce. Une puce occupée est redemandée (8 essais, 250 ms entre deux).
  Une erreur (puce absente, réinitialisée, service arrêté, pause) laisse le coffre « verrouillé » et
  le fichier intact ; le message dit laquelle. Il renvoie à la sauvegarde de secours si la puce est
  absente ou ne reconnaît plus son secret et, quand un redémarrage n'y change rien, pour tout autre
  refus de la puce ou de Windows (DPAPI) ; pas pour ce qui passe (puce occupée, pause, service
  arrêté).
- Création sans puce (absente, désactivée) : facteur 0. Un avis le dit aussitôt (deux facteurs au
  lieu de trois, la raison, quoi activer), et la raison reste affichée dans Réglages → Sécurité.
  Après une restauration, l'app redémarre aussitôt : le même avis vient à la première ouverture qui
  suit, et à elle seule.
  Si une puce répond à une ouverture suivante, elle est ajoutée (`tpmAjoute`), et l'UI prévient que
  le coffre ne s'ouvre plus que sur ce PC. Un échec de cet ajout n'empêche jamais l'ouverture.
- Contenu bourré à une puissance de deux (4 Kio au moins) : la taille du fichier ne suit ni le
  nombre d'amis ni l'ampleur d'un changement. Au plus 1 024 pairs retenus ; au-delà, l'utilisateur
  est prévenu que le pair ne sera pas reconnu la fois suivante.
- « Illisible » (mise de côté proposée) est réservé à un fichier abîmé. Un refus passager de
  Windows (DPAPI) laisse le coffre verrouillé : on réessaie. Un coffre écrit par une version plus
  récente de ghost link (la version du coffre ou celle de son contenu le dit) est à part : il reste
  en place, intact, et seule une mise à jour est proposée, ni mise de côté ni restauration. La version
  du coffre se lit dès le démarrage ; celle du contenu, chiffrée, seulement une fois la bonne phrase saisie.
- « Absent » veut dire que rien ne porte ce nom, et que le premier dossier existant au-dessus se laisse
  lire. Si Windows refuse les attributs du fichier, ou si son dossier est sur un disque débranché ou un
  partage qui ne répond pas, le coffre compte comme verrouillé : accès fermé à tous, rien n'est créé à
  sa place. Le chemin vient de Windows sans qu'il vérifie que le dossier répond (`profil.rs`) : injoignable,
  il n'est pas remplacé par un dossier temporaire, où ghost link se croirait à son premier lancement.
- Écriture atomique (temporaire exclusif puis `rename`), nonce neuf à chaque écriture ; la création,
  elle, ne remplace jamais un fichier. Pas de version 1 à relire : elle n'a existé que pendant le
  développement.

## Identité régénérable (`crypto/identite.rs`)

Toutes les clés de l'identité post-quantique dérivent d'une graine de 32 octets : racine
SLH-DSA-SHA2-256s, Ed25519, ML-DSA-87 et McEliece 6688128, sous les étiquettes `identite/v2/*`. Le
coffre garde la graine à côté des clés ; la sauvegarde de secours revérifie qu'elle redonne la
racine, donc l'empreinte (les autres clés ne sont pas recomparées).

## Sauvegarde de secours (`crypto/secours.rs`, `crypto/shamir.rs`)

- Matériel sauvegardé, 64 octets : graine de l'identité ‖ clé iroh permanente. Restaurer redonne le
  même code ami et la même empreinte : les amis ne voient aucun changement de clé.
- Découpage de Shamir 2 parmi 3 sur GF(2^8) (polynôme de l'AES). C'est la seule primitive de `crypto/`
  écrite dans l'application, sans crate. Ses contrôles : chaque produit et chaque inverse du corps
  essayés un par un, l'exemple de FIPS 197, et des vecteurs croisés avec une implémentation de
  référence indépendante. Les coefficients et le lot sont DÉRIVÉS du secret
  (`secours/v1/coefficients`, `secours/v1/lot`) : refaire la sauvegarde redonne les trois mêmes
  parts, une ancienne et une neuve se complètent, et deux parts de deux identités différentes sont
  refusées à coup sûr. Prix : une part seule ne cache le secret que derrière le KDF (512 bits
  inconnus), au lieu de ne rien en dire du tout ; la clé publique de l'identité fixait déjà sa
  graine de la même façon.
- Une part : 116 symboles, 29 groupes de 4, alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` :
  version (1 o) ‖ seuil et indice (1 o) ‖ lot (2 o) ‖ 64 o ‖ 36 bits de contrôle ‖ bourrage nul.
  Saisie tolérante : minuscules, O lu 0, I et L lus 1, espaces et tirets ignorés. Une faute de
  frappe, deux parts de deux identités différentes ou deux fois la même part sont nommées.
- Création : coffre ouvert, phrase redemandée (Argon2id complet et puce, hors du verrou),
  identité non temporaire, graine concordante, paquet lié à la clé iroh actuelle. La fenêtre est
  exclue des captures pendant l'affichage (puis le réglage enregistré revient). Windows peut le
  refuser : son état est relu (`captures.rs`), et l'utilisateur, prévenu avant tout affichage,
  choisit. Les parts ne se sélectionnent pas (le presse-papiers de Windows garde un historique), et un groupe tiré au
  hasard par part est vérifié sur le papier.
- Restauration, depuis l'écran du coffre non ouvert : le coffre actuel est mis de côté
  (`coffre.bin.illisible-<horodatage>`), `identity.key` est copié vers
  `identity.key.avant-restauration-<horodatage>` puis remplacé, un coffre neuf est créé depuis la
  graine sous une phrase neuve, puis l'app redémarre. Jamais par-dessus un coffre ouvert.
- Pas dans les parts : la liste d'amis, les groupes et les épingles, qui changent sans cesse et ne
  tiendraient pas sur le papier (voir « Carnet de secours »), ni les secrets d'appairage (ils avancent
  à chaque session : un instantané serait faux).

## Carnet de secours (`crypto/secours.rs`, `tunnel/trousseau.rs`, `tunnel/etat.rs`)

Le graphe social vit dans le coffre : sans copie, un coffre mis de côté (phrase oubliée, puce
réinitialisée par une mise à jour du BIOS) l'emporterait, même sauvegarde papier en main.

```
GLCARNET | version u8 = 1 | nonce 24 | XChaCha20-Poly1305(longueur u32 | corps | zéros), en-tête en données associées
clé  = KDF("secours/carnet/cle", graine)      nom du fichier = KDF("secours/carnet/nom", graine), 8 octets
```

- Corps : « appairés seulement », paquet signé et racine épinglée de chaque pair, contrôle d'accès,
  carnet de l'UI. Le décodeur REFUSE une copie qui contiendrait un secret d'appairage. Clair bourré
  à une puissance de deux (4 Kio au moins) : la taille ne donne qu'un ordre de grandeur.
- Pas de DPAPI ni de puce autour, exprès : il doit survivre à ce qui rend le coffre illisible, et se
  copier sur un PC neuf. Il ne s'ouvre qu'avec la graine : coffre ouvert, ou deux parts.
- Écrit avec le coffre, AVANT lui, à chaque changement ; réécrit à l'ouverture s'il manque. S'il ne
  peut pas s'écrire, rien ne change et l'erreur le nomme.
- Le nom vient de la graine par une fonction à sens unique : le carnet d'une ancienne identité n'est
  jamais écrasé par celui d'une nouvelle.
- Restauration : présent et lisible, il est repris avec l'identité. Présent mais illisible, l'erreur
  `CARNET_ILLISIBLE:` arrive avant toute étape et l'utilisateur tranche ; continuer sans lui le met
  de côté. La liste d'amis reprise remplace celle de ce PC ; « amis uniquement » reste actif s'il
  l'était dans la sauvegarde OU sur ce PC.

## Cache des clés des pairs (`CachePairs`, `tunnel/trousseau.rs`)

Nom de fichier : 16 octets d'un MAC de l'identifiant iroh ; contenu : XChaCha20-Poly1305, lié à cet
identifiant. Les deux clés dérivent de la racine secrète de l'identité : le cache reste bon après un
changement d'identifiant iroh ou une restauration. Un fichier absent, abîmé ou échangé n'est pas une
erreur : le pair renvoie son paquet au contact suivant, vérifié contre l'épingle.

## Graphe social (contrôle d'accès et carnet)

Le contrôle d'accès (« amis uniquement » et la liste d'amis) et le carnet de l'UI (les 13 clés
`ghostlink_name`, `friends`, `groups`, `onlyfriends`, `aliases`, `pinv`, `declined`, `kicked`,
`myvotes`, `pending_freq_out`, `pending_faccept`, `gains`, `sgains`) suivent l'état du coffre :

| Coffre | Contrôle d'accès (Rust) | Carnet (UI) |
|---|---|---|
| absent | `access.json`, comme avant | stockage local, comme avant |
| verrouillé, illisible ou d'une version plus récente | fermé à tous (amis uniquement, aucun ami) ; le modifier est refusé | caché ; les écritures de la session restent en mémoire et ne sont jamais enregistrées |
| ouvert | dans le coffre ; `access.json` supprimé | lu dans le coffre ; l'ancien stockage local y entre (le coffre gagne) puis est effacé ; écritures regroupées (800 ms) |

- L'UI ne lit plus `localStorage` directement : tout passe par `stock` (`ui/src/stockage.ts`), et
  `tests-ui/stockage-garde.test.mjs` refuse tout accès direct hors d'une liste blanche (le son dans
  `dom.ts`, l'habillage en tête d'`index.html`).
- Au démarrage coffre verrouillé, l'UI part sur un carnet vide ; l'ouverture du coffre recharge la
  page pour lire le vrai carnet.
- Avant de mettre un coffre de côté (bouton, ou restauration), `access.json` est réécrit avec « amis
  uniquement » : l'accès reste fermé jusqu'au réglage suivant, au lieu de s'ouvrir à tous au prochain
  lancement. S'il en restait un d'avant le coffre, sa liste d'amis est reprise, jamais son « ouvert
  à tous ».
- Seul un `access.json` ABSENT vaut « ouvert, aucun ami ». Illisible (droits, verrou, contenu
  abîmé), ou sur un disque ou un partage qui ne répond pas : fermé à tous. S'il n'a pas pu être LU
  quand il devait entrer dans le coffre, il reste intact, c'est dit, et aucun réglage ne prend sa
  place avant qu'il soit repris.
- `access.json` est écrasé par des zéros avant d'être supprimé.

## Profil de la WebView (`webview.rs`)

Supprimer une clé du stockage local ne l'efface pas : LevelDB garde l'ancienne valeur dans ses
fichiers jusqu'à une compaction. Mesuré : après l'entrée du carnet dans le coffre, l'ami et le nom
d'affichage étaient encore lisibles dans le profil. La saisie automatique gardait aussi le nom tapé.

- Quand le carnet entre dans le coffre, l'UI demande une purge (`webview-a-purger.json`, avec ses
  préférences non sensibles), PUIS retire les clés du stockage local.
- Au lancement suivant, avant que la WebView existe : `EBWebView` est renommé, écrasé et supprimé,
  puis l'UI reprend ses préférences. Le renommage échoue tant qu'une autre fenêtre tient le profil :
  jamais d'effacement partiel d'un profil en service. Un échec donne un avis, et un nouvel essai à
  chaque lancement.
- Dossier du profil injoignable (disque débranché, partage qui ne répond pas, droits) : WebView2 n'ouvrirait
  aucune fenêtre, et aucun avis n'aurait de lecteur. Un message de Windows le dit, puis ghost link s'arrête.
  Pas de profil de secours dans un dossier temporaire : des données en clair y resteraient.
- L'environnement ne décide pas de la WebView : avant de la créer, une build de production retire du
  sien les variables `WEBVIEW2_*` (dossier du profil, arguments, exécutable et canal du navigateur).
  La purge et le blocage des vidages ne visent donc que `%LOCALAPPDATA%\computer.ghostlink.app`,
  jamais le profil d'une autre application. Une build de développement les garde (tests de bout en
  bout) : ce point ne se vérifie que sur une build de production.
- Sauf stratégie Windows posée par un administrateur (`Software\Policies\Microsoft\Edge\WebView2`, HKLM
  ou HKCU, valeur `*` ou nom de l'exécutable) : WebView2 la lit lui-même, et elle passe devant
  l'application. Un profil déplacé n'est ni purgé ni protégé des vidages ; des arguments ajoutés ou un
  autre navigateur peuvent exposer ce qui est affiché. ghost link ne peut pas l'écarter : une build de
  production lit ces valeurs, sans jamais y écrire, et un avis de démarrage dit ce qui change
  (`webview::avis_de_strategie`). Cette priorité vient de la documentation de Microsoft ; aucun test ne
  la rejoue, il faudrait écrire dans le registre.
- La saisie automatique est coupée (`generalAutofillEnabled: false`).
- **Vidages de Chromium.** Quand un processus de la WebView plante, Crashpad écrit environ 6 Mo de sa
  mémoire dans `EBWebView\Crashpad\reports`, avec parfois le texte affiché ; les options de ligne de
  commande prévues pour le couper n'y changent rien. ghost link met un fichier vide à la place du
  dossier `Crashpad` : plus aucun vidage, ni pour un plantage ordinaire ni pour un arrêt immédiat
  (« fast fail »). Mesuré sur WebView2 159 ; à remesurer si Microsoft change cet emplacement.

## Copies nettoyées (`meta.rs`)

Avant un envoi, un fichier à métadonnées est recopié, nettoyé, dans `%TEMP%\ghostlink-clean`. La
copie n'existe que le temps de l'envoi : elle est supprimée à la fin (succès, refus, annulation), et
par Windows lui-même si l'app est tuée (`FILE_FLAG_DELETE_ON_CLOSE`). Une copie orpheline (coupure de
courant) est supprimée à l'envoi suivant, passé 10 minutes.

Un format connu que rien ne sait nettoyer part tel quel, avec un avis : photo HEIC, AVIF, TIFF, RAW,
JPEG XL ou PSD, vidéo AVI, MKV/WebM, WMV, FLV ou MPEG, son FLAC, OGG, WMA, AIFF ou WAV RF64, texte RTF,
documents Office d'avant 2007 (.doc, .xls, .ppt). Il est reconnu à ses premiers octets : un autre nom n'y
change rien, sauf pour une vidéo MPEG coupée en plein flux. Les dessins SVG et les ODF à plat (.fodt,
.fods…) sont du texte : eux ne sont reconnus qu'à leur extension.

Une copie de document Office ou OpenDocument peut garder des métadonnées que rien ne sait retirer :
éléments incorporés sans nettoyeur (vidéo, objet OLE, photo TIFF, SVG, EMF qui contient une photo)
ou illisibles, réglages d'imprimante, auteurs des modifications d'une présentation, modèle attaché,
versions antérieures d'un ODF, parties chiffrées d'un ODF protégé. Ils sont recopiés tels quels, et
l'avis d'envoi les compte et en nomme cinq au plus. Un document signé n'est pas réécrit (la
signature deviendrait invalide) : il part tel quel, avec un avertissement. Une archive qui a un
`[Content_Types].xml` sans partie Office (paquet MSIX, VSIX, NuGet, XPS, 3MF) n'est pas un document
Office : elle part intacte, avec l'avertissement « archive ZIP qui n'est ni un document Office ni un
OpenDocument ». Détail : en-tête de `meta.rs`.

## Fermeture et rechargement (`fermeture.rs`, `ui/src/fermeture.ts`)

- L'UI regroupe ses écritures au coffre (800 ms). La croix lui laisse le temps de finir : la fenêtre
  attend sa réponse, 3 s au plus (une interface plantée n'empêche pas de quitter), et un deuxième
  clic ferme tout de suite. Si l'écriture échoue, l'UI le dit et demande s'il faut fermer quand même.
- Un rechargement de la page (ouverture du coffre, F5) arrête micro, appels, partage d'écran et
  session 1-à-1 : sans cela ils continueraient sans interface pour les arrêter. Ouvrir le coffre en
  pleine session par code le dit d'abord.

## Plantages (`plantage.rs`)

Première instruction de `main` : `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`. Les rapports
d'erreurs de Windows ne joignent plus le tas du processus (clés de session, identité, messages).
Un échec devient un avis de démarrage. Les processus de la WebView sont traités à part (« Profil de
la WebView »).

## Clés en mémoire (`crypto/memoire.rs`)

Sous pression (un jeu lancé à côté), Windows recopie dans `pagefile.sys` les pages de mémoire qui
servent peu : la clé du coffre pourrait y rester lisible bien après la fermeture de l'application. Les
octets d'un `Secret` vivent donc dans des pages verrouillées (`VirtualLock`), réservées à cet usage.

- Un bloc : 4 pages de 4 Kio, découpées en 128 cases de 128 octets. Un secret par case, effacée avant
  d'être rendue. Un bloc de plus quand tout est pris, 8 au plus : 1 024 secrets à la fois, 128 Kio.
- Windows ne compte pas les verrous d'une page : un seul `VirtualUnlock` la découvre, quels que soient
  les secrets qui y vivent encore. Aucun bloc n'est donc déverrouillé ni rendu avant la fin du
  processus.
- Déplacer un secret ne le recopie pas. Une copie est toujours voulue ; elle a sa case, effacée pareil.
- Verrou refusé par Windows, ou plafond atteint : le secret vit dans la mémoire ordinaire, effacé
  pareil, et le Journal le dit une fois (une fois de plus si la page est rechargée). Rien n'échoue, et
  le secret suivant redemande une case.

Mesuré le 2026-12-23 (Windows 11, build 26300) :

| Question | Réponse |
|---|---|
| Combien de pages un processus verrouille-t-il sans rien régler ? | 44, puis Windows refuse (erreur 1453) : le plafond, 32 pages, y tient |
| Que reste-t-il quand Windows reprend au processus tout ce qu'il peut (`EmptyWorkingSet`) ? | la page d'un secret, présente et verrouillée ; une page ordinaire est partie |
| Combien de cases pour un lien ouvert ? | 4 de chaque côté, rendues à sa fermeture |

Il faut y ajouter 2 cases par lien tant que l'époque précédente est gardée, et 4 au plus par ami
appairé en personne : 100 amis appairés et 50 liens ouverts tiennent sous le plafond. Un trousseau
plein (1 024 pairs) d'amis tous appairés, non.

**Couvert** : la clé du coffre, la graine de l'identité, les secrets d'appairage, les secrets de la
poignée de main, la racine de chaque session et les clés dont sort celle de chaque flux, les clés qui
cachent les noms de fichiers (cache des pairs, masques) ; le temps de s'en servir, le résultat
d'Argon2id, l'autorisation et le secret de la puce, la graine et la clé iroh d'une sauvegarde de secours.

**Pas couvert** :

- La veille prolongée écrit TOUTE la mémoire dans `hiberfil.sys`, pages verrouillées comprises ; une
  image mémoire complète (`MEMORY.DMP`) aussi.
- L'interface web : messages affichés, phrase de passe tapée. Ce sont d'autres processus.
- La pile et les registres, où passent les valeurs intermédiaires des calculs.
- Les clés que les crates gardent dans leurs propres objets : clés de signature (Ed25519, ML-DSA-87,
  racine SLH-DSA), clé privée McEliece, clés éphémères des échanges, clés de chiffrement prêtes à
  l'emploi (flux, voix, moitiés et état des masques), mémoire de travail d'Argon2id, clé iroh
  permanente et clés de QUIC.
- Les contenus déchiffrés : coffre pendant qu'il est lu ou écrit (il porte la graine et les secrets
  d'appairage), phrase de passe, messages, parts de la sauvegarde, moitiés de masque. Au mieux effacés
  après usage, jamais verrouillés.

Qu'une page verrouillée ne soit pas écrite dans `pagefile.sys`, c'est la documentation de Microsoft
qui le garantit ; ce n'est pas vérifié ici en lisant ce fichier.

## Messages éphémères à l'écran (`ui/src/ephemere.ts`)

Réglage local (jamais, 1 minute, 5 minutes, 1 heure ; absent = jamais). Passé le délai, une bulle
(texte ou image, envoyée ou reçue, 1-à-1 ou groupe) quitte l'écran et le tampon de rejeu des
groupes ; une image ouverte en plein écran ferme la visionneuse ; son `blob:` est révoqué.
L'instant de chaque bulle est lu sur deux horloges (`performance.now()` et `Date.now()`) et la
première qui voit passer le délai l'emporte : rien ne reste à l'écran au réveil d'une veille ni
parce qu'on a reculé l'heure. Balayage toutes les 5 s. Chez soi seulement : le correspondant garde
ses messages selon son propre réglage.

## Limites assumées

- Un logiciel malveillant sous le compte de l'utilisateur, coffre ouvert, lit tout.
- `pagefile.sys` peut recevoir tout ce qui n'est pas dans une page verrouillée, et `hiberfil.sys` toute
  la mémoire (voir « Clés en mémoire »). Relève de la couche 0 (chiffrement du disque).
- La mémoire de la WebView garde les chaînes jusqu'au ramasse-miettes : les messages éphémères ne
  sont pas un effacement de la mémoire.
- Un nouveau compte Windows, un autre PC ou une puce réinitialisée : le coffre ne s'ouvre plus,
  seule la sauvegarde de secours rend l'identité (et le carnet de secours, les amis et les groupes).
- L'autorisation dérivée de la phrase (jamais la phrase elle-même) et le secret scellé passent en
  clair entre le processus et la puce : une sonde posée sur la carte mère d'un PC à TPM discret les
  lirait. Le facteur « puce » tombe alors, et la phrase s'essaie hors ligne, au coût d'Argon2id par
  essai. Un TPM du firmware (Intel PTT, AMD fTPM) n'a pas de bus à sonder.
- Deux parts suffisent à prendre l'identité : trois endroits différents. Les parts ne changent pas
  quand on refait la sauvegarde : deux parts volées restent bonnes à vie, et le seul remède est une
  nouvelle identité (nouveau coffre, nouveau code ami).
- L'effacement vaut pour le système de fichiers : un SSD (secteurs réalloués), un cliché de volume
  ou une sauvegarde peuvent garder une ancienne version d'`access.json`, du profil de la WebView ou
  d'une copie nettoyée. Relève de la couche 0 (chiffrement du disque).
- Après une restauration, les amis appairés en personne doivent refaire l'appairage.
- Deux parts et le disque donnent l'identité ET le graphe social. Un coffre mis de côté sans
  sauvegarde papier emporte l'un et l'autre ; la confirmation le dit.
- Restauration sur un PC déjà utilisé sans coffre : la liste d'amis et les groupes de la sauvegarde
  remplacent ceux de ce PC (la confirmation le dit).
- Restent lisibles sur le disque : le nombre de pairs connus et les dates de contact (fichiers de
  `paquets\`), l'ordre de grandeur du carnet, les dates d'écriture du coffre, et dans `masques\` le
  nombre d'amis avec un masque, la taille des moitiés et la date du dernier usage de chacun.
