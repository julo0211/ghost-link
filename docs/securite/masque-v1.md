# Masque jetable ghost link v1 (couche 5)

Référence de ce que protège le masque jetable du chat à deux, de ce qu'il ne protège pas, et de ses
formats octet par octet. Code : `src-tauri/src/masque/` (`format.rs` trames et sceau, `regles.rs`
état et positions, `tirage.rs` tirage d'une moitié, `stockage.rs` fichiers du profil, `transfert.rs`
fichier de transfert et code, `mod.rs` gestionnaire et session), son câblage dans `net.rs` et
`main.rs` ; côté UI `ui/src/masque.ts` et `ui/src/masque-logique.ts`. Le tunnel et les cellules,
sur lesquels il s'appuie sans dépendre d'aucun de leurs secrets, sont dans `tunnel-v1.md` et
`trafic-v1.md`.

## But et adversaires

Le **texte** du chat 1-à-1 entre deux amis **appairés en personne** peut être chiffré par un masque
jetable, échangé en main propre sur une clé USB. C'est optionnel (coupé par défaut), ami par ami.
Chacun tire SA moitié, qui ne sert qu'à ses propres envois, et la remet à l'autre avec un code. La
couche s'AJOUTE au tunnel et aux cellules : elle ne remplace rien et ne dépend d'aucun de leurs
secrets.

| Adversaire | Ce qu'il sait faire |
|---|---|
| **T1** | enregistre le trafic aujourd'hui et casse un jour TOUTE la cryptographie calculatoire : KEM, signatures, AEAD, TLS, Argon2id |
| **T2** | la casse en temps réel : il lit, retient, supprime, rejoue, injecte, et se fait passer pour l'ami au niveau du tunnel |
| **T3** | saisit le PC ou la clé USB, maintenant ou plus tard |
| **T4** | l'ami lui-même : il détient le masque |

## Ce que la couche garantit, et à quelles conditions

1. **Confidentialité du texte, inconditionnelle contre T1 et T2**, si :
   - (a) au moins une des deux sources du tirage de la moitié de l'émetteur (générateur du
     processeur RDSEED, générateur du système) est vraiment aléatoire et indépendante de l'autre.
     L'application ne peut pas le prouver. Avec le « système seul », le masque est CALCULATOIRE, et
     il est présenté comme tel ;
   - (b) aucun octet du masque n'a servi deux fois (point 6, et les cas de la section suivante) ;
   - (c) l'adversaire ne voit que le réseau : ni le PC, ni la clé USB, ni le code.

   Le masque ne passe jamais par le réseau : il n'y a aucun échange de clés à casser.
2. **Intégrité et origine de CHAQUE message**, inconditionnelles aux mêmes conditions. Chance d'une
   contrefaçon, par essai : au plus 8⌈(50 + L)/16⌉ / 2^106 (L : octets chiffrés, voir « Trame 13 »),
   soit environ 2^-89 pour le texte le plus long et 2^-100 pour une annonce. Au 3e sceau faux, la
   connexion est coupée.
3. **Rejeu refusé**, même après un redémarrage. Seule exception : l'état n'a pas pu être enregistré ;
   la bulle le dit.
4. **Messages manquants signalés**, et un message retenu longtemps est daté. Ce n'est PAS
   l'intégrité de la conversation : un message supprimé en route n'est connu que comme « manquant ».
   La formule à employer : « intégrité de chaque message, messages manquants signalés ».
5. **Aucun repli silencieux.** Avec un masque complet, un texte part sous masque ou ne part pas ; un
   texte non protégé reçu de cet ami est refusé, ce qui se voit ici et se dit à l'ami (par un avis
   que le masque n'authentifie pas, donné une fois par lien). Deux exceptions, choisies par
   l'utilisateur (« exiger » décoché, avec confirmation) et toujours marquées sur la bulle : un
   message reçu non protégé est affiché ;
   un texte part par le tunnel seul quand la moitié est ÉPUISÉE. Une moitié BRÛLÉE n'envoie jamais
   rien, quel que soit ce choix.
6. **Aucun réemploi du masque**, sauf les cas de la section suivante : chaque position est écrite sur
   le disque, en deux copies, avant le départ du message, et n'est jamais rendue ; une seule instance
   de ghost link utilise les masques d'un profil ; un retour en arrière prouvé brûle la moitié, et le
   masque est à refaire ensemble.

## Ce que la couche ne garantit PAS

**Sur le PC et sur la clé**
- Au repos, le masque n'est protégé que par de la cryptographie calculatoire : XChaCha20-Poly1305 sous une clé tirée du coffre,
  DPAPI autour de l'état, Argon2id pour le fichier de transfert. La garantie « inconditionnelle » ne vaut que contre qui ne voit
  QUE le réseau. Un PC ou une clé USB saisis relèvent des autres couches.
- L'effacement du masque déjà utilisé n'est pas garanti : un SSD, les clichés instantanés de Windows, les points de restauration,
  l'Historique des fichiers, une sauvegarde de `%LOCALAPPDATA%` ou le fichier d'échange peuvent garder d'anciennes versions des
  blocs. Qui casse la clé au repos, saisit le PC et retrouve ces blocs lit les anciens messages qu'il a enregistrés.
- Ni l'effacement ni le formatage ne garantissent qu'une clé USB oublie le fichier : il faut la détruire, ou la garder sous clé.
- Le code de transfert ne protège que le support. Le fichier ne doit jamais passer par Internet : ghost link ne l'écrit QUE sur un
  support amovible et refuse de l'envoyer, mais ne peut pas empêcher de le copier ailleurs ensuite.
- « Fenêtre exclue des captures » ne vaut que pour les captures LOGICIELLES, pas pour un téléphone braqué sur l'écran.

**Réemploi possible du masque.** Quand une position sert deux fois, qui a enregistré les deux envois lit les deux messages.
1. Le profil a été restauré ou copié, et RIEN de ce qui a été émis après la copie n'est arrivé chez l'ami (perdu, ou retenu
   exprès) : rien ne prouve le retour en arrière, et des positions de texte et d'annonce resservent.
2. Même effet si l'ami a perdu sa preuve : écriture impossible chez lui puis arrêt de son appli, ou profil restauré lui aussi.
3. T2, qui a cassé le tunnel, rejoue un vieux défi à un profil restauré, avant le vrai : UNE position d'annonce peut resservir (des
   compteurs, jamais un texte). Les textes, eux, attendent une annonce neuve, qui brûle la moitié.
4. Le même masque sert sur deux PC : disque entier cloné, image restaurée, machine virtuelle copiée ou instantané repris en
   parallèle, profil itinérant de domaine. DPAPI lie l'état au compte Windows, pas au matériel. Un coffre protégé par la puce TPM ne
   s'ouvre pas sur un AUTRE PC ; la limite vaut donc pour un coffre sans puce, une machine virtuelle copiée, et une image restaurée
   sur le même PC. Sur une machine jointe à un domaine, ses administrateurs peuvent déchiffrer l'état.
5. L'ami réutilise lui-même son masque : T4 ne met en danger que ses propres messages.

Règle d'usage, à afficher à la création : « Ne restaure jamais une sauvegarde de ce profil et ne clone jamais ce disque tant qu'un
masque sert. Si c'est arrivé, supprime le masque et refaites-en un, même si ghost link n'a rien signalé. »

**Messages perdus**
- Les messages en route au moment d'une coupure sont perdus ; ils sont comptés à l'échange d'état suivant.
- Après une restauration de TON profil, les messages que l'ami t'a envoyés depuis la copie ne peuvent pas être rejoués : ils sont
  perdus pour l'affichage.
- Les statuts ne sont pas scellés par le masque : T2 peut forger un « non lu » pour un texte lu, ou en supprimer un vrai.
- Pour la même raison, « ton ami a refusé un message non protégé » n'est envoyé et affiché qu'UNE fois par lien : après ce premier
  avis, les messages non protégés suivants peuvent être refusés sans nouvel avis. Chez celui qui les refuse, ils ne laissent plus
  qu'une ligne au Journal.

**Déni de service**
- T2 peut tout couper. Il peut aussi épuiser la zone d'annonces en ouvrant des sessions au nom de l'ami : trois d'avance, puis une
  toutes les 30 secondes, soit environ 3 h pour 512 Kio, 23 h pour 4 Mio et 7,6 jours pour 32 Mio.
- L'ami, ou quiconque détient un morceau du masque, peut faire brûler ma moitié par une fausse annonce. C'est un blocage, jamais une
  fuite.

**Ce qui se voit ou n'est pas couvert**
- Métadonnées, sous T1 : la position donne le volume déjà échangé dans chaque sens et le moment où le masque s'épuisera ; la longueur
  se lit à 256 octets près ; une annonce (64 octets) se distingue d'un texte ; le rythme se voit si la couverture est coupée ; et le
  fait de s'écrire.
- Jamais sous masque : images, fichiers, voix, vidéo, groupes, présence, nom affiché (remplacé par le surnom local de l'ami).
- Une session ouverte coffre fermé est anonyme, même quand elle porte le code permanent d'un ami : elle n'est jamais sous masque et
  ses bulles sont marquées « non protégé ». À l'ouverture du coffre, ghost link la ferme si le coffre connaît déjà cet ami.

**Vie du masque**
- Il ne survit ni à une réinstallation de Windows, ni à un changement de PC (c'est voulu : c'est ce qui empêche un masque en double),
  ni à une réinitialisation du mot de passe Windows par un administrateur. Le changer soi-même ne pose pas de problème.
- « Mettre le coffre de côté (ou en créer un autre) laisse les masques de l'ancien coffre dans `masques/`, chiffrés sous l'ancienne
  identité : supprime tes masques AVANT de mettre le coffre de côté. »
- Deux pannes de disque de suite, pendant une création ou un import, peuvent laisser un masque illisible : la seule sortie est
  « Supprimer le masque ».
- Un arrêt de ghost link juste avant l'affichage du code laisse une moitié créée dont le code n'a jamais été montré : l'ami ne
  pourra pas l'importer ; supprime ce masque et refais ta moitié.

## Vocabulaire

- **moitié** : `taille` octets tirés au hasard, qui ne servent qu'à UN sens. Chaque ami tire SA moitié
  d'émission et reçoit celle de l'autre. `sens = 0` : moitié du créateur ; `sens = 1` : moitié du
  destinataire. Tailles permises : 512 Kio, 4 Mio, 32 Mio.
- **zone texte** : `[0, taille − zone_etat(taille))`, consommée en montant ; **zone d'état** (ou
  d'annonces) : `[taille − zone_etat(taille), taille)`, consommée en descendant par pas de 96 octets ;
  `zone_etat(t) = max(32 768, t / 16)`. Le **bas** d'une moitié est la frontière entre les deux.
- **position** : décalage, dans la moitié d'émission de l'EXPÉDITEUR, du premier octet de la clé du
  sceau ; le flux de chiffrement commence à `position + 32`. Une position n'est jamais rendue, même
  quand l'envoi échoue.
- **masque complet** : les deux moitiés sont présentes (la mienne et celle de l'ami).
- **épuisée** : il reste moins de 288 octets dans la zone texte de ma moitié, plus aucun texte n'y
  tient. Quand il en reste davantage mais pas assez pour le texte demandé, ce texte est refusé, et
  jamais envoyé autrement. **brûlée** : un retour en arrière de mon état a été prouvé par l'ami ; ma
  moitié n'émet plus jamais rien.

Tous les entiers sont en gros-boutiste ; `‖` est la concaténation ; `a..b` exclut `b`.
`KDF(étiquette, sel, [morceaux])` est celui de `crypto/kdf.rs` : HKDF-SHA-512 ⊕ HKDF-SHA3-512, dont
l'`info` est [`ghost-link/v1/`, étiquette] ; dans une liste entre crochets, chaque morceau est précédé
de sa longueur (u32 petit-boutiste). `MAC(étiquette, clé, [morceaux])` : ce KDF, la clé en position de
sel, 32 octets.

| Moitié | Zone d'état | Bas (fin de la zone texte) | Annonces, donc sessions | Messages courts (≤ 235 octets) |
|---|---|---|---|---|
| 512 Kio = 524 288 | 32 768 | 491 520 | 341 | 1 706 |
| 4 Mio = 4 194 304 | 262 144 | 3 932 160 | 2 730 | 13 653 |
| 32 Mio = 33 554 432 | 2 097 152 | 31 457 280 | 21 845 | 109 226 |

Chaque session ouverte coûte une annonce de chaque côté.

Pas de taille au-delà de 32 Mio. Une moitié se tire, se scelle et s'importe d'un bloc, en mémoire : à 32 Mio,
c'est environ 100 Mio au plus haut à la création du fichier (calcul), et plusieurs secondes de tirage. Une
taille d'un Gio demanderait un format découpé en morceaux. Et pour du texte, 32 Mio suffisent longtemps.

## Tirage d'une moitié (`masque/tirage.rs`)

RDSEED (forme 64 bits, jamais RDRAND, qui n'est qu'un étirement) est lu en premier, mot par mot,
jusqu'à 100 000 essais par mot (moins de 0,1 s ; la source se recharge entre deux mots). Chaque Mio
est jugé seul par un test de panne franche (aucun mot nul ou plein, deux mots de suite jamais égaux,
49 à 51 % de bits à un, chaque valeur d'octet entre 0,75 et 1,25 fois le compte attendu). Le
générateur du système est lu ENSUITE sur toute la moitié, et les deux sont mélangés par XOR. RDSEED
absent ou malade : rien n'est créé, sauf si l'utilisateur coche « système seul » ; le masque est
alors marqué calculatoire (qualité 2) et le reste dans l'interface. Un test réussi ne prouve pas
qu'une source est bonne : une source piégée mais bien répartie passe.

## Trames sur le fil (`masque/format.rs`)

Elles ne passent que par les cellules du lien (couche 6), jamais sur un flux direct : un flux direct
qui commence par 13, 14 ou 15 est ignoré comme tout type inconnu. Elles n'existent que sur une
session 1-à-1 IDENTIFIÉE (coffre ouvert des deux côtés) ; une session anonyme ne porte jamais de
masque. Défis, annonces et textes ne partent que vers un ami avec qui mon masque est complet ; sinon
je n'envoie que des statuts, en réponse à ce que l'ami m'envoie. Deux amis sans masque n'échangent
donc aucune de ces trames, et un ami sans masque qui reçoit un défi répond par le statut 1.

### Trame 13, message sous masque (29 + L octets)

| Décalage | Taille | Champ |
|---|---|---|
| 0 | 1 | 13 |
| 1..9 | 8 | `position` u64 |
| 9..13 | 4 | `L` u32 = longueur du clair bourré |
| 13..13+L | L | `C = P ⊕ masque[position+32 .. position+32+L]` |
| 13+L..29+L | 16 | sceau |

`L = 64` : annonce. `L` multiple de 256, de 256 à 262 400 : texte. Rien d'autre.

**Sceau** : `Poly1305(clé, entrée)` sans bourrage implicite, avec
`clé = masque_émission_expéditeur[position .. position+32]` et
`entrée = "ghost-link/masque/v1" (20) ‖ 13 ‖ sens ‖ position u64 ‖ L u32 ‖ id_masque (16) ‖ C`.
La clé et le flux viennent de deux tranches disjointes du masque : chaque sceau a une clé à usage
unique, d'où la garantie inconditionnelle. Le sceau est vérifié sur ses 16 octets, à temps constant,
AVANT tout déchiffrement. `id_masque` n'est jamais transmis. Un message renvoyé vers son auteur
échoue : la clé est lue dans la moitié de réception et l'octet `sens` diffère.

**Clair d'un texte** (sous-type 0), `L = max(256, multiple de 256 supérieur de 21 + n)` :
sous-type (1) ‖ `numero` u64 (1, 2, 3… par sens, jamais réutilisé) ‖ `horodatage_ms` u64 ‖ `n` u32 ‖
texte UTF-8 (n) ‖ zéros. **Clair d'une annonce** (sous-type 1, 64 octets) : sous-type ‖ `defi` (16,
le défi de l'ami auquel elle répond) ‖ `marque` (fin du dernier texte de l'ami accepté) ‖ `num_recu` ‖
`num_envoi` ‖ `reserve_texte` (tout ce qui est dessous est consommé) ‖ `plancher_etat` (plus basse
annonce de l'ami acceptée) ‖ 7 zéros. La lecture du clair est stricte (bourrage nul, UTF-8 valide,
sous-type attendu) et ne rend qu'UNE erreur pour tous les écarts.

### Trame 14, défi (49 octets)

`14 ‖ défi (16, aléatoire) ‖ plancher u64 ‖ marque u64 ‖ indice (16)`, avec
`indice = MAC("masque/v1/indice", id_masque, [défi, plancher, marque])[..16]`. Le défi dit à l'ami
ce que j'ai déjà reçu de lui. L'indice n'est que calculatoire : un défi ne change jamais l'état, ne
fait reculer aucune position et ne brûle rien.

### Trame 15, statut (18 octets)

`15 ‖ raison (1 à 9) ‖ champ (16)`. Un statut n'est PAS scellé par le masque : l'interface le présente
comme un avis « selon l'appli de l'ami », non authentifié.

| Raison | Sens | Champ |
|---|---|---|
| 1 | je n'ai pas de masque avec toi | le défi auquel je réponds |
| 2 | j'ai un masque, mais pas celui-là | le défi |
| 3 | mon masque est inutilisable (état illisible, inaccessible) | le défi |
| 4 | ma zone d'annonces est épuisée | le défi |
| 5 | mon masque est incomplet (une moitié manque) | le défi |
| 6 | j'ai refusé un message non protégé (« exiger ») | 16 zéros |
| 7 | je n'arrive pas à enregistrer l'état de mon masque, je réessaie | le défi |
| 8 | j'ai refusé ton texte sous masque | `position u64 ‖ 8 premiers octets de son sceau` |
| 9 | mon profil a été restauré ou copié : ce masque est à refaire | le défi |

## Session

À chaque session identifiée avec un ami qui a un masque, chacun envoie un défi ; l'autre y répond par
une annonce scellée (trame 13, `L = 64`) prise dans sa zone d'état, qui dit où il en est. Quand
chacun a reçu une annonce valide pour SON dernier défi, l'échange est « prêt » et les textes peuvent
partir sous masque.

**Retour en arrière.** Un défi dont la marque ou le plancher montrent que l'ami a reçu de moi des
positions que mon état ne connaît plus obtient le statut 9 et aucune annonce ; comme il n'est pas
scellé, il ne brûle rien. Seule une annonce SCELLÉE qui montre la même chose prouve le recul : ma
moitié est brûlée, et le masque est à refaire.

**Écriture avant envoi.** L'état est écrit (deux copies) AVANT le dépôt de toute trame 13. Si
l'écriture échoue, aucune trame 13 ne part : l'utilisateur voit que son texte n'est pas parti ; pour
une annonce, l'ami reçoit le statut 7 et une tâche de reprise réessaie, sans reconnexion.

**Limites.** Les annonces sont limitées par un seau de 3 jetons par ami, un jeton rendu toutes les
30 s. Le lien est coupé avec le motif `tunnel:masque` au 3e sceau faux, au 65e texte refusé, ou quand
plus de 64 statuts attendent d'être redits.

Réception d'une trame 13, dans cet ordre : format ; masque complet ; plage sans débordement ; zone
(un texte ne descend jamais sous la marque ni ne sort de la zone texte, une annonce reste dans la zone
d'état) ; masque lu ; sceau ; clair ; valeurs (numéro croissant pour un texte, défi courant pour une
annonce). Rien n'est lu du masque avant que la plage soit acceptée, rien n'est affiché ni écrit avant
la fin.

## Fichier de transfert `.glmasque` (`masque/transfert.rs`)

Nom : `ghost-link-masque-<8 chiffres hexadécimaux aléatoires>.glmasque`. Écrit seulement à la RACINE
d'un support amovible (un disque vu comme fixe est refusé), en création exclusive ; aucune copie
n'est écrite ailleurs. Taille : `191 + taille` octets.

| Décalage | Taille | Champ |
|---|---|---|
| 0..8 | 8 | magie `GLMASQUE` |
| 8 | 1 | version = 1 |
| 9..21 | 12 | Argon2id `m_kio`, `t`, `p` (u32 ; 65 536, 3, 1 à la création ; au plus 256 Mio acceptés) |
| 21..53 | 32 | sel |
| 53..77 | 24 | nonce |
| 77.. | 98 + taille + 16 | XChaCha20-Poly1305 (données associées : octets 0..77) |

Clair : `id_masque` (16) ‖ émetteur (32, identifiant permanent de celui qui a tiré) ‖ destinataire
(32) ‖ sens ‖ qualité (1 deux sources, 2 système seul ; 3 et 4 réservées) ‖ `taille` u64 ‖ `zone`
u64 ‖ la moitié. Clé : `KDF("masque/v1/transfert", sel, [Argon2id(code canonique, sel)])`. L'import
refuse un fichier dont la taille n'est pas exacte avant d'en lire un octet, un code faux ou un fichier
abîmé (une seule erreur), un destinataire qui n'est pas soi, un émetteur qui n'est pas l'ami choisi,
et un `(id_masque, sens)` déjà importé ou supprimé sur ce profil. Le fichier importé est écrasé puis
supprimé, sauf si l'utilisateur décoche la case. Le fichier ne se désigne que par un dépôt sur la
fenêtre (jamais un chemin choisi par la page) et ghost link refuse de l'envoyer comme fichier, par sa
magie ou son extension.

**Code de transfert** : 26 caractères aléatoires de l'alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`
(130 bits) plus 2 caractères de contrôle (les 10 premiers bits de `MAC("masque/v1/code", clé vide,
[code])`), affichés en 7 groupes de 4. Saisie tolérante (espaces, tirets, minuscules ; `O` lu `0`, `I` et
`L` lus `1`). Le code n'est affiché qu'une fois, dans une fenêtre exclue des captures logicielles, et
n'est écrit nulle part. Windows peut refuser cette exclusion : l'état de la fenêtre est relu avant de
créer la moitié (`captures.rs`), et rien n'est créé sans l'accord de l'utilisateur, prévenu.

## Fichiers du profil (`masque/stockage.rs`)

Dossier : `%LOCALAPPDATA%\ghost-link\masques\` (non synchronisé, exclu de l'indexation).

| Fichier | Contenu |
|---|---|
| `verrou` | vide ; verrou exclusif pour la vie du processus : une seule instance utilise les masques d'un profil |
| `<nom>.e`, `<nom>.r` | ma moitié, celle de l'ami |
| `<nom>.0`, `<nom>.1` | deux copies de l'état |
| `importes` | liste scellée des moitiés importées ou supprimées, tous amis confondus |
| `<fichier>.tmp` | temporaire d'une écriture en cours |

**Clés.** `clé_masques = KDF("identite/masques", "", [racine secrète de l'identité])`, puis trois
clés de 32 octets : `KDF("masques/noms" | "masques/contenu" | "masques/etat", "", [clé_masques])`.
`<nom>` : les 16 premiers octets de `MAC("masques/nom", clé_noms, [identifiant permanent de l'ami])`,
en hexadécimal ; sans le coffre ouvert, il ne dit pas de quel ami il s'agit.

### Moitiés `.e` et `.r`

| Décalage | Taille | Champ |
|---|---|---|
| 0..8 | 8 | magie `GLMOITIE` |
| 8 | 1 | version = 1 |
| 9 | 1 | `sens` |
| 10..18 | 8 | `taille` u64 |
| 18 + 65 576 × i | 65 576 | bloc i : nonce (24) ‖ chiffré (65 536) ‖ sceau (16) |

Chaque bloc de 64 Kio est chiffré à part : XChaCha20-Poly1305 sous `clé_contenu`, nonce aléatoire,
données associées (88 octets) `"masque/v1/bloc" ‖ identifiant de l'ami (32) ‖ id_masque (16) ‖
octets 0..18 du fichier ‖ i u64`. L'`id_masque` n'est pas dans le fichier : il vient de l'état. Un
bloc entièrement consommé est écrasé sur place par 65 576 octets aléatoires.

### État `.0` et `.1`

`DPAPI(nonce (24) ‖ chiffré (118) ‖ sceau (16))`, entropie DPAPI `ghost-link/masque/v1` ;
XChaCha20-Poly1305 sous `clé_etat`, nonce aléatoire, données associées (47 octets)
`"masque/v1/etat" ‖ identifiant de l'ami (32) ‖ copie (0 ou 1)`. Clair, 118 octets :

| Décalage | Taille | Champ | Sens |
|---|---|---|---|
| 0 | 1 | version | 1 |
| 1..9 | 8 | `compteur` | +1 à chaque écriture tentée, jamais en arrière |
| 9..25 | 16 | `id_masque` | |
| 25 | 1 | `sens_emission` | 0 (je suis le créateur) ou 1 |
| 26 | 1 | `presentes` | bit 0 : ma moitié ; bit 1 : celle de l'ami ; bit 2 : export en cours |
| 27 | 1 | `exiger` | 0 ou 1 ; 1 à la création |
| 28 | 1 | `brule` | 0 ou 1 ; ne revient jamais à 0 |
| 29 | 1 | `qualite` | de ma moitié : 1 ou 2 ; 0 si elle est absente |
| 30..38 | 8 | `taille_e` | taille de ma moitié ; 0 si absente |
| 38..46 | 8 | `taille_r` | taille de celle de l'ami ; 0 si absente |
| 46..54 | 8 | `reserve_texte` | ma prochaine position de texte ; tout ce qui est dessous est consommé |
| 54..62 | 8 | `reserve_etat` | ma dernière position d'annonce ; `taille_e` si aucune |
| 62..70 | 8 | `num_envoi` | numéro de mon dernier texte |
| 70..78 | 8 | `marque_r` | fin du dernier texte de l'ami accepté ; 0 si aucun |
| 78..86 | 8 | `num_recu` | numéro du dernier texte de l'ami accepté |
| 86..94 | 8 | `efface_e` | nombre de blocs de tête de `.e` déjà écrasés |
| 94..102 | 8 | `efface_r` | nombre de blocs de tête de `.r` déjà écrasés |
| 102..110 | 8 | `cree_le` | secondes Unix |
| 110..118 | 8 | `plancher_etat_r` | plus basse annonce de l'ami acceptée ; `taille_r` si aucune |

Les deux copies portent le même compteur et sont écrites l'une après l'autre, chacune par écriture
durable (temporaire, `sync`, renommage) ; l'état ne compte comme écrit que si les deux le sont.

### `importes`

Même enveloppe que l'état, données associées `"masque/v1/importes"`. Clair : version (1) ‖ `n` u32 ‖
`n` × (`id_masque` (16) ‖ `sens` (1)), au plus 4 096 entrées.

### Lecture, suppression

- Aucune des huit traces d'un ami (quatre fichiers et leurs temporaires) = « absent » : on part de
  zéro. Sinon, seule la moitié qui manque peut être créée ou importée ; une moitié présente n'est
  jamais remplacée.
- Une copie d'état inaccessible cinq fois de suite rend l'état « inaccessible » (rien n'est écrit,
  rien n'est supprimé). Une seule copie valide suffit ; deux valides de compteurs différents : la plus
  récente. Aucune valide, ou deux valides qui se contredisent sous le même compteur : « illisible », et
  la seule sortie est « Supprimer le masque ». Un secret qu'on n'a pas su lire n'est jamais remplacé.
- Supprimer : les huit fichiers sont écrasés d'aléa puis supprimés, l'id est inscrit dans `importes`
  pour les deux sens, et l'ami en est averti.

## Bornes vérifiées avant toute allocation

| Entrée | Borne |
|---|---|
| trame 13 | 29 octets au moins ; `L` = 64 ou un multiple de 256, de 256 à 262 400 ; longueur = 29 + `L` |
| trames 14 et 15 | 49 et 18 octets exactement |
| position d'une trame 13 | sans débordement ; plage entière dans sa zone de la moitié reçue |
| longueur `n` d'un texte | au plus `L` − 21 |
| plancher et marque d'un défi | bas ≤ plancher ≤ taille, par pas de 96 depuis la fin ; marque ≤ bas |
| fichier de transfert | 191 + une taille permise, avant d'en lire un octet ; Argon2id : 256 Mio au plus |
| fichier d'une moitié | 18 + (taille / 65 536) × 65 576 octets exactement |
| copie d'état, `importes` | 4 096 et 131 072 octets au plus, avant DPAPI |

## Ce qui est vérifié, et ce qui reste à faire

**Vérifié par les tests automatiques**, sur une seule machine :

- Tests Rust `p9_` de chaque module : vecteur Poly1305 de la RFC 8439, trames conformes à une
  référence indépendante, chaque octet du sceau, règles de position et de zone près de `u64::MAX`,
  santé du tirage, code de transfert, fichiers réels et verrou exclusif sur NTFS, gestionnaire de
  session (refus, brûlure, reprise après panne d'écriture, ordre des envois) et une simulation de
  deux pairs sous pertes ; câblage réseau sur de vraies connexions QUIC locales (trames ignorées sur
  un flux direct, session anonyme jamais sous masque, motif `masque` des deux côtés).
- Tests d'interface : textes et formats de `masque-logique.ts`, contrat des ids, et la vraie page
  dans Edge sans fenêtre (statuts visibles, câblage de la modale, marques des bulles).

**Campagne de défauts posés** : finie. Les mutants nommés sont tous tués, chacun par son test
désigné.

**À faire avant toute publication** (résultats à reporter dans `docs/CHECKLIST-test-securite.md`,
section « Couche 5 ») : le scénario de bout en bout à deux instances ; la liste de contrôle manuelle
sur deux PC avec une vraie clé USB.

Ce qu'aucune exécution ne prouve : la solidité du protocole de session (relecture humaine), la
qualité réelle d'une source d'aléa, et le comportement d'une vraie clé USB arrachée en cours
d'écriture hors de la liste manuelle.
