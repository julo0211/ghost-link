# Dépendances, code `unsafe` et protections de Windows (couche 9)

La garde est `src-tauri/src/garde_dependances.rs`. Elle tourne à chaque `cargo test`, donc elle ne
protège une version que si les tests sont lancés avant de la construire (`scripts/release.ps1` ne
le fait pas aujourd'hui).

## Ce qui est vérifié

- **Provenance** (`Cargo.lock`) : chaque crate vient de crates.io avec une somme de contrôle.
  Seuls paquets locaux admis : `ghost-link` et les forks de `LOCAUX_ADMIS`.
- **Forks locaux** (aujourd'hui `vendor/audiopus_sys`, libopus compilée depuis les sources) :
  - le fork est le SEUL paquet de son nom dans `Cargo.lock`, à sa version, sans source. Sans le
    bloc `[patch.crates-io]`, cargo reprend sans erreur la crate de crates.io et son `opus.lib`
    précompilée : la garde rougit ;
  - `[patch.crates-io]` de `Cargo.toml` le prend dans SON dossier ;
  - aucun fichier binaire (extension, en-tête PE/ELF/Mach-O/ar, octet nul) ;
  - l'arbre du fork a l'empreinte prévue (voir plus bas) ;
  - sous Windows/MSVC, la bibliothèque réellement liée dans les tests rend
    `libopus 1.3-src-audiopus_sys-0.1.8` (`opus_get_version_string`). C'est le seul contrôle qui
    voit un `[patch]` ignoré parce que `src-tauri` serait devenu membre d'un workspace parent :
    le lockfile lu par la garde serait alors périmé ;
  - le binaire de test ne contient pas l'emplacement du projet (les assertions d'Opus inscrivent
    `__FILE__`, compilé par chemin relatif).
- **Crates bannies** : la liste de `deny.toml`.
- **Code natif** (`NATIFS_CONNUS`) : inventaire exact POUR LA RÈGLE `est_natif`, c'est-à-dire les
  crates dont le nom finit par `-sys`, `_sys` ou `-sys-rs`, les `windows_<arch>_<abi>` de
  windows-targets, et celles qui dépendent directement de `cc`, `cmake`, `bindgen`, `nasm-rs`,
  `pkg-config`, `vcpkg`, `system-deps`, `cxx-build` ou `autotools`. Une crate native qui ne porte
  aucun de ces signes n'y figure pas.
- **Binaires précompilés** (`BINAIRES_CONNUS`) : recherche par NOM de fichier (`.lib`, `.a`, `.o`,
  `.obj`, `.dll`, `.so`, casse ignorée) dans les sources des crates du lockfile présentes dans le
  registre local de cargo (`%CARGO_HOME%\registry\src`). Chaque fichier trouvé doit être inscrit
  (crate, dossier, raison). Exacte pour ces crates et ces extensions seulement : les contenus ne
  sont pas lus (un binaire renommé passe), et une crate absente du registre local (jamais
  téléchargée sur cette machine) n'est pas lue. Si le registre est introuvable, le test échoue.
- **Bornes de tauri** : `tauri`, `tauri-macros` et `tauri-codegen` sont bornés (`~`) dans
  `Cargo.toml` et le lockfile respecte ces bornes. tauri 2.11 accepte toute version 2.x de ses
  macros, et leur 2.8 ne compile pas avec lui. Les deux bornes sont dans une table de cible jamais
  vraie (`cfg(any())`) : cargo les applique à la résolution sans compiler ces crates en plus, et
  sans l'avertissement « unused dependency ». Une seule des deux ne suffit pas : après un
  `cargo update`, l'autre monte en 2.8.
- **Cible de fuzzing `nettoyage_images`** : elle inclut `meta.rs` tel quel ; chaque module du crate
  et chaque crate de l'application qu'il emploie doivent y être inclus ou déclarés
  (`fuzz/Cargo.toml`). Le crate de fuzzing a son propre workspace : `cargo test` ne le compile pas.
  Avant une version : `cargo check --offline --bins` dans `src-tauri/fuzz`.
- **Cible de fuzzing `reseau`** : elle inclut tout ce qui lit des octets d'un pair hors `net.rs`
  (datagrammes audio, poignée de main, renouvellement des clés, enregistrements, cellules), avec la
  cryptographie et libopus. Les versions du lockfile de `src-tauri/fuzz` sont celles de l'application, les
  options déclarées aussi, et les deux constantes qu'elle recopie ont la même valeur.

Hors de la garde : les avis de sécurité (`cargo audit`, et la relecture à la main décrite dans
`docs/maintenance.md`).

## `unsafe` dans nos modules

Rust contrôle les accès à la mémoire, sauf dans le code marqué `unsafe`. Dans `crypto/`, `tunnel/` et
`masque/`, seuls y ont droit des modules qui parlent à Windows ou au processeur : `coffre`, `dpapi`,
`memoire` et `tpm` d'un côté, `stockage`, `tirage` et `transfert` du masque de l'autre. Tous les autres
portent `#![forbid(unsafe_code)]`, et le compilateur y refuse ce mot :

- un module qui n'en a que pour ses tests porte l'interdit dans le binaire livré ;
- `crypto/mod.rs` et `masque/mod.rs` portent `deny`, levé enfant par enfant : `forbid` vaudrait aussi
  pour leurs enfants admis.

`src-tauri/src/garde_unsafe.rs` tient la liste des modules admis, avec la raison de chacun (`ADMIS`). Il
lit les sources à chaque `cargo test` et rougit si un attribut manque ailleurs. Le reste de l'application
(réseau, son, vidéo, vérification du PC) n'est pas couvert par cette garde.

## `unsafe` dans les crates de cryptographie

Relevé du 2026-12-23, aux versions de `Cargo.lock`, pour les crates de `crypto/` et celles qu'elles
appellent : lignes qui emploient `unsafe` dans les sources du registre local de cargo, hors commentaires
et chaînes, tous processeurs confondus. Aucun test ne le refait : à reprendre quand une version change.
« Aucune » ne parle que des sources de la crate, pas de celles qu'elle appelle (`ml-kem` calcule avec
`hybrid-array` et `keccak`, `slh-dsa` avec `zerocopy`), et ne dit pas que le calcul est juste.

| Crates | Lignes `unsafe` | Pour quoi |
|---|---|---|
| `classic-mceliece-rust` 3.1.0, `ed25519-dalek` 3.0.0, `sha3` 0.10.9 et 0.12.0, `shake` 0.1.0 | aucune | interdites par la crate elle-même (`forbid`) |
| `ml-kem` 0.3.7, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `x25519-dalek` 3.0.0, `chacha20poly1305` 0.11.0, `hkdf` 0.13.0, `hmac` 0.13.0 | aucune | |
| `frodo-kem` 0.2.0 | 8 | lire des entiers de 16 bits comme des octets |
| `curve25519-dalek` 5.1.0 (sous X25519 et Ed25519) | 33 | calcul vectoriel |
| `chacha20` 0.10.2, `poly1305` 0.9.1 | 66, 50 | calcul vectoriel |
| `sha2` 0.10.9 et 0.11.3, `keccak` 0.1.6 et 0.2.3 | 29 et 40, 5 et 38 | instructions du processeur, calcul vectoriel |
| `argon2` 0.6.0, `blake2` 0.11.0 | 13, 1 | mémoire de travail, calcul vectoriel |
| `hybrid-array` 0.4.16, `generic-array` 0.14.7, `inout` 0.2.6, `block-buffer` 0.10.4 et 0.12.2, `sponge-cursor` 0.1.0 | 37, 78, 30, 4 et 25, 5 | tableaux de taille fixe et tampons |
| `zeroize` 1.9.2, `subtle` 2.6.1, `cmov` 0.5.4 | 18, 2, 25 | effacements et comparaisons que le compilateur ne doit pas simplifier |
| `getrandom` 0.4.4, `cpufeatures` 0.2.17 et 0.3.2 | 109, 9 et 6 | hasard du système, détection du processeur |
| `zerocopy` 0.8.66 (sous `slh-dsa`) | 538 | lire une structure comme des octets |
| `rand` 0.8.8, `rand_core` 0.6.4 (sous McEliece), `der`, `base64ct`, `base16ct`, `const-oid`, `pem-rfc7468`, `num-traits` | 14, 2, puis 4 au plus chacune | générateurs, formats de clés |

Hors de `crypto/`, le chiffrement de QUIC vient de `ring` 0.17.14 : 228 lignes `unsafe`, et surtout du C
et de l'assembleur. `rustls` 0.23.49, qui mène TLS, interdit l'`unsafe`.

## Protections de Windows dans l'exécutable

Un défaut de mémoire dans du C ou dans un bloc `unsafe` peut servir à détourner le programme.
`src-tauri/.cargo/config.toml` fait porter à l'exécutable deux protections qui l'arrêtent alors :

- **CFG** : un appel par pointeur ne vise qu'un début de fonction connu. Notre code, les crates et leur C (Opus,
  `ring`) sont contrôlés. Ni la bibliothèque standard de Rust, livrée déjà compilée, ni l'assembleur de `ring` et de
  `blake3` ne le sont ;
- **CET** : le processeur garde une seconde copie des adresses de retour, et arrête le programme si l'une a
  changé. Il faut un processeur assez récent ; sur un autre, rien ne change.

Elles compliquent l'exploitation d'un défaut, elles ne le corrigent pas, et un détournement des seules
données leur échappe. Coût mesuré sur la machine de développement : 3 % du chiffrement d'une trame de voix,
jusqu'à 4 % de la conversion de l'image partagée ; sur le débit d'un transfert, il se perd dans la variation
d'un passage à l'autre.

`l_exe_porte_les_protections_de_windows` (`garde_dependances.rs`) lit l'en-tête du binaire de test. Une
variable `RUSTFLAGS`, ou `cargo` lancé d'ailleurs que `src-tauri` avec `--manifest-path`, écarte ces
réglages : `build.rs` arrête alors la construction d'une version à publier, et prévient pour les autres.

## Aucune bibliothèque prouvée formellement

Aucune bibliothèque de cryptographie employée ici n'est prouvée formellement. Ce qui s'en approche :

- `ring` calcule sur Curve25519 avec du code produit par fiat-crypto, dont l'arithmétique est prouvée ;
- les auteurs de `curve25519-dalek` disent que 280 fonctions de sa version 4.1.3 l'ont été ; ghost link
  emploie la 5.1.0. Sa variante fiat-crypto existe, elle n'est pas activée.

McEliece ne fait pas exception. `classic-mceliece-rust` est gardée parce qu'elle est écrite en Rust sans
`unsafe` et que ses vecteurs officiels correspondent : les 100 cas du format du NIST, rejoués une fois
hors de la suite de tests, donnent l'empreinte que publient ses auteurs. `cargo test`, lui, ne vérifie
que l'aller-retour et le refus d'un message abîmé. Aucune version vérifiée de McEliece n'existe en Rust, à
notre connaissance (décembre 2026). La plus avancée est `libmceliece`, en C, des auteurs de la méthode : les
formules du décodage y sont prouvées en HOL Light, et quelques fonctions C seulement (l'arithmétique,
surtout) sont comparées à leur spécification. Entre ces formules et le reste du code, un écart reste
possible (<https://lib.mceliece.org/verification.html>).

`ml-kem`, `ml-dsa`, `slh-dsa` et `frodo-kem` disent elles-mêmes n'avoir jamais été auditées par un tiers.

## Mettre à jour le fork d'Opus volontairement

L'empreinte couvre tous les fichiers de `vendor/audiopus_sys` : pour chacun, dans l'ordre des
chemins relatifs écrits avec `/`, le chemin, un octet nul, la longueur puis le contenu, octets
`\r` retirés (un clone en CRLF a la même empreinte). Après une modification voulue :

1. Relire le changement : `git diff -- src-tauri/vendor/audiopus_sys` ne montre que lui.
2. Depuis `src-tauri` : `cargo test --locked -- t19_le_fork_d_opus_a_l_empreinte_prevue`. Le test
   échoue et affiche l'empreinte calculée (`left`) à côté de l'attendue (`right`).
3. Recopier `left` dans `LOCAUX_ADMIS` (`garde_dependances.rs`), relancer le test : vert.
4. Si la version de la crate change, changer aussi la version dans `LOCAUX_ADMIS` et la chaîne
   `PACKAGE_VERSION` de `build.rs`, en gardant la marque `-src-audiopus_sys-` que cherche
   `t19_l_opus_lie_est_le_fork`.

Le fichier `FORK-GHOST-LINK.md` est dans l'arbre : le modifier change aussi l'empreinte.
