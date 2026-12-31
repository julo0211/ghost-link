# Maintenance — compiler et publier ghost link

Document destiné au mainteneur du projet (pas aux utilisateurs).

## Prérequis

- **Visual Studio Build Tools 2022** avec la charge « Développement Desktop en C++ » (MSVC + SDK
  Windows) : sans le linker MSVC, aucun `cargo build` ne passe. Par exemple
  `winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"`.
- [Rust](https://rustup.rs) (stable, cible `x86_64-pc-windows-msvc`)
- CLI Tauri 2 : `cargo install tauri-cli --version "~2.11" --locked`. Même mineure que le crate
  `tauri` : celui-ci reste en 2.11.x tant que `tauri-plugin-updater` est gelé en 2.10.1 (voir le
  commentaire dans `src-tauri/Cargo.toml`).
- [Node.js](https://nodejs.org) LTS (compilation du TypeScript, tests de l'interface, manifeste de mise à jour)
- [GitHub CLI `gh`](https://cli.github.com), **authentifié** : `gh auth login` (scope `repo`, protocole
  ssh). Seulement installé, il laisse `scripts/release.ps1` échouer à sa TOUTE dernière étape, après un
  build signé complet.
- WebView2 : déjà fourni par Windows 11.

## Développer

```sh
cd ghost-link-rust
npm run build     # ui/src → ui/js : Tauri ne le fait PAS, sans lui l'appli sert l'ancien JavaScript
cargo tauri dev
```

En build de développement seulement, la variable `GHOSTLINK_PROFIL_DEV=<dossier>` range les données de
l'application (identité, coffre, réglages) sous ce dossier : de quoi lancer une instance jetable sans
toucher à la tienne. Les fichiers reçus vont toujours dans Téléchargements, sauf si tu choisis un autre
dossier.

Avant de committer, les trois, dans cet ordre :

```sh
npm test                                    # tsc, puis les tests de l'interface (tests-ui/, node --test)
cd src-tauri
cargo build                                 # les DEUX : cargo test seul ne suffit pas
cargo test
```

`cargo test` peut afficher « passed » depuis un binaire de test en cache alors que le link est cassé
sur la machine : seul `cargo build` le révèle.

## Build signé (release)

Les artefacts de mise à jour doivent être **signés**. Le plus simple :

```powershell
.\scripts\build-signed.ps1
```

Le script demande le mot de passe de la clé (saisie masquée), pose les variables d'environnement
de signature pour la session, puis lance `cargo tauri build`. Résultat dans
`src-tauri/target/release/bundle/` : le `…_x64-setup.exe` **et** son `…_x64-setup.exe.sig`.

> Équivalent manuel (PowerShell) :
> ```powershell
> $env:TAURI_SIGNING_PRIVATE_KEY = Get-Content "$HOME\.tauri\ghostlink.key" -Raw
> $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = '<mot de passe>'
> cargo tauri build
> ```

## Clé de signature — POINT DE DÉFAILLANCE UNIQUE

- Générée une fois avec `cargo tauri signer generate -w ~/.tauri/ghostlink.key`.
- La **clé publique** est dans `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`), et elle est
  **compilée dans chaque binaire distribué**. Un client installé n'accepte QUE des mises à jour
  signées par cette clé-là.
- La **clé privée** (`~/.tauri/ghostlink.key`) + son mot de passe sont **secrets** : jamais commités
  (`.gitignore` exclut `*.key`).

⚠️ **Conséquence à mesurer** : perdre la clé privée ou son mot de passe, c'est perdre définitivement
la capacité de mettre à jour le parc déjà installé — y compris pour un correctif de sécurité. Il n'y
a **aucune procédure de rotation** : les clients existants n'accepteraient pas une nouvelle clé. La
seule issue serait de demander à chaque utilisateur de réinstaller à la main.

**À faire une fois, maintenant** :

1. Copier `~/.tauri/ghostlink.key` sur **deux supports hors ligne distincts** (clé USB chiffrée,
   coffre-fort de mots de passe qui accepte les pièces jointes…). Pas dans un dossier synchronisé
   en clair.
2. Déposer le mot de passe dans un gestionnaire de mots de passe — il ne doit pas vivre uniquement
   dans la tête du mainteneur.
3. **Vérifier la sauvegarde en conditions réelles** (une sauvegarde non testée n'en est pas une) :
   `.\scripts\build-signed.ps1` en pointant la copie doit produire un `.sig` à côté de l'installeur.

## Publier une nouvelle version

1. **Bumper la version** (strictement supérieure) dans les **4** emplacements — `scripts/release.ps1`
   vérifie leur cohérence et refuse de publier s'ils divergent :
   - `src-tauri/tauri.conf.json` (`version`)
   - `src-tauri/Cargo.toml` (`version`)
   - `package.json` (`version`)
   - `ui/src/main.ts` (constante `UI_BUILD`)

   Puis `npm install --package-lock-only` pour reporter la version dans `package-lock.json`, et
   `npm run build` (le TypeScript **n'est pas** compilé automatiquement par Tauri).

   ⚠️ **Ne jamais republier un numéro déjà distribué** : l'updater compare les versions, pas les
   binaires. Une seconde `0.35.0` ne pourrait pas atteindre les clients déjà en `0.35.0`.

   ⚠️ **Publier depuis `main`.** `scripts/release.ps1` commite sur la branche courante, mais **pousse
   `main`** et crée la release sur la tête de `main` (aucun `--target`) : lancé depuis une autre
   branche, il publie un binaire dont le code n'est pas dans le tag. Fusionne d'abord
   (`git switch main ; git merge --ff-only <branche>`), puis lance le script.

2. **Build signé** : `.\scripts\build-signed.ps1`

3. **Générer `latest.json`** (les URLs pointent vers la dernière release GitHub) :

   ```powershell
   node scripts/make-latest-json.mjs --repo julo0211/ghost-link --version <version> `
     --notes "Ce qui change" `
     --win-sig "src-tauri/target/release/bundle/nsis/ghost-link_<version>_x64-setup.exe.sig"
   ```

4. **Créer la release** pour le tag `v<version>`, en y joignant le `-setup.exe` **et** `latest.json` :

   ```powershell
   gh release create v<version> `
     "src-tauri/target/release/bundle/nsis/ghost-link_<version>_x64-setup.exe" `
     "latest.json" `
     --title "v<version>" --notes "Ce qui change"
   ```

Les apps installées détectent la nouvelle version, téléchargent depuis la release, **vérifient la
signature**, installent et redémarrent. (Sur GitHub, `latest.json` et l'installeur sont des *assets*
de release, pas des fichiers commités.)

### Avant chaque version : les avis de sécurité

`cargo audit` ne lit que la base RustSec. En décembre 2026, aucun des avis récents d'iroh, de noq, de lopdf
ni de frodo-kem n'y était, et il ne rattache plus Opus (`vendor/audiopus_sys`) à son origine. À relire à la
main, onglet « Security » de chaque dépôt :

- réseau : `n0-computer/iroh`, `n0-computer/noq`, et `quinn-rs/quinn` dont noq est dérivé ;
- fichiers et images : `zip-rs/zip2`, `J-F-Liu/lopdf`, `image-rs/image`, `etemesi254/zune-image` ;
- cryptographie : `RustCrypto/KEMs`, `RustCrypto/signatures`, `dalek-cryptography/curve25519-dalek` ;
- son et interface : `xiph/opus`, `tauri-apps/tauri`, `tauri-apps/plugins-workspace`.

Seule la dernière version mineure d'iroh reçoit des correctifs : rester en arrière, c'est rester exposé.

### Avant chaque version : la garde des dépendances

`cargo test --locked` (depuis `src-tauri`) avant de construire : la garde `garde_dependances.rs` y vérifie la
provenance, le fork d'Opus (seul, rattaché, d'empreinte fixée, réellement lié) et l'inventaire du code natif. Puis
`cargo check --offline --bins` dans `src-tauri/fuzz` : `cargo test` ne compile pas les cibles de fuzzing. Ce que
la garde vérifie exactement, et comment recalculer l'empreinte du fork après une mise à jour voulue :
`docs/securite/dependances-v1.md`.

## Pousser le code

```powershell
.\scripts\setup-github.ps1
```

Initialise le dépôt si besoin et pousse sur `git@github.com:julo0211/ghost-link.git` (via SSH).
Identité de commit neutre par défaut (pseudo + email `noreply`).

## Dépannage

- **`LNK1181: cannot open input file 'kernel32.lib'`** (ou `advapi32.lib`, `ntdll.lib`, même pour un
  programme minimal) : rien à voir avec le code.
  1. Une fenêtre « Visual Studio Installer » est-elle ouverte ? Elle touche au SDK Windows partagé :
     attendre sa fin, puis relancer.
  2. Sinon, vérifier le fichier précis : `Test-Path "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib"`.
     `False` = SDK abîmé (vu le 22/09/2026, `kernel32.lib` seul manquait) ; rustc écarte alors tout le SDK et
     le linker échoue sur la PREMIÈRE lib de sa liste, d'où un nom trompeur. Réparation (session
     administrateur) : `winsdksetup.exe /repair /quiet /norestart`, dont le chemin se lit dans
     `BundleCachePath` des clés Uninstall du Windows SDK (sur la machine de dev :
     `C:\ProgramData\Package Cache\{204d0387-6d9a-48cf-bb7d-93d49ec0141c}\winsdksetup.exe`).
     `winget repair` ne sait pas le faire.

- **L'application se ferme d'un coup, seulement sur un PC** (observateur d'événements : code `0xc0000409`, celui de
  tout arrêt immédiat, un `abort` de Rust compris) : un logiciel qui s'injecte dans les autres (surimpression de jeu,
  antivirus) peut ne pas supporter les protections de `src-tauri/.cargo/config.toml` (`docs/securite/dependances-v1.md`).
  Pour le savoir : retirer ce fichier le temps d'un `cargo tauri build --debug` (`build.rs` refuse, sans lui, une version à
  publier), et essayer cette version sur ce PC.

## Structure

```
ghost-link-rust/
├─ ui/
│  ├─ index.html                ← toute l'interface (vues, réglages, fenêtres, CSS)
│  ├─ src/                      ← TypeScript
│  └─ js/                       ← JavaScript compilé, committé (npm run build)
├─ tests-ui/                    ← tests de l'interface (npm test)
├─ docs/
│  ├─ maintenance.md            ← ce fichier
│  ├─ CHECKLIST-test-*.md       ← listes de contrôle à la main
│  ├─ securite/                 ← ce que chaque protection fait et ne fait pas
│  ├─ superpowers/              ← specs et plans
│  └─ plan-*.md                 ← anciens plans (chat vocal, groupes)
├─ scripts/
│  ├─ build-signed.ps1          ← build signé (demande le mot de passe)
│  ├─ release.ps1               ← publication en une commande
│  ├─ make-latest-json.mjs      ← génère le manifeste de mise à jour
│  └─ setup-github.ps1          ← init git + push (SSH)
└─ src-tauri/
   ├─ Cargo.toml · build.rs · tauri.conf.json · deny.toml · capabilities/ · icons/
   ├─ vendor/audiopus_sys/      ← fork : libopus compilée depuis les sources
   ├─ fuzz/                     ← cibles libFuzzer (crate à part)
   ├─ tests/fixtures/
   └─ src/
      ├─ main.rs                ← app Tauri : commandes, démarrage
      ├─ net.rs                 ← cœur réseau iroh (sessions, groupes, fichiers)
      ├─ crypto/                ← noyau crypto : coffre, identité, KEM, signatures, TPM, secours
      ├─ tunnel/                ← second tunnel : poignée de main, ratchet, cellules, appairage
      ├─ masque/                ← masque jetable du chat à deux
      ├─ audio.rs · video.rs · sysaudio.rs ← voix, partage d'écran natif, son du système
      ├─ meta.rs · zip_neutre.rs ← nettoyage des métadonnées avant envoi
      ├─ reencodage.rs · surface.rs ← images réécrites, marque « venu d'Internet »
      ├─ webview.rs · plantage.rs · fermeture.rs ← traces sur le disque, plantages, fermeture
      ├─ reglages.rs · machine.rs ← réglages de sécurité, vérification du PC
      ├─ selecteur.rs · profil.rs ← boîte de choix de fichier, dossiers de données
      └─ fuzz.rs · *_fuzz.rs · garde_*.rs · dossier_de_test.rs ← tests seulement
```
