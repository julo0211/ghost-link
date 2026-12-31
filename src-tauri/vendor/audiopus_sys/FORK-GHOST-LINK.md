# Fork local d'audiopus_sys 0.1.8 (ghost link)

Copie de la crate `audiopus_sys` 0.1.8 de crates.io (somme du paquet d'origine :
`927791de46f70facea982dbfaf19719a41ce6064443403be631a85de6a58fff9`), modifiee pour que, sous
Windows/MSVC, libopus soit COMPILEE DEPUIS LES SOURCES C embarquees (`opus/`) au lieu d'etre liee
depuis la bibliotheque precompilee livree dans la crate (`msvc/x64/opus.lib`, provenance inconnue).

Differences avec la crate d'origine, et seulement celles-ci :

1. Dossier `msvc/` SUPPRIME (opus.lib, libopus.lib, opus.dll, opus.exp, x86 et x64).
2. `.cargo-ok` (marqueur du cache cargo) supprime.
3. `Cargo.toml` : dependance de compilation `cc = "1.1"` ajoutee. Nom, version (0.1.8), features
   et absence de champ `links` inchanges, pour que `[patch.crates-io]` s'applique.
4. `build.rs` : branche `cfg(all(windows, target_env = "msvc"))` reecrite (compilation par `cc`,
   liste des fichiers lue dans `opus/*_sources.mk`) ; refus de `LIBOPUS_LIB_DIR`/`OPUS_LIB_DIR`
   sous MSVC ; feature `dynamic` remplacee par une liaison statique avec avertissement. Les
   branches Unix/MinGW sont celles d'origine, a l'identique.
5. Ce fichier.

`build.rs` est en fins de ligne LF, comme l'original : hors de la branche MSVC, `diff` contre le
`build.rs` de la 0.1.8 ne montre que des ajouts (en-tete, `cfg_attr` sur `rustc_linking_word`).
`Cargo.toml.orig` (copie informative faite par `cargo package`, ignoree par cargo) est laisse
tel quel : il ne mentionne pas `cc`.

Attention a l'ajout dans git : le `.gitignore` propre a Opus (`opus/.gitignore`, motifs
`config.h` et `Makefile`) fait ignorer deux fichiers du fork, `opus/win32/config.h` et
`opus/celt/dump_modes/Makefile` (aucun n'est compile). `git add -A` les laisse de cote sans
rien dire ; les ajouter avec `git add -f` pour que le dossier committe reste identique au fork.

`src/lib.rs` (liaisons) et `opus/` (sources C d'Opus) sont ceux de la 0.1.8, octet pour octet.
Le build.rs d'origine, pour comparaison : celui d'audiopus_sys 0.1.8 sur crates.io (somme du
paquet ci-dessus).

Variable d'environnement de compilation `AUDIOPUS_SYS_SIMD` : `sse2` (defaut sur x86_64), `c`,
`rtcd`. Voir l'en-tete de `build.rs`.

Licences : la crate est sous licence ISC (`LICENSE.md`) ; Opus sous BSD 3 clauses
(`opus/COPYING`), avec les declarations de brevets de `opus/LICENSE_PLEASE_READ.txt`.

Retirés aussi à l'intégration : `.gitignore` et `opus/.gitignore`. Ils auraient fait ignorer en silence deux
fichiers du dossier (`opus/win32/config.h`, `opus/celt/dump_modes/Makefile`, non compilés) par `git add -A`.
