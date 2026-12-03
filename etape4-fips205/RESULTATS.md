# Étape 4 (suite) — ct-scan sur fips205 (IntegrityChain)

Analyse du 3 décembre 2026, rustc 1.100.1, cibles `x86_64` et `aarch64` (Linux), niveaux `3`, `s`, `z`.
Configuration : [`../ct-scan/exemples/fips205.toml`](../ct-scan/exemples/fips205.toml) (périmètre : `fips205`, **aucune exception**).

`fips205` implémente **SLH-DSA** (ex-SPHINCS+), la troisième norme post-quantique du NIST. Elle
vient de la même équipe que `fips203` et `fips204`. À la différence de ML-KEM et ML-DSA, SLH-DSA est
**à base de hachage** : pas de polynômes, pas de modulo q, presque aucune arithmétique. Une
signature, ce sont des milliers d'appels à SHA-2 ou SHAKE organisés en arbres (WOTS+, XMSS, FORS).
Dépendances : `sha2`, `sha3`, `zeroize`, `rand_core`.

## Organisation

```
etape4-fips205/
└── actuel/          harness pour fips205 0.5.0 (octobre 2026), les 12 jeux de paramètres
```

Pas de dossier `historique/` : il n'existe pas de version vulnérable à reproduire (voir plus bas).

Les tests ont été **écrits avant le code** : un premier `cargo test` a échoué (18 erreurs, toutes
« fonction introuvable »), puis le code a été écrit jusqu'à ce que les 7 tests passent.

Le harness exporte `harness_slhdsa_<jeu>_sign(graine, msg, out)` pour les 12 jeux (SHA2 / SHAKE ×
128 / 192 / 256 × `s` « petite signature » / `f` « rapide »). La graine de 96 octets est découpée en
sk_seed, sk_prf et pk_seed, dont la taille N vaut 16, 24 ou 32 selon le niveau.

### Un générateur aléatoire qui refuse de servir

fips205 exige un générateur aléatoire en argument de `try_sign_with_rng`, même en mode
déterministe (`hedged = false`, où FIPS 205 prend `opt_rand = PK.seed`). Le harness lui passe
`AleaInterdit`, qui renvoie **toujours une erreur**. Comme la signature réussit, on a la preuve
qu'aucun aléa n'est utilisé et que le résultat est entièrement déterminé par la graine.

## Vérification croisée entre implémentations

La référence est **`slh-dsa` 0.2.0-rc.5 (RustCrypto)**, déclarée en *dev-dependency*. Elle n'est
compilée que pour `cargo test`. `scan-matrice.sh` utilise `cargo build --lib`, qui l'ignore, donc
elle ne fausse pas l'analyse. Cette fois, le test compare les **signatures entières**, et non une
empreinte recopiée à la main :

| Jeu de paramètres | fips205 0.5.0 = slh-dsa rc.5 ? |
|---|---|
| SLH-DSA-SHA2-128s (N = 16) | ✅ octet pour octet |
| SLH-DSA-SHA2-192f (N = 24, variante SHA-512) | ✅ |
| SLH-DSA-SHAKE-256f (N = 32) | ✅ |

Les tailles des 12 signatures correspondent au tableau 2 de FIPS 205 (de 7 856 à 49 856 octets).

## Résultats

| Version | x86 O3 | x86 Os | x86 Oz | ARM O3 | ARM Os | ARM Oz |
|---|---|---|---|---|---|---|
| **0.5.0 (actuelle)** | 0 | 0 | 0 | 0 | 0 | 0 |

**Aucune exception n'a été nécessaire.** C'est une première dans ce projet. Les 7 à 11 divisions
classées « hors périmètre » par configuration sont toutes dans `block-buffer` / `sha3` (longueur
d'une entrée de hachage ÷ taille de bloc) ou dans `core` (`ChunksMut::size` et apparentés, appelés
par `sha2` / `sha3` : fips205 n'appelle jamais `chunks`).

### Vérification indépendante de ct-scan

Un « 0 » peut aussi venir d'un périmètre mal réglé. On a donc compté directement, avec
`llvm-objdump`, les instructions de division dans les fonctions `fips205::` :

| Configuration | Fonctions `fips205::` | Divisions dedans |
|---|---|---|
| x86 O3 | 545 | 0 |
| x86 Oz | 585 | 0 |
| ARM O3 | 545 | 0 |
| ARM Oz | 593 | 0 |

Attention, piège rencontré : par défaut `llvm-objdump` affiche le x86 en syntaxe **AT&T**, où une
division s'écrit `divq` ou `idivl`. Il faut `--x86-asm-syntax=intel` pour retrouver `div` / `idiv`.
Sinon, une recherche de `div` sur x86 ne trouve rien et on croit à tort que tout est propre.

### Pourquoi pas de témoin historique

| Version | Date | Divisions dans le code |
|---|---|---|
| 0.1.0 | déc. 2023 | aucune, la crate ne contient que `lib.rs` (réservation du nom) |
| 0.1.1, 0.1.2 | fév.–mars 2024 | `/ 2`, `% 2`, `% 2^HP` sur des indices d'arbre ; constantes (`H / D`, `(x + 7) / 8`) |
| 0.4.0, 0.4.1 | oct.–déc. 2024 | idem |
| 0.5.0 | oct. 2026 | idem, avec `div_ceil` sur des constantes |

Une division par une puissance de 2 devient un décalage (`>>`) ou un masque (`&`), jamais une
instruction `div`. Et surtout, les valeurs divisées (indices d'arbre et de feuille) sont
**publiques** dans SLH-DSA, puisque la signature les révèle. Il n'y a jamais eu de division sur
un secret à trouver.

## Pour la phase 2 (branchements)

- `fors.rs` : `if ((indices[i] >> j) % 2) == 0` choisit le côté du chemin d'authentification. Les
  `indices` viennent du condensé du message, qui est **public** : ce branchement est attendu et
  sans danger.
- Les chaînes WOTS+ ont une longueur qui dépend des chiffres du condensé, eux aussi **publics**.
  C'est le fonctionnement normal du schéma. La documentation de fips205 0.5.0 le dit : « every
  signature makes the same number of hash calls ».
- Les données vraiment secrètes (sk_seed, sk_prf) ne passent que dans les fonctions de hachage.
  Leur temps constant relève de `sha2` / `sha3`.

## Ce qu'il faut retenir

1. **fips205 0.5.0 : aucune division**, dans les 6 configurations et sans aucune exception. La même
   signature que slh-dsa (RustCrypto) sur 3 jeux de paramètres.
2. **Le type de schéma compte** : un schéma à base de hachage n'offre presque aucune prise à ce
   type de faille. Le risque se déplace vers les bibliothèques de hachage et vers les branchements.
3. **Un résultat vide se vérifie aussi** : on a confirmé dans le code machine que les fonctions de
   la crate sont bien analysées et qu'elles ne contiennent réellement aucune division.

## Pour reproduire

```bash
(cd etape4-fips205/actuel && cargo test --release)   # 7 tests (~17 s : SLH-DSA « s » est lent)
cd ct-scan
bash scan-matrice.sh ../etape4-fips205/actuel exemples/fips205.toml
bash scan-matrice.sh ../etape4-fips205/actuel exemples/fips205.toml --verbeux   # voir les « hors périmètre »
```
