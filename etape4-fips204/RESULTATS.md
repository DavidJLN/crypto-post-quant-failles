# Étape 4 (suite) — ct-scan sur fips204 (IntegrityChain)

Analyse du 3 décembre 2026, rustc 1.100.1, cibles `x86_64` et `aarch64` (Linux), niveaux `3`, `s`, `z`.
Configuration : [`../ct-scan/exemples/fips204.toml`](../ct-scan/exemples/fips204.toml) (périmètre : `fips204`).

`fips204` est une **deuxième implémentation** de ML-DSA, par la même équipe que `fips203`. C'est la
cible la plus intéressante de l'étape 4 : c'est le **même algorithme** que celui de la faille
d'origine (GHSA-hcp2-x6j4-29j7, division dans `decompose` de `ml-dsa`, étape 2). Toute
l'arithmétique est dans la crate. Seules dépendances : `sha3`, `zeroize`, `rand_core`. Pas de
`subtle` : la crate fait ses sélections en temps constant elle-même, avec des masques.

## Organisation

```
etape4-fips204/
├── actuel/          harness pour fips204 0.5.0 (octobre 2026)
└── historique/      harness pour l'API 0.1.x, partagé par :
    ├── vuln/        fips204 0.1.0 (décembre 2023)
    └── fixed/       fips204 0.1.1 (mars 2024)
```

Les tests de chaque harness ont été **écrits avant le code**. On les a lancés une première fois pour
les voir échouer (fonctions introuvables), puis on a écrit le code jusqu'à ce qu'ils passent.

Les harness exportent **les mêmes fonctions** que celui de l'étape 2 :
`harness_mldsa{44,65,87}_sign(seed, msg, out)` (signature déterministe, contexte vide).

Particularité de `historique/` : en 0.1.0 une signature est une structure `Signature`, et à partir
de 0.1.1 un simple tableau d'octets. Le fichier partagé choisit la bonne écriture avec
`#[cfg(feature = "signature-struct")]`. Cette feature n'est activée que dans `vuln/Cargo.toml`.

## Vérification croisée entre implémentations

Graine `[42; 32]`, message `[7; 64]`, contexte vide, aléa nul (variante déterministe), ML-DSA-65.
Empreinte de la signature (`h = h·31 + octet`, même calcul qu'à l'étape 2) :

| Implémentation | Version du standard | Empreinte |
|---|---|---|
| fips204 0.1.0 / 0.1.1 (IntegrityChain) | brouillon FIPS 204 (2023) | `43353282574102c0` |
| ml-dsa 0.1.0-rc.3 (RustCrypto) | FIPS 204 final (2024) | `15b6c9be19879503` |
| fips204 0.5.0 (IntegrityChain) | FIPS 204 final (2024) | `15b6c9be19879503` |

Deux équipes, deux codes, **la même signature octet pour octet**. Le test `meme_signature_que_ml_dsa`
d'`actuel/harness.rs` vérifie cet accord automatiquement. 0.1.0 et 0.1.1 donnent aussi la même
signature : la correction de `decompose` change le calcul, pas le résultat.

## Résultats

Nombre de **suspects** (après exceptions) :

| Version | x86 O3 | x86 Os | x86 Oz | ARM O3 | ARM Os | ARM Oz |
|---|---|---|---|---|---|---|
| 0.1.0 | **1** | **1** | **12** | **1** | **1** | **11** |
| 0.1.1 | 3 (*) | 3 (*) | **1** + 3 (*) | 3 (*) | 3 (*) | **1** + 5 (*) |
| **0.5.0 (actuelle)** | 0 | 0 | 0 | 0 | 0 | 0 |

En gras, de vraies divisions sur des secrets. (*) Faux positifs, à savoir `(Q−1)/(2γ2)` dans
`sign_finish`, vérifiés dans le code machine (voir plus bas).

### fips204 0.5.0 : aucune division sur un secret

`decompose` reprend l'astuce de l'implémentation de référence (pqcrystals) : une multiplication
suivie d'un décalage, et des masques à la place des `if`.

```rust
// fips204 0.5.0, src/high_low.rs:79-81 (ML-DSA-44)
xr1 = (rp + 127) >> 7;
xr1 = (xr1 * 11275 + (1 << 23)) >> 24;
xr1 ^= ((43 - xr1) >> 31) & xr1;
```

Seules restent des divisions sur des données publiques, écartées après vérification :

| Où | Ce qui est divisé |
|---|---|
| `w1_encode` (encodings.rs:347), **à tous les niveaux** | `(Q − 1) / (2·γ2)` : constante ÷ paramètre public |
| ARM Oz : `OUTLINED_FUNCTION_5` | la même division, sortie par le compilateur (vérifié : `mov #8380416 ; sdiv`, appelée seulement par `w1_encode::<4/6/8>`) |
| `block-buffer` `split_blocks`, `to_blocks_mut` | **longueur** des entrées de SHAKE ÷ taille de bloc |

Pourquoi `w1_encode` garde une vraie `idiv` même en O3 : `gamma2` y est un **argument** de la
fonction, pas un paramètre constant (`const`) comme `K`. LLVM ne voit jamais sa valeur, il ne peut
donc pas remplacer la division par une multiplication. Ce n'est pas dangereux, car la durée ne
révèle que le jeu de paramètres, que tout le monde connaît. Une amélioration mineure serait d'en
faire une constante.

Comme pour fips203, les `%` de `gen_zeta_table_mont` (helpers.rs:177-178) sont dans une `const fn`.
Ils sont calculés à la compilation et absents du binaire.

### fips204 0.1.0 : le même défaut que ml-dsa rc.2, en pire

```rust
// fips204 0.1.0, src/high_low.rs:30-46
pub(crate) fn decompose<const GAMMA2: usize>(r: Zq, r1: &mut Zq, r0: &mut Zq) {
    let rp = r.rem_euclid(QI); // TODO: Sensitive -- reduce_q32(r);
    *r0 = mod_pm(rp, 2 * GAMMA2 as u32);
    if (rp - *r0) == (QU as i32 - 1) {
        ...
    } else {
        *r1 = (rp - *r0) / (2 * GAMMA2 as i32);   // ligne 43
    }
}
```

L'auteur l'avait noté lui-même (`TODO: Sensitive`). Toutes les divisions trouvées portent sur des
**secrets** :

| Où | Données divisées | Niveaux |
|---|---|---|
| `mod_pm` (helpers.rs:68-70) | coefficients de w = A·y (decompose), de t (power2round → t0, clé secrète), de z / r0 / c·t0 (infinity_norm) | **O3**, Os, Oz |
| `decompose` (high_low.rs:32, 43) | coefficients de w = A·y | Oz |
| `infinity_norm` (rem_euclid par q) | z, r0, c·t0 des candidats, **y compris ceux qui seront rejetés** | Oz |
| `coef_from_half_byte` (conversion.rs:61, `b % 5`) | demi-octets de SHAKE(ρ′), qui produisent les **secrets s1, s2** | Oz |

Seul cas public, mis en exception : `use_hint`. Il ne sert qu'à la **vérification**, sur la
signature et la clé publique.

**Pourquoi c'est pire que ml-dsa rc.2** : là-bas, il fallait `opt-level=z` pour voir la division.
Ici, `mod_pm(m, a)` reçoit son diviseur `a` en **argument**, avec trois valeurs différentes selon
l'appelant (q, 2^13, 2γ2). La fonction n'est pas inlinée, donc LLVM ne connaît jamais le
diviseur, et **la division reste même en O3**, l'optimisation par défaut de `cargo build --release`.

À relativiser : c'était la toute première version publiée (sur le brouillon du standard), et elle a
été remplacée deux mois et demi plus tard. C'est un **témoin** pour ct-scan, pas une faille à
signaler aujourd'hui.

### fips204 0.1.1 : decompose corrigé, le reste par étapes

`decompose` et `mod_pm` ne divisent plus. Il reste :

- **`coef_from_half_byte_vt`** (conversion.rs:70) : `b % 5`, toujours sur les secrets s1/s2, en Oz.
  L'auteur l'annonce par le suffixe `_vt` (*variable time*). En 0.1.2, le calcul est réécrit
  `((b·16)/5) >> 4`, mais il **divise toujours** par 5. C'est en **0.2.0** (mai 2024) que la crate
  passe à Barrett (`M5 = 2^24/5 + 1`, multiplication puis décalage).
- **`sign_finish`** (ml_dsa.rs:175) : `(Q − 1) / (2·γ2)`, la même division publique que `w1_encode`.
  Sur ARM, le DWARF l'attribue à tort à `core/src/result.rs:2176` (O3/Os) ou à `ml_dsa.rs:153` (Oz,
  une ligne sans division). `llvm-objdump` montre dans les 9 cas `mov w8, #8380416 ; sdiv w8, w8, w9`.
  Ces divisions sont dans **notre** rlib de harness, pas dans celle de fips204 : `sign_finish` est
  générique sur le type du générateur aléatoire (`Rejoueur`), donc compilée chez l'appelant.
- ARM Oz : `OUTLINED_FUNCTION_9` (appelée seulement par `verify_finish::<4/6/8>`) et
  `OUTLINED_FUNCTION_15` (appelée seulement par `w1_encode::<4/6/8>`). C'est la même division
  publique (vérifié objet par objet : **chaque `.o` numérote ses `OUTLINED_FUNCTION` à partir de 0**,
  il faut donc chercher les appelants dans le même objet).

**Pourquoi pas d'exception pour `sign_finish`** : cette fonction contient toute la boucle de
signature. Une exception sur son nom masquerait aussi une vraie faille inlinée dedans, comme
`decompose` en 0.1.0. Il faudrait une exception **par numéro de ligne**. L'exception `verify_finish`,
elle, est sûre : la vérification ne manipule que des données publiques.

**Mise à jour (étape 5).** ct-scan sait maintenant faire des exceptions par ligne :
- **x86** : `lignes = [175]` dans `fips204-0.1.1/src/ml_dsa.rs` écarte la division dans les 3
  configurations ;
- **ARM, `-Oz`** : `OUTLINED_FUNCTION_9` (appelée seulement par `verify_finish`) et
  `OUTLINED_FUNCTION_15` (appelée seulement par `w1_encode`) ont chacune leur exception, après
  vérification du corps (`mov #8380416 ; sdiv`) et des appelants dans le même objet ;
- **ARM, `sign_finish`** : **pas d'exception**. La division `(Q−1)/(2γ2)` ne dépend pas de la boucle,
  donc le compilateur la calcule une seule fois avant la boucle. Le DWARF l'attribue alors à une ligne
  d'avant la boucle :

| Niveau | Ligne indiquée par le DWARF | Ce qu'il y a à cette ligne |
|---|---|---|
| O3 | `result.rs:2176` ← `ml_dsa.rs:159` | `expand_mask(gamma1, &rho_prime, k)?` (rho_prime est **secret**) |
| Os | `result.rs`, sans numéro | — |
| Oz | `ml_dsa.rs:153` | `let mut c_tilde = [0u8; LAMBDA_DIV4];` |

  Le code machine (vérifié avec `llvm-objdump`) est bien `mov #8380416 ; lsl (γ2 << 1) ; sdiv`. Mais
  exempter la ligne 159 cacherait aussi tout ce qui serait inliné depuis `expand_mask`, qui manipule
  un secret. On garde donc ces 3 suspects par configuration ARM, vérifiés à la main.

Bilan pour 0.1.1, suspects x86 / ARM : O3 0 / 3, Os 0 / 3, Oz 1 / 4. Il reste `b % 5`
(`conversion.rs:70`, vraie faute de cette version, corrigée en 0.2.0) et, sur ARM, la division
déplacée.

## Ce qu'il faut retenir

1. **fips204 0.5.0 : aucune division matérielle sur des secrets**, dans les 6 configurations, et la
   même signature que ml-dsa rc.3. Cela ne dit rien des branchements ni des accès mémoire (phase 2).
2. **Le défaut historique de ml-dsa existait aussi chez IntegrityChain** (0.1.0, décembre 2023),
   et il était visible **dès O3**. Ce n'est pas une coïncidence : FIPS 204 écrit `decompose` avec un
   `mod` et une division, et une transcription littérale du standard produit ce défaut.
3. **Un diviseur passé en argument reste une vraie division**, même en O3, tant que la fonction
   n'est pas inlinée (`mod_pm` en 0.1.0, `w1_encode` en 0.5.0). Le danger dépend de ce qui est
   divisé (des secrets dans le premier cas, des constantes publiques dans le second).
4. **Les numéros de ligne du DWARF peuvent mentir** quand le compilateur déplace un calcul (ici,
   hors de la boucle). En cas de doute, il faut lire le code machine.
5. **ct-scan avait besoin d'exceptions par ligne** : c'est fait à l'étape 5. Elles règlent le cas x86,
   mais pas le calcul déplacé sur ARM, où la « bonne » ligne n'existe plus dans le DWARF.

## Pour reproduire

```bash
(cd etape4-fips204/actuel && cargo test --release)            # 6 tests, dont l'accord avec ml-dsa
(cd etape4-fips204/historique/vuln && cargo test --release)   # 6 tests
(cd etape4-fips204/historique/fixed && cargo test --release)  # 6 tests
cd ct-scan
bash scan-matrice.sh ../etape4-fips204/actuel exemples/fips204.toml
bash non-regression.sh                                        # 11 harness
```
