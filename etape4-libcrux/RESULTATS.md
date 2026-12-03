# Étape 4 (suite) — ct-scan sur libcrux (Cryspen) : ML-KEM et ML-DSA

Analyse du 3 décembre 2026, rustc 1.100.1, cibles `x86_64` et `aarch64` (Linux), niveaux `3`, `s`, `z`.
Configuration : [`../ct-scan/exemples/libcrux.toml`](../ct-scan/exemples/libcrux.toml)
(périmètre : `libcrux-ml-kem`, `libcrux-ml-dsa`, `libcrux-intrinsics`, `libcrux-secrets` ; 8 exceptions).

`libcrux` est la bibliothèque cryptographique de **Cryspen**. Une partie de son code est
**vérifiée formellement** : le code Rust est traduit (outil *hax*) vers le langage de preuve F\*, et
on y prouve l'absence de panique et la conformité à la spécification. C'est pour ça que le code
source est rempli d'annotations `hax_lib::fstar!(…)`, `requires`, `ensures`. Le compilateur
Rust les ignore : ce ne sont **pas** des divisions exécutées, même quand on y lit `% 3329`.

Questions posées ici :
1. Une preuve formelle au niveau du **code source** protège-t-elle aussi du **code machine** produit
   par le compilateur ?
2. libcrux contient **trois implémentations** de chaque calcul (portable, AVX2, NEON) : sont-elles
   toutes propres ?

## Organisation

```
etape4-libcrux/
└── actuel/          harness pour libcrux-ml-kem 0.0.12 + libcrux-ml-dsa 0.0.12 (novembre 2026)
```

Un seul harness pour les deux crates : elles partagent `libcrux-sha3` et la même façon de faire.
Pas de dossier `historique/` (voir plus bas).

Les tests ont été **écrits avant le code** : un premier `cargo test` a échoué (31 erreurs, toutes
« fonction introuvable »), puis le code a été écrit jusqu'à ce que les 14 tests passent.

### Compiler les trois implémentations

Les fonctions de premier niveau (`mlkem768::encapsulate`, `ml_dsa_65::sign`…) choisissent **à
l'exécution** la meilleure implémentation pour le processeur. Mais seules celles activées à la
compilation existent : par défaut, uniquement la version portable. Le `Cargo.toml` du harness ajoute
donc, **selon la cible** :

```toml
[target.'cfg(target_arch = "x86_64")'.dependencies]
libcrux-ml-kem = { version = "=0.0.12", default-features = false, features = ["simd256"] }   # AVX2

[target.'cfg(target_arch = "aarch64")'.dependencies]
libcrux-ml-kem = { version = "=0.0.12", default-features = false, features = ["simd128"] }   # NEON
```

Le code machine contient alors les deux chemins (portable + vectoriel), et ct-scan analyse les deux.
On le voit dans les résultats : des suspects dans `…::neon::…`, `…::avx2::…` et `…::portable::…`.

## Vérification croisée entre implémentations

Les références sont **fips203 0.5.0** et **fips204 0.5.0** (IntegrityChain), en *dev-dependency* :
elles ne servent qu'aux tests, le scan ne les voit pas. Elles ont déjà été recoupées avec
RustCrypto (ml-kem 0.3.4, ml-dsa rc.3) aux étapes précédentes.

| Test | Résultat |
|---|---|
| ML-KEM 512 / 768 / 1024 : clé publique, chiffré et secret = fips203, octet pour octet | ✅ |
| ML-KEM-768 : secret = ml-kem 0.3.4 (`4ad52678…`) | ✅ **3 équipes, 1 résultat** |
| ML-DSA 44 / 65 / 87 : signature = fips204, octet pour octet | ✅ |
| ML-DSA-65 : empreinte = ml-dsa rc.3 (`15b6c9be19879503`) | ✅ **3 équipes, 1 résultat** |
| Chemin automatique (AVX2 sur ce processeur) = chemin `portable`, ML-KEM et ML-DSA | ✅ |
| Rejet implicite, clé de mauvaise taille, coefficients ≥ q refusés, signature altérée refusée | ✅ |

À noter : chez libcrux, `encapsulate` ne fait **pas** elle-même le contrôle « coefficients < q » de
FIPS 203 §7.2. C'est à l'appelant d'appeler `validate_public_key` avant, ce que fait le harness. Le
test `cle_coefficients_trop_grands` le vérifie.

## Résultats

| Version | x86 O3 | x86 Os | x86 Oz | ARM O3 | ARM Os | ARM Oz |
|---|---|---|---|---|---|---|
| 0.0.12, **sans exception** | 2 | 2 | 21 | 1 | 1 | 25 |
| 0.0.12, avec les 8 exceptions | **0** | **0** | **0** | **0** | **0** | **0** |

Chaque division a été examinée dans le code source, puis, quand le doute était permis, **dans le
code machine** avec `llvm-objdump`. La question à chaque fois : **qu'est-ce qui est divisé ?**

| Lieu | Code | Ce qui est divisé | Niveaux |
|---|---|---|---|
| ml-kem `sampling.rs:255` (bruit secret, η = 3) | `outcome_set / 6` | **compteur de boucle** 0, 6, 12, 18 | s, z |
| ml-kem `vector/portable/sampling.rs:10` | `a.len() / 3` | longueur (et A est publique) | z |
| ml-kem, `core/slice/iter.rs` (decaps AVX2) | `chunks_exact` | longueur ÷ 10 | z |
| ml-dsa `sample.rs:84` (`xy`) | `index / width` | position dans la matrice A | **3**, s, z |
| ml-dsa `simd/portable/sample.rs:23` | `randomness.len() / 3` | longueur (ExpandA, public) | z |
| ml-dsa `encoding/t1.rs:24` | bornes de `serialized[i*10..]` | longueur ; t1 est public | z |
| ml-dsa `helper.rs:75` dans `t1_deserialize` | `chunks_exact` | longueur ; t1 est public | z |
| ml-dsa `helper.rs:75` dans `gamma1_deserialize` | `chunks_exact(5)` / `(9)` | **longueur**, alors que le contenu (y) est secret | z |

### Le cas le plus instructif : le tirage du bruit secret (`sampling.rs:255`)

`sample_from_binomial_distribution_3` tire les petits coefficients **secrets** de ML-KEM-512.
Une division au milieu de cette fonction est exactement ce qu'on cherche. Mais :

```rust
for outcome_set in (0..24).step_by(6) {                         // 0, 6, 12, 18
    let outcome_1 = ((coin_toss_outcomes >> outcome_set) & 0x7) as i16;   // ← secret
    ...
    let offset = (outcome_set / 6) as usize;                    // ← ce qui est divisé
```

Dans le code machine (`-Oz`, `portable::generate_keypair::<2,…>`) :

| | Diviseur | Dividende |
|---|---|---|
| x86 | `push 0x6 ; pop r15` → 6 | `mov eax, edx ; cdq ; idiv r15d`, edx = valeur renvoyée par `StepBy::next` |
| ARM | `mov w20, #6` → 6 | `sdiv w8, w1, w20`, w1 = valeur renvoyée par `StepBy::next` |

Juste avant, le programme range en mémoire la structure de l'itérateur : `{début 0, fin 0x18 = 24,
pas − 1 = 5}`. Le dividende est donc bien le compteur. Le secret (`coin_toss_outcomes`, dans `ebp`
sur x86) n'entre jamais dans la division. **Sans danger**, mais à `-Oz` seulement : à O3, LLVM
remplace `/ 6` par une multiplication.

### Une exception qui demande des précautions : `gamma1_deserialize`

Cette fonction décode le **masque y** de la signature ML-DSA (ExpandMask, `sample.rs:406-422`), qui
est **secret**. La division qu'on y trouve vient de la macro de boucle `cloop!` (`helper.rs:75`), qui
appelle `chunks_exact(5)` : elle divise la **longueur** de la tranche (10 ou 18 octets, fixée par γ1),
pas ses octets. Vérifié à `-Oz` :

- x86 : `mov rax, rsi` (rsi = 2e argument = longueur de `serialized`) puis `push 5 ; pop rsi ; div rsi` ;
- ARM : `mov w9, #5 ; udiv x9, x1, x9` (x1 = longueur).

Une exception sur le seul nom `gamma1_deserialize` serait **dangereuse** : une vraie division sur y
inlinée dans cette fonction serait masquée elle aussi. L'exception exige donc **en plus** le fichier
`helper.rs`, qui ne contient que des macros de boucle.

### Toutes les divisions, de toute sorte

ct-scan ne cherche que les divisions entières scalaires (`div`, `idiv`, `udiv`, `sdiv`). Pour
vérifier qu'aucune autre forme ne se cache dans le code vectoriel, on a compté **toutes** les
instructions dont le nom contient « div » dans les `.rlib` de libcrux : il n'y a que des divisions
entières scalaires. Aucune division vectorielle ou flottante (`vdivps`, `fdiv`…).

Les divisions « hors périmètre » (18 à 19 par configuration Oz) sont toutes dans `libcrux-sha3`
(Keccak : longueur ÷ taille de bloc 72 / 104 / 136 / 144 / 168) et `libcrux-traits`.

### Pourquoi pas de témoin historique

| Version | Date | Constat |
|---|---|---|
| libcrux-ml-kem 0.0.2-alpha.1 | juil. 2024 | 1re version publiée. Seul `% 3329` sur un coefficient : `deserialize_to_reduced_ring_element`, documentée par les auteurs « *Only use with public values* » (lecture de la clé publique) |
| libcrux-ml-kem 0.0.2-beta.3 → 0.0.12 | 2025-2026 | ce module a disparu ; mêmes divisions publiques qu'aujourd'hui |
| libcrux-ml-dsa 0.0.3 (*yanked*) → 0.0.12 | sept. 2025-2026 | mêmes divisions publiques qu'aujourd'hui (`xy`, longueurs) |

**KyberSlash** a été rendu public fin 2023, plusieurs mois **avant** la première publication de
`libcrux-ml-kem` sur crates.io (juillet 2024). Ce qui a pu exister avant dans le dépôt de libcrux
n'est pas sur crates.io, et n'a pas été étudié ici. Aucune version publiée n'est vulnérable : il n'y
a pas de témoin à reproduire.

## Pour la phase 2 (branchements, accès mémoire)

- `rej_sample` (ML-KEM) et `rejection_sample_less_than_field_modulus` (ML-DSA) : `if d < q`, sur
  des données **publiques** (matrice A issue de rho). Attendu.
- libcrux a un mécanisme maison pour la phase 2 : la crate **`libcrux-secrets`** fournit des types
  « entier secret » (`U8`, `I16`…) et la feature `check-secret-independence`, qui fait vérifier par le
  **compilateur Rust** que les secrets ne servent ni de condition, ni d'indice de tableau, ni
  d'opérande de division ou de modulo (sa documentation : *« does it use non-constant-time operations
  like division or modulus? »*). Chaque `declassify()` marque un endroit où le programmeur décide
  qu'une valeur devient publique (on voit `ct_declassify` dans `simd/portable/sample.rs`).
- **Utile pour l'étape 6** : avec `--cfg valgrind_ct_test`, la même crate marque les secrets pour
  **Valgrind** (`classify` = « non initialisé », `declassify` = « initialisé ») ; memcheck signale
  alors tout branchement ou accès mémoire qui dépend d'un secret. C'est exactement la méthode prévue
  pour la phase 2, déjà intégrée par les auteurs.

## Ce qu'il faut retenir

1. **libcrux 0.0.12 : aucune division sur un secret**, dans les 6 configurations, sur les chemins
   portable **et** vectoriels (AVX2, NEON). Les 8 exceptions sont toutes vérifiées, la plupart dans
   le code machine.
2. **Une preuve formelle sur le source ne dit rien du code machine** : à `-Oz`, le compilateur
   produit bien des instructions `div` dans du code prouvé. Ici elles sont sans danger (compteurs,
   longueurs), mais il a fallu les vérifier une par une, ce que la preuve ne fait pas pour nous.
3. **Une fonction peut manipuler un secret ET contenir une division sans fuite** (`gamma1_deserialize`) :
   il faut savoir quel **opérande** est secret, pas seulement quelle fonction. D'où des exceptions
   aussi étroites que possible (fonction **et** fichier).
4. **Trois équipes, un seul résultat** : RustCrypto, IntegrityChain et Cryspen donnent les mêmes
   octets pour ML-KEM et pour ML-DSA.

## Pour reproduire

```bash
(cd etape4-libcrux/actuel && cargo test --release)   # 14 tests
cd ct-scan
bash scan-matrice.sh ../etape4-libcrux/actuel exemples/libcrux.toml
bash scan-matrice.sh ../etape4-libcrux/actuel exemples/libcrux.toml --verbeux   # voir public / hors périmètre
```
