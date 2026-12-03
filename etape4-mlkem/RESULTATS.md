# Étape 4 — ct-scan sur ml-kem (FIPS 203)

Analyse du 2 décembre 2026, rustc 1.100.1, cibles `x86_64-unknown-linux-gnu` et
`aarch64-unknown-linux-gnu`, niveaux d'optimisation `3`, `s`, `z`.
Configuration : [`../ct-scan/exemples/ml-kem.toml`](../ct-scan/exemples/ml-kem.toml).

## Organisation

```
etape4-mlkem/
├── actuel/              harness pour ml-kem 0.3.4 (dernière version, octobre 2026)
└── historique/          harness pour l'API 0.1.x, partagé par :
    ├── vuln/            ml-kem 0.1.0  (avril 2024, RETIRÉE de crates.io)
    └── fixed/           ml-kem 0.1.1  (juin 2024, « Fix potential Kyberslash attack »)
```

Chaque harness exporte, pour ML-KEM-512, 768 et 1024, trois fonctions : `keygen`, `encaps`,
`decaps`. Les tests (`cargo test`) vérifient qu'un secret encapsulé est bien retrouvé.

## Résultats

Nombre de **suspects** (après exceptions) :

| Version | x86 O3 | x86 Os | x86 Oz | ARM O3 | ARM Os | ARM Oz |
|---|---|---|---|---|---|---|
| 0.1.0 (vulnérable) | 0 | 0 | **1** | 0 | 0 | **2** |
| 0.1.1 (corrigée) | 0 | 0 | 0 | 0 | 0 | 0 |
| 0.3.4 (actuelle) | 0 | 0 | 0 | 0 | 0 | 0 |

### La faille de la 0.1.0

```rust
// ml-kem 0.1.0, src/compress.rs:34 — Compress_d(x) = round(2^d · x / q)
let y = ((x << D::USIZE) + Q_HALF) / FieldElement::Q32;
```

`x` est un coefficient d'un polynôme qui dépend du secret : pendant `decaps`, le message déchiffré
est re-chiffré, et c'est ce chiffrement qui appelle `compress`. Une division matérielle dont la durée
dépend de `x` donne donc une information sur le secret. C'est le mécanisme de **KyberSlash**
(Bernstein et al., 2024), qui a permis de retrouver des clés Kyber dans plusieurs implémentations.

La 0.1.1 remplace la division par `(… * DIV_MUL) >> DIV_SHIFT` (multiplication par une approximation
de 1/q, puis décalage). La 0.3.4 a gardé cette technique.

Ce que montre ct-scan :

- **x86_64, Oz** : `div ecx` à `compress.rs:34`, dans les 5 instances `compress::<1/4/5/10/11>`.
- **aarch64, Oz** : `udiv` à `compress.rs:34` dans `compress::<11>`, **et** une autre dans
  `OUTLINED_FUNCTION_11`. À `opt-level=z`, le compilateur ARM repère des morceaux de code identiques
  et les regroupe dans une fonction partagée sans nom source (*machine outliner*), pour gagner de la
  place. Le DWARF ne donne alors que le fichier (`compress.rs`), sans ligne. Une analyse du code
  source, ou des seuls noms de fonctions, ne verrait pas qu'une division se trouve là.
- **O3 et Os** : aucune division. `q = 3329` est une constante, et LLVM remplace alors la division
  par une multiplication. **La faille dépend donc des options de compilation**, exactement comme pour
  ml-dsa à l'étape 2.

Empreintes des tests (`cargo test -- --nocapture`, ML-KEM-768, graine `[7; 64]`, m `[42; 32]`) :
0.1.0 et 0.1.1 donnent `1f e0 35 17…`, la 0.3.4 donne `4a d5 26 78…`. La différence est normale : la
0.1.x suit le **brouillon** FIPS 203 (août 2023), la 0.3.4 le standard final (août 2024).

## Faux positifs écartés (exceptions « public »)

Chacun a été vérifié dans le code source avant d'être ajouté à la configuration.

| Où | Ce qui est divisé | Versions |
|---|---|---|
| `core/src/slice/iter.rs` (`chunks`, `chunks_exact`) | longueur d'un tableau ÷ taille de bloc. Appelants : `byte_encode`/`byte_decode` de module-lattice (256 ÷ pas constant), `rej_uniform` de ml-kem (tampon SHAKE ÷ 3) | 0.3.4 |
| `core/src/iter/adapters/step_by.rs` | NTT : `(0..256).step_by(2 * len)`, compteur de boucle | 0.1.x |
| `block-buffer` `split_blocks` | SHA3-512 : longueur de l'entrée (fixe) ÷ 72 | 0.1.x |

Reste « hors périmètre » : SHA-3 / SHAKE / Keccak (divisions de longueurs de tampon).

## Ce qu'il faut retenir

1. **ct-scan fonctionne sur une deuxième faille réelle**, découverte indépendamment de nous. Il ne
   s'agit plus seulement de retrouver la faille ml-dsa qui a servi à le concevoir.
2. **ml-kem 0.3.4 : aucune division matérielle sur des secrets**, dans aucune des 6 configurations.
   Cela ne prouve PAS que la bibliothèque est en temps constant : ct-scan ne regarde pas encore les
   branchements ni les accès mémoire (phase 2).
3. En 0.3, l'arithmétique est sortie dans la crate **`module-lattice`**, partagée avec ml-dsa : il
   faut l'inclure dans le périmètre, sinon on n'analyse plus rien d'intéressant.
4. Une version **retirée** (*yanked*) de crates.io reste utilisable : `cargo update -p ml-kem --precise 0.1.0`.
   C'est ce que fait `historique/vuln`, dont le `Cargo.lock` doit être conservé.

## Points à examiner en phase 2 (branchements)

- `rej_uniform` (algebra.rs:68 et 73) : `if d1 < Q` est un branchement qui dépend des données. Ici ce
  n'est pas grave, car la matrice A est dérivée de ρ, qui est **public**. Mais un outil de
  branchements le signalera : il faudra une exception argumentée.
- `decapsulate` : la comparaison du chiffré recalculé (`ct_eq`) et le choix du secret (`ct_select`)
  passent par `ctutils`. Il faudra vérifier que le code machine ne contient pas de branchement à cet endroit.
