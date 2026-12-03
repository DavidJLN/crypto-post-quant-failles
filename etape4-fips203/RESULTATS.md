# Étape 4 (suite) — ct-scan sur fips203 (IntegrityChain)

Analyse du 2 décembre 2026, rustc 1.100.1, cibles `x86_64` et `aarch64` (Linux), niveaux `3`, `s`, `z`.
Configuration : [`../ct-scan/exemples/fips203.toml`](../ct-scan/exemples/fips203.toml) (périmètre : `fips203`, `subtle`).

`fips203` est une **deuxième implémentation** de ML-KEM, écrite par une autre équipe que `ml-kem`
(RustCrypto). Toute l'arithmétique est dans la crate elle-même. Seules dépendances : `sha3`, `subtle`
(comparaisons en temps constant), `zeroize` et `rand_core`.

## Organisation

```
etape4-fips203/
├── actuel/          harness pour fips203 0.5.0 (octobre 2026)
└── historique/      harness pour l'API 0.1.x (suffixe _vt), partagé par :
    ├── vuln/        fips203 0.1.1 (janvier 2024)
    └── fixed/       fips203 0.1.2 (février 2024)
```

Les tests de chaque harness ont été **écrits avant le code**. On les a lancés une première fois pour
les voir échouer (fonctions introuvables), puis on a écrit le code jusqu'à ce qu'ils passent.

## Vérification croisée entre implémentations

Même graine (`[7; 64]`), même aléa (`[42; 32]`), ML-KEM-768. Premiers octets du secret partagé :

| Implémentation | Version du standard | Secret partagé |
|---|---|---|
| ml-kem 0.1.0 / 0.1.1 (RustCrypto) | brouillon FIPS 203 (2023) | `1f e0 35 17 fa 2e 57 5a` |
| fips203 0.1.1 / 0.1.2 (IntegrityChain) | brouillon FIPS 203 (2023) | `1f e0 35 17 fa 2e 57 5a` |
| ml-kem 0.3.4 (RustCrypto) | FIPS 203 final (2024) | `4a d5 26 78 16 7a 60 26` |
| fips203 0.5.0 (IntegrityChain) | FIPS 203 final (2024) | `4a d5 26 78 16 7a 60 26` |

Deux équipes, deux codes différents, même résultat : les harness appellent donc bien les bonnes
fonctions. Le test `meme_resultat_que_ml_kem` d'`actuel/harness.rs` vérifie cet accord automatiquement.

## Résultats

Nombre de **suspects** (après exceptions) :

| Version | x86 O3 | x86 Os | x86 Oz | ARM O3 | ARM Os | ARM Oz |
|---|---|---|---|---|---|---|
| 0.1.1 | 0 | **1** | **1** | 0 | **1** | **1** |
| 0.1.2 | 0 | 0 | 9 (*) | 0 | 0 | 2 (*) |
| **0.5.0 (actuelle)** | 0 | 0 | 0 | 0 | 0 | 0 |

(*) des faux positifs, ajoutés par le compilateur ; voir plus bas.

### fips203 0.5.0 : aucune division sur un secret

Seules restent des divisions sur des données publiques, écartées après vérification :

| Où | Ce qui est divisé |
|---|---|
| `step_by` dans `ntt` / `ntt_inv` (ntt.rs:25, 77) | compteur de boucle de la NTT |
| `block-buffer` `split_blocks` dans `h`, `shake256_wiped`, `sha3_512_wiped` | **longueur** de l'entrée du hachage ÷ taille de bloc |
| `block-buffer` `to_blocks_mut` dans `sample_ntt` | longueur du tampon (3 octets) ÷ 168 |

À noter : `ntt.rs:175` contient `% Q`, mais dans une `const fn` qui remplit une table `static`. Elle est
exécutée **pendant la compilation** et n'apparaît donc pas dans le binaire. ct-scan ne la signale
pas, et c'est le comportement attendu.

### fips203 0.1.1 : division à diviseur variable

```rust
// fips203 0.1.1, src/helpers.rs:157-166
fn nearest(numerator: u32, denominator: u32) -> u16 {
    let remainder = numerator % denominator;               // ligne 158
    let quotient = u16::try_from(numerator / denominator).unwrap(); // ligne 159
```

`compress` appelle `nearest(2^d · x, Q)`, où `x` est un coefficient qui peut être secret. Détectée en
**Os et Oz**, sur les deux architectures. En **O3**, `nearest` est inlinée dans `compress` : le
diviseur redevient la constante `Q`, et LLVM le transforme en multiplication.

**Ce n'était pas une faille cachée** : en 0.1.x, toutes les fonctions publiques s'appelaient
`try_keygen_vt`, `try_decaps_vt`… (`vt` = *variable time*). L'auteur annonçait qu'elles n'étaient pas
encore en temps constant. Le suffixe a disparu en 0.2.0 (« constant-time operation is now measured »).
C'est un bon **témoin** pour vérifier que ct-scan détecte ce type de code.

### fips203 0.1.2 : des divisions que le compilateur ajoute lui-même

La division de `nearest` a disparu (compress passe à Barrett). En Oz, 9 autres suspects apparaissent
pourtant, à des lignes qui ne contiennent **aucune division** dans le code source :

```rust
// k_pke.rs:134 (encrypt), même motif à k_pke.rs:262 (decrypt) et dans ml_kem_encaps
for i in 0..K {
    byte_decode(12, &ek[384 * i..384 * (i + 1)], &mut t_hat[i])?;
}
```

Le code machine x86 montre ce qui se passe :

```asm
mov  ecx, 0x180     ; 384
mov  rax, r9        ; r9 = 6e argument de k_pke_encrypt = ek.len()
xor  edx, edx
div  rcx            ; ek.len() / 384
```

Pour vérifier une seule fois que toutes les tranches `ek[384*i..384*(i+1)]` sont dans les bornes,
LLVM calcule combien de tranches de 384 octets tiennent dans `ek`, soit `ek.len() / 384`. C'est une
division **inventée par le compilateur**, portant sur une **longueur publique**. En ARM, les
`OUTLINED_FUNCTION_14/24/45` contiennent la même division par 384 (vérifié avec `llvm-objdump`).

**Pourquoi ne pas les avoir mises en exception tout de suite ?** À l'étape 4, une exception ne pouvait
viser que le fichier entier (`k_pke.rs`), et elle aurait aussi caché une vraie division sur un secret
dans ce fichier.

**Mise à jour (étape 5).** ct-scan accepte maintenant des exceptions **par numéro de ligne**
(`lignes = [134, 262]` dans `k_pke.rs`, `lignes = [62]` dans `ml_kem.rs`). Pour ARM, chaque
`OUTLINED_FUNCTION` a reçu sa propre exception (`fonction` + `source`), après avoir vérifié dans le
code machine son corps (`mov #384 ; udiv`) et ses seuls appelants dans le même objet :

| Fonction partagée | Appelants |
|---|---|
| `OUTLINED_FUNCTION_14` (k_pke.rs) | `k_pke_encrypt::<2>`, `<3>`, `<4>` |
| `OUTLINED_FUNCTION_24` (k_pke.rs) | `k_pke_decrypt::<2>`, `<3>`, `<4>` |
| `OUTLINED_FUNCTION_45` (ml_kem.rs) | `ml_kem_encaps::<2>`, `<3>`, `<4>` |

Résultat : **0.1.2 = 0 suspect** dans les 6 configurations, et le test de non-régression exige
maintenant qu'elle soit entièrement propre. Pour distinguer **automatiquement** « longueur ÷ 384 » de
« secret ÷ 384 », il faudra toujours le suivi des données de la phase 2.

## Ce qu'il faut retenir

1. **fips203 0.5.0 : aucune division matérielle sur des secrets**, dans les 6 configurations. Comme
   pour ml-kem, cela ne dit rien des branchements ni des accès mémoire (phase 2).
2. **Le compilateur peut ajouter des divisions** qui n'existent pas dans le code source. Il peut aussi
   en supprimer (O3, inlining). Il faut regarder le code machine, et il faut le regarder pour chaque
   niveau d'optimisation.
3. **Un diviseur « variable » dans le code source ne garantit pas une division dans le binaire**, à
   cause de l'inlining. À l'inverse, un diviseur constant dans le source ne garantit pas une
   multiplication (`opt-level=z`).
4. **ct-scan a besoin de la phase 2** pour trancher seul certains cas : savoir que le dividende est une
   longueur, et non un secret.

## Outil utilisé pour la vérification manuelle

```bash
rustup component add llvm-tools          # fournit llvm-objdump (x86 et ARM)
OD=$(ls $(rustc --print sysroot)/lib/rustlib/*/bin/llvm-objdump)
mkdir /tmp/o && cd /tmp/o && ar x <fichier.rlib>      # un .rlib est une archive de .o
$OD -d --demangle --no-show-raw-insn --x86-asm-syntax=intel *.o | less
```
