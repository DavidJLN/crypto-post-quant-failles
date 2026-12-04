# Phase 2 : branchements et accès mémoire sur des secrets, avec cargo-checkct

ct-scan (phase 1) ne cherche que les **divisions**. Une fuite temporelle peut aussi venir :
- d'un **branchement** qui dépend d'un secret (`if secret == …`) : le temps change selon la branche ;
- d'un **accès mémoire** à une adresse qui dépend d'un secret (`table[secret]`) : le cache du
  processeur révèle quelle case a été lue (c'est ainsi qu'on a cassé les AES « à tables »).

Pour ça, on utilise l'outil que RustCrypto utilise déjà : **cargo-checkct** (Ledger), qui s'appuie
sur **binsec** (CEA). binsec exécute le code machine de façon **symbolique** : les secrets sont des
inconnues, et il prouve (ou réfute) qu'aucun branchement, accès mémoire ou division n'en dépend,
sur **tous** les chemins d'exécution.

## Installation (une seule fois, dans WSL)

```bash
sudo apt-get install -y valgrind opam libgmp-dev libmpfr-dev gcc g++ pkg-config
opam init -y --bare --disable-sandboxing
opam switch create checkct ocaml-base-compiler.5.4.1
eval $(opam env --switch=checkct)
opam install -y binsec.0.11.3 unisim_archisec.0.0.14 bitwuzla-cxx     # 20 à 40 minutes
cargo install --locked --git https://github.com/Ledger-Donjon/cargo-checkct cargo-checkct
```

Versions = celles de l'action GitHub utilisée par la CI de RustCrypto (cargo-checkct commit 85271e5c).
Dans chaque nouveau terminal : `eval $(opam env --switch=checkct)`.

## Comment ça marche : les « drivers »

Un driver est un petit programme `no_std`. Chaque fonction marquée `#[checkct]` est un point
d'entrée analysé. Tout ce qui sort de `PrivateRng` est **secret**, tout ce qui sort de `PublicRng`
(ou une constante) est **public**. Résultat par point d'entrée et par cible :
`secure` (prouvé), `insecure` (fuite trouvée, avec l'adresse de l'instruction) ou `unknown`
(budget de temps épuisé : on ne sait pas).

Ce que checkct **ne** couvre **pas** : aarch64 (seulement x86_64, thumbv6m, thumbv7em, riscv32),
les crates qui ne sont pas `no_std`, et sur x86 les chemins AVX2 (le processeur est supposé sans option).

## Ce que la CI de RustCrypto vérifie déjà (relevé le 2026-12-04)

| Dépôt | Crate | Points d'entrée | Contrôles |
|---|---|---|---|
| KEMs (b26db85) | ml-kem | encapsulation, décapsulation, `small_reduce` | branchements + mémoire (pas les divisions), O3 |
| signatures (69d25bc) | ml-dsa | **briques seulement** : corps fini, `decompose`, `power2round`, `infinity_norm`, NTT | + divisions ; thumbv6m désactivé (« TODO: debug constant-time issues ») |
| KEMs, signatures | sntrup-kem, hqc-kem, frodo-kem, x-wing, slh-dsa, ecdsa, ed25519, lms, xmss… | **aucun** | |

Reproduction chez nous (ml-kem, drivers de la CI) : 26/26 `secure`, aussi avec les contrôles de
division, aussi en `-Oz`.

## ml-kem : la génération de clés (`ml-kem/keygen`)

Trou de couverture : aucun driver ne vérifie la génération de clés, qui tire les secrets.
Notre driver reprend FIPS 203, Algorithme 13 (`DecryptionKey::generate`, pke.rs) :

| Point d'entrée | Secret | Ce qui est vérifié |
|---|---|---|
| `temoin_fuite` | un octet | **témoin** : lecture `TABLE[secret]`, doit être `insecure` |
| `keygen_hachage_g` | la graine `d` | `G(d ‖ k)` (SHA3-512) |
| `keygen_coeur_512/768/1024` | `sigma` | CBD (s, e), NTT, `A·s + e`, encodage de `dk` et `ek` |

`rho` (public : il est dans la clé publique) est fixé à une constante. Si `d` entière était secrète,
`rho` le deviendrait aussi aux yeux de binsec, et le tirage par rejet de la matrice publique A
serait signalé à tort.

Les fonctions d'ml-kem sont internes (`pub(crate)`) : le driver compile directement les fichiers
sources de la bibliothèque, par des **liens symboliques** (`algebra.rs`, `crypto.rs`, `param.rs`,
dossier `algebra/`). Le code analysé est exactement celui du dépôt, au commit fixé.

```bash
bash ml-kem/installer.sh            # clone RustCrypto/KEMs au commit b26db85 et installe le driver
cd ~/depots/KEMs/ml-kem
eval $(opam env --switch=checkct)
cargo checkct run --timeout 120 --jobs 1 --checks control-flow,memory-access,dividend,divisor
```

### Résultats (rustc nightly-2026-10-06, imposé par le dépôt ; tous les contrôles)

| Point d'entrée | x86_64 | thumbv6m | thumbv7em | riscv32 |
|---|:-:|:-:|:-:|:-:|
| `temoin_fuite` | insecure ✅ | insecure ✅ | insecure ✅ | insecure ✅ |
| `keygen_hachage_g` | secure | secure | secure | secure |
| `keygen_coeur_512/768/1024` | secure | secure | secure | unknown (budget de 120 s) |

Le témoin est attrapé pour la bonne raison (« memory access leak ») : l'installation détecte bien
les fuites. **La génération de clés d'ml-kem est en temps constant** sur les trois cibles où binsec
conclut (branchements, accès mémoire et divisions). Sur riscv32, l'analyse dépasse le budget, comme
pour l'encapsulation et la décapsulation dans la CI de RustCrypto.

### Même chose en `-Oz` (`CARGO_PROFILE_RELEASE_OPT_LEVEL=z`)

Mêmes résultats sur x86_64, thumbv6m et thumbv7em. Sur **riscv32**, `keygen_coeur_*` sort
**`insecure`** : « control flow leak » dans `compiler_builtins::mem::memcpy`. **C'est un faux
positif, dû à un bug de binsec**, pas à ml-kem. Voici comment on l'a établi :

1. **Dichotomie** (points d'entrée temporaires) : la PRF seule est `secure`, le CBD seul aussi,
   mais PRF puis CBD dans la boucle `Array::from_fn` de `sample_poly_vec_cbd` → `insecure`.
2. La fuite est un test sur l'**adresse de destination** de `memcpy` (son alignement). Cette adresse
   vient du registre `s0`, qui contient une adresse de pile : elle ne peut pas dépendre d'un secret.
3. Avec `reach 0x… then print s0` dans le script binsec, on voit que `s0` est correct avant l'appel
   à `PRF`, et devient une valeur secrète **au retour** de `PRF`. Pourtant, la case de pile où `PRF`
   l'a sauvegardé contient toujours la bonne valeur.
4. `binsec -sse-debug-level 4` montre la traduction de l'épilogue de `PRF` :
   `c.lw s0, 0x78(a0)` (octets `20 5d`) devient **`lw s0, -8(a0)`**. binsec relit donc `s0` 128
   octets trop bas, dans le tampon de sortie de SHAKE, qui est secret.
5. Cause, dans `src/isa/riscv/riscv_to_dba.ml` de binsec 0.11.3, encore présente sur la branche master :
   `Lift.C.lw` et `Lift.C.ld` étendent le décalage **avec son signe** (`Bv.extend_signed`). La
   spécification RISC-V dit que ces décalages sont **non signés**, et `C.sw`, `C.sd`, `C.lwsp`
   utilisent bien `Bv.extend`. Effet : tout `c.lw` avec un décalage de 64 à 124 octets (et tout
   `c.ld` de 128 à 248) lit à « décalage − 128 » (ou « − 256 »).
   Un ticket voisin, binsec#38 (`c.sw`, fermé en 2024), avait corrigé l'écriture, mais pas la lecture.

Conséquence : **sur riscv32, les verdicts de checkct ne sont pas fiables**, dans les deux sens.
Ce bug peut produire de fausses alertes, comme ici, mais aussi en masquer de vraies, puisque binsec
lit alors une autre case de la pile que celle que lit le vrai processeur. En `-O3`, les `c.lw` à
grand décalage sont plus rares, mais rien ne garantit qu'il n'y en a pas.
