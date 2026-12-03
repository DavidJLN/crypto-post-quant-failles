# Étape 4 (suite) : `crypto-bigint`, les grands entiers de RustCrypto

## Pourquoi cette crate

`crypto-bigint` fournit les **grands entiers** (256, 2048, 4096 bits…) et l'arithmétique modulaire
(Montgomery) utilisés par RSA (`rsa`), par les courbes elliptiques (`elliptic-curve`, `p256`, `k256`…)
et par d'autres crates de RustCrypto. Ce n'est pas de la crypto post-quantique, mais une division sur
un secret y toucherait beaucoup de monde : la branche 0.5 a été téléchargée 250 millions de fois.

Deux types d'entiers :
- `Uint<LIMBS>` : taille fixée à la compilation (`U256` = 4 mots de 64 bits). Générique : son code est
  compilé dans la `.rlib` du **harness** ;
- `BoxedUint` : taille choisie à l'exécution (RSA). Non générique : son code est **toujours** compilé
  dans la `.rlib` de crypto-bigint, même si le harness ne l'appelle pas.

La crate suit une convention de nommage : une fonction dont le nom finit par `_vartime` est
**annoncée** à temps variable, et ne doit recevoir que des données publiques. Toutes les autres
doivent être en temps constant.

## Les harness

| Dossier | Version | Contenu |
|---|---|---|
| `actuel/` | 0.7.11 (dernière publiée) | 16 fonctions : add / sub / mul / pow / inverse modulaire sur U256 et U2048, division euclidienne, racine carrée, pgcd, les mêmes opérations sur `BoxedUint` (taille RSA), et les deux constructions du témoin 0.5.5 |
| `historique/` | 0.5.5 (novembre 2023, dernière de la branche 0.5) | `mul_mod_special` sur un mot, `shl` sur U384 |

Les tests ont été écrits **avant** le code (premier `cargo test` : 29 erreurs « fonction introuvable »
pour `actuel/`, 2 pour `historique/`). Chaque résultat est comparé à `num-bigint`, une autre
bibliothèque de grands entiers : 15 tests pour `actuel/`, 2 pour `historique/`.

```bash
(cd etape4-cryptobigint/actuel && cargo test --release)
(cd etape4-cryptobigint/historique && cargo test --release)
cd ct-scan
bash scan-matrice.sh ../etape4-cryptobigint/actuel exemples/crypto-bigint.toml
bash scan-matrice.sh ../etape4-cryptobigint/historique exemples/crypto-bigint.toml
```

## Résultats sur la version actuelle (0.7.11)

Nombre de suspects, x86 / ARM :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **sans exception** | 26 / 24 | 15 / 15 | 19 / 19 |
| **avec les 7 exceptions vérifiées** | 0 | 0 | 0 |

D'où viennent ces divisions :

| Exception | Division | Pourquoi elle est sans danger |
|---|---|---|
| fonctions `*_vartime` | `floor_sqrt_vartime` (appelle `u64::isqrt`), `wrapping_shl_vartime` (`shift % bits`) | API annoncée à temps variable |
| `sqrt_rem_normalized::<true>` | même racine carrée, version générique avec `VARTIME = true` | seul appelant : `floor_sqrt_assign_vartime` |
| `radix_*` (encoding.rs) | conversion en chaîne de caractères, base 2 à 36 | seulement via `to_string_radix_vartime` / `from_str_radix_vartime` |
| `u32_rem` (primitives.rs:209) | `u64::MAX / d` (méthode de Lemire) | d = nombre de bits de l'entier, public ; le décalage n'est que multiplié |
| `safegcd.rs:357` | nombre de tours de l'inversion (Bernstein-Yang) | dépend du nombre de bits, public (l'auteur le dit dans un commentaire) |
| `ChunksExactMut` | longueur ÷ 8 (octets → mots) | seule la longueur est divisée |
| `Zip<Chunks / RChunks>` | `longueur.div_ceil(8)` | idem |

**Bilan : aucune division sur un secret dans crypto-bigint 0.7.11.**

Les failles corrigées récemment (0.7.6, #1360 : fuites dans `ctz`, `div_rem`, `nlimbs`, la
multiplication de Montgomery ; 0.7.11 : Thumb-1) étaient des **branchements**, pas des divisions. Elles
relèvent de la phase 2 : ct-scan ne pouvait pas les voir, et ce n'est pas une surprise.

## Nouvelle méthode : le graphe d'appels

Pour une API `_vartime`, ce n'est pas la division qui pose problème, c'est **qui l'appelle**. Une
fonction en temps constant qui appellerait `floor_sqrt_vartime` sur un secret serait une vraie faute.
On a donc construit le graphe d'appels du code machine, dans les 6 configurations :

1. `llvm-objdump -dr` : chaque `call` / `bl` d'un fichier `.o` porte une **relocation** qui nomme la
   fonction appelée (sur x86, entre bibliothèques : `R_X86_64_GOTPCREL`) ;
2. les noms de section sont en mangling Rust « v0 » (`.text._RNv…`), que `--demangle` ne décode pas :
   on les passe dans `rustfilt` (`cargo install rustfilt`) ;
3. on enlève le hachage (`::h0123…`) et les suffixes `.llvm.N`, puis on remonte les appelants.

Résultat : toutes les fonctions `_vartime` qui divisent ne sont appelées que par d'autres fonctions
`_vartime`. `u32_rem`, `safegcd::iterations` et le découpage en morceaux sont appelés par du code en
temps constant, mais toujours avec une **taille** (publique).

## Nouveau critère d'exception : `englobante`

Le critère `fonction` compare le motif à **toutes** les fonctions de la pile d'inlining. Avec
`fonction = "_vartime"`, une fonction `_vartime` **inlinée** dans une fonction en temps constant
serait masquée : précisément le cas qu'on veut voir. On a donc ajouté à ct-scan le critère
`englobante`, qui ne regarde que la fonction **qui contient** la division dans le code machine (4
tests, écrits avant le code).

## Nouveau détecteur : les appels aux routines de division

En lisant le code source de la branche 0.5, on trouve dans `Uint<1>::mul_mod_special` :

```rust
let prod = self.limbs[0].0 as WideWord * rhs.limbs[0].0 as WideWord;   // 128 bits
let reduced = prod % Word::MIN.wrapping_sub(c.0) as WideWord;          // % sur 128 bits
```

Aucun processeur 64 bits n'a d'instruction pour diviser un nombre de 128 bits : le compilateur
**appelle** une routine de la bibliothèque `compiler_builtins`, ici `__umodti3`. Dans la fonction, on ne
voit qu'un `call __umodti3`, pas de `div` : **ct-scan ne voyait rien**. Or ces routines divisent en
interne, et leur durée dépend des valeurs.

ct-scan reconnaît maintenant ces appels (`regles.rs`, `ROUTINES_DE_DIVISION`). Il lit le nom de la
fonction appelée dans la **relocation** de l'instruction (`objet.rs`, `cible_appel`). Le résultat
s'appelle « appel à une routine de division ». 7 tests ont été écrits avant le code. Ils couvrent
x86 (`call`, `jmp`) et ARM (`bl`, `b`), un nom proche mais différent (`mon__udivti3_maison`), et une
instruction qui charge l'adresse sans appeler (`lea`, `adrp`).

Relancée avec ce détecteur, toute la non-régression reste verte. Dans crypto-bigint 0.7.11, il
trouve 2 appels à `__udivti3` de plus par configuration, tous les deux dans la racine carrée
`_vartime` : ils sont donc publics.

## Le témoin historique (0.5.5)

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| x86 | `mul_mod.rs:16` (`call __umodti3`) | `mul_mod.rs:16` (×2) | `mul_mod.rs:16` + **`shl.rs:86` (`div`)** |
| ARM | `mul_mod.rs:16` (`bl __umodti3`) | `mul_mod.rs:16` (×2) | `mul_mod.rs:16` + **`shl.rs:86` (`udiv`)** |

Deux constructions de la 0.5.5 :
- `mul_mod_special` sur un mot : `(a × b) % p`, avec a et b qui peuvent être secrets. La durée de
  `__umodti3` dépend du dividende ;
- `shl(shift)`, écrite en temps constant (sélections `ct_select`), commence par `shift % Self::BITS`.
  Pour U384, 384 n'est pas une puissance de 2 : à `-Oz`, c'est une vraie division. Le décalage n'est
  secret que dans des usages particuliers.

Dans la 0.7.11, les deux ont disparu. `mul_mod_special` passe par `mul_rem` avec un diviseur choisi en
temps constant, et le décalage par `bounded_shl_assign`, sans `%`. On l'a vérifié dans le **code
machine** : le harness `actuel/` appelle les mêmes opérations (`harness_cb_u64_mul_mod_special`,
`harness_cb_u384_shl`). Les compteurs ne changent pas : ni division, ni appel de routine, même public.

Changement d'API au passage : en 0.7, `shl` **panique** si le décalage dépasse la taille. L'équivalent
de l'ancien `shl` est `unbounded_shl`, et un test l'a montré.

La 0.5.5 sert donc de **témoin** pour la non-régression : elle vérifie que ct-scan voit aussi les
divisions cachées dans un appel.

**Portée réelle** : ces deux fonctions sont peu utilisées sur des secrets. Les courbes elliptiques
utilisent U256 / U384 avec leur propre réduction, pas `mul_mod_special<1>`, et décalent de quantités
publiques. C'est un défaut de la branche 0.5 corrigé dans la 0.7, pas une faille démontrée. Pour la
signaler, il faudrait d'abord trouver un appelant réel qui passe un secret.

## Limites

- ct-scan ne voit que les divisions, y compris maintenant celles faites par une routine. Les
  branchements sur un secret (le type des failles corrigées en 0.7.6) relèvent de la phase 2.
- Le harness ne choisit qu'une partie des tailles `Uint<LIMBS>`. Une autre taille peut produire un
  autre code machine (le cas de `shl` sur U384 le montre : 384 n'est pas une puissance de 2).
