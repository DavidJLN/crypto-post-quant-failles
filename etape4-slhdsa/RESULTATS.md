# Étape 4 (fin) — ct-scan sur slh-dsa (RustCrypto)

Analyse du 3 décembre 2026, rustc 1.100.1, cibles `x86_64` et `aarch64` (Linux), niveaux `3`, `s`, `z`.
Configuration : [`../ct-scan/exemples/slh-dsa.toml`](../ct-scan/exemples/slh-dsa.toml) (périmètre : `slh-dsa` ; 6 exceptions).

`slh-dsa` est l'implémentation de **SLH-DSA** (FIPS 205) de RustCrypto, la même équipe que `ml-kem`
et `ml-dsa`. Elle a déjà servi de **référence** pour les tests de `fips205`. Ici, on l'analyse
elle-même, et c'est fips205 qui sert de référence.

## Organisation

```
etape4-slhdsa/
└── actuel/          harness pour slh-dsa 0.2.0 (d'abord 0.2.0-rc.5, avril 2026), les 12 jeux de paramètres
```

Les tests ont été **écrits avant le code** : un premier `cargo test` a échoué (28 erreurs, toutes
« fonction introuvable »), puis le code a été écrit jusqu'à ce que les 6 tests passent.

Le harness exporte `harness_rc_slhdsa_<jeu>_sign(graine, msg, out)` pour les 12 jeux, avec la même
graine et le même découpage (sk_seed, sk_prf, pk_seed) que le harness fips205. Le préfixe `rc_`
(« RustCrypto ») évite toute confusion avec les fonctions du harness fips205.

Pas besoin de générateur aléatoire « piège » cette fois : avec `opt_rand = None`, la fonction de
signature de slh-dsa ne **demande** même pas de générateur. FIPS 205 prend alors `opt_rand = PK.seed`.

## Vérification croisée

| Test | Résultat |
|---|---|
| Les **12** jeux : signature = fips205 0.5.0, octet pour octet | ✅ (à l'étape fips205, 3 jeux seulement avaient été comparés) |
| Tailles des 12 signatures (FIPS 205, tableau 2) | ✅ |
| Signature vérifiée par slh-dsa ; refusée si altérée ou pour un autre message | ✅ |
| Déterministe | ✅ |

## Résultats

| Version | x86 O3 | x86 Os | x86 Oz | ARM O3 | ARM Os | ARM Oz |
|---|---|---|---|---|---|---|
| 0.2.0-rc.5, **sans exception** | 0 | 0 | 32 | 6 | 0 | 10 |
| 0.2.0-rc.5, avec les 6 exceptions | **0** | **0** | **0** | **0** | **0** | **0** |
| 0.2.0, **sans exception** (graphe d'appels compris, étape 5) | 6 | 2 | 38 | 6 | 2 | 18 |
| 0.2.0, avec les 6 exceptions | **0** | **0** | **0** | **0** | **0** | **0** |

### Mise à jour : slh-dsa 0.2.0 (étape 5, 4 décembre 2026)

Question de départ : la branche `master` (commit 69d25bc, « slh-dsa v0.2.0 ») touche-t-elle à
l'arithmétique ? **Non.** Le diff depuis rc.5 ne change que le **hachage** : sha3 0.11 est remplacé
par la crate `shake` 0.1 (sur sponge-cursor 0.1 et keccak 0.2.2, la pile d'ml-kem 0.3.4 et de
hqc-kem). crypto-bigint n'y sert qu'aux tests. 0.2.0 étant publiée sur crates.io, le harness y est passé :

- les 6 tests passent **sans changement** (dont les 12 signatures identiques à fips205) ;
- les exceptions de hachage visent maintenant `shake-0.1.0/`, et `non-regression.sh` contrôle la
  nouvelle pile (`shake-0.1.0 sponge-cursor-0.1.0` au lieu de `sha3-0.11.0`) ;
- les 3 exceptions numérotées (`OUTLINED_FUNCTION_4`, `_0`, `_14`) cassaient avec rustc 1.89 / 1.92,
  comme leurs commentaires le prévoyaient. Elles sont remplacées par **une** exception avec le nouveau
  critère `appelants = "::write_to"` : un bout de code partagé est public seulement si **tous** ses
  appelants sont des `write_to`. Corps et appelants vérifiés avec `llvm-objdump` (fors : `mov #24 ;
  udiv`, ← ForsMTSig::write_to ; hypertree : `udiv ; mul ; sub`, ← HypertreeSig::write_to, 12 jeux) ;
- avec 1.89 / 1.92 sur ARM `-Oz`, `Iter<XmssSig>::size` sort sa division (`sub ; udiv` : différence de
  pointeurs ÷ taille d'un élément) dans une fonction partagée hors périmètre : une exception de plus,
  sur le site d'appel `zip.rs`.

Résultat : **0 suspect sur 24 configurations** (rustc 1.89, 1.92, 1.100, nightly × 2 cibles × 3 niveaux).
Les chiffres « sans exception » de 0.2.0 sont plus élevés que ceux de rc.5 parce qu'ils comptent aussi
les divisions du hachage **appelé** (graphe d'appels de l'étape 5), toutes `longueur ÷ RATE`.

### Toutes les divisions viennent de l'écriture de la signature

Chaque suspect se trouve dans une fonction `write_to` (`fors.rs`, `hypertree.rs`, `wots.rs`,
`xmss.rs`), ou dans une fonction de `core` appelée seulement par elles. Ces fonctions recopient
la signature, une fois calculée, dans le tampon de sortie :

```rust
buf.chunks_exact_mut(XmssSig::<P>::SIZE)     // découpe le tampon en blocs de taille fixe
    .zip(self.0.iter())
    .for_each(|(buf, sig)| sig.write_to(buf));
```

`chunks_exact_mut(taille)` calcule `longueur ÷ taille`. Quand la taille n'est pas une puissance de 2
(N = 24 pour les jeux 192, taille d'une signature XMSS…), c'est une vraie division à `-Oz`. Mais :
- le **dividende** est la longueur du tampon, fixée par le jeu de paramètres ;
- ce qui est **copié** est le contenu de la signature, publique une fois émise.

Vérifications faites :
- les 5 appels à `chunks_exact_mut` / `.zip()` de slh-dsa sont **tous** dans les `write_to`
  (`grep` sur `src/`, hors tests) ;
- ARM `-Oz` : trois `OUTLINED_FUNCTION_n`, examinées avec `llvm-objdump` et dont on a cherché les
  appelants **dans le même objet `.o`** :

| Fonction partagée | Code | Seuls appelants |
|---|---|---|
| `OUTLINED_FUNCTION_4` (fors.rs) | `mov w8, #24 ; udiv x24, x2, x8` | `ForsMTSig::write_to` |
| `OUTLINED_FUNCTION_0` (hypertree.rs) | `udiv x8, x2, x20 ; mul x8, x8, x20 ; sub …` | `HypertreeSig::write_to` |
| `OUTLINED_FUNCTION_14` (xmss.rs) | `mov w8, #24 ; udiv x9, x21, x8` | `XmssSig::write_to` |

- `Iter<XmssSig>::size` (`const_ptr.rs:734`, x86 `-Oz`) : (pointeur de fin − pointeur de début) ÷
  taille d'un élément. C'est une différence d'**adresses**, pas une donnée.

### Un piège : le code est dans la `.rlib` du harness

Un premier `llvm-objdump` sur `libslh_dsa-*.rlib` ne trouvait **aucune** division. En effet,
presque tout slh-dsa est générique sur le jeu de paramètres `P`, et ce code n'est compilé qu'à
l'endroit où `P` est choisi, c'est-à-dire dans le **harness** (`libharness_slhdsa-*.rlib`). ct-scan
analyse toutes les `.rlib`, donc il ne manque rien. Mais pour une vérification à la main, il faut
regarder au bon endroit (même constat qu'avec `sign_finish` de fips204).

### Comparaison avec fips205

Même standard, mêmes signatures, mais pas le même code machine :

| | fips205 0.5.0 | slh-dsa 0.2.0-rc.5 |
|---|---|---|
| Divisions dans le code de la crate | **aucune** | longueur ÷ taille, dans `write_to` |
| Exceptions nécessaires | 0 | 6 |
| Divisions sur un secret | aucune | aucune |

fips205 écrit la signature à des positions calculées à l'avance. slh-dsa la découpe avec
`chunks_exact_mut` : c'est plus lisible, mais le compilateur y laisse des divisions à `-Oz`. Le
choix d'écriture du code change le binaire, sans changer la sécurité ici.

### Pas de témoin historique

| Version | Date | Divisions dans le code |
|---|---|---|
| 0.0.1 (*yanked*) | août 2023 | aucune |
| 0.0.2 (*yanked*), 0.1.0, 0.0.3 | 2024-2025 | `(x + 7) / 8`, `div_ceil(8)` sur des constantes du jeu |
| 0.2.0-rc.0 → rc.5 | 2025-2026 | idem (`div_ceil(8)`) ; le seul `%` est dans `mod tests` |

Comme pour fips205 : aucune version n'a jamais divisé de secret.

## Ce qu'il faut retenir

1. **slh-dsa 0.2.0-rc.5 : aucune division sur un secret**, dans les 6 configurations. Les seules
   divisions découpent le tampon de sortie de la signature.
2. **fips205 et slh-dsa donnent la même signature sur les 12 jeux de paramètres.** La vérification
   croisée commencée à l'étape fips205 est maintenant complète.
3. **Deux implémentations sûres du même standard peuvent produire des binaires très différents** :
   0 exception d'un côté, 6 de l'autre. C'est pour ça qu'on analyse chaque bibliothèque, et chaque
   version.

## Pour reproduire

```bash
(cd etape4-slhdsa/actuel && cargo test --release)   # 6 tests (~20 s : les jeux « s » sont lents)
cd ct-scan
bash scan-matrice.sh ../etape4-slhdsa/actuel exemples/slh-dsa.toml
bash scan-matrice.sh ../etape4-slhdsa/actuel exemples/slh-dsa.toml --verbeux
```
