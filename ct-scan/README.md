# ct-scan

Détecte, dans le **code machine compilé** de crates Rust, les instructions dont la durée
dépend des données (phase 1 : divisions matérielles `div`/`idiv` sur x86_64, `udiv`/`sdiv` sur aarch64,
et appels aux routines de division du compilateur, comme `__udivti3` pour `u128 / u128`).
Ces instructions peuvent créer des fuites temporelles (*timing side-channels*) quand elles
traitent des secrets. Exemple réel : GHSA-hcp2-x6j4-29j7 dans `ml-dsa`.

## Fonctionnement

1. Un **harness** (voir `../etape2-mldsa`) appelle les fonctions de la crate avec des types
   concrets, pour forcer la génération du code générique (monomorphisation).
2. `scan-matrice.sh` compile ce harness pour plusieurs cibles (`x86_64`, `aarch64`) et plusieurs
   niveaux d'optimisation (`3`, `s`, `z`), avec juste assez de DWARF pour retrouver les lignes source.
3. `ct-scan` lit les `.rlib` (des archives de `.o`), désassemble chaque fonction (Capstone),
   repère les instructions dangereuses et remonte à la **ligne source** et à la **pile d'inlining**
   grâce au DWARF (gimli/addr2line). Il fait lui-même le travail de l'éditeur de liens sur les
   sections DWARF (relocations), ce qui évite d'avoir à lier les binaires ARM.
4. La configuration (`exemples/ml-dsa.toml`) définit le **périmètre** et les **exceptions** :
   les divisions dont on a vérifié qu'elles ne portent que sur des données publiques.

Chaque résultat est classé ainsi :

| Statut | Signification |
|---|---|
| `SUSPECT` | à examiner : rien n'indique que les données soient publiques |
| `public` | correspond à une exception documentée de la configuration |
| `hors périmètre` | ne touche pas les crates étudiées, et n'est appelé par aucune fonction de ces crates |

Code de sortie : `0` = aucun suspect, `1` = au moins un suspect, `2` = erreur.

## Écrire une exception

```toml
[[public]]
source = "fips204-0.1.1/src/ml_dsa.rs"   # sous-chaîne du chemin du fichier source
fonction = "sign_finish"                  # facultatif : sous-chaîne du nom d'une fonction concernée
lignes = [175]                            # facultatif : seulement ces lignes (exige `source`)
raison = "(Q-1)/(2·γ2) : constante du standard et paramètre public"
```

Tous les critères donnés doivent correspondre. Le plus précis est le meilleur : une exception trop
large peut cacher une vraie faille.

`fonction` est comparé à **toutes** les fonctions de la pile d'inlining. `englobante` (même syntaxe)
ne regarde que la fonction qui **contient** la division dans le code machine (la première de la pile).
C'est le bon choix pour une API à temps variable :

```toml
[[public]]
source = "crypto-bigint-"
englobante = "_vartime"
raison = "API annoncée à temps variable ; graphe d'appels vérifié"
```

Avec `fonction = "_vartime"`, une fonction `_vartime` **inlinée** dans une fonction en temps constant
serait masquée. C'est précisément la faute qu'on veut voir.

`source` et `lignes` sont comparés à **chaque étage** de la pile d'inlining, et le fichier et la
ligne doivent venir du **même** étage. Pour un étage extérieur, la ligne est celle de l'**appel**.
ct-scan affiche ces lignes :

```
[SUSPECT] division entière (x86_64) — core/src/iter/range.rs:1100
    inlining    : spec_next<usize>  @ core/src/iter/range.rs:1100
                  ← next<usize>  @ core/src/iter/range.rs:1185
                  ← ml_kem_encaps<2, 192, 128, Rejoueur>  @ fips203-0.1.2/src/ml_kem.rs:62
```

Ici, la division est dans `core`, mais c'est la boucle de la ligne 62 de `ml_kem.rs` qui l'a créée.
Une exception `source = "fips203-0.1.2/src/ml_kem.rs"`, `lignes = [62]` vise exactement cette boucle.

Si le DWARF ne donne **pas** de numéro de ligne (par exemple pour une `OUTLINED_FUNCTION_n` sur ARM),
une exception avec `lignes` ne s'applique pas : dans le doute, ct-scan garde le suspect. ct-scan
refuse aussi `lignes` sans `source`, et une liste `lignes = []` vide.

## Graphe d'appels : les fonctions qui ne sont pas inlinées

Une fonction de `core` (ex. `ChunksExactMut<i16>::size`, qui divise une longueur) n'est pas toujours
inlinée dans son appelant. Elle reste alors une fonction à part, et ni son nom ni son DWARF ne parlent
de ml-kem. Avant, ct-scan la classait « hors périmètre », même quand `ml_kem::sample_poly_cbd` l'appelait.

Maintenant, ct-scan lit aussi les **appels** (`call` / `jmp` sur x86, `bl` / `b` sur ARM) : la relocation
de l'instruction nomme la fonction appelée, ou, pour un appel dans la même section, l'adresse écrite
dans l'instruction. Pour une division hors périmètre, il remonte ce graphe **à l'envers** (jusqu'à
8 appels) et s'arrête à la première fonction du périmètre trouvée sur chaque branche :

```
[SUSPECT] division entière (aarch64) — keccak-0.2.2/src/lib.rs
    instruction : udiv x8, x21, x24
    dans        : OUTLINED_FUNCTION_36
    appelée par : J::<&[u8]>  @ ml-kem@b26db85/src/crypto.rs:43 → <ShakeReader<136> as XofReader>::read → … → OUTLINED_FUNCTION_36
                : PRF::<2>  @ ml-kem@b26db85/src/crypto.rs:59 → <ShakeReader<136> as XofReader>::read → … → OUTLINED_FUNCTION_36
```

Chaque chemin est jugé **comme si** les fonctions appelées avaient été inlinées dans la fonction du
périmètre. Les exceptions voient les noms de toutes les fonctions du chemin, et la pile d'inlining
de l'appel dans cette fonction (fichier:ligne affiché après `@`). Elles voient aussi les étages des
fonctions **intermédiaires** : pour P → H → F, l'endroit où H appelle F, avec son fichier
(ex. `sha3-0.10.9/src/lib.rs`). C'est ce que le DWARF aurait donné si H avait été inlinée. Une exception `source` + `lignes`
peut donc viser la ligne de l'**appel**, comme pour un étage d'inlining. Si la fonction du périmètre
fait l'appel à deux endroits, chaque endroit est jugé à part. Un seul chemin suspect suffit à rendre
le résultat suspect, et les chemins exceptés sont marqués `[excepté]`.

Deux précautions :

- **Symboles locaux** : chaque `.o` a ses propres `OUTLINED_FUNCTION_n`, avec un code différent.
  Dans le graphe, un symbole local est identifié par son nom **et** son objet.
- **Fusion de fonctions** (LLVM *MergeFunctions*, surtout en `-Oz`) : deux fonctions au code identique
  ne forment plus qu'une, qui garde un seul des deux noms. Le chemin peut alors passer par une fonction
  au nom trompeur (cas vu : `<[u8] as CtAssign>::ct_assign` → `Chunks<Elem>::size`). Le chemin est
  affiché en entier pour que l'humain juge.

Pour excepter les divisions d'une crate **appelée** (typiquement : la fonction de hachage), le critère
`appelee` ne regarde que les fonctions du chemin **autres que** la fonction du périmètre : celle qui
divise, les intermédiaires, et ce qui est inliné au point d'appel.

```toml
[[public]]
appelee = "sha3::"
raison = "SHA-3 appelée par ml-kem : longueur ÷ taille de bloc, jamais le contenu"
```

Avec `fonction = "sha3::"`, on masquerait aussi une division **propre** à
`fips203::sampling::sample_ntt::<…sha3::Shake128ReaderCore>`, dont le nom contient « sha3:: »
(paramètre générique). `appelee` ne regarde jamais la fonction du périmètre, et une division sans
chemin d'appels n'est jamais exceptée par ce critère.

Attention : avec `debug = line-tables-only` (ce qu'utilise `scan-matrice.sh`), le DWARF ne donne aux
fonctions **inlinées** que leur nom court (`absorb_block`, sans `sha3::`). Seuls les noms des
**symboles** (fonctions non inlinées) sont complets. Si l'appel est fait par du code de sha3 inliné
dans la fonction du périmètre, il faut reconnaître ce code à son fichier : `source = "sha3-0.10"`.

`--sans-appels` rétablit l'ancien comportement (utile pour comparer).

### `appelants` : les bouts de code partagés (`OUTLINED_FUNCTION_n`)

Sur ARM en `-Oz`, le compilateur sort du code commun dans des fonctions partagées sans nom ni ligne,
`OUTLINED_FUNCTION_n`. Leur **numéro change avec la version de rustc** (fips204 : `_5` sous 1.100, `_4`
sous 1.92), alors une exception qui vise le numéro casse au changement de compilateur. Ce qui ne change
pas, ce sont leurs **appelants**. Le critère `appelants` exige que **tous** les appelants directs de la
fonction englobante (lus dans le graphe d'appels, dans le même `.o`) contiennent le motif :

```toml
[[public]]
source = "fips203-0.1.2/src/k_pke.rs"
englobante = "OUTLINED_FUNCTION_"
appelants = "fips203::k_pke::k_pke_decrypt::"
raison = "longueur de dk ÷ 384 sortie dans une fonction partagée (corps et appelants vérifiés)"
```

- Un seul appelant différent suffit à refuser l'exception. Si une fonction en temps constant se met à
  partager ce bout de code, le suspect réapparaît.
- Sans appelant connu (appel par pointeur…), l'exception est refusée.
- Pour une division atteinte par un chemin d'appels, l'englobante est la fonction P du périmètre
  (comme pour `englobante`), et ce sont **ses** appelants qui comptent.
- Ce critère remplace la vérification `llvm-objdump` des appelants, pas celle du **corps** : il faut
  toujours lire la division (`mov #384 ; udiv`) avant d'écrire l'exception.

### Plusieurs versions de rustc

Le code machine dépend du compilateur : une division inlinée par l'un peut rester un appel chez un
autre, ou sortir dans une `OUTLINED_FUNCTION`. `TOOLCHAIN` choisit la version, et `non-regression.sh`
passe la variable à chaque scan :

```bash
TOOLCHAIN=1.92.0 bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml
TOOLCHAIN=1.89.0 bash non-regression.sh     # IGNORÉ pour un harness qui ne compile pas avec ce rustc
```

Pour que ce soit fiable, `scan-matrice.sh` :
- compile dans un dossier par version (`…-Oz-1.92.0`) ;
- force les symboles au schéma **v0** (`-C symbol-mangling-version=v0`, passé par `--config` pour
  **s'ajouter** aux options du harness, comme `+avx2`, au lieu de les remplacer). L'ancien schéma, par
  défaut jusqu'à rustc 1.92, efface les paramètres génériques des noms, et les exceptions qui
  visent un type (`ChunksExactMut<u8>`) ne s'appliqueraient plus ;
- analyse **exactement** les `.rlib` que Cargo vient de produire (sortie `--message-format=json`), et
  pas tout le dossier, où restent des compilations périmées.

De son côté, ct-scan refuse de conclure (code 2) s'il n'a analysé aucun objet, ou aucune fonction du
périmètre. Un « 0 suspect » sur un mauvais dossier serait trompeur.

### Bilan des exceptions

ct-scan applique la **première** exception qui correspond. Une exception large placée en tête peut donc
couvrir en silence ce qu'une exception plus précise aurait dû justifier. `--bilan-exceptions` donne,
pour chaque exception, le nombre de cas qu'elle couvre, et combien elle est la **seule** à couvrir :

```
bilan des exceptions (cas couverts / dont seule à les couvrir) :
  n°1     418 / 166   source=core/src/slice/iter.rs
  n°2      80 / 0     appelee=sha3:: source=sha3-0.10.9/
```

- `0 / 0` : l'exception ne sert à rien dans cette analyse (mais peut-être pour une autre version) ;
- `N / 0` : tout ce qu'elle couvre est aussi couvert par une autre (redondante) ;
- un grand nombre dans la 2e colonne pour une exception large : relire ce qu'elle couvre.

Un « cas » est une instruction dans un contexte (un chemin d'appels et un point d'appel), pas un
résultat regroupé du rapport.

### Exceptions épinglées et versions de la pile de hachage

Les exceptions « hachage » sont épinglées à la version de la crate appelée
(`appelee = "sha3::"`, `source = "sha3-0.10.9/"`). Avec une autre version, elles ne s'appliquent
plus et les divisions réapparaissent. Mais les crates du dessous (keccak, block-buffer, sponge-cursor…)
apparaissent dans les **mêmes** chemins : changer l'une d'elles seule ne ferait rien réapparaître.
`non-regression.sh` compare donc les versions de toute la pile de hachage dans le `Cargo.lock` de chaque
harnais à une liste relue (`pile_de_hachage`). Si une version change, la non-régression échoue et
affiche la différence, par exemple `< sponge-cursor-0.1.0 > sponge-cursor-0.1.1`.

## Commandes (depuis WSL)

```bash
cd /mnt/c/Users/david/OneDrive/Bureau/Dev/rust-crypto/ct-scan

# Analyser un harness dans toutes les configurations
bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml

# Tout afficher (y compris public / hors périmètre)
bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml --verbeux

# Limiter les configurations
CIBLES=aarch64-unknown-linux-gnu OPTS=z bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml

# Autre bibliothèque : ml-kem (périmètre ml-kem + module-lattice + ctutils)
bash scan-matrice.sh ../etape4-mlkem/actuel exemples/ml-kem.toml

# fips203 (périmètre fips203 + subtle)
bash scan-matrice.sh ../etape4-fips203/actuel exemples/fips203.toml

# fips204 (périmètre fips204)
bash scan-matrice.sh ../etape4-fips204/actuel exemples/fips204.toml

# fips205 (périmètre fips205 ; exceptions : seulement sha2 / sha3 appelées)
bash scan-matrice.sh ../etape4-fips205/actuel exemples/fips205.toml

# slh-dsa (RustCrypto ; exceptions : écriture de la signature)
bash scan-matrice.sh ../etape4-slhdsa/actuel exemples/slh-dsa.toml

# libcrux (périmètre libcrux-ml-kem, libcrux-ml-dsa, libcrux-intrinsics, libcrux-secrets ;
# le harness compile aussi les chemins AVX2 / NEON)
bash scan-matrice.sh ../etape4-libcrux/actuel exemples/libcrux.toml

# crypto-bigint (périmètre crypto-bigint + ctutils ; exceptions avec `englobante`)
bash scan-matrice.sh ../etape4-cryptobigint/actuel exemples/crypto-bigint.toml
bash scan-matrice.sh ../etape4-cryptobigint/historique exemples/crypto-bigint.toml   # témoin 0.5.5

# Écrire aussi un rapport SARIF par configuration (6 fichiers .sarif dans ~/rapports-sarif)
SARIF=~/rapports-sarif bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml

# Tests de non-régression (17 harness, -Oz) :
#   à trouver : ml-dsa rc.2 (algebra.rs:67), ml-kem 0.1.0 (compress.rs:34), fips203 0.1.1 (helpers.rs),
#               fips204 0.1.0 (high_low.rs:43, + autres vraies fautes de cette version, listées),
#               crypto-bigint 0.5.5 (mul_mod.rs:16 : call __umodti3 ; + shl.rs:86)
#   propres   : ml-dsa rc.3, ml-kem 0.1.1, ml-kem 0.3.4, ml-kem master b26db85, fips203 0.1.2, fips203 0.5.0, fips204 0.5.0,
#               fips205 0.5.0, slh-dsa 0.2.0, libcrux 0.0.12, crypto-bigint 0.7.11, sntrup, hqc, frodo
#   avec un autre compilateur : TOOLCHAIN=1.89.0 (ou 1.92.0, nightly) bash non-regression.sh
#   corrigée  : fips204 0.1.1 (plus rien dans high_low.rs / helpers.rs) ; d'autres suspects connus
#               restent (`b % 5`, et sur ARM une division publique attribuée à une mauvaise ligne)
bash non-regression.sh

# Tests unitaires
cargo test
```

## Rapport SARIF

**SARIF** (*Static Analysis Results Interchange Format*, version 2.1.0, norme OASIS) est le format
JSON standard des outils d'analyse de code. GitHub l'affiche dans l'onglet *Security → Code
scanning*, et VS Code avec l'extension *SARIF Viewer*.

```bash
ct-scan --config exemples/ml-dsa.toml --sarif rapport.sarif --sarif-categorie "ml-dsa/x86_64/Oz" <dossier>
```

| Statut ct-scan | Dans le rapport SARIF |
|---|---|
| `SUSPECT` | résultat de niveau `error` |
| `public` | résultat de niveau `note`, **supprimé** (`suppressions`), avec la raison de l'exception : GitHub le cache, mais la décision reste écrite |
| `hors périmètre` | absent |

Chaque résultat contient le fichier et la ligne (si le DWARF les donne), le nom de la fonction, et un
message qui reprend tout le rapport texte (instruction, pile d'inlining). Il contient aussi une
**empreinte** stable (`partialFingerprints`), qui permet à GitHub de reconnaître le même résultat d'une
analyse à l'autre.

La **catégorie** (`--sarif-categorie`) distingue les rapports d'un même dépôt. Quand on envoie
plusieurs rapports du même outil, GitHub demande une catégorie différente pour chacun, sinon un rapport
remplace l'autre. `scan-matrice.sh` en donne donc une par configuration
(`<package>/<cible>/O<niveau>`).

Les rapports produits ont été validés contre le schéma officiel d'OASIS
(`sarif-schema-2.1.0.json`, avec le module Python `jsonschema`).

**Limite pour GitHub** : les fichiers signalés sont presque toujours dans le cache de Cargo
(`ml-dsa-0.1.0-rc.2/src/algebra.rs`), pas dans le dépôt. GitHub affiche l'alerte, le chemin et la
ligne, mais il ne peut pas montrer l'extrait de code. Il faut le lire dans `~/.cargo/registry/src/`.

## Organisation du code

| Fichier | Rôle |
|---|---|
| `src/main.rs` | arguments, boucle d'analyse, regroupement, affichage |
| `src/objet.rs` | lecture des archives/objets, relocations (DWARF, et cibles des appels), pile d'inlining |
| `src/graphe.rs` | graphe d'appels : chemins qui mènent du périmètre à une fonction (sans lecture de fichier) |
| `src/regles.rs` | instructions considérées comme dangereuses, par architecture, et routines de division |
| `src/noms.rs` | démanglage, décodage des constantes typenum, origine des fichiers source |
| `src/config.rs` | lecture du fichier TOML (périmètre, exceptions) |
| `src/sarif.rs` | rapport au format SARIF 2.1.0 (construction du JSON, sans lecture ni écriture de fichier) |

## Limites connues (phase 1)

- Ne détecte que les divisions. Les branchements et les accès mémoire qui dépendent d'un secret
  demandent un suivi des données : c'est la phase 2.
- Ne sait pas si une division porte sur un secret : c'est l'humain qui le décide et l'écrit
  dans les exceptions.
- Les exceptions s'appliquent par sous-chaîne : une exception trop large peut masquer un vrai problème.
- Quand le compilateur garde une fonction générique de `core` séparée (ex. `Chunks::size`), la pile
  d'inlining ne montre pas l'appelant. Le graphe d'appels le retrouve (voir plus haut), mais seulement
  pour les appels **directs**. Un appel par pointeur de fonction ou par `dyn Trait` (`call rax`,
  `blr x8`) n'a pas de cible connue et n'est pas suivi.
- Une exception large (`source = "core/src/slice/iter.rs"` sans `fonction` ni `lignes`) s'applique aussi
  aux chemins d'appels. Elle peut donc couvrir des sites qu'on n'a jamais vérifiés. Relire les chemins
  marqués `[excepté]` avec `--verbeux`.
- Sur ARM en `opt-level=z`, le compilateur regroupe du code identique dans des `OUTLINED_FUNCTION_n` :
  le DWARF n'y donne que le fichier source, sans numéro de ligne. **Chaque `.o` numérote les siennes
  à partir de 0** : pour retrouver les appelants, il faut chercher dans le même objet.
- Le numéro de ligne du DWARF peut être faux quand le compilateur **déplace** le calcul. Exemple
  (fips204 0.1.1, ARM) : `(Q−1)/(2γ2)` (ligne 175, dans la boucle de signature) ne dépend pas de la
  boucle, donc le compilateur la calcule une seule fois avant la boucle. Le DWARF l'attribue alors à la
  ligne 153, à la ligne 159, ou à aucune ligne, selon le niveau. Une exception sur ces lignes-là
  couvrirait d'autres calculs (la ligne 159 manipule un secret) : on garde ces suspects, vérifiés à la
  main. En cas de doute, lire le code machine.
- Pour vérifier à la main sur x86, utiliser `llvm-objdump --x86-asm-syntax=intel` : en syntaxe AT&T
  (par défaut), les divisions s'écrivent `divq` / `idivl` et une recherche de `div` les manque.
- Une fonction générique sur un type du harness (ex. `sign_finish<…, Rejoueur>`) est compilée dans
  la `.rlib` du **harness**, pas dans celle de la bibliothèque. C'est aussi le cas quand le harness
  choisit le paramètre générique (slh-dsa : `SigningKey<Sha2_128s>`) : presque tout le code de
  slh-dsa est dans `libharness_slhdsa-*.rlib`. ct-scan lit toutes les `.rlib`, mais pour vérifier à
  la main avec `llvm-objdump`, il faut regarder celle du harness.
- Le compilateur peut **ajouter** des divisions absentes du code source. Exemple : `ek.len() / 384`
  pour vérifier d'un coup les bornes de `ek[384*i..384*(i+1)]` (fips203 0.1.2, `opt-level=z`). ct-scan
  les signale, mais ne peut pas savoir que le dividende est une longueur : il faut le vérifier dans le
  code machine (`llvm-objdump`, voir `../etape4-fips203/RESULTATS.md`), puis l'excepter **par ligne**.
  La phase 2 pourra le faire automatiquement.
- Une exception par ligne dépend de la version : si le code source change, les numéros de ligne
  changent. C'est pour ça que le `source` des exceptions par ligne contient le numéro de version
  (`fips203-0.1.2/…`) : sur une autre version, elles ne s'appliquent plus et le suspect réapparaît.
- Quand une fonction manipule un secret mais que sa division porte sur une longueur (libcrux
  `gamma1_deserialize`), donner **à la fois** `fonction` et un `source` étroit (le fichier exact de
  la boucle). Une exception sur le seul nom de fonction masquerait une vraie faille inlinée dedans.
- ct-scan ne cherche que les divisions entières **scalaires**. Pour du code vectoriel (AVX2, NEON),
  vérifier à part qu'il n'y a pas d'autre forme de division : compter les mnémoniques contenant
  `div` avec `llvm-objdump` (voir `../etape4-libcrux/RESULTATS.md`).
- Une bibliothèque qui choisit son implémentation **à l'exécution** (libcrux : portable / AVX2 / NEON)
  n'a dans son binaire que les implémentations activées par les features. Le harness doit les activer,
  selon la cible, sinon elles ne sont pas analysées.
- Le dossier de compilation `~/cargo-target/scan/<nom-du-package>-<cible>-O<niveau>[-<rustc>]` porte le
  nom du **package** Cargo du harness (unique), pas celui de son dossier (`vuln`, `actuel`… se
  répètent). Il garde d'anciens `.rlib`, mais `scan-matrice.sh` ne les lit plus : il prend la liste
  donnée par Cargo.
- Une même `OUTLINED_FUNCTION_n` peut exister dans plusieurs `.o` avec des corps différents : le rapport
  les regroupe sous un seul nom (« 2 dans 2 objet(s) »). Pour une exception `appelants`, vérifier le
  corps et les appelants **dans chaque objet** (`llvm-objdump -dr`, relocations `R_AARCH64_CALL26`).
- Les routines de division (`__udivti3`…) sont reconnues par le **nom** lu dans la relocation de
  l'appel, donc seulement dans les `.o` non liés (les `.rlib`), ce que lit ct-scan. Dans un binaire
  déjà lié, ce nom a disparu de l'instruction.
- Pour une API à temps variable (`_vartime`), le danger n'est pas la division, c'est **qui l'appelle**.
  ct-scan ne suit le graphe d'appels que pour les divisions **hors** périmètre. Une fonction `_vartime`
  du périmètre, exceptée par `englobante`, n'est pas remontée jusqu'à ses appelants. Pour le vérifier à
  la main :
  - lancer `llvm-objdump -dr` sur chaque `.o` : la relocation de chaque `call` / `bl` nomme la cible
    (sur x86, entre bibliothèques : `R_X86_64_GOTPCREL`) ;
  - passer les noms de section (mangling « v0 », `.text._RNv…`) dans `rustfilt`, car `--demangle`
    ne les décode pas ;
  - enlever les hachages `::h…` et les suffixes `.llvm.N`.

  Voir `../etape4-cryptobigint/RESULTATS.md`.
