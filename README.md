# rust-crypto : la cryptographie post-quantique en Rust, de l'audit à l'usage

Le projet se déroule en **deux phases** :

| Phase | Sujet | Sections |
|---|---|---|
| **1** | **Auditer** : chasser les fuites temporelles dans les bibliothèques post-quantiques en Rust | §1 à §8 |
| **2** | **Utiliser** : authentifier le Remote ID des drones avec une construction post-quantique | §9 |

**Phase 1.** On cherche des **failles de sécurité invisibles dans le code source** : des endroits où
le **temps de calcul** d'un programme cryptographique dépend de la clé secrète. Un attaquant qui
chronomètre le programme peut alors, petit à petit, retrouver cette clé. On ne lit pas le code
Rust : on lit **le code machine que le compilateur a réellement produit**, parce que c'est souvent
le compilateur qui introduit le problème.

**Phase 2.** On met ces bibliothèques au service d'un cas concret de communication radio : les
messages d'identification que diffusent les drones (Remote ID) ne sont pas authentifiés, et
n'importe qui peut en fabriquer de faux. On conçoit, implémente et teste sur banc une
authentification qui résiste aux ordinateurs quantiques et tient dans le format radio existant.

> **Pas besoin de connaître Rust pour suivre.** Ce document explique les notions une par une.
> Le code est commenté en français.

---

## Sommaire

**Phase 1 : auditer**

1. [Le point de départ : une vraie faille](#1-le-point-de-départ--une-vraie-faille)
2. [Les notions à connaître](#2-les-notions-à-connaître)
3. [Organisation du projet](#3-organisation-du-projet)
4. [Installation](#4-installation)
5. [Les étapes, une par une](#5-les-étapes-une-par-une)
6. [Résultats obtenus](#6-résultats-obtenus)
7. [Feuille de route](#7-feuille-de-route)
8. [Pour aller plus loin](#8-pour-aller-plus-loin)

**Phase 2 : utiliser**

9. [Phase 2 : authentifier le Remote ID des drones](#9-phase-2--authentifier-le-remote-id-des-drones)

**Annexe**

10. [Expérience annexe : un LLM ouvert peut-il écrire une preuve F* ?](#10-expérience-annexe--un-llm-ouvert-peut-il-écrire-une-preuve-f-)

---

## 1. Le point de départ : une vraie faille

En **janvier 2026**, une faille a été trouvée dans `ml-dsa`, l'implémentation Rust de l'algorithme
de signature post-quantique ML-DSA, publiée par le projet RustCrypto.

- **Le problème** : une fonction (`decompose`) faisait une **division** sur des valeurs calculées
  à partir de la clé secrète. Or, sur beaucoup de processeurs, une division ne prend pas toujours
  le même temps : sa durée dépend des nombres divisés. Le temps de signature trahissait donc
  des informations sur la clé.
- **Comment elle a été trouvée** : en lisant l'**assembleur** compilé, pas le code source.
- **La correction** : remplacer la division par une **réduction de Barrett**, un calcul équivalent
  fait uniquement avec des multiplications et des décalages, en temps constant.

Liens :
- l'avis de sécurité : [GHSA-hcp2-x6j4-29j7](https://github.com/RustCrypto/signatures/security/advisories/GHSA-hcp2-x6j4-29j7) (CVE-2026-22705) ;
- la correction : [RustCrypto/signatures#1144](https://github.com/RustCrypto/signatures/pull/1144).

**L'idée du projet** : construire un outil qui fait automatiquement ce travail de détective, sur
plusieurs processeurs et plusieurs réglages du compilateur, puis l'utiliser sur d'autres bibliothèques.

---

## 2. Les notions à connaître

### Rust et sa compilation

| Terme | Explication |
|---|---|
| **Rust** | Langage compilé (comme C/C++), conçu pour éviter les erreurs de mémoire. Très utilisé en cryptographie. |
| **Crate** | Une bibliothèque ou un programme Rust. Exemple : `ml-dsa` est une crate. On les télécharge depuis [crates.io](https://crates.io). |
| **Cargo** | L'outil officiel de Rust : télécharge les crates, compile, lance les tests (`cargo build`, `cargo test`). |
| **Cargo.toml** | Le fichier de description d'un projet : son nom, ses dépendances (les crates qu'il utilise). |
| **Mode release** | Compilation optimisée (`cargo build --release`). C'est ce que les utilisateurs exécutent, donc ce qu'il faut analyser. |
| **opt-level** | Le niveau d'optimisation : `3` = vitesse maximale (par défaut en release), `s` et `z` = taille minimale. **Le même code source peut être sûr dans un réglage et vulnérable dans un autre.** |
| **Assembleur** | Le code machine sous forme lisible : les instructions que le processeur exécute (`add`, `mul`, `div`…). |
| **x86_64 / aarch64** | Deux familles de processeurs : PC et serveurs Intel/AMD d'un côté, ARM (téléphones, Mac M1+, Raspberry Pi, serveurs) de l'autre. Le code machine est différent sur chacune. |
| **Cible (target)** | La plateforme pour laquelle on compile, par exemple `aarch64-unknown-linux-gnu`. On peut compiler pour ARM depuis un PC : c'est la *compilation croisée*. |
| **Générique** | Une fonction écrite une fois pour plusieurs types. `ml-dsa` est générique sur le niveau de sécurité (`MlDsa44`, `MlDsa65`, `MlDsa87`). |
| **Monomorphisation** | Le compilateur ne produit le code machine d'une fonction générique que pour les types **réellement utilisés**. Sans programme qui appelle `sign` avec `MlDsa65`, il n'y a aucun code à analyser. |
| **Harness** | Un petit programme « d'appui » qui appelle la bibliothèque avec des types concrets, pour forcer la génération du code. |
| **Inlining** | Le compilateur recopie le corps d'une petite fonction dans celle qui l'appelle. La fonction « disparaît » dans le binaire. |
| **DWARF** | Des informations de débogage ajoutées au binaire, qui relient chaque instruction à sa ligne de code source. Grâce à elles, l'outil peut dire « cette division vient de `algebra.rs:67` ». |
| **Symbole / démanglage** | Dans le binaire, les noms de fonctions sont encodés de façon illisible (*mangling*). Le démanglage les rend lisibles. |

### Fuites temporelles

| Terme | Explication |
|---|---|
| **Canal auxiliaire** (*side-channel*) | Une fuite d'information par un effet physique (temps, consommation électrique, cache…), et non par le résultat du programme. |
| **Fuite temporelle** (*timing side-channel*) | Le temps d'exécution dépend d'un secret. En mesurant des milliers d'exécutions, un attaquant reconstitue la clé. |
| **Secret / public** | *Secret* : la clé privée et tout ce qui en est calculé. *Public* : ce que l'attaquant connaît déjà (message, clé publique, tailles des tableaux…). **Seuls les calculs sur des secrets posent problème.** |
| **Temps constant** | Règle de programmation selon laquelle le temps de calcul ne dépend jamais des secrets. Sur des données secrètes, on évite : ① les **divisions**, ② les **`if`** (branchements), ③ les **accès `tableau[secret]`** (à cause du cache du processeur). |
| **Réduction de Barrett** | Technique pour calculer `x / q` ou `x mod q` sans instruction de division : on multiplie par une constante précalculée, puis on décale. |
| **Faux positif** | Une alerte de l'outil qui n'est pas une vraie faille. Exemple : une division sur la *taille* d'un tableau, qui est publique. |

> **Analogie** : imaginez une serrure qui met un peu plus de temps à répondre « faux » quand le
> premier chiffre du code est bon. En chronométrant, on trouve le code chiffre par chiffre.
> C'est exactement le principe d'une fuite temporelle.

### Cryptographie post-quantique (PQC)

Un **ordinateur quantique** suffisamment puissant casserait RSA et les courbes elliptiques,
qui protègent aujourd'hui Internet. La **cryptographie post-quantique** repose sur d'autres
problèmes mathématiques, principalement les **réseaux euclidiens** (*lattices*), qui résistent
aussi aux ordinateurs quantiques. En 2024, l'institut américain NIST a publié trois standards :

| Standard | Algorithme | Rôle | Ancien nom |
|---|---|---|---|
| FIPS 203 | **ML-KEM** | échange de clé | Kyber |
| FIPS 204 | **ML-DSA** | signature numérique | Dilithium |
| FIPS 205 | **SLH-DSA** | signature numérique (à base de hachage) | SPHINCS+ |

Ces algorithmes font beaucoup de calculs **modulo q**, avec des nombres comme 3329 (ML-KEM) ou
8 380 417 (ML-DSA) qui ne sont pas des puissances de 2. La tentation d'utiliser `/` ou `%`
y est donc forte, d'où des divisions, d'où des fuites. Des failles de ce type ont déjà été
trouvées : **KyberSlash** (divisions dans Kyber, 2023-2024) et **Clangover** (le compilateur
Clang a transformé du code sûr en code avec un `if`, 2024).

---

## 3. Organisation du projet

```
rust-crypto/
├── README.md              ← ce fichier
├── .cargo/config.toml     ← à créer soi-même (non versionné) : compilation hors des sources (voir §4)
│
├── etape1-div/            ← ÉTAPE 1 : voir une division dans l'assembleur
│   └── src/lib.rs            6 petites fonctions : division, Barrett, if, masque…
│
├── etape2-mldsa/          ← ÉTAPE 2 : retrouver la vraie faille à la main
│   ├── harness.rs            appelle sign() de ml-dsa pour les 3 niveaux de sécurité
│   ├── vuln/Cargo.toml       → utilise ml-dsa 0.1.0-rc.2 (vulnérable)
│   ├── fixed/Cargo.toml      → utilise ml-dsa 0.1.0-rc.3 (corrigée)
│   ├── chercher-divisions.sh recherche "à la main" (bash + grep)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── ct-scan/               ← ÉTAPE 3 : l'outil automatique
│   ├── README.md             mode d'emploi détaillé de l'outil
│   ├── src/                  le code du scanner (Rust)
│   ├── exemples/ml-dsa.toml  configuration : périmètre + exceptions justifiées
│   ├── exemples/ml-kem.toml  idem pour ml-kem
│   ├── exemples/fips203.toml idem pour fips203
│   ├── exemples/fips204.toml idem pour fips204
│   ├── exemples/fips205.toml idem pour fips205 (sans aucune exception)
│   ├── exemples/slh-dsa.toml idem pour slh-dsa
│   ├── exemples/libcrux.toml idem pour libcrux (ML-KEM + ML-DSA)
│   ├── scan-matrice.sh       compile et analyse dans toutes les configurations (TOOLCHAIN=… : autre rustc)
│   ├── test-scan-matrice.sh  vérifie scan-matrice.sh avec un autre rustc (8 contrôles)
│   └── non-regression.sh     vérifie que l'outil détecte toujours les failles connues
│
├── etape4-mlkem/          ← ÉTAPE 4 : premier passage sur une autre bibliothèque
│   ├── actuel/               harness pour ml-kem 0.3.4 (keygen, encaps, decaps)
│   ├── dev/                  même harness sur la branche master (dépôt git, commit figé)
│   ├── historique/           harness pour ml-kem 0.1.x :
│   │   ├── vuln/               → 0.1.0 (division type KyberSlash)
│   │   └── fixed/              → 0.1.1 (corrigée)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── etape4-fips203/        ← ÉTAPE 4 (suite) : une autre implémentation de ML-KEM
│   ├── actuel/               harness pour fips203 0.5.0
│   ├── historique/           harness pour fips203 0.1.x (vuln = 0.1.1, fixed = 0.1.2)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── etape4-fips204/        ← ÉTAPE 4 (suite) : une autre implémentation de ML-DSA
│   ├── actuel/               harness pour fips204 0.5.0
│   ├── historique/           harness pour fips204 0.1.x (vuln = 0.1.0, fixed = 0.1.1)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── etape4-fips205/        ← ÉTAPE 4 (suite) : SLH-DSA, signature à base de hachage
│   ├── actuel/               harness pour fips205 0.5.0 (les 12 jeux de paramètres)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── etape4-slhdsa/         ← ÉTAPE 4 (suite) : une autre implémentation de SLH-DSA (RustCrypto)
│   ├── actuel/               harness pour slh-dsa 0.2.0 (les 12 jeux de paramètres)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── etape4-libcrux/        ← ÉTAPE 4 (suite) : libcrux (Cryspen), en partie vérifiée formellement
│   ├── actuel/               harness pour libcrux-ml-kem + libcrux-ml-dsa 0.0.12 (portable + AVX2 / NEON)
│   └── RESULTATS.md          ce qu'on a trouvé
│
├── etape4-cryptobigint/   ← ÉTAPE 4 (suite) : crypto-bigint, les grands entiers (RSA, courbes elliptiques)
│   ├── actuel/               harness pour crypto-bigint 0.7.11 (Uint, BoxedUint, Montgomery)
│   ├── historique/           témoin 0.5.5 (division 128 bits par appel à __umodti3)
│   └── RESULTATS.md          ce qu'on a trouvé
├── etape4-sntrup/         ← ÉTAPE 4 (suite) : sntrup-kem, Streamlined NTRU Prime (6 jeux)
│   ├── actuel/               harness + tests (vecteurs IETF) : x86 scalaire, ARM NEON
│   ├── avx2/                 même harness, AVX2 activé pour x86 (.cargo/config.toml)
│   └── scalaire/             même harness, fonctionnalité force-scalar (code scalaire sur ARM)
├── etape4-hqc/            ← ÉTAPE 4 (suite) : hqc-kem, KEM à base de codes correcteurs (3 niveaux)
│   └── actuel/               harness + tests (9 vecteurs officiels de la référence HQC)
├── etape4-frodo/          ← ÉTAPE 4 (suite) : frodo-kem, FrodoKEM et eFrodoKEM (12 variantes)
│   ├── actuel/               harness + tests (12 vecteurs officiels), version publiée 0.1.0
│   └── dev/                  même harness et mêmes tests, dépôt KEMs (0.2.0, commit b26db85)
│
└── phase2-remoteid/       ← PHASE 2 : authentifier le Remote ID des drones (voir §9)
    ├── RESULTATS-2.1.md      étape 2.1 : ce que disent les sources (tailles, cadences, DRIP, OSNMA)
    ├── RESULTATS-2.2.md      étape 2.2 : la bibliothèque, le simulateur, leurs résultats
    ├── RESULTATS-2.3.md      étape 2.3 : alarme d'horloge, points de reprise, banc virtuel
    ├── RESULTATS-2.4.md      étape 2.4 : comparaison mesurée avec DRIP (RFC 9575)
    ├── tesla-rid/            étape 2.2 : bibliothèque Rust no_std (chaîne, étiquettes, format,
    │   │                     ancrage ML-DSA, émetteur, récepteur) + 57 tests
    │   └── checkct/          étape 2.3b : driver cargo-checkct (7 points d'entrée, temps constant)
    ├── rid-trames/           étape 2.3c : trames F3411 + beacon Wi-Fi (no_std), 24 tests
    │   └── oracle/           tests seulement : opendroneid-core-c (C) compilée et appelée par FFI
    ├── rid-auth/             étape 2.3c.2 : TESLA dans les trames (blocs, ancrage en 18 fragments
    │                         dont une tête d'empreintes, détecteur ; 2.3c.6 : morceaux attendus
    │                         protégés ; 2.4 : ancrage reçu hors radio), 20 tests
    ├── brouillon/            étape 2.4 (option) : brouillon IETF « TESLA dans un Frame DRIP »
    ├── rid-drip/             étape 2.4 : DRIP (Link, Wrapper, Frame Ed25519, détecteur), no_std,
    │                         vérifié contre les vecteurs de la RFC 9575, 26 tests
    ├── rid-hybride/          étape 2.4 (option) : bloc TESLA dans un Frame DRIP, cSHAKE128,
    │                         vecteurs du brouillon relus par les tests, no_std, 13 tests
    ├── banc/                 étape 2.3c.3 : émetteur (légitime, usurpateur, rejeu, falsification) et
    │                         détecteur sur radios mac80211_hwsim, `preparer.sh`, `campagnes.sh`
    │                         (2.3c.4 : faux-fragments, mesures ; 2.3c.6 : `--nourries` ; 2.4 : mode
    │                         `drip`, `detecteur --drip`, `couts`, `--registre`, campagnes
    │                         `comparaison` et `registre`), 19 tests
    └── simulateur/           étape 2.2 : vols simulés (pertes, horloge, attaquants), `--demo`
```

---

## 4. Installation

### Deux machines, deux systèmes

Le projet a été commencé sous **Windows + WSL** (étapes 1 à 5, phase 2 jusqu'à 2.3c.5) et se poursuit
depuis le 8 décembre 2026 sur un **Mac Apple Silicon**. Sur Mac, le travail se répartit en deux :

| Où | Quoi |
|---|---|
| **macOS, directement** | tout ce qui compile et teste du Rust : `ct-scan`, les harness des étapes 1 à 5, `tesla-rid`, `rid-trames`, `rid-auth`, `simulateur`, la compilation `no_std` pour RISC-V et ARM. Les scans visent des cibles Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) : on ne compile que des bibliothèques (`--lib`), sans édition de liens, donc sans éditeur de liens Linux. |
| **une machine virtuelle Linux** | ce qui n'existe que sous Linux : **binsec** (sur lequel s'appuie cargo-checkct, `phase2-checkct/` et étape 2.3b) et le **banc** Remote ID (`mac80211_hwsim`, sockets `AF_PACKET`). |

Les sources restent à un seul endroit, sur le Mac ; la machine virtuelle les voit par un dossier
partagé. Les **fichiers compilés** (des milliers, régénérables) vont hors du dossier source, grâce à
un fichier `.cargo/config.toml` à la racine du projet. Ce fichier contient un chemin propre à chaque
machine : il **n'est pas dans le dépôt Git** (`.gitignore`, racine seulement : les `.cargo/` des
sous-dossiers, comme `etape4-sntrup/avx2/.cargo/`, font partie du projet).

### Sur Mac (une seule fois)

Dans le Terminal :

```bash
# 1. Outils de compilation C d'Apple (clang, ar, git, python3 ; nécessaires à Capstone et à cc)
xcode-select --install

# 2. Rust (installeur officiel rustup), puis recharger l'environnement
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env

# 3. Le compilateur des résultats, les cibles et llvm-objdump
rustup default 1.100.1
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu \
                  riscv32imac-unknown-none-elf thumbv7em-none-eabihf
rustup component add llvm-tools

# 4. Les autres versions de rustc de l'étape 5 (1.85.0 : test de scan-matrice.sh),
#    avec les deux cibles des scans
for tc in 1.85.0 1.89.0 1.92.0 nightly; do
  rustup toolchain install $tc --profile minimal \
    --target x86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu
done

# 5. Affichage d'assembleur et démêlage des symboles
cargo install cargo-show-asm rustfilt

# 6. La référence C du Remote ID (oracle des tests de rid-trames, émetteur du banc)
mkdir -p ~/depots
git clone https://github.com/opendroneid/opendroneid-core-c ~/depots/opendroneid-core-c
```

Puis la configuration Cargo, voir [« Créer la configuration Cargo »](#créer-la-configuration-cargo-avant-toute-compilation).

Vérification :

```bash
(cd ct-scan && cargo build --release && bash test-scan-matrice.sh)  # 1.85.0, sntrup/avx2 compris
bash ct-scan/non-regression.sh
(cd phase2-remoteid/tesla-rid && cargo test)
```

### La machine virtuelle Linux (une seule fois)

On utilise **Lima** : une machine virtuelle Ubuntu en ligne de commande, qui partage le dossier
personnel du Mac **au même chemin** (`/Users/<nom>/...`). Elle est en ARM64, comme le Mac : pas
d'émulation, binsec analyse quand même les binaires x86 et ARM.

```bash
# Sur le Mac
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"  # si Homebrew manque
brew install lima
limactl start --name=linux --cpus=4 --memory=8 --mount-writable template://ubuntu-lts
limactl shell linux          # ouvre un terminal dans la machine virtuelle
```

Dans la machine virtuelle :

```bash
# 1. Outils système (build-essential fournit `cc`, l'éditeur de liens dont Rust a besoin)
sudo apt update
sudo apt install -y build-essential curl git python3 pkg-config iw opam libgmp-dev libmpfr-dev
cc --version              # doit répondre ; sinon, la ligne précédente a échoué
# Le module mac80211_hwsim : le noyau d'Ubuntu 26.04 sous Lima (7.0.0-44-generic) l'a déjà, et
# le paquet linux-modules-extra n'existe pas pour lui. Sur un autre noyau, si la ligne suivante
# échoue, installer d'abord `linux-modules-extra-$(uname -r)` (à part : un paquet introuvable fait
# refuser toute une commande apt). On doit voir wlan0, wlan1 et wlan2 :
sudo modprobe mac80211_hwsim radios=3 && iw dev | grep Interface && sudo modprobe -r mac80211_hwsim

# 2. Rust (même version que sur le Mac)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env
rustup default 1.100.1
rustup component add llvm-tools

# 3. Fichiers compilés DANS la machine virtuelle : ils ne doivent pas se mélanger à ceux du Mac
#    (cette variable passe avant le .cargo/config.toml partagé)
echo 'export CARGO_TARGET_DIR=$HOME/cargo-target/rust-crypto' >> ~/.bashrc

# 4. binsec et cargo-checkct (voir phase2-checkct/README.md ; 20 à 40 minutes)
opam init -y --bare --disable-sandboxing
opam switch create checkct ocaml-base-compiler.5.4.1
eval $(opam env --switch=checkct)
opam install -y binsec.0.11.3 unisim_archisec.0.0.14 bitwuzla-cxx
cargo install --locked --git https://github.com/Ledger-Donjon/cargo-checkct cargo-checkct

# 5. La référence C, dans la machine virtuelle aussi (build.rs la cherche dans ~/depots)
mkdir -p ~/depots
git clone https://github.com/opendroneid/opendroneid-core-c ~/depots/opendroneid-core-c
```

Ensuite, dans la machine virtuelle, `cd /Users/<nom>/projets/crypto-post-quant-failles` et les
commandes du banc et de cargo-checkct s'utilisent telles qu'écrites dans les résultats (le mot
« WSL » y désigne désormais cette machine virtuelle).

### Créer la configuration Cargo (avant toute compilation)

Sur la machine où l'on compile (le Mac ; sous Windows, le terminal WSL), à la racine du projet,
**une seule fois** :

```bash
mkdir -p .cargo
cat > .cargo/config.toml <<EOF
# Fichiers compilés hors du dossier source (plus rapide, pas de synchronisation inutile).
# Propre à cette machine : ce fichier n'est pas versionné (voir .gitignore).
[build]
target-dir = "$HOME/cargo-target/rust-crypto"
EOF
cat .cargo/config.toml    # vérifier : le chemin doit commencer par /Users/<nom>/ (ou /home/<nom>/)
```

Cargo ne comprend ni `~` ni `$HOME` dans ce fichier : il lui faut un chemin **complet**. C'est
le terminal qui remplace `$HOME` par le vrai chemin au moment où il écrit le fichier.

Si on oublie cette étape, tout fonctionne quand même, mais chaque dossier compilé reçoit un
sous-dossier `target/` dans les sources (ignoré par Git ; sous Windows, OneDrive le synchronisait
inutilement). Les scripts de `ct-scan` (`scan-matrice.sh`, `non-regression.sh`) ne dépendent pas de
ce fichier : ils choisissent eux-mêmes leur dossier de compilation (`~/cargo-target/scan/`).

### Historique : la mise en place sous Windows (WSL)

Les résultats des étapes 1 à 5 et de la phase 2 jusqu'à 2.3c.5 ont été obtenus ainsi
(**rustc 1.100.1**, Ubuntu sous WSL 2). Les sources étaient dans le dossier Windows (sauvegardé par
OneDrive), la compilation dans WSL. Dans PowerShell :

```powershell
# 1. WSL avec Ubuntu (si pas déjà installé ; redémarrage nécessaire)
wsl --install -d Ubuntu

# 2. Outils de compilation C (nécessaires à la bibliothèque Capstone)
wsl -e bash -lc "sudo apt update && sudo apt install -y build-essential curl python3"

# 3. Rust (installeur officiel rustup)
wsl -e bash -lc "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"

# 4. La cible ARM et l'outil d'affichage d'assembleur
wsl -e bash -lc "source ~/.cargo/env && rustup target add aarch64-unknown-linux-gnu && cargo install cargo-show-asm"
```

Puis, pour ouvrir un terminal dans le projet : `wsl`, puis `cd /mnt/c/chemin/vers/le/projet`
(`/mnt/c/...` est la façon dont Linux voit le disque `C:` de Windows).

---

## 5. Les étapes, une par une

### Étape 1 : voir une division de ses propres yeux

**But** : comprendre ce que le compilateur fait d'une division, avant de chercher quoi que ce soit.

```bash
cd etape1-div
cargo test --release      # vérifie que Barrett donne le même résultat que %

# Affiche l'assembleur d'une fonction, réglage "taille minimale"
CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo asm --lib --release --simplify decompose_naif

# Même chose en réglage "vitesse", puis pour ARM
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo asm --lib --release --simplify decompose_naif
CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo asm --lib --release --simplify --target aarch64-unknown-linux-gnu decompose_naif
```

**Ce qu'on observe** pour `r / 523776` (la division de ML-DSA) :

| | `opt-level=3` | `opt-level=z` |
|---|---|---|
| x86_64 | `mul` (multiplication : **sûr**) | `div ecx` (**fuite**) |
| aarch64 | `umulh` (**sûr**) | `udiv w0, w0, w8` (**fuite**) |

**Le même code source** donne un binaire sûr ou vulnérable selon un simple réglage. C'est pour ça
qu'on analyse le binaire et pas le code source. La version Barrett, elle, ne contient jamais de
division, quel que soit le réglage.

### Étape 2 : retrouver la vraie faille à la main

**But** : vérifier sur la vraie bibliothèque `ml-dsa` qu'on sait retrouver la faille connue.

```bash
cd etape2-mldsa
(cd vuln && cargo test --release)    # signe un message, vérifie la signature
(cd fixed && cargo test --release)   # même chose avec la version corrigée
bash chercher-divisions.sh           # cherche les divisions dans 8 configurations
```

Les deux versions produisent **exactement la même signature** : la correction change la façon de
calculer, pas le résultat. Les détails sont dans [`etape2-mldsa/RESULTATS.md`](etape2-mldsa/RESULTATS.md).

### Étape 3 : l'outil automatique `ct-scan`

**But** : automatiser l'étape 2, de façon fiable et lisible.

```bash
cd ct-scan
cargo test                                                         # tests unitaires
bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml     # analyse complète
bash non-regression.sh                                             # vuln détectée, fixed propre
```

**Comment il fonctionne :**

```
   harness (etape2-mldsa)
          │  cargo build --release, pour chaque cible × opt-level
          ▼
   fichiers .rlib (archives de code machine + DWARF)
          │  ct-scan
          ▼
   1. désassembler chaque fonction            (bibliothèque Capstone)
   2. repérer div / idiv / udiv / sdiv        (src/regles.rs)
   3. retrouver la ligne source et l'inlining (DWARF, bibliothèques gimli/addr2line)
   4. classer : SUSPECT / public / hors périmètre  (exemples/ml-dsa.toml)
          ▼
   rapport + code de sortie (0 = rien, 1 = suspect)
```

**Exemple de sortie :**

```
[SUSPECT] division entière (x86_64) — ml-dsa-0.1.0-rc.2/src/algebra.rs:67
    instruction : div ecx
    dans        : <Elem<BaseField> as Decompose>::decompose::<523776>
    pourquoi    : la durée de DIV/IDIV dépend de la valeur des opérandes sur de nombreux processeurs x86
```

**Le fichier de configuration** liste les divisions examinées à la main et jugées sans danger.
Chaque exception doit être **justifiée**, pour qu'on puisse relire et contester ce choix :

```toml
perimetre = ["ml-dsa"]

[[public]]
source = "core/src/iter/adapters/step_by.rs"
raison = "NTT : le pas de boucle 2*len est un compteur, indépendant de la clé"
```

Le mode d'emploi complet est dans [`ct-scan/README.md`](ct-scan/README.md).

### Étape 4 : passer à `ml-kem`

**But** : utiliser l'outil sur une bibliothèque qu'on n'a pas étudiée pour le concevoir.

```bash
(cd etape4-mlkem/actuel && cargo test --release)                    # le harness fonctionne
cd ct-scan
bash scan-matrice.sh ../etape4-mlkem/actuel exemples/ml-kem.toml    # version actuelle
bash scan-matrice.sh ../etape4-mlkem/historique/vuln exemples/ml-kem.toml
```

Deux découvertes en chemin :
- l'arithmétique de ml-kem 0.3 a été déplacée dans une crate à part, **`module-lattice`**, qu'il faut
  ajouter au périmètre. Sinon l'outil ne regarde plus le code intéressant ;
- la toute première version, **ml-kem 0.1.0**, contenait une vraie division sur un secret (le même
  défaut que KyberSlash), corrigée en 0.1.1. Elle sert maintenant de **deuxième témoin** au test de
  non-régression. Cette version a été retirée de crates.io (*yanked*), mais on peut encore la forcer
  avec `cargo update -p ml-kem --precise 0.1.0`.

Les détails sont dans [`etape4-mlkem/RESULTATS.md`](etape4-mlkem/RESULTATS.md).

### Étape 4 (suite) : `fips203`, une deuxième implémentation de ML-KEM

**But** : comparer deux équipes qui implémentent le même standard.

```bash
(cd etape4-fips203/actuel && cargo test --release)   # 6 tests, dont l'accord avec ml-kem
cd ct-scan
bash scan-matrice.sh ../etape4-fips203/actuel exemples/fips203.toml
```

À partir d'ici, les tests sont **écrits avant le code** : on lance `cargo test`, on constate l'échec
(les fonctions n'existent pas encore), puis on écrit le code jusqu'à ce que tout passe. Un des tests
compare le secret obtenu avec celui de `ml-kem`. Avec les mêmes entrées, deux implémentations
correctes de FIPS 203 doivent donner le même résultat.

Ce qu'on y apprend : le compilateur peut **ajouter** des divisions absentes du code source. Ici,
`longueur ÷ 384` sert à vérifier des bornes de tableaux. Voir [`etape4-fips203/RESULTATS.md`](etape4-fips203/RESULTATS.md).

### Étape 4 (suite) : `fips204`, une deuxième implémentation de ML-DSA

**But** : vérifier si le défaut d'origine (la division dans `decompose`) existe aussi chez une
autre équipe.

```bash
(cd etape4-fips204/actuel && cargo test --release)   # 6 tests, dont l'accord avec ml-dsa
cd ct-scan
bash scan-matrice.sh ../etape4-fips204/actuel exemples/fips204.toml
bash scan-matrice.sh ../etape4-fips204/historique/vuln exemples/fips204.toml
```

Avec les mêmes entrées, fips204 0.5.0 et ml-dsa rc.3 produisent **la même signature, octet pour
octet**. Et la toute première version, fips204 0.1.0, avait bien le même défaut que ml-dsa rc.2,
visible **dès `opt-level=3`**, parce que le diviseur y arrive en argument d'une fonction non inlinée.
Voir [`etape4-fips204/RESULTATS.md`](etape4-fips204/RESULTATS.md).

### Étape 4 (suite) : `fips205`, SLH-DSA (signature à base de hachage)

**But** : voir ce que donne l'outil sur un schéma qui n'a presque pas d'arithmétique.

```bash
(cd etape4-fips205/actuel && cargo test --release)   # 7 tests, dont l'accord avec slh-dsa (RustCrypto)
cd ct-scan
bash scan-matrice.sh ../etape4-fips205/actuel exemples/fips205.toml
```

La référence indépendante, `slh-dsa`, est ici une *dev-dependency* : elle sert aux tests et n'entre
pas dans l'analyse. Résultat : **0 suspect sans aucune exception**, une première, confirmée en
comptant les divisions directement dans le code machine. Voir [`etape4-fips205/RESULTATS.md`](etape4-fips205/RESULTATS.md).

### Étape 4 (suite) : `slh-dsa`, une deuxième implémentation de SLH-DSA

**But** : refaire l'analyse de fips205 sur une autre équipe, et terminer la vérification croisée.

```bash
(cd etape4-slhdsa/actuel && cargo test --release)   # 6 tests, dont l'accord avec fips205 sur les 12 jeux
cd ct-scan
bash scan-matrice.sh ../etape4-slhdsa/actuel exemples/slh-dsa.toml
```

Même standard, mêmes signatures, mais pas le même binaire. slh-dsa découpe sa signature avec
`chunks_exact_mut(taille)`, et le compilateur y laisse des divisions `longueur ÷ taille` à `-Oz`.
Elles sont sans danger, mais il faut 6 exceptions, contre 0 pour fips205. Voir
[`etape4-slhdsa/RESULTATS.md`](etape4-slhdsa/RESULTATS.md).

### Étape 4 (suite) : `libcrux`, du code vérifié formellement

**But** : voir si une preuve formelle sur le code source protège aussi le code machine.

```bash
(cd etape4-libcrux/actuel && cargo test --release)   # 14 tests, dont l'accord avec fips203 / fips204
cd ct-scan
bash scan-matrice.sh ../etape4-libcrux/actuel exemples/libcrux.toml
```

Deux nouveautés :
- libcrux contient **trois implémentations** de chaque calcul : portable, AVX2 (x86) et NEON (ARM),
  choisies à l'exécution. Pour les analyser, le `Cargo.toml` active les features `simd256` /
  `simd128` **selon la cible** (`[target.'cfg(target_arch = "x86_64")'.dependencies]`) ;
- les annotations de preuve (`hax_lib::fstar!(…)`) contiennent des `%` et des `/`, mais le compilateur
  Rust les ignore. Seul le code machine dit la vérité.

Résultat : à `-Oz`, le compilateur produit bien des `div` dans ce code prouvé, jusqu'à 25 par
configuration. Elles sont **toutes sans danger** (compteurs de boucle, longueurs, indices de la
matrice publique), mais il a fallu le vérifier une par une dans le code machine. Voir
[`etape4-libcrux/RESULTATS.md`](etape4-libcrux/RESULTATS.md).

### Étape 4 (suite) : `crypto-bigint`, les grands entiers

**But** : analyser la base de RSA et des courbes elliptiques de RustCrypto. Ce n'est pas de la crypto
post-quantique, mais une division sur un secret y toucherait beaucoup de monde.

```bash
(cd etape4-cryptobigint/actuel && cargo test --release)       # 15 tests, comparés à num-bigint
(cd etape4-cryptobigint/historique && cargo test --release)   # 2 tests
cd ct-scan
bash scan-matrice.sh ../etape4-cryptobigint/actuel exemples/crypto-bigint.toml
```

Trois nouveautés :
- **les API `_vartime`** : la crate annonce par le nom les fonctions à temps variable. Leurs divisions
  sont normales, mais il faut vérifier **qui les appelle**. On a construit le graphe d'appels du code
  machine : seules d'autres fonctions `_vartime` les appellent ;
- **le critère `englobante`** (ct-scan) : il ne regarde que la fonction qui contient la division.
  Ainsi, une fonction `_vartime` inlinée dans du code en temps constant reste signalée ;
- **les divisions cachées dans un appel** : `u128 % u128` n'existe pas en une instruction. Le
  compilateur appelle `__umodti3`, et ct-scan ne voyait que le `call`. Il reconnaît maintenant ces
  routines. C'est ainsi qu'il trouve, dans la 0.5.5, `mul_mod_special` (`mul_mod.rs:16`).

Résultat sur la 0.7.11 : 26 / 24 suspects (x86 / ARM, O3) sans exception, **0** avec les 7
exceptions vérifiées. Les failles corrigées en 0.7.6 et 0.7.11 étaient des branchements, que ct-scan ne cherche pas.
Voir [`etape4-cryptobigint/RESULTATS.md`](etape4-cryptobigint/RESULTATS.md).

### Étape 4 (suite) : `sntrup-kem`, Streamlined NTRU Prime

**But** : la première des nouvelles cibles du dépôt RustCrypto/KEMs. NTRU Prime calcule modulo 3 et
modulo un q **premier** (4591 pour sntrup761, celui d'OpenSSH). Il n'y a pas de NTT, et l'encodage des
clés et des chiffrés est en base variable, avec des quotients et des restes par des modules qui ne
sont pas des puissances de 2. C'est le terrain idéal pour une division. La crate est récente
(0.1.0-rc.0, sources identiques au dépôt git) et annonce « du temps constant partout ».

```bash
(cd etape4-sntrup/actuel && cargo test --release)   # 5 tests, dont les vecteurs du brouillon IETF
cd ct-scan
bash scan-matrice.sh ../etape4-sntrup/actuel exemples/sntrup-kem.toml
```

Une nouveauté : **le code SIMD est choisi à la compilation** (`#[cfg(target_feature = "avx2")]`), pas
à l'exécution. Une compilation x86_64 ordinaire ne contient donc que le code scalaire, et le code AVX2
n'aurait jamais été scanné. D'où trois harness qui partagent le même source et les mêmes tests :
`actuel` (x86 scalaire, ARM NEON), `avx2` (un `.cargo/config.toml` active AVX2 : 277 instructions
vectorielles de plus) et `scalaire` (fonctionnalité `force-scalar`, pour ARM).

Résultat, identique sur les trois variantes : 3 suspects à O3 et Os, 8 à Oz, **0** avec les 4
exceptions vérifiées. La seule division du source est dans le décodage (`encoding.rs:36`) :
`v = 2^31 ÷ m`. Le code machine le confirme : le dividende est la constante `0x80000000`, et le
diviseur est un module calculé à partir de q seul. La donnée décodée passe ensuite par deux
réductions de Barrett, sans division. Elle n'existe que parce que les paramètres sont lus à
l'exécution : le compilateur ne voit pas m comme une constante. Les autres divisions (Oz) portent sur
des longueurs, et sur ⌈q/3⌉.

**Bilan** : aucune division matérielle sur un secret dans sntrup-kem 0.1.0-rc.0, sur les trois
chemins de code. Côté branchements (hors du champ de ct-scan), on note : la génération de clés
recommence tant que g n'est pas inversible (un nombre d'essais secret, mais indépendant de la clé
finale), et `decode_single` branche sur m (public).

### Étape 4 (suite) : `hqc-kem`, un KEM à base de codes correcteurs

**But** : HQC (*Hamming Quasi-Cyclic*), choisi par le NIST en 2025 comme KEM de secours à ML-KEM
(future norme FIPS 207). Il ne repose pas sur des réseaux euclidiens mais sur des **codes correcteurs**.
Pour déchiffrer, il faut **décoder** un mot bruité qui dépend du secret (Reed-Muller puis
Reed-Solomon). Un décodeur dont la durée dépend des erreurs est une fuite connue : plusieurs attaques
temporelles contre HQC ont été publiées entre 2020 et 2022, dont *« Don't reject this »* (2022) sur le
tirage par rejet.

```bash
(cd etape4-hqc/actuel && cargo test --release)   # 5 tests, dont 9 vecteurs officiels de la référence
cd ct-scan
bash scan-matrice.sh ../etape4-hqc/actuel exemples/hqc-kem.toml
```

Version publiée 0.1.0-rc.0 : son code est identique au dépôt git, seuls des tests diffèrent. Pas de
variante cette fois : le chemin PCLMULQDQ (multiplication sans retenue sur x86) est détecté **à
l'exécution**, donc les deux chemins sont déjà dans le même binaire.

Résultat : 2 / 3 / 8 suspects (x86, O3 / Os / Oz), 2 / 3 / 10 (ARM), **0** avec 6 exceptions
vérifiées. Le plus important : le décodeur Reed-Solomon, qui traite un mot **secret**, contient bien des
divisions (`(i + k) % delta`, `((i + 1)·j) % 255`). Le code machine montre qu'elles ne portent que sur
des **indices de boucle**. Sur ARM -Oz, par exemple, le diviseur est la constante 255 et le dividende un
compteur que le compilateur augmente de i + 1 à chaque tour. La borne de rejet `2^24 ÷ n` est publique,
et le reste est du hachage (la même pile qu'ml-kem 0.3.4, déjà relue et contrôlée par
`pile_de_hachage`).

**Bilan** : aucune division matérielle sur un secret dans hqc-kem 0.1.0-rc.0. Côté branchements : le
tirage par rejet (`if val < n_rej` sur des octets secrets) existe toujours, mais seulement dans keygen.
Le chiffrement, où l'attaque de 2022 frappait, utilise une application modulaire sans rejet.

### Étape 4 (suite) : `frodo-kem`, le plus conservateur des KEM à réseaux

**But** : FrodoKEM, normalisé par l'ISO (ISO/IEC 18033-2, amendement 2) et recommandé par plusieurs
agences européennes (BSI, ANSSI) pour qui veut une marge de sécurité maximale. Il repose sur LWE **sans
structure** : pas d'anneau de polynômes, pas de NTT, juste de grandes matrices. Son module q = 2^15 ou
2^16 est une **puissance de 2**, donc les réductions modulo q sont de simples masques, sans division.
On s'attend à ne rien trouver dans frodo-kem lui-même. Le test : l'outil ne doit pas crier au loup.

```bash
(cd etape4-frodo/actuel && cargo test --release)   # 6 tests, dont 12 vecteurs officiels (1 par variante)
cd ct-scan
bash scan-matrice.sh ../etape4-frodo/actuel exemples/frodo-kem.toml   # version publiée 0.1.0
bash scan-matrice.sh ../etape4-frodo/dev    exemples/frodo-kem.toml   # dépôt : 0.2.0, commit b26db85
```

Les 12 variantes sont couvertes : 640 / 976 / 1344, matrice A générée par AES ou par SHAKE, FrodoKEM
ou eFrodoKEM (éphémère, sans sel). La variante `dev` réutilise le harnais et les tests de `actuel`.

Résultat : **0** suspect en O3 et en Os sur la 0.1.0. En -Oz, il y en a 8 (x86) et 7 (ARM), tous dans
des fonctions de bibliothèque que -Oz ne recopie plus dans frodo-kem (il les appelle) :

- SHAKE : longueurs ÷ taille de bloc ;
- AES : nombre de blocs ÷ 30. Il ne sert qu'à générer la matrice **publique** A, à partir de la graine
  publique et des indices (i, j) ;
- le générateur ChaCha20 **du harnais** : longueur ÷ 4 ;
- la `HashMap` des noms d'algorithmes : sa capacité.

Avec 4 exceptions vérifiées (5 pour la 0.2.0, qui passe à la crate `shake` 0.1.0), il reste **0**
suspect dans les 12 configurations. Le bilan des exceptions a d'ailleurs repéré une exception sha3 qui
ne couvrait jamais rien seule : elle a été retirée.

**Bilan** : aucune division sur un secret dans frodo-kem 0.1.0, ni dans la 0.2.0 en cours de
développement. Côté branchements :
- l'échantillonneur du bruit parcourt **toute** la table CDF pour chaque coefficient (pas de sortie
  anticipée) ;
- le rejet implicite compare et sélectionne en temps constant (`ct_eq`, `ct_select`).

Un point de robustesse, sans lien avec le temps constant : la 0.1.0 **panique** sur un sel de mauvaise
taille (`assert_eq!`, comportement documenté). La 0.2.0 du dépôt renvoie une erreur. C'est déjà corrigé,
donc rien à signaler (règles RustCrypto : pas de rapport en double). Le test `sel_de_mauvaise_taille`
vérifie les deux comportements.

### Étape 5 : durcir l'outil

**Premier chantier : les exceptions par numéro de ligne.** Jusqu'ici, une exception visait un
fichier entier, ou une fonction. Pour une division sans danger au milieu d'une grosse fonction qui
manipule des secrets (`sign_finish` de fips204 0.1.1, `k_pke_decrypt` de fips203 0.1.2), c'était
trop large : on aurait caché tout le reste de la fonction. On peut maintenant viser une ligne :

```toml
[[public]]
source = "fips203-0.1.2/src/k_pke.rs"
lignes = [134, 262]
raison = "for i in 0..K : longueur de la tranche ÷ 384 (dk est secret, sa longueur non)"
```

Les 16 tests unitaires ont été écrits **avant** le code (le premier `cargo test` a échoué avec 21
erreurs de compilation). ct-scan affiche aussi, pour chaque étage de la pile d'inlining, le fichier et
la ligne de l'appel : c'est la ligne à mettre dans l'exception. La syntaxe est décrite dans
[`ct-scan/README.md`](ct-scan/README.md#écrire-une-exception).

Résultat : **fips203 0.1.2 passe de 11 à 0 suspect**. fips204 0.1.1 passe de 22 à 11 suspects au total sur
les 6 configurations (détail dans la section 6). Le reste est une vraie faute de cette version
(`b % 5`), et un cas où le DWARF donne la mauvaise ligne : le compilateur a sorti la division de la
boucle de signature, et l'attribue à une ligne d'avant la boucle. Ces suspects sont gardés exprès.

**Deuxième chantier : le rapport SARIF.** SARIF est le format JSON standard des outils d'analyse de
code. GitHub l'affiche comme des alertes de sécurité, et VS Code avec l'extension *SARIF Viewer*.

```bash
cd ct-scan
SARIF=~/rapports-sarif bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml   # 6 fichiers .sarif
```

Dans le rapport :
- un suspect devient une alerte (`error`) ;
- une division publique est écrite comme alerte **supprimée**, avec la raison de l'exception ;
- ce qui est hors périmètre n'est pas écrit.

Encore une fois, les 11 tests ont été écrits avant le code. L'un d'eux a même trouvé un oubli : le
message ne donnait pas la ligne source. Les rapports du témoin ml-dsa ont été validés contre le
schéma officiel d'OASIS. Détails dans [`ct-scan/README.md`](ct-scan/README.md#rapport-sarif).

**Troisième chantier : le graphe d'appels.** En analysant ml-kem `master`, on avait trouvé un angle mort.
Une fonction de `core` qui n'est **pas inlinée** (ex. `ChunksExactMut<i16>::size`, appelée par
`sample_poly_cbd`) ne porte ni le nom ni le DWARF de ml-kem. ct-scan la classait donc « hors
périmètre », même quand le code crypto l'appelait. On l'avait vérifiée à la main avec `llvm-objdump`.

ct-scan lit maintenant les **appels** (`call` / `bl`, avec la relocation qui nomme la cible). Pour chaque
division hors périmètre, il remonte le graphe à l'envers jusqu'à une fonction du périmètre, et affiche
le chemin :

```
[SUSPECT] division entière (aarch64) — keccak-0.2.2/src/lib.rs
    instruction : udiv x8, x21, x24
    dans        : OUTLINED_FUNCTION_36
    appelée par : J::<&[u8]>  @ ml-kem@b26db85/src/crypto.rs:43 → <ShakeReader<136> as XofReader>::read → … → OUTLINED_FUNCTION_36
```

Le chemin est jugé comme si tout avait été inliné dans la fonction du périmètre. Chaque point d'appel est
jugé à part. Les 23 nouveaux tests unitaires ont été écrits avant le code (69 au total).

Résultat sur les 17 harness : **environ 100 divisions jusque-là invisibles**, dans 14 harness. Toutes
étaient dans des **fonctions de hachage** appelées : SHA-3 / SHAKE (`sha3`, `shake`, `keccak`,
`block-buffer`, `sponge-cursor`), SHA-2 / HMAC (fips205), `libcrux-sha3`. Toutes divisent une
**longueur** par la taille de bloc (`data.len() / RATE`), ou calculent un indice de mot dans l'état
Keccak (`(2*i) / 5`). Le contenu haché n'est jamais divisé. Exemple vérifié dans le code machine
(ARM `-Oz`) : `mov w24, #136` puis `udiv x8, x21, x24`, où `x21` est la longueur du tampon de sortie
de SHAKE256.

Pour les excepter sans risque, on a ajouté un critère `appelee`. Il ne regarde **que** les fonctions
appelées, jamais la fonction du périmètre : `appelee = "sha3::"` ne masque donc pas une division propre à
`fips203::sampling::sample_ntt::<…sha3::Shake128ReaderCore>`, dont le nom contient pourtant « sha3:: ».
Après ces exceptions, les 17 harness donnent les mêmes résultats qu'avant, aux trois niveaux
d'optimisation : les failles historiques sont trouvées, et les versions actuelles sont propres.

Deux leçons :
- **les symboles locaux** : chaque `.o` a ses propres `OUTLINED_FUNCTION_n`. Dans ml-kem `master`, il y
  a quatre `OUTLINED_FUNCTION_36`, une seule divise. Sans distinguer l'objet, la division aurait été
  attribuée à la NTT ;
- **le critère `englobante` dans un chemin** vise la fonction du **périmètre**. Sinon, les `isqrt`
  appelées par les fonctions `_vartime` de crypto-bigint redevenaient suspectes.

**Quatrième chantier : des exceptions qui expirent.** Déclarer publiques les divisions des fonctions de
hachage est un **choix de modèle de menace** : on fait confiance au code de `sha3` tel qu'on l'a relu.
Une nouvelle version de `sha3` pourrait diviser autre chose qu'une longueur. On a donc **épinglé** chaque
exception à une version : `source = "sha3-0.10.9/"` exige que le fichier de cette version précise
apparaisse dans le chemin. Avec une autre version, les divisions réapparaissent, et il faut relire le
nouveau code. Pour que le fichier de `sha3` soit visible même quand il n'est pas inliné, le contexte
d'un chemin contient maintenant aussi les points d'appel des **fonctions intermédiaires**.

Deux pièges sont apparus en chemin :
- **une exception large en masque d'autres.** ct-scan applique la première exception qui correspond.
  La nouvelle option `--bilan-exceptions` compte, pour chacune, les cas qu'elle couvre et ceux qu'elle
  est **seule** à couvrir. Elle a montré que l'exception `source = "core/src/slice/iter.rs"` de ml-kem
  couvrait aussi les chemins de hachage : les exceptions épinglées ne servaient à rien. On l'a découpée
  par fonction (`byte_encode`, `rej_uniform`, `sample_poly_cbd`…) et par type de coefficient. Depuis,
  l'exception `shake-0.1.0` couvre seule 88 cas sur 94, contre 0 avant ;
- **les crates du dessous** (`keccak`, `block-buffer`, `sponge-cursor`…) apparaissent dans les mêmes
  chemins que la crate appelée : changer l'une d'elles seule ne ferait rien réapparaître. Plutôt que
  d'épingler chacune, `non-regression.sh` compare les versions de toute la pile de hachage dans le
  `Cargo.lock` de chaque harness à la liste relue. Si l'une change, la non-régression échoue et affiche la
  différence (`< sponge-cursor-0.1.0 > sponge-cursor-0.1.1`).

Les 3 nouveaux tests ont été écrits avant le code (72 au total). Les 17 harness donnent toujours les
mêmes résultats, et les 13 contrôles de pile de hachage passent.

**Cinquième chantier : plusieurs versions de rustc.** Le code machine dépend du compilateur. Jusqu'ici,
tout était analysé avec rustc 1.100. La variable `TOOLCHAIN` choisit maintenant la version :

```bash
cd ct-scan
TOOLCHAIN=1.92.0 bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml
TOOLCHAIN=1.89.0 bash non-regression.sh
```

Quatre compilateurs ont été testés : 1.100 (par défaut), 1.89, la plus ancienne qui compile les
crates actuelles (aes 0.9 l'exige), 1.92 et nightly (1.102). Le premier essai a montré que l'outillage
lui-même n'était pas prêt. Trois pièges, chacun corrigé avec un test écrit avant (`test-scan-matrice.sh`,
8 contrôles) :
- **un « 0 suspect » vide.** Avec l'ancien Cargo, les `.rlib` sont rangées ailleurs : scan-matrice
  analysait 0 fichier et affichait « 0 suspect ». ct-scan refuse maintenant de conclure (code 2) s'il
  n'a vu aucun objet ou aucune fonction du périmètre ;
- **des compilations périmées.** Le dossier de compilation garde les anciennes `.rlib`. scan-matrice
  analyse maintenant **exactement** celles que Cargo vient de produire (`--message-format=json`) ;
- **des noms tronqués.** Jusqu'à rustc 1.92, les symboles perdent leurs paramètres génériques (ancien
  schéma de noms) : l'exception `ChunksExactMut<u8>` ne s'appliquait plus. scan-matrice force le schéma
  **v0** pour toutes les versions.

Ensuite, il restait 5 harness en échec sous 1.89 / 1.92, et 1 sous nightly. **Aucune vraie faille** : à
chaque fois, le compilateur range autrement les mêmes divisions publiques, ce qu'on a vérifié dans le code
machine :
- crypto-bigint : `Chunks<u8>::size` n'est plus inlinée dans `Zip::new` (même conversion octets → mots) ;
- frodo-kem : `HashMap` utilise la copie de hashbrown **incluse dans std** (même calcul de capacité,
  autre fichier) ;
- fips204 0.5.0 : une borne de boucle de `sig_decode` (longueur de la signature ÷ taille d'un bloc), que
  1.100 savait éviter ;
- fips203 0.1.2 (nightly), fips204, crypto-bigint, slh-dsa (ARM `-Oz`) : les divisions sortent dans des
  `OUTLINED_FUNCTION_n` **dont le numéro change** d'un compilateur à l'autre.

Pour ce dernier cas, on a ajouté le critère **`appelants`** : **tous** les appelants directs de la
fonction (lus dans le graphe d'appels) doivent correspondre. `englobante = "OUTLINED_FUNCTION_"` +
`appelants = "fips203::k_pke::k_pke_decrypt::"` veut dire « tout bout de code partagé appelé
**seulement** par k_pke_decrypt ». Un seul autre appelant suffit à refuser l'exception. Ce que l'on
vérifiait à la main avec `llvm-objdump`, le graphe le sait déjà. 5 tests de plus, écrits avant le code
(81 au total).

Résultat : **0 échec avec les 4 compilateurs**. Les failles historiques sont trouvées par tous, et les
versions actuelles sont propres. Seule exception : libcrux est **ignoré** sous 1.89 / 1.92, car sa
dépendance `libcrux-platform` 0.0.4 ne compile pas avec ces versions (elle appelle `__cpuid` sans
`unsafe`, et ne déclare aucune version minimale de Rust).

**slh-dsa `master` touche-t-il à l'arithmétique ?** Non. Le dernier commit (69d25bc, « slh-dsa v0.2.0 »)
ne change que le hachage : sha3 0.11 est remplacé par la crate `shake` 0.1, la pile d'ml-kem et de
hqc-kem. crypto-bigint n'y sert qu'aux tests. slh-dsa 0.2.0 étant publiée, le harness y est passé :
mêmes signatures que fips205 sur les 12 jeux, et 0 suspect sur les 4 compilateurs. Les 3 exceptions
numérotées (`OUTLINED_FUNCTION_4`, `_0`, `_14`) sont remplacées par une seule exception `appelants =
"::write_to"`.

---

## 6. Résultats obtenus

Analyse de `ml-dsa` : 2 versions × 2 architectures × 3 niveaux d'optimisation.

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **vulnérable** (0.1.0-rc.2) | 0 suspect | 0 suspect | **1 suspect : `algebra.rs:67`** (x86 et ARM) |
| **corrigée** (0.1.0-rc.3) | 0 suspect | 0 suspect | 0 suspect |

**Ce qu'on en retient :**

1. **L'outil retrouve la faille connue**, à la bonne ligne, sur les deux architectures.
2. **La correction est efficace** : plus aucune division suspecte, quel que soit le réglage.
3. **Avec rustc 1.100, la faille n'apparaît qu'en `opt-level=z`.** Dans les autres réglages,
   le compilateur remplace de lui-même la division par une multiplication. Ce n'est pas garanti :
   une autre version du compilateur, un autre processeur ou un autre contexte peut changer ça.
   C'est pour ça que le code doit être sûr **par construction**.
4. **Les faux positifs existent**, mais ils s'expliquent : toutes les autres divisions portent sur
   des **longueurs** (taille d'un tableau, pas d'une boucle, découpage des blocs SHA-3).
5. **Point à surveiller** : même corrigée, `decompose` contient un `if` sur une donnée secrète
   (`if r_plus - r0 == Q - 1`). ct-scan ne dit pas s'il devient un vrai saut (non vérifié).

Analyse de `ml-kem` (même matrice) :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **0.1.0** (vulnérable) | 0 suspect | 0 suspect | **`compress.rs:34`** (x86 et ARM) |
| **0.1.1** (corrigée) | 0 suspect | 0 suspect | 0 suspect |
| **0.3.4** (actuelle) | 0 suspect | 0 suspect | 0 suspect |
| **master b26db85** (non publiée, nouvelle arithmétique de Montgomery) | 0 suspect | 0 suspect | 0 suspect (4 longueurs de `zip` exceptées) |

Même schéma que pour ml-dsa : la faille n'apparaît qu'en `opt-level=z`. Sur ARM, le compilateur a
même déplacé une partie de la division dans un bout de code partagé sans nom (`OUTLINED_FUNCTION_11`).
Seule une analyse du code machine peut le voir.

Analyse de `fips203` :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **0.1.1** (API `_vt` : « temps variable » annoncé) | 0 suspect | **`helpers.rs:158`** | **`helpers.rs:158`** |
| **0.1.2** | 0 suspect | 0 suspect | 0 suspect (les `longueur ÷ 384` ajoutées par le compilateur sont exceptées par ligne, étape 5) |
| **0.5.0** (actuelle) | 0 suspect | 0 suspect | 0 suspect |

**Bilan des deux implémentations actuelles de ML-KEM** (ml-kem 0.3.4 et fips203 0.5.0) : aucune
division matérielle sur un secret. Les branchements et les accès
mémoire sont hors du champ de ct-scan (voir `phase2-checkct/` pour la génération de clés).

Analyse de `fips204` (nombre de suspects, x86 / ARM) :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **0.1.0** (décembre 2023) | **1 / 1 : `mod_pm`** | **1 / 1** | **12 / 11 : `decompose`, `mod_pm`, `infinity_norm`, `b % 5`** |
| **0.1.1** | 0 / 3 (*) | 0 / 3 (*) | **`b % 5`** (`_vt`) / **`b % 5`** + 3 (*) |
| **0.5.0** (actuelle) | 0 suspect | 0 suspect | 0 suspect |

(*) `(Q−1)/(2γ2)` dans `sign_finish`, vérifiée dans le code machine. Sur x86, une exception
sur la ligne 175 l'écarte (étape 5). Sur ARM, le compilateur la sort de la boucle et le DWARF
l'attribue à une autre ligne. Exempter cette ligne-là cacherait du code qui manipule un secret, donc
on ne l'exempte pas.

**Bilan des deux implémentations actuelles de ML-DSA** (ml-dsa rc.3 et fips204 0.5.0) : aucune
division matérielle sur un secret.

Analyse de `fips205` 0.5.0 (SLH-DSA, 12 jeux de paramètres) : **0 suspect** dans les 6
configurations, **sans aucune exception**. Aucune version n'a jamais divisé de secret : on n'y
trouve que des `/ 2` sur des indices d'arbre, qui sont publics.

Analyse de `slh-dsa` 0.2.0-rc.5 (RustCrypto) : sans exception, 0 / 0 / 32 suspects sur x86 (O3 / Os
/ Oz) et 6 / 0 / 10 sur ARM, **tous** dans l'écriture de la signature en octets (`write_to` :
longueur ÷ taille de bloc). Avec les 6 exceptions vérifiées : **0 suspect**. Les deux
implémentations de SLH-DSA (fips205 et slh-dsa) donnent la même signature sur les 12 jeux.
Depuis l'étape 5, le harness analyse **0.2.0** (hachage par la crate `shake`, arithmétique inchangée) :
0 suspect avec 6 exceptions, sur les 4 compilateurs.

Analyse de `libcrux` 0.0.12 (ML-KEM + ML-DSA, chemins portable et AVX2 / NEON), nombre de suspects
x86 / ARM :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **sans exception** | 2 / 1 (`xy` : indice de la matrice A) | 2 / 1 | 21 / 25 |
| **avec les 8 exceptions vérifiées** | 0 | 0 | 0 |

Le cas le plus intéressant : une division **au milieu du tirage du bruit secret** de ML-KEM
(`sampling.rs:255`). Le code machine montre qu'elle porte sur le compteur de boucle (0, 6, 12, 18),
jamais sur le bruit. **Bilan des trois implémentations de ML-KEM et des trois de ML-DSA** (RustCrypto,
IntegrityChain, Cryspen) : aucune division matérielle sur un secret, et les mêmes octets en sortie.

Analyse de `crypto-bigint` (nombre de suspects, x86 / ARM) :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **0.5.5** (témoin) | 1 / 1 : `mul_mod.rs:16` (`__umodti3`) | 2 / 2 (même ligne) | 2 / 2 : + `shl.rs:86` (`div`) |
| **0.7.11** sans exception | 26 / 24 | 15 / 15 | 19 / 19 |
| **0.7.11** avec les 7 exceptions vérifiées (10 pour couvrir aussi rustc 1.89 / 1.92) | 0 | 0 | 0 |

Les divisions de la 0.7.11 sont dans des fonctions `_vartime` (racine carrée, conversion en chaîne),
ou portent sur une **taille** (nombre de bits, longueur en octets). Les deux fautes de la 0.5.5 ont
disparu du code machine de la 0.7.11.

Analyse de `sntrup-kem` 0.1.0-rc.0 (6 jeux de paramètres, nombre de suspects, identique sur x86 et ARM) :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **sans exception** (x86 scalaire, x86 AVX2, ARM NEON, ARM scalaire) | 3 (`2^31 ÷ m`) | 3 | 8 (+ longueurs, ⌈q/3⌉) |
| **avec les 4 exceptions vérifiées** | 0 | 0 | 0 |

Analyse de `hqc-kem` 0.1.0-rc.0 (3 niveaux, nombre de suspects x86 / ARM) :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **sans exception** | 2 / 2 (indices du décodeur, `2^24 ÷ n`) | 3 / 3 (+ hachage) | 8 / 10 (+ syndromes, hachage) |
| **avec les 6 exceptions vérifiées** | 0 | 0 | 0 |

Analyse de `frodo-kem` (12 variantes, nombre de suspects x86 / ARM) :

| | O3 | Os | Oz |
|---|:-:|:-:|:-:|
| **0.1.0 sans exception** | 0 / 0 | 0 / 0 | 8 / 7 (SHAKE, AES de A, générateur du harnais, table des noms) |
| **0.2.0 (dépôt) sans exception** | 0 / 0 | 1 / 1 (SHAKE) | 8 / 9 |
| **avec les exceptions vérifiées** | 0 | 0 | 0 |

---

## 7. Feuille de route

Phase 1 (la phase 2 a sa propre feuille de route, [§9](#9-phase-2--authentifier-le-remote-id-des-drones)) :

| Étape | Contenu | État |
|---|---|:-:|
| 0 | Installation (WSL, Rust, cible ARM ; puis Mac + machine virtuelle Linux, §4) | ✅ |
| 1 | Voir une division dans l'assembleur | ✅ |
| 2 | Reproduire la faille ml-dsa à la main | ✅ |
| 3 | Scanner automatique `ct-scan` + test de non-régression | ✅ |
| 4 | Étendre à d'autres crates : `ml-kem` ✅, `fips203` ✅, `fips204` ✅, `fips205` ✅, `slh-dsa` ✅, `libcrux` ✅, `crypto-bigint` ✅, `sntrup-kem` ✅ (3 chemins SIMD), `hqc-kem` ✅, `frodo-kem` ✅ (0.1.0 + dépôt) (+ 4 témoins historiques en non-régression) | ✅ |
| 5 | Durcir l'outil : exceptions par numéro de ligne ✅, rapport SARIF ✅, critère `englobante` ✅, appels aux routines de division ✅, dépendances git + ml-kem `master` ✅, graphe d'appels (fonctions non inlinées) + critère `appelee` ✅, exceptions de hachage épinglées aux versions + `--bilan-exceptions` + contrôle des `Cargo.lock` ✅, 4 versions de rustc (1.89, 1.92, 1.100, nightly) + critère `appelants` ✅, slh-dsa `master` (hachage seulement) → 0.2.0 ✅ | ✅ |

**Points chauds à examiner en priorité** dans la crypto post-quantique :
- **ML-KEM** : la compression (`round(2^d / q · x)`, division par q : c'est KyberSlash), le
  décodage du message (Clangover) et la comparaison lors de la décapsulation ;
- **ML-DSA** : `Decompose`, `MakeHint` / `UseHint` et les tests de norme (une boucle qui s'arrête
  au premier coefficient trop grand révèle sa position).

**Bonne pratique en cas de découverte** : une faille trouvée dans une bibliothèque se signale
**en privé** aux mainteneurs (via l'onglet *Security* du dépôt GitHub), jamais dans une issue
publique, pour leur laisser le temps de corriger.

**Règles propres à RustCrypto** ([AGENTS.md](https://raw.githubusercontent.com/RustCrypto/meta/master/AGENTS.md),
écrites parce que les mainteneurs reçoivent beaucoup de signalements en double ou inutiles, souvent
produits par des IA). En résumé :
- **chercher d'abord si c'est connu** : issues et PR ouvertes et fermées, avis de sécurité publiés,
  commits récents, `TODO` / `FIXME` et commentaires du code. Vérifier si la branche par défaut corrige
  déjà le problème. Ne pas en trouver ne prouve rien : les avis privés ne sont pas visibles. Dire
  jusqu'où on a cherché ;
- **un seul signalement par cause**, jamais de signalement spéculatif ;
- **le bon canal** : une vraie menace (dont une violation du temps constant sur un secret) en privé ; un
  bug sans conséquence exploitable crédible en public. Dans le doute, public. L'effacement des secrets
  (*zeroization*) n'est **jamais** signalé en privé ;
- **pour le temps constant** : établir ce que la construction promet, quelles valeurs sont secrètes, et
  comment elles arrivent jusqu'à l'instruction. Une fonction `_vartime` n'est pas en temps constant par
  définition. Un travail en temps variable sur des données publiques n'est pas une fuite. Pour un
  résultat qui dépend du compilateur : noter la cible, la version de rustc, les options et les preuves
  (code machine), et utiliser l'outil du projet (`cargo checkct`) quand il existe. Distinguer une fuite
  démontrée d'un simple soupçon. Une exploitation complète n'est pas exigée ;
- **pour une contribution de code** : suivre les conventions du dépôt. N'ajouter aucun outil ni aucune
  dépendance sans l'accord préalable des mainteneurs, et ne pas casser les versions de Rust, les cibles
  ou les profils `no_std` pris en charge.

---

## 8. Pour aller plus loin

- [Le livre officiel de Rust](https://doc.rust-lang.org/book/) (existe en français : [« Le langage de programmation Rust »](https://jimskapt.github.io/rust-book-fr/))
- [Compiler Explorer](https://godbolt.org/) : voir l'assembleur de n'importe quel code Rust dans le navigateur
- [KyberSlash](https://kyberslash.cr.yp.to/) : la famille de failles « division dans Kyber »
- Standards NIST : [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM),
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA),
  [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA)
- Outils proches, pour comparaison : *dudect* (mesure statistique), *ctgrind* / *TIMECOP*
  (suivi des secrets avec Valgrind), *haybale-pitchfork* (analyse symbolique pour Rust)

---

## 9. Phase 2 : authentifier le Remote ID des drones

**But** : authentifier les messages d'identification diffusés par un drone, avec une construction
qui résiste aux ordinateurs quantiques, tient dans le format radio existant et se vérifie sur un
microcontrôleur. Piste retenue : **TESLA** (des MAC dont la clé est révélée après coup), **ancré**
par une seule signature **ML-DSA** par vol.

> **Statut : phase 2 terminée (étapes 2.1 à 2.4 et leurs options retenues).** Sources lues ([`RESULTATS-2.1.md`](phase2-remoteid/RESULTATS-2.1.md)) ;
> bibliothèque `tesla-rid` et simulateur de vol ([`RESULTATS-2.2.md`](phase2-remoteid/RESULTATS-2.2.md)) ;
> alarme d'horloge, points de reprise et temps constant prouvé par binsec
> ([`RESULTATS-2.3.md`](phase2-remoteid/RESULTATS-2.3.md)). Banc virtuel en service : sur de vraies
> trames Wi-Fi (radios simulées), usurpation, falsification et rejeu tardif sont tous rejetés, le
> drone légitime passe intact ; seul le relais rapide (< d·T) passe, limite connue.
> Mesures (2.3c.4) : 1re position authentifiée ≈ 17/(n − 1) + 2,5 s à n trames/s (8 s à 4/s) ;
> l'ancrage ML-DSA multiplie le débit par 2,3 (0,15 % du canal) ; **un faux fragment toutes les
> 2 s bloquait l'amorçage**, attaque créée par la taille des signatures post-quantiques. Parade
> (2.3c.5) : une tête d'empreintes des fragments ; l'attaque ne marche plus, il faut désormais
> plus de 8 faux fragments distincts par seconde (plus que le drone n'émet) pour saturer la
> mémoire du détecteur ; coût : +5 % d'amorçage. Puis (2.3c.6) la réserve protège les morceaux
> qu'une tête attend : des faux morceaux au hasard ne gênent plus rien, même à 50 par seconde ;
> seul un attaquant qui fabrique de fausses têtes cohérentes, à plus de 8 trames/s, bloque
> encore l'amorçage ; coût nul. Comparaison mesurée avec DRIP (2.4,
> [`RESULTATS-2.4.md`](phase2-remoteid/RESULTATS-2.4.md)) : DRIP authentifie la 1re position en
> moins d'1 s (contre 8 s à 4 trames/s) pour un débit voisin, mais accepte tous les rejeux
> pendant la validité de ses signatures (100 % à 3 s comme à 60 s, contre 0 % pour TESLA), coûte
> 60 fois plus de calcul par position, et n'a pas de version post-quantique : aucune signature
> post-quantique normalisée ne tient dans ses formats (201 octets au plus). Option faite :
> l'ancrage ML-DSA distribué hors radio (par un registre) ramène la 1re position authentifiée
> à 2,5 s, le débit à 159 octets/s (le plus faible des deux schémas), et supprime le déni de
> service de l'amorçage. Option faite : un brouillon IETF expérimental
> ([`draft-drip-tesla-frame-00`](phase2-remoteid/brouillon/draft-drip-tesla-frame-00.md)) qui
> loge le bloc TESLA dans un Frame DRIP. Le Frame imposant une signature Ed25519, la
> construction est hybride : 259 octets par trame, compatible avec les observateurs DRIP
> actuels, et résistante au quantique comme au rejeu pour ceux qui ont l'ancrage.

### Le problème

Le **Remote ID** est la « plaque d'immatriculation électronique » des drones : chaque drone diffuse
en Wi-Fi et en Bluetooth son identifiant, sa position et celle de son télépilote. Les détecteurs
au sol, les forces de l'ordre et les autres usagers de l'espace aérien s'en servent pour savoir qui
vole où. Les formats sont définis par la norme américaine **ASTM F3411** et son équivalent européen
(ASD-STAN). La France a en plus son propre **signalement électronique** (arrêté du 27 décembre
2019) : une trame Wi-Fi que le texte déclare « non chiffrée », sans signature ni même horodatage.

Dans l'usage courant, **ces messages ne sont pas authentifiés**. Le dépôt
[RetiaLLC/DroneSim](https://github.com/RetiaLLC/DroneSim) le montre : une carte ESP32-C5 à quelques
dizaines d'euros diffuse un Remote ID au numéro de série inventé (`C5-LAB-TEST-0001`), pour tester
des détecteurs de drones. Sur le terrain, la même chose permet de :

- simuler un faux drone, ou un essaim, pour saturer les opérateurs ;
- faire passer un drone non autorisé pour un drone déclaré ;
- annoncer une fausse position du télépilote et envoyer les équipes au mauvais endroit.

Une signature classique (Ed25519, ECDSA) règlerait le problème aujourd'hui, mais pas face à un
ordinateur quantique. Or les clés d'identité d'un drone vivent des années : une clé racine cassée
plus tard permettrait de forger des identités valides.

### Les notions à connaître

| Terme | Explication |
|---|---|
| **Remote ID** | Identification électronique obligatoire diffusée par un drone (Wi-Fi beacon, Wi-Fi NAN, Bluetooth 4 et 5), environ une fois par seconde. |
| **Message d'authentification** | Type de message prévu par ASTM F3411 pour transporter une preuve d'authenticité, découpé en **pages** de 25 octets (17 octets utiles dans la première, 23 dans les suivantes, 255 octets au total au maximum). La norme définit le cadre, pas l'algorithme. |
| **MAC** | *Message Authentication Code* : une « empreinte » d'un message calculée avec une clé secrète. Seul celui qui a la clé peut la calculer. Ne repose que sur des fonctions de hachage, donc **résiste au quantique**. |
| **Chaîne de hachage** | Suite de clés où chacune est le hachage de la suivante : K₀ = H(K₁) = H(H(K₂))… Connaître K₀ permet de vérifier K₁, K₂… mais pas de les deviner. |
| **TESLA** | Schéma d'authentification de diffusion ([RFC 4082](https://www.rfc-editor.org/rfc/rfc4082)) : l'émetteur signe chaque message par un MAC, puis **révèle la clé un peu plus tard**. Utilisé par Galileo (service OSNMA) pour authentifier ses signaux. |
| **Ancrage** | Le premier maillon de la chaîne (K₀) et les paramètres du vol, signés une fois avec une vraie signature (ici ML-DSA). Tout le reste en découle. |
| **DRIP** | Groupe de travail de l'IETF sur le Remote ID. Sa [RFC 9575](https://www.rfc-editor.org/rfc/rfc9575.html) définit des formats d'authentification pour les messages F3411, avec des signatures classiques. |

### Pourquoi une signature post-quantique seule ne tient pas

| Schéma | Taille de la signature | Tient dans un message d'authentification ? |
|---|---|---|
| Ed25519 (classique) | 64 octets | oui, mais pas post-quantique |
| Falcon-512 (FN-DSA) | ~666 octets | non |
| ML-DSA-44 | 2 420 octets (+ 1 312 de clé publique) | non |
| SLH-DSA (le plus petit jeu) | 7 856 octets | non |

Un message d'authentification transporte **255 octets au maximum** (champ de longueur sur un octet),
et même **201** d'après la RFC 9575, pour rester dans les 9 pages que permet le Bluetooth 5. Signer
chaque message en post-quantique est donc exclu.

### La construction proposée

**Avant le vol**, le drone :
1. tire au hasard une clé K_n et calcule la chaîne K_n → … → K₁ → K₀ (hachage SHA-256 ou SHAKE,
   tronqué à 128 bits) ;
2. signe en ML-DSA l'**ancrage** : K₀, l'heure de début T₀, la durée d'un intervalle (1 s), la
   longueur N de la chaîne et le délai de révélation d = 2 intervalles (le minimum d'après la
   RFC 4082 : d = 1 ne fonctionne jamais).

**Pendant le vol, à l'intervalle i**, le drone ajoute à ses messages Remote ID :

```
[ version, 1 o ] + [ intervalle i, 4 o ] + [ MAC(K'_i, i || message), tronqué à 10 o ] + [ K_(i-2) révélée, 16 o ]
```

La clé du MAC n'est pas K_i elle-même mais K'_i = F'(K_i), dérivée par une deuxième fonction : la
RFC 4082 déconseille d'utiliser la même clé pour la chaîne et pour le MAC. Le numéro d'intervalle
est écrit en clair : le déduire de l'heure de réception serait ambigu près d'un changement
d'intervalle. Total : **31 octets, soit 2 pages** d'authentification. Pour comparaison, DRIP
(Ed25519) en demande 6 pour signer une position.

**Le récepteur**, pour chaque bloc reçu :
1. refuse un bloc « en avance », dont l'intervalle dépasse ce que permet sa propre horloge : le
   vrai drone ne peut pas l'avoir envoyé. C'est aussi une protection contre le déni de service,
   sinon une clé annoncée comme K_1000000 forcerait un million de hachages ;
2. vérifie que le bloc est arrivé **avant** que sa clé ait pu être révélée (la « condition de
   sécurité » de TESLA, qui demande une horloge à peu près synchronisée), et garde alors le
   message en mémoire ;
3. quand K_i est révélée, contrôle qu'elle se hache bien jusqu'à K₀ (ou jusqu'à la dernière clé
   déjà vérifiée), puis vérifie les MAC. Le message est **authentifié avec d secondes de retard**.

**Distribution de l'ancrage**, le point délicat : ≈ 3,8 Ko avec la clé publique ML-DSA-44, ≈ 2,5 Ko
si la clé publique est installée à l'avance dans le récepteur (comme le fait Galileo OSNMA avec sa
racine de confiance).

| Option | Principe | Inconvénient |
|---|---|---|
| A. Diffusion lente | l'ancrage découpé en 13 à 19 messages de 201 octets, répétés en boucle | un récepteur qui arrive en cours de vol attend un cycle : ≈ 13 à 19 s à 1 message par seconde, ≈ 40 à 60 s à la cadence minimale |
| B. Par le réseau | le récepteur télécharge l'ancrage dans un registre en ligne (à la manière de DRIP) | demande une connexion sur le terrain |
| C. Hybride | Ed25519 (64 octets) pour vérifier tout de suite, ML-DSA en diffusion lente pour le long terme | deux signatures à gérer |

Choix de départ pour le banc : **A** avec clé publique pré-installée, **C** en option. Autonome,
sans infrastructure.

**Le précédent Galileo OSNMA** utilise TESLA avec des clés de 96 à 256 bits et des étiquettes de
seulement 20 à 40 bits, mais sa racine est signée en ECDSA, qui n'est pas post-quantique. Notre
construction revient à « OSNMA avec une ancre post-quantique ».

### Ce que la construction protège, et ce qu'elle ne protège pas

| Attaque | Résultat attendu |
|---|---|
| Fausse identité (ce que fait DroneSim) | rejetée : pas de chaîne ancrée valide |
| MAC forgé | rejeté |
| Rejeu d'un vol enregistré | rejeté : la clé est déjà publique, la condition de sécurité échoue |
| Relais en direct, avec moins de d secondes de retard | **non couvert** (limite connue de TESLA) |
| Un vrai drone qui ment sur sa propre position | **non couvert** : authentique ne veut pas dire vrai |
| Leurrage GPS de l'horloge du récepteur | **risque réel** : la sécurité de TESLA repose sur le temps |

### Le banc de test : virtuel, faute de matériel

Le plan initial prévoyait deux cartes ESP32-C5 (un DroneSim modifié comme émetteur, une seconde
carte comme récepteur). **Ce matériel n'est pas disponible** : le banc est donc **logiciel**, avec
de vraies trames mais sans aucune onde émise.

- **Radios virtuelles** : le pilote Linux **`mac80211_hwsim`** crée de fausses cartes Wi-Fi ; les
  trames 802.11 passent de l'une à l'autre à l'intérieur de la machine. Vérifié le 6 décembre
  2026 : le noyau de WSL2 (6.18) le fournit en module. Le Bluetooth virtuel (`hci_vhci`), lui,
  n'y est pas compilé : on s'en tient au Wi-Fi.
- **Émetteur** : un programme en C qui fabrique de vraies trames Remote ID (beacon Wi-Fi) avec
  `opendroneid-core-c`, la bibliothèque qu'utilise aussi DroneSim, et appelle `tesla-rid` (Rust)
  par une interface FFI. Quatre modes : légitime authentifié, usurpateur sans authentification,
  rejeu d'un enregistrement, MAC forgé.
- **Récepteur** : un détecteur en Rust qui capture les trames sur une autre radio virtuelle, les
  décode et les vérifie.
- **Mesures** : taux de rejet par type d'attaque, délai avant authentification, octets ajoutés.
- **Ce qu'on perd** : les vraies conditions radio (le simulateur de l'étape 2.2 les modélise) et
  la mesure sur le microcontrôleur, remplacée par la compilation pour RISC-V et ARM, l'analyse du
  temps constant sur le code machine (cargo-checkct, plutôt sur ARM : voir le bug de binsec sur
  RISC-V), et un décompte d'instructions.

> **Aucune émission radio.** Émettre un faux Remote ID est illégal dans de nombreux pays (le README
> de DroneSim le rappelle). Le banc virtuel n'émet rien : c'est aussi ce qui le rend légal.

### L'implémentation en Rust

- Une bibliothèque `no_std` (sans système d'exploitation) : chaîne de clés, MAC (HMAC-SHA-256 ou
  KMAC), format des pages d'authentification, vérification. Signature de l'ancrage avec la crate
  `ml-dsa` de RustCrypto, déjà étudiée en phase 1.
- Écrite tests d'abord, sur PC, puis appelée depuis du C par une interface FFI (l'émetteur du banc
  virtuel ; la même interface servirait pour le firmware de DroneSim).
- L'ESP32-C5 est un processeur **RISC-V** : la comparaison des MAC doit être en temps constant, et
  cargo-checkct (`phase2-checkct/`) permet de le vérifier sur le code machine réel.

### Feuille de route

| Étape | Contenu | État |
|---|---|:-:|
| 2.1 | Lire les sources : `opendroneid-core-c` (format F3411), RFC 4082 (TESLA), RFC 9575 (DRIP), documentation OSNMA, arrêté français du 27 décembre 2019. Tailles et cadences confirmées ; textes FAA et UE, et F3411 elle-même, non lus ([résultats](phase2-remoteid/RESULTATS-2.1.md)) | ✅ |
| 2.2 | Bibliothèque Rust `no_std` `tesla-rid` (47 tests, compile pour RISC-V et ARM Cortex-M) et simulateur de vol (12 tests) : 0 faux message accepté avec une horloge correcte ; horloge en retard de 3 s → attaque réussie mais détectable ([résultats](phase2-remoteid/RESULTATS-2.2.md)) | ✅ |
| 2.3 | a) alarme d'horloge (une vraie clé « en avance » prouve que l'horloge retarde : 0 faux accepté au lieu de 3 600, sauf si l'attaquant brouille aussi le drone) et points de reprise (démo 242 s → 4,5 s) ✅ ; b) temps constant (cargo-checkct) : émetteur (graine → bloc) et comparaisons du récepteur `secure` sur ARM et x86, témoin `insecure` ✅ ; c) banc virtuel (`mac80211_hwsim`) : émetteur Rust avec 5 modes (le C par FFI attendra une carte), détecteur Rust, mesures, déni de service par faux fragments et ses parades (tête d'empreintes, morceaux attendus protégés) ✅ ([résultats](phase2-remoteid/RESULTATS-2.3.md)) | ✅ |
| 2.4 | Comparaison mesurée avec DRIP : bibliothèque `rid-drip` vérifiée contre les vecteurs de la RFC 9575 (4 écarts relevés dans la RFC), mode DRIP du banc, campagne amorçage / octets / attaques, coûts de calcul ([résultats](phase2-remoteid/RESULTATS-2.4.md)) ✅ ; options faites : ancrage ML-DSA distribué hors radio (1re position authentifiée à 2,5 s, 159 octets/s) ✅, brouillon IETF « TESLA dans un Frame DRIP » (hybride Ed25519 + TESLA, bibliothèque `rid-hybride`, vecteurs de test) ✅ | ✅ |

---

## 10. Expérience annexe : un LLM ouvert peut-il écrire une preuve F* ?

Expérience du **6 décembre 2026**, en marge du projet. Les heures sont en UTC.

### Le contexte

libcrux (Cryspen) est en partie **prouvée formellement** : son code Rust est traduit en langage F* par
l'outil **hax**, puis F* vérifie mathématiquement qu'il ne panique jamais et qu'il calcule le bon
résultat. Certaines fonctions sont marquées `lax`, ce qui veut dire « pas encore vérifiée ».

Le 5 décembre, nous avions retiré le `lax` de `barrett_reduce_simd_unit` (ML-DSA) en ajoutant **une
seule ligne** de preuve, `reveal_opaque` (issue [celabshq/libcrux#1695](https://github.com/celabshq/libcrux/issues/1695)).

**La question** : un modèle de langage « open weights » de taille moyenne, loué sur un GPU, sait-il
faire ce travail ?

| Terme | Explication |
|---|---|
| **Preuve formelle** | Une démonstration mathématique, vérifiée par un programme, qu'un code respecte sa spécification. |
| **hax / F*** | hax traduit le Rust en F* ; F* vérifie les preuves avec l'aide du solveur automatique **Z3**. |
| **`requires` / `ensures`** | Précondition (ce que la fonction suppose) et postcondition (ce qu'elle garantit). |
| **Prédicat opaque** | Une définition que Z3 ne « voit » pas tant qu'on ne la révèle pas (`reveal_opaque`). |
| **LLM « open weights »** | Un modèle de langage dont les poids sont publics : on peut le faire tourner soi-même. |
| **Indice** | Ici : une fonction voisine, déjà prouvée, montrée au modèle comme exemple. |

### Le dispositif

| Élément | Valeur |
|---|---|
| Modèle | fusion communautaire de Qwen3.8-27B, « abliterated » : [`DavidAU/Qwen3.8-27B-TURBO-Fable-Cold-Fusion-735-882-Heretic-Uncensored-NEO-CODER-MAX-MTP-GGUF`](https://huggingface.co/DavidAU/Qwen3.8-27B-TURBO-Fable-Cold-Fusion-735-882-Heretic-Uncensored-NEO-CODER-MAX-MTP-GGUF), fichier `…-NEO-CODER-MAX-Q8_0.gguf` (29,8 Go, version sans MTP) |
| Serveur | llama.cpp (`ghcr.io/ggml-org/llama.cpp:server-cuda`), contexte 65 536, protégé par mot de passe |
| GPU | 1× NVIDIA H200 loué chez RunPod (cloud *Secure*, 5,29 $/h), ≈ 70 jetons/s |
| Réglages | temperature 0,6, top_p 0,95, top_k 20, 32 000 jetons maximum par réponse (recommandations de l'auteur du modèle) |
| Vérification | sur le PC (WSL) : hax-lib 0.4.1, F* v2026.03.24, sur une **copie séparée** de libcrux (commit 1d6a3dd) |

Un petit programme, le **harnais**, fait tourner une boucle de 4 essais au maximum :
1. il donne au modèle la fonction **sans** `lax`, ses spécifications, les définitions F* utiles et
   l'erreur F* ;
2. le modèle répond avec la fonction complète ;
3. le harnais la remplace dans la copie, relance hax puis F* ;
4. si la preuve échoue, il renvoie la nouvelle erreur au modèle.

Règles du jeu : `admit`, `assume` et `lax` sont refusés, les `requires`/`ensures` ne peuvent pas changer,
et sans indice le modèle ne voit pas les fonctions voisines qui contiennent la solution. Avant chaque
série, le harnais est validé **sans GPU** : l'état de départ doit échouer, la solution de référence
doit réussir.

### Résultats

| Fonction | Ce qu'il fallait trouver | Sans indice | Avec indice |
|---|---|:-:|:-:|
| `barrett_reduce_simd_unit` (ML-DSA, `simd/portable/arithmetic.rs`) | `reveal_opaque` du prédicat de bornes | **0/4** | **1/1** : exemple `shift_left_then_reduce`, qui contient la ligne exacte |
| `from_i16_array` (ML-KEM, `vector/portable/vector_type.rs`) | `Seq.lemma_eq_intro` (égalité de deux tableaux) | **0/4** | **0/4** : exemple `into_padded_array`, qui ne montre que le principe |

Ce que le modèle a fait :
- **barrett, sans indice** : bon diagnostic dès le premier essai (16 s), mais mauvaise correction
  (il renforce l'invariant de boucle, ce qui bute sur la même opacité). Ensuite, il recopie la même
  réponse ou réfléchit en boucle jusqu'à la limite (7,5 min, 32 000 jetons) sans écrire de code.
  `reveal_opaque` n'apparaît jamais dans son raisonnement, alors que la consigne en contenait deux
  exemples, appliqués à d'autres définitions ;
- **barrett, avec indice** : correction **identique à l'octet près** à la nôtre, en 32 s, avec une
  explication juste. F* vérifie le module ;
- **from_i16_array** : il réécrit le code Rust (boucle, tableau `[array[0], …, array[15]]`) sans aider
  le solveur. Une fois, il utilise `Seq.lemma_eq_intro` mais avec un module inventé
  (`Rust_primitives.Array`) ; une autre fois, il approche le but (`assert` case par case) sans
  conclure.

**Ce qu'on en retient** :
1. Le modèle **lit bien** les erreurs F*, mais **ne trouve pas seul** les astuces propres à F*.
2. Il **recopie** une astuce quand l'exemple contient presque la solution ; il ne sait pas
   l'**adapter** quand l'exemple ne donne que le principe.
3. Face à l'échec, il part souvent dans une réflexion sans fin (3 des 4 séries échouées).
4. **Limite** : deux fonctions, un modèle, un réglage. On ne peut pas généraliser.

### Incidents, et ce qu'ils apprennent

- **Un faux positif du harnais.** Une série a d'abord été déclarée « prouvée » à tort : F* s'était
  arrêté sur une erreur de nom de module **dans la fonction cible**. Le critère tolérait une erreur,
  celle d'une autre fonction qui échoue déjà dans le code d'origine (voir plus bas), sans vérifier
  **où** elle se trouvait. Le critère a été corrigé : chaque erreur restante doit se trouver dans une
  fonction déjà en échec, **et après** la cible dans le fichier. Il a été testé sur 4 cas connus, et la
  série a été rejouée. Le succès de barrett n'est pas concerné, car l'ancien harnais exigeait que le
  module entier soit vérifié. La leçon est la même qu'à l'étape 5 de ct-scan : un « tout va bien »
  doit être vérifié autant qu'une alerte.
- **Côté outillage** : la clé API RunPod a été refusée (401) sans raison trouvée, d'où le passage au
  plugin RunPod officiel (connexion OAuth). Il a aussi fallu un en-tête `User-Agent`, car le proxy de
  RunPod bloquait le client Python par défaut (403), des réponses en streaming, car le proxy coupe une
  requête silencieuse au bout d'environ 100 s, et une requête de « chauffe », car la première requête
  compile les noyaux CUDA (2 jetons/s).

### Deux observations sur libcrux (à confirmer avant d'en parler aux mainteneurs)

- **`subtract_reduce`** (ML-KEM, `polynomial.rs`, marquée `lax`) se vérifie **sans** `lax`, mais
  lentement : une requête Z3 atteint sa limite (`rlimit 300`) au bout d'environ 250 s, puis passe une
  fois découpée. C'est probablement la raison du `lax`.
- **`from_bytes`** (ML-KEM, `vector_type.rs`, **non** marquée `lax`) **échoue** dans le code d'origine
  (*Error 19*, précondition d'un décalage sur un entier secret). Cela pourrait venir de notre
  environnement (hax-lib 0.4.1) : à vérifier d'abord.

### Coût et traces

| Série | Pod RunPod | Période (UTC) |
|---|---|---|
| pod créé à la main sur le site, avant que tout soit prêt | `8d5x4ysx0f1j33` | 13:17, terminé quelques minutes après |
| barrett sans indice | `wuuq4qgigdkqus` | 13:47 → ~14:17 |
| barrett avec indice | `k5c7hw74swwgs4` | 14:21 → ~14:33 |
| from_i16_array sans + avec indice | `6mj6jerfky8vyb` | 15:38 → ~16:07 |
| from_i16_array avec indice (rejouée) | `jjq3c76si9qqpp` | 16:12 → ~16:37 |

**Total : 8,57 $** (solde RunPod passé de 55 $ à 46,43 $). Tous les pods ont été terminés.

Les scripts et les journaux complets ne sont **pas dans ce dépôt**. Ils sont dans WSL, dans
`~/runpod-exp/`, avec leur propre `README.md` détaillé. Chaque essai y a sa consigne, la réponse du
modèle, son raisonnement complet, le patch et la sortie F* (`runs/<série>/`).
