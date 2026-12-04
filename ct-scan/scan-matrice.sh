#!/bin/bash
# Compile un harness dans plusieurs configurations, puis lance ct-scan sur chacune.
#
# Usage (depuis WSL) :
#   bash scan-matrice.sh <dossier_du_harness> [config.toml] [--verbeux]
# Exemple :
#   bash scan-matrice.sh ../etape2-mldsa/vuln exemples/ml-dsa.toml
#
# Variables d'environnement facultatives :
#   CIBLES="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
#   OPTS="3 s z"
#   SARIF=dossier   écrit aussi un rapport SARIF par configuration dans ce dossier
#                   (<package>-<cible>-O<niveau>.sarif), pour GitHub ou VS Code
#   TOOLCHAIN=1.85.0  compile le harness avec ce rustc (installé par `rustup toolchain install`,
#                   avec la cible ARM : `--target aarch64-unknown-linux-gnu`). Chaque compilateur a
#                   son dossier de compilation (suffixe -<toolchain>) : les .rlib de deux rustc ne se
#                   mélangent pas. Défaut : le rustc par défaut, dossier sans suffixe.
#                   ct-scan lui-même est toujours compilé par le rustc par défaut.

source ~/.cargo/env
set -u
TOOLCHAIN="${TOOLCHAIN:-}"
# `cargo +1.85.0 build` : rustup choisit le compilateur. Tableau vide = cargo par défaut.
plus_toolchain=()
[ -n "$TOOLCHAIN" ] && plus_toolchain=("+$TOOLCHAIN")
# Version réelle du compilateur utilisé, pour les titres (« rustc 1.85.0 »).
version_rustc=$(rustc "${plus_toolchain[@]}" -V | awk '{print $2}') || exit 2
ICI="$(cd "$(dirname "$0")" && pwd)"
HARNESS="$(cd "$1" && pwd)"
CONFIG="${2:-}"
VERBEUX="${3:-}"
CIBLES="${CIBLES:-x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu}"
OPTS="${OPTS:-3 s z}"
SARIF="${SARIF:-}"
if [ -n "$SARIF" ]; then
  mkdir -p "$SARIF" || exit 2
  SARIF="$(cd "$SARIF" && pwd)"   # chemin absolu : on change de dossier plus bas
fi

# 1. Compiler ct-scan lui-même (pour la machine actuelle).
(cd "$ICI" && cargo build --release -q) || exit 2
CT_SCAN=$(cd "$ICI" && cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')/release/ct-scan

# Nom du dossier de compilation = nom du package Cargo du harness (ex. harness-mlkem-vuln).
# Le nom du dossier ne suffit pas : plusieurs harness s'appellent "vuln" ou "actuel", ils
# partageraient le même dossier de compilation, et ct-scan analyserait les .rlib de l'un en
# même temps que ceux de l'autre. Les noms de packages, eux, sont tous différents.
nom=$(cd "$HARNESS" && cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["packages"][0]["name"])') || exit 2
code_global=0

for cible in $CIBLES; do
  for opt in $OPTS; do
    dossier=~/cargo-target/scan/$nom-$cible-O$opt${TOOLCHAIN:+-$TOOLCHAIN}
    echo "################################################################"
    echo "## $nom | $cible | opt-level=$opt | rustc $version_rustc"
    echo "################################################################"

    # 2. Compiler le harness.
    #    DEBUG=line-tables-only : ajoute juste ce qu'il faut de DWARF pour retrouver
    #    les lignes source, sans changer le code machine généré.
    #    symbol-mangling-version=v0 : noms des symboles AVEC leurs paramètres de type
    #    (`<ChunksExactMut<u8> as …>::size`), dont dépendent les exceptions. C'est le schéma par
    #    défaut des rustc récents, pas des anciens (1.92 : `TrustedRandomAccessNoCoerce::size`,
    #    sans les types : les exceptions ne s'appliquent plus). Ne change que les NOMS, pas le code.
    #    Passé par --config et non RUSTFLAGS : --config s'AJOUTE aux options du harness
    #    (.cargo/config.toml, ex. +avx2), RUSTFLAGS les remplacerait sans prévenir.
    #    --message-format=json-render-diagnostics : Cargo écrit sur la sortie standard, en JSON, la
    #    liste des bibliothèques de CETTE compilation (messages « compiler-artifact », y compris
    #    celles déjà à jour) ; les erreurs restent lisibles sur la sortie d'erreur.
    json=$(cd "$HARNESS" && \
      CARGO_TARGET_DIR=$dossier \
      CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt \
      CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
      cargo "${plus_toolchain[@]}" build --release --lib --target $cible -q \
        --message-format=json-render-diagnostics \
        --config "target.$cible.rustflags=['-C','symbol-mangling-version=v0']") \
      || { code_global=2; continue; }

    # 3. Analyser EXACTEMENT les bibliothèques (.rlib) de cette compilation, pas tout le dossier : le
    #    dossier garde les restes des compilations précédentes (autres options, anciennes versions
    #    des dépendances), qui fausseraient le résultat.
    mapfile -t rlibs < <(python3 -c '
import sys, json
for ligne in sys.stdin:
    m = json.loads(ligne)
    if m.get("reason") == "compiler-artifact":
        for f in m["filenames"]:
            if f.endswith(".rlib"):
                print(f)' <<<"$json" | sort -u)
    if [ ${#rlibs[@]} -eq 0 ]; then
      echo "erreur : Cargo n'a signalé aucune bibliothèque compilée" >&2
      code_global=2; continue
    fi

    options_sarif=()
    if [ -n "$SARIF" ]; then
      options_sarif=(--sarif "$SARIF/$nom-$cible-O$opt.sarif" --sarif-categorie "$nom/$cible/O$opt")
    fi
    "$CT_SCAN" ${CONFIG:+--config "$CONFIG"} $VERBEUX "${options_sarif[@]}" "${rlibs[@]}"
    code=$?
    [ $code -gt $code_global ] && code_global=$code
    echo
  done
done
exit $code_global
