#!/bin/bash
# Étape 2 : recherche "à la main" des divisions matérielles dans l'assembleur de ml-dsa.
#
# Pour chaque version (vuln / fixed), chaque architecture (x86_64 / aarch64)
# et chaque niveau d'optimisation (3 / z) :
#   1. on compile en demandant à rustc d'écrire l'assembleur (.s) de CHAQUE crate ;
#   2. on cherche les instructions de division ;
#   3. on affiche la fonction qui les contient (nom "démanglé" = lisible).
#
# Usage (depuis WSL) : bash chercher-divisions.sh

source ~/.cargo/env
ICI="$(cd "$(dirname "$0")" && pwd)"

# Instructions de division entière, par architecture.
#   x86   : div (non signée), idiv (signée)
#   ARM64 : udiv (non signée), sdiv (signée)
motif_div() {
  case "$1" in
    x86_64*)  echo $'^\t(div|idiv)[a-z]?\t' ;;
    aarch64*) echo $'^\t(udiv|sdiv)\t' ;;
  esac
}

for version in vuln fixed; do
  for cible in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
    for opt in 3 z; do
      # Un dossier de compilation séparé par configuration, pour ne pas mélanger les .s
      dossier=~/cargo-target/asm/$version-$cible-O$opt

      # --emit=asm         : écrire l'assembleur en plus du code compilé
      # codegen-units=1    : un seul fichier .s par crate (plus simple à lire)
      (cd "$ICI/$version" && \
        CARGO_TARGET_DIR=$dossier \
        CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt \
        RUSTFLAGS="--emit=asm -C codegen-units=1" \
        cargo build --release --lib --target $cible -q 2>&1 | grep -E "^error" )

      echo "=========== $version | $cible | opt-level=$opt"
      # Les .s sont rangés dans build/<crate>/<hash>/out/ (Cargo récent).
      # On ignore les "autocfg_*" : de petits programmes de test lancés pendant la compilation.
      # Le harness monomorphise le code générique de ml-dsa : la signature est dans SON .s.
      for s in $(find $dossier/$cible/release -path "*/out/*.s" ! -name "autocfg*"); do
        crate=$(basename "$s" .s | sed -E 's/-[0-9a-f]+$//')
        # awk : on mémorise le dernier nom de fonction rencontré (ligne "nom:"),
        #       et à chaque division on affiche ce nom.
        awk -v motif="$(motif_div $cible)" -v crate="$crate" '
            /^[_a-zA-Z][^ ]*:$/ { fonction = substr($0, 1, length($0)-1) }
            $0 ~ motif          { print "[" crate "] " fonction "\t" $1 " " $2 }' "$s"
      done | c++filt | sed -E 's/::h[0-9a-f]{16}//' | sort | uniq -c | sort -rn
    done
  done
done
