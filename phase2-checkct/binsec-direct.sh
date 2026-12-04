#!/bin/bash
# Relance binsec sur UN binaire de driver (une cible), point d'entrée par point d'entrée, pour avoir
# le détail des fuites. Plus rapide que `cargo checkct run`, qui refait toutes les cibles.
#
# Prérequis : avoir lancé `cargo checkct run` une fois. Il écrit, à côté de chaque binaire, un script
# binsec par point d'entrée (<binaire>.<chemin>.binsec) adapté à la cible : sur x86, simulation de
# `cpuid` ; partout, __checkct_private_rand → secret et __checkct_public_rand → public quelconque.
# On réutilise ces scripts tels quels, avec les mêmes options que cargo-checkct.
#
# Usage : binsec-direct.sh <binaire> [motif de point d'entrée] [checks] [délai] [leak-info]
#   ex. : binsec-direct.sh ~/depots/KEMs/hqc-kem/checkct/target/x86_64-unknown-linux-gnu/release/driver tirage
#   leak-info : `halt` (s'arrête à la première fuite, comme cargo-checkct) ou `instr` (toutes les fuites)
#
# Pour chaque fuite : l'adresse de l'instruction et la fonction qui la contient.
# Astuce de diagnostic : ajouter au script binsec `reach 0xADRESSE then print s0` pour afficher la
# valeur d'un registre, et lancer `binsec -sse -sse-debug-level 4` pour voir comment binsec traduit
# chaque instruction (c'est ainsi qu'on a trouvé le bug de décodage de c.lw, voir README).
B=$1; MOTIF=${2:-.}
CHECKS=${3:-control-flow,memory-access,dividend,divisor}
DELAI=${4:-120}
INFO=${5:-instr}
source ~/.cargo/env
eval $(opam env --switch=checkct)
OUTILS=$(dirname $(ls ~/.rustup/toolchains/*/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-objdump | head -1))
ISA=""; case "$B" in *thumb*) ISA="-isa armv7:thumb";; esac

ls "$B".*.binsec >/dev/null 2>&1 || { echo "pas de script binsec à côté de $B : lancer d'abord cargo checkct run"; exit 1; }
for script in "$B".*.binsec; do
  nom=${script##*__}; nom=${nom%.binsec}       # driver.driver__driver__tirage_rejet_y.binsec → tirage_rejet_y
  grep -q -- "$MOTIF" <<<"$nom" || continue
  sortie=$(binsec -sse -checkct -sse-depth 1000000000 -sse-jump-enum 64 -sse-script "$script" \
    -sse-timeout "$DELAI" -checkct-leak-info "$INFO" $ISA -checkct-features "$CHECKS" "$B" 2>&1)
  statut=$(grep -oE 'Program status is : [a-z]+ \([0-9.]+\)' <<<"$sortie" | sed 's/Program status is : //')
  echo "=== $nom : $statut"
  grep -oE 'Instruction 0x[0-9a-f]+ has [a-z -]+ leak' <<<"$sortie" | sort -u | while read -r _ adr reste; do
    fonction=$($OUTILS/llvm-nm -C -n --print-size "$B" | awk -v a=$((adr)) \
      '{ s=strtonum("0x"$1); z=strtonum("0x"$2); if (z>0 && s<=a && a<s+z) { $1=$2=$3=""; print } }' | head -1)
    echo "    $adr $reste — dans :$fonction"
  done
done
