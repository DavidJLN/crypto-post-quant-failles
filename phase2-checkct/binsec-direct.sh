#!/bin/bash
# Lance binsec DIRECTEMENT sur un driver déjà compilé, pour une seule cible (plus rapide que
# `cargo checkct run`, qui refait toutes les cibles et tous les drivers).
#
# Usage : binsec-direct.sh <binaire du driver> <motif de point d'entrée> [checks] [timeout] [leak-info]
#   ex. : binsec-direct.sh ~/depots/KEMs/ml-kem/checkct/target/riscv32imac-unknown-none-elf/release/keygen etape_
#
# Le script binsec écrit ici est le même que celui que génère cargo-checkct (vérifié sur sa sortie) :
# pile concrète, __checkct_private_rand → secret, __checkct_public_rand → public quelconque.
# Pour chaque fuite : l'adresse de l'instruction et la fonction qui la contient.
# Astuce de diagnostic : ajouter au script binsec `reach 0xADRESSE then print s0` pour afficher la
# valeur d'un registre, et lancer `binsec -sse -sse-debug-level 4` pour voir comment binsec traduit
# chaque instruction (c'est ainsi qu'on a trouvé le bug de décodage de c.lw, voir README).
B=$1; MOTIF=$2
CHECKS=${3:-control-flow,memory-access,dividend,divisor}
DELAI=${4:-120}
INFO=${5:-halt}
source ~/.cargo/env
eval $(opam env --switch=checkct)
OUTILS=$(dirname $(ls ~/.rustup/toolchains/*/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-objdump | head -1))
ISA=""; case "$B" in *thumb*) ISA="-isa armv7:thumb";; esac

# Points d'entrée : les symboles (noms bruts) du module driver qui contiennent le motif.
for sym in $($OUTILS/llvm-nm "$B" | awk '$2 ~ /^[tT]$/ {print $3}' | grep "6driver" | grep "$MOTIF"); do
  nom=$(echo "$sym" | sed -E 's/.*6driver[0-9]+//')   # _RNv…6driver16keygen_coeur_512 → keygen_coeur_512
  script=$(mktemp --suffix=.binsec)
  cat > "$script" <<EOF
load sections .rodata, .text from file
starting from <$sym>
with concrete stack pointer
ra := 0x8badf00d ^ 1

replace <__checkct_private_rand> () by
    res<32> := secret
    return res
end
replace <__checkct_public_rand> () by
    res<32> := nondet
    return res
end
halt at <__checkct_panic>
halt at 0x8badf00d ^ 1
explore all
EOF
  sortie=$(binsec -sse -checkct -sse-depth 1000000000 -sse-jump-enum 64 -sse-script "$script" \
    -sse-timeout "$DELAI" -checkct-leak-info "$INFO" $ISA -checkct-features "$CHECKS" "$B" 2>&1)
  statut=$(grep -oE 'Program status is : [a-z]+ \([0-9.]+\)' <<<"$sortie" | sed 's/Program status is : //')
  echo "=== $nom : $statut"
  grep -oE 'Instruction 0x[0-9a-f]+ has [a-z -]+ leak' <<<"$sortie" | sort -u | while read -r _ adr reste; do
    fonction=$($OUTILS/llvm-nm -C -n --print-size "$B" | awk -v a=$((adr)) \
      '{ s=strtonum("0x"$1); z=strtonum("0x"$2); if (z>0 && s<=a && a<s+z) { $1=$2=$3=""; print } }' | head -1)
    echo "    $adr $reste — dans :$fonction"
  done
  rm -f "$script"
done
