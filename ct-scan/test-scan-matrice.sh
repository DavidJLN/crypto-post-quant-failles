#!/bin/bash
# Tests de scan-matrice.sh (écrits AVANT la variable TOOLCHAIN).
#
# Ce qu'on vérifie : avec TOOLCHAIN=<version>, le harness est VRAIMENT compilé par ce rustc-là (on lit
# la version que rustc écrit dans chaque bibliothèque compilée), dans un dossier de compilation à part
# (sinon deux compilateurs mélangeraient leurs .rlib), et la faille ml-dsa est toujours trouvée.
# Sans TOOLCHAIN : le dossier habituel, inchangé (compatibilité avec les scans déjà faits).
#
# Usage (depuis WSL) : bash test-scan-matrice.sh [version]     (défaut : 1.85.0, à installer avant)

source ~/.cargo/env
ICI="$(cd "$(dirname "$0")" && pwd)"
TC="${1:-1.85.0}"
CIBLE=x86_64-unknown-linux-gnu
echec=0

verifier() {   # verifier <description> <condition (code de retour)>
  if [ "$2" -eq 0 ]; then echo "OK     $1"; else echo "ÉCHEC  $1"; echec=1; fi
}

# 1. Scan avec TOOLCHAIN : la faille ml-dsa (algebra.rs:67) doit être trouvée (code 1).
sortie=$(TOOLCHAIN=$TC CIBLES=$CIBLE OPTS=z bash "$ICI/scan-matrice.sh" "$ICI/../etape2-mldsa/vuln" "$ICI/exemples/ml-dsa.toml")
code=$?
[ $code -eq 1 ] && grep -q '^\[SUSPECT\].*ml-dsa-0.1.0-rc.2/src/algebra.rs:67' <<<"$sortie"
verifier "rustc $TC : faille ml-dsa trouvée (code $code)" $?

# 2. Le titre de chaque configuration indique le compilateur.
grep -q "^## harness-mldsa-vuln | $CIBLE | opt-level=z | rustc $TC" <<<"$sortie"
verifier "rustc $TC : compilateur indiqué dans le titre" $?

# 3. Dossier de compilation à part, et bibliothèques compilées par CE rustc.
#    rustc écrit sa version dans les métadonnées de chaque .rlib (« rustc 1.85.0 (… »).
dossier=~/cargo-target/scan/harness-mldsa-vuln-$CIBLE-Oz-$TC
rlib=$(find "$dossier" -name 'libml_dsa-*.rlib' 2>/dev/null | head -1)
[ -n "$rlib" ]
verifier "rustc $TC : dossier de compilation à part ($dossier)" $?
[ -n "$rlib" ] && grep -aq "rustc $TC" "$rlib"
verifier "rustc $TC : ml-dsa compilée par rustc $TC" $?

# 3b. Symboles au schéma v0 (« _R… ») même si ce rustc utilise l'ancien schéma par défaut (« _ZN… ») :
#     les exceptions s'appuient sur les paramètres de type des noms (ChunksExactMut<u8>…), que
#     l'ancien schéma n'a pas.
[ -n "$rlib" ] && grep -aq '_RNv' "$rlib" && ! grep -aq '_ZN6ml_dsa' "$rlib"
verifier "rustc $TC : symboles au schéma v0" $?

# 3c. L'option v0 s'AJOUTE à celles du harness (.cargo/config.toml), sans les remplacer :
#     sntrup/avx2 doit toujours contenir des instructions AVX2 (registres ymm).
TOOLCHAIN=$TC CIBLES=$CIBLE OPTS=z bash "$ICI/scan-matrice.sh" "$ICI/../etape4-sntrup/avx2" \
  "$ICI/exemples/sntrup-kem.toml" >/dev/null 2>&1
OD=$(ls ~/.rustup/toolchains/*/lib/rustlib/*/bin/llvm-objdump | head -1)
rlib_avx2=$(find ~/cargo-target/scan/harness-sntrup-avx2-$CIBLE-Oz-$TC -name 'libsntrup_kem-*.rlib' 2>/dev/null | head -1)
ymm=0
if [ -n "$rlib_avx2" ]; then
  tmp=$(mktemp -d); (cd "$tmp" && ar x "$rlib_avx2")
  ymm=$(for o in "$tmp"/*.o; do "$OD" -d --no-show-raw-insn "$o"; done 2>/dev/null | grep -c ymm)
  rm -rf "$tmp"
fi
[ "$ymm" -gt 0 ]
verifier "rustc $TC : sntrup/avx2 garde AVX2 ($ymm instructions ymm)" $?

# 3d. Une bibliothèque PÉRIMÉE restée dans le dossier de compilation (ancienne compilation, autre
#     version d'une dépendance, autres options) ne doit pas être analysée : seulement celles de la
#     compilation en cours. On dépose le harness ml-dsa VULNÉRABLE (rc.2) dans le dossier de la version
#     CORRIGÉE (rc.3), sous un nom de compilation inventé : le scan de la version corrigée doit rester
#     propre. (C'est la .rlib du HARNESS qui contient decompose : ml-dsa est générique, son code est
#     compilé là où les paramètres sont choisis.)
TOOLCHAIN=$TC CIBLES=$CIBLE OPTS=z bash "$ICI/scan-matrice.sh" "$ICI/../etape2-mldsa/fixed" "$ICI/exemples/ml-dsa.toml" >/dev/null 2>&1
vuln=$(find ~/cargo-target/scan/harness-mldsa-vuln-$CIBLE-Oz-$TC -name 'libharness_mldsa_vuln-*.rlib' | head -1)
corrigee=$(find ~/cargo-target/scan/harness-mldsa-fixed-$CIBLE-Oz-$TC -name 'libml_dsa-*.rlib' | head -1)
perimee="$(dirname "$corrigee")/libharness_mldsa_vuln-0000perimee.rlib"
cp "$vuln" "$perimee"
TOOLCHAIN=$TC CIBLES=$CIBLE OPTS=z bash "$ICI/scan-matrice.sh" "$ICI/../etape2-mldsa/fixed" "$ICI/exemples/ml-dsa.toml" >/dev/null 2>&1
code=$?
rm -f "$perimee"
[ $code -eq 0 ]
verifier "rustc $TC : bibliothèque périmée du dossier ignorée (code $code)" $?

# 4. Sans TOOLCHAIN : dossier habituel (sans suffixe), compilé par le rustc par défaut.
defaut=$(rustc -V | awk '{print $2}')
sortie=$(CIBLES=$CIBLE OPTS=z bash "$ICI/scan-matrice.sh" "$ICI/../etape2-mldsa/vuln" "$ICI/exemples/ml-dsa.toml")
rlib=$(find ~/cargo-target/scan/harness-mldsa-vuln-$CIBLE-Oz -name 'libml_dsa-*.rlib' 2>/dev/null | head -1)
[ -n "$rlib" ] && grep -aq "rustc $defaut" "$rlib"
verifier "sans TOOLCHAIN : dossier habituel, rustc $defaut" $?

exit $echec
