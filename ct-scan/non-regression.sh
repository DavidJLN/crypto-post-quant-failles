#!/bin/bash
# Tests de non-régression de ct-scan sur des failles RÉELLES, corrigées depuis.
#
#   1. ml-dsa (GHSA-hcp2-x6j4-29j7, janvier 2026)
#        0.1.0-rc.2 : division dans decompose      -> DOIT être trouvée (algebra.rs:67)
#        0.1.0-rc.3 : corrigée (Barrett)            -> rien ne doit être trouvé
#
#   2. ml-kem (type KyberSlash, RustCrypto/KEMs#18, juin 2024)
#        0.1.0 : division par q dans compress       -> DOIT être trouvée (compress.rs:34)
#        0.1.1 : corrigée (multiplication + décalage) -> rien ne doit être trouvé
#        0.3.4 : version actuelle                   -> rien ne doit être trouvé
#        master b26db85 (non publié)                -> rien ne doit être trouvé
#
#   3. fips203 (API « _vt » = variable time, annoncée comme telle par l'auteur)
#        0.1.1 : nearest() divise par q / 2^d      -> DOIT être trouvée (helpers.rs)
#        0.1.2 : Barrett dans compress              -> plus rien dans helpers.rs
#        0.5.0 : version actuelle                   -> rien ne doit être trouvé
#
#   4. fips204 (même algorithme que la faille ml-dsa, implémentation IntegrityChain)
#        0.1.0 : decompose() divise des secrets     -> DOIT être trouvée (high_low.rs:43)
#        0.1.1 : decompose / mod_pm corrigés        -> plus rien dans high_low.rs ni helpers.rs
#        0.5.0 : version actuelle                   -> rien ne doit être trouvé
#
#   5. fips205 (SLH-DSA, à base de hachage : pas d'arithmétique modulaire)
#        0.5.0 : version actuelle                   -> rien ne doit être trouvé (exceptions : sha2/sha3 appelées)
#      slh-dsa (RustCrypto, même standard)
#        0.2.0-rc.5 : version actuelle              -> rien ne doit être trouvé (exceptions : écriture de la signature)
#
#   6. libcrux (Cryspen : ML-KEM + ML-DSA, chemins portable + AVX2 / NEON)
#        0.0.12 : version actuelle                  -> rien ne doit être trouvé (8 exceptions vérifiées)
#
#   7. crypto-bigint (RustCrypto : grands entiers, base de RSA et des courbes elliptiques)
#        0.5.5  : mul_mod_special<1> appelle __umodti3 -> DOIT être trouvée (mul_mod.rs:16) ;
#                 shl sur U384 : `shift % 384` = div à -Oz (shl.rs:86), attendue aussi
#        0.7.11 : version actuelle                  -> rien ne doit être trouvé (7 exceptions vérifiées)
#
# Usage (depuis WSL) : bash non-regression.sh
#        TOOLCHAIN=1.89.0 bash non-regression.sh     (avec un autre rustc, voir scan-matrice.sh)
#
# Avec TOOLCHAIN, un harness qui ne COMPILE pas avec ce rustc (version minimale de Rust d'une crate,
# ou crate qui ne compile plus avec un rustc ancien) est IGNORÉ, avec la raison, et non en échec : on
# ne peut rien conclure sur un code qui n'existe pas. Sans TOOLCHAIN, ne pas compiler est un échec.

ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$ICI/.."
echec=0
ignores=0

# scanner <harness> <config> : remplit `sortie` (avec les erreurs de compilation) et `code`.
scanner() {
  sortie=$(bash "$ICI/scan-matrice.sh" "$RACINE/$1" "$ICI/$2" 2>&1)
  code=$?
}

# ignore_si_non_compile <harness> : vrai (0) si le harness a été ignoré.
ignore_si_non_compile() {
  [ -n "${TOOLCHAIN:-}" ] && [ "$code" -eq 2 ] || return 1
  local raison
  raison=$(grep -oE '[a-z0-9_-]+@[0-9][^ ]* requires rustc [0-9.]+' <<<"$sortie" | sort -u | head -1)
  [ -z "$raison" ] && raison=$(grep -oE 'could not compile `[^`]+`' <<<"$sortie" | sort -u | head -1)
  [ -z "$raison" ] && return 1   # code 2 pour une AUTRE raison (ex. rien analysé) : vrai échec
  echo "IGNORÉ $1 : ne compile pas avec rustc $TOOLCHAIN ($raison)"
  ignores=$((ignores + 1))
  return 0
}

# Les deux failles n'apparaissent qu'à opt-level=z avec rustc 1.100 (à O3, LLVM remplace la
# division par une constante par une multiplication). On teste les deux architectures.
export OPTS=z

# doit_trouver <harness> <config> <motif de la ligne fautive> [motif des autres suspects attendus]
#   Le scan doit sortir avec le code 1, contenir au moins un SUSPECT correspondant au motif,
#   et AUCUN autre suspect (sinon : nouveau faux positif, ou exception devenue inopérante).
#   4e argument facultatif : quand la version vulnérable a PLUSIEURS vraies fautes (vérifiées à la
#   main), les suspects qui correspondent à ce motif sont attendus eux aussi. Syntaxe grep : `\|` = « ou ».
doit_trouver() {
  local harness=$1 config=$2 motif=$3 attendus=${4:-}
  local sortie code autres filtre
  scanner "$harness" "$config"
  ignore_si_non_compile "$harness" && return
  if [ $code -eq 1 ] && grep -q "^\[SUSPECT\].*$motif" <<<"$sortie"; then
    echo "OK     $harness : faille détectée ($motif)"
  else
    echo "ÉCHEC  $harness : faille NON détectée (code $code)"; echec=1
  fi
  filtre="$motif"
  [ -n "$attendus" ] && filtre="$motif\|$attendus"
  autres=$(grep "^\[SUSPECT\]" <<<"$sortie" | grep -vc "$filtre")
  if [ "$autres" -ne 0 ]; then
    echo "ÉCHEC  $harness : $autres suspect(s) inattendu(s) :"
    grep "^\[SUSPECT\]" <<<"$sortie" | grep -v "$filtre"
    echec=1
  fi
}

# doit_disparaitre <harness> <config> <motif>
#   Plus aucun SUSPECT ne doit correspondre au motif. Les autres suspects sont tolérés (et
#   affichés pour information) : on vérifie seulement que la faille PRÉCISE a été corrigée.
doit_disparaitre() {
  local harness=$1 config=$2 motif=$3
  local sortie code restants
  scanner "$harness" "$config"
  ignore_si_non_compile "$harness" && return
  if [ $code -eq 2 ]; then
    echo "ÉCHEC  $harness : code 2"; grep -E '^erreur|^error' <<<"$sortie" | head -3; echec=1
  elif grep -q "^\[SUSPECT\].*$motif" <<<"$sortie"; then
    echo "ÉCHEC  $harness : la faille est toujours là ($motif)"; echec=1
  else
    restants=$(grep -c "^\[SUSPECT\]" <<<"$sortie")
    echo "OK     $harness : faille corrigée ($motif absent ; $restants autre(s) suspect(s) connu(s))"
  fi
}

# doit_etre_propre <harness> <config>
doit_etre_propre() {
  local harness=$1 config=$2
  local sortie code
  scanner "$harness" "$config"
  ignore_si_non_compile "$harness" && return
  if [ $code -eq 0 ]; then
    echo "OK     $harness : aucun suspect"
  else
    echo "ÉCHEC  $harness : code $code"; grep -E '^\[SUSPECT\]|^erreur|^error' <<<"$sortie" | head -20; echec=1
  fi
}

# pile_de_hachage <harness> "<crate-version> ..."
#   Les exceptions « hachage » des configurations sont épinglées à la version de la crate de hachage
#   APPELÉE (sha3, shake, sha2, libcrux-sha3). Celles du dessous (keccak, block-buffer, digest,
#   sponge-cursor, hybrid-array…) apparaissent souvent dans les mêmes chemins : changer l'une d'elles
#   ne ferait PAS réapparaître ses divisions. On contrôle donc ici, dans le Cargo.lock du harness, les
#   versions de toute la pile. Si elles changent : relire le code des crates modifiées (leurs divisions
#   portent-elles toujours sur des longueurs ?), puis mettre à jour l'exception et cette liste.
CRATES_DE_HACHAGE="sha3 shake keccak sponge-cursor block-buffer digest sha2 hmac hybrid-array libcrux-sha3"
pile_de_hachage() {
  local harness=$1 attendu=$2 trouve
  trouve=$(awk -v liste=" $CRATES_DE_HACHAGE " '
      /^name = / {n=$3; gsub(/"/, "", n)}
      /^version = / {v=$3; gsub(/"/, "", v); if (index(liste, " " n " ")) print n "-" v}' \
    "$RACINE/$harness/Cargo.lock" | sort -u | tr '\n' ' ')
  attendu=$(tr ' ' '\n' <<<"$attendu" | grep -v '^$' | sort -u | tr '\n' ' ')
  if [ "$trouve" = "$attendu" ]; then
    echo "OK     $harness : pile de hachage inchangée"
  else
    echo "ÉCHEC  $harness : la pile de hachage a changé, relire le code avant de mettre à jour les exceptions"
    echo "       attendu : $attendu"
    echo "       trouvé  : $trouve"
    echo "       (diff)  : $(diff <(tr ' ' '\n' <<<"$attendu") <(tr ' ' '\n' <<<"$trouve") | grep '^[<>]' | tr '\n' ' ')"
    echec=1
  fi
}

doit_trouver     etape2-mldsa/vuln           exemples/ml-dsa.toml "ml-dsa-0.1.0-rc.2/src/algebra.rs:67"
doit_etre_propre etape2-mldsa/fixed           exemples/ml-dsa.toml

# Motif sans numéro de ligne : sur ARM, une partie de la division est déplacée par le compilateur
# dans un « OUTLINED_FUNCTION_n » partagé, pour lequel le DWARF ne donne que le fichier.
doit_trouver     etape4-mlkem/historique/vuln  exemples/ml-kem.toml "ml-kem-0.1.0/src/compress.rs"
doit_etre_propre etape4-mlkem/historique/fixed exemples/ml-kem.toml
doit_etre_propre etape4-mlkem/actuel           exemples/ml-kem.toml
# master (commit b26db85, PR #421 : Montgomery/Barrett 16 bits), pas encore publié. Ses seules
# divisions à -Oz sont des longueurs d'itérateurs Zip sur des tableaux de K éléments (exceptées).
doit_etre_propre etape4-mlkem/dev              exemples/ml-kem.toml

# fips203 0.1.1 : nearest() divise par q / 2^d (helpers.rs:158-159). En 0.1.2 elle disparaît ; le
# compilateur ajoute ailleurs des divisions « longueur ÷ 384 », vérifiées à la main dans le code
# machine et exceptées LIGNE PAR LIGNE (étape 5) : la 0.1.2 doit donc être entièrement propre.
doit_trouver     etape4-fips203/historique/vuln  exemples/fips203.toml "fips203-0.1.1/src/helpers.rs"
doit_etre_propre etape4-fips203/historique/fixed exemples/fips203.toml
doit_etre_propre etape4-fips203/actuel           exemples/fips203.toml

# fips204 0.1.0 : decompose() divise des coefficients secrets (high_low.rs:43), comme ml-dsa rc.2.
# Autres vraies fautes de cette version, attendues : mod_pm (helpers.rs, rem_euclid = int_macros.rs),
# infinity_norm (rem_euclid), coef_from_half_byte `b % 5` (conversion.rs:61).
# En 0.1.1, decompose et mod_pm sont corrigés ; restent `b % 5` (`_vt`, corrigé en 0.2.0) et
# `(Q-1)/(2γ2)` dans sign_finish : exceptée par ligne sur x86 (ml_dsa.rs:175) ; sur ARM le compilateur
# la sort de la boucle et le DWARF donne une autre ligne, qu'on ne peut pas excepter sans risque.
# rem_euclid est dans core/src/num/int_macros.rs, à une ligne qui CHANGE avec la version de rustc
# (3059 en 1.85, 3156 en 1.92, 3257 en 1.100, 3366 en 1.102) : on ne donne pas la ligne.
doit_trouver     etape4-fips204/historique/vuln  exemples/fips204.toml "fips204-0.1.0/src/high_low.rs:43" \
                 "fips204-0.1.0/src/\|core/src/num/int_macros.rs:"
doit_disparaitre etape4-fips204/historique/fixed exemples/fips204.toml "fips204-0.1.1/src/high_low.rs\|fips204-0.1.1/src/helpers.rs"
doit_etre_propre etape4-fips204/actuel           exemples/fips204.toml

# fips205 (SLH-DSA, à base de hachage) : aucune division dans le code de la crate, à aucune version
# (0.1.0 est vide ; ensuite seulement des / 2, % 2^h et des constantes). Pas de témoin historique :
# on vérifie seulement que la version actuelle reste propre. Ses seules exceptions (depuis le graphe
# d'appels) visent les fonctions de hachage APPELÉES (sha2, sha3 : longueur ÷ taille de bloc).
#
# Depuis le graphe d'appels (étape 5), chaque configuration excepte aussi les divisions des fonctions
# de hachage appelées (`appelee = "sha3::"`…), qui étaient avant « hors périmètre ».
doit_etre_propre etape4-fips205/actuel           exemples/fips205.toml

# slh-dsa (RustCrypto) : les seules divisions sont « longueur ÷ taille de bloc » dans les write_to
# (écriture de la signature, publique), vérifiées dans le code machine. Pas de témoin historique.
doit_etre_propre etape4-slhdsa/actuel            exemples/slh-dsa.toml

# libcrux 0.0.12 : les divisions restantes portent sur des compteurs de boucle, des longueurs, des indices
# de matrice ou la clé publique (vérifiées dans le code machine, voir exemples/libcrux.toml). Pas de témoin
# historique : aucune version publiée sur crates.io (depuis juillet 2024) ne divise un secret.
doit_etre_propre etape4-libcrux/actuel           exemples/libcrux.toml

# crypto-bigint 0.5.5 : (a × b) % (2^64 − c) sur 128 bits. Aucune instruction ne divise 128 bits :
# le compilateur APPELLE __umodti3, ce que ct-scan détecte depuis l'étape 5 (« appel à une routine de
# division »). Et shl sur U384 réduit le décalage par `% 384`, une vraie division à -Oz.
# En 0.7.11 : mul_rem en temps constant et bounded_shl_assign ; les divisions restantes sont dans des
# fonctions _vartime ou portent sur des tailles publiques (voir exemples/crypto-bigint.toml).
doit_trouver     etape4-cryptobigint/historique  exemples/crypto-bigint.toml "crypto-bigint-0.5.5/src/uint/mul_mod.rs:16" \
                 "crypto-bigint-0.5.5/src/uint/shl.rs:86"
doit_etre_propre etape4-cryptobigint/actuel      exemples/crypto-bigint.toml

# sntrup-kem 0.1.0-rc.0 (Streamlined NTRU Prime) : la seule division du source est v = 2^31 ÷ m dans
# le décodage (dividende constant, m = module public), plus des longueurs à -Oz (vérifiées dans le code
# machine, voir exemples/sntrup-kem.toml). Le code SIMD est choisi À LA COMPILATION : trois harness
# pour couvrir les trois chemins (x86 scalaire + ARM NEON ; x86 AVX2 ; scalaire partout).
# Pas de témoin historique : première version de la crate.
doit_etre_propre etape4-sntrup/actuel            exemples/sntrup-kem.toml
doit_etre_propre etape4-sntrup/avx2              exemples/sntrup-kem.toml
doit_etre_propre etape4-sntrup/scalaire          exemples/sntrup-kem.toml

# hqc-kem 0.1.0-rc.0 (HQC, codes correcteurs) : le décodeur Reed-Solomon traite un mot SECRET, mais ses
# divisions ne portent que sur des indices ((i + k) % delta, ((i + 1)·j) % 255) ; la borne de rejet
# 2^24 ÷ n est publique ; le reste est du hachage (vérifiés dans le code machine, voir
# exemples/hqc-kem.toml). PCLMULQDQ est détecté À L'EXÉCUTION : les deux chemins sont dans le binaire.
doit_etre_propre etape4-hqc/actuel               exemples/hqc-kem.toml

# frodo-kem (FrodoKEM / eFrodoKEM, LWE sans structure, 12 variantes) : q = 2^15 ou 2^16, les réductions
# sont des masques ; aucune division dans frodo-kem lui-même. En -Oz, des fonctions de bibliothèque
# gardées à part (SHAKE, AES de la matrice publique A, générateur du harness, table des noms
# d'algorithmes) : voir exemples/frodo-kem.toml. Version publiée 0.1.0 et dépôt (0.2.0, commit b26db85).
doit_etre_propre etape4-frodo/actuel             exemples/frodo-kem.toml
doit_etre_propre etape4-frodo/dev                exemples/frodo-kem.toml

# Versions de la pile de hachage, telles qu'elles ont été relues (4 décembre 2026). Voir pile_de_hachage.
ANCIENNE="block-buffer-0.10.4 digest-0.10.7 keccak-0.1.6 sha3-0.10.9"
pile_de_hachage  etape4-mlkem/historique/vuln    "$ANCIENNE hybrid-array-0.2.3"
pile_de_hachage  etape4-mlkem/historique/fixed   "$ANCIENNE hybrid-array-0.2.3"
pile_de_hachage  etape4-mlkem/actuel             "digest-0.11.3 hybrid-array-0.4.15 keccak-0.2.2 sha3-0.12.0 shake-0.1.0 sponge-cursor-0.1.0"
pile_de_hachage  etape4-hqc/actuel               "digest-0.11.3 hybrid-array-0.4.15 keccak-0.2.2 sha3-0.12.0 shake-0.1.0 sponge-cursor-0.1.0"
pile_de_hachage  etape4-mlkem/dev                "$ANCIENNE digest-0.11.3 hybrid-array-0.4.15 keccak-0.2.2 sha3-0.12.0 shake-0.1.0 sponge-cursor-0.1.0"
pile_de_hachage  etape4-fips203/historique/vuln  "$ANCIENNE"
pile_de_hachage  etape4-fips203/historique/fixed "$ANCIENNE"
pile_de_hachage  etape4-fips203/actuel           "$ANCIENNE"
pile_de_hachage  etape4-fips204/historique/vuln  "$ANCIENNE"
pile_de_hachage  etape4-fips204/historique/fixed "$ANCIENNE"
pile_de_hachage  etape4-fips204/actuel           "$ANCIENNE"
pile_de_hachage  etape4-fips205/actuel           "$ANCIENNE block-buffer-0.12.1 digest-0.11.3 hmac-0.13.0 hybrid-array-0.4.15 keccak-0.2.2 sha2-0.10.9 sha2-0.11.3 sha3-0.11.0"
pile_de_hachage  etape4-slhdsa/actuel            "$ANCIENNE block-buffer-0.12.1 digest-0.11.3 hmac-0.13.0 hybrid-array-0.4.15 keccak-0.2.2 sha2-0.10.9 sha2-0.11.3 shake-0.1.0 sponge-cursor-0.1.0"
pile_de_hachage  etape4-libcrux/actuel           "$ANCIENNE libcrux-sha3-0.0.12"
pile_de_hachage  etape4-frodo/actuel             "block-buffer-0.12.1 digest-0.11.3 hybrid-array-0.4.15 keccak-0.2.2 sha3-0.11.0"
pile_de_hachage  etape4-frodo/dev                "block-buffer-0.12.1 digest-0.11.3 hybrid-array-0.4.15 keccak-0.2.2 sha3-0.12.0 shake-0.1.0 sponge-cursor-0.1.0"

[ $ignores -gt 0 ] && echo "($ignores harness ignoré(s) : ne compilent pas avec rustc $TOOLCHAIN)"
exit $echec
