#!/bin/bash
# Campagnes de mesure de l'étape 2.3c.4, sur le banc préparé par preparer.sh (sans sudo).
#
#     bash phase2-remoteid/banc/campagnes.sh [amorcage] [octets] [deni] [comparaison]
#     [registre]  (défaut : les trois premières ; comparaison et registre : étape 2.4)
#
# Radios : wlan0 drone, wlan1 détecteur, wlan2 attaquant. Résultats CSV dans
# ~/banc-rid/mesures/ ; journaux de chaque essai dans ~/banc-rid/mesures/journaux/.
#
# 1. amorcage : délai avant l'ancrage vérifié et avant la 1re position authentifiée, selon le
#    nombre n de trames par seconde. Le détecteur démarre à un instant tiré au hasard dans le
#    cycle des fragments d'ancrage, comme un détecteur qui arrive en plein vol.
# 2. octets   : octets 802.11 émis par seconde, drone authentifié (plusieurs n) contre un drone
#    Remote ID ordinaire (même cadence, sans authentification).
# 3. deni     : déni de service par faux fragments, à plusieurs cadences d'attaque (2.3c.4 à 2.3c.6).
# 4. comparaison : TESLA (mode legitime) contre DRIP (mode drip, RFC 9575), mêmes radios, même
#    trajectoire : amorçage, octets émis, et attaques (usurpation, falsification, rejeu).
# 5. registre : TESLA avec l'ancrage distribué hors radio (fichier « registre ») : amorçage avec
#    et sans fragments, octets sans fragments, et l'attaque par fausses têtes nourries.
set -uo pipefail

B=~/banc-rid
M=$B/mesures
J=$M/journaux
mkdir -p "$J"
cd "$B" || exit 1
CLE=$B/cle-publique.bin
ESSAIS=${ESSAIS:-5}

# Lance le drone en tâche de fond et attend qu'il ait écrit sa clé publique.
drone() {
  rm -f "$CLE"
  "$B/emetteur" --mode legitime --interface wlan0 --cle-publique "$CLE" "$@" > "$J/drone.log" 2>&1 &
  while [ ! -s "$CLE" ]; do sleep 0.05; done
}

# Extrait un délai du bilan du détecteur (vide si « jamais »).
delai() { sed -n "s/.*$1 *: \([0-9]*\) ms/\1/p" "$2"; }

amorcage() {
  local f=$M/amorcage.csv
  echo "n,essai,attente_ms,ancrage_ms,premiere_ms" > "$f"
  for n in 2 3 4 6 10 18; do
    local cycle=$(( (18 + n - 2) / (n - 1) ))   # ceil(18 / (n − 1)) secondes (tête + 17 morceaux)
    for e in $(seq 1 "$ESSAIS"); do
      local attente=$(( RANDOM % (cycle * 1000) ))
      local ecoute=$(( cycle + 6 ))
      drone --trames "$n" --duree-s $(( attente / 1000 + ecoute + 2 ))
      sleep "$(printf '%d.%03d' $((attente / 1000)) $((attente % 1000)))"
      local log=$J/amorcage-n$n-e$e.log
      "$B/detecteur" --interface wlan1 --cle-publique "$CLE" --duree-s "$ecoute" > "$log" 2>&1
      wait
      echo "$n,$e,$attente,$(delai 'ancrage vérifié après' "$log"),$(delai 'position authentifiée après' "$log")" | tee -a "$f"
    done
  done
}

octets() {
  local f=$M/octets.csv
  local d=20
  echo "emetteur,n,duree_s,trames,octets" > "$f"
  for n in 2 4 10; do
    drone --trames "$n" --duree-s "$d"
    wait
    sed -n "s/^legitime : \([0-9]*\) trames émises, \([0-9]*\) octets.*/authentifie,$n,$d,\1,\2/p" "$J/drone.log" | tee -a "$f"
  done
  for n in 1 4; do
    "$B/emetteur" --mode usurpateur --decalage 0 --interface wlan2 --trames "$n" --duree-s "$d" > "$J/reference.log" 2>&1
    sed -n "s/^usurpateur : \([0-9]*\) trames émises, \([0-9]*\) octets.*/reference,$n,$d,\1,\2/p" "$J/reference.log" | tee -a "$f"
  done
}

# Attaques testées : « période en ms », « période:varie » (morceaux tous différents, pour
# saturer la réserve) ou « période:nourries » (fausses têtes suivies de 16 de leurs morceaux,
# contre la protection des morceaux attendus, 2.3c.6). 0 = sans attaque. Liste modifiable par la
# variable DENI.
deni() {
  local f=$M/deni.csv
  local d=40
  echo "attaque,essai,faux_emis,ancrage_ms,refus,authentifies" > "$f"
  for a in ${DENI:-0 5000 2000 1000 250 250:varie 100:varie 50:varie 20:varie 250:nourries 100:nourries 50:nourries 20:nourries}; do
    local p=${a%%:*} option=
    [ "$a" != "$p" ] && option=--${a#*:}
    for e in 1 2; do
      drone --trames 4 --duree-s "$d"
      local log=$J/deni-${a/:/-}-e$e.log
      "$B/detecteur" --interface wlan1 --cle-publique "$CLE" --duree-s $(( d + 2 )) > "$log" 2>&1 &
      local faux=0
      if [ "$p" -gt 0 ]; then
        "$B/emetteur" --mode faux-fragments --interface wlan2 --periode-ms "$p" $option --duree-s "$d" > "$J/attaquant.log" 2>&1
        faux=$(sed -n 's/^faux-fragments : \([0-9]*\) trames.*/\1/p' "$J/attaquant.log")
      fi
      wait
      local refus authentifies
      refus=$(grep -E 'ancrage_refuse' "$log" | awk '{s += $NF} END {print s + 0}')
      authentifies=$(grep -E ' authentifie ' "$log" | awk '{s += $NF} END {print s + 0}')
      echo "$a,$e,$faux,$(delai 'ancrage vérifié après' "$log"),$refus,$authentifies" | tee -a "$f"
    done
  done
}

# Un drone de schéma $1 (tesla ou drip) en tâche de fond ; les autres arguments lui sont passés.
drone_de() {
  local schema=$1; shift
  if [ "$schema" = tesla ]; then
    drone "$@"
  else
    "$B/emetteur" --mode drip --interface wlan0 "$@" > "$J/drone.log" 2>&1 &
    sleep 0.2
  fi
}

# Le détecteur du schéma $1 ; les autres arguments lui sont passés.
detecteur_de() {
  local schema=$1; shift
  if [ "$schema" = tesla ]; then
    "$B/detecteur" --interface wlan1 --cle-publique "$CLE" "$@"
  else
    "$B/detecteur" --drip --interface wlan1 "$@"
  fi
}

# Compte du signal $2 pour la source $1 dans le bilan $3.
compte() { awk -v s="$1" -v n="$2" '$1 == s && $2 == n {print $3; f=1} END {if (!f) print 0}' "$3"; }

comparaison() {
  local drone_mac=02:00:00:00:00:00 attaquant_mac=02:00:00:00:02:00

  local f=$M/comparaison-amorcage.csv
  echo "schema,n,essai,attente_ms,cle_ms,premiere_ms" > "$f"
  for schema in tesla drip; do
    for n in 2 4; do
      # Cycle de ce qu'il faut recevoir avant de vérifier : l'ancrage (18 fragments) pour TESLA,
      # un Link (une trame) pour DRIP.
      local cycle=1
      [ "$schema" = tesla ] && cycle=$(( (18 + n - 2) / (n - 1) ))
      for e in $(seq 1 "$ESSAIS"); do
        local attente=$(( RANDOM % (cycle * 1000) ))
        local ecoute=$(( cycle + 6 ))
        drone_de "$schema" --trames "$n" --duree-s $(( attente / 1000 + ecoute + 2 ))
        sleep "$(printf '%d.%03d' $((attente / 1000)) $((attente % 1000)))"
        local log=$J/comparaison-$schema-n$n-e$e.log
        detecteur_de "$schema" --duree-s "$ecoute" > "$log" 2>&1
        wait
        echo "$schema,$n,$e,$attente,$(delai 'ancrage vérifié après' "$log"),$(delai 'position authentifiée après' "$log")" | tee -a "$f"
      done
    done
  done

  f=$M/comparaison-octets.csv
  echo "schema,n,duree_s,trames,octets" > "$f"
  for n in 2 4; do
    local d=20
    drone_de tesla --trames "$n" --duree-s "$d"; wait
    sed -n "s/^legitime : \([0-9]*\) trames émises, \([0-9]*\) octets.*/tesla,$n,$d,\1,\2/p" "$J/drone.log" | tee -a "$f"
    drone_de drip --trames "$n" --duree-s "$d"; wait
    sed -n "s/^drip : \([0-9]*\) trames émises, \([0-9]*\) octets.*/drip,$n,$d,\1,\2/p" "$J/drone.log" | tee -a "$f"
  done

  # Chaque schéma à sa cadence de référence : TESLA à 4 trames/s (2.3c), DRIP à 2 (RFC 9575).
  f=$M/comparaison-attaques.csv
  echo "schema,attaque,essai,drone_authentifies,attaquant_authentifies,attaquant_refus,attaquant_non_authentifies" > "$f"
  for schema in tesla drip; do
    local n=4
    [ "$schema" = drip ] && n=2
    for a in ${ATTAQUES:-usurpateur falsification rejeu:3000 rejeu:60000}; do
      local mode=${a%%:*} retard=${a#*:} d=40
      [ "$a" = rejeu:60000 ] && d=100
      for e in 1 2; do
        drone_de "$schema" --trames "$n" --duree-s "$d"
        local log=$J/attaque-$schema-${a/:/-}-e$e.log
        detecteur_de "$schema" --duree-s $(( d + 2 )) > "$log" 2>&1 &
        case $mode in
          usurpateur) "$B/emetteur" --mode usurpateur --interface wlan2 --duree-s "$d" > "$J/attaquant.log" 2>&1 ;;
          falsification) "$B/emetteur" --mode falsification --interface wlan2 --duree-s "$d" > "$J/attaquant.log" 2>&1 ;;
          rejeu) "$B/emetteur" --mode rejeu --retard-ms "$retard" --interface wlan2 --duree-s "$d" > "$J/attaquant.log" 2>&1 ;;
        esac
        wait
        local refus
        refus=$(awk -v s="$attaquant_mac" '$1 == s && $2 ~ /^rejete_/ {t += $3} END {print t + 0}' "$log")
        echo "$schema,$a,$e,$(compte $drone_mac authentifie "$log"),$(compte $attaquant_mac authentifie "$log"),$refus,$(compte $attaquant_mac non_authentifie "$log")" | tee -a "$f"
      done
    done
  done
}

registre() {
  local R=$B/registre.bin
  # Le drone dépose l'ancrage dans le registre au décollage ; on attend qu'il y soit.
  drone_registre() {
    rm -f "$R"
    drone --registre "$R" "$@"
    while [ ! -s "$R" ]; do sleep 0.05; done
  }

  local f=$M/registre-amorcage.csv
  echo "fragments,essai,attente_ms,premiere_ms" > "$f"
  for mode in avec sans; do
    local option="--trames 4"
    [ "$mode" = sans ] && option=--sans-fragments
    for e in $(seq 1 "$ESSAIS"); do
      local attente=$(( RANDOM % 1000 ))
      drone_registre $option --duree-s 12
      sleep "0.$(printf '%03d' "$attente")"
      local log=$J/registre-$mode-e$e.log
      "$B/detecteur" --interface wlan1 --cle-publique "$CLE" --registre "$R" --duree-s 8 > "$log" 2>&1
      wait
      echo "$mode,$e,$attente,$(delai 'position authentifiée après' "$log")" | tee -a "$f"
    done
  done

  f=$M/registre-octets.csv
  echo "fragments,duree_s,trames,octets" > "$f"
  drone_registre --sans-fragments --duree-s 20; wait
  sed -n "s/^legitime : \([0-9]*\) trames émises, \([0-9]*\) octets.*/sans,20,\1,\2/p" "$J/drone.log" | tee -a "$f"

  # L'attaque la plus forte de 2.3c.6, contre un détecteur qui a l'ancrage du registre.
  f=$M/registre-deni.csv
  echo "attaque,essai,faux_emis,positions_authentifiees" > "$f"
  for e in 1 2; do
    drone_registre --trames 4 --duree-s 40
    local log=$J/registre-deni-e$e.log
    "$B/detecteur" --interface wlan1 --cle-publique "$CLE" --registre "$R" --duree-s 42 > "$log" 2>&1 &
    "$B/emetteur" --mode faux-fragments --interface wlan2 --periode-ms 20 --nourries --duree-s 40 > "$J/attaquant.log" 2>&1
    wait
    local faux
    faux=$(sed -n 's/^faux-fragments : \([0-9]*\) trames.*/\1/p' "$J/attaquant.log")
    echo "20:nourries,$e,$faux,$(grep -E ' authentifie ' "$log" | awk '{s += $NF} END {print s + 0}')" | tee -a "$f"
  done
}

for c in "${@:-amorcage octets deni}"; do
  for x in $c; do echo "=== $x"; "$x"; done
done
