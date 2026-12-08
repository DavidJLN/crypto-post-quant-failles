#!/bin/bash
# Campagnes de mesure de l'étape 2.3c.4, sur le banc préparé par preparer.sh (sans sudo).
#
#     bash phase2-remoteid/banc/campagnes.sh [amorcage] [octets] [deni]   (défaut : les trois)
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

for c in "${@:-amorcage octets deni}"; do
  for x in $c; do echo "=== $x"; "$x"; done
done
