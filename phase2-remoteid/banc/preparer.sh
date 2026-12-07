#!/bin/bash
# Prépare le banc virtuel. À lancer avec sudo, depuis WSL, APRÈS `cargo build --release` :
#
#     sudo bash phase2-remoteid/banc/preparer.sh
#
# 1. Recharge mac80211_hwsim avec 3 radios simulées : wlan0 (drone), wlan1 (détecteur),
#    wlan2 (attaquant). Aucune onde n'est émise : les trames passent d'une radio à l'autre dans
#    le noyau.
# 2. Les passe en mode moniteur sur le canal 6 (2 437 MHz, le canal du Remote ID Wi-Fi beacon
#    en Europe selon l'arrêté français).
# 3. Copie `emetteur` et `detecteur` dans ~/banc-rid/ et leur donne la capacité CAP_NET_RAW
#    (sockets bruts) : ils tournent ensuite SANS sudo. À refaire après chaque recompilation.
set -euo pipefail

UTILISATEUR=${SUDO_USER:?lancer avec sudo}
MAISON=$(getent passwd "$UTILISATEUR" | cut -d: -f6)
CIBLE=${CARGO_TARGET_DIR:-$MAISON/cargo-target/rust-crypto}/release
DEST=$MAISON/banc-rid

echo "== radios simulées"
modprobe -r mac80211_hwsim 2>/dev/null || true
modprobe mac80211_hwsim radios=3
sleep 1
for i in 0 1 2; do
  ip link set "wlan$i" down
  iw dev "wlan$i" set type monitor
  ip link set "wlan$i" up
  iw dev "wlan$i" set channel 6
done
iw dev | grep -E 'Interface|type|channel'

echo "== binaires"
install -d -o "$UTILISATEUR" "$DEST"
for b in emetteur detecteur; do
  # install change le propriétaire AVANT setcap (un chown effacerait la capacité).
  install -o "$UTILISATEUR" -m 755 "$CIBLE/$b" "$DEST/$b"
  setcap cap_net_raw+ep "$DEST/$b"
  getcap "$DEST/$b"
done
echo "prêt : $DEST"
