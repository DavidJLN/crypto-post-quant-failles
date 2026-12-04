#!/bin/bash
# Installe nos drivers cargo-checkct dans un clone du dépôt RustCrypto/KEMs, au commit analysé.
#
# Usage : bash installer.sh [dossier du clone]     (défaut : ~/depots/KEMs)
# Ensuite : cd <clone>/ml-kem && cargo checkct run --checks control-flow,memory-access,dividend,divisor
#
# Le dépôt de RustCrypto n'est modifié que dans ce clone local (rien n'est envoyé nulle part).
set -e
COMMIT=b26db85a9b44e532a0167333ce34743b6886e22c   # master du 2026-11-17 (ml-kem 0.3.4 + PR #421)
ICI=$(cd "$(dirname "$0")" && pwd)
CLONE=${1:-~/depots/KEMs}

if [ ! -d "$CLONE/.git" ]; then
  git clone -q https://github.com/RustCrypto/KEMs.git "$CLONE"
fi
cd "$CLONE"
git fetch -q --depth 1 origin "$COMMIT" 2>/dev/null || true
git checkout -q "$COMMIT"

ESPACE=ml-kem/checkct
for driver in keygen; do
  # Le fichier rng.rs est généré par cargo-checkct : on le crée avec `cargo checkct add` s'il manque.
  if [ ! -d "$ESPACE/$driver" ]; then
    (source ~/.cargo/env; cd ml-kem && cargo checkct add --name "$driver")
  fi
  cp "$ICI/$driver/Cargo.toml" "$ESPACE/$driver/Cargo.toml"
  cp "$ICI/$driver/src/main.rs" "$ICI/$driver/src/driver.rs" "$ESPACE/$driver/src/"
  # Modules internes d'ml-kem (voir main.rs) : des liens, pas des copies.
  for m in algebra algebra.rs crypto.rs param.rs; do
    ln -sfn "../../../src/$m" "$ESPACE/$driver/src/$m"
  done
  echo "driver $driver installé dans $CLONE/$ESPACE/$driver"
done
