#!/bin/bash
# Installe le driver cargo-checkct de hqc-kem dans un clone de RustCrypto/KEMs.
#
# hqc-kem n'a PAS d'espace checkct en amont : on en crée un (hqc-kem/checkct) en recopiant les
# fichiers communs de celui d'ml-kem (même dépôt, même commit) :
#   .cargo/config.toml (les 4 cibles, build-std), rust-toolchain.toml (nightly figée),
#   checkct_macros/ (la macro #[checkct]) et rng.rs (PrivateRng / PublicRng).
#
# Usage : bash installer.sh [dossier du clone]   (défaut : ~/depots/KEMs)
set -e
COMMIT=b26db85a9b44e532a0167333ce34743b6886e22c
DEPOT=${1:-$HOME/depots/KEMs}
ICI=$(cd "$(dirname "$0")" && pwd)

if [ ! -d "$DEPOT/.git" ]; then
  git clone https://github.com/RustCrypto/KEMs "$DEPOT"
fi
git -C "$DEPOT" checkout -q "$COMMIT"

ML=$DEPOT/ml-kem/checkct
ESPACE=$DEPOT/hqc-kem/checkct
mkdir -p "$ESPACE/.cargo" "$ESPACE/driver/src"
cp "$ML/.cargo/config.toml" "$ESPACE/.cargo/"
cp "$ML/rust-toolchain.toml" "$ESPACE/"
cp -r "$ML/checkct_macros" "$ESPACE/"
cp "$ML/driver/src/rng.rs" "$ESPACE/driver/src/"
cat > "$ESPACE/Cargo.toml" <<'EOF'
[workspace]
members = ["driver"]
resolver = "2"

[profile.release]
debug = true
panic = "abort"
EOF

cp "$ICI/driver/Cargo.toml" "$ESPACE/driver/"
cp "$ICI/driver/src/main.rs" "$ICI/driver/src/driver.rs" "$ESPACE/driver/src/"

# Les modules internes de hqc-kem, compilés tels quels (liens symboliques, voir main.rs).
for m in code error fft gf256 kem params pke poly reed_muller reed_solomon sampling shake types; do
  ln -sfn "../../../src/$m.rs" "$ESPACE/driver/src/$m.rs"
done
echo "driver installé dans $ESPACE"
