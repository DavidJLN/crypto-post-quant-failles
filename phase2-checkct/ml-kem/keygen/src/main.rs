//! Driver cargo-checkct pour la génération de clés d'ml-kem.
//!
//! Partie générée par cargo-checkct (`_start`, gestion de panique), plus l'inclusion des modules
//! INTERNES d'ml-kem : leurs fonctions sont `pub(crate)`, donc invisibles depuis une autre crate.
//! On compile leurs fichiers sources ici même (`#[path]`), comme le fait le driver ml-dsa de
//! RustCrypto. Le code analysé est donc exactement celui de la bibliothèque.
#![no_std]
#![no_main]

// --- Modules d'ml-kem compilés tels quels ---
//
// algebra.rs, crypto.rs, param.rs et le dossier algebra/ de CE driver sont des LIENS SYMBOLIQUES vers
// ml-kem/src (créés par installer.sh) : le code compilé est exactement celui de la bibliothèque.
// Pourquoi pas `#[path = "../../../src/algebra.rs"]` comme le driver ml-dsa ? algebra.rs déclare un
// sous-module (`mod montgomery;`) ; chargé par `#[path]` (ou `include!`), Rust le chercherait dans
// ml-kem/src/montgomery.rs au lieu de ml-kem/src/algebra/montgomery.rs.
#[allow(dead_code, unused_imports, non_snake_case, clippy::all)]
mod algebra;
#[allow(dead_code, non_snake_case, clippy::all)]
mod crypto;
#[allow(dead_code, non_snake_case, clippy::all)]
mod param;

// --- Ce que ces modules attendent à la racine de la crate (`crate::B32`, `crate::Kem`…) ---
#[allow(unused_imports)]
use kem::{Ciphertext, Kem};

/// Un tableau de 32 octets (comme `ml_kem::B32`).
pub type B32 = array::Array<u8, array::sizes::U32>;

mod driver;
mod rng;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    panic!()
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    __checkct_panic()
}

/// The analysis of a path stops when it reaches this function.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn __checkct_panic() -> ! {
    loop {}
}
