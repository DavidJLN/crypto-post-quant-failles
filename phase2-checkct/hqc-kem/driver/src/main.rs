//! Driver cargo-checkct pour hqc-kem.
//!
//! Partie générée par cargo-checkct (`_start`, gestion de panique), plus les modules INTERNES de
//! hqc-kem : leurs fonctions sont `pub(crate)`, invisibles depuis une autre crate. Les fichiers
//! `code.rs`, `pke.rs`, `sampling.rs`… de ce dossier sont des LIENS SYMBOLIQUES vers hqc-kem/src
//! (créés par installer.sh) : le code analysé est exactement celui de la bibliothèque.
#![no_std]
#![no_main]

// Mêmes modules que lib.rs de hqc-kem avec les fonctionnalités kgen/ecap/dcap.
#[allow(dead_code, unused_imports, clippy::all)]
mod code;
#[allow(dead_code, unused_imports, clippy::all)]
mod error;
#[allow(dead_code, unused_imports, clippy::all)]
mod fft;
#[allow(dead_code, unused_imports, clippy::all)]
mod gf256;
#[allow(dead_code, unused_imports, clippy::all)]
mod kem;
#[allow(dead_code, unused_imports, clippy::all)]
mod params;
#[allow(dead_code, unused_imports, clippy::all)]
mod pke;
#[allow(dead_code, unused_imports, clippy::all)]
mod poly;
#[allow(dead_code, unused_imports, clippy::all)]
mod reed_muller;
#[allow(dead_code, unused_imports, clippy::all)]
mod reed_solomon;
#[allow(dead_code, unused_imports, clippy::all)]
mod sampling;
#[allow(dead_code, unused_imports, clippy::all)]
mod shake;
#[allow(dead_code, unused_imports, clippy::all)]
mod types;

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
