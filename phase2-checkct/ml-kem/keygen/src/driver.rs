//! Points d'entrée vérifiés par binsec.
//!
//! Règle de cargo-checkct : tout ce qui sort de `PrivateRng` est SECRET, tout ce qui sort de
//! `PublicRng` (ou une constante) est PUBLIC. binsec suit les secrets dans tout le code machine et
//! signale un branchement, un accès mémoire (ou une division, selon `--checks`) qui en dépend.
//!
//! FIPS 203, Algorithme 13 (K-PKE.KeyGen), recopié de ml-kem/src/pke.rs (`DecryptionKey::generate`) :
//!
//!     (rho, sigma) = G(d ‖ k)              rho est PUBLIC (il est dans la clé publique), sigma SECRET
//!     A_hat        = SampleNTT(rho)         tirage par rejet sur rho : branchements attendus, publics
//!     s, e         = CBD(PRF(sigma, N))     SECRETS
//!     t_hat        = A_hat ∘ NTT(s) + NTT(e)
//!     ek = encode(t_hat) ‖ rho ; dk = encode(NTT(s))
//!
//! Si `d` entier était marqué secret, binsec verrait `rho` comme secret et signalerait à tort le
//! tirage par rejet de A. On découpe donc en deux : G seul avec `d` secret, puis le reste avec
//! `rho` public (constante) et `sigma` secret.

use crate::algebra::{
    Ntt, NttMatrix, matrix_multiply, matrix_sample_ntt, ntt_vector_add, prepare, sample_poly_vec_cbd,
};
use crate::crypto::G;
use crate::rng::{PrivateRng, PublicRng};
use crate::B32;
use array::typenum::{U2, U3, U4, Unsigned};
use checkct_macros::checkct;
use core::hint::black_box;
use module_lattice::Encode;

/// Une table quelconque, pour le témoin.
static TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).wrapping_mul(167);
        i += 1;
    }
    t
};

/// TÉMOIN (doit être `insecure`) : lire une table à un indice secret, le défaut type des
/// implémentations d'AES par tables. Si binsec ne le voit pas, rien de ce qu'il dit ne compte.
#[checkct]
pub fn temoin_fuite() {
    black_box(PublicRng.next_u32());
    let secret = PrivateRng.next_u32() as u8;
    black_box(TABLE[black_box(secret) as usize]);
}

/// Un tableau de 32 octets secrets.
fn b32_secret() -> B32 {
    let mut b = B32::default();
    PrivateRng.fill_bytes(&mut b);
    b
}

/// G(d ‖ k) = SHA3-512 sur la graine secrète d (première ligne de K-PKE.KeyGen).
#[checkct]
pub fn keygen_hachage_g() {
    black_box(PublicRng.next_u32());
    let d = b32_secret();
    black_box(G(&[&d[..], &[3u8]]));
}

/// Tout K-PKE.KeyGen après G, pour un jeu de paramètres (K, Eta1) : rho public, sigma secret.
macro_rules! keygen_coeur {
    ($nom:ident, $k:ty, $eta1:ty) => {
        #[checkct]
        pub fn $nom() {
            black_box(PublicRng.next_u32());
            // rho : PUBLIC. Une constante, comme la CI le fait pour l'encapsulation (clé publique à 0).
            let rho = B32::default();
            let sigma = b32_secret();

            let a_hat: NttMatrix<$k> = matrix_sample_ntt(&rho, false);
            let s = sample_poly_vec_cbd::<$eta1, $k>(&sigma, 0);
            let e = sample_poly_vec_cbd::<$eta1, $k>(&sigma, <$k>::U8);
            let s_hat = s.ntt();
            let e_hat = e.ntt();
            let t_hat = ntt_vector_add(&matrix_multiply(&a_hat.0, &prepare(&s_hat)), &e_hat);

            // Encodages (12 bits par coefficient) : dk = s_hat (secret), ek = t_hat (dépend du secret).
            black_box(Encode::<array::typenum::U12>::encode(&s_hat));
            black_box(Encode::<array::typenum::U12>::encode(&t_hat));
        }
    };
}

// FIPS 203, tableau 2 : ML-KEM-512 (K = 2, η1 = 3), 768 (K = 3, η1 = 2), 1024 (K = 4, η1 = 2).
keygen_coeur!(keygen_coeur_512, U2, U3);
keygen_coeur!(keygen_coeur_768, U3, U2);
keygen_coeur!(keygen_coeur_1024, U4, U2);
