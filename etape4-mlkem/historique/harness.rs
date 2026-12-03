//! Harness pour les ANCIENNES versions de ml-kem (0.1.x), avant et après la correction KyberSlash.
//!
//!   - 0.1.0 (avril 2024) : `compress` divise un coefficient secret par q avec l'opérateur `/`
//!                          -> src/compress.rs:34  `((x << D) + Q_HALF) / FieldElement::Q32`
//!   - 0.1.1 (juin 2024)  : remplacé par une multiplication + décalage (« Fix potential Kyberslash
//!                          attack », RustCrypto/KEMs#18)
//!
//! L'API de la 0.1.x est très différente de celle de la 0.3 (traits `KemCore`, `EncodedSizeUser`),
//! d'où ce second harness. Il est partagé par `vuln/` et `fixed/` via `[lib] path = "../harness.rs"`.
//!
//! Petite différence entre les deux versions : en 0.1.1, le trait `Decapsulate` a été déplacé dans
//! la crate `kem`. On choisit le bon `use` grâce à une *feature* Cargo, `traits-kem`, activée
//! seulement dans fixed/Cargo.toml. `#[cfg(feature = ...)]` fait disparaître la ligne à la compilation
//! si la condition est fausse (un peu comme `#ifdef` en C).

#[cfg(feature = "traits-kem")]
use kem::Decapsulate;
#[cfg(not(feature = "traits-kem"))]
use ml_kem::Decapsulate;

use ml_kem::{B32, Ciphertext, EncapsulateDeterministic, EncodedSizeUser, KemCore};
use ml_kem::{MlKem512, MlKem768, MlKem1024};

/// Découpe la graine de 64 octets en (d, z), comme FIPS 203 (ML-KEM.KeyGen_internal).
fn graine_vers_dz(graine: &[u8; 64]) -> (B32, B32) {
    let mut d = B32::default();
    let mut z = B32::default();
    d.copy_from_slice(&graine[..32]);
    z.copy_from_slice(&graine[32..]);
    (d, z)
}

/// Mêmes fonctions et mêmes signatures que le harness actuel (../actuel/harness.rs),
/// pour pouvoir comparer les résultats.
macro_rules! harness_kem {
    ($keygen:ident, $encaps:ident, $decaps:ident, $k:ty) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 64], ek_out: &mut [u8]) -> usize {
            let (d, z) = graine_vers_dz(graine);
            let (_dk, ek) = <$k>::generate_deterministic(&d, &z);
            let octets = ek.as_bytes();
            ek_out[..octets.len()].copy_from_slice(&octets);
            octets.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], m: &[u8; 32], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            type Ek = <$k as KemCore>::EncapsulationKey;
            let Ok(octets) = ek.try_into() else { return 0 };
            // En 0.1.x, from_bytes ne vérifie rien (pas de contrôle « coefficients < q »).
            let ek = Ek::from_bytes(octets);
            let Ok((ct, ss)) = ek.encapsulate_deterministic(&B32::from(*m)) else { return 0 };
            ct_out[..ct.len()].copy_from_slice(&ct);
            ss_out.copy_from_slice(&ss);
            ct.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(graine: &[u8; 64], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            let (d, z) = graine_vers_dz(graine);
            let (dk, _ek) = <$k>::generate_deterministic(&d, &z);
            let Ok(ct) = Ciphertext::<$k>::try_from(ct) else { return 0 };
            let Ok(ss) = dk.decapsulate(&ct) else { return 0 };
            ss_out.copy_from_slice(&ss);
            32
        }
    };
}

harness_kem!(harness_mlkem512_keygen, harness_mlkem512_encaps, harness_mlkem512_decaps, MlKem512);
harness_kem!(harness_mlkem768_keygen, harness_mlkem768_encaps, harness_mlkem768_decaps, MlKem768);
harness_kem!(harness_mlkem1024_keygen, harness_mlkem1024_encaps, harness_mlkem1024_decaps, MlKem1024);

#[cfg(test)]
mod tests {
    use super::*;

    /// Même test que dans le harness actuel. Attention : l'empreinte DIFFÈRE de celle de la 0.3.4,
    /// et c'est normal. La 0.1.x suit le BROUILLON FIPS 203 (ipd, août 2023) ; la version finale
    /// (août 2024) a changé KeyGen (k ajouté au hachage de d) et Encaps (m n'est plus haché).
    /// En revanche 0.1.0 et 0.1.1 doivent donner la même empreinte : la correction KyberSlash
    /// ne change pas le résultat, seulement la façon de le calculer.
    #[test]
    fn aller_retour_768() {
        let graine = [7u8; 64];
        let m = [42u8; 32];

        let mut ek = [0u8; 1568];
        let n_ek = harness_mlkem768_keygen(&graine, &mut ek);
        assert_eq!(n_ek, 1184);

        let mut ct = [0u8; 1568];
        let mut ss_envoye = [0u8; 32];
        let n_ct = harness_mlkem768_encaps(&ek[..n_ek], &m, &mut ct, &mut ss_envoye);
        assert_eq!(n_ct, 1088);

        let mut ss_recu = [0u8; 32];
        assert_eq!(harness_mlkem768_decaps(&graine, &ct[..n_ct], &mut ss_recu), 32);
        assert_eq!(ss_envoye, ss_recu);
        println!("empreinte ss = {:02x?}", &ss_recu[..8]);
    }
}
