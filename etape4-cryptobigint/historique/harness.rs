//! Témoin historique : crypto-bigint 0.5.5 (novembre 2023).
//!
//! Deux fonctions de la branche 0.5 dont le code source contient une division sur une donnée
//! qui peut être secrète :
//!   - `Uint<1>::mul_mod_special` : `(a × b) % (2^64 − c)` calculé sur 128 bits. Il n'existe pas
//!     d'instruction pour diviser 128 bits : le compilateur APPELLE `__umodti3` (compiler_builtins).
//!     ct-scan ne voyait pas ces appels avant l'étape 5 ;
//!   - `Uint::shl(shift)`, annoncé en temps constant : `shift % Self::BITS`. Pour U384, BITS = 384
//!     n'est pas une puissance de 2 : à -Oz, ce reste peut devenir une vraie instruction de division.

use crypto_bigint::{Limb, U64, U384};

/// (a × b) mod (2^64 − c), le « modulo spécial » d'un seul mot.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb05_u64_mul_mod_special(a: u64, b: u64, c: u64) -> u64 {
    let r = U64::from_words([a]).mul_mod_special(&U64::from_words([b]), Limb(c));
    r.to_words()[0]
}

/// x << décalage sur 384 bits (0 si décalage ≥ 384). Mots de 64 bits, poids faible en premier.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb05_u384_shl(x: &[u64; 6], decalage: usize, out: &mut [u64; 6]) {
    *out = U384::from_words(*x).shl(decalage).to_words();
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    struct Alea(u64);
    impl Alea {
        fn suivant(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Mots de 64 bits (poids faible en premier) → BigUint.
    fn big(mots: &[u64]) -> BigUint {
        BigUint::from_slice(&mots.iter().flat_map(|m| [*m as u32, (*m >> 32) as u32]).collect::<Vec<_>>())
    }

    #[test]
    fn mul_mod_special_comme_num_bigint() {
        let mut alea = Alea(0xdead_beef);
        for _ in 0..1000 {
            let (a, b) = (alea.suivant(), alea.suivant());
            let c = alea.suivant() >> 40; // « c petit » : p = 2^64 − c
            if c == 0 {
                continue;
            }
            let p = (1u128 << 64) - c as u128;
            // La fonction suppose a, b < p (éléments du corps).
            let (a, b) = ((a as u128 % p) as u64, (b as u128 % p) as u64);
            let attendu = ((a as u128 * b as u128) % p) as u64;
            assert_eq!(harness_cb05_u64_mul_mod_special(a, b, c), attendu, "{a} × {b} mod 2^64 − {c}");
        }
    }

    #[test]
    fn shl_u384_comme_num_bigint() {
        let mut alea = Alea(384);
        let masque = (BigUint::from(1u8) << 384u32) - 1u8;
        for _ in 0..200 {
            let x: [u64; 6] = core::array::from_fn(|_| alea.suivant());
            // Décalages de 0 à 400 : au-delà de 383, le résultat doit être 0.
            let decalage = (alea.suivant() % 401) as usize;
            let mut out = [0u64; 6];
            harness_cb05_u384_shl(&x, decalage, &mut out);
            let attendu = if decalage >= 384 { BigUint::ZERO } else { (big(&x) << decalage) & &masque };
            assert_eq!(big(&out), attendu, "décalage {decalage}");
        }
    }
}
