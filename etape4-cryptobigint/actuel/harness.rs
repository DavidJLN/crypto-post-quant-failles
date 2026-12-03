//! Harness pour crypto-bigint 0.7.11 (RustCrypto) : grands entiers en temps constant.
//!
//! crypto-bigint sert de base au RSA (crate `rsa`) et à certaines courbes elliptiques. Le code est
//! générique sur la taille (`Uint<LIMBS>`) : il n'est compilé que pour les tailles qu'on choisit ici.
//!   - U256 : taille des courbes elliptiques (P-256, secp256k1…) ;
//!   - U2048 et BoxedUint : taille du RSA.
//!
//! RÈGLE : le harness n'appelle QUE l'API annoncée en temps constant (jamais une fonction
//! `_vartime`). Si une division apparaît quand même, elle vient d'une fonction censée être sûre.
//!
//! Convention : les nombres sont des octets « gros-boutistes » (big-endian, octet de poids fort
//! en premier). Chaque fonction renvoie `false` si l'entrée est invalide (modulo nul, pair…).
//!
//! Les `if` / `else` du harness portent sur la VALIDITÉ des entrées (modulo nul, tailles), qui
//! est publique. Ce qui nous intéresse, c'est le code de crypto-bigint appelé ensuite.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams, FixedMontyForm, FixedMontyParams};
use crypto_bigint::{BoxedUint, Limb, NonZero, Odd, U64, U256, U384, U2048};

// --- Outils ---------------------------------------------------------------------------------

/// Modulo non nul, ou `None`. `NonZero::new` renvoie un `CtOption` (option « en temps constant ») :
/// `into_option()` le transforme en `Option` ordinaire, ce qui est sans danger ici (validité publique).
fn non_nul256(octets: &[u8; 32]) -> Option<NonZero<U256>> {
    NonZero::new(U256::from_be_slice(octets)).into_option()
}

/// Lit un BoxedUint dont la précision (en bits) est la taille de l'entrée. Les tailles doivent
/// être des multiples de 8 octets (un mot de 64 bits), sinon la sortie n'aurait pas la même taille.
fn boxed(octets: &[u8]) -> Option<BoxedUint> {
    if octets.is_empty() || octets.len() % 8 != 0 {
        return None;
    }
    BoxedUint::from_be_slice(octets, (octets.len() * 8) as u32).ok()
}

/// Écrit `x` dans `out`, qui doit avoir exactement la taille de `x`.
fn ecrire(x: &BoxedUint, out: &mut [u8]) -> bool {
    let octets = x.to_be_bytes();
    if octets.len() != out.len() {
        return false;
    }
    out.copy_from_slice(&octets);
    true
}

// --- U256 : courbes elliptiques ---------------------------------------------------------------

/// (a + b) mod p, avec a, b < p.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_add_mod(a: &[u8; 32], b: &[u8; 32], p: &[u8; 32], out: &mut [u8; 32]) -> bool {
    let Some(p) = non_nul256(p) else { return false };
    let r = U256::from_be_slice(a).add_mod(&U256::from_be_slice(b), &p);
    out.copy_from_slice(r.to_be_bytes().as_ref());
    true
}

/// (a − b) mod p, avec a, b < p.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_sub_mod(a: &[u8; 32], b: &[u8; 32], p: &[u8; 32], out: &mut [u8; 32]) -> bool {
    let Some(p) = non_nul256(p) else { return false };
    let r = U256::from_be_slice(a).sub_mod(&U256::from_be_slice(b), &p);
    out.copy_from_slice(r.to_be_bytes().as_ref());
    true
}

/// (a × b) mod p : produit de 512 bits, puis réduction (une vraie division de grands entiers).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_mul_mod(a: &[u8; 32], b: &[u8; 32], p: &[u8; 32], out: &mut [u8; 32]) -> bool {
    let Some(p) = non_nul256(p) else { return false };
    let r = U256::from_be_slice(a).mul_mod(&U256::from_be_slice(b), &p);
    out.copy_from_slice(r.to_be_bytes().as_ref());
    true
}

/// Quotient et reste : a = q × b + r. « Temps constant par rapport à a ET b » selon la doc.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_div_rem(a: &[u8; 32], b: &[u8; 32], q: &mut [u8; 32], r: &mut [u8; 32]) -> bool {
    let Some(b) = non_nul256(b) else { return false };
    let (quo, rem) = U256::from_be_slice(a).div_rem(&b);
    q.copy_from_slice(quo.to_be_bytes().as_ref());
    r.copy_from_slice(rem.to_be_bytes().as_ref());
    true
}

/// Inverse de a modulo m impair (ex. clé privée ECDSA : k⁻¹ mod n).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_invert_odd_mod(a: &[u8; 32], m: &[u8; 32], out: &mut [u8; 32]) -> bool {
    let Some(m) = Odd::new(U256::from_be_slice(m)).into_option() else { return false };
    let Some(inv) = U256::from_be_slice(a).invert_odd_mod(&m).into_option() else { return false };
    out.copy_from_slice(inv.to_be_bytes().as_ref());
    true
}

/// base^exp mod m, en forme de Montgomery (m impair, connu seulement à l'exécution).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_pow_mod(base: &[u8; 32], exp: &[u8; 32], m: &[u8; 32], out: &mut [u8; 32]) -> bool {
    let Some(m) = Odd::new(U256::from_be_slice(m)).into_option() else { return false };
    // `new` et pas `new_vartime` : le modulo peut être secret (facteur RSA).
    let params = FixedMontyParams::new(m);
    let r = FixedMontyForm::new(&U256::from_be_slice(base), &params)
        .pow(&U256::from_be_slice(exp))
        .retrieve();
    out.copy_from_slice(r.to_be_bytes().as_ref());
    true
}

/// Partie entière de la racine carrée.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_floor_sqrt(a: &[u8; 32], out: &mut [u8; 32]) {
    let r = U256::from_be_slice(a).floor_sqrt();
    out.copy_from_slice(r.to_be_bytes().as_ref());
}

/// Plus grand commun diviseur.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u256_gcd(a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) {
    let r = U256::from_be_slice(a).gcd(&U256::from_be_slice(b));
    out.copy_from_slice(r.to_be_bytes().as_ref());
}

// --- RSA, taille fixe (pile) ------------------------------------------------------------------

/// base^exp mod m sur 2048 bits : le calcul de la signature / du déchiffrement RSA.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u2048_pow_mod(base: &[u8; 256], exp: &[u8; 256], m: &[u8; 256], out: &mut [u8; 256]) -> bool {
    let Some(m) = Odd::new(U2048::from_be_slice(m)).into_option() else { return false };
    let params = FixedMontyParams::new(m);
    let r = FixedMontyForm::new(&U2048::from_be_slice(base), &params)
        .pow(&U2048::from_be_slice(exp))
        .retrieve();
    out.copy_from_slice(r.to_be_bytes().as_ref());
    true
}

// --- RSA, taille choisie à l'exécution (tas) : ce qu'utilise la crate `rsa` -------------------

/// base^exp mod m. base, m et out ont la même taille (multiple de 8 octets) ; base < m.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_boxed_pow_mod(base: &[u8], exp: &[u8], m: &[u8], out: &mut [u8]) -> bool {
    if base.len() != m.len() || out.len() != m.len() {
        return false;
    }
    let (Some(base), Some(exp), Some(m)) = (boxed(base), boxed(exp), boxed(m)) else { return false };
    let Some(m) = Odd::new(m).into_option() else { return false };
    let params = BoxedMontyParams::new(m);
    let r = BoxedMontyForm::new(base, &params).pow(&exp).retrieve();
    ecrire(&r, out)
}

/// (a × b) mod m. a, b, m et out ont la même taille.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_boxed_mul_mod(a: &[u8], b: &[u8], m: &[u8], out: &mut [u8]) -> bool {
    if a.len() != m.len() || b.len() != m.len() || out.len() != m.len() {
        return false;
    }
    let (Some(a), Some(b), Some(m)) = (boxed(a), boxed(b), boxed(m)) else { return false };
    let Some(m) = NonZero::new(m).into_option() else { return false };
    ecrire(&a.mul_mod(&b, &m), out)
}

/// a⁻¹ mod m (ex. calcul de d = e⁻¹ mod φ(n), ou de l'aveuglement RSA). a, m, out : même taille.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_boxed_invert_mod(a: &[u8], m: &[u8], out: &mut [u8]) -> bool {
    if a.len() != m.len() || out.len() != m.len() {
        return false;
    }
    let (Some(a), Some(m)) = (boxed(a), boxed(m)) else { return false };
    let Some(m) = NonZero::new(m).into_option() else { return false };
    let Some(inv) = a.invert_mod(&m).into_option() else { return false };
    ecrire(&inv, out)
}

/// a mod m, avec des tailles différentes (CRT : message de 4096 bits modulo un facteur p secret).
/// out a la taille de m.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_boxed_rem(a: &[u8], m: &[u8], out: &mut [u8]) -> bool {
    if out.len() != m.len() {
        return false;
    }
    let (Some(a), Some(m)) = (boxed(a), boxed(m)) else { return false };
    let Some(m) = NonZero::new(m).into_option() else { return false };
    ecrire(&a.rem(&m), out)
}

// --- Un mot machine -------------------------------------------------------------------------

/// a / b et a % b sur un mot de 64 bits, par la méthode du RÉCIPROQUE (multiplications), sans
/// l'instruction de division du processeur.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_limb_div_rem(a: u64, b: u64, q: &mut u64, r: &mut u64) -> bool {
    let Some(b) = NonZero::new(Limb(b)).into_option() else { return false };
    let (quo, rem) = Limb(a).div_rem(b);
    (*q, *r) = (quo.0, rem.0);
    true
}

// --- Les deux constructions fautives de la 0.5.5 (voir ../historique) ----------------------

/// (a × b) mod (2^64 − c) sur un seul mot. En 0.5.5 : `% sur 128 bits` = appel à __umodti3.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u64_mul_mod_special(a: u64, b: u64, c: u64) -> u64 {
    let r = U64::from_words([a]).mul_mod_special(&U64::from_words([b]), Limb(c));
    r.to_words()[0]
}

/// x << décalage sur 384 bits (0 si ≥ 384). En 0.5.5 : `shift % 384` = div à -Oz.
/// En 0.7, `shl` PANIQUE si décalage ≥ 384 ; l'équivalent de l'ancien `shl` est `unbounded_shl`.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn harness_cb_u384_shl(x: &[u64; 6], decalage: u32, out: &mut [u64; 6]) {
    *out = U384::from_words(*x).unbounded_shl(decalage).to_words();
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;
    use num_integer::Integer;

    // --- Outils -------------------------------------------------------------------------------

    /// Générateur pseudo-aléatoire minimal (xorshift64) : tests reproductibles, sans dépendance.
    struct Alea(u64);
    impl Alea {
        fn suivant(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn octets<const N: usize>(&mut self) -> [u8; N] {
            let mut t = [0u8; N];
            for o in t.iter_mut() {
                *o = self.suivant() as u8;
            }
            t
        }
        fn vec(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.suivant() as u8).collect()
        }
    }

    fn big(octets: &[u8]) -> BigUint {
        BigUint::from_bytes_be(octets)
    }

    /// Écrit `x` sur exactement N octets (gros-boutiste), pour comparer avec la sortie du harness.
    fn octets_de<const N: usize>(x: &BigUint) -> [u8; N] {
        let v = x.to_bytes_be();
        assert!(v.len() <= N, "nombre trop grand pour {N} octets");
        let mut t = [0u8; N];
        t[N - v.len()..].copy_from_slice(&v);
        t
    }

    fn vec_de(x: &BigUint, n: usize) -> Vec<u8> {
        let v = x.to_bytes_be();
        assert!(v.len() <= n);
        let mut t = vec![0u8; n];
        t[n - v.len()..].copy_from_slice(&v);
        t
    }

    /// Le nombre premier de la courbe P-256 : un vrai modulo de cryptographie.
    const P256: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    // --- U256 : arithmétique modulaire --------------------------------------------------------

    #[test]
    fn add_sub_mul_mod_comme_num_bigint() {
        let mut alea = Alea(0x1234_5678_9abc_def1);
        for tour in 0..50 {
            // Un modulo sur deux : P-256 ; sinon un modulo quelconque non nul.
            let p_octets: [u8; 32] = if tour % 2 == 0 { P256 } else { alea.octets() };
            let p = big(&p_octets);
            if p == BigUint::ZERO {
                continue;
            }
            // add_mod / sub_mod demandent a, b < p.
            let a = big(&alea.octets::<32>()) % &p;
            let b = big(&alea.octets::<32>()) % &p;
            let (a_o, b_o) = (octets_de::<32>(&a), octets_de::<32>(&b));
            let mut out = [0u8; 32];

            assert!(harness_cb_u256_add_mod(&a_o, &b_o, &p_octets, &mut out));
            assert_eq!(out, octets_de::<32>(&((&a + &b) % &p)), "add_mod, tour {tour}");

            assert!(harness_cb_u256_sub_mod(&a_o, &b_o, &p_octets, &mut out));
            assert_eq!(out, octets_de::<32>(&((&a + &p - &b) % &p)), "sub_mod, tour {tour}");

            assert!(harness_cb_u256_mul_mod(&a_o, &b_o, &p_octets, &mut out));
            assert_eq!(out, octets_de::<32>(&((&a * &b) % &p)), "mul_mod, tour {tour}");
        }
    }

    #[test]
    fn div_rem_comme_num_bigint() {
        let mut alea = Alea(0x0fed_cba9_8765_4321);
        for tour in 0..50 {
            let a_o: [u8; 32] = alea.octets();
            let mut b_o: [u8; 32] = alea.octets();
            // Diviseurs de toutes les tailles : d'un seul mot (8 octets) à 32 octets.
            let utiles = 1 + tour % 32;
            b_o[..32 - utiles].fill(0);
            let (a, b) = (big(&a_o), big(&b_o));
            if b == BigUint::ZERO {
                continue;
            }
            let (mut q, mut r) = ([0u8; 32], [0u8; 32]);
            assert!(harness_cb_u256_div_rem(&a_o, &b_o, &mut q, &mut r));
            assert_eq!(q, octets_de::<32>(&(&a / &b)), "quotient, tour {tour}");
            assert_eq!(r, octets_de::<32>(&(&a % &b)), "reste, tour {tour}");
        }
    }

    #[test]
    fn inverse_modulo_impair() {
        let mut alea = Alea(42);
        for _ in 0..30 {
            let a = big(&alea.octets::<32>()) % big(&P256);
            if a == BigUint::ZERO {
                continue;
            }
            let mut inv = [0u8; 32];
            // P-256 est premier : tout a non nul est inversible.
            assert!(harness_cb_u256_invert_odd_mod(&octets_de(&a), &P256, &mut inv));
            assert_eq!((&a * big(&inv)) % big(&P256), BigUint::from(1u8));
        }
    }

    #[test]
    fn inverse_impossible() {
        let mut inv = [0u8; 32];
        let neuf = octets_de::<32>(&BigUint::from(9u8));
        let trois = octets_de::<32>(&BigUint::from(3u8));
        let deux = octets_de::<32>(&BigUint::from(2u8));
        // pgcd(3, 9) = 3 : pas d'inverse.
        assert!(!harness_cb_u256_invert_odd_mod(&trois, &neuf, &mut inv));
        // Modulo pair : refusé (la fonction exige un modulo impair).
        assert!(!harness_cb_u256_invert_odd_mod(&trois, &deux, &mut inv));
        // Zéro n'a pas d'inverse.
        assert!(!harness_cb_u256_invert_odd_mod(&[0u8; 32], &P256, &mut inv));
    }

    #[test]
    fn puissance_modulaire_u256() {
        let mut alea = Alea(7);
        for tour in 0..20 {
            let mut m_o: [u8; 32] = if tour % 2 == 0 { P256 } else { alea.octets() };
            m_o[31] |= 1; // impair (Montgomery)
            m_o[0] |= 0x80; // pleine taille
            let m = big(&m_o);
            let base = big(&alea.octets::<32>()) % &m;
            let exp_o: [u8; 32] = alea.octets();
            let mut out = [0u8; 32];
            assert!(harness_cb_u256_pow_mod(&octets_de(&base), &exp_o, &m_o, &mut out));
            assert_eq!(out, octets_de::<32>(&base.modpow(&big(&exp_o), &m)), "tour {tour}");
        }
    }

    #[test]
    fn racine_et_pgcd() {
        let mut alea = Alea(99);
        for _ in 0..30 {
            let a_o: [u8; 32] = alea.octets();
            let b_o: [u8; 32] = alea.octets();
            let mut out = [0u8; 32];
            harness_cb_u256_floor_sqrt(&a_o, &mut out);
            assert_eq!(out, octets_de::<32>(&big(&a_o).sqrt()));
            harness_cb_u256_gcd(&a_o, &b_o, &mut out);
            assert_eq!(out, octets_de::<32>(&big(&a_o).gcd(&big(&b_o))));
        }
    }

    // --- RSA : U2048 et BoxedUint -------------------------------------------------------------

    #[test]
    fn puissance_modulaire_u2048() {
        let mut alea = Alea(2048);
        for _ in 0..3 {
            let mut m_o: [u8; 256] = alea.octets();
            m_o[255] |= 1;
            m_o[0] |= 0x80;
            let m = big(&m_o);
            let base = big(&alea.octets::<256>()) % &m;
            let exp_o: [u8; 256] = alea.octets();
            let mut out = [0u8; 256];
            assert!(harness_cb_u2048_pow_mod(&octets_de(&base), &exp_o, &m_o, &mut out));
            assert_eq!(out, octets_de::<256>(&base.modpow(&big(&exp_o), &m)));
        }
    }

    #[test]
    fn rsa_boxed_puissance_produit_inverse() {
        let mut alea = Alea(65537);
        for _ in 0..3 {
            let mut m_o = alea.vec(256);
            m_o[255] |= 1;
            m_o[0] |= 0x80;
            let m = big(&m_o);
            let base = big(&alea.vec(256)) % &m;
            let b = big(&alea.vec(256)) % &m;
            let exp_o = alea.vec(256);
            let mut out = vec![0u8; 256];

            assert!(harness_cb_boxed_pow_mod(&vec_de(&base, 256), &exp_o, &m_o, &mut out));
            assert_eq!(out, vec_de(&base.modpow(&big(&exp_o), &m), 256), "pow");

            assert!(harness_cb_boxed_mul_mod(&vec_de(&base, 256), &vec_de(&b, 256), &m_o, &mut out));
            assert_eq!(out, vec_de(&((&base * &b) % &m), 256), "mul_mod");

            if base.gcd(&m) == BigUint::from(1u8) {
                assert!(harness_cb_boxed_invert_mod(&vec_de(&base, 256), &m_o, &mut out));
                assert_eq!((&base * big(&out)) % &m, BigUint::from(1u8), "invert_mod");
            }
        }
    }

    /// Le cas du CRT dans RSA : réduire un nombre de 4096 bits modulo un facteur de 1024 bits.
    #[test]
    fn rsa_boxed_reste_de_tailles_differentes() {
        let mut alea = Alea(4096);
        for _ in 0..5 {
            let a_o = alea.vec(512);
            let mut p_o = alea.vec(128);
            p_o[0] |= 0x80;
            let mut out = vec![0u8; 128];
            assert!(harness_cb_boxed_rem(&a_o, &p_o, &mut out));
            assert_eq!(out, vec_de(&(big(&a_o) % big(&p_o)), 128));
        }
    }

    // --- Entrées invalides --------------------------------------------------------------------

    #[test]
    fn modulo_nul_refuse() {
        let un = octets_de::<32>(&BigUint::from(1u8));
        let mut out = [0u8; 32];
        let (mut q, mut r) = ([0u8; 32], [0u8; 32]);
        assert!(!harness_cb_u256_add_mod(&un, &un, &[0; 32], &mut out));
        assert!(!harness_cb_u256_sub_mod(&un, &un, &[0; 32], &mut out));
        assert!(!harness_cb_u256_mul_mod(&un, &un, &[0; 32], &mut out));
        assert!(!harness_cb_u256_div_rem(&un, &[0; 32], &mut q, &mut r));
        assert!(!harness_cb_u256_pow_mod(&un, &un, &[0; 32], &mut out));
        let mut v = vec![0u8; 256];
        assert!(!harness_cb_boxed_rem(&[1u8; 256], &[0u8; 256], &mut v));
    }

    /// Montgomery exige un modulo impair.
    #[test]
    fn modulo_pair_refuse_pour_montgomery() {
        let un = octets_de::<32>(&BigUint::from(1u8));
        let quatre = octets_de::<32>(&BigUint::from(4u8));
        let mut out = [0u8; 32];
        assert!(!harness_cb_u256_pow_mod(&un, &un, &quatre, &mut out));
        let mut pair = vec![0xffu8; 256];
        pair[255] = 0xfe;
        let mut v = vec![0u8; 256];
        assert!(!harness_cb_boxed_pow_mod(&[1u8; 256], &[1u8; 256], &pair, &mut v));
    }

    #[test]
    fn tailles_incoherentes_refusees() {
        let m = vec![0xffu8; 256];
        let mut petit = vec![0u8; 100];
        // Sortie trop petite pour le résultat.
        assert!(!harness_cb_boxed_pow_mod(&[1u8; 256], &[1u8; 256], &m, &mut petit));
        assert!(!harness_cb_boxed_rem(&[1u8; 256], &m, &mut petit));
        // Base et modulo de tailles différentes.
        let mut out = vec![0u8; 256];
        assert!(!harness_cb_boxed_mul_mod(&[1u8; 128], &[1u8; 256], &m, &mut out));
    }

    // --- Un mot machine (limb) : la division par réciproque -----------------------------------

    #[test]
    fn division_d_un_mot_comme_le_processeur() {
        let mut alea = Alea(64);
        for i in 0..2000u64 {
            let a = alea.suivant();
            // Diviseurs petits, moyens et grands.
            let b = match i % 3 {
                0 => alea.suivant() >> 56,
                1 => alea.suivant() >> 32,
                _ => alea.suivant(),
            };
            if b == 0 {
                continue;
            }
            let (mut q, mut r) = (0, 0);
            assert!(harness_cb_limb_div_rem(a, b, &mut q, &mut r));
            assert_eq!((q, r), (a / b, a % b), "{a} / {b}");
        }
        let (mut q, mut r) = (0, 0);
        assert!(!harness_cb_limb_div_rem(1, 0, &mut q, &mut r));
    }

    // --- Les deux constructions du témoin 0.5.5, dans la version actuelle --------------------

    /// Mots de 64 bits (poids faible en premier) → BigUint.
    fn big_mots(mots: &[u64]) -> BigUint {
        BigUint::from_slice(&mots.iter().flat_map(|m| [*m as u32, (*m >> 32) as u32]).collect::<Vec<_>>())
    }

    #[test]
    fn mul_mod_special_d_un_mot() {
        let mut alea = Alea(0xdead_beef);
        for _ in 0..1000 {
            let c = alea.suivant() >> 40;
            let p = (1u128 << 64) - c as u128;
            let a = (alea.suivant() as u128 % p) as u64;
            let b = (alea.suivant() as u128 % p) as u64;
            // c = 0 : p = 2^64, la multiplication « tourne » simplement.
            let attendu = ((a as u128 * b as u128) % p) as u64;
            assert_eq!(harness_cb_u64_mul_mod_special(a, b, c), attendu, "{a} × {b} mod 2^64 − {c}");
        }
        assert_eq!(harness_cb_u64_mul_mod_special(u64::MAX, 3, 0), u64::MAX.wrapping_mul(3));
    }

    #[test]
    fn decalage_u384() {
        let mut alea = Alea(384);
        let masque = (BigUint::from(1u8) << 384u32) - 1u8;
        for _ in 0..200 {
            let x: [u64; 6] = core::array::from_fn(|_| alea.suivant());
            let decalage = (alea.suivant() % 401) as u32;
            let mut out = [0u64; 6];
            harness_cb_u384_shl(&x, decalage, &mut out);
            let attendu = if decalage >= 384 { BigUint::ZERO } else { (big_mots(&x) << decalage) & &masque };
            assert_eq!(big_mots(&out), attendu, "décalage {decalage}");
        }
    }
}
