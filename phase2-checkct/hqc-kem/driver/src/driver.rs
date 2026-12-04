//! Points d'entrée vérifiés par binsec, pour HQC-128 (les autres niveaux ne changent que les tailles).
//!
//! Règle de cargo-checkct : ce qui sort de `PrivateRng` est SECRET ; ce qui sort de `PublicRng` (ou
//! une constante) est PUBLIC.
//!
//! HQC (pke.rs, kem.rs de hqc-kem) :
//!   KeyGen : (seed_dk, seed_ek) = I(seed_pke) ; y, x = tirage à poids fixe PAR REJET (seed_dk, SECRET) ;
//!            h = vecteur uniforme (seed_ek, PUBLIC) ; s = x + h·y
//!   Encaps : r2, e, r1 = tirage à poids fixe par RÉDUCTION MODULAIRE (theta, secret) ; u = r1 + h·r2 ;
//!            v = encode(m) + s·r2 + e
//!   Decaps : y RÉGÉNÉRÉ depuis seed_dk (même tirage par rejet qu'en KeyGen, à CHAQUE décapsulation) ;
//!            m' = decode(v − u·y) ; ré-chiffrement ; comparaison en temps constant
//!
//! On vérifie les briques séparément (un secret à la fois, le reste public), puis la décapsulation
//! entière. Chaque point d'entrée lit d'abord une valeur publique (convention de cargo-checkct).

use crate::params::{Buffer, Hqc128Params, HqcParams, SEED_BYTES};
use crate::rng::{PrivateRng, PublicRng};
use crate::shake::SeedExpander;
use crate::{code, kem, pke, poly, sampling};
use checkct_macros::checkct;
use core::hint::black_box;

type P = Hqc128Params;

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

/// TÉMOIN (doit être `insecure`) : lecture d'une table à un indice secret.
#[checkct]
pub fn temoin_fuite() {
    black_box(PublicRng.next_u32());
    let secret = PrivateRng.next_u32() as u8;
    black_box(TABLE[black_box(secret) as usize]);
}

fn graine_secrete() -> [u8; SEED_BYTES] {
    let mut g = [0u8; SEED_BYTES];
    PrivateRng.fill_bytes(&mut g);
    g
}

/// Tirage à poids fixe PAR REJET depuis une graine secrète : y (et x) dans KeyGen, et y à nouveau
/// dans CHAQUE décapsulation (pke_decrypt).
#[checkct]
pub fn tirage_rejet_y() {
    black_box(PublicRng.next_u32());
    let p = P::params();
    let mut xof = SeedExpander::new(&graine_secrete());
    let mut y = <P as HqcParams>::VecN::zeroed();
    sampling::sample_fixed_wt_rej(&mut xof, y.as_mut(), p.w, p);
    black_box(y);
}

/// Tirage à poids fixe par RÉDUCTION MODULAIRE depuis theta secret : r2, e, r1 dans le chiffrement
/// (donc aussi dans le RÉ-chiffrement de la décapsulation, où theta dérive du secret m').
#[checkct]
pub fn tirage_modulaire_r() {
    black_box(PublicRng.next_u32());
    let p = P::params();
    let mut xof = SeedExpander::new(&graine_secrete());
    let mut r = <P as HqcParams>::VecN::zeroed();
    sampling::sample_fixed_wt_mod(&mut xof, r.as_mut(), p.w_r, p);
    black_box(r);
}

/// Produit h·y dans GF(2)[X]/(X^n − 1) : y secret (vecteur quelconque), h public.
#[checkct]
pub fn produit_secret() {
    black_box(PublicRng.next_u32());
    let p = P::params();
    let mut h = <P as HqcParams>::VecN::zeroed();
    let mut octets = <P as HqcParams>::NBytesBuf::zeroed();
    sampling::sample_vect(&mut SeedExpander::new(&[0u8; SEED_BYTES]), h.as_mut(), octets.as_mut(), p);
    let mut y = <P as HqcParams>::VecN::zeroed();
    for mot in y.as_mut().iter_mut() {
        *mot = PrivateRng.next_u64();
    }
    y.as_mut()[p.vec_n_size_64 - 1] &= p.red_mask;
    let mut sortie = <P as HqcParams>::VecN::zeroed();
    let mut prod = <P as HqcParams>::ProdBuf::zeroed();
    poly::vect_mul::<P>(sortie.as_mut(), y.as_ref(), h.as_ref(), prod.as_mut(), p);
    black_box(sortie);
}

/// Décodage (Reed-Muller puis Reed-Solomon) d'un mot SECRET : dans la décapsulation, le mot à
/// décoder est v − u·y, qui dépend de y.
#[checkct]
pub fn decodage_secret() {
    black_box(PublicRng.next_u32());
    let p = P::params();
    let mut cm = <P as HqcParams>::VecN1N2::zeroed();
    for mot in cm.as_mut().iter_mut() {
        *mot = PrivateRng.next_u64();
    }
    let mut m = <P as HqcParams>::KBuf::zeroed();
    code::code_decode(m.as_mut(), cm.as_ref(), p);
    black_box(m);
}

/// KeyGen déterministe entière, graine secrète. Ici h (public) dérive aussi de la graine, donc binsec
/// le voit secret ; mais h est tiré sans rejet (sample_vect), ça ne crée pas de faux positif.
#[checkct]
pub fn keygen_complet() {
    black_box(PublicRng.next_u32());
    black_box(kem::keygen_deterministic::<P>(&graine_secrete()));
}

/// Décapsulation entière : dk = ek (public) ‖ seed_dk ‖ sigma ‖ seed_kem (secrets) ; chiffré public.
#[checkct]
pub fn decapsulation() {
    black_box(PublicRng.next_u32());
    let p = P::params();
    let mut dk = <P as HqcParams>::SkBuf::zeroed();
    let (publique, secrete) = dk.as_mut().split_at_mut(p.pk_bytes);
    PublicRng.fill_bytes(publique);
    PrivateRng.fill_bytes(secrete);
    let mut ct = <P as HqcParams>::CtBuf::zeroed();
    PublicRng.fill_bytes(ct.as_mut());
    black_box(kem::decaps::<P>(dk.as_ref(), ct.as_ref()));
}

/// Déchiffrement PKE seul (sans le ré-chiffrement) : seed_dk secret, chiffré public.
#[checkct]
pub fn dechiffrement_pke() {
    black_box(PublicRng.next_u32());
    let mut c = <P as HqcParams>::CPkeBuf::zeroed();
    PublicRng.fill_bytes(c.as_mut());
    black_box(pke::pke_decrypt::<P>(&graine_secrete(), c.as_ref()));
}
