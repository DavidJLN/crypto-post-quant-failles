//! Étape 1 : voir de ses yeux ce que le compilateur fait d'une division.
//!
//! Chaque fonction est marquée :
//!   - `#[unsafe(no_mangle)]` : garde un nom lisible dans le binaire (pas de "mangling").
//!                           Le mot `unsafe` est exigé par l'édition Rust 2024, car deux
//!                           fonctions de même nom dans un programme entreraient en conflit.
//!   - `#[inline(never)]`  : interdit au compilateur de la fondre dans une autre
//!                           fonction, pour qu'on puisse la retrouver seule dans l'asm.
//!   - `pub extern "C"`    : la rend visible de l'extérieur, sinon le compilateur
//!                           pourrait la supprimer car personne ne l'appelle.
//!
//! On imagine que `x` est une donnée SECRÈTE (dérivée de la clé privée).

/// Module de ML-KEM (Kyber).
pub const Q_KEM: u32 = 3329;

/// Dans ML-DSA-65, Decompose divise par 2·γ₂ = 2 · (q−1)/32 = 523776.
pub const DEUX_GAMMA2: u32 = 523_776;

// ---------------------------------------------------------------------------
// Cas 1 : division par une valeur connue seulement à l'exécution.
// Le compilateur n'a AUCUN moyen d'éviter l'instruction `div` (x86) / `udiv` (ARM).
// => FUITE si x est secret.
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn div_variable(x: u32, d: u32) -> u32 {
    x / d
}

// ---------------------------------------------------------------------------
// Cas 2 : division par une CONSTANTE.
// En mode release normal, LLVM remplace la division par une multiplication
// par un "nombre magique" suivie d'un décalage : pas de `div`.
// MAIS selon le niveau d'optimisation, la cible ou la façon dont la constante
// arrive (paramètre générique, trait...), le `div` peut réapparaître.
// C'est exactement pour ça qu'on analyse le binaire et pas le code source.
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn decompose_naif(r: u32) -> u32 {
    // Version simplifiée de HighBits de ML-DSA : quotient de r par 2·γ₂.
    r / DEUX_GAMMA2
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn modulo_naif(x: u32) -> u32 {
    x % Q_KEM
}

// ---------------------------------------------------------------------------
// Cas 3 : réduction de Barrett, écrite à la main (le type de correctif de la PR #1144).
// On calcule x mod q SANS division, quel que soit le compilateur :
//   1. on estime le quotient avec une multiplication et un décalage ;
//   2. on soustrait ;
//   3. on corrige d'au plus un q, avec un masque (pas de `if`).
// ---------------------------------------------------------------------------

/// m = ⌊2^43 / q⌋, calculé à la compilation (tient dans 32 bits).
const BARRETT_M: u64 = (1u64 << 43) / Q_KEM as u64;

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn modulo_barrett(x: u32) -> u32 {
    // 1. Quotient estimé (égal au vrai quotient, ou trop petit de 1).
    let q_estime = ((x as u64 * BARRETT_M) >> 43) as u32;
    // 2. Reste provisoire, dans [0, 2q[.
    let r = x - q_estime * Q_KEM;
    // 3. Si r >= q, il faut retirer q. On fabrique un masque :
    //    tous les bits à 1 (0xFFFFFFFF) si r >= q, sinon 0.
    //    (r - q) "déborde" quand r < q : son bit de poids fort vaut alors 1.
    let r_moins_q = r.wrapping_sub(Q_KEM);
    let masque = (r_moins_q >> 31).wrapping_sub(1); // r<q : 1-1 = 0 ; r>=q : 0-1 = 0xFFFFFFFF
    // On ne retire q que si le masque est plein, sans jamais faire de saut.
    r.wrapping_sub(Q_KEM & masque)
}

// ---------------------------------------------------------------------------
// Cas 4 : branchement sur un secret, et sa version en temps constant.
// ---------------------------------------------------------------------------

/// Version naïve : un `if` sur un bit secret.
/// Le compilateur PEUT le transformer en `cmov` (sans saut)... ou pas.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn choix_naif(bit_secret: u32, a: u32, b: u32) -> u32 {
    if bit_secret & 1 == 1 {
        a
    } else {
        b
    }
}

/// Version en temps constant : sélection par masque.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn choix_masque(bit_secret: u32, a: u32, b: u32) -> u32 {
    let masque = (bit_secret & 1).wrapping_neg(); // 1 -> 0xFFFFFFFF, 0 -> 0
    (a & masque) | (b & !masque)
}

// ---------------------------------------------------------------------------
// Tests : on vérifie que Barrett donne bien le même résultat que `%`.
// Lancer avec : cargo test
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrett_egal_modulo() {
        // Quelques valeurs pièges, puis un balayage de tout l'intervalle u32.
        for x in [0, 1, Q_KEM - 1, Q_KEM, Q_KEM + 1, u32::MAX, u32::MAX - 1] {
            assert_eq!(modulo_barrett(x), x % Q_KEM, "x = {x}");
        }
        for x in (0..=u32::MAX).step_by(9973) {
            assert_eq!(modulo_barrett(x), x % Q_KEM, "x = {x}");
        }
    }

    #[test]
    fn choix_identiques() {
        for bit in 0..4 {
            assert_eq!(choix_naif(bit, 7, 9), choix_masque(bit, 7, 9));
        }
    }
}
