//! Harness sntrup-kem : expose les trois opérations de Streamlined NTRU Prime pour les 6 jeux.
//!
//! Rappel du fonctionnement (KEM, comme ML-KEM, mais sur un autre anneau) :
//!
//!   keygen  : graine secrète (32 octets) -> clé privée (f, 1/g, rho…) + clé publique h = g/(3f)
//!   encaps  : clé publique + aléa secret r  -> chiffré (public) + secret partagé (32 octets)
//!   decaps  : clé privée + chiffré          -> le même secret partagé
//!
//! Ce qui est SECRET : la graine, f, g, 1/g, rho (rejet implicite), l'aléa r de encaps, le secret
//! partagé. Ce qui est PUBLIC : la clé publique h, le chiffré, les paramètres (p, q, w).
//!
//! Même piège qu'en ML-KEM : decaps RE-CHIFFRE le r' déchiffré (secret) pour vérifier le chiffré
//! reçu. Le code de chiffrement (multiplication par h, arrondi, encodage) manipule donc un secret.
//! En revanche, le DÉCODAGE (rq_decode, rounded_decode) ne lit que la clé publique ou le chiffré.
//!
//! Les fonctions portent `#[unsafe(no_mangle)]` pour avoir un nom lisible dans le binaire, et ne
//! sont pas génériques : le compilateur est donc obligé de les générer.

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

/// Génère les trois fonctions (keygen, encaps, decaps) pour un jeu de paramètres (module `$m`).
///
/// Les tampons sont des tranches (`&[u8]`) pour fonctionner avec les six tailles.
/// Valeur de retour : nombre d'octets écrits, ou 0 si l'entrée est invalide.
macro_rules! harness_sntrup {
    ($keygen:ident, $encaps:ident, $decaps:ident, $m:ident) => {
        /// Graine (32 octets) -> clé publique dans `ek_out`, clé privée dans `dk_out`.
        /// Renvoie la taille de la clé publique (0 si un tampon est trop petit).
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 32], ek_out: &mut [u8], dk_out: &mut [u8]) -> usize {
            let (ek, dk) = sntrup_kem::$m::generate_key_deterministic(graine);
            let (ek, dk): (&[u8], &[u8]) = (ek.as_ref(), dk.as_ref());
            if ek_out.len() < ek.len() || dk_out.len() < dk.len() {
                return 0;
            }
            ek_out[..ek.len()].copy_from_slice(ek);
            dk_out[..dk.len()].copy_from_slice(dk);
            ek.len()
        }

        /// Clé publique + aléa (graine du générateur) -> chiffré dans `ct_out`, secret dans `ss_out`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], alea: &[u8; 32], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            // Décodage de la clé publique : la taille doit être exacte.
            let Ok(ek) = sntrup_kem::$m::EncapsulationKey::try_from(ek) else { return 0 };
            let mut generateur = ChaCha20Rng::from_seed(*alea);
            let (ct, ss) = ek.encapsulate(&mut generateur);
            let ct: &[u8] = ct.as_ref();
            if ct_out.len() < ct.len() {
                return 0;
            }
            ct_out[..ct.len()].copy_from_slice(ct);
            ss_out.copy_from_slice(ss.as_ref());
            ct.len()
        }

        /// Clé privée + chiffré -> secret partagé dans `ss_out`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(dk: &[u8], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            let Ok(dk) = sntrup_kem::$m::DecapsulationKey::try_from(dk) else { return 0 };
            let Ok(ct) = sntrup_kem::$m::Ciphertext::try_from(ct) else { return 0 };
            let ss = dk.decapsulate(&ct);
            ss_out.copy_from_slice(ss.as_ref());
            32
        }
    };
}

harness_sntrup!(harness_sntrup653_keygen, harness_sntrup653_encaps, harness_sntrup653_decaps, sntrup653);
harness_sntrup!(harness_sntrup761_keygen, harness_sntrup761_encaps, harness_sntrup761_decaps, sntrup761);
harness_sntrup!(harness_sntrup857_keygen, harness_sntrup857_encaps, harness_sntrup857_decaps, sntrup857);
harness_sntrup!(harness_sntrup953_keygen, harness_sntrup953_encaps, harness_sntrup953_decaps, sntrup953);
harness_sntrup!(harness_sntrup1013_keygen, harness_sntrup1013_encaps, harness_sntrup1013_decaps, sntrup1013);
harness_sntrup!(harness_sntrup1277_keygen, harness_sntrup1277_encaps, harness_sntrup1277_decaps, sntrup1277);

/// Tailles maximales (sntrup1277), pour dimensionner les tampons des appelants.
pub const EK_MAX: usize = 2067;
pub const DK_MAX: usize = 3059;
pub const CT_MAX: usize = 1847;
