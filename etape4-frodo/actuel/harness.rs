//! Harness frodo-kem : expose les trois opérations de FrodoKEM pour les 12 variantes.
//!
//! Rappel du fonctionnement (KEM à base de LWE « sans structure ») :
//!
//!   keygen  : aléa secret -> S, E (petites matrices secrètes, bruit gaussien discret), graine de A ;
//!             clé publique B = A·S + E ; la clé privée contient S (et s, pour le rejet implicite)
//!   encaps  : clé publique + message µ (+ sel) -> S', E', E'' (bruit) ; C1 = S'·A + E',
//!             C2 = S'·B + E'' + Encode(µ) ; secret partagé dérivé de µ
//!   decaps  : clé privée + chiffré -> M = C2 − C1·S, µ' = Decode(M) -> re-chiffre µ' et compare
//!             (transformation de Fujisaki-Okamoto, rejet implicite)
//!
//! Ce qui est SECRET : l'aléa, S, E, s, le message µ, le bruit S', E', E'' (dérivé de µ), le secret
//! partagé, et pendant decaps : M et µ' (le décodage arrondit des coefficients secrets).
//! Ce qui est PUBLIC : la graine de A, la matrice A, B, le chiffré, le sel, les paramètres.
//!
//! eFrodoKEM (« Ephemeral ») : même chose sans sel, pour des clés à usage unique.
//!
//! Les fonctions portent `#[unsafe(no_mangle)]` pour avoir un nom lisible dans le binaire, et ne
//! sont pas génériques : le compilateur est donc obligé de les générer.

use chacha20::ChaCha20Rng;
use chacha20::rand_core::SeedableRng;
use frodo_kem::Algorithm;

/// Génère les trois fonctions (keygen, encaps, decaps) pour une variante `$alg` de [`Algorithm`].
///
/// Valeur de retour : nombre d'octets écrits, ou 0 si l'entrée est invalide.
macro_rules! harness_frodo {
    ($keygen:ident, $encaps:ident, $decaps:ident, $alg:ident) => {
        /// Graine du générateur (32 octets) -> clé publique dans `ek_out`, clé privée dans `dk_out`.
        /// Renvoie la taille de la clé publique (0 si un tampon est trop petit).
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 32], ek_out: &mut [u8], dk_out: &mut [u8]) -> usize {
            let mut generateur = ChaCha20Rng::from_seed(*graine);
            let (ek, dk) = Algorithm::$alg.generate_keypair(&mut generateur);
            let (ek, dk) = (ek.value(), dk.value());
            if ek_out.len() < ek.len() || dk_out.len() < dk.len() {
                return 0;
            }
            ek_out[..ek.len()].copy_from_slice(ek);
            dk_out[..dk.len()].copy_from_slice(dk);
            ek.len()
        }

        /// Clé publique + message µ + sel (vide pour eFrodoKEM) -> chiffré dans `ct_out`, secret
        /// partagé dans `ss_out` (16, 24 ou 32 premiers octets). Renvoie la taille du chiffré.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], mu: &[u8], sel: &[u8], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            let alg = Algorithm::$alg;
            // Décodage de la clé publique : la taille doit être exacte.
            let Ok(ek) = alg.encryption_key_from_bytes(ek) else { return 0 };
            // La bibliothèque refuse un message ou un sel de mauvaise taille.
            let Ok((ct, ss)) = alg.encapsulate(&ek, mu, sel) else { return 0 };
            let (ct, ss) = (ct.value(), ss.value());
            if ct_out.len() < ct.len() || ss.len() > 32 {
                return 0;
            }
            ct_out[..ct.len()].copy_from_slice(ct);
            ss_out[..ss.len()].copy_from_slice(ss);
            ct.len()
        }

        /// Clé privée + chiffré -> secret partagé dans `ss_out`. Renvoie la taille du secret.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(dk: &[u8], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            let alg = Algorithm::$alg;
            let Ok(dk) = alg.decryption_key_from_bytes(dk) else { return 0 };
            let Ok(ct) = alg.ciphertext_from_bytes(ct) else { return 0 };
            // decapsulate renvoie aussi le message µ' retrouvé : on ne garde que le secret.
            let Ok((ss, _mu)) = alg.decapsulate(&dk, &ct) else { return 0 };
            let ss = ss.value();
            if ss.len() > 32 {
                return 0;
            }
            ss_out[..ss.len()].copy_from_slice(ss);
            ss.len()
        }
    };
}

harness_frodo!(harness_frodo640aes_keygen, harness_frodo640aes_encaps, harness_frodo640aes_decaps, FrodoKem640Aes);
harness_frodo!(harness_frodo976aes_keygen, harness_frodo976aes_encaps, harness_frodo976aes_decaps, FrodoKem976Aes);
harness_frodo!(harness_frodo1344aes_keygen, harness_frodo1344aes_encaps, harness_frodo1344aes_decaps, FrodoKem1344Aes);
harness_frodo!(harness_frodo640shake_keygen, harness_frodo640shake_encaps, harness_frodo640shake_decaps, FrodoKem640Shake);
harness_frodo!(harness_frodo976shake_keygen, harness_frodo976shake_encaps, harness_frodo976shake_decaps, FrodoKem976Shake);
harness_frodo!(harness_frodo1344shake_keygen, harness_frodo1344shake_encaps, harness_frodo1344shake_decaps, FrodoKem1344Shake);
harness_frodo!(harness_efrodo640aes_keygen, harness_efrodo640aes_encaps, harness_efrodo640aes_decaps, EphemeralFrodoKem640Aes);
harness_frodo!(harness_efrodo976aes_keygen, harness_efrodo976aes_encaps, harness_efrodo976aes_decaps, EphemeralFrodoKem976Aes);
harness_frodo!(harness_efrodo1344aes_keygen, harness_efrodo1344aes_encaps, harness_efrodo1344aes_decaps, EphemeralFrodoKem1344Aes);
harness_frodo!(harness_efrodo640shake_keygen, harness_efrodo640shake_encaps, harness_efrodo640shake_decaps, EphemeralFrodoKem640Shake);
harness_frodo!(harness_efrodo976shake_keygen, harness_efrodo976shake_encaps, harness_efrodo976shake_decaps, EphemeralFrodoKem976Shake);
harness_frodo!(harness_efrodo1344shake_keygen, harness_efrodo1344shake_encaps, harness_efrodo1344shake_decaps, EphemeralFrodoKem1344Shake);

/// Tailles maximales (FrodoKEM-1344), pour dimensionner les tampons des appelants.
pub const EK_MAX: usize = 21520;
pub const DK_MAX: usize = 43088;
pub const CT_MAX: usize = 21696;
