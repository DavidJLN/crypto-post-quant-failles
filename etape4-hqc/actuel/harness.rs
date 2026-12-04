//! Harness hqc-kem : expose les trois opérations de HQC pour les 3 niveaux.
//!
//! Rappel du fonctionnement (KEM à base de codes correcteurs) :
//!
//!   keygen  : graine secrète (32 octets) -> clé privée (x, y, sigma…) + clé publique (h, s = x + h·y)
//!   encaps  : clé publique + message m + sel -> chiffré (u, v) + secret partagé (32 octets)
//!   decaps  : clé privée + chiffré -> DÉCODE v − u·y (Reed-Muller puis Reed-Solomon) -> m' ->
//!             re-chiffre m' et compare (transformation de Fujisaki-Okamoto, rejet implicite)
//!
//! Ce qui est SECRET : la graine, x, y, sigma (rejet implicite), le message m, le secret partagé,
//! et tout ce que manipule le DÉCODEUR pendant decaps (le mot bruité dépend de y et de m).
//! Ce qui est PUBLIC : la clé publique, le chiffré, le sel, les paramètres (n, n1, n2, delta…).
//!
//! Même piège qu'en ML-KEM : decaps RE-CHIFFRE le m' décodé (secret) ; le tirage des vecteurs de
//! poids fixe (r1, r2, e) dépend alors d'un secret. C'est là qu'était l'attaque « Don't reject this »
//! (2022) contre les anciennes versions de HQC.
//!
//! Les fonctions portent `#[unsafe(no_mangle)]` pour avoir un nom lisible dans le binaire, et ne
//! sont pas génériques : le compilateur est donc obligé de les générer.

/// Génère les trois fonctions (keygen, encaps, decaps) pour un niveau (module `$m`).
///
/// Valeur de retour : nombre d'octets écrits, ou 0 si l'entrée est invalide.
macro_rules! harness_hqc {
    ($keygen:ident, $encaps:ident, $decaps:ident, $m:ident) => {
        /// Graine (32 octets) -> clé publique dans `ek_out`, clé privée dans `dk_out`.
        /// Renvoie la taille de la clé publique (0 si un tampon est trop petit).
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 32], ek_out: &mut [u8], dk_out: &mut [u8]) -> usize {
            let (ek, dk) = hqc_kem::$m::generate_key_deterministic(graine);
            let (ek, dk): (&[u8], &[u8]) = (ek.as_ref(), dk.as_ref());
            if ek_out.len() < ek.len() || dk_out.len() < dk.len() {
                return 0;
            }
            ek_out[..ek.len()].copy_from_slice(ek);
            dk_out[..dk.len()].copy_from_slice(dk);
            ek.len()
        }

        /// Clé publique + message (16, 24 ou 32 octets selon le niveau) + sel (16 octets)
        /// -> chiffré dans `ct_out`, secret partagé dans `ss_out`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], m: &[u8], sel: &[u8; 16], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            // Décodage de la clé publique : la taille doit être exacte.
            let Ok(ek) = hqc_kem::$m::EncapsulationKey::try_from(ek) else { return 0 };
            // La bibliothèque refuse un message qui n'a pas la taille k du niveau.
            let Ok((ct, ss)) = ek.encapsulate_deterministic(m, sel) else { return 0 };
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
            let Ok(dk) = hqc_kem::$m::DecapsulationKey::try_from(dk) else { return 0 };
            let Ok(ct) = hqc_kem::$m::Ciphertext::try_from(ct) else { return 0 };
            let ss = dk.decapsulate(&ct);
            ss_out.copy_from_slice(ss.as_ref());
            32
        }
    };
}

harness_hqc!(harness_hqc128_keygen, harness_hqc128_encaps, harness_hqc128_decaps, hqc128);
harness_hqc!(harness_hqc192_keygen, harness_hqc192_encaps, harness_hqc192_decaps, hqc192);
harness_hqc!(harness_hqc256_keygen, harness_hqc256_encaps, harness_hqc256_decaps, hqc256);

/// Tailles maximales (HQC-256), pour dimensionner les tampons des appelants.
pub const EK_MAX: usize = 7237;
pub const DK_MAX: usize = 7333;
pub const CT_MAX: usize = 14421;
