//! Harness fips204 0.5.0 (implémentation de ML-DSA par IntegrityChain).
//!
//! Mêmes fonctions exportées, mêmes signatures que le harness ml-dsa (../../etape2-mldsa),
//! pour comparer directement les deux implémentations du même standard.
//!
//! Ce qui est secret : la graine ξ, et tout ce qui en dérive (s1, s2, t0, K, y, et les
//! « candidats » de signature rejetés pendant la boucle de rejet de Sign_internal).
//!
//! Les tests (en bas du fichier) ont été écrits AVANT ce code : ils ont d'abord échoué
//! (fonctions introuvables), puis ce code a été écrit pour les faire passer.

use fips204::traits::{KeyGen, Signer};

/// Aléa de signature : 32 zéros = mode « déterministe » de FIPS 204 (Algorithme 2, rnd ← {0}^32).
/// C'est ce que fait `sign_deterministic` de ml-dsa : on obtient donc des signatures comparables.
const RND_DETERMINISTE: [u8; 32] = [0; 32];

/// Génère une fonction de signature pour un module de fips204 (`ml_dsa_44`, `ml_dsa_65`…).
/// Valeur de retour : longueur de la signature écrite dans `out`, ou 0 en cas d'erreur.
macro_rules! harness_sign {
    ($nom:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub extern "C" fn $nom(seed: &[u8; 32], msg: &[u8; 64], out: &mut [u8; 8192]) -> usize {
            use fips204::$module::KG;
            // La clé secrète : TOUT ce qui en dérive est une donnée SECRÈTE.
            let (_pk, sk) = KG::keygen_from_seed(seed);
            // Contexte vide, comme à l'étape 2.
            match sk.try_sign_with_seed(&RND_DETERMINISTE, msg, &[]) {
                Ok(sig) => {
                    let octets = sig; // la signature est déjà un tableau d'octets [u8; SIG_LEN]
                    out[..octets.len()].copy_from_slice(&octets);
                    octets.len()
                }
                Err(_) => 0,
            }
        }
    };
}

harness_sign!(harness_mldsa44_sign, ml_dsa_44);
harness_sign!(harness_mldsa65_sign, ml_dsa_65);
harness_sign!(harness_mldsa87_sign, ml_dsa_87);

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, Verifier};

    /// Mêmes entrées que le harness ml-dsa de l'étape 2 (../../etape2-mldsa/harness.rs).
    const GRAINE: [u8; 32] = [42; 32];
    const MSG: [u8; 64] = [7; 64];

    /// Empreinte de la signature ML-DSA-65 produite par ml-dsa 0.1.0-rc.3 (RustCrypto)
    /// avec GRAINE et MSG, contexte vide, mode déterministe (aléa = 32 zéros).
    /// Référence INDÉPENDANTE (autre équipe), mesurée avec `cargo test -- --nocapture`
    /// dans ../../etape2-mldsa/fixed. fips204 implémente le même standard : même signature.
    const EMPREINTE_ML_DSA_RC3: u64 = 0x15b6_c9be_1987_9503;

    /// Même calcul d'empreinte qu'à l'étape 2 (h = h*31 + octet).
    fn empreinte(octets: &[u8]) -> u64 {
        octets.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b as u64))
    }

    /// Vérifie une signature ML-DSA-65 avec la clé publique dérivée de `graine`.
    fn verifie_65(graine: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
        let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(graine);
        let Ok(sig) = <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig) else { return false };
        pk.verify(msg, &sig, &[])
    }

    #[test]
    fn signe_puis_verifie() {
        let mut out = [0u8; 8192];
        let n = harness_mldsa65_sign(&GRAINE, &MSG, &mut out);
        assert_eq!(n, 3309, "taille d'une signature ML-DSA-65 (FIPS 204, tableau 2)");
        assert!(verifie_65(&GRAINE, &MSG, &out[..n]));
    }

    #[test]
    fn meme_signature_que_ml_dsa() {
        let mut out = [0u8; 8192];
        let n = harness_mldsa65_sign(&GRAINE, &MSG, &mut out);
        assert_eq!(empreinte(&out[..n]), EMPREINTE_ML_DSA_RC3, "fips204 et ml-dsa rc.3 doivent être d'accord");
    }

    /// Mode déterministe : deux signatures du même message sont identiques, octet pour octet.
    #[test]
    fn deterministe() {
        let mut a = [0u8; 8192];
        let mut b = [0u8; 8192];
        let n = harness_mldsa44_sign(&GRAINE, &MSG, &mut a);
        harness_mldsa44_sign(&GRAINE, &MSG, &mut b);
        assert_eq!(a[..n], b[..n]);
    }

    /// Les trois jeux de paramètres, avec les tailles de signature de FIPS 204 (tableau 2).
    #[test]
    fn tailles_des_trois_niveaux() {
        let mut out = [0u8; 8192];
        assert_eq!(harness_mldsa44_sign(&GRAINE, &MSG, &mut out), 2420);
        assert_eq!(harness_mldsa65_sign(&GRAINE, &MSG, &mut out), 3309);
        assert_eq!(harness_mldsa87_sign(&GRAINE, &MSG, &mut out), 4627);
    }

    /// Une signature abîmée (un seul bit) doit être refusée.
    #[test]
    fn signature_alteree_refusee() {
        let mut out = [0u8; 8192];
        let n = harness_mldsa65_sign(&GRAINE, &MSG, &mut out);
        out[100] ^= 1;
        assert!(!verifie_65(&GRAINE, &MSG, &out[..n]));
    }

    /// La signature d'un message ne vaut pas pour un autre message.
    #[test]
    fn autre_message_refuse() {
        let mut out = [0u8; 8192];
        let n = harness_mldsa65_sign(&GRAINE, &MSG, &mut out);
        assert!(!verifie_65(&GRAINE, &[8u8; 64], &out[..n]));
    }
}
