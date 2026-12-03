//! Harness ml-kem : expose les trois opérations de ML-KEM pour les trois jeux de paramètres.
//!
//! Rappel du fonctionnement d'un KEM (Key Encapsulation Mechanism) :
//!
//!   keygen  : graine secrète (64 octets)  -> clé de décapsulation (privée) + clé d'encapsulation (publique)
//!   encaps  : clé publique + aléa secret m -> chiffré (public) + secret partagé (32 octets)
//!   decaps  : clé privée + chiffré         -> le même secret partagé
//!
//! Ce qui est SECRET (et ne doit influencer ni le temps ni les accès mémoire) :
//!   - la graine et tout ce qui en dérive (clé privée s, z) ;
//!   - l'aléa m d'encapsulation et le secret partagé.
//! Ce qui est PUBLIC : la clé publique, le chiffré, les tailles.
//!
//! Attention, piège classique : pendant `decaps`, le message déchiffré m' est secret. Or ML-KEM
//! re-chiffre m' pour vérifier le chiffré reçu (rejet implicite). Donc le code de CHIFFREMENT
//! manipule lui aussi des secrets, même s'il ressemble à une opération « publique ».
//! C'est exactement là que se trouvait KyberSlash 1 (une division dans la compression).
//!
//! Les fonctions portent `#[unsafe(no_mangle)]` pour avoir un nom lisible dans le binaire,
//! et ne sont pas génériques : le compilateur est donc obligé de les générer.

use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem512,
    MlKem768, MlKem1024, Seed,
};

/// Génère les trois fonctions (keygen, encaps, decaps) pour un jeu de paramètres `$p`.
///
/// Les tampons sont des tranches (`&[u8]`) pour fonctionner avec les trois tailles.
/// Valeur de retour : nombre d'octets écrits, ou 0 si l'entrée est invalide.
macro_rules! harness_kem {
    ($keygen:ident, $encaps:ident, $decaps:ident, $p:ty) => {
        /// Graine (64 octets) -> clé publique écrite dans `ek_out`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 64], ek_out: &mut [u8]) -> usize {
            let dk = DecapsulationKey::<$p>::from_seed(Seed::from(*graine));
            let ek = dk.encapsulation_key().to_bytes();
            ek_out[..ek.len()].copy_from_slice(&ek);
            ek.len()
        }

        /// Clé publique + aléa m -> chiffré dans `ct_out`, secret partagé dans `ss_out`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], m: &[u8; 32], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            // Décodage de la clé publique : la taille doit être exacte, et les coefficients < q.
            let Ok(octets) = ek.try_into() else { return 0 };
            let Ok(ek) = EncapsulationKey::<$p>::new(octets) else { return 0 };
            let (ct, ss) = ek.encapsulate_deterministic(&B32::from(*m));
            ct_out[..ct.len()].copy_from_slice(&ct);
            ss_out.copy_from_slice(&ss);
            ct.len()
        }

        /// Graine (clé privée) + chiffré -> secret partagé dans `ss_out`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(graine: &[u8; 64], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            let dk = DecapsulationKey::<$p>::from_seed(Seed::from(*graine));
            let Ok(ct) = Ciphertext::<$p>::try_from(ct) else { return 0 };
            let ss = dk.decapsulate(&ct);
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

    /// Vérifie que le harness appelle correctement la bibliothèque :
    /// le secret obtenu par decaps doit être celui produit par encaps.
    #[test]
    fn aller_retour_768() {
        let graine = [7u8; 64];
        let m = [42u8; 32];

        let mut ek = [0u8; 1568];
        let n_ek = harness_mlkem768_keygen(&graine, &mut ek);
        assert_eq!(n_ek, 1184, "taille de clé publique ML-KEM-768 (FIPS 203)");

        let mut ct = [0u8; 1568];
        let mut ss_envoye = [0u8; 32];
        let n_ct = harness_mlkem768_encaps(&ek[..n_ek], &m, &mut ct, &mut ss_envoye);
        assert_eq!(n_ct, 1088, "taille de chiffré ML-KEM-768 (FIPS 203)");

        let mut ss_recu = [0u8; 32];
        assert_eq!(harness_mlkem768_decaps(&graine, &ct[..n_ct], &mut ss_recu), 32);
        assert_eq!(ss_envoye, ss_recu, "decaps doit retrouver le secret partagé");

        // Empreinte affichée avec `cargo test -- --nocapture`, utile pour comparer deux versions.
        println!("empreinte ss = {:02x?}", &ss_recu[..8]);
    }

    /// Rejet implicite : un chiffré modifié ne provoque pas d'erreur, mais donne un AUTRE
    /// secret (pseudo-aléatoire, dérivé de z). Ce chemin doit lui aussi être en temps constant.
    #[test]
    fn rejet_implicite() {
        let graine = [1u8; 64];
        let mut ek = [0u8; 1568];
        let n_ek = harness_mlkem512_keygen(&graine, &mut ek);
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        let n_ct = harness_mlkem512_encaps(&ek[..n_ek], &[9u8; 32], &mut ct, &mut ss);

        ct[0] ^= 1; // on abîme un bit du chiffré
        let mut ss_faux = [0u8; 32];
        harness_mlkem512_decaps(&graine, &ct[..n_ct], &mut ss_faux);
        assert_ne!(ss, ss_faux);
    }

    /// Une clé publique de mauvaise taille est refusée proprement.
    #[test]
    fn cle_invalide() {
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_mlkem1024_encaps(&[0u8; 10], &[0u8; 32], &mut ct, &mut ss), 0);
    }
}
