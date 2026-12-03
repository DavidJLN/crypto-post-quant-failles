//! Harness fips203 0.5.0 (implémentation de ML-KEM par IntegrityChain).
//!
//! Mêmes fonctions exportées, mêmes signatures que le harness ml-kem (../../etape4-mlkem/actuel),
//! pour comparer directement les deux implémentations du même standard.
//!
//! Ce qui est secret : la graine (d || z), l'aléa m, le secret partagé, et — pendant decaps —
//! le message déchiffré qui est re-chiffré (rejet implicite).
//!
//! Les tests (en bas du fichier) ont été écrits AVANT ce code : ils ont d'abord échoué
//! (fonctions introuvables), puis ce code a été écrit pour les faire passer.

use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};

/// Découpe la graine de 64 octets en (d, z), dans le même ordre que ml-kem `from_seed`.
fn graine_vers_dz(graine: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    d.copy_from_slice(&graine[..32]);
    z.copy_from_slice(&graine[32..]);
    (d, z)
}

/// Génère keygen / encaps / decaps pour un module de fips203 (`ml_kem_512`, `ml_kem_768`…).
/// Valeur de retour : nombre d'octets écrits, ou 0 si l'entrée est invalide.
macro_rules! harness_kem {
    ($keygen:ident, $encaps:ident, $decaps:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 64], ek_out: &mut [u8]) -> usize {
            use fips203::$module::KG;
            let (d, z) = graine_vers_dz(graine);
            let (ek, _dk) = KG::keygen_from_seed(d, z);
            let octets = ek.into_bytes();
            ek_out[..octets.len()].copy_from_slice(&octets);
            octets.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], m: &[u8; 32], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            use fips203::$module::EncapsKey;
            // Taille exacte exigée (tableau de EK_LEN octets), puis contrôle des coefficients < q.
            let Ok(octets) = ek.try_into() else { return 0 };
            let Ok(ek) = EncapsKey::try_from_bytes(octets) else { return 0 };
            let (ss, ct) = ek.encaps_from_seed(m);
            let ct = ct.into_bytes();
            ct_out[..ct.len()].copy_from_slice(&ct);
            ss_out.copy_from_slice(&ss.into_bytes());
            ct.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(graine: &[u8; 64], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            use fips203::$module::{CipherText, KG};
            let (d, z) = graine_vers_dz(graine);
            let (_ek, dk) = KG::keygen_from_seed(d, z);
            let Ok(octets) = ct.try_into() else { return 0 };
            let Ok(ct) = CipherText::try_from_bytes(octets) else { return 0 };
            let Ok(ss) = dk.try_decaps(&ct) else { return 0 };
            ss_out.copy_from_slice(&ss.into_bytes());
            32
        }
    };
}

harness_kem!(harness_mlkem512_keygen, harness_mlkem512_encaps, harness_mlkem512_decaps, ml_kem_512);
harness_kem!(harness_mlkem768_keygen, harness_mlkem768_encaps, harness_mlkem768_decaps, ml_kem_768);
harness_kem!(harness_mlkem1024_keygen, harness_mlkem1024_encaps, harness_mlkem1024_decaps, ml_kem_1024);

#[cfg(test)]
mod tests {
    use super::*;

    /// Graine et aléa utilisés aussi dans ../../etape4-mlkem/actuel (ml-kem 0.3.4).
    const GRAINE: [u8; 64] = [7; 64];
    const M: [u8; 32] = [42; 32];

    /// Secret partagé obtenu par ml-kem 0.3.4 (RustCrypto) avec GRAINE et M (8 premiers octets).
    /// fips203 et ml-kem implémentent le MÊME standard final : on doit retrouver la même valeur.
    /// C'est une référence indépendante : écrite par une autre équipe, mesurée à l'étape précédente.
    const SS_ML_KEM_0_3_4: [u8; 8] = [0x4a, 0xd5, 0x26, 0x78, 0x16, 0x7a, 0x60, 0x26];

    /// keygen -> encaps -> decaps sur ML-KEM-768, et renvoie (ss envoyé, ss reçu).
    fn aller_retour_768(graine: &[u8; 64], m: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut ek = [0u8; 1568];
        let n_ek = harness_mlkem768_keygen(graine, &mut ek);
        assert_eq!(n_ek, 1184, "taille de clé publique ML-KEM-768 (FIPS 203)");

        let mut ct = [0u8; 1568];
        let mut ss_envoye = [0u8; 32];
        let n_ct = harness_mlkem768_encaps(&ek[..n_ek], m, &mut ct, &mut ss_envoye);
        assert_eq!(n_ct, 1088, "taille de chiffré ML-KEM-768 (FIPS 203)");

        let mut ss_recu = [0u8; 32];
        assert_eq!(harness_mlkem768_decaps(graine, &ct[..n_ct], &mut ss_recu), 32);
        (ss_envoye, ss_recu)
    }

    #[test]
    fn decaps_retrouve_le_secret() {
        let (envoye, recu) = aller_retour_768(&GRAINE, &M);
        assert_eq!(envoye, recu);
    }

    #[test]
    fn meme_resultat_que_ml_kem() {
        let (_, recu) = aller_retour_768(&GRAINE, &M);
        assert_eq!(recu[..8], SS_ML_KEM_0_3_4, "fips203 et ml-kem 0.3.4 doivent être d'accord");
    }

    /// Les trois jeux de paramètres fonctionnent, avec les tailles de FIPS 203 (tableau 3).
    #[test]
    fn tailles_des_trois_niveaux() {
        let mut ek = [0u8; 1568];
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_mlkem512_keygen(&GRAINE, &mut ek), 800);
        assert_eq!(harness_mlkem512_encaps(&ek[..800], &M, &mut ct, &mut ss), 768);
        assert_eq!(harness_mlkem1024_keygen(&GRAINE, &mut ek), 1568);
        assert_eq!(harness_mlkem1024_encaps(&ek[..1568], &M, &mut ct, &mut ss), 1568);
    }

    /// Rejet implicite : un chiffré abîmé donne un AUTRE secret, sans erreur.
    #[test]
    fn rejet_implicite() {
        let mut ek = [0u8; 1568];
        let n_ek = harness_mlkem512_keygen(&GRAINE, &mut ek);
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        let n_ct = harness_mlkem512_encaps(&ek[..n_ek], &M, &mut ct, &mut ss);

        ct[0] ^= 1;
        let mut ss_faux = [0u8; 32];
        assert_eq!(harness_mlkem512_decaps(&GRAINE, &ct[..n_ct], &mut ss_faux), 32);
        assert_ne!(ss, ss_faux);
    }

    /// Clé publique de mauvaise taille : refusée (0).
    #[test]
    fn cle_mauvaise_taille() {
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_mlkem1024_encaps(&[0u8; 10], &M, &mut ct, &mut ss), 0);
    }

    /// Clé publique de bonne taille mais dont les coefficients valent 4095 (≥ q = 3329) :
    /// FIPS 203 §7.2 impose de la refuser (« modulus check »).
    #[test]
    fn cle_coefficients_trop_grands() {
        let ek = [0xFFu8; 800];
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_mlkem512_encaps(&ek, &M, &mut ct, &mut ss), 0);
    }
}
