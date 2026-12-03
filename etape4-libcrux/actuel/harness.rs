//! Harness libcrux 0.0.12 (Cryspen) : ML-KEM (libcrux-ml-kem) et ML-DSA (libcrux-ml-dsa).
//!
//! Mêmes fonctions exportées, mêmes signatures que les harness fips203 / fips204
//! (../../etape4-fips203/actuel, ../../etape4-fips204/actuel), préfixées par `harness_libcrux_`.
//!
//! Les tests (en bas du fichier) ont été écrits AVANT ce code : ils ont d'abord échoué
//! (fonctions introuvables), puis ce code a été écrit pour les faire passer.
//!
//! Particularité de libcrux : chaque calcul existe en TROIS versions, `portable` (Rust pur),
//! `avx2` (x86_64) et `neon` (aarch64). Les fonctions de premier niveau (`mlkem768::encapsulate`,
//! `ml_dsa_65::sign`…) choisissent À L'EXÉCUTION selon le processeur. Le harness appelle ces
//! fonctions-là : le code machine contient alors les deux chemins (portable + vectoriel), et
//! ct-scan les analyse tous les deux. Le Cargo.toml active `simd256` / `simd128` selon la cible.
//!
//! Ce qui est secret : les graines (d || z pour ML-KEM, ξ pour ML-DSA), l'aléa m, le secret
//! partagé, et tout ce qui dérive de la clé secrète (s1, s2, t0, y… pour ML-DSA).

// ------------------------------------------------------------------ ML-KEM

/// Génère keygen / encaps / decaps pour un module de libcrux-ml-kem (`mlkem512`…).
/// Valeur de retour : nombre d'octets écrits, ou 0 si l'entrée est invalide.
macro_rules! harness_kem {
    ($keygen:ident, $encaps:ident, $decaps:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 64], ek_out: &mut [u8]) -> usize {
            // libcrux attend la graine (d || z) de 64 octets, dans l'ordre de FIPS 203.
            let paire = libcrux_ml_kem::$module::generate_key_pair(*graine);
            let octets = paire.public_key().as_slice();
            ek_out[..octets.len()].copy_from_slice(octets);
            octets.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], m: &[u8; 32], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            use libcrux_ml_kem::$module;
            // Taille exacte exigée (le type de la clé est déduit de l'appel à validate_public_key).
            let Ok(cle) = ek.try_into() else { return 0 };
            // Contrôle « coefficients < q » de FIPS 203 §7.2 : chez libcrux, c'est à l'appelant
            // de le faire (encapsulate ne le fait pas elle-même).
            if !$module::validate_public_key(&cle) {
                return 0;
            }
            let (ct, ss) = $module::encapsulate(&cle, *m);
            let ct = ct.as_slice();
            ct_out[..ct.len()].copy_from_slice(ct);
            ss_out.copy_from_slice(&ss);
            ct.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(graine: &[u8; 64], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            use libcrux_ml_kem::$module;
            let paire = $module::generate_key_pair(*graine);
            let Ok(ct) = ct.try_into() else { return 0 };
            // Rejet implicite : un chiffré invalide donne un secret pseudo-aléatoire, sans erreur.
            *ss_out = $module::decapsulate(paire.private_key(), &ct);
            32
        }
    };
}

harness_kem!(harness_libcrux_mlkem512_keygen, harness_libcrux_mlkem512_encaps, harness_libcrux_mlkem512_decaps, mlkem512);
harness_kem!(harness_libcrux_mlkem768_keygen, harness_libcrux_mlkem768_encaps, harness_libcrux_mlkem768_decaps, mlkem768);
harness_kem!(harness_libcrux_mlkem1024_keygen, harness_libcrux_mlkem1024_encaps, harness_libcrux_mlkem1024_decaps, mlkem1024);

// ------------------------------------------------------------------ ML-DSA

/// Aléa de signature : 32 zéros = mode « déterministe » de FIPS 204 (Algorithme 2).
const RND_DETERMINISTE: [u8; 32] = [0; 32];

/// Génère une fonction de signature pour un module de libcrux-ml-dsa (`ml_dsa_44`…).
/// Valeur de retour : longueur de la signature écrite dans `out`, ou 0 en cas d'erreur.
macro_rules! harness_sign {
    ($nom:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $nom(seed: &[u8; 32], msg: &[u8; 64], out: &mut [u8; 8192]) -> usize {
            use libcrux_ml_dsa::$module;
            let paire = $module::generate_key_pair(*seed);
            // Contexte vide, comme aux étapes précédentes.
            match $module::sign(&paire.signing_key, msg, &[], RND_DETERMINISTE) {
                Ok(sig) => {
                    let octets = sig.as_slice();
                    out[..octets.len()].copy_from_slice(octets);
                    octets.len()
                }
                Err(_) => 0,
            }
        }
    };
}

harness_sign!(harness_libcrux_mldsa44_sign, ml_dsa_44);
harness_sign!(harness_libcrux_mldsa65_sign, ml_dsa_65);
harness_sign!(harness_libcrux_mldsa87_sign, ml_dsa_87);

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------ ML-KEM

    /// Mêmes entrées qu'à l'étape fips203 (et ml-kem 0.3.4).
    const GRAINE_KEM: [u8; 64] = [7; 64];
    const M: [u8; 32] = [42; 32];

    /// Secret partagé de ml-kem 0.3.4 (RustCrypto) avec GRAINE_KEM et M (8 premiers octets),
    /// déjà retrouvé par fips203 0.5.0. libcrux doit donner le même : 3 équipes, 1 résultat.
    const SS_ML_KEM_0_3_4: [u8; 8] = [0x4a, 0xd5, 0x26, 0x78, 0x16, 0x7a, 0x60, 0x26];

    type Keygen = fn(&[u8; 64], &mut [u8]) -> usize;
    type Encaps = fn(&[u8], &[u8; 32], &mut [u8], &mut [u8; 32]) -> usize;

    /// keygen puis encaps avec le harness : renvoie (clé publique, chiffré, secret partagé).
    fn kem_harness(keygen: Keygen, encaps: Encaps, graine: &[u8; 64], m: &[u8; 32]) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
        let mut ek = [0u8; 1568];
        let n_ek = keygen(graine, &mut ek);
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        let n_ct = encaps(&ek[..n_ek], m, &mut ct, &mut ss);
        (ek[..n_ek].to_vec(), ct[..n_ct].to_vec(), ss)
    }

    /// Le même calcul fait par fips203 0.5.0 (référence indépendante).
    macro_rules! kem_fips203 {
        ($module:ident, $graine:expr, $m:expr) => {{
            use fips203::traits::{Encaps, KeyGen, SerDes};
            let mut d = [0u8; 32];
            let mut z = [0u8; 32];
            d.copy_from_slice(&$graine[..32]);
            z.copy_from_slice(&$graine[32..]);
            let (ek, _dk) = fips203::$module::KG::keygen_from_seed(d, z);
            let (ss, ct) = ek.encaps_from_seed($m);
            (ek.into_bytes().to_vec(), ct.into_bytes().to_vec(), ss.into_bytes())
        }};
    }

    #[test]
    fn decaps_retrouve_le_secret() {
        let (ek, ct, envoye) = kem_harness(harness_libcrux_mlkem768_keygen, harness_libcrux_mlkem768_encaps, &GRAINE_KEM, &M);
        assert_eq!((ek.len(), ct.len()), (1184, 1088), "tailles ML-KEM-768 (FIPS 203, tableau 3)");
        let mut recu = [0u8; 32];
        assert_eq!(harness_libcrux_mlkem768_decaps(&GRAINE_KEM, &ct, &mut recu), 32);
        assert_eq!(envoye, recu);
    }

    /// Clé publique, chiffré ET secret identiques à fips203, octet pour octet, aux trois niveaux.
    #[test]
    fn meme_resultat_que_fips203() {
        assert_eq!(
            kem_harness(harness_libcrux_mlkem512_keygen, harness_libcrux_mlkem512_encaps, &GRAINE_KEM, &M),
            kem_fips203!(ml_kem_512, GRAINE_KEM, &M)
        );
        assert_eq!(
            kem_harness(harness_libcrux_mlkem768_keygen, harness_libcrux_mlkem768_encaps, &GRAINE_KEM, &M),
            kem_fips203!(ml_kem_768, GRAINE_KEM, &M)
        );
        assert_eq!(
            kem_harness(harness_libcrux_mlkem1024_keygen, harness_libcrux_mlkem1024_encaps, &GRAINE_KEM, &M),
            kem_fips203!(ml_kem_1024, GRAINE_KEM, &M)
        );
    }

    #[test]
    fn meme_secret_que_ml_kem() {
        let (_, _, ss) = kem_harness(harness_libcrux_mlkem768_keygen, harness_libcrux_mlkem768_encaps, &GRAINE_KEM, &M);
        assert_eq!(ss[..8], SS_ML_KEM_0_3_4);
    }

    #[test]
    fn tailles_des_trois_niveaux_kem() {
        let (ek, ct, _) = kem_harness(harness_libcrux_mlkem512_keygen, harness_libcrux_mlkem512_encaps, &GRAINE_KEM, &M);
        assert_eq!((ek.len(), ct.len()), (800, 768));
        let (ek, ct, _) = kem_harness(harness_libcrux_mlkem1024_keygen, harness_libcrux_mlkem1024_encaps, &GRAINE_KEM, &M);
        assert_eq!((ek.len(), ct.len()), (1568, 1568));
    }

    /// Rejet implicite : un chiffré abîmé donne un AUTRE secret, sans erreur.
    #[test]
    fn rejet_implicite() {
        let (_, mut ct, ss) = kem_harness(harness_libcrux_mlkem512_keygen, harness_libcrux_mlkem512_encaps, &GRAINE_KEM, &M);
        ct[0] ^= 1;
        let mut ss_faux = [0u8; 32];
        assert_eq!(harness_libcrux_mlkem512_decaps(&GRAINE_KEM, &ct, &mut ss_faux), 32);
        assert_ne!(ss, ss_faux);
    }

    #[test]
    fn cle_mauvaise_taille() {
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_libcrux_mlkem1024_encaps(&[0u8; 10], &M, &mut ct, &mut ss), 0);
    }

    /// Coefficients à 4095 (≥ q = 3329) : FIPS 203 §7.2 impose de refuser la clé.
    #[test]
    fn cle_coefficients_trop_grands() {
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_libcrux_mlkem512_encaps(&[0xFFu8; 800], &M, &mut ct, &mut ss), 0);
    }

    /// Le harness passe par l'aiguillage automatique de libcrux (AVX2 si le processeur le permet).
    /// On compare avec l'implémentation `portable` appelée directement : les deux doivent
    /// donner exactement le même résultat.
    #[test]
    fn backends_identiques_kem() {
        use libcrux_ml_kem::mlkem768;
        let paire = mlkem768::portable::generate_key_pair(GRAINE_KEM);
        let (ct, ss) = mlkem768::portable::encapsulate(paire.public_key(), M);
        let attendu = (paire.public_key().as_slice().to_vec(), ct.as_slice().to_vec(), ss);
        assert_eq!(
            kem_harness(harness_libcrux_mlkem768_keygen, harness_libcrux_mlkem768_encaps, &GRAINE_KEM, &M),
            attendu
        );
    }

    // ------------------------------------------------------------------ ML-DSA

    /// Mêmes entrées qu'aux étapes 2 et fips204.
    const GRAINE_DSA: [u8; 32] = [42; 32];
    const MSG: [u8; 64] = [7; 64];

    /// Empreinte de la signature ML-DSA-65 de ml-dsa 0.1.0-rc.3 (RustCrypto), retrouvée par fips204.
    const EMPREINTE_ML_DSA_RC3: u64 = 0x15b6_c9be_1987_9503;

    fn empreinte(octets: &[u8]) -> u64 {
        octets.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b as u64))
    }

    type Sign = fn(&[u8; 32], &[u8; 64], &mut [u8; 8192]) -> usize;

    fn signe(f: Sign, graine: &[u8; 32], msg: &[u8; 64]) -> Vec<u8> {
        let mut out = [0u8; 8192];
        let n = f(graine, msg, &mut out);
        out[..n].to_vec()
    }

    /// La même signature faite par fips204 0.5.0 (déterministe : aléa = 32 zéros, contexte vide).
    macro_rules! sig_fips204 {
        ($module:ident, $graine:expr, $msg:expr) => {{
            use fips204::traits::{KeyGen, Signer};
            let (_pk, sk) = fips204::$module::KG::keygen_from_seed(&$graine);
            sk.try_sign_with_seed(&[0u8; 32], &$msg, &[]).unwrap().to_vec()
        }};
    }

    /// Vérifie une signature ML-DSA-65 avec libcrux elle-même.
    fn verifie_65(graine: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
        use libcrux_ml_dsa::ml_dsa_65;
        let paire = ml_dsa_65::generate_key_pair(*graine);
        let Ok(octets) = <[u8; 3309]>::try_from(sig) else { return false };
        ml_dsa_65::verify(&paire.verification_key, msg, &[], &ml_dsa_65::MLDSA65Signature::new(octets)).is_ok()
    }

    #[test]
    fn signe_puis_verifie() {
        let sig = signe(harness_libcrux_mldsa65_sign, &GRAINE_DSA, &MSG);
        assert_eq!(sig.len(), 3309, "taille d'une signature ML-DSA-65 (FIPS 204, tableau 2)");
        assert!(verifie_65(&GRAINE_DSA, &MSG, &sig));
    }

    /// Signature identique à fips204, octet pour octet, aux trois niveaux.
    #[test]
    fn meme_signature_que_fips204() {
        assert_eq!(signe(harness_libcrux_mldsa44_sign, &GRAINE_DSA, &MSG), sig_fips204!(ml_dsa_44, GRAINE_DSA, MSG));
        assert_eq!(signe(harness_libcrux_mldsa65_sign, &GRAINE_DSA, &MSG), sig_fips204!(ml_dsa_65, GRAINE_DSA, MSG));
        assert_eq!(signe(harness_libcrux_mldsa87_sign, &GRAINE_DSA, &MSG), sig_fips204!(ml_dsa_87, GRAINE_DSA, MSG));
    }

    #[test]
    fn meme_signature_que_ml_dsa() {
        assert_eq!(empreinte(&signe(harness_libcrux_mldsa65_sign, &GRAINE_DSA, &MSG)), EMPREINTE_ML_DSA_RC3);
    }

    #[test]
    fn tailles_des_trois_niveaux_dsa() {
        assert_eq!(signe(harness_libcrux_mldsa44_sign, &GRAINE_DSA, &MSG).len(), 2420);
        assert_eq!(signe(harness_libcrux_mldsa87_sign, &GRAINE_DSA, &MSG).len(), 4627);
    }

    #[test]
    fn signature_alteree_refusee() {
        let mut sig = signe(harness_libcrux_mldsa65_sign, &GRAINE_DSA, &MSG);
        sig[100] ^= 1;
        assert!(!verifie_65(&GRAINE_DSA, &MSG, &sig));
    }

    #[test]
    fn backends_identiques_dsa() {
        use libcrux_ml_dsa::ml_dsa_65;
        let paire = ml_dsa_65::portable::generate_key_pair(GRAINE_DSA);
        let sig = ml_dsa_65::portable::sign(&paire.signing_key, &MSG, &[], [0u8; 32]).unwrap();
        assert_eq!(signe(harness_libcrux_mldsa65_sign, &GRAINE_DSA, &MSG), sig.as_slice().to_vec());
    }
}
