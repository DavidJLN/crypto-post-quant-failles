//! Harness slh-dsa 0.2.0 (implémentation de SLH-DSA par RustCrypto ; d'abord écrit pour 0.2.0-rc.5,
//! les tests passent sans changement avec 0.2.0).
//!
//! Mêmes entrées, même découpage de la graine que le harness fips205 (../../etape4-fips205/actuel),
//! pour comparer directement les deux implémentations du même standard. Les fonctions exportées
//! sont préfixées `harness_rc_` (« RustCrypto ») pour ne jamais se confondre avec celles du harness
//! fips205.
//!
//! Ce qui est secret : sk_seed et sk_prf. Ce qui est public : pk_seed, pk_root, le message, et les
//! indices d'arbre et chiffres WOTS+, que la signature révèle.
//!
//! Les tests (en bas du fichier) ont été écrits AVANT ce code : ils ont d'abord échoué
//! (fonctions introuvables), puis ce code a été écrit pour les faire passer.

use slh_dsa::{ParameterSet, SigningKey};

/// Signe `msg` avec la clé dérivée de `graine`, pour le jeu de paramètres `P` (N = 16, 24 ou 32).
///
/// `graine` (96 octets) est découpée en trois : sk_seed = [0..N], sk_prf = [32..32+N],
/// pk_seed = [64..64+N]. Valeur de retour : longueur de la signature écrite dans `out`,
/// ou 0 si `out` est trop petit.
///
/// `#[inline(always)]` : le code de signature est recopié dans chacune des 12 fonctions exportées,
/// comme une fonction générique (monomorphisation) : rien n'est partagé entre les jeux.
#[inline(always)]
fn signe<P: ParameterSet>(n: usize, graine: &[u8; 96], msg: &[u8; 64], out: &mut [u8]) -> usize {
    // La clé secrète : sk_seed et sk_prf sont SECRETS.
    let sk = SigningKey::<P>::slh_keygen_internal(&graine[0..n], &graine[32..32 + n], &graine[64..64 + n]);
    // opt_rand = None : variante déterministe (FIPS 205 prend alors opt_rand = PK.seed),
    // contexte vide. Aucun générateur aléatoire n'est même demandé par cette fonction.
    let Ok(sig) = sk.try_sign_with_context(msg, &[], None) else { return 0 };
    let octets = sig.to_bytes();
    if out.len() < octets.len() {
        return 0;
    }
    out[..octets.len()].copy_from_slice(&octets);
    octets.len()
}

/// Génère une fonction exportée par jeu de paramètres.
macro_rules! harness_sign {
    ($nom:ident, $jeu:ty, $n:literal) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $nom(graine: &[u8; 96], msg: &[u8; 64], out: &mut [u8]) -> usize {
            signe::<$jeu>($n, graine, msg, out)
        }
    };
}

harness_sign!(harness_rc_slhdsa_sha2_128s_sign, slh_dsa::Sha2_128s, 16);
harness_sign!(harness_rc_slhdsa_sha2_128f_sign, slh_dsa::Sha2_128f, 16);
harness_sign!(harness_rc_slhdsa_sha2_192s_sign, slh_dsa::Sha2_192s, 24);
harness_sign!(harness_rc_slhdsa_sha2_192f_sign, slh_dsa::Sha2_192f, 24);
harness_sign!(harness_rc_slhdsa_sha2_256s_sign, slh_dsa::Sha2_256s, 32);
harness_sign!(harness_rc_slhdsa_sha2_256f_sign, slh_dsa::Sha2_256f, 32);
harness_sign!(harness_rc_slhdsa_shake_128s_sign, slh_dsa::Shake128s, 16);
harness_sign!(harness_rc_slhdsa_shake_128f_sign, slh_dsa::Shake128f, 16);
harness_sign!(harness_rc_slhdsa_shake_192s_sign, slh_dsa::Shake192s, 24);
harness_sign!(harness_rc_slhdsa_shake_192f_sign, slh_dsa::Shake192f, 24);
harness_sign!(harness_rc_slhdsa_shake_256s_sign, slh_dsa::Shake256s, 32);
harness_sign!(harness_rc_slhdsa_shake_256f_sign, slh_dsa::Shake256f, 32);

#[cfg(test)]
mod tests {
    use super::*;

    /// Même graine qu'à l'étape fips205 : l'octet i vaut i.
    /// sk_seed = [0..N], sk_prf = [32..32+N], pk_seed = [64..64+N] (N = 16, 24 ou 32).
    const GRAINE: [u8; 96] = {
        let mut g = [0u8; 96];
        let mut i = 0;
        while i < 96 {
            g[i] = i as u8;
            i += 1;
        }
        g
    };
    const MSG: [u8; 64] = [7; 64];

    /// Assez grand pour la plus grosse signature (SLH-DSA-*-256f : 49 856 octets).
    fn tampon() -> Vec<u8> {
        vec![0u8; 49_856]
    }

    type Sign = fn(&[u8; 96], &[u8; 64], &mut [u8]) -> usize;

    fn signe(f: Sign) -> Vec<u8> {
        let mut out = tampon();
        let n = f(&GRAINE, &MSG, &mut out);
        out.truncate(n);
        out
    }

    /// La même signature faite par fips205 0.5.0 (référence indépendante), contexte vide,
    /// mode déterministe (hedged = false : opt_rand = PK.seed).
    macro_rules! reference_fips205 {
        ($module:ident) => {{
            use fips205::$module::{KG, N};
            use fips205::traits::{KeyGen, Signer};
            let (_pk, sk) = KG::keygen_from_seed::<N>(
                GRAINE[0..N].try_into().unwrap(),
                GRAINE[32..32 + N].try_into().unwrap(),
                GRAINE[64..64 + N].try_into().unwrap(),
            );
            sk.try_sign(&MSG, &[], false).unwrap().to_vec()
        }};
    }

    /// Tailles de signature de FIPS 205 (tableau 2), pour les 12 jeux de paramètres.
    #[test]
    fn tailles_des_douze_jeux() {
        let mut out = tampon();
        assert_eq!(harness_rc_slhdsa_sha2_128s_sign(&GRAINE, &MSG, &mut out), 7_856);
        assert_eq!(harness_rc_slhdsa_shake_128s_sign(&GRAINE, &MSG, &mut out), 7_856);
        assert_eq!(harness_rc_slhdsa_sha2_128f_sign(&GRAINE, &MSG, &mut out), 17_088);
        assert_eq!(harness_rc_slhdsa_shake_128f_sign(&GRAINE, &MSG, &mut out), 17_088);
        assert_eq!(harness_rc_slhdsa_sha2_192s_sign(&GRAINE, &MSG, &mut out), 16_224);
        assert_eq!(harness_rc_slhdsa_shake_192s_sign(&GRAINE, &MSG, &mut out), 16_224);
        assert_eq!(harness_rc_slhdsa_sha2_192f_sign(&GRAINE, &MSG, &mut out), 35_664);
        assert_eq!(harness_rc_slhdsa_shake_192f_sign(&GRAINE, &MSG, &mut out), 35_664);
        assert_eq!(harness_rc_slhdsa_sha2_256s_sign(&GRAINE, &MSG, &mut out), 29_792);
        assert_eq!(harness_rc_slhdsa_shake_256s_sign(&GRAINE, &MSG, &mut out), 29_792);
        assert_eq!(harness_rc_slhdsa_sha2_256f_sign(&GRAINE, &MSG, &mut out), 49_856);
        assert_eq!(harness_rc_slhdsa_shake_256f_sign(&GRAINE, &MSG, &mut out), 49_856);
    }

    /// Tampon de sortie trop petit : refusé (0), pas de panique.
    #[test]
    fn tampon_trop_petit() {
        let mut out = [0u8; 100];
        assert_eq!(harness_rc_slhdsa_shake_128f_sign(&GRAINE, &MSG, &mut out), 0);
    }

    /// Mode déterministe : deux signatures du même message sont identiques.
    #[test]
    fn deterministe() {
        assert_eq!(signe(harness_rc_slhdsa_sha2_128f_sign), signe(harness_rc_slhdsa_sha2_128f_sign));
    }

    /// Signature vérifiée par slh-dsa elle-même ; un bit modifié, ou un autre message : refusée.
    #[test]
    fn signe_verifie_et_refuse_si_alteree() {
        use slh_dsa::{Shake128f, Signature, SigningKey};
        let sk = SigningKey::<Shake128f>::slh_keygen_internal(&GRAINE[0..16], &GRAINE[32..48], &GRAINE[64..80]);
        let vk = sk.as_ref();
        let mut octets = signe(harness_rc_slhdsa_shake_128f_sign);
        let sig = Signature::<Shake128f>::try_from(&octets[..]).unwrap();
        assert!(vk.try_verify_with_context(&MSG, &[], &sig).is_ok());
        assert!(vk.try_verify_with_context(&[8u8; 64], &[], &sig).is_err());
        octets[1000] ^= 1;
        let sig = Signature::<Shake128f>::try_from(&octets[..]).unwrap();
        assert!(vk.try_verify_with_context(&MSG, &[], &sig).is_err());
    }

    /// Deux équipes, deux codes : la même signature, octet pour octet, pour les DOUZE jeux
    /// (à l'étape fips205, seuls 3 jeux avaient été comparés).
    #[test]
    fn meme_signature_que_fips205_sha2() {
        assert_eq!(signe(harness_rc_slhdsa_sha2_128s_sign), reference_fips205!(slh_dsa_sha2_128s));
        assert_eq!(signe(harness_rc_slhdsa_sha2_128f_sign), reference_fips205!(slh_dsa_sha2_128f));
        assert_eq!(signe(harness_rc_slhdsa_sha2_192s_sign), reference_fips205!(slh_dsa_sha2_192s));
        assert_eq!(signe(harness_rc_slhdsa_sha2_192f_sign), reference_fips205!(slh_dsa_sha2_192f));
        assert_eq!(signe(harness_rc_slhdsa_sha2_256s_sign), reference_fips205!(slh_dsa_sha2_256s));
        assert_eq!(signe(harness_rc_slhdsa_sha2_256f_sign), reference_fips205!(slh_dsa_sha2_256f));
    }

    #[test]
    fn meme_signature_que_fips205_shake() {
        assert_eq!(signe(harness_rc_slhdsa_shake_128s_sign), reference_fips205!(slh_dsa_shake_128s));
        assert_eq!(signe(harness_rc_slhdsa_shake_128f_sign), reference_fips205!(slh_dsa_shake_128f));
        assert_eq!(signe(harness_rc_slhdsa_shake_192s_sign), reference_fips205!(slh_dsa_shake_192s));
        assert_eq!(signe(harness_rc_slhdsa_shake_192f_sign), reference_fips205!(slh_dsa_shake_192f));
        assert_eq!(signe(harness_rc_slhdsa_shake_256s_sign), reference_fips205!(slh_dsa_shake_256s));
        assert_eq!(signe(harness_rc_slhdsa_shake_256f_sign), reference_fips205!(slh_dsa_shake_256f));
    }
}
