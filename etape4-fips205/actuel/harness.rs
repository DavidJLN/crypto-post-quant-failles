//! Harness fips205 0.5.0 (implémentation de SLH-DSA par IntegrityChain).
//!
//! SLH-DSA (ex-SPHINCS+) est un schéma de signature À BASE DE HACHAGE : pas de polynômes, pas de
//! modulo q, presque aucune arithmétique. On s'attend donc à très peu de divisions.
//!
//! Ce qui est secret : sk_seed (d'où dérivent toutes les clés WOTS+ et FORS) et sk_prf (d'où dérive
//! le « randomizer » R). Ce qui est public : pk_seed, pk_root, le message, et — c'est la
//! particularité de SLH-DSA — les indices d'arbre et les chiffres WOTS+, que la signature révèle.
//!
//! Les tests (en bas du fichier) ont été écrits AVANT ce code : ils ont d'abord échoué
//! (fonctions introuvables), puis ce code a été écrit pour les faire passer.

use fips205::traits::{KeyGen, Signer};
use rand_core::{CryptoRng, RngCore};

/// Générateur aléatoire qui REFUSE toujours de fournir des octets.
///
/// fips205 exige un générateur en argument de `try_sign_with_rng`, même en mode déterministe
/// (`hedged = false`) où il ne s'en sert pas. Lui donner celui-ci prouve que la signature est
/// vraiment déterministe : si la bibliothèque tentait de l'utiliser, la signature échouerait.
pub struct AleaInterdit;

impl RngCore for AleaInterdit {
    fn next_u32(&mut self) -> u32 {
        panic!("AleaInterdit : aucun aléa ne doit être demandé")
    }

    fn next_u64(&mut self) -> u64 {
        panic!("AleaInterdit : aucun aléa ne doit être demandé")
    }

    fn fill_bytes(&mut self, _dest: &mut [u8]) {
        panic!("AleaInterdit : aucun aléa ne doit être demandé")
    }

    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand_core::Error> {
        // Code d'erreur « personnalisé » : rand_core sans std n'accepte qu'un nombre non nul.
        let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap();
        Err(rand_core::Error::from(code))
    }
}

/// Marqueur exigé par fips205. Sans conséquence ici : ce générateur ne produit jamais rien.
impl CryptoRng for AleaInterdit {}

/// Génère une fonction de signature pour un module de fips205 (`slh_dsa_sha2_128s`, …).
///
/// `graine` (96 octets) est découpée en trois : sk_seed = [0..N], sk_prf = [32..32+N],
/// pk_seed = [64..64+N], où N (16, 24 ou 32) dépend du niveau de sécurité.
/// Valeur de retour : longueur de la signature écrite dans `out`, ou 0 en cas d'erreur.
macro_rules! harness_sign {
    ($nom:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $nom(graine: &[u8; 96], msg: &[u8; 64], out: &mut [u8]) -> usize {
            use fips205::$module::{KG, N, SIG_LEN};
            if out.len() < SIG_LEN {
                return 0;
            }
            // `try_into` transforme une tranche de N octets en tableau [u8; N] (ne peut pas échouer ici).
            let sk_seed: &[u8; N] = graine[0..N].try_into().unwrap();
            let sk_prf: &[u8; N] = graine[32..32 + N].try_into().unwrap();
            let pk_seed: &[u8; N] = graine[64..64 + N].try_into().unwrap();
            // La clé secrète : sk_seed et sk_prf sont SECRETS.
            let (_pk, sk) = KG::keygen_from_seed::<N>(sk_seed, sk_prf, pk_seed);
            // hedged = false : variante déterministe (opt_rand = pk_seed), contexte vide.
            match sk.try_sign_with_rng(&mut AleaInterdit, msg, &[], false) {
                Ok(sig) => {
                    out[..SIG_LEN].copy_from_slice(&sig);
                    SIG_LEN
                }
                Err(_) => 0,
            }
        }
    };
}

harness_sign!(harness_slhdsa_sha2_128s_sign, slh_dsa_sha2_128s);
harness_sign!(harness_slhdsa_sha2_128f_sign, slh_dsa_sha2_128f);
harness_sign!(harness_slhdsa_sha2_192s_sign, slh_dsa_sha2_192s);
harness_sign!(harness_slhdsa_sha2_192f_sign, slh_dsa_sha2_192f);
harness_sign!(harness_slhdsa_sha2_256s_sign, slh_dsa_sha2_256s);
harness_sign!(harness_slhdsa_sha2_256f_sign, slh_dsa_sha2_256f);
harness_sign!(harness_slhdsa_shake_128s_sign, slh_dsa_shake_128s);
harness_sign!(harness_slhdsa_shake_128f_sign, slh_dsa_shake_128f);
harness_sign!(harness_slhdsa_shake_192s_sign, slh_dsa_shake_192s);
harness_sign!(harness_slhdsa_shake_192f_sign, slh_dsa_shake_192f);
harness_sign!(harness_slhdsa_shake_256s_sign, slh_dsa_shake_256s);
harness_sign!(harness_slhdsa_shake_256f_sign, slh_dsa_shake_256f);

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;

    /// 96 octets : sk_seed = [0..N], sk_prf = [32..32+N], pk_seed = [64..64+N] (N = 16, 24 ou 32).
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

    /// Découpe la graine comme le harness, pour fabriquer la clé de référence.
    fn trois_graines(n: usize) -> (&'static [u8], &'static [u8], &'static [u8]) {
        (&GRAINE[0..n], &GRAINE[32..32 + n], &GRAINE[64..64 + n])
    }

    // --- Le générateur « AleaInterdit » -------------------------------------------------------

    /// Il refuse toujours : si la signature réussit, c'est qu'elle n'a PAS utilisé d'aléa.
    #[test]
    fn alea_interdit_refuse_toujours() {
        let mut r = AleaInterdit;
        let mut x = [0u8; 4];
        assert!(r.try_fill_bytes(&mut x).is_err());
    }

    // --- Le harness ---------------------------------------------------------------------------

    /// Tailles de signature de FIPS 205 (tableau 2), pour les 12 jeux de paramètres.
    #[test]
    fn tailles_des_douze_jeux() {
        let mut out = tampon();
        assert_eq!(harness_slhdsa_sha2_128s_sign(&GRAINE, &MSG, &mut out), 7_856);
        assert_eq!(harness_slhdsa_shake_128s_sign(&GRAINE, &MSG, &mut out), 7_856);
        assert_eq!(harness_slhdsa_sha2_128f_sign(&GRAINE, &MSG, &mut out), 17_088);
        assert_eq!(harness_slhdsa_shake_128f_sign(&GRAINE, &MSG, &mut out), 17_088);
        assert_eq!(harness_slhdsa_sha2_192s_sign(&GRAINE, &MSG, &mut out), 16_224);
        assert_eq!(harness_slhdsa_shake_192s_sign(&GRAINE, &MSG, &mut out), 16_224);
        assert_eq!(harness_slhdsa_sha2_192f_sign(&GRAINE, &MSG, &mut out), 35_664);
        assert_eq!(harness_slhdsa_shake_192f_sign(&GRAINE, &MSG, &mut out), 35_664);
        assert_eq!(harness_slhdsa_sha2_256s_sign(&GRAINE, &MSG, &mut out), 29_792);
        assert_eq!(harness_slhdsa_shake_256s_sign(&GRAINE, &MSG, &mut out), 29_792);
        assert_eq!(harness_slhdsa_sha2_256f_sign(&GRAINE, &MSG, &mut out), 49_856);
        assert_eq!(harness_slhdsa_shake_256f_sign(&GRAINE, &MSG, &mut out), 49_856);
    }

    /// Tampon de sortie trop petit : refusé (0), pas de panique.
    #[test]
    fn tampon_trop_petit() {
        let mut out = [0u8; 100];
        assert_eq!(harness_slhdsa_shake_128f_sign(&GRAINE, &MSG, &mut out), 0);
    }

    /// Signature vérifiée par fips205 lui-même ; un bit modifié -> refusée.
    #[test]
    fn signe_verifie_et_refuse_si_alteree() {
        use fips205::slh_dsa_shake_128f as p;
        use fips205::traits::{KeyGen, Verifier};
        let mut out = tampon();
        let n = harness_slhdsa_shake_128f_sign(&GRAINE, &MSG, &mut out);
        let (s, f, ps) = trois_graines(p::N);
        let (pk, _sk) = p::KG::keygen_from_seed::<{ p::N }>(
            s.try_into().unwrap(), f.try_into().unwrap(), ps.try_into().unwrap());
        let mut sig: [u8; p::SIG_LEN] = out[..n].try_into().unwrap();
        assert!(pk.verify(&MSG, &sig, &[]));
        sig[1000] ^= 1;
        assert!(!pk.verify(&MSG, &sig, &[]));
    }

    /// Signature de référence par slh-dsa (RustCrypto), contexte vide, mode déterministe
    /// (opt_rand = None, c'est-à-dire PK.seed comme le veut FIPS 205).
    fn reference<P: slh_dsa::ParameterSet>(n: usize) -> Vec<u8> {
        let (s, f, ps) = trois_graines(n);
        let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(s, f, ps);
        sk.try_sign_with_context(&MSG, &[], None).unwrap().to_bytes().to_vec()
    }

    /// Deux équipes, deux codes : la même signature, octet pour octet (famille SHA2).
    #[test]
    fn meme_signature_que_slh_dsa_sha2_128s() {
        let mut out = tampon();
        let n = harness_slhdsa_sha2_128s_sign(&GRAINE, &MSG, &mut out);
        assert_eq!(out[..n], reference::<slh_dsa::Sha2_128s>(16)[..]);
    }

    /// Idem, famille SHAKE, et niveau 256 (N = 32 : les trois graines font 32 octets).
    #[test]
    fn meme_signature_que_slh_dsa_shake_256f() {
        let mut out = tampon();
        let n = harness_slhdsa_shake_256f_sign(&GRAINE, &MSG, &mut out);
        assert_eq!(out[..n], reference::<slh_dsa::Shake256f>(32)[..]);
    }

    /// Niveau 192 (N = 24), famille SHA2 « L3-5 » (SHA-512 pour certaines fonctions).
    #[test]
    fn meme_signature_que_slh_dsa_sha2_192f() {
        let mut out = tampon();
        let n = harness_slhdsa_sha2_192f_sign(&GRAINE, &MSG, &mut out);
        assert_eq!(out[..n], reference::<slh_dsa::Sha2_192f>(24)[..]);
    }
}
