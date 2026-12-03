//! Harness pour les anciennes versions de fips204 (0.1.x, brouillon FIPS 204 d'août 2023).
//!
//!   - 0.1.0 (décembre 2023) : decompose() fait `r.rem_euclid(q)`, `mod_pm(r, 2γ2)` et
//!     `(r - r0) / (2γ2)` sur des coefficients SECRETS (même algorithme que la faille ml-dsa
//!     de l'étape 2). L'auteur l'avait noté : `// TODO: Sensitive`.
//!   - 0.1.1 (mars 2024) : decompose() sans division (multiplication + décalage + masques).
//!
//! En 0.1.x il n'y a pas de `keygen_from_seed` : la graine ξ ET l'aléa de signature rnd
//! viennent d'un générateur passé en argument. Pour rester déterministe, on lui donne un
//! `Rejoueur`, qui rend les octets qu'on lui a confiés (32 zéros pour rnd = mode déterministe).
//!
//! Les tests (en bas) ont été écrits AVANT ce code.

use fips204::traits::{KeyGen, Signer};
use rand_core::{CryptoRng, RngCore};

/// Faux générateur aléatoire : rend, dans l'ordre, les octets fournis à sa création.
/// À n'utiliser QUE pour des tests : un vrai générateur doit être imprévisible.
pub struct Rejoueur<'a> {
    restants: &'a [u8],
}

impl<'a> Rejoueur<'a> {
    pub fn new(octets: &'a [u8]) -> Self {
        Rejoueur { restants: octets }
    }
}

impl RngCore for Rejoueur<'_> {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("Rejoueur épuisé");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        if dest.len() > self.restants.len() {
            // Code d'erreur « personnalisé » : rand_core sans std n'accepte qu'un nombre non nul.
            let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap();
            return Err(rand_core::Error::from(code));
        }
        let (debut, reste) = self.restants.split_at(dest.len());
        dest.copy_from_slice(debut);
        self.restants = reste;
        Ok(())
    }
}

/// Marqueur exigé par fips204 (« ce générateur est digne de la crypto »). C'est faux ici,
/// mais acceptable dans un harness de test.
impl CryptoRng for Rejoueur<'_> {}

/// rnd = 32 zéros : variante déterministe de la signature (brouillon FIPS 204, Alg. 2 ligne 7).
const RND_DETERMINISTE: [u8; 32] = [0; 32];

/// Même interface que les harness ml-dsa (étape 2) et fips204 0.5.0 (../actuel).
macro_rules! harness_sign {
    ($nom:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub extern "C" fn $nom(seed: &[u8; 32], msg: &[u8; 64], out: &mut [u8; 8192]) -> usize {
            use fips204::$module::KG;
            // La clé secrète : TOUT ce qui en dérive est une donnée SECRÈTE.
            let Ok((_pk, sk)) = KG::try_keygen_with_rng_vt(&mut Rejoueur::new(seed)) else {
                return 0;
            };
            let Ok(sig) = sk.try_sign_with_rng_ct(&mut Rejoueur::new(&RND_DETERMINISTE), msg) else {
                return 0;
            };
            // 0.1.0 : structure Signature -> tableau d'octets ; 0.1.1 : déjà un tableau.
            #[cfg(feature = "signature-struct")]
            let octets = {
                use fips204::traits::SerDes;
                sig.into_bytes()
            };
            #[cfg(not(feature = "signature-struct"))]
            let octets = sig;
            out[..octets.len()].copy_from_slice(&octets);
            octets.len()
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
    use rand_core::RngCore;

    /// Mêmes entrées que le harness ml-dsa (étape 2) et fips204 0.5.0.
    const GRAINE: [u8; 32] = [42; 32];
    const MSG: [u8; 64] = [7; 64];

    fn empreinte(octets: &[u8]) -> u64 {
        octets.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b as u64))
    }

    /// Vérifie une signature ML-DSA-65 avec la clé publique dérivée de `graine`.
    fn verifie_65(graine: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
        let (pk, _sk) = ml_dsa_65::KG::try_keygen_with_rng_vt(&mut Rejoueur::new(graine)).unwrap();
        let octets: [u8; ml_dsa_65::SIG_LEN] = sig.try_into().unwrap();
        #[cfg(feature = "signature-struct")]
        let sig = {
            use fips204::traits::SerDes;
            ml_dsa_65::Signature::try_from_bytes(octets).unwrap()
        };
        #[cfg(not(feature = "signature-struct"))]
        let sig = octets;
        pk.try_verify_vt(msg, &sig).unwrap_or(false)
    }

    // --- Le générateur « Rejoueur » (même rôle qu'à l'étape fips203) ----------------------------

    #[test]
    fn rejoueur_rend_les_octets_dans_l_ordre() {
        let mut r = Rejoueur::new(&[1, 2, 3, 4, 5]);
        let mut a = [0u8; 2];
        let mut b = [0u8; 3];
        r.try_fill_bytes(&mut a).unwrap();
        r.try_fill_bytes(&mut b).unwrap();
        assert_eq!(a, [1, 2]);
        assert_eq!(b, [3, 4, 5]);
    }

    /// Plus assez d'octets : ERREUR (jamais des zéros en silence).
    #[test]
    fn rejoueur_epuise_renvoie_une_erreur() {
        let mut r = Rejoueur::new(&[1, 2, 3, 4]);
        let mut trop = [0u8; 8];
        assert!(r.try_fill_bytes(&mut trop).is_err());
    }

    // --- Le harness -----------------------------------------------------------------------------

    /// Signe puis vérifie. L'empreinte s'affiche avec `-- --nocapture` : on la compare à la main
    /// entre 0.1.0 et 0.1.1 (la correction de decompose ne doit pas changer le résultat).
    #[test]
    fn signe_puis_verifie() {
        let mut out = [0u8; 8192];
        let n = harness_mldsa65_sign(&GRAINE, &MSG, &mut out);
        assert_eq!(n, 3309, "taille d'une signature ML-DSA-65");
        assert!(verifie_65(&GRAINE, &MSG, &out[..n]));
        println!("empreinte de la signature : {:016x}", empreinte(&out[..n]));
    }

    /// La graine pilote vraiment la clé : même graine -> même signature, autre graine -> autre.
    /// (Si le harness utilisait un vrai aléa par erreur, ce test échouerait.)
    #[test]
    fn deterministe() {
        let mut a = [0u8; 8192];
        let mut b = [0u8; 8192];
        let mut c = [0u8; 8192];
        let n = harness_mldsa44_sign(&GRAINE, &MSG, &mut a);
        harness_mldsa44_sign(&GRAINE, &MSG, &mut b);
        harness_mldsa44_sign(&[43; 32], &MSG, &mut c);
        assert_eq!(a[..n], b[..n]);
        assert_ne!(a[..n], c[..n]);
    }

    #[test]
    fn tailles_des_trois_niveaux() {
        let mut out = [0u8; 8192];
        assert_eq!(harness_mldsa44_sign(&GRAINE, &MSG, &mut out), 2420);
        assert_eq!(harness_mldsa65_sign(&GRAINE, &MSG, &mut out), 3309);
        assert_eq!(harness_mldsa87_sign(&GRAINE, &MSG, &mut out), 4627);
    }

    #[test]
    fn signature_alteree_refusee() {
        let mut out = [0u8; 8192];
        let n = harness_mldsa65_sign(&GRAINE, &MSG, &mut out);
        out[100] ^= 1;
        assert!(!verifie_65(&GRAINE, &MSG, &out[..n]));
    }
}
