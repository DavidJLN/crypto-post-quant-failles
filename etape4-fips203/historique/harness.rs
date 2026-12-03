//! Harness pour les anciennes versions de fips203 (0.1.x, API avec suffixe `_vt`).
//!
//!   - 0.1.1 (janvier 2024) : `nearest(numérateur, dénominateur)` fait `%` et `/` avec un
//!     dénominateur VARIABLE (q pour compress, 2^d pour decompress).
//!   - 0.1.2 (février 2024) : compress passe à une réduction de Barrett.
//!
//! L'auteur nommait alors ses fonctions `..._vt` (« variable time ») : il ne promettait pas encore
//! le temps constant. Ce n'est donc pas une faille cachée, mais un bon TÉMOIN pour ct-scan.
//!
//! En 0.1.x il n'y a pas de `keygen_from_seed` : l'aléa vient d'un générateur passé en argument.
//! Pour rester déterministe, on lui donne un `Rejoueur`, qui rend les octets qu'on lui a confiés.
//!
//! Les tests (en bas) ont été écrits AVANT ce code.

use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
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

/// Marqueur exigé par fips203 (« ce générateur est digne de la crypto »). C'est faux ici,
/// mais acceptable dans un harness de test.
impl CryptoRng for Rejoueur<'_> {}

macro_rules! harness_kem {
    ($keygen:ident, $encaps:ident, $decaps:ident, $module:ident) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $keygen(graine: &[u8; 64], ek_out: &mut [u8]) -> usize {
            use fips203::$module::KG;
            let Ok((ek, _dk)) = KG::try_keygen_with_rng_vt(&mut Rejoueur::new(graine)) else {
                return 0;
            };
            let octets = ek.into_bytes();
            ek_out[..octets.len()].copy_from_slice(&octets);
            octets.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $encaps(ek: &[u8], m: &[u8; 32], ct_out: &mut [u8], ss_out: &mut [u8; 32]) -> usize {
            use fips203::$module::EncapsKey;
            let Ok(octets) = ek.try_into() else { return 0 };
            let Ok(ek) = EncapsKey::try_from_bytes(octets) else { return 0 };
            let Ok((ss, ct)) = ek.try_encaps_with_rng_vt(&mut Rejoueur::new(m)) else { return 0 };
            let ct = ct.into_bytes();
            ct_out[..ct.len()].copy_from_slice(&ct);
            ss_out.copy_from_slice(&ss.into_bytes());
            ct.len()
        }

        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $decaps(graine: &[u8; 64], ct: &[u8], ss_out: &mut [u8; 32]) -> usize {
            use fips203::$module::{CipherText, KG};
            let Ok((_ek, dk)) = KG::try_keygen_with_rng_vt(&mut Rejoueur::new(graine)) else {
                return 0;
            };
            let Ok(octets) = ct.try_into() else { return 0 };
            let Ok(ct) = CipherText::try_from_bytes(octets) else { return 0 };
            let Ok(ss) = dk.try_decaps_vt(&ct) else { return 0 };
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
    use rand_core::RngCore;

    const GRAINE: [u8; 64] = [7; 64];
    const M: [u8; 32] = [42; 32];

    // --- Le générateur « Rejoueur » -------------------------------------------------------

    /// Il rend exactement les octets fournis, dans l'ordre.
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

    /// Quand il n'a plus assez d'octets, il renvoie une ERREUR (jamais des zéros en silence :
    /// une clé générée à partir de zéros passerait inaperçue).
    #[test]
    fn rejoueur_epuise_renvoie_une_erreur() {
        let mut r = Rejoueur::new(&[1, 2, 3, 4]);
        let mut trop = [0u8; 8];
        assert!(r.try_fill_bytes(&mut trop).is_err());
    }

    // --- Le harness -------------------------------------------------------------------------

    fn aller_retour_768(graine: &[u8; 64], m: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut ek = [0u8; 1568];
        let n_ek = harness_mlkem768_keygen(graine, &mut ek);
        assert_eq!(n_ek, 1184, "taille de clé publique ML-KEM-768");

        let mut ct = [0u8; 1568];
        let mut ss_envoye = [0u8; 32];
        let n_ct = harness_mlkem768_encaps(&ek[..n_ek], m, &mut ct, &mut ss_envoye);
        assert_eq!(n_ct, 1088, "taille de chiffré ML-KEM-768");

        let mut ss_recu = [0u8; 32];
        assert_eq!(harness_mlkem768_decaps(graine, &ct[..n_ct], &mut ss_recu), 32);
        (ss_envoye, ss_recu)
    }

    /// decaps retrouve le secret. L'empreinte s'affiche avec `-- --nocapture` : elle doit être
    /// IDENTIQUE entre 0.1.1 et 0.1.2 (la correction ne change pas le résultat).
    #[test]
    fn decaps_retrouve_le_secret() {
        let (envoye, recu) = aller_retour_768(&GRAINE, &M);
        assert_eq!(envoye, recu);
        println!("empreinte ss = {:02x?}", &recu[..8]);
    }

    /// La graine pilote vraiment la génération : même graine -> même clé, autre graine -> autre clé.
    /// (Si le harness utilisait un vrai aléa par erreur, ce test échouerait.)
    #[test]
    fn keygen_deterministe() {
        let mut ek1 = [0u8; 1568];
        let mut ek2 = [0u8; 1568];
        let mut ek3 = [0u8; 1568];
        harness_mlkem512_keygen(&GRAINE, &mut ek1);
        harness_mlkem512_keygen(&GRAINE, &mut ek2);
        harness_mlkem512_keygen(&[8; 64], &mut ek3);
        assert_eq!(ek1, ek2);
        assert_ne!(ek1, ek3);
    }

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

    #[test]
    fn cle_mauvaise_taille() {
        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        assert_eq!(harness_mlkem1024_encaps(&[0u8; 10], &M, &mut ct, &mut ss), 0);
    }
}
