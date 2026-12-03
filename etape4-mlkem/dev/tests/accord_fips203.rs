//! ml-kem `master` doit donner EXACTEMENT les mêmes octets que fips203 0.5.0.
//!
//! Pourquoi ce test : la PR #421 réécrit toute l'arithmétique (NTT, réductions modulo q). Une
//! erreur de réduction ne ferait pas forcément échouer un aller-retour encaps/decaps (les deux
//! côtés se tromperaient pareil), mais elle changerait les octets produits. On compare donc avec
//! une implémentation indépendante, sur les 3 jeux de paramètres et sur beaucoup d'entrées.
//!
//! Ce qui est comparé, pour chaque entrée :
//!   1. la clé publique produite par keygen ;
//!   2. le chiffré et le secret partagé produits par encaps ;
//!   3. le secret retrouvé par decaps ;
//!   4. le secret de REJET IMPLICITE, quand le chiffré a été abîmé (chemin dérivé de z).
//!
//! Écrit AVANT de scanner : si master était faux, le scanner n'aurait aucun sens.

use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use harness_mlkem_dev::*;

/// Nombre d'entrées différentes par jeu de paramètres.
const ESSAIS: usize = 25;

/// Petit générateur pseudo-aléatoire (xorshift64) : reproductible, sans dépendance.
/// Il ne sert qu'à varier les entrées de test : AUCUNE qualité cryptographique.
struct Xorshift(u64);
impl Xorshift {
    fn remplir(&mut self, sortie: &mut [u8]) {
        for octet in sortie {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *octet = self.0 as u8;
        }
    }
}

/// Fonctions du harness pour un jeu de paramètres (pointeurs vers les fonctions exportées).
struct Harness {
    keygen: fn(&[u8; 64], &mut [u8]) -> usize,
    encaps: fn(&[u8], &[u8; 32], &mut [u8], &mut [u8; 32]) -> usize,
    decaps: fn(&[u8; 64], &[u8], &mut [u8; 32]) -> usize,
}

/// Résultat de référence calculé par fips203 : (clé publique, chiffré, secret, secret de rejet).
type Reference = (Vec<u8>, Vec<u8>, [u8; 32], [u8; 32]);

/// Même calcul avec fips203. Une macro, car chaque jeu est un module différent avec ses propres types.
macro_rules! reference_fips203 {
    ($module:ident) => {
        |graine: &[u8; 64], m: &[u8; 32], bit: usize| -> Reference {
            use fips203::$module::{CipherText, KG};
            let (mut d, mut z) = ([0u8; 32], [0u8; 32]);
            d.copy_from_slice(&graine[..32]);
            z.copy_from_slice(&graine[32..]);
            let (ek, dk) = KG::keygen_from_seed(d, z);
            let (ss, ct) = ek.clone().encaps_from_seed(m);
            let ct = ct.into_bytes();
            // Rejet implicite : on retourne un bit du chiffré et on décapsule.
            let mut abime = ct;
            abime[bit / 8] ^= 1 << (bit % 8);
            let rejet = dk.try_decaps(&CipherText::try_from_bytes(abime).unwrap()).unwrap();
            (ek.into_bytes().to_vec(), ct.to_vec(), ss.into_bytes(), rejet.into_bytes())
        }
    };
}

/// Compare le harness et la référence sur ESSAIS entrées.
fn comparer(nom: &str, h: Harness, reference: impl Fn(&[u8; 64], &[u8; 32], usize) -> Reference, graine_alea: u64) {
    let mut alea = Xorshift(graine_alea);
    for essai in 0..ESSAIS {
        let mut graine = [0u8; 64];
        let mut m = [0u8; 32];
        alea.remplir(&mut graine);
        alea.remplir(&mut m);

        // Le bit abîmé varie d'un essai à l'autre (les chiffrés font au moins 768 octets).
        let bit = (essai * 977) % (768 * 8);
        let (ek_ref, ct_ref, ss_ref, rejet_ref) = reference(&graine, &m, bit);

        let mut ek = [0u8; 1568];
        let n_ek = (h.keygen)(&graine, &mut ek);
        assert_eq!(&ek[..n_ek], &ek_ref[..], "{nom}, essai {essai} : clé publique différente");

        let mut ct = [0u8; 1568];
        let mut ss = [0u8; 32];
        let n_ct = (h.encaps)(&ek[..n_ek], &m, &mut ct, &mut ss);
        assert_eq!(&ct[..n_ct], &ct_ref[..], "{nom}, essai {essai} : chiffré différent");
        assert_eq!(ss, ss_ref, "{nom}, essai {essai} : secret partagé différent");

        let mut ss_recu = [0u8; 32];
        assert_eq!((h.decaps)(&graine, &ct[..n_ct], &mut ss_recu), 32);
        assert_eq!(ss_recu, ss_ref, "{nom}, essai {essai} : decaps ne retrouve pas le secret");

        ct[bit / 8] ^= 1 << (bit % 8);
        let mut ss_rejet = [0u8; 32];
        (h.decaps)(&graine, &ct[..n_ct], &mut ss_rejet);
        assert_eq!(ss_rejet, rejet_ref, "{nom}, essai {essai} : secret de rejet implicite différent");
    }
}

#[test]
fn ml_kem_512_comme_fips203() {
    let h = Harness { keygen: harness_mlkem512_keygen, encaps: harness_mlkem512_encaps, decaps: harness_mlkem512_decaps };
    comparer("ML-KEM-512", h, reference_fips203!(ml_kem_512), 0x0512);
}

#[test]
fn ml_kem_768_comme_fips203() {
    let h = Harness { keygen: harness_mlkem768_keygen, encaps: harness_mlkem768_encaps, decaps: harness_mlkem768_decaps };
    comparer("ML-KEM-768", h, reference_fips203!(ml_kem_768), 0x0768);
}

#[test]
fn ml_kem_1024_comme_fips203() {
    let h = Harness { keygen: harness_mlkem1024_keygen, encaps: harness_mlkem1024_encaps, decaps: harness_mlkem1024_decaps };
    comparer("ML-KEM-1024", h, reference_fips203!(ml_kem_1024), 0x1024);
}

/// Même empreinte que ml-kem 0.3.4 (et fips203 0.5.0) sur l'entrée fixe de l'étape 4 :
/// ML-KEM-768, graine [7; 64], m [42; 32] → secret partagé 4a d5 26 78 16 7a 60 26…
#[test]
fn meme_empreinte_que_0_3_4() {
    let mut ek = [0u8; 1568];
    let n_ek = harness_mlkem768_keygen(&[7u8; 64], &mut ek);
    let mut ct = [0u8; 1568];
    let mut ss = [0u8; 32];
    harness_mlkem768_encaps(&ek[..n_ek], &[42u8; 32], &mut ct, &mut ss);
    assert_eq!(ss[..8], [0x4a, 0xd5, 0x26, 0x78, 0x16, 0x7a, 0x60, 0x26]);
}
