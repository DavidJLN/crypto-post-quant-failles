//! Tests de la chaîne de clés TESLA (RFC 4082, §3.2 et §3.4).
//!
//! Rappel : on tire au hasard la DERNIÈRE clé K_N (la « graine »), puis on remonte :
//! K_(i-1) = F(K_i). K_0, le bout de la chaîne, est l'« engagement » que l'on signe.
//! Connaître K_0 permet de VÉRIFIER une clé K_i révélée plus tard (en la hachant i fois),
//! mais pas de la DEVINER à l'avance : F est à sens unique.

use tesla_rid::chaine::{Chaine, Cle, cle_de_mac, cle_precedente, relie};

/// Une graine fixe pour que les tests soient reproductibles : 00 01 02 … 0f.
const GRAINE: Cle = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// Valeurs de référence calculées INDÉPENDAMMENT avec la bibliothèque standard de Python :
///   hmac.new(GRAINE, b'\x00', hashlib.sha256).digest()[:16]  (fonction F)
///   hmac.new(GRAINE, b'\x01', hashlib.sha256).digest()[:16]  (fonction F')
/// Si ces tests passent, notre F et notre F' sont bien HMAC-SHA-256 tronqué, comme annoncé.
const F_DE_GRAINE: &str = "ec5ad48c9c1522495560b70a0a05729c";
const FPRIME_DE_GRAINE: &str = "38cda64b5181f979de628d25f58f5d92";

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

#[test]
fn f_est_hmac_sha256_tronque() {
    assert_eq!(hex(&cle_precedente(&GRAINE)), F_DE_GRAINE);
}

#[test]
fn f_prime_est_hmac_sha256_tronque_avec_un_autre_octet() {
    assert_eq!(hex(&cle_de_mac(&GRAINE)), FPRIME_DE_GRAINE);
}

#[test]
fn f_et_f_prime_sont_differentes() {
    // RFC 4082, §3.4 : la clé du MAC ne doit pas être la clé de la chaîne elle-même.
    assert_ne!(cle_precedente(&GRAINE), cle_de_mac(&GRAINE));
}

#[test]
fn la_derniere_cle_est_la_graine() {
    let chaine = Chaine::nouvelle(GRAINE, 10);
    assert_eq!(chaine.longueur(), 10);
    assert_eq!(chaine.cle(10), Some(GRAINE));
}

#[test]
fn chaque_cle_est_le_hache_de_la_suivante() {
    let chaine = Chaine::nouvelle(GRAINE, 10);
    for i in 1..=10 {
        let ki = chaine.cle(i).unwrap();
        let ki_moins_1 = chaine.cle(i - 1).unwrap();
        assert_eq!(cle_precedente(&ki), ki_moins_1, "K_{} != F(K_{})", i - 1, i);
    }
}

#[test]
fn l_engagement_est_k0() {
    let chaine = Chaine::nouvelle(GRAINE, 10);
    assert_eq!(chaine.engagement(), chaine.cle(0).unwrap());
    // K_0 = F appliquée 10 fois à la graine.
    let mut k = GRAINE;
    for _ in 0..10 {
        k = cle_precedente(&k);
    }
    assert_eq!(chaine.engagement(), k);
}

#[test]
fn pas_de_cle_au_dela_de_la_chaine() {
    let chaine = Chaine::nouvelle(GRAINE, 10);
    assert_eq!(chaine.cle(11), None);
}

#[test]
fn relie_accepte_une_cle_voisine_et_une_cle_lointaine() {
    let chaine = Chaine::nouvelle(GRAINE, 50);
    let k0 = chaine.engagement();
    let k1 = chaine.cle(1).unwrap();
    let k37 = chaine.cle(37).unwrap();
    assert!(relie(&k1, 1, &k0, 0), "K_1 doit se hacher en K_0");
    // Après des pertes : on reçoit K_37 en ne connaissant que K_0 -> 37 hachages.
    assert!(relie(&k37, 37, &k0, 0));
    assert!(relie(&k37, 37, &k1, 1));
}

#[test]
fn relie_refuse_une_cle_fausse() {
    let chaine = Chaine::nouvelle(GRAINE, 50);
    let k0 = chaine.engagement();
    let mut fausse = chaine.cle(5).unwrap();
    fausse[0] ^= 1; // un seul bit changé
    assert!(!relie(&fausse, 5, &k0, 0));
}

#[test]
fn relie_refuse_une_cle_au_mauvais_indice() {
    // La bonne clé K_5, mais annoncée comme K_6 : le nombre de hachages ne colle plus.
    let chaine = Chaine::nouvelle(GRAINE, 50);
    let k0 = chaine.engagement();
    let k5 = chaine.cle(5).unwrap();
    assert!(!relie(&k5, 6, &k0, 0));
}

#[test]
fn relie_refuse_une_cle_plus_ancienne_que_la_cle_connue() {
    let chaine = Chaine::nouvelle(GRAINE, 50);
    let k3 = chaine.cle(3).unwrap();
    let k7 = chaine.cle(7).unwrap();
    // On ne « vérifie » jamais en remontant le temps : j doit être > v.
    assert!(!relie(&k3, 3, &k7, 7));
    assert!(!relie(&k7, 7, &k7, 7));
}

#[test]
fn points_de_reprise_meme_resultat_que_le_calcul_naif() {
    // La chaîne garde des « points de reprise » (une clé tous les ⌈N/64⌉ crans) pour ne pas
    // tout recalculer depuis la graine. Elle doit donner EXACTEMENT les mêmes clés que le calcul
    // naïf, pour toutes les longueurs, y compris autour des cas limites (64, 65…).
    for n in [1u32, 2, 3, 63, 64, 65, 100, 127, 128, 129, 1000, 3600] {
        // Calcul naïf : on descend une fois depuis la graine en gardant tout.
        let mut naif = vec![GRAINE; n as usize + 1];
        for i in (0..n as usize).rev() {
            naif[i] = cle_precedente(&naif[i + 1]);
        }
        let chaine = Chaine::nouvelle(GRAINE, n);
        for i in 0..=n {
            assert_eq!(chaine.cle(i), Some(naif[i as usize]), "N = {n}, i = {i}");
        }
        assert_eq!(chaine.engagement(), naif[0], "N = {n}");
        assert_eq!(chaine.cle(n + 1), None);
    }
}

#[test]
fn au_plus_un_pas_de_hachages_par_cle() {
    // Le coût d'une clé est borné par l'écart entre deux points de reprise : ⌈3600/64⌉ = 57.
    let chaine = Chaine::nouvelle(GRAINE, 3600);
    assert_eq!(chaine.pas_de_reprise(), 57);
    assert_eq!(Chaine::nouvelle(GRAINE, 10).pas_de_reprise(), 1);
}
