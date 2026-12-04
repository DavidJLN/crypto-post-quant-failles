//! Tests du harness sntrup-kem, écrits AVANT le harness.
//!
//! But : être sûr que le harness appelle correctement la bibliothèque, sinon le scan analyserait
//! du code qui ne fait pas ce qu'on croit.
//!
//! Référence indépendante : les vecteurs de test du brouillon IETF
//! draft-josefsson-ntruprime-streamlined-00 (sntrup761, copiés depuis tests/data de sntrup-kem).
//! Ils sont produits par l'implémentation de référence (SUPERCOP / PQClean), pas par sntrup-kem.

use harness_sntrup::*;

/// Fonctions du harness pour un jeu de paramètres, avec les tailles attendues (README de sntrup-kem).
struct Jeu {
    nom: &'static str,
    keygen: fn(&[u8; 32], &mut [u8], &mut [u8]) -> usize,
    encaps: fn(&[u8], &[u8; 32], &mut [u8], &mut [u8; 32]) -> usize,
    decaps: fn(&[u8], &[u8], &mut [u8; 32]) -> usize,
    ek: usize,
    dk: usize,
    ct: usize,
}

macro_rules! jeu {
    ($nom:literal, $k:ident, $e:ident, $d:ident, $ek:literal, $dk:literal, $ct:literal) => {
        Jeu { nom: $nom, keygen: $k, encaps: $e, decaps: $d, ek: $ek, dk: $dk, ct: $ct }
    };
}

fn jeux() -> [Jeu; 6] {
    [
        jeu!("sntrup653", harness_sntrup653_keygen, harness_sntrup653_encaps, harness_sntrup653_decaps, 994, 1518, 897),
        jeu!("sntrup761", harness_sntrup761_keygen, harness_sntrup761_encaps, harness_sntrup761_decaps, 1158, 1763, 1039),
        jeu!("sntrup857", harness_sntrup857_keygen, harness_sntrup857_encaps, harness_sntrup857_decaps, 1322, 1999, 1184),
        jeu!("sntrup953", harness_sntrup953_keygen, harness_sntrup953_encaps, harness_sntrup953_decaps, 1505, 2254, 1349),
        jeu!("sntrup1013", harness_sntrup1013_keygen, harness_sntrup1013_encaps, harness_sntrup1013_decaps, 1623, 2417, 1455),
        jeu!("sntrup1277", harness_sntrup1277_keygen, harness_sntrup1277_encaps, harness_sntrup1277_decaps, 2067, 3059, 1847),
    ]
}

/// Décodage hexadécimal minimal (évite une dépendance de plus).
fn hex(texte: &str) -> Vec<u8> {
    let texte = texte.trim();
    (0..texte.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&texte[i..i + 2], 16).expect("hexadécimal invalide"))
        .collect()
}

/// Aller-retour sur les 6 jeux : tailles exactes, et decaps retrouve le secret d'encaps.
#[test]
fn aller_retour_six_jeux() {
    for j in jeux() {
        let (mut ek, mut dk) = ([0u8; EK_MAX], [0u8; DK_MAX]);
        let n_ek = (j.keygen)(&[7u8; 32], &mut ek, &mut dk);
        assert_eq!(n_ek, j.ek, "{} : taille de clé publique", j.nom);

        let (mut ct, mut ss) = ([0u8; CT_MAX], [0u8; 32]);
        let n_ct = (j.encaps)(&ek[..n_ek], &[42u8; 32], &mut ct, &mut ss);
        assert_eq!(n_ct, j.ct, "{} : taille de chiffré", j.nom);

        let mut ss_recu = [0u8; 32];
        assert_eq!((j.decaps)(&dk[..j.dk], &ct[..n_ct], &mut ss_recu), 32, "{} : decaps", j.nom);
        assert_eq!(ss, ss_recu, "{} : decaps doit retrouver le secret partagé", j.nom);
    }
}

/// Déterminisme : même graine et même aléa => mêmes octets (sinon deux scans ne seraient pas comparables).
#[test]
fn deterministe() {
    let j = &jeux()[1];
    let mut sorties = Vec::new();
    for _ in 0..2 {
        let (mut ek, mut dk) = ([0u8; EK_MAX], [0u8; DK_MAX]);
        let n_ek = (j.keygen)(&[3u8; 32], &mut ek, &mut dk);
        let (mut ct, mut ss) = ([0u8; CT_MAX], [0u8; 32]);
        let n_ct = (j.encaps)(&ek[..n_ek], &[5u8; 32], &mut ct, &mut ss);
        sorties.push((ek[..n_ek].to_vec(), dk[..j.dk].to_vec(), ct[..n_ct].to_vec(), ss));
    }
    assert_eq!(sorties[0], sorties[1]);
    // Et une graine différente donne une autre clé.
    let (mut ek, mut dk) = ([0u8; EK_MAX], [0u8; DK_MAX]);
    let n_ek = (j.keygen)(&[4u8; 32], &mut ek, &mut dk);
    assert_ne!(ek[..n_ek], sorties[0].0[..]);
}

/// Rejet implicite : un chiffré abîmé donne un AUTRE secret (dérivé de rho), sans erreur.
/// Ce chemin manipule des secrets lui aussi : il doit être dans le code scanné.
#[test]
fn rejet_implicite() {
    for j in jeux() {
        let (mut ek, mut dk) = ([0u8; EK_MAX], [0u8; DK_MAX]);
        let n_ek = (j.keygen)(&[1u8; 32], &mut ek, &mut dk);
        let (mut ct, mut ss) = ([0u8; CT_MAX], [0u8; 32]);
        let n_ct = (j.encaps)(&ek[..n_ek], &[9u8; 32], &mut ct, &mut ss);
        ct[0] ^= 1;
        let mut ss_faux = [0u8; 32];
        assert_eq!((j.decaps)(&dk[..j.dk], &ct[..n_ct], &mut ss_faux), 32);
        assert_ne!(ss, ss_faux, "{} : un chiffré abîmé ne doit pas donner le même secret", j.nom);
    }
}

/// Entrées de mauvaise taille : refusées proprement (0), sans panique.
#[test]
fn tailles_invalides() {
    let j = &jeux()[1];
    let (mut ct, mut ss) = ([0u8; CT_MAX], [0u8; 32]);
    assert_eq!((j.encaps)(&[0u8; 10], &[0u8; 32], &mut ct, &mut ss), 0);
    assert_eq!((j.decaps)(&[0u8; 10], &[0u8; 1039], &mut ss), 0);
    assert_eq!((j.decaps)(&[0u8; 1763], &[0u8; 10], &mut ss), 0);
    // Tampon de sortie trop petit pour keygen.
    let (mut ek, mut dk) = ([0u8; 100], [0u8; DK_MAX]);
    assert_eq!((j.keygen)(&[0u8; 32], &mut ek, &mut dk), 0);
}

/// Vecteurs IETF (référence indépendante) : decaps de sntrup761 retrouve le secret attendu.
#[test]
fn vecteurs_ietf_sntrup761() {
    for (sk, ct, ss) in [
        (include_str!("data/kat0_sk.hex"), include_str!("data/kat0_ct.hex"), include_str!("data/kat0_ss.hex")),
        (include_str!("data/kat1_sk.hex"), include_str!("data/kat1_ct.hex"), include_str!("data/kat1_ss.hex")),
    ] {
        let mut ss_recu = [0u8; 32];
        assert_eq!(harness_sntrup761_decaps(&hex(sk), &hex(ct), &mut ss_recu), 32);
        assert_eq!(ss_recu.to_vec(), hex(ss));
    }
}
