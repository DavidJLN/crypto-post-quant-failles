//! Tests du harness frodo-kem, écrits AVANT le harness.
//!
//! Référence indépendante : les vecteurs officiels de l'implémentation de référence FrodoKEM
//! (tests/frodoKAT et tests/efrodoKAT du dépôt KEMs ; on n'en garde que le premier par variante,
//! dans tests/data). Pour chacun : decaps(sk, ct) doit redonner ss, et les tailles de nos clés et
//! chiffrés doivent être celles du fichier.

use harness_frodo::*;

type Keygen = fn(&[u8; 32], &mut [u8], &mut [u8]) -> usize;
type Encaps = fn(&[u8], &[u8], &[u8], &mut [u8], &mut [u8; 32]) -> usize;
type Decaps = fn(&[u8], &[u8], &mut [u8; 32]) -> usize;

/// Une variante : ses fonctions, son vecteur officiel, la taille de son sel (0 = éphémère).
struct Variante {
    nom: &'static str,
    keygen: Keygen,
    encaps: Encaps,
    decaps: Decaps,
    kat: &'static str,
    sel: usize,
}

macro_rules! v {
    ($nom:literal, $k:ident, $e:ident, $d:ident, $kat:literal, $sel:literal) => {
        Variante { nom: $nom, keygen: $k, encaps: $e, decaps: $d, kat: include_str!($kat), sel: $sel }
    };
}

fn variantes() -> Vec<Variante> {
    vec![
        v!("FrodoKEM-640-AES", harness_frodo640aes_keygen, harness_frodo640aes_encaps, harness_frodo640aes_decaps, "data/frodo-19888.rsp", 32),
        v!("FrodoKEM-976-AES", harness_frodo976aes_keygen, harness_frodo976aes_encaps, harness_frodo976aes_decaps, "data/frodo-31296.rsp", 48),
        v!("FrodoKEM-1344-AES", harness_frodo1344aes_keygen, harness_frodo1344aes_encaps, harness_frodo1344aes_decaps, "data/frodo-43088.rsp", 64),
        v!("FrodoKEM-640-SHAKE", harness_frodo640shake_keygen, harness_frodo640shake_encaps, harness_frodo640shake_decaps, "data/frodo-19888_shake.rsp", 32),
        v!("FrodoKEM-976-SHAKE", harness_frodo976shake_keygen, harness_frodo976shake_encaps, harness_frodo976shake_decaps, "data/frodo-31296_shake.rsp", 48),
        v!("FrodoKEM-1344-SHAKE", harness_frodo1344shake_keygen, harness_frodo1344shake_encaps, harness_frodo1344shake_decaps, "data/frodo-43088_shake.rsp", 64),
        v!("eFrodoKEM-640-AES", harness_efrodo640aes_keygen, harness_efrodo640aes_encaps, harness_efrodo640aes_decaps, "data/efrodo-19888.rsp", 0),
        v!("eFrodoKEM-976-AES", harness_efrodo976aes_keygen, harness_efrodo976aes_encaps, harness_efrodo976aes_decaps, "data/efrodo-31296.rsp", 0),
        v!("eFrodoKEM-1344-AES", harness_efrodo1344aes_keygen, harness_efrodo1344aes_encaps, harness_efrodo1344aes_decaps, "data/efrodo-43088.rsp", 0),
        v!("eFrodoKEM-640-SHAKE", harness_efrodo640shake_keygen, harness_efrodo640shake_encaps, harness_efrodo640shake_decaps, "data/efrodo-19888_shake.rsp", 0),
        v!("eFrodoKEM-976-SHAKE", harness_efrodo976shake_keygen, harness_efrodo976shake_encaps, harness_efrodo976shake_decaps, "data/efrodo-31296_shake.rsp", 0),
        v!("eFrodoKEM-1344-SHAKE", harness_efrodo1344shake_keygen, harness_efrodo1344shake_encaps, harness_efrodo1344shake_decaps, "data/efrodo-43088_shake.rsp", 0),
    ]
}

/// Décodage hexadécimal minimal (majuscules ou minuscules), sans dépendance.
fn hex(texte: &str) -> Vec<u8> {
    let texte = texte.trim();
    (0..texte.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&texte[i..i + 2], 16).expect("hexadécimal invalide"))
        .collect()
}

/// Valeur d'un champ (`sk = …`) du vecteur officiel, décodée.
fn champ(kat: &str, nom: &str) -> Vec<u8> {
    let prefixe = format!("{nom} = ");
    hex(kat.lines().find_map(|l| l.trim().strip_prefix(prefixe.as_str())).expect("champ absent"))
}

/// Tampons de travail, assez grands pour FrodoKEM-1344 (sur le tas : 86 Ko au total).
fn tampons() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (vec![0u8; EK_MAX], vec![0u8; DK_MAX], vec![0u8; CT_MAX])
}

/// Aller-retour sur les 12 variantes, avec les tailles du vecteur officiel.
#[test]
fn aller_retour_douze_variantes() {
    for v in variantes() {
        let (pk, sk, ct_ref, ss_ref) = (champ(v.kat, "pk"), champ(v.kat, "sk"), champ(v.kat, "ct"), champ(v.kat, "ss"));
        let (mut ek, mut dk, mut ct) = tampons();
        let n_ek = (v.keygen)(&[7u8; 32], &mut ek, &mut dk);
        assert_eq!(n_ek, pk.len(), "{} : taille de clé publique", v.nom);

        // Le message µ a la taille du secret partagé (16, 24 ou 32 octets).
        let mu = vec![42u8; ss_ref.len()];
        let mut ss = [0u8; 32];
        let n_ct = (v.encaps)(&ek[..n_ek], &mu, &vec![5u8; v.sel], &mut ct, &mut ss);
        assert_eq!(n_ct, ct_ref.len(), "{} : taille de chiffré", v.nom);

        let mut ss_recu = [0u8; 32];
        let n_ss = (v.decaps)(&dk[..sk.len()], &ct[..n_ct], &mut ss_recu);
        assert_eq!(n_ss, ss_ref.len(), "{} : taille du secret partagé", v.nom);
        assert_eq!(ss[..n_ss], ss_recu[..n_ss], "{} : decaps doit retrouver le secret partagé", v.nom);
    }
}

/// Déterminisme : même graine et mêmes entrées => mêmes octets ; autre graine => autre clé.
#[test]
fn deterministe() {
    let v = &variantes()[3];
    let mut sorties = Vec::new();
    for _ in 0..2 {
        let (mut ek, mut dk, mut ct) = tampons();
        let n_ek = (v.keygen)(&[3u8; 32], &mut ek, &mut dk);
        let mut ss = [0u8; 32];
        let n_ct = (v.encaps)(&ek[..n_ek], &[9u8; 16], &[1u8; 32], &mut ct, &mut ss);
        sorties.push((ek[..n_ek].to_vec(), dk.clone(), ct[..n_ct].to_vec(), ss));
    }
    assert_eq!(sorties[0], sorties[1]);
    let (mut ek, mut dk, _) = tampons();
    let n_ek = (v.keygen)(&[4u8; 32], &mut ek, &mut dk);
    assert_ne!(ek[..n_ek], sorties[0].0[..]);
}

/// Rejet implicite : un chiffré abîmé donne un AUTRE secret, sans erreur.
#[test]
fn rejet_implicite() {
    for v in variantes() {
        let n_dk = champ(v.kat, "sk").len();
        let n_ss = champ(v.kat, "ss").len();
        let (mut ek, mut dk, mut ct) = tampons();
        let n_ek = (v.keygen)(&[1u8; 32], &mut ek, &mut dk);
        let mut ss = [0u8; 32];
        let n_ct = (v.encaps)(&ek[..n_ek], &vec![9u8; n_ss], &vec![0u8; v.sel], &mut ct, &mut ss);
        ct[0] ^= 1;
        let mut ss_faux = [0u8; 32];
        assert_eq!((v.decaps)(&dk[..n_dk], &ct[..n_ct], &mut ss_faux), n_ss);
        assert_ne!(ss[..n_ss], ss_faux[..n_ss], "{} : un chiffré abîmé ne doit pas donner le même secret", v.nom);
    }
}

/// Entrées invalides : refusées proprement (0), sans panique.
#[test]
fn entrees_invalides() {
    let v = &variantes()[3]; // FrodoKEM-640-SHAKE
    let (mut ek, mut dk, mut ct) = tampons();
    let n_ek = (v.keygen)(&[0u8; 32], &mut ek, &mut dk);
    let mut ss = [0u8; 32];
    assert_eq!((v.encaps)(&[0u8; 10], &[0u8; 16], &[0u8; 32], &mut ct, &mut ss), 0, "clé publique trop courte");
    assert_eq!((v.encaps)(&ek[..n_ek], &[0u8; 15], &[0u8; 32], &mut ct, &mut ss), 0, "message de mauvaise taille");
    assert_eq!((v.decaps)(&[0u8; 10], &ct[..9752], &mut ss), 0, "clé privée trop courte");
    assert_eq!((v.decaps)(&dk[..19888], &[0u8; 10], &mut ss), 0, "chiffré trop court");
    let mut petit = [0u8; 100];
    assert_eq!((v.keygen)(&[0u8; 32], &mut petit, &mut dk), 0, "tampon de sortie trop petit");
}

/// Sel de mauvaise taille : frodo-kem 0.1.0 PANIQUE (`assert_eq!(salt.len(), …)` dans
/// hazmat/traits.rs:222, comportement documenté : « the message and salt must be of the correct
/// length »). La 0.2.0 du dépôt renvoie `Error::InvalidSaltLength` : le harness renvoie alors 0.
/// Ce n'est pas une fuite (le sel est public), juste de la robustesse ; déjà corrigé sur `master`.
#[test]
fn sel_de_mauvaise_taille() {
    let v = &variantes()[3]; // FrodoKEM-640-SHAKE
    let (mut ek, mut dk, mut ct) = tampons();
    let n_ek = (v.keygen)(&[0u8; 32], &mut ek, &mut dk);
    let resultat = std::panic::catch_unwind(move || {
        let mut ss = [0u8; 32];
        (v.encaps)(&ek[..n_ek], &[0u8; 16], &[0u8; 31], &mut ct, &mut ss)
    });
    match env!("CARGO_PKG_NAME") {
        "harness-frodo" => assert!(resultat.is_err(), "0.1.0 : la panique documentée a disparu ?"),
        _ => assert_eq!(resultat.ok(), Some(0), "0.2.0 : un sel de mauvaise taille doit être refusé (0)"),
    }
}

/// Vecteurs officiels (référence indépendante) : decaps(sk, ct) = ss pour les 12 variantes.
#[test]
fn vecteurs_officiels() {
    for v in variantes() {
        let (sk, ct, ss) = (champ(v.kat, "sk"), champ(v.kat, "ct"), champ(v.kat, "ss"));
        let mut ss_recu = [0u8; 32];
        assert_eq!((v.decaps)(&sk, &ct, &mut ss_recu), ss.len(), "{} : decaps", v.nom);
        assert_eq!(ss_recu[..ss.len()], ss[..], "{} : secret partagé différent de la référence", v.nom);
    }
}
