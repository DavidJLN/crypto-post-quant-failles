//! Tests du harness hqc-kem, écrits AVANT le harness.
//!
//! Référence indépendante : les vecteurs officiels de l'implémentation de référence HQC
//! (fichiers kat/hqc-{1,3,5}.rsp du dépôt KEMs ; on n'en garde que les 3 premiers par niveau,
//! dans tests/data). Pour chacun : decaps(sk, ct) doit redonner ss.

use harness_hqc::*;

/// Fonctions du harness pour un niveau, avec les tailles attendues (README de hqc-kem).
struct Niveau {
    nom: &'static str,
    keygen: fn(&[u8; 32], &mut [u8], &mut [u8]) -> usize,
    encaps: fn(&[u8], &[u8], &[u8; 16], &mut [u8], &mut [u8; 32]) -> usize,
    decaps: fn(&[u8], &[u8], &mut [u8; 32]) -> usize,
    ek: usize,
    dk: usize,
    ct: usize,
    /// Taille du message m (k octets).
    m: usize,
    kat: &'static str,
}

fn niveaux() -> [Niveau; 3] {
    [
        Niveau { nom: "HQC-128", keygen: harness_hqc128_keygen, encaps: harness_hqc128_encaps, decaps: harness_hqc128_decaps,
                 ek: 2241, dk: 2321, ct: 4433, m: 16, kat: include_str!("data/hqc-1-debut.rsp") },
        Niveau { nom: "HQC-192", keygen: harness_hqc192_keygen, encaps: harness_hqc192_encaps, decaps: harness_hqc192_decaps,
                 ek: 4514, dk: 4602, ct: 8978, m: 24, kat: include_str!("data/hqc-3-debut.rsp") },
        Niveau { nom: "HQC-256", keygen: harness_hqc256_keygen, encaps: harness_hqc256_encaps, decaps: harness_hqc256_decaps,
                 ek: 7237, dk: 7333, ct: 14421, m: 32, kat: include_str!("data/hqc-5-debut.rsp") },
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

/// Valeur d'un champ (`sk = …`) dans un bloc de vecteur de test.
fn champ<'a>(bloc: &'a str, nom: &str) -> &'a str {
    let prefixe = format!("{nom} = ");
    bloc.lines().find_map(|l| l.trim().strip_prefix(prefixe.as_str())).expect("champ absent")
}

/// Tampons de travail, assez grands pour HQC-256 (sur le tas : 28 Ko au total).
fn tampons() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (vec![0u8; EK_MAX], vec![0u8; DK_MAX], vec![0u8; CT_MAX])
}

/// Aller-retour sur les 3 niveaux : tailles exactes, et decaps retrouve le secret d'encaps.
#[test]
fn aller_retour_trois_niveaux() {
    for n in niveaux() {
        let (mut ek, mut dk, mut ct) = tampons();
        let n_ek = (n.keygen)(&[7u8; 32], &mut ek, &mut dk);
        assert_eq!(n_ek, n.ek, "{} : taille de clé publique", n.nom);

        let mut ss = [0u8; 32];
        let n_ct = (n.encaps)(&ek[..n_ek], &vec![42u8; n.m], &[3u8; 16], &mut ct, &mut ss);
        assert_eq!(n_ct, n.ct, "{} : taille de chiffré", n.nom);

        let mut ss_recu = [0u8; 32];
        assert_eq!((n.decaps)(&dk[..n.dk], &ct[..n_ct], &mut ss_recu), 32, "{} : decaps", n.nom);
        assert_eq!(ss, ss_recu, "{} : decaps doit retrouver le secret partagé", n.nom);
    }
}

/// Déterminisme : mêmes entrées => mêmes octets ; une autre graine => une autre clé.
#[test]
fn deterministe() {
    let n = &niveaux()[0];
    let mut sorties = Vec::new();
    for _ in 0..2 {
        let (mut ek, mut dk, mut ct) = tampons();
        let n_ek = (n.keygen)(&[3u8; 32], &mut ek, &mut dk);
        let mut ss = [0u8; 32];
        let n_ct = (n.encaps)(&ek[..n_ek], &[5u8; 16], &[6u8; 16], &mut ct, &mut ss);
        sorties.push((ek[..n_ek].to_vec(), dk[..n.dk].to_vec(), ct[..n_ct].to_vec(), ss));
    }
    assert_eq!(sorties[0], sorties[1]);
    let (mut ek, mut dk, _) = tampons();
    let n_ek = (n.keygen)(&[4u8; 32], &mut ek, &mut dk);
    assert_ne!(ek[..n_ek], sorties[0].0[..]);
}

/// Rejet implicite : un chiffré abîmé donne un AUTRE secret (dérivé de sigma), sans erreur.
#[test]
fn rejet_implicite() {
    for n in niveaux() {
        let (mut ek, mut dk, mut ct) = tampons();
        let n_ek = (n.keygen)(&[1u8; 32], &mut ek, &mut dk);
        let mut ss = [0u8; 32];
        let n_ct = (n.encaps)(&ek[..n_ek], &vec![9u8; n.m], &[0u8; 16], &mut ct, &mut ss);
        ct[0] ^= 1;
        let mut ss_faux = [0u8; 32];
        assert_eq!((n.decaps)(&dk[..n.dk], &ct[..n_ct], &mut ss_faux), 32);
        assert_ne!(ss, ss_faux, "{} : un chiffré abîmé ne doit pas donner le même secret", n.nom);
    }
}

/// Entrées de mauvaise taille : refusées proprement (0), sans panique.
#[test]
fn tailles_invalides() {
    let n = &niveaux()[0];
    let (mut ek, mut dk, mut ct) = tampons();
    let n_ek = (n.keygen)(&[0u8; 32], &mut ek, &mut dk);
    let mut ss = [0u8; 32];
    assert_eq!((n.encaps)(&[0u8; 10], &[0u8; 16], &[0u8; 16], &mut ct, &mut ss), 0, "clé publique trop courte");
    assert_eq!((n.encaps)(&ek[..n_ek], &[0u8; 15], &[0u8; 16], &mut ct, &mut ss), 0, "message de mauvaise taille");
    assert_eq!((n.decaps)(&[0u8; 10], &ct[..n.ct], &mut ss), 0, "clé privée trop courte");
    assert_eq!((n.decaps)(&dk[..n.dk], &[0u8; 10], &mut ss), 0, "chiffré trop court");
    let mut petit = [0u8; 100];
    assert_eq!((n.keygen)(&[0u8; 32], &mut petit, &mut dk), 0, "tampon de sortie trop petit");
}

/// Vecteurs officiels (référence indépendante) : decaps(sk, ct) = ss, 3 vecteurs par niveau.
#[test]
fn vecteurs_officiels() {
    for n in niveaux() {
        let blocs: Vec<&str> = n.kat.split("count = ").skip(1).collect();
        assert_eq!(blocs.len(), 3, "{} : 3 vecteurs attendus", n.nom);
        for (i, bloc) in blocs.iter().enumerate() {
            let (sk, ct, ss) = (hex(champ(bloc, "sk")), hex(champ(bloc, "ct")), hex(champ(bloc, "ss")));
            assert_eq!((sk.len(), ct.len()), (n.dk, n.ct), "{} n°{i} : tailles du fichier", n.nom);
            let mut ss_recu = [0u8; 32];
            assert_eq!((n.decaps)(&sk, &ct, &mut ss_recu), 32);
            assert_eq!(ss_recu.to_vec(), ss, "{} n°{i} : secret partagé différent de la référence", n.nom);
        }
    }
}
