//! Les vecteurs de test de l'annexe du brouillon (`brouillon/draft-drip-tesla-frame-00.md`)
//! sont ceux que produit cette implémentation : chaque bloc `~~~ test-vector <nom>` du
//! brouillon est relu et comparé.
//!
//! Pour réécrire les blocs après un changement voulu du format :
//! `AFFICHER_VECTEURS=1 cargo test --test vecteur -- --nocapture`.

use ed25519_dalek::SigningKey;
use rid_drip::emission::basic_id_drip;
use rid_drip::{TAILLE_DET, dans_la_fenetre};
use rid_hybride::{empreinte, paquet_hybride, verifier_paquet};
use rid_trames::message::Position;
use tesla_rid::chaine::{Chaine, cle_de_mac};
use tesla_rid::emetteur::Emetteur;
use tesla_rid::etiquette::calculer;

const DET: [u8; TAILLE_DET] = *b"DET-TESLA-FRAME1";
/// 2026-12-08T10:00:00Z : en millisecondes depuis 1970 (TESLA), en secondes depuis 2019 (F3411).
const T0_MS: u64 = 1_796_724_000_000;
const T0_S: u32 = 250_423_200;
const GRAINE_CHAINE: [u8; 16] = [0x09; 16];
const N: u32 = 30;
const D: u32 = 2;
const DUREE_MS: u32 = 1000;
const I: u32 = 5;
const VALIDITE_S: u32 = 120;

/// Les vecteurs, dans l'ordre de l'annexe.
fn vecteurs() -> Vec<(&'static str, Vec<u8>)> {
    let cle = SigningKey::from_bytes(&[0x11; 32]);
    let emetteur = Emetteur::nouveau(
        GRAINE_CHAINE,
        basic_id_drip(&DET).identifiant,
        T0_MS,
        DUREE_MS,
        N,
        D,
    );
    let chaine = Chaine::nouvelle(GRAINE_CHAINE, N);
    let basic_id = basic_id_drip(&DET).encoder();
    let location = Position {
        statut: 2,
        latitude: 488_566_000,
        longitude: 23_522_000,
        ..Position::default()
    }
    .encoder();
    let t = T0_S + I; // émis à T0 + 5,1 s
    let (m, n) = paquet_hybride(
        &cle,
        &DET,
        t,
        t + VALIDITE_S,
        t,
        &basic_id,
        &location,
        &emetteur,
        I,
    )
    .unwrap();
    let paquet = &m[..n];
    let f = verifier_paquet(&cle.verifying_key(), paquet).unwrap();
    assert!(dans_la_fenetre(&f.preuve, t));

    let mut couverts = basic_id.to_vec();
    couverts.extend_from_slice(&location);
    let k_i = chaine.cle(I).unwrap();
    let k_mac = cle_de_mac(&k_i);
    // Ce que le Frame contient doit être ce que la spécification dit de calculer.
    assert_eq!(f.bloc.etiquette, calculer(&k_mac, I, &couverts));
    assert_eq!(f.bloc.cle_revelee, chaine.cle(I - D).unwrap());

    // Les 6 messages Authentication, entiers (25 octets chacun).
    let pages = paquet[2..].as_flattened().to_vec();
    vec![
        ("ed25519-private", [0x11; 32].to_vec()),
        ("ed25519-public", cle.verifying_key().to_bytes().to_vec()),
        ("det", DET.to_vec()),
        ("tesla-k0", emetteur.parametres().engagement.to_vec()),
        ("tesla-ki", k_i.to_vec()),
        ("tesla-kmac", k_mac.to_vec()),
        ("covered", couverts.clone()),
        ("digest", empreinte(&couverts).to_vec()),
        ("block", f.bloc.encoder().to_vec()),
        ("pages", pages),
    ]
}

fn hex(octets: &[u8]) -> String {
    octets
        .chunks(16)
        .map(|ligne| {
            ligne
                .iter()
                .map(|o| format!("{o:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Les blocs `~~~ test-vector <nom>` du brouillon, décodés.
fn blocs_du_brouillon() -> Vec<(String, Vec<u8>)> {
    let chemin = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../brouillon/draft-drip-tesla-frame-00.md"
    );
    let texte = std::fs::read_to_string(chemin).expect("le brouillon");
    let mut blocs = Vec::new();
    let mut courant: Option<(String, Vec<u8>)> = None;
    for ligne in texte.lines() {
        if let Some(nom) = ligne.strip_prefix("~~~ test-vector ") {
            courant = Some((nom.trim().to_string(), Vec::new()));
        } else if ligne.trim() == "~~~" {
            blocs.extend(courant.take());
        } else if let Some((_, octets)) = courant.as_mut() {
            for mot in ligne.split_whitespace() {
                octets.push(u8::from_str_radix(mot, 16).expect("hexadécimal"));
            }
        }
    }
    blocs
}

#[test]
fn vecteurs_du_brouillon() {
    let attendus = vecteurs();
    if std::env::var_os("AFFICHER_VECTEURS").is_some() {
        for (nom, octets) in &attendus {
            println!("~~~ test-vector {nom}\n{}\n~~~\n", hex(octets));
        }
    }
    let lus = blocs_du_brouillon();
    let noms: Vec<_> = lus.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        noms,
        attendus.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        "les blocs du brouillon"
    );
    for ((nom, lu), (_, attendu)) in lus.iter().zip(&attendus) {
        assert_eq!(lu, attendu, "bloc {nom}");
    }
}
