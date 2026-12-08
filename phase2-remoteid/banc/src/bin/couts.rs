//! Coût de calcul du détecteur, TESLA contre DRIP (étape 2.4). Sans radio :
//!
//! ```text
//! couts [--positions 2000]
//! ```
//!
//! Mesure, sur cette machine, le temps moyen de :
//! - une position vérifiée : `Detecteur::traiter` (TESLA) sur une trame bloc, une fois l'ancrage
//!   reçu ; `DetecteurDrip::traiter` sur un paquet Basic ID + Location + Wrapper, une fois le Link
//!   reçu. Décodage du paquet compris dans les deux cas ;
//! - l'amorçage, une fois par vol : la vérification ML-DSA-44 de l'ancrage, la vérification
//!   Ed25519 du Link.
//!
//! Outil de mesure seulement : il chronomètre des fonctions déjà testées (`rid-auth`,
//! `rid-drip`, `tesla-rid`) et ne contient pas de logique propre.

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use banc::cles::paire;
use banc::drip::{DET_DRONE, cle_autorite, cle_drone, link_du_vol};
use banc::options::Options;
use rid_auth::NOMBRE_FRAGMENTS;
use rid_auth::detecteur::{Detecteur, Signal};
use rid_auth::emission::{ancrage_en_octets, trame_bloc, trame_fragment};
use rid_drip::decoder_link;
use rid_drip::detecteur::{DetecteurDrip, SignalDrip};
use rid_drip::emission::{paquet_link, paquet_position};
use rid_trames::message::{BasicId, Message, Position};
use rid_trames::pack::{TAILLE_MAX_PACK, encoder_pack};
use tesla_rid::ancrage::{TAILLE_PARAMETRES, signature_depuis_octets, signer, verifier};
use tesla_rid::emetteur::Emetteur;

const T0: u64 = 1_000_000;
const DUREE: u64 = 1000;

fn octets(messages: &[Message]) -> Vec<u8> {
    let mut sortie = [0u8; TAILLE_MAX_PACK];
    let n = encoder_pack(messages, &mut sortie).expect("au plus 9 messages");
    sortie[..n].to_vec()
}

fn position(i: u32) -> Position {
    Position {
        statut: 2,
        latitude: 488_566_000 + i as i32 * 100,
        longitude: 23_522_000,
        ..Position::default()
    }
}

/// Temps moyen d'un appel, en microsecondes.
fn moyenne_us(debut: Instant, appels: usize) -> f64 {
    debut.elapsed().as_secs_f64() * 1e6 / appels as f64
}

fn tesla(positions: u32) -> (f64, f64) {
    let basic_id = BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: *b"BANC-RID-0001\0\0\0\0\0\0\0",
    };
    let (sk, vk) = paire(1);
    let n = positions + 10;
    let emetteur = Emetteur::nouveau([7; 16], basic_id.identifiant, T0, DUREE as u32, n + 2, 2);
    let ancrage = ancrage_en_octets(emetteur.parametres(), &signer(emetteur.parametres(), &sk));

    // Amorçage : la vérification ML-DSA seule, répétée.
    let (parametres, signature) = ancrage.split_at(TAILLE_PARAMETRES);
    let signature = signature_depuis_octets(signature).expect("signature lisible");
    let repetitions = 200;
    let debut = Instant::now();
    for _ in 0..repetitions {
        black_box(verifier(black_box(parametres), &signature, &vk).is_ok());
    }
    let amorcage = moyenne_us(debut, repetitions);

    // Positions : on donne d'abord l'ancrage, puis on chronomètre les trames bloc.
    let mut det = Detecteur::<16>::nouveau(vk, 50);
    for k in 0..NOMBRE_FRAGMENTS {
        let f = trame_fragment(&basic_id, &position(0), &ancrage, k, 0).expect("fragment");
        det.traiter(T0, &octets(f.messages()), 0, &mut |_, _| {});
    }
    assert!(det.ancrage_recu());
    let blocs: Vec<(u64, Vec<u8>)> = (1..=positions)
        .map(|i| {
            let b = trame_bloc(&basic_id, &position(i), &emetteur, i, 0).expect("bloc");
            (T0 + u64::from(i) * DUREE + 100, octets(b.messages()))
        })
        .collect();
    let mut authentifies = 0;
    let debut = Instant::now();
    for (t, p) in &blocs {
        det.traiter(*t, p, 0, &mut |s, _| {
            if matches!(s, Signal::Authentifie { .. }) {
                authentifies += 1;
            }
        });
    }
    let par_position = moyenne_us(debut, blocs.len());
    // d = 2 : les deux dernières positions attendent encore leur clé.
    assert_eq!(
        authentifies,
        positions - 2,
        "toutes les positions vérifiées"
    );
    (amorcage, par_position)
}

fn drip(positions: u32) -> (f64, f64) {
    let drone = cle_drone(1);
    let t0 = 250_000_000;
    let link = link_du_vol(&drone.verifying_key(), t0);

    // Amorçage : la vérification Ed25519 du Link seule, répétée.
    let decode = decoder_link(&link).expect("Link lisible");
    let autorite = cle_autorite().verifying_key();
    let repetitions = 2000;
    let debut = Instant::now();
    for _ in 0..repetitions {
        black_box(black_box(&decode).verifier(&autorite).is_ok());
    }
    let amorcage = moyenne_us(debut, repetitions);

    // Positions : le Link d'abord, puis les paquets de position.
    let mut det = DetecteurDrip::nouveau(autorite, 1);
    let (m, n) = paquet_link(&link, t0);
    det.traiter(t0, &octets(&m[..n]), &mut |_| {});
    assert!(det.cle_recue());
    let paquets: Vec<(u32, Vec<u8>)> = (1..=positions)
        .map(|i| {
            let t = t0 + i;
            let (m, n) =
                paquet_position(&drone, &DET_DRONE, t, t + 120, t, &position(i)).expect("paquet");
            (t, octets(&m[..n]))
        })
        .collect();
    let mut authentifies = 0;
    let debut = Instant::now();
    for (t, p) in &paquets {
        det.traiter(*t, p, &mut |s| {
            if matches!(s, SignalDrip::Authentifie { .. }) {
                authentifies += 1;
            }
        });
    }
    let par_position = moyenne_us(debut, paquets.len());
    assert_eq!(authentifies, positions, "toutes les positions vérifiées");
    (amorcage, par_position)
}

fn principal() -> Result<(), String> {
    let o = Options::depuis(std::env::args().skip(1))?;
    let positions: u32 = o.nombre("positions", 2000)?;
    let (tesla_amorcage, tesla_position) = tesla(positions);
    let (drip_amorcage, drip_position) = drip(positions);
    // Lignes lues par campagnes.sh : garder ce format.
    println!("schema,amorcage_us,position_us");
    println!("tesla,{tesla_amorcage:.1},{tesla_position:.2}");
    println!("drip,{drip_amorcage:.1},{drip_position:.2}");
    Ok(())
}

fn main() -> ExitCode {
    match principal() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("couts : {e}");
            ExitCode::FAILURE
        }
    }
}
