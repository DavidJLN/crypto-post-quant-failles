//! Le détecteur DRIP du banc : un Link de l'autorité (HDA) donne la clé du drone, puis chaque
//! paquet « Basic ID + Location + Wrapper étendu » est vérifié aussitôt, sans attendre de clé.
//! Le détecteur ne connaît à l'avance que la clé publique de l'autorité.

use ed25519_dalek::SigningKey;
use rid_drip::detecteur::{DetecteurDrip, RaisonDrip, SignalDrip};
use rid_drip::emission::{basic_id_drip, paquet_link, paquet_position};
use rid_drip::{ErreurDrip, TAILLE_DET, signer_link};
use rid_trames::message::{BasicId, Message, Position};
use rid_trames::pack::{TAILLE_MAX_PACK, encoder_pack};

/// Secondes depuis 2019 (comme F3411) au début des tests.
const T0: u32 = 250_000_000;
const DET: [u8; TAILLE_DET] = *b"DET-BANC-RID-001";
const DET_HDA: [u8; TAILLE_DET] = *b"DET-HDA-BANC-001";
/// Validité d'un Wrapper : environ 2 minutes, la valeur citée par la RFC 9575 (§3.2.4.3).
const VALIDITE_S: u32 = 120;

fn cle(graine: u8) -> SigningKey {
    SigningKey::from_bytes(&[graine; 32])
}

fn position(i: u32) -> Position {
    Position {
        statut: 2,
        latitude: 488_566_000 + i as i32 * 100,
        longitude: 23_522_000,
        ..Position::default()
    }
}

fn octets(messages: &[Message]) -> Vec<u8> {
    let mut sortie = [0u8; TAILLE_MAX_PACK];
    let n = encoder_pack(messages, &mut sortie).unwrap();
    sortie[..n].to_vec()
}

/// Le Link « HDA atteste la clé du drone », signé par `autorite`.
fn link(autorite: &SigningKey) -> Vec<u8> {
    let l = signer_link(
        autorite,
        T0 - 10,
        T0 + 3600,
        &DET,
        &cle(1).verifying_key(),
        &DET_HDA,
    );
    let (m, n) = paquet_link(&l, T0);
    octets(&m[..n])
}

/// Le paquet de position de l'instant `t`, signé par le drone, valide `VALIDITE_S` secondes.
fn paquet(t: u32, i: u32) -> Vec<u8> {
    let (m, n) = paquet_position(&cle(1), &DET, t, t + VALIDITE_S, t, &position(i)).unwrap();
    octets(&m[..n])
}

fn traiter(det: &mut DetecteurDrip, t: u32, p: &[u8]) -> Vec<SignalDrip> {
    let mut vus = Vec::new();
    det.traiter(t, p, &mut |s| vus.push(s));
    vus
}

fn latitude(s: &SignalDrip) -> Option<i32> {
    match s {
        SignalDrip::Authentifie { position, .. } => Some(position.latitude),
        _ => None,
    }
}

#[test]
fn basic_id_porte_le_det() {
    // ID type 4 (Specific Session ID), puis le type de session 0x01 (DRIP), puis le DET.
    let b = basic_id_drip(&DET);
    assert_eq!(b.type_id, 4);
    assert_eq!(b.identifiant[0], 0x01);
    assert_eq!(&b.identifiant[1..17], &DET);
}

#[test]
fn paquets_de_7_et_7_messages() {
    // Position : Basic ID + Location + Wrapper étendu (5 pages). Link : 7 pages.
    let (_, n) = paquet_position(&cle(1), &DET, T0, T0 + 1, T0, &position(0)).unwrap();
    assert_eq!(n, 7);
    let l = signer_link(&cle(9), 0, 1, &DET, &cle(1).verifying_key(), &DET_HDA);
    assert_eq!(paquet_link(&l, T0).1, 7);
}

#[test]
fn vol_authentifie_des_le_link() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    // Avant le Link, le détecteur n'a pas la clé du drone.
    assert_eq!(traiter(&mut det, T0, &paquet(T0, 0)), [SignalDrip::SansCle]);
    assert!(!det.cle_recue());
    assert_eq!(
        traiter(&mut det, T0, &link(&cle(9))),
        [SignalDrip::LinkVerifie]
    );
    assert!(det.cle_recue());
    // Ensuite, chaque position est authentifiée à la réception, sans délai.
    for i in 1..=5 {
        let vus = traiter(&mut det, T0 + i, &paquet(T0 + i, i));
        assert_eq!(vus.len(), 1);
        assert_eq!(latitude(&vus[0]), Some(position(i).latitude));
    }
}

#[test]
fn link_d_une_autre_autorite_refuse() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    assert_eq!(
        traiter(&mut det, T0, &link(&cle(8))),
        [SignalDrip::LinkRefuse(ErreurDrip::Signature)]
    );
    assert_eq!(
        traiter(&mut det, T0 + 1, &paquet(T0 + 1, 1)),
        [SignalDrip::SansCle]
    );
}

#[test]
fn link_hors_de_sa_validite_refuse() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    assert_eq!(
        traiter(&mut det, T0 + 3601, &link(&cle(9))),
        [SignalDrip::LinkHorsFenetre]
    );
    assert!(!det.cle_recue());
}

#[test]
fn position_modifiee_refusee() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    traiter(&mut det, T0, &link(&cle(9)));
    let mut p = paquet(T0 + 1, 1);
    // Le paquet : en-tête de 3 octets, Basic ID (25), puis la Location : on touche la latitude.
    p[3 + 25 + 5] ^= 1;
    assert_eq!(
        traiter(&mut det, T0 + 1, &p),
        [SignalDrip::Rejete(RaisonDrip::Signature)]
    );
}

#[test]
fn rejeu_accepte_dans_la_fenetre_refuse_apres() {
    // Propriété de DRIP (RFC 9575, §9.1) : un paquet rejoué pendant sa validité est accepté.
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    traiter(&mut det, T0, &link(&cle(9)));
    let p = paquet(T0 + 1, 1);
    let vus = traiter(&mut det, T0 + 61, &p);
    assert_eq!(latitude(&vus[0]), Some(position(1).latitude));
    assert_eq!(
        traiter(&mut det, T0 + 1 + VALIDITE_S + 1, &p),
        [SignalDrip::Rejete(RaisonDrip::HorsFenetre)]
    );
}

#[test]
fn tolerance_d_horloge() {
    // Horloge du détecteur en avance de 2 s : refusé sans tolérance, accepté avec 2 s.
    let p = paquet(T0 + 1, 1);
    let mut strict = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    traiter(&mut strict, T0, &link(&cle(9)));
    assert_eq!(
        traiter(&mut strict, T0 + 1 + VALIDITE_S + 2, &p),
        [SignalDrip::Rejete(RaisonDrip::HorsFenetre)]
    );
    let mut tolerant = DetecteurDrip::nouveau(cle(9).verifying_key(), 2);
    traiter(&mut tolerant, T0, &link(&cle(9)));
    assert_eq!(
        latitude(&traiter(&mut tolerant, T0 + 1 + VALIDITE_S + 2, &p)[0]),
        Some(position(1).latitude)
    );
}

#[test]
fn usurpateur_sans_authentification() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    traiter(&mut det, T0, &link(&cle(9)));
    let p = octets(&[basic_id_drip(&DET).encoder(), position(3).encoder()]);
    let vus = traiter(&mut det, T0 + 1, &p);
    assert!(matches!(vus[..], [SignalDrip::NonAuthentifie { .. }]));
}

#[test]
fn autre_identifiant_signale() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    traiter(&mut det, T0, &link(&cle(9)));
    // Signé par la bonne clé, mais pour un autre DET que celui du Link.
    let autre = *b"DET-AUTRE-DRONE!";
    let (m, n) = paquet_position(&cle(1), &autre, T0, T0 + 120, T0, &position(1)).unwrap();
    let vus = traiter(&mut det, T0 + 1, &octets(&m[..n]));
    assert!(matches!(vus[..], [SignalDrip::AutreIdentifiant { .. }]));
    // Bon Wrapper, mais un Basic ID qui annonce un autre identifiant : la signature, qui couvre
    // le Basic ID, échoue.
    let (mut m, n) = paquet_position(&cle(1), &DET, T0, T0 + 120, T0, &position(1)).unwrap();
    m[0] = BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: *b"NUMERO-DE-SERIE-0001",
    }
    .encoder();
    assert_eq!(
        traiter(&mut det, T0 + 1, &octets(&m[..n])),
        [SignalDrip::Rejete(RaisonDrip::Signature)]
    );
}

#[test]
fn paquets_malformes() {
    let mut det = DetecteurDrip::nouveau(cle(9).verifying_key(), 0);
    assert_eq!(traiter(&mut det, T0, &[1, 2, 3]), [SignalDrip::Malforme]);
    // Il manque une page au Wrapper.
    let (m, n) = paquet_position(&cle(1), &DET, T0, T0 + 120, T0, &position(1)).unwrap();
    assert_eq!(
        traiter(&mut det, T0, &octets(&m[..n - 1])),
        [SignalDrip::Malforme]
    );
}
