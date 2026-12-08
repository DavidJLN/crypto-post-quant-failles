//! Le format *Frame* de DRIP (RFC 9575, §4.5) : SAM Type 0x04, puis la structure « UA-Signed
//! Evidence » (§4.1) dont l'*Evidence* commence par le *Frame Type*.

use ed25519_dalek::{Signature, SigningKey, Verifier};
use rid_drip::{
    ErreurDrip, FRAME_DONNEES_MAX, SAM_FRAME, TAILLE_DET, TAILLE_FRAME_VIDE, signer_frame,
    verifier_frame,
};

const DET: [u8; TAILLE_DET] = *b"DET-TEST-FRAME01";

fn cle() -> SigningKey {
    SigningKey::from_bytes(&[3; 32])
}

#[test]
fn tailles_de_la_rfc() {
    // SAM Type + VNB + VNA + Frame Type + DET + signature = 90 octets ; 111 octets de données
    // au plus (§4.5), soit 201 octets en tout, la limite d'une charge (§3.2.4.2).
    assert_eq!(SAM_FRAME, 0x04);
    assert_eq!(TAILLE_FRAME_VIDE, 90);
    assert_eq!(FRAME_DONNEES_MAX, 111);
    assert_eq!(TAILLE_FRAME_VIDE + FRAME_DONNEES_MAX, 201);
}

#[test]
fn aller_retour() {
    let donnees: Vec<u8> = (0..39).collect();
    let (octets, n) = signer_frame(&cle(), 100, 220, &DET, 0xF0, &donnees).unwrap();
    assert_eq!(n, 90 + 39);
    let (preuve, type_frame, lues) = verifier_frame(&cle().verifying_key(), &octets[..n]).unwrap();
    assert_eq!((preuve.vnb, preuve.vna, preuve.det), (100, 220, DET));
    assert_eq!(type_frame, 0xF0);
    assert_eq!(lues, &donnees[..]);
}

#[test]
fn disposition_et_signature_selon_la_figure_4() {
    // SAM Type | VNB (LE) | VNA (LE) | Frame Type | données | DET | signature, et la signature
    // porte sur VNB ‖ VNA ‖ Evidence ‖ DET, Evidence = Frame Type ‖ données.
    let donnees = [0xAB; 5];
    let (o, n) = signer_frame(&cle(), 0x0102_0304, 0x0506_0708, &DET, 0xF3, &donnees).unwrap();
    assert_eq!(n, 95);
    assert_eq!(o[0], 0x04);
    assert_eq!(o[1..5], [4, 3, 2, 1]);
    assert_eq!(o[5..9], [8, 7, 6, 5]);
    assert_eq!(o[9], 0xF3);
    assert_eq!(o[10..15], donnees);
    assert_eq!(o[15..31], DET);
    let signature = Signature::from_slice(&o[31..95]).unwrap();
    cle().verifying_key().verify(&o[1..31], &signature).unwrap();
}

#[test]
fn donnees_vides_permises_trop_longues_refusees() {
    let (_, n) = signer_frame(&cle(), 0, 1, &DET, 0xF0, &[]).unwrap();
    assert_eq!(n, 90);
    assert!(signer_frame(&cle(), 0, 1, &DET, 0xF0, &[0; 111]).is_ok());
    assert_eq!(
        signer_frame(&cle(), 0, 1, &DET, 0xF0, &[0; 112]).err(),
        Some(ErreurDrip::Format)
    );
}

#[test]
fn chaque_octet_modifie_est_refuse() {
    let (o, n) = signer_frame(&cle(), 100, 220, &DET, 0xF0, &[7; 39]).unwrap();
    let vk = cle().verifying_key();
    // Le SAM Type : ce n'est plus un Frame.
    let mut f = o[..n].to_vec();
    f[0] = 0x02;
    assert_eq!(
        verifier_frame(&vk, &f).err(),
        Some(ErreurDrip::SamType(0x02))
    );
    // Tout le reste : la signature ne correspond plus.
    for i in 1..n {
        let mut f = o[..n].to_vec();
        f[i] ^= 0x01;
        assert_eq!(
            verifier_frame(&vk, &f).err(),
            Some(ErreurDrip::Signature),
            "octet {i}"
        );
    }
}

#[test]
fn longueurs_impossibles_refusees() {
    let vk = cle().verifying_key();
    let (o, n) = signer_frame(&cle(), 100, 220, &DET, 0xF0, &[7; 39]).unwrap();
    assert_eq!(
        verifier_frame(&vk, &o[..89]).err(),
        Some(ErreurDrip::Format)
    );
    assert_eq!(verifier_frame(&vk, &[]).err(), Some(ErreurDrip::Format));
    // Un Wrapper étendu (89 octets) : son SAM Type est signalé avant sa longueur.
    let mut wrapper = [0u8; 89];
    wrapper[0] = 0x02;
    assert_eq!(
        verifier_frame(&vk, &wrapper).err(),
        Some(ErreurDrip::SamType(0x02))
    );
    let mut long = o[..n].to_vec();
    long.resize(202, 0);
    assert_eq!(verifier_frame(&vk, &long).err(), Some(ErreurDrip::Format));
}

#[test]
fn une_autre_cle_est_refusee() {
    let (o, n) = signer_frame(&cle(), 100, 220, &DET, 0xF0, &[7; 39]).unwrap();
    let autre = SigningKey::from_bytes(&[4; 32]).verifying_key();
    assert_eq!(
        verifier_frame(&autre, &o[..n]).err(),
        Some(ErreurDrip::Signature)
    );
}
