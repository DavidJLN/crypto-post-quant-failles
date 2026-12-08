//! DRIP (RFC 9575) : vecteurs de l'annexe B.2.1, puis aller-retour signature → pages →
//! vérification pour les deux formats dont le banc a besoin (Link et Wrapper étendu).

use ed25519_dalek::{SigningKey, VerifyingKey};
use rid_drip::{
    ErreurDrip, Preuve, SAM_LINK, SAM_WRAPPER, TAILLE_DET, TAILLE_LINK, TAILLE_WRAPPER_ETENDU,
    TYPE_AUTH_SAM, dans_la_fenetre, decoder_link, signer_link, signer_wrapper_etendu,
    verifier_wrapper,
};
use rid_trames::auth::{PageAuth, Reassembleur, paginer};
use rid_trames::message::Message;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn message(s: &str) -> Message {
    hex(s).try_into().unwrap()
}

/// Recolle une charge d'authentification à partir de ses pages (messages de 25 octets).
fn recoller(pages: &[&str]) -> Vec<u8> {
    let mut r = Reassembleur::new();
    let mut charge = None;
    for p in pages {
        let page = PageAuth::decoder(&message(p)).unwrap();
        assert_eq!(page.type_auth, TYPE_AUTH_SAM);
        charge = r.ajouter(&page);
    }
    charge.expect("charge complète").octets().to_vec()
}

// --- Vecteurs de la RFC 9575, annexe B.2.1 ---

/// La clé publique (HI) du drone de l'exemple, et son DET (2001:3f:fe00:105:a29b:3ff4:2226:c04e).
const HI: &str = "b5fef530d450dedb59ebafa18b00d7f5ed0ac08a81975034297bea2b00041813";
const DET: &str = "2001003ffe000105a29b3ff42226c04e";
/// Location/Vector et System de l'exemple : ce que signe le Wrapper.
const LOCATION: &str = "12000000000000000000000000000000000000000060220000";
const SYSTEME: &str = "420000000000000000000100000000000000000010ea510900";

/// Le Wrapper de l'exemple, en 8 pages (7 de données, la 8e de correction d'erreurs).
const WRAPPER_RFC: [&str; 8] = [
    "2250078b10ea510902e0dd7c6560115e671200000000000000",
    "22510000000000000000000000000060220000420000000000",
    "2252000000000100000000000000000010ea5109002001003f",
    "2253fe000105a29b3ff42226c04ef0ecad581a030ca790152a",
    "22542f08df5762a463e24a742d1c530ec977bbe0d113697e2b",
    "2255b909d6c7557bdaf1227ce86154b030daadda4a6b8474de",
    "22569a62f6c375020826000000000000000000000000000000",
    "2257f5e8eebcb04f8c2197526053e66c010d5d7297ff7c1fe0",
];

/// Le Link de l'exemple (BE: HDA, UA), en 8 pages.
const LINK_RFC: [&str; 8] = [
    "2250078910ea510904314b8564b17e66662001003ffe000105",
    "2251a29b3ff42226c04eb5fef530d450dedb59ebafa18b00d7",
    "2252f5ed0ac08a81975034297bea2b000418132001003ffe00",
    "22530105b82bf1c99d87273103fc83f6ecd9b91842f205c222",
    "2254dd71d8e165ad18ca91daf9299a73eec850c756a7e9be46",
    "2255f51dddfa0f09db7bfdde14eec07c7a6dd1061c1d5ace94",
    "2256d9ad97940d280000000000000000000000000000000000",
    "2257a03b0f7a6feb0d198167045058cfc49f73129917024d22",
];

fn hi_rfc() -> VerifyingKey {
    VerifyingKey::from_bytes(&hex(HI).try_into().unwrap()).unwrap()
}

#[test]
fn wrapper_de_la_rfc_verifie_avec_la_cle_de_l_exemple() {
    let charge = recoller(&WRAPPER_RFC);
    assert_eq!(charge.len(), 139); // SAM 1 + VNB 4 + VNA 4 + 2 messages 50 + DET 16 + signature 64
    assert_eq!(charge[0], SAM_WRAPPER);
    let preuve = verifier_wrapper(&hi_rfc(), &charge, &[]).expect("signature de la RFC valide");
    assert_eq!(
        preuve,
        Preuve {
            // Lus tels quels. Comptés depuis 1970, ils donnent le 15/12/2023 23:14:40 et un an
            // plus tard ; depuis 2019, comme l'exige le §3.2.4.3, ce serait en 2072.
            vnb: 1_702_682_080,
            vna: 1_734_218_080,
            det: hex(DET).try_into().unwrap(),
        }
    );
    // Les messages signés sont bien la Location et le System de l'exemple.
    assert_eq!(&charge[9..34], hex(LOCATION).as_slice());
    assert_eq!(&charge[34..59], hex(SYSTEME).as_slice());
}

#[test]
fn wrapper_de_la_rfc_modifie_refuse() {
    let mut charge = recoller(&WRAPPER_RFC);
    charge[9 + 5] ^= 1; // un bit de la Location signée
    assert_eq!(
        verifier_wrapper(&hi_rfc(), &charge, &[]),
        Err(ErreurDrip::Signature)
    );
}

#[test]
fn link_de_la_rfc_porte_un_sam_type_0x04_au_lieu_de_0x01() {
    // Écart relevé dans l'exemple : le Link y est marqué 0x04 (Frame). Une fois corrigé, ses
    // champs sont bien ceux du drone de l'exemple. (La clé du parent n'est pas donnée : sa
    // signature ne peut pas être vérifiée.)
    let mut charge = recoller(&LINK_RFC);
    assert_eq!(charge.len(), TAILLE_LINK);
    assert_eq!(decoder_link(&charge), Err(ErreurDrip::SamType(0x04)));
    charge[0] = SAM_LINK;
    let link = decoder_link(&charge).unwrap();
    assert_eq!(link.det_enfant, <[u8; 16]>::try_from(hex(DET)).unwrap());
    assert_eq!(link.hi_enfant, <[u8; 32]>::try_from(hex(HI)).unwrap());
    assert_eq!(
        link.det_parent,
        <[u8; 16]>::try_from(hex("2001003ffe000105b82bf1c99d872731")).unwrap()
    );
}

// --- Aller-retour : ce que le banc émettra ---

const DET_BANC: [u8; TAILLE_DET] = *b"DET-BANC-RID-001";

fn cle(graine: u8) -> SigningKey {
    SigningKey::from_bytes(&[graine; 32])
}

fn basic_id() -> Message {
    let mut m = [0u8; 25];
    m[0] = 0x02;
    m[1] = 0x40;
    m
}

fn location(lat: u8) -> Message {
    let mut m = [0u8; 25];
    m[0] = 0x12;
    m[5] = lat;
    m
}

#[test]
fn wrapper_etendu_signe_les_messages_du_paquet() {
    let drone = cle(1);
    let pack = [basic_id(), location(7)];
    let w = signer_wrapper_etendu(&drone, 100, 220, &DET_BANC, &pack).unwrap();
    assert_eq!(w.len(), TAILLE_WRAPPER_ETENDU);
    // 89 octets : 5 pages (RFC 9575, tableau 5, ligne « 0 message »). Avec le Basic ID et la
    // Location, le paquet fait 7 messages sur 9.
    assert_eq!(paginer(TYPE_AUTH_SAM, 0, &w).unwrap().len(), 5);
    let attendu = Preuve {
        vnb: 100,
        vna: 220,
        det: DET_BANC,
    };
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &w, &pack),
        Ok(attendu)
    );
    // Ordre des messages dans le paquet indifférent : on les range par type.
    let desordre = [location(7), basic_id()];
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &w, &desordre),
        Ok(attendu)
    );
}

#[test]
fn wrapper_etendu_refuse_position_modifiee_ou_autre_cle() {
    let drone = cle(1);
    let w = signer_wrapper_etendu(&drone, 100, 220, &DET_BANC, &[basic_id(), location(7)]).unwrap();
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &w, &[basic_id(), location(8)]),
        Err(ErreurDrip::Signature)
    );
    assert_eq!(
        verifier_wrapper(&cle(2).verifying_key(), &w, &[basic_id(), location(7)]),
        Err(ErreurDrip::Signature)
    );
}

#[test]
fn wrapper_mal_forme_refuse() {
    let drone = cle(1);
    // Plus de 4 messages à signer : refusé à la signature comme à la vérification.
    let cinq = [basic_id(); 5];
    assert_eq!(
        signer_wrapper_etendu(&drone, 0, 1, &DET_BANC, &cinq),
        Err(ErreurDrip::Format)
    );
    let w = signer_wrapper_etendu(&drone, 0, 1, &DET_BANC, &[basic_id()]).unwrap();
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &w, &cinq),
        Err(ErreurDrip::Format)
    );
    // Longueur entre VNA et DET qui n'est pas un multiple de 25 (RFC 9575, figure 6).
    let mut long = w.to_vec();
    long.insert(9, 0);
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &long, &[basic_id()]),
        Err(ErreurDrip::Format)
    );
    // Mauvais SAM Type, charge trop courte.
    let mut autre = w;
    autre[0] = SAM_LINK;
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &autre, &[basic_id()]),
        Err(ErreurDrip::SamType(SAM_LINK))
    );
    assert_eq!(
        verifier_wrapper(&drone.verifying_key(), &w[..50], &[basic_id()]),
        Err(ErreurDrip::Format)
    );
}

#[test]
fn link_signe_par_le_parent_verifie() {
    let hda = cle(9);
    let drone = cle(1);
    let det_hda = *b"DET-HDA-BANC-001";
    let l = signer_link(&hda, 50, 5000, &DET_BANC, &drone.verifying_key(), &det_hda);
    assert_eq!(l.len(), TAILLE_LINK);
    assert_eq!(paginer(TYPE_AUTH_SAM, 0, &l).unwrap().len(), 7); // RFC 9575, annexe B.1
    let link = decoder_link(&l).unwrap();
    assert_eq!(link.verifier(&hda.verifying_key()), Ok(()));
    assert_eq!(link.vnb, 50);
    assert_eq!(link.vna, 5000);
    assert_eq!(link.det_enfant, DET_BANC);
    assert_eq!(link.det_parent, det_hda);
    assert_eq!(link.cle_enfant(), Ok(drone.verifying_key()));
    // Signé par un autre que le parent : refusé.
    assert_eq!(
        link.verifier(&cle(8).verifying_key()),
        Err(ErreurDrip::Signature)
    );
}

#[test]
fn fenetre_de_validite() {
    let p = Preuve {
        vnb: 100,
        vna: 220,
        det: DET_BANC,
    };
    assert!(!dans_la_fenetre(&p, 99));
    assert!(dans_la_fenetre(&p, 100));
    assert!(dans_la_fenetre(&p, 220));
    assert!(!dans_la_fenetre(&p, 221));
}
