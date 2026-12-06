//! Tests du « bloc TESLA » : les octets ajoutés aux messages Remote ID à chaque intervalle.
//!
//! Disposition (31 octets, tient dans 2 pages d'authentification F3411 = 40 octets utiles) :
//!   octet 0       : version du format (1)
//!   octets 1..5   : numéro d'intervalle i (gros-boutiste)
//!   octets 5..15  : étiquette (MAC tronqué) des messages de l'intervalle i
//!   octets 15..31 : clé révélée K_(i-d)

use tesla_rid::format::{Bloc, ErreurFormat, TAILLE_BLOC, VERSION};

fn exemple() -> Bloc {
    Bloc {
        intervalle: 0x0102_0304,
        etiquette: [0xAA; 10],
        cle_revelee: [0x55; 16],
    }
}

#[test]
fn taille_du_bloc() {
    assert_eq!(TAILLE_BLOC, 31);
    // 2 pages d'authentification F3411 : 17 + 23 = 40 octets utiles. Vérifié à la COMPILATION
    // (`const`) : si le format grossit trop, le test ne compile même plus.
    const _: () = assert!(TAILLE_BLOC <= 17 + 23);
}

#[test]
fn disposition_des_octets() {
    let o = exemple().encoder();
    assert_eq!(o[0], VERSION);
    assert_eq!(&o[1..5], &[1, 2, 3, 4]);
    assert_eq!(&o[5..15], &[0xAA; 10]);
    assert_eq!(&o[15..31], &[0x55; 16]);
}

#[test]
fn aller_retour() {
    let b = exemple();
    assert_eq!(Bloc::decoder(&b.encoder()), Ok(b));
}

#[test]
fn mauvaise_taille_refusee() {
    let o = exemple().encoder();
    assert_eq!(Bloc::decoder(&o[..30]), Err(ErreurFormat::MauvaiseTaille));
    let mut long = [0u8; 32];
    long[..31].copy_from_slice(&o);
    assert_eq!(Bloc::decoder(&long), Err(ErreurFormat::MauvaiseTaille));
}

#[test]
fn version_inconnue_refusee() {
    let mut o = exemple().encoder();
    o[0] = 2;
    assert_eq!(Bloc::decoder(&o), Err(ErreurFormat::VersionInconnue(2)));
}
