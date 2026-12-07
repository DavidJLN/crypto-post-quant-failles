//! rid-trames contre la référence opendroneid-core-c : mêmes octets, dans les deux sens.
//!
//! Méthode : pour chaque type de message, la référence encode des valeurs physiques ; on vérifie
//! que notre décodage puis ré-encodage redonne exactement ses octets, et que nos conversions en
//! unités physiques donnent les mêmes valeurs que son décodeur. Pour le paquet et le beacon, c'est
//! l'inverse : on encode, et la référence doit relire et ré-encoder à l'identique.

use oracle_odid::Physique;
use rid_trames::auth::paginer;
use rid_trames::beacon::{ParametresBeacon, construire_beacon, extraire};
use rid_trames::message::{BasicId, Message, Position};
use rid_trames::pack::encoder_pack;

const ID: [u8; 20] = *b"C5-LAB-TEST-0001\0\0\0\0";

fn basic_id() -> BasicId {
    BasicId {
        type_aeronef: 2, // multirotor
        type_id: 1,      // numéro de série
        identifiant: ID,
    }
}

/// Des positions variées : cas courant, vitesse au-delà de 63,75 m/s et cap vers l'ouest,
/// tout « inconnu », hémisphère sud et ouest.
fn positions() -> Vec<Physique> {
    let base = Physique {
        statut: 2.0,
        direction: 45.0,
        vitesse_h: 12.5,
        vitesse_v: -2.5,
        latitude: 48.8566,
        longitude: 2.3522,
        altitude_baro: 120.5,
        altitude_geo: 150.0,
        type_hauteur: 0.0,
        hauteur: 30.0,
        precision_h: 10.0,
        precision_v: 4.0,
        precision_baro: 3.0,
        precision_vitesse: 2.0,
        precision_temps: 1.0,
        horodatage: 1234.5,
    };
    vec![
        base,
        Physique {
            direction: 270.4,
            vitesse_h: 100.0,
            vitesse_v: 61.3,
            horodatage: 3599.9,
            ..base
        },
        Physique {
            statut: 0.0,
            direction: 361.0,
            vitesse_h: 255.0,
            vitesse_v: 63.0,
            latitude: 0.0,
            longitude: 0.0,
            altitude_baro: -1000.0,
            altitude_geo: -1000.0,
            hauteur: -1000.0,
            precision_h: 0.0,
            precision_v: 0.0,
            precision_baro: 0.0,
            precision_vitesse: 0.0,
            precision_temps: 0.0,
            horodatage: 65535.0,
            ..base
        },
        Physique {
            statut: 4.0,
            latitude: -33.8688,
            longitude: -151.2093,
            type_hauteur: 1.0,
            altitude_geo: 31767.5,
            ..base
        },
    ]
}

#[test]
fn basic_id_memes_octets_que_la_reference() {
    let reference = oracle_odid::basic_id(2, 1, &ID).expect("la référence refuse");
    assert_eq!(basic_id().encoder(), reference);
    assert_eq!(BasicId::decoder(&reference), Ok(basic_id()));
}

#[test]
fn position_decodee_puis_reencodee_a_l_identique() {
    for physique in positions() {
        let octets = oracle_odid::position_encoder(&physique).expect("la référence refuse");
        let position = Position::decoder(&octets).expect("décodage refusé");
        assert_eq!(position.encoder(), octets, "{physique:?}");
    }
}

#[test]
fn position_memes_grandeurs_que_le_decodeur_de_reference() {
    for physique in positions() {
        let octets = oracle_odid::position_encoder(&physique).unwrap();
        let attendu = oracle_odid::position_decoder(&octets).unwrap();
        let p = Position::decoder(&octets).unwrap();
        // La référence décode en `float` (32 bits) sauf latitude et longitude (`double`) :
        // on compare donc à la précision d'un f32.
        let proche = |a: f64, b: f64| (a - b).abs() <= 1e-6 * b.abs().max(1.0);
        assert!(proche(p.direction_deg(), attendu.direction), "{physique:?}");
        assert!(proche(p.vitesse_h_m_s(), attendu.vitesse_h), "{physique:?}");
        assert!(proche(p.vitesse_v_m_s(), attendu.vitesse_v), "{physique:?}");
        assert_eq!(p.latitude_deg(), attendu.latitude, "{physique:?}");
        assert_eq!(p.longitude_deg(), attendu.longitude, "{physique:?}");
        assert!(
            proche(p.altitude_baro_m(), attendu.altitude_baro),
            "{physique:?}"
        );
        assert!(
            proche(p.altitude_geo_m(), attendu.altitude_geo),
            "{physique:?}"
        );
        assert!(proche(p.hauteur_m(), attendu.hauteur), "{physique:?}");
        match p.horodatage_s() {
            Some(s) => assert!(proche(s, attendu.horodatage), "{physique:?}"),
            None => assert_eq!(attendu.horodatage, 65535.0, "{physique:?}"),
        }
        assert_eq!(f64::from(p.statut), attendu.statut);
        assert_eq!(f64::from(p.type_hauteur), attendu.type_hauteur);
        assert_eq!(f64::from(p.precision_h), attendu.precision_h);
        assert_eq!(f64::from(p.precision_v), attendu.precision_v);
        assert_eq!(f64::from(p.precision_baro), attendu.precision_baro);
        assert_eq!(f64::from(p.precision_vitesse), attendu.precision_vitesse);
        assert_eq!(f64::from(p.precision_temps), attendu.precision_temps);
    }
}

/// Nos pages d'authentification, comparées une à une à celles de la référence, pour des longueurs
/// autour des limites de page (17, 17 + 23…) et le maximum de 255 octets.
#[test]
fn pages_d_authentification_memes_octets_que_la_reference() {
    for longueur in [1usize, 16, 17, 18, 31, 40, 41, 63, 64, 201, 247, 248, 255] {
        let donnees: Vec<u8> = (0..longueur).map(|i| (i * 7 + 3) as u8).collect();
        let horodatage = 0x0123_4567;
        let pages = paginer(0xA, horodatage, &donnees).expect("pagination refusée");
        let derniere = (pages.len() - 1) as u8;
        for (n, page) in pages.iter().enumerate() {
            // Le morceau de données de cette page, complété par des zéros.
            let (debut, taille) = if n == 0 {
                (0, 17)
            } else {
                (17 + (n - 1) * 23, 23)
            };
            let mut morceau = [0u8; 23];
            for (k, octet) in morceau.iter_mut().enumerate().take(taille) {
                *octet = donnees.get(debut + k).copied().unwrap_or(0);
            }
            let reference = oracle_odid::page_auth(
                0xA,
                n as u8,
                derniere,
                longueur as u8,
                horodatage,
                &morceau,
            )
            .expect("la référence refuse");
            assert_eq!(page, &reference, "longueur {longueur}, page {n}");
        }
    }
}

fn un_paquet() -> (Vec<Message>, Vec<u8>) {
    let mut messages = vec![
        basic_id().encoder(),
        oracle_odid::position_encoder(&positions()[0]).unwrap(),
    ];
    let bloc: Vec<u8> = (0..31u8).collect();
    messages.extend(paginer(0xA, 42, &bloc).unwrap().iter().copied());
    let mut sortie = [0u8; 256];
    let n = encoder_pack(&messages, &mut sortie).expect("paquet refusé");
    (messages, sortie[..n].to_vec())
}

#[test]
fn paquet_relu_et_reencode_a_l_identique_par_la_reference() {
    let (messages, paquet) = un_paquet();
    assert_eq!(paquet.len(), 3 + 25 * messages.len());
    let reference = oracle_odid::pack_aller_retour(&paquet).expect("la référence refuse le paquet");
    assert_eq!(reference, paquet);
}

#[test]
fn beacon_memes_octets_que_la_reference() {
    let (_, paquet) = un_paquet();
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let reference =
        oracle_odid::beacon(&paquet, &mac, b"RID-TEST", 100, 7).expect("la référence refuse");
    // La référence met l'heure de la machine dans l'horodatage du beacon (octets 24 à 31) :
    // on reprend la sienne pour comparer tout le reste.
    let horodatage_us = u64::from_le_bytes(reference[24..32].try_into().unwrap());
    let parametres = ParametresBeacon {
        adresse: mac,
        ssid: b"RID-TEST",
        intervalle_tu: 100,
        horodatage_us,
        sequence: 0,
    };
    let mut trame = [0u8; 512];
    let n = construire_beacon(&parametres, 7, &paquet, &mut trame).expect("beacon refusé");
    assert_eq!(&trame[..n], &reference[..]);
}

#[test]
fn beacon_de_la_reference_relu_par_nous() {
    let (_, paquet) = un_paquet();
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let reference = oracle_odid::beacon(&paquet, &mac, b"RID-TEST", 100, 200).unwrap();
    let extrait = extraire(&reference).expect("beacon de la référence non reconnu");
    assert_eq!(extrait.source, mac);
    assert_eq!(extrait.compteur, 200);
    assert_eq!(extrait.pack, &paquet[..]);
}
