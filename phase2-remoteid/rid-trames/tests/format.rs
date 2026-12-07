//! Ce que la référence ne vérifie pas pour nous : réassemblage des pages d'authentification,
//! refus des entrées malformées (un détecteur reçoit n'importe quoi), en-tête radiotap.

use rid_trames::auth::{ErreurAuth, PageAuth, Reassembleur, paginer};
use rid_trames::beacon::{
    ParametresBeacon, RADIOTAP_MINIMAL, construire_beacon, extraire, sans_radiotap,
};
use rid_trames::message::{BasicId, ErreurMessage, Message, TypeMessage, type_de};
use rid_trames::pack::{ErreurPack, Pack, encoder_pack};

fn donnees(longueur: usize) -> Vec<u8> {
    (0..longueur).map(|i| (i * 13 + 1) as u8).collect()
}

// --- Messages ---

#[test]
fn type_lu_dans_le_premier_octet() {
    assert_eq!(type_de(0x02), Some(TypeMessage::BasicId));
    assert_eq!(type_de(0x12), Some(TypeMessage::Position));
    assert_eq!(type_de(0x22), Some(TypeMessage::Authentification));
    assert_eq!(type_de(0xF2), Some(TypeMessage::Paquet));
    assert_eq!(type_de(0x62), None);
}

#[test]
fn basic_id_refuse_un_autre_type_de_message() {
    let mut m: Message = BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: [b'A'; 20],
    }
    .encoder();
    m[0] = 0x12; // une Location
    assert_eq!(BasicId::decoder(&m), Err(ErreurMessage::MauvaisType));
}

// --- Pages d'authentification ---

#[test]
fn nombre_de_pages_selon_la_longueur() {
    for (longueur, pages) in [
        (1, 1),
        (17, 1),
        (18, 2),
        (31, 2),
        (40, 2),
        (41, 3),
        (201, 9),
        (255, 12),
    ] {
        assert_eq!(
            paginer(0xA, 0, &donnees(longueur)).unwrap().len(),
            pages,
            "longueur {longueur}"
        );
    }
}

#[test]
fn pagination_refuse_vide_et_trop_long() {
    assert_eq!(paginer(0xA, 0, &[]).err(), Some(ErreurAuth::Longueur));
    assert_eq!(
        paginer(0xA, 0, &donnees(256)).err(),
        Some(ErreurAuth::Longueur)
    );
    assert_eq!(
        paginer(16, 0, &donnees(5)).err(),
        Some(ErreurAuth::TypeAuth)
    );
}

#[test]
fn page_zero_annonce_longueur_et_horodatage() {
    let pages = paginer(0xA, 0xDEAD_BEEF, &donnees(31)).unwrap();
    let p0 = PageAuth::decoder(&pages[0]).unwrap();
    assert_eq!((p0.type_auth, p0.page), (0xA, 0));
    assert_eq!(p0.entete, Some((1, 31, 0xDEAD_BEEF)));
    let p1 = PageAuth::decoder(&pages[1]).unwrap();
    assert_eq!((p1.type_auth, p1.page, p1.entete), (0xA, 1, None));
}

#[test]
fn page_zero_incoherente_refusee() {
    // Longueur 41 annoncée avec une seule page suivante (17 + 23 = 40 octets de place).
    let mut m = paginer(0xA, 0, &donnees(31)).unwrap()[0];
    m[3] = 41;
    assert_eq!(PageAuth::decoder(&m).err(), Some(ErreurAuth::Incoherente));
    // Dernière page 16 : au-delà des 16 pages permises (0 à 15).
    let mut m = paginer(0xA, 0, &donnees(31)).unwrap()[0];
    m[2] = 16;
    assert_eq!(PageAuth::decoder(&m).err(), Some(ErreurAuth::Incoherente));
}

#[test]
fn reassemblage_dans_l_ordre_et_dans_le_desordre() {
    for longueur in [1, 17, 31, 64, 201, 255] {
        let d = donnees(longueur);
        let pages = paginer(0xA, 7, &d).unwrap();
        // Dans l'ordre.
        let mut r = Reassembleur::new();
        let mut charge = None;
        for page in pages.iter() {
            charge = r.ajouter(&PageAuth::decoder(page).unwrap());
        }
        let charge = charge.expect("charge incomplète");
        assert_eq!((charge.type_auth, charge.horodatage), (0xA, 7));
        assert_eq!(charge.octets(), &d[..]);
        // À l'envers : la page 0 arrive en dernier.
        let mut r = Reassembleur::new();
        let mut charge = None;
        for page in pages.iter().rev() {
            charge = r.ajouter(&PageAuth::decoder(page).unwrap());
        }
        assert_eq!(charge.expect("charge incomplète").octets(), &d[..]);
    }
}

#[test]
fn reassemblage_rien_avant_la_derniere_page_puis_repart_a_zero() {
    let d = donnees(63); // 17 + 2 × 23 : exactement 3 pages (64 octets en demanderaient 4)
    let pages = paginer(0xA, 0, &d).unwrap();
    let mut r = Reassembleur::new();
    assert!(r.ajouter(&PageAuth::decoder(&pages[0]).unwrap()).is_none());
    assert!(r.ajouter(&PageAuth::decoder(&pages[2]).unwrap()).is_none());
    assert!(r.ajouter(&PageAuth::decoder(&pages[1]).unwrap()).is_some());
    // Une charge rendue n'est pas rendue deux fois : il faut de nouveau toutes les pages.
    assert!(r.ajouter(&PageAuth::decoder(&pages[1]).unwrap()).is_none());
}

#[test]
fn reassemblage_un_changement_de_type_repart_a_zero() {
    let a = paginer(0xA, 0, &donnees(31)).unwrap();
    let b = paginer(0xB, 0, &donnees(31)).unwrap();
    let mut r = Reassembleur::new();
    assert!(r.ajouter(&PageAuth::decoder(&a[0]).unwrap()).is_none());
    // La page 1 d'un autre type d'authentification ne complète pas la charge de type 0xA.
    assert!(r.ajouter(&PageAuth::decoder(&b[1]).unwrap()).is_none());
    assert!(r.ajouter(&PageAuth::decoder(&b[0]).unwrap()).is_some());
}

// --- Paquet de messages ---

fn messages(n: usize) -> Vec<Message> {
    let mut v = vec![
        BasicId {
            type_aeronef: 2,
            type_id: 1,
            identifiant: [b'X'; 20],
        }
        .encoder(),
    ];
    // 178 octets = 17 + 7 × 23 : 8 pages, soit 9 messages avec le Basic ID (le maximum d'un paquet).
    v.extend(paginer(0xA, 0, &donnees(178)).unwrap().iter().copied());
    v.truncate(n);
    v
}

#[test]
fn paquet_aller_retour() {
    let m = messages(9);
    let mut sortie = [0u8; 256];
    let n = encoder_pack(&m, &mut sortie).unwrap();
    assert_eq!(n, 3 + 9 * 25);
    let pack = Pack::decoder(&sortie[..n]).unwrap();
    assert_eq!(pack.len(), 9);
    assert!(pack.iter().eq(m.iter()));
}

#[test]
fn paquet_refuse_vide_trop_plein_ou_tampon_court() {
    let mut sortie = [0u8; 512];
    assert_eq!(encoder_pack(&[], &mut sortie), Err(ErreurPack::Nombre));
    let mut dix = messages(9);
    dix.push(dix[1]);
    assert_eq!(encoder_pack(&dix, &mut sortie), Err(ErreurPack::Nombre));
    assert_eq!(
        encoder_pack(&messages(2), &mut [0u8; 10]),
        Err(ErreurPack::Tampon)
    );
}

#[test]
fn paquet_refuse_deux_positions_comme_la_reference() {
    let mut m = messages(1);
    let mut position = [0u8; 25];
    position[0] = 0x12;
    m.push(position);
    m.push(position);
    assert_eq!(encoder_pack(&m, &mut [0u8; 256]), Err(ErreurPack::Contenu));
}

#[test]
fn paquet_malforme_refuse_au_decodage() {
    let m = messages(3);
    let mut octets = [0u8; 256];
    let n = encoder_pack(&m, &mut octets).unwrap();
    // Tronqué.
    assert_eq!(
        Pack::decoder(&octets[..n - 1]).err(),
        Some(ErreurPack::Tampon)
    );
    assert_eq!(Pack::decoder(&octets[..2]).err(), Some(ErreurPack::Tampon));
    // Pas un paquet.
    let mut faux = octets;
    faux[0] = 0x02;
    assert_eq!(
        Pack::decoder(&faux[..n]).err(),
        Some(ErreurPack::MauvaisType)
    );
    // Taille de message autre que 25.
    let mut faux = octets;
    faux[1] = 24;
    assert_eq!(
        Pack::decoder(&faux[..n]).err(),
        Some(ErreurPack::TailleMessage)
    );
    // Annonce plus de 9 messages.
    let mut faux = octets;
    faux[2] = 10;
    assert_eq!(Pack::decoder(&faux).err(), Some(ErreurPack::Nombre));
    // Un message de type inconnu à l'intérieur.
    let mut faux = octets;
    faux[3 + 25] = 0x62;
    assert_eq!(Pack::decoder(&faux[..n]).err(), Some(ErreurPack::Contenu));
}

// --- Beacon ---

fn un_beacon(sortie: &mut [u8]) -> usize {
    let mut pack = [0u8; 256];
    let n = encoder_pack(&messages(3), &mut pack).unwrap();
    let p = ParametresBeacon {
        adresse: [2, 0, 0, 0, 1, 0],
        ssid: b"RID",
        intervalle_tu: 100,
        horodatage_us: 123_456_789,
        sequence: 0x0ABC,
    };
    construire_beacon(&p, 9, &pack[..n], sortie).unwrap()
}

#[test]
fn beacon_aller_retour_avec_numero_de_sequence() {
    let mut trame = [0u8; 512];
    let n = un_beacon(&mut trame);
    // Numéro de séquence dans les 12 bits de poids fort du champ « sequence control ».
    assert_eq!(u16::from_le_bytes([trame[22], trame[23]]), 0x0ABC << 4);
    let e = extraire(&trame[..n]).unwrap();
    assert_eq!(
        (e.source, e.compteur, e.pack.len()),
        ([2, 0, 0, 0, 1, 0], 9, 3 + 3 * 25)
    );
}

#[test]
fn beacon_refuse_tampon_trop_court_et_ssid_invalide() {
    let mut pack = [0u8; 256];
    let n = encoder_pack(&messages(3), &mut pack).unwrap();
    let mut p = ParametresBeacon {
        adresse: [2, 0, 0, 0, 1, 0],
        ssid: b"RID",
        intervalle_tu: 100,
        horodatage_us: 0,
        sequence: 0,
    };
    assert!(construire_beacon(&p, 0, &pack[..n], &mut [0u8; 60]).is_err());
    p.ssid = b"";
    assert!(construire_beacon(&p, 0, &pack[..n], &mut [0u8; 512]).is_err());
    p.ssid = &[b'S'; 33];
    assert!(construire_beacon(&p, 0, &pack[..n], &mut [0u8; 512]).is_err());
}

#[test]
fn extraire_ignore_ce_qui_n_est_pas_un_beacon_remote_id() {
    let mut trame = [0u8; 512];
    let n = un_beacon(&mut trame);
    // Une requête de sonde (probe request) plutôt qu'un beacon.
    let mut autre = trame;
    autre[0] = 0x40;
    assert!(extraire(&autre[..n]).is_none());
    // Un autre OUI dans l'élément propre au fournisseur (celui du format français).
    let ie = trame[..n]
        .windows(4)
        .position(|w| w == [0xFA, 0x0B, 0xBC, 0x0D])
        .unwrap();
    let mut autre = trame;
    autre[ie..ie + 3].copy_from_slice(&[0x6A, 0x5C, 0x35]);
    assert!(extraire(&autre[..n]).is_none());
    // Trame coupée au milieu de l'élément : pas de lecture au-delà, pas de panique.
    for coupe in 0..n {
        assert!(extraire(&trame[..coupe]).is_none(), "coupe {coupe}");
    }
    // Élément annonçant une longueur qui dépasse la trame.
    let mut autre = trame;
    autre[ie - 1] = 0xFF;
    assert!(extraire(&autre[..n]).is_none());
}

#[test]
fn radiotap_retire() {
    let mut trame = [0u8; 512];
    let n = un_beacon(&mut trame);
    let mut capture = RADIOTAP_MINIMAL.to_vec();
    capture.extend_from_slice(&trame[..n]);
    assert_eq!(sans_radiotap(&capture), Some(&trame[..n]));
    // En-tête plus long (36 octets, comme ceux que mac80211_hwsim ajoute à la capture).
    let mut capture = vec![0u8; 36];
    capture[2] = 36;
    capture.extend_from_slice(&trame[..n]);
    assert_eq!(sans_radiotap(&capture), Some(&trame[..n]));
    // Longueur annoncée au-delà de la capture, ou version inconnue.
    assert_eq!(sans_radiotap(&[0, 0, 200, 0, 0, 0, 0, 0]), None);
    assert_eq!(sans_radiotap(&[1, 0, 8, 0, 0, 0, 0, 0]), None);
    assert_eq!(sans_radiotap(&[0, 0]), None);
}
