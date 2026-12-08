//! Le bloc TESLA dans un Frame DRIP : les deux couches, vues par un observateur DRIP seul et
//! par un observateur qui connaît aussi TESLA.

use ed25519_dalek::SigningKey;
use ml_dsa::{KeyGen, MlDsa44};
use rid_drip::emission::basic_id_drip;
use rid_drip::{ErreurDrip, SAM_FRAME, TAILLE_DET, dans_la_fenetre, signer_frame};
use rid_hybride::{
    ErreurHybride, TAILLE_FRAME_TESLA, TYPE_FRAME_TESLA, empreinte, paquet_hybride, verifier_paquet,
};
use rid_trames::auth::paginer;
use rid_trames::message::{Message, Position};
use tesla_rid::ancrage::{signer, verifier};
use tesla_rid::emetteur::Emetteur;
use tesla_rid::format::Bloc;
use tesla_rid::recepteur::{Evenement, Raison, Recepteur};

const DET: [u8; TAILLE_DET] = *b"DET-TESLA-FRAME1";
/// Début du vol : en millisecondes pour TESLA, en secondes depuis 2019 pour DRIP.
const T0_MS: u64 = 1_000_000;
const T0_S: u32 = 250_000_000;
const DUREE: u64 = 1000;
const VALIDITE_S: u32 = 120;

struct Drone {
    ed25519: SigningKey,
    tesla: Emetteur,
}

fn drone() -> Drone {
    Drone {
        ed25519: SigningKey::from_bytes(&[0x11; 32]),
        tesla: Emetteur::nouveau([9; 16], basic_id_drip(&DET).identifiant, T0_MS, 1000, 30, 2),
    }
}

/// L'observateur qui connaît TESLA : l'ancrage, signé en ML-DSA, vient du registre.
fn recepteur(d: &Drone) -> Recepteur<16> {
    let paire = MlDsa44::from_seed(&[0x22; 32].into());
    let signature = signer(d.tesla.parametres(), paire.signing_key());
    let ancrage = verifier(
        &d.tesla.parametres().encoder(),
        &signature,
        paire.verifying_key(),
    )
    .unwrap();
    Recepteur::nouveau(ancrage, 50)
}

fn position(i: u32) -> Position {
    Position {
        statut: 2,
        latitude: 488_566_000 + i as i32 * 100,
        longitude: 23_522_000,
        ..Position::default()
    }
}

/// Le paquet de l'intervalle i, émis 100 ms après son début.
fn paquet(d: &Drone, i: u32) -> Vec<Message> {
    let t = T0_S + i;
    let (m, n) = paquet_hybride(
        &d.ed25519,
        &DET,
        t,
        t + VALIDITE_S,
        t,
        &basic_id_drip(&DET).encoder(),
        &position(i).encoder(),
        &d.tesla,
        i,
    )
    .unwrap();
    m[..n].to_vec()
}

fn instant_ms(i: u32) -> u64 {
    T0_MS + u64::from(i) * DUREE + 100
}

/// Ce que rapporte la couche TESLA pour ce paquet reçu à `t_ms`.
#[derive(Debug, PartialEq)]
enum Vu {
    Authentifie(u32),
    Rejete(u32, Raison),
}

fn tesla(r: &mut Recepteur<16>, d: &Drone, p: &[Message], t_ms: u64) -> Vec<Vu> {
    let f = verifier_paquet(&d.ed25519.verifying_key(), p).expect("couche DRIP");
    let mut vus = Vec::new();
    r.recevoir(t_ms, &f.bloc, f.messages(), 0, &mut |e| match e {
        Evenement::Authentifie { intervalle, .. } => vus.push(Vu::Authentifie(intervalle)),
        Evenement::Rejete {
            intervalle, raison, ..
        } => vus.push(Vu::Rejete(intervalle, raison)),
        _ => {}
    });
    vus
}

#[test]
fn tailles() {
    // Basic ID + Location + 6 pages : la charge de 129 octets en demande 6 (17 + 5 × 23 = 132).
    assert_eq!(TYPE_FRAME_TESLA, 0xF0);
    assert_eq!(TAILLE_FRAME_TESLA, 129);
    let p = paquet(&drone(), 1);
    assert_eq!(p.len(), 8);
    assert!(
        p[2..].iter().all(|m| m[0] >> 4 == 2),
        "6 pages Authentication"
    );
}

#[test]
fn observateur_drip_seul_la_signature_couvre_la_position() {
    let d = drone();
    let p = paquet(&d, 3);
    let f = verifier_paquet(&d.ed25519.verifying_key(), &p).unwrap();
    assert_eq!(f.preuve.det, DET);
    assert!(dans_la_fenetre(&f.preuve, T0_S + 3));
    assert_eq!(f.bloc.intervalle, 3);
    // Les messages couverts : Basic ID puis Location, et leur empreinte est dans le Frame.
    let mut couverts = basic_id_drip(&DET).encoder().to_vec();
    couverts.extend_from_slice(&position(3).encoder());
    assert_eq!(f.messages(), &couverts[..]);

    // Position modifiée : l'empreinte ne correspond plus.
    let mut falsifie = p.clone();
    falsifie[1][5] ^= 0x01;
    assert_eq!(
        verifier_paquet(&d.ed25519.verifying_key(), &falsifie).err(),
        Some(ErreurHybride::Empreinte)
    );
    // Une autre clé : la signature ne correspond pas.
    let autre = SigningKey::from_bytes(&[0x33; 32]).verifying_key();
    assert_eq!(
        verifier_paquet(&autre, &p).err(),
        Some(ErreurHybride::Drip(ErreurDrip::Signature))
    );
}

#[test]
fn ordre_des_messages_dans_le_paquet_sans_effet() {
    // Location avant Basic ID : les messages couverts sont rangés par Message Type.
    let d = drone();
    let mut p = paquet(&d, 3);
    p.swap(0, 1);
    let f = verifier_paquet(&d.ed25519.verifying_key(), &p).unwrap();
    assert_eq!(f.messages()[..25], basic_id_drip(&DET).encoder());
}

#[test]
fn vol_complet_les_deux_couches() {
    let d = drone();
    let mut r = recepteur(&d);
    let mut authentifies = Vec::new();
    for i in 1..=10 {
        for v in tesla(&mut r, &d, &paquet(&d, i), instant_ms(i)) {
            match v {
                Vu::Authentifie(j) => authentifies.push(j),
                autre => panic!("{autre:?}"),
            }
        }
    }
    // d = 2 : les intervalles 9 et 10 attendent encore leur clé.
    assert_eq!(authentifies, (1..=8).collect::<Vec<_>>());
}

#[test]
fn rejeu_a_3_s_accepte_par_drip_refuse_par_tesla() {
    let d = drone();
    let mut r = recepteur(&d);
    let p1 = paquet(&d, 1);
    // Couche DRIP : 3 s plus tard, la signature est encore dans sa période de validité.
    let f = verifier_paquet(&d.ed25519.verifying_key(), &p1).unwrap();
    assert!(dans_la_fenetre(&f.preuve, T0_S + 1 + 3));
    // Couche TESLA : la clé de l'intervalle 1 peut déjà être révélée, le paquet est refusé.
    assert_eq!(
        tesla(&mut r, &d, &p1, instant_ms(4)),
        [Vu::Rejete(1, Raison::TropTard)]
    );
}

#[test]
fn faussaire_quantique_passe_drip_pas_tesla() {
    // L'attaquant a la clé privée Ed25519 (ce que permettrait l'algorithme de Shor). Il signe
    // une fausse position pour l'intervalle 5, avec un bloc dont il ne peut pas calculer
    // l'étiquette : il ne connaît pas encore K_5.
    let d = drone();
    let mut r = recepteur(&d);
    for i in 1..=4 {
        tesla(&mut r, &d, &paquet(&d, i), instant_ms(i));
    }
    let vrai = verifier_paquet(&d.ed25519.verifying_key(), &paquet(&d, 5)).unwrap();
    let faux_bloc = Bloc {
        etiquette: [0x5A; 10],
        ..vrai.bloc
    };
    let basic_id = basic_id_drip(&DET).encoder();
    let fausse_position = position(999).encoder();
    let mut couverts = basic_id.to_vec();
    couverts.extend_from_slice(&fausse_position);
    let mut donnees = faux_bloc.encoder().to_vec();
    donnees.extend_from_slice(&empreinte(&couverts));
    let t = T0_S + 5;
    let (frame, n) = signer_frame(
        &d.ed25519,
        t,
        t + VALIDITE_S,
        &DET,
        TYPE_FRAME_TESLA,
        &donnees,
    )
    .unwrap();
    let mut faux = vec![basic_id, fausse_position];
    faux.extend(paginer(5, t, &frame[..n]).unwrap().iter().copied());

    // Couche DRIP : acceptée.
    assert!(verifier_paquet(&d.ed25519.verifying_key(), &faux).is_ok());
    // Couche TESLA : mise en attente, puis refusée quand K_5 est révélée (bloc de l'intervalle 7).
    // (Le faux bloc recopie la clé révélée K_3, déjà publique : elle authentifie le vrai
    // paquet de l'intervalle 3, rien de plus.)
    assert_eq!(
        tesla(&mut r, &d, &faux, instant_ms(5)),
        [Vu::Authentifie(3)]
    );
    tesla(&mut r, &d, &paquet(&d, 6), instant_ms(6));
    let vus = tesla(&mut r, &d, &paquet(&d, 7), instant_ms(7));
    assert!(
        vus.contains(&Vu::Rejete(5, Raison::EtiquetteInvalide)),
        "{vus:?}"
    );
    assert!(!vus.contains(&Vu::Authentifie(5)), "{vus:?}");
}

#[test]
fn autres_frames_refuses() {
    let d = drone();
    let couverts = [basic_id_drip(&DET).encoder(), position(1).encoder()];
    let donnees = |n: usize| -> Vec<u8> {
        let mut o = vec![1u8; n - TAILLE_FRAME_EMPREINTE];
        o.extend_from_slice(&empreinte(couverts.as_flattened()));
        o
    };
    const TAILLE_FRAME_EMPREINTE: usize = 8;
    let essai = |type_frame: u8, donnees: &[u8]| {
        let (frame, n) =
            signer_frame(&d.ed25519, T0_S, T0_S + 1, &DET, type_frame, donnees).unwrap();
        let mut p = couverts.to_vec();
        p.extend(paginer(5, T0_S, &frame[..n]).unwrap().iter().copied());
        verifier_paquet(&d.ed25519.verifying_key(), &p).err()
    };
    // Un autre Frame Type : signature valide, mais ce n'est pas un bloc TESLA.
    assert_eq!(
        essai(0xF1, &donnees(39)),
        Some(ErreurHybride::TypeFrame(0xF1))
    );
    // La bonne taille seulement (bloc 31 + empreinte 8).
    assert_eq!(essai(0xF0, &donnees(38)), Some(ErreurHybride::Longueur));
    assert_eq!(essai(0xF0, &donnees(40)), Some(ErreurHybride::Longueur));
    // Une version de bloc inconnue.
    let mut v2 = donnees(39);
    v2[0] = 2;
    assert!(matches!(essai(0xF0, &v2), Some(ErreurHybride::Bloc(_))));
}

#[test]
fn paquets_sans_frame_refuses() {
    let d = drone();
    let p = paquet(&d, 1);
    // Sans les pages : pas de charge.
    assert_eq!(
        verifier_paquet(&d.ed25519.verifying_key(), &p[..2]).err(),
        Some(ErreurHybride::SansCharge)
    );
    // Il manque une page.
    assert_eq!(
        verifier_paquet(&d.ed25519.verifying_key(), &p[..7]).err(),
        Some(ErreurHybride::SansCharge)
    );
    // Une charge d'un autre type d'authentification (privé 0xA) : pas DRIP.
    let mut prive = p[..2].to_vec();
    prive.extend(paginer(0xA, T0_S, &[1; 32]).unwrap().iter().copied());
    assert_eq!(
        verifier_paquet(&d.ed25519.verifying_key(), &prive).err(),
        Some(ErreurHybride::TypeAuth(0xA))
    );
    // Un Wrapper au lieu d'un Frame.
    let mut wrapper = p[..2].to_vec();
    let mut charge = [0u8; 89];
    charge[0] = 0x02;
    wrapper.extend(paginer(5, T0_S, &charge).unwrap().iter().copied());
    assert_eq!(
        verifier_paquet(&d.ed25519.verifying_key(), &wrapper).err(),
        Some(ErreurHybride::Drip(ErreurDrip::SamType(0x02)))
    );
    assert_eq!(SAM_FRAME, 0x04);
}
