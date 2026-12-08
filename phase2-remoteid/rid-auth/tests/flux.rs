//! Un vol complet en trames F3411, du drone au détecteur, et les attaques qu'on sait déjà nommer.
//!
//! Calendrier des tests (intervalles d'une seconde, d = 2) : dans chaque intervalle i, une trame
//! « bloc » à +100 ms (Basic ID, Location, bloc TESLA de l'intervalle i), puis trois trames
//! « fragment » à +300, +500 et +700 ms (Basic ID, Location, un fragment de l'ancrage, à tour de
//! rôle). L'ancrage (18 fragments : la tête, puis 17 morceaux) est donc complet à la fin de
//! l'intervalle 6.

use ml_dsa::{KeyGen, MlDsa44};
use rid_auth::detecteur::{Detecteur, Signal};
use rid_auth::emission::{ancrage_en_octets, tete, trame_bloc, trame_fragment};
use rid_auth::{
    FRAGMENTS_DONNEES, NOMBRE_FRAGMENTS, TAILLE_ANCRAGE, TAILLE_EMPREINTE, TAILLE_FRAGMENT,
    empreinte,
};
use rid_trames::message::{BasicId, Position};
use rid_trames::pack::{MESSAGES_MAX, TAILLE_MAX_PACK, encoder_pack};
use tesla_rid::ancrage::{CleDeVerification, ErreurAncrage, signer};
use tesla_rid::emetteur::Emetteur;
use tesla_rid::recepteur::Raison;

const ID: [u8; 20] = *b"C5-LAB-TEST-0001\0\0\0\0";
const T0: u64 = 1_000_000;
const DUREE: u64 = 1000;
const N: u32 = 60;
const D: u32 = 2;
/// Capacité d'attente du récepteur TESLA.
const CAP: usize = 8;

fn basic_id() -> BasicId {
    BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: ID,
    }
}

/// Position du drone pendant l'intervalle i : la latitude avance d'un cran par intervalle.
fn position(i: u32) -> Position {
    Position {
        statut: 2,
        latitude: 488_566_000 + i as i32 * 100,
        longitude: 23_522_000,
        altitude_geo: 2300, // 150 m
        horodatage: (i * 10) as u16,
        ..Position::default()
    }
}

/// Le drone : son émetteur TESLA, sa clé publique, son ancrage signé en octets.
struct Drone {
    emetteur: Emetteur,
    cle_publique: CleDeVerification,
    ancrage: [u8; TAILLE_ANCRAGE],
}

fn drone(graine_cle: u8) -> Drone {
    let emetteur = Emetteur::nouveau([9; 16], ID, T0, DUREE as u32, N, D);
    let paire = MlDsa44::from_seed(&[graine_cle; 32].into());
    let signature = signer(emetteur.parametres(), paire.signing_key());
    Drone {
        ancrage: ancrage_en_octets(emetteur.parametres(), &signature),
        cle_publique: paire.verifying_key().clone(),
        emetteur,
    }
}

/// Encode les messages d'une trame en paquet.
fn paquet(messages: &[[u8; 25]]) -> Vec<u8> {
    let mut sortie = [0u8; TAILLE_MAX_PACK];
    let n = encoder_pack(messages, &mut sortie).expect("paquet");
    sortie[..n].to_vec()
}

/// Les trames du vol, intervalles 1 à `dernier`, avec leur heure d'émission.
fn vol(d: &Drone, dernier: u32) -> Vec<(u64, Vec<u8>)> {
    let mut trames = Vec::new();
    let mut fragment = 0;
    for i in 1..=dernier {
        let debut = T0 + u64::from(i) * DUREE;
        let p = position(i);
        let bloc = trame_bloc(&basic_id(), &p, &d.emetteur, i, 0).expect("bloc");
        trames.push((debut + 100, paquet(bloc.messages())));
        for decalage in [300, 500, 700] {
            let f = trame_fragment(&basic_id(), &p, &d.ancrage, fragment, 0).expect("fragment");
            trames.push((debut + decalage, paquet(f.messages())));
            fragment = (fragment + 1) % NOMBRE_FRAGMENTS;
        }
    }
    trames
}

/// Ce que le détecteur a signalé, simplifié pour les comparaisons.
#[derive(Debug, Clone, PartialEq)]
enum Vu {
    AncrageComplet(u64),
    AncrageRefuse(ErreurAncrage),
    BlocAvantAncrage(u32),
    NonAuthentifie,
    AutreIdentifiant,
    Authentifie {
        intervalle: u32,
        latitude: i32,
        a: u64,
    },
    Rejete(u32, Raison),
    Alarme,
    Malforme,
}

fn recevoir(det: &mut Detecteur<CAP>, trames: &[(u64, Vec<u8>)]) -> Vec<Vu> {
    let avec_origine: Vec<_> = trames.iter().map(|(t, p)| (*t, p.clone(), 0)).collect();
    recevoir_de(det, &avec_origine)
        .into_iter()
        .map(|(vu, _)| vu)
        .collect()
}

/// Comme `recevoir`, mais chaque trame vient d'une origine (par exemple une adresse radio), et
/// chaque signal est rendu avec l'origine à laquelle le détecteur l'attribue.
fn recevoir_de(det: &mut Detecteur<CAP>, trames: &[(u64, Vec<u8>, u64)]) -> Vec<(Vu, u64)> {
    let mut vus = Vec::new();
    for (t, p, origine) in trames {
        det.traiter(*t, p, *origine, &mut |s, origine_signal| {
            let vu = match s {
                Signal::AncrageComplet => Vu::AncrageComplet(*t),
                Signal::AncrageRefuse(e) => Vu::AncrageRefuse(e),
                Signal::BlocAvantAncrage { intervalle } => Vu::BlocAvantAncrage(intervalle),
                Signal::NonAuthentifie { .. } => Vu::NonAuthentifie,
                Signal::AutreIdentifiant { .. } => Vu::AutreIdentifiant,
                Signal::Authentifie {
                    intervalle,
                    basic_id: b,
                    position: p,
                } => {
                    assert_eq!(b, basic_id());
                    Vu::Authentifie {
                        intervalle,
                        latitude: p.latitude,
                        a: *t,
                    }
                }
                Signal::Rejete { intervalle, raison } => Vu::Rejete(intervalle, raison),
                Signal::AlarmeHorloge { .. } => Vu::Alarme,
                Signal::Malforme => Vu::Malforme,
            };
            vus.push((vu, origine_signal));
        });
    }
    vus
}

fn authentifies(vus: &[Vu]) -> Vec<u32> {
    vus.iter()
        .filter_map(|v| match v {
            Vu::Authentifie { intervalle, .. } => Some(*intervalle),
            _ => None,
        })
        .collect()
}

// --- Format ---

#[test]
fn ancrage_en_une_tete_et_17_morceaux_qui_tiennent_dans_un_paquet() {
    assert_eq!(TAILLE_ANCRAGE, 57 + 2420);
    assert_eq!(TAILLE_FRAGMENT, 152);
    assert_eq!(FRAGMENTS_DONNEES, TAILLE_ANCRAGE.div_ceil(TAILLE_FRAGMENT));
    assert_eq!(FRAGMENTS_DONNEES, 17);
    assert_eq!(NOMBRE_FRAGMENTS, 18);
    let d = drone(1);
    // La tête : l'empreinte de chaque morceau, dans l'ordre (136 octets, tient dans un fragment).
    let t = tete(&d.ancrage);
    assert_eq!(t.len(), FRAGMENTS_DONNEES * TAILLE_EMPREINTE);
    assert!(t.len() <= TAILLE_FRAGMENT);
    for k in 1..=FRAGMENTS_DONNEES {
        let debut = (k - 1) * TAILLE_FRAGMENT;
        let morceau = &d.ancrage[debut..(debut + TAILLE_FRAGMENT).min(TAILLE_ANCRAGE)];
        assert_eq!(
            t[(k - 1) * TAILLE_EMPREINTE..k * TAILLE_EMPREINTE],
            empreinte(k, morceau)
        );
    }
    // L'empreinte dépend du numéro : un morceau déplacé ne correspond plus.
    assert_ne!(
        empreinte(1, &d.ancrage[..152]),
        empreinte(2, &d.ancrage[..152])
    );
    for n in 0..NOMBRE_FRAGMENTS {
        let f = trame_fragment(&basic_id(), &position(1), &d.ancrage, n, 0).unwrap();
        assert!(f.messages().len() <= MESSAGES_MAX, "fragment {n}");
    }
    assert!(trame_fragment(&basic_id(), &position(1), &d.ancrage, NOMBRE_FRAGMENTS, 0).is_none());
}

#[test]
fn trame_bloc_quatre_messages() {
    // Basic ID + Location + 2 pages (1 + 31 octets) : 4 messages, soit 103 octets de paquet.
    let d = drone(1);
    let t = trame_bloc(&basic_id(), &position(5), &d.emetteur, 5, 0).unwrap();
    assert_eq!(t.messages().len(), 4);
    assert_eq!(paquet(t.messages()).len(), 103);
    // Intervalle hors de la chaîne : pas de bloc.
    assert!(trame_bloc(&basic_id(), &position(5), &d.emetteur, 0, 0).is_none());
}

// --- Le vol normal ---

#[test]
fn vol_complet_authentifie_apres_l_amorcage() {
    let d = drone(1);
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &vol(&d, 20));

    // L'ancrage est complet au 18e fragment : 6e intervalle, 3e trame fragment (+700 ms).
    let complet: Vec<_> = vus
        .iter()
        .filter(|v| matches!(v, Vu::AncrageComplet(_)))
        .collect();
    assert_eq!(complet, [&Vu::AncrageComplet(T0 + 6 * DUREE + 700)]);
    assert!(det.ancrage_recu());

    // Les blocs des intervalles 1 à 6 sont arrivés avant l'ancrage : inutilisables.
    let avant: Vec<_> = vus
        .iter()
        .filter_map(|v| match v {
            Vu::BlocAvantAncrage(i) => Some(*i),
            _ => None,
        })
        .collect();
    assert_eq!(avant, (1..=6).collect::<Vec<_>>());

    // Puis tout est authentifié, de 7 à 18 (19 et 20 attendent leur clé, révélée en 21 et 22).
    assert_eq!(authentifies(&vus), (7..=18).collect::<Vec<_>>());
    // Avec la bonne position, et pas avant la révélation de la clé (bloc de i + 2).
    for v in &vus {
        if let Vu::Authentifie {
            intervalle,
            latitude,
            a,
        } = v
        {
            assert_eq!(*latitude, position(*intervalle).latitude);
            assert_eq!(*a, T0 + u64::from(intervalle + D) * DUREE + 100);
        }
    }
    // Aucun rejet, aucune trame malformée.
    assert!(
        !vus.iter()
            .any(|v| matches!(v, Vu::Rejete(..) | Vu::Malforme | Vu::AncrageRefuse(_)))
    );
}

#[test]
fn fragments_dans_le_desordre_et_repetes() {
    let d = drone(1);
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let mut ordre: Vec<usize> = (0..NOMBRE_FRAGMENTS).rev().collect();
    ordre.insert(5, 3); // un doublon
    let mut vus = Vec::new();
    for (k, n) in ordre.into_iter().enumerate() {
        let f = trame_fragment(&basic_id(), &position(1), &d.ancrage, n, 0).unwrap();
        vus.extend(recevoir(
            &mut det,
            &[(T0 + 1000 + k as u64, paquet(f.messages()))],
        ));
    }
    assert_eq!(
        vus.iter()
            .filter(|v| matches!(v, Vu::AncrageComplet(_)))
            .count(),
        1
    );
    assert!(det.ancrage_recu());
}

// --- Attaques et erreurs ---

#[test]
fn fragment_corrompu_ignore_puis_cycle_suivant_accepte() {
    let d = drone(1);
    let mut trames = vol(&d, 12);
    // Un octet de la signature retourné dans la 1re trame portant le fragment 8 (1er cycle) :
    // 3e intervalle, 3e trame fragment. Octet 3 + 9×25 - 1 : fin des données du dernier message.
    let k = trames
        .iter()
        .position(|(t, _)| *t == T0 + 3 * DUREE + 700)
        .unwrap();
    let dernier = trames[k].1.len() - 1;
    trames[k].1[dernier - 3] ^= 0x01;
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    // Le morceau corrompu ne correspond pas à son empreinte : il est ignoré, sans vérification
    // inutile de la signature.
    assert!(!vus.iter().any(|v| matches!(v, Vu::AncrageRefuse(_))));
    // L'ancrage passe dès que le fragment 8 revient propre, au 2e cycle (fragment n° 26 du vol :
    // 9e intervalle, 3e trame fragment).
    let complet: Vec<_> = vus
        .iter()
        .filter(|v| matches!(v, Vu::AncrageComplet(_)))
        .collect();
    assert_eq!(complet, [&Vu::AncrageComplet(T0 + 9 * DUREE + 700)]);
}

// --- Ancrage reçu hors radio (option de l'étape 2.4 : distribué par un registre) ---

#[test]
fn ancrage_recu_hors_radio_positions_authentifiees_sans_aucun_fragment() {
    // Le détecteur reçoit l'ancrage d'un registre, avant de capter le drone ; le drone n'émet
    // que ses trames bloc. La position de l'intervalle 1 est authentifiée dès que sa clé est
    // révélée, par le bloc de l'intervalle 3 (d = 2).
    let d = drone(1);
    let mut det = Detecteur::<CAP>::avec_ancrage(d.cle_publique.clone(), 50, &d.ancrage)
        .expect("ancrage signé par le drone");
    assert!(det.ancrage_recu());
    let blocs: Vec<_> = vol(&d, 10).into_iter().step_by(4).collect(); // bloc, puis 3 fragments
    let vus = recevoir(&mut det, &blocs);
    assert_eq!(authentifies(&vus), (1..=8).collect::<Vec<_>>());
    let premiere = vus.iter().find_map(|v| match v {
        Vu::Authentifie { a, .. } => Some(*a),
        _ => None,
    });
    assert_eq!(premiere, Some(T0 + 3 * DUREE + 100));
}

#[test]
fn ancrage_hors_radio_signe_par_un_autre_refuse() {
    let d = drone(1);
    let autre = drone(2);
    assert_eq!(
        Detecteur::<CAP>::avec_ancrage(autre.cle_publique.clone(), 50, &d.ancrage).err(),
        Some(ErreurAncrage::SignatureInvalide)
    );
}

#[test]
fn ancrage_hors_radio_les_faux_fragments_ne_comptent_plus() {
    // Avec l'ancrage du registre, les fragments reçus par radio sont ignorés : les faux
    // fragments (2.3c.4 à 2.3c.6) n'ont plus aucun effet, et ne coûtent aucune vérification.
    let d = drone(1);
    let mut det = Detecteur::<CAP>::avec_ancrage(d.cle_publique.clone(), 50, &d.ancrage).unwrap();
    let mut trames = Vec::new();
    for g in 0..7u8 {
        trames.extend(fragments(
            &faux_ancrage_numero(g),
            &(0..NOMBRE_FRAGMENTS).collect::<Vec<_>>(),
            T0 + 50 + 20 * u64::from(g),
        ));
    }
    trames.extend(vol(&d, 6));
    let vus = recevoir(&mut det, &trames);
    assert!(
        !vus.iter()
            .any(|v| matches!(v, Vu::AncrageRefuse(_) | Vu::AncrageComplet(_)))
    );
    assert_eq!(authentifies(&vus), (1..=4).collect::<Vec<_>>());
}

// --- Déni de service par faux fragments (mesuré en 2.3c.4) ---

/// Un faux ancrage, cohérent (sa tête correspond à ses morceaux) mais signé par personne.
fn faux_ancrage() -> [u8; TAILLE_ANCRAGE] {
    core::array::from_fn(|i| (i * 7 + 3) as u8)
}

#[test]
fn faux_fragments_n_empechent_plus_l_amorcage() {
    // Après CHAQUE fragment du drone, l'attaquant envoie le même numéro, tiré d'un faux ancrage
    // (fausse tête comprise). Avant la parade, cela bloquait l'amorçage pour toujours.
    let d = drone(1);
    let faux = faux_ancrage();
    let mut trames = Vec::new();
    for (k, (t, p)) in vol(&d, 20).into_iter().enumerate() {
        trames.push((t, p));
        let (i, place) = (k / 4, k % 4); // 4 trames par intervalle : bloc puis 3 fragments
        if place > 0 {
            let n = (3 * i + place - 1) % NOMBRE_FRAGMENTS;
            let f = trame_fragment(&basic_id(), &position(1), &faux, n, 0).unwrap();
            trames.push((t + 50, paquet(f.messages())));
        }
    }
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    // Même instant d'ancrage que sans attaque, et les mêmes positions authentifiées.
    let complet: Vec<_> = vus
        .iter()
        .filter(|v| matches!(v, Vu::AncrageComplet(_)))
        .collect();
    assert_eq!(complet, [&Vu::AncrageComplet(T0 + 6 * DUREE + 700)]);
    assert_eq!(authentifies(&vus), (7..=18).collect::<Vec<_>>());
}

/// Les trames des fragments `numeros` de `ancrage`, une par milliseconde à partir de `t`.
fn fragments(ancrage: &[u8; TAILLE_ANCRAGE], numeros: &[usize], t: u64) -> Vec<(u64, Vec<u8>)> {
    numeros
        .iter()
        .enumerate()
        .map(|(k, &n)| {
            let f = trame_fragment(&basic_id(), &position(1), ancrage, n, 0).unwrap();
            (t + k as u64, paquet(f.messages()))
        })
        .collect()
}

/// Une fausse tête : des empreintes quelconques, qui ne correspondent à aucun morceau.
fn fausse_tete(graine: u8) -> Vec<u8> {
    let mut a = faux_ancrage();
    a[0] = graine; // un autre morceau 1, donc une autre tête
    let f = trame_fragment(&basic_id(), &position(1), &a, 0, 0).unwrap();
    paquet(f.messages())
}

#[test]
fn la_tete_arrivee_apres_ses_morceaux_les_retrouve() {
    // Morceaux d'abord, puis 20 fausses têtes, puis enfin la vraie : elle retrouve ses 17
    // morceaux dans la réserve, et l'ancrage passe aussitôt.
    let d = drone(1);
    let mut trames = fragments(&d.ancrage, &(1..=FRAGMENTS_DONNEES).collect::<Vec<_>>(), T0);
    for g in 0..20 {
        trames.push((T0 + 100 + u64::from(g), fausse_tete(g)));
    }
    trames.extend(fragments(&d.ancrage, &[0], T0 + 200));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    assert_eq!(vus, [Vu::AncrageComplet(T0 + 200)]);
}

#[test]
fn une_tete_qui_a_des_morceaux_n_est_pas_evincee_par_des_tetes_vides() {
    // La vraie tête et ses 5 premiers morceaux, puis 20 fausses têtes (aucun morceau chacune),
    // puis les 12 morceaux restants : la vraie tête a été gardée, l'ancrage passe.
    let d = drone(1);
    let mut trames = fragments(&d.ancrage, &[0, 1, 2, 3, 4, 5], T0);
    for g in 0..20 {
        trames.push((T0 + 100 + u64::from(g), fausse_tete(g)));
    }
    trames.extend(fragments(
        &d.ancrage,
        &(6..=FRAGMENTS_DONNEES).collect::<Vec<_>>(),
        T0 + 200,
    ));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    assert_eq!(vus, [Vu::AncrageComplet(T0 + 200 + 11)]);
}

/// `nombre` faux morceaux tous différents (numéros 1 à 17 à tour de rôle, chacun tiré d'un autre
/// faux ancrage) : ils ne correspondent à aucune tête. C'est l'attaque `--varie` du banc.
fn morceaux_au_hasard(nombre: u16, t: u64) -> Vec<(u64, Vec<u8>)> {
    (0..nombre)
        .map(|g| {
            let mut a = faux_ancrage();
            let n = 1 + usize::from(g) % FRAGMENTS_DONNEES;
            // Le morceau n porte les octets (n − 1) × 152 et suivants : on y écrit g.
            let debut = (n - 1) * TAILLE_FRAGMENT;
            a[debut..debut + 2].copy_from_slice(&g.to_le_bytes());
            let f = trame_fragment(&basic_id(), &position(1), &a, n, 0).unwrap();
            (t + u64::from(g), paquet(f.messages()))
        })
        .collect()
}

#[test]
fn des_morceaux_au_hasard_ne_chassent_pas_ceux_d_une_tete() {
    // La vraie tête et ses 5 premiers morceaux, puis 100 faux morceaux tous différents (plus que
    // la réserve), puis les 12 morceaux restants. La réserve, pleine, évince d'abord les morceaux
    // qui ne correspondent à aucune tête : les 5 vrais restent, l'ancrage passe dès le 17e.
    let d = drone(1);
    let mut trames = fragments(&d.ancrage, &[0, 1, 2, 3, 4, 5], T0);
    trames.extend(morceaux_au_hasard(100, T0 + 100));
    trames.extend(fragments(
        &d.ancrage,
        &(6..=FRAGMENTS_DONNEES).collect::<Vec<_>>(),
        T0 + 300,
    ));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    assert_eq!(vus, [Vu::AncrageComplet(T0 + 300 + 11)]);
}

/// Le faux ancrage n° g : tous ses morceaux diffèrent de ceux des autres numéros.
fn faux_ancrage_numero(g: u8) -> [u8; TAILLE_ANCRAGE] {
    core::array::from_fn(|i| ((i * 7 + 3) as u8).wrapping_add(g))
}

#[test]
fn limite_des_fausses_tetes_nourries_chassent_encore_les_vrais_morceaux() {
    // Limite connue : un attaquant qui envoie 7 fausses têtes ET 10 de leurs morceaux chacune
    // rend ses morceaux « attendus » eux aussi. La réserve, pleine de morceaux attendus, évince
    // alors le plus ancien : les 5 vrais. Le cycle est perdu ; l'attaque ne marche que si
    // l'attaquant émet plus que le drone (70 morceaux et 7 têtes ici, contre 18 fragments).
    let d = drone(1);
    let mut trames = fragments(&d.ancrage, &[0, 1, 2, 3, 4, 5], T0);
    for g in 0..7u8 {
        let t = T0 + 100 + 20 * u64::from(g);
        trames.extend(fragments(
            &faux_ancrage_numero(g),
            &(0..=10).collect::<Vec<_>>(),
            t,
        ));
    }
    trames.extend(fragments(
        &d.ancrage,
        &(6..=FRAGMENTS_DONNEES).collect::<Vec<_>>(),
        T0 + 300,
    ));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    assert_eq!(recevoir(&mut det, &trames), []);
    // L'attaque s'arrête : le cycle suivant du drone passe (sa tête est restée candidate).
    let suite = fragments(&d.ancrage, &(1..=5).collect::<Vec<_>>(), T0 + 400);
    assert_eq!(recevoir(&mut det, &suite), [Vu::AncrageComplet(T0 + 404)]);
}

#[test]
fn ancrage_signe_par_une_autre_cle_refuse() {
    let vrai = drone(1);
    let usurpateur = drone(2); // même chaîne, même identifiant, autre clé de signature
    let mut det = Detecteur::<CAP>::nouveau(vrai.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &vol(&usurpateur, 10));
    assert!(vus.contains(&Vu::AncrageRefuse(ErreurAncrage::SignatureInvalide)));
    assert!(!det.ancrage_recu());
    assert!(authentifies(&vus).is_empty());
}

#[test]
fn position_modifiee_etiquette_invalide() {
    let d = drone(1);
    let mut trames = vol(&d, 12);
    // Dans la trame bloc de l'intervalle 9, on déplace le drone (1er octet de la latitude :
    // en-tête du paquet 3 + Basic ID 25 + 5).
    let k = trames
        .iter()
        .position(|(t, _)| *t == T0 + 9 * DUREE + 100)
        .unwrap();
    trames[k].1[3 + 25 + 5] ^= 0x40;
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    assert!(vus.contains(&Vu::Rejete(9, Raison::EtiquetteInvalide)));
    assert!(!authentifies(&vus).contains(&9));
    assert!(authentifies(&vus).contains(&8) && authentifies(&vus).contains(&10));
}

#[test]
fn falsification_attribuee_a_son_origine_pas_a_celle_de_la_cle() {
    // Le drone (origine 1) émet normalement. Un attaquant (origine 2) émet aussitôt une copie
    // de la trame bloc 9, drone déplacé. Les deux sont vérifiées quand le DRONE révèle K_9 :
    // le rejet doit pourtant revenir à l'attaquant, et l'authentification au drone.
    let d = drone(1);
    let mut trames: Vec<_> = vol(&d, 12).into_iter().map(|(t, p)| (t, p, 1)).collect();
    let k = trames
        .iter()
        .position(|(t, _, _)| *t == T0 + 9 * DUREE + 100)
        .unwrap();
    let mut faux = trames[k].1.clone();
    faux[3 + 25 + 5] ^= 0x40;
    trames.insert(k + 1, (T0 + 9 * DUREE + 150, faux, 2));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir_de(&mut det, &trames);
    assert!(vus.contains(&(Vu::Rejete(9, Raison::EtiquetteInvalide), 2)));
    let neuf: Vec<_> = vus
        .iter()
        .filter(|(v, _)| matches!(v, Vu::Authentifie { intervalle: 9, .. }))
        .collect();
    assert_eq!(neuf.len(), 1);
    assert_eq!(neuf[0].1, 1);
    // Rien d'autre n'est attribué à l'attaquant.
    assert_eq!(vus.iter().filter(|(_, o)| *o == 2).count(), 1);
}

#[test]
fn usurpateur_sans_authentification_signale_non_authentifie() {
    let d = drone(1);
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let mut trames = vol(&d, 8);
    // Un usurpateur émet le même identifiant avec une autre position, sans authentification.
    let mut faux = position(7);
    faux.latitude += 1_000_000;
    trames.push((
        T0 + 7 * DUREE + 900,
        paquet(&[basic_id().encoder(), faux.encoder()]),
    ));
    let vus = recevoir(&mut det, &trames);
    assert_eq!(vus.iter().filter(|v| **v == Vu::NonAuthentifie).count(), 1);
}

#[test]
fn bloc_avec_un_autre_identifiant_signale() {
    let d = drone(1);
    let mut trames = vol(&d, 10);
    // Un attaquant recopie la trame bloc de l'intervalle 8 en changeant l'identifiant.
    let k = trames
        .iter()
        .position(|(t, _)| *t == T0 + 8 * DUREE + 100)
        .unwrap();
    let mut copie = trames[k].1.clone();
    copie[3 + 2] ^= 0x01; // 1er octet de l'identifiant
    trames.insert(k + 1, (T0 + 8 * DUREE + 150, copie));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    assert!(vus.contains(&Vu::AutreIdentifiant));
    assert!(authentifies(&vus).contains(&8));
}

#[test]
fn rejeu_tardif_trop_tard() {
    let d = drone(1);
    let mut trames = vol(&d, 14);
    // La trame bloc de l'intervalle 8, rejouée pendant l'intervalle 12 (sa clé K_8 est publique
    // depuis l'intervalle 10) : quelqu'un a pu la fabriquer, elle est jetée.
    let k = trames
        .iter()
        .position(|(t, _)| *t == T0 + 8 * DUREE + 100)
        .unwrap();
    let rejouee = trames[k].1.clone();
    let k12 = trames
        .iter()
        .position(|(t, _)| *t == T0 + 12 * DUREE + 100)
        .unwrap();
    trames.insert(k12, (T0 + 12 * DUREE + 50, rejouee));
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let vus = recevoir(&mut det, &trames);
    assert!(vus.contains(&Vu::Rejete(8, Raison::TropTard)));
    // L'original, lui, a bien été authentifié (une seule fois).
    assert_eq!(authentifies(&vus).iter().filter(|&&i| i == 8).count(), 1);
}

#[test]
fn paquets_malformes_signales_sans_panique() {
    let d = drone(1);
    let mut det = Detecteur::<CAP>::nouveau(d.cle_publique.clone(), 50);
    let mut vus = recevoir(&mut det, &[(T0, vec![0xF2, 25, 9]), (T0, vec![])]);
    // Une charge de type 0xA mais de sous-type inconnu (7).
    let pages = rid_trames::auth::paginer(rid_auth::TYPE_AUTH, 0, &[7, 1, 2, 3]).unwrap();
    let mut m = vec![basic_id().encoder(), position(1).encoder()];
    m.extend(pages.iter().copied());
    vus.extend(recevoir(&mut det, &[(T0, paquet(&m))]));
    // Un fragment qui annonce un nombre total faux.
    let pages = rid_trames::auth::paginer(rid_auth::TYPE_AUTH, 0, &[2, 0, 99, 1, 2, 3]).unwrap();
    let mut m = vec![basic_id().encoder(), position(1).encoder()];
    m.extend(pages.iter().copied());
    vus.extend(recevoir(&mut det, &[(T0, paquet(&m))]));
    assert_eq!(
        vus,
        [Vu::Malforme, Vu::Malforme, Vu::Malforme, Vu::Malforme]
    );
}
