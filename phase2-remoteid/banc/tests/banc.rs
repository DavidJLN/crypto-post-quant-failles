//! Les parties du banc qui ne touchent pas à la radio : calendrier d'émission, trajectoire,
//! attaques, clés, bilan. La radio elle-même se teste sur le banc (il faut des droits réseau).

use banc::attaque::{Rejoueur, falsifier};
use banc::bilan::Bilan;
use banc::calendrier::{Calendrier, Contenu};
use banc::cles::{ecrire_cle_publique, lire_cle_publique, paire};
use banc::trajectoire::Trajectoire;
use rid_auth::NOMBRE_FRAGMENTS;
use rid_auth::detecteur::Signal;
use rid_trames::message::{BasicId, Position, TypeMessage, type_de};
use rid_trames::pack::{Pack, TAILLE_MAX_PACK, encoder_pack};
use tesla_rid::recepteur::Raison;

// --- Calendrier ---

#[test]
fn calendrier_un_bloc_puis_des_fragments_a_tour_de_role() {
    let c = Calendrier::nouveau(1000, 4).unwrap();
    // Intervalle 1 : bloc à 125 ms, fragments 0, 1, 2 à 375, 625, 875 ms.
    assert_eq!(
        c.creneaux(1).collect::<Vec<_>>(),
        [
            (125, Contenu::Bloc),
            (375, Contenu::Fragment(0)),
            (625, Contenu::Fragment(1)),
            (875, Contenu::Fragment(2)),
        ]
    );
    // Intervalle 7 : fragments 18 % 18 = 0, 1, 2 : on a recommencé (18 fragments, tête comprise).
    let fragments: Vec<_> = c
        .creneaux(7)
        .filter_map(|(_, contenu)| match contenu {
            Contenu::Fragment(n) => Some(n),
            Contenu::Bloc => None,
        })
        .collect();
    assert_eq!(fragments, [0, 1, 2]);
    // Chaque fragment revient tous les 18 créneaux de fragment.
    let tous: Vec<_> = (1..=20)
        .flat_map(|i| c.creneaux(i))
        .filter_map(|(_, contenu)| match contenu {
            Contenu::Fragment(n) => Some(n),
            Contenu::Bloc => None,
        })
        .collect();
    for (k, n) in tous.iter().enumerate() {
        assert_eq!(*n, k % NOMBRE_FRAGMENTS);
    }
}

#[test]
fn calendrier_refuse_moins_de_deux_trames_par_intervalle() {
    // Avec une seule trame, il n'y aurait jamais de place pour l'ancrage.
    assert!(Calendrier::nouveau(1000, 1).is_none());
    assert!(Calendrier::nouveau(1000, 0).is_none());
    assert!(Calendrier::nouveau(0, 4).is_none());
    // Intervalles pour voir passer les 18 fragments (tête + 17 morceaux) à (n − 1) par intervalle.
    assert_eq!(
        Calendrier::nouveau(1000, 4).unwrap().intervalles_amorcage(),
        6
    );
    assert_eq!(
        Calendrier::nouveau(1000, 19)
            .unwrap()
            .intervalles_amorcage(),
        1
    );
    assert_eq!(
        Calendrier::nouveau(1000, 2).unwrap().intervalles_amorcage(),
        18
    );
}

// --- Trajectoire ---

#[test]
fn trajectoire_cercle_de_100_m_autour_du_centre() {
    let t = Trajectoire::paris();
    for s in [0.0, 7.5, 31.4, 60.0, 3599.0] {
        let p = t.position(s);
        // 100 m ≈ 0,0009° en latitude.
        assert!((p.latitude_deg() - 48.8566).abs() < 0.0010, "{s} s");
        assert!((p.longitude_deg() - 2.3522).abs() < 0.0014, "{s} s");
        assert!((p.altitude_geo_m() - 150.0).abs() <= 0.5);
        assert!((p.vitesse_h_m_s() - 10.0).abs() <= 0.25);
        assert!(p.direction_deg() < 360.0);
        // Horodatage : dixièmes de seconde après l'heure pleine.
        assert!((p.horodatage_s().unwrap() - s % 3600.0).abs() <= 0.1);
        assert_eq!(p.statut, 2); // en vol
    }
    // Le drone bouge : deux instants différents, deux positions différentes.
    assert_ne!(t.position(0.0).latitude, t.position(10.0).latitude);
}

// --- Attaques ---

fn paquet(position: &Position) -> Vec<u8> {
    let b = BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: [b'Z'; 20],
    };
    let mut sortie = [0u8; TAILLE_MAX_PACK];
    let n = encoder_pack(&[b.encoder(), position.encoder()], &mut sortie).unwrap();
    sortie[..n].to_vec()
}

#[test]
fn falsifier_deplace_le_drone_et_rien_d_autre() {
    let original = paquet(&Trajectoire::paris().position(5.0));
    let faux = falsifier(&original, 10_000).expect("paquet avec Location");
    assert_eq!(faux.len(), original.len());
    let lat = |p: &[u8]| {
        Pack::decoder(p)
            .unwrap()
            .iter()
            .find(|m| type_de(m[0]) == Some(TypeMessage::Position))
            .map(|m| Position::decoder(m).unwrap().latitude)
            .unwrap()
    };
    assert_eq!(lat(&faux), lat(&original) + 10_000);
    // Seuls les 4 octets de la latitude changent.
    let differents = original.iter().zip(&faux).filter(|(a, b)| a != b).count();
    assert!((1..=4).contains(&differents));
    // Pas de Location : rien à falsifier.
    assert!(falsifier(&[0xF2, 25, 0], 1).is_none());
}

#[test]
fn rejoueur_rend_chaque_trame_apres_le_retard_une_seule_fois() {
    let mut r = Rejoueur::nouveau(3000);
    r.ajouter(1000, b"a".to_vec());
    r.ajouter(1500, b"b".to_vec());
    // La même trame recapturée (par exemple notre propre rejeu, entendu par notre radio) :
    // ignorée, sinon on rejouerait en boucle.
    r.ajouter(4200, b"a".to_vec());
    assert!(r.dues(3999).is_empty());
    assert_eq!(r.dues(4000), [b"a".to_vec()]);
    assert!(r.dues(4100).is_empty());
    assert_eq!(r.dues(10_000), [b"b".to_vec()]);
    assert!(r.dues(20_000).is_empty());
}

#[test]
fn faux_ancrage_recolle_puis_refuse() {
    use banc::attaque::faux_ancrage;
    use rid_auth::detecteur::Detecteur;
    use rid_auth::emission::trame_fragment;
    // Pseudo-aléatoire mais reproductible : même graine, mêmes octets.
    assert_eq!(faux_ancrage(5), faux_ancrage(5));
    assert_ne!(faux_ancrage(5), faux_ancrage(6));
    // Ses 18 fragments (tête cohérente comprise) sont recollés, mais l'ancrage est refusé.
    let (_, publique) = paire(1);
    let mut det = Detecteur::<4>::nouveau(publique, 50);
    let faux = faux_ancrage(5);
    let b = BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: [b'Z'; 20],
    };
    let p = Trajectoire::paris().position(1.0);
    let mut signaux = Vec::new();
    for n in 0..NOMBRE_FRAGMENTS {
        let t = trame_fragment(&b, &p, &faux, n, 0).unwrap();
        let mut sortie = [0u8; TAILLE_MAX_PACK];
        let l = encoder_pack(t.messages(), &mut sortie).unwrap();
        det.traiter(1000, &sortie[..l], 0, &mut |s, _| signaux.push(s));
    }
    assert_eq!(signaux.len(), 1);
    assert!(matches!(signaux[0], Signal::AncrageRefuse(_)));
    assert!(!det.ancrage_recu());
}

#[test]
fn attaque_nourrie_une_tete_puis_16_de_ses_morceaux_jamais_le_dernier() {
    use banc::attaque::fragment_nourri;
    // Faux ancrage n° 0 : tête (0) puis morceaux 1 à 16 ; puis faux ancrage n° 1, etc.
    let attendu: Vec<(u64, usize)> = (0..2)
        .flat_map(|a| (0..NOMBRE_FRAGMENTS - 1).map(move |k| (a, k)))
        .collect();
    let obtenu: Vec<_> = (0..2 * (NOMBRE_FRAGMENTS as u64 - 1))
        .map(fragment_nourri)
        .collect();
    assert_eq!(obtenu, attendu);
    // Le morceau n° 17 n'est jamais émis : aucune fausse tête n'est complétée, donc aucune
    // n'est vérifiée puis retirée par le détecteur.
    assert!((0..1000).all(|s| fragment_nourri(s).1 < NOMBRE_FRAGMENTS - 1));
}

#[test]
fn faux_fragments_selon_le_mode() {
    use banc::attaque::FauxFragments;
    let g = 1000;
    // Sans option : un seul faux ancrage, fragments 0 à 17 à tour de rôle.
    let coherent: Vec<_> = (0..20)
        .map(|s| FauxFragments::Coherent.trame(g, s))
        .collect();
    assert!(coherent.iter().all(|&(graine, _)| graine == g));
    let numeros: Vec<_> = coherent.iter().map(|&(_, k)| k).collect();
    let attendus: Vec<_> = (0..20).map(|s| s % NOMBRE_FRAGMENTS).collect();
    assert_eq!(numeros, attendus);
    // --varie : un faux ancrage différent à chaque trame, mêmes numéros.
    let varie: Vec<_> = (0..100).map(|s| FauxFragments::Varie.trame(g, s)).collect();
    let mut graines: Vec<_> = varie.iter().map(|&(graine, _)| graine).collect();
    graines.sort();
    graines.dedup();
    assert_eq!(graines.len(), 100);
    assert!(
        varie
            .iter()
            .enumerate()
            .all(|(s, &(_, k))| k == s % NOMBRE_FRAGMENTS)
    );
    // --nourries : la graine change avec chaque tête (n° 0), et le n° 17 n'est jamais émis.
    let nourries: Vec<_> = (0..100)
        .map(|s| FauxFragments::Nourries.trame(g, s))
        .collect();
    for paire in nourries.windows(2) {
        let [(g1, _), (g2, k2)] = paire else {
            unreachable!()
        };
        assert_eq!(g1 != g2, *k2 == 0);
    }
    assert!(nourries.iter().all(|&(_, k)| k < NOMBRE_FRAGMENTS - 1));
}

#[test]
fn faux_fragments_options_exclusives() {
    use banc::attaque::FauxFragments;
    assert_eq!(
        FauxFragments::depuis(false, false),
        Ok(FauxFragments::Coherent)
    );
    assert_eq!(FauxFragments::depuis(true, false), Ok(FauxFragments::Varie));
    assert_eq!(
        FauxFragments::depuis(false, true),
        Ok(FauxFragments::Nourries)
    );
    assert!(FauxFragments::depuis(true, true).is_err());
}

// --- Clés ---

#[test]
fn cle_publique_ecrite_puis_relue() {
    let dossier = std::env::temp_dir().join(format!("banc-cles-{}", std::process::id()));
    std::fs::create_dir_all(&dossier).unwrap();
    let chemin = dossier.join("cle-publique.bin");
    let (_, publique) = paire(7);
    ecrire_cle_publique(&chemin, &publique).unwrap();
    assert_eq!(std::fs::metadata(&chemin).unwrap().len(), 1312); // ML-DSA-44
    assert_eq!(
        lire_cle_publique(&chemin).unwrap().encode(),
        publique.encode()
    );
    // Même graine, même paire ; autre graine, autre paire.
    assert_eq!(paire(7).1.encode(), publique.encode());
    assert_ne!(paire(8).1.encode(), publique.encode());
    // Fichier tronqué : erreur, pas de panique.
    std::fs::write(&chemin, [0u8; 100]).unwrap();
    assert!(lire_cle_publique(&chemin).is_err());
    std::fs::remove_dir_all(&dossier).unwrap();
}

// --- Options de la ligne de commande ---

#[test]
fn options_lues_avec_valeurs_par_defaut() {
    let args = ["--mode", "rejeu", "--retard-ms", "3000", "--verbeux"].map(String::from);
    let o = banc::options::Options::depuis(args).unwrap();
    assert_eq!(o.texte("mode", "legitime"), "rejeu");
    assert_eq!(o.texte("interface", "wlan0"), "wlan0");
    assert_eq!(o.nombre::<u64>("retard-ms", 0).unwrap(), 3000);
    assert_eq!(o.nombre::<u32>("trames", 4).unwrap(), 4);
    assert!(o.drapeau("verbeux"));
    assert!(!o.drapeau("autre"));
    // Valeur non numérique, argument sans « -- » : erreurs lisibles.
    let o = banc::options::Options::depuis(["--trames", "quatre"].map(String::from)).unwrap();
    assert!(o.nombre::<u32>("trames", 4).is_err());
    assert!(banc::options::Options::depuis(["wlan0"].map(String::from)).is_err());
}

#[test]
fn adresse_mac_lue_dans_sys() {
    // `lo` existe partout et a l'adresse 00:00:00:00:00:00.
    assert_eq!(banc::radio::adresse_mac("lo").unwrap(), [0; 6]);
    assert!(banc::radio::adresse_mac("pas-une-interface").is_err());
}

// --- Bilan ---

#[test]
fn adresse_et_origine_aller_retour() {
    use banc::bilan::{adresse, origine};
    let a = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];
    assert_eq!(origine(&a), 0x0200_0000_0200);
    assert_eq!(adresse(origine(&a)), a);
    assert_eq!(adresse(origine(&[0xFF; 6])), [0xFF; 6]);
}

#[test]
fn bilan_compte_par_source_et_note_la_premiere_authentification() {
    let drone = [2, 0, 0, 0, 0, 0];
    let attaquant = [2, 0, 0, 0, 2, 0];
    let p = Trajectoire::paris().position(1.0);
    let b = BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: [b'Z'; 20],
    };
    let mut bilan = Bilan::nouveau(10_000);
    bilan.noter(10_100, drone, &Signal::BlocAvantAncrage { intervalle: 1 });
    bilan.noter(16_500, drone, &Signal::AncrageComplet);
    bilan.noter(
        19_100,
        drone,
        &Signal::Authentifie {
            intervalle: 7,
            basic_id: b,
            position: p,
        },
    );
    bilan.noter(
        20_100,
        drone,
        &Signal::Authentifie {
            intervalle: 8,
            basic_id: b,
            position: p,
        },
    );
    bilan.noter(
        20_200,
        attaquant,
        &Signal::Rejete {
            intervalle: 5,
            raison: Raison::TropTard,
        },
    );
    bilan.noter(
        20_300,
        attaquant,
        &Signal::NonAuthentifie {
            basic_id: Some(b),
            position: Some(p),
        },
    );
    assert_eq!(bilan.ancrage_apres_ms(), Some(6_500));
    assert_eq!(bilan.premiere_authentification_apres_ms(), Some(9_100));
    assert_eq!(bilan.compte(drone, "authentifie"), 2);
    assert_eq!(bilan.compte(drone, "bloc_avant_ancrage"), 1);
    assert_eq!(bilan.compte(attaquant, "rejete_trop_tard"), 1);
    assert_eq!(bilan.compte(attaquant, "non_authentifie"), 1);
    assert_eq!(bilan.compte(attaquant, "authentifie"), 0);
    // Le texte du bilan nomme chaque source et chaque compte.
    let texte = bilan.texte();
    assert!(texte.contains("02:00:00:00:02:00"));
    assert!(texte.contains("rejete_trop_tard"));
}

// --- DRIP (étape 2.4) ---

#[test]
fn drip_link_du_vol_signe_par_l_autorite_pre_installee() {
    use banc::drip::{DET_DRONE, cle_autorite, cle_drone, link_du_vol};
    let l = link_du_vol(&cle_drone(1).verifying_key(), 1000);
    let link = rid_drip::decoder_link(&l).unwrap();
    assert_eq!(link.verifier(&cle_autorite().verifying_key()), Ok(()));
    assert_eq!(link.det_enfant, DET_DRONE);
    assert_eq!(link.cle_enfant(), Ok(cle_drone(1).verifying_key()));
    // Valide pendant tout le vol (au moins une heure à partir du décollage).
    assert!(link.vnb <= 1000 && link.vna >= 1000 + 3600);
    assert_ne!(cle_drone(1).verifying_key(), cle_drone(2).verifying_key());
    assert_ne!(cle_drone(1).verifying_key(), cle_autorite().verifying_key());
}

#[test]
fn bilan_drip_link_puis_positions() {
    use banc::bilan::nom_drip;
    use banc::drip::DET_DRONE;
    use rid_drip::detecteur::{RaisonDrip, SignalDrip};
    use rid_drip::emission::basic_id_drip;
    assert_eq!(nom_drip(&SignalDrip::LinkVerifie), "link_verifie");
    assert_eq!(nom_drip(&SignalDrip::SansCle), "sans_cle");
    assert_eq!(
        nom_drip(&SignalDrip::Rejete(RaisonDrip::HorsFenetre)),
        "rejete_hors_fenetre"
    );
    let drone = [2, 0, 0, 0, 0, 0];
    let authentifie = SignalDrip::Authentifie {
        basic_id: basic_id_drip(&DET_DRONE),
        position: Position::default(),
    };
    // Mêmes noms que TESLA (« authentifie », délai d'« ancrage ») : campagnes.sh lit les deux.
    assert_eq!(nom_drip(&authentifie), "authentifie");
    let mut bilan = Bilan::nouveau(1000);
    bilan.noter_drip(1200, drone, &SignalDrip::SansCle);
    bilan.noter_drip(1500, drone, &SignalDrip::LinkVerifie);
    bilan.noter_drip(1800, drone, &authentifie);
    bilan.noter_drip(1900, drone, &authentifie);
    assert_eq!(bilan.ancrage_apres_ms(), Some(500));
    assert_eq!(bilan.premiere_authentification_apres_ms(), Some(800));
    assert_eq!(bilan.compte(drone, "authentifie"), 2);
    assert_eq!(bilan.compte(drone, "sans_cle"), 1);
}

#[test]
fn drip_creneaux_position_puis_link() {
    // Le créneau « bloc » porte la position signée ; les créneaux « fragment », le Link. À
    // n = 2, c'est la configuration recommandée par la RFC 9575 pour le Wi-Fi (§6.4).
    use banc::drip::{cle_autorite, cle_drone, link_du_vol, paquet_du_creneau};
    use rid_drip::detecteur::{DetecteurDrip, SignalDrip};
    let drone = cle_drone(1);
    let link = link_du_vol(&drone.verifying_key(), 5000);
    let p = Trajectoire::paris().position(3.0);
    let octets = |c: Contenu| {
        let (m, n) = paquet_du_creneau(c, &drone, 5010, 120, &p, &link);
        let mut sortie = [0u8; TAILLE_MAX_PACK];
        let l = encoder_pack(&m[..n], &mut sortie).unwrap();
        sortie[..l].to_vec()
    };
    let mut det = DetecteurDrip::nouveau(cle_autorite().verifying_key(), 0);
    let mut vus = Vec::new();
    for c in [Contenu::Fragment(0), Contenu::Bloc] {
        det.traiter(5010, &octets(c), &mut |s| vus.push(s));
    }
    assert_eq!(vus[0], SignalDrip::LinkVerifie);
    assert!(matches!(vus[1], SignalDrip::Authentifie { position, .. } if position == p));
}

// --- Ancrage distribué hors radio (option de l'étape 2.4) ---

#[test]
fn ancrage_ecrit_dans_le_registre_puis_relu() {
    use banc::cles::{ecrire_ancrage, lire_ancrage};
    use rid_auth::TAILLE_ANCRAGE;
    let dossier = std::env::temp_dir().join(format!("banc-ancrage-{}", std::process::id()));
    std::fs::create_dir_all(&dossier).unwrap();
    let chemin = dossier.join("ancrage.bin");
    let ancrage: [u8; TAILLE_ANCRAGE] = core::array::from_fn(|i| i as u8);
    ecrire_ancrage(&chemin, &ancrage).unwrap();
    assert_eq!(lire_ancrage(&chemin).unwrap(), ancrage);
    // Un fichier de la mauvaise taille est refusé.
    std::fs::write(&chemin, [0u8; 10]).unwrap();
    assert!(lire_ancrage(&chemin).is_err());
    std::fs::remove_dir_all(&dossier).unwrap();
}

#[test]
fn calendrier_sans_ancrage_un_bloc_par_intervalle() {
    // Quand l'ancrage passe par le registre, le drone n'émet plus que ses trames bloc.
    let c = Calendrier::sans_ancrage(1000);
    for i in [1, 2, 50] {
        assert_eq!(c.creneaux(i).collect::<Vec<_>>(), [(500, Contenu::Bloc)]);
    }
    assert_eq!(c.intervalles_amorcage(), 0);
}
