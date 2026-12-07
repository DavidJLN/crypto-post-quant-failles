//! Tests de bout en bout : un émetteur (le drone), un récepteur (le détecteur), et des attaques.
//!
//! Réglages communs : début du vol à t = 1 000 000 ms, intervalles de 1 s, délai d = 2,
//! chaîne de 20 clés. Le drone envoie dans l'intervalle i un message et le bloc TESLA de i ;
//! la clé K_i n'est révélée qu'en i + 2. Le message de l'intervalle i est donc authentifié
//! à la réception du bloc i + 2, soit environ 2 s plus tard.

use ml_dsa::{KeyGen, MlDsa44};
use tesla_rid::ancrage::{signer, verifier};
use tesla_rid::emetteur::Emetteur;
use tesla_rid::format::Bloc;
use tesla_rid::recepteur::{Evenement, Raison, Recepteur};

const DEBUT: u64 = 1_000_000;
const DUREE: u64 = 1000;
const ID: [u8; 20] = *b"C5-LAB-TEST-0001\0\0\0\0";

/// Ce que le récepteur a signalé, recopié pour pouvoir l'examiner après coup.
#[derive(Debug, Clone, PartialEq)]
enum Vu {
    Ok(u32, Vec<u8>),
    Rejet(u32, Raison),
    Alarme(u32),
}

/// Crée un émetteur et un récepteur qui lui fait confiance (ancrage signé puis vérifié).
fn installer(ecart_horloge_ms: u64) -> (Emetteur, Recepteur<8>) {
    let emetteur = Emetteur::nouveau([42; 16], ID, DEBUT, DUREE as u32, 20, 2);
    let paire = MlDsa44::from_seed(&[1u8; 32].into());
    let params = *emetteur.parametres();
    let sig = signer(&params, paire.signing_key());
    let ancrage = verifier(&params.encoder(), &sig, paire.verifying_key()).unwrap();
    (emetteur, Recepteur::nouveau(ancrage, ecart_horloge_ms))
}

/// Le message que le drone envoie dans l'intervalle i (une fausse « position »).
fn message(i: u32) -> Vec<u8> {
    format!("position n°{i}").into_bytes()
}

/// Instant de réception « normal » d'un bloc de l'intervalle i : 50 ms après son début.
fn a_l_heure(i: u32) -> u64 {
    DEBUT + i as u64 * DUREE + 50
}

/// Fait recevoir un bloc venu de `origine` et retourne ce que le récepteur a signalé, avec
/// l'origine que porte chaque événement.
fn recevoir_de(
    r: &mut Recepteur<8>,
    maintenant: u64,
    bloc: &Bloc,
    msg: &[u8],
    origine: u64,
) -> Vec<(Vu, u64)> {
    let mut vus = Vec::new();
    r.recevoir(maintenant, bloc, msg, origine, &mut |e| match e {
        Evenement::Authentifie {
            intervalle,
            message,
            origine,
        } => vus.push((Vu::Ok(intervalle, message.to_vec()), origine)),
        Evenement::Rejete {
            intervalle,
            raison,
            origine,
        } => vus.push((Vu::Rejet(intervalle, raison), origine)),
        Evenement::AlarmeHorloge {
            intervalle,
            origine,
        } => vus.push((Vu::Alarme(intervalle), origine)),
    });
    vus
}

/// Fait recevoir un bloc et retourne ce que le récepteur a signalé (origine ignorée).
fn recevoir(r: &mut Recepteur<8>, maintenant: u64, bloc: &Bloc, msg: &[u8]) -> Vec<Vu> {
    recevoir_de(r, maintenant, bloc, msg, 0)
        .into_iter()
        .map(|(vu, _)| vu)
        .collect()
}

// --- L'origine : à qui attribuer chaque événement ---
//
// Un message en attente est authentifié (ou rejeté) quand une AUTRE trame révèle sa clé. Pour
// savoir d'où venait le message, l'appelant donne une origine opaque à chaque réception, et le
// récepteur la garde avec le message en attente.

#[test]
fn origine_du_message_en_attente_rendue_a_son_authentification() {
    let (e, mut r) = installer(0);
    let b1 = e.bloc(1, &message(1)).unwrap();
    assert!(recevoir_de(&mut r, a_l_heure(1), &b1, &message(1), 7).is_empty());
    let b2 = e.bloc(2, &message(2)).unwrap();
    recevoir_de(&mut r, a_l_heure(2), &b2, &message(2), 8);
    // Le bloc 3, venu de l'origine 9, révèle K_1 : le message 1 est authentifié, origine 7.
    let b3 = e.bloc(3, &message(3)).unwrap();
    assert_eq!(
        recevoir_de(&mut r, a_l_heure(3), &b3, &message(3), 9),
        [(Vu::Ok(1, message(1)), 7)]
    );
}

#[test]
fn origine_d_une_falsification_rendue_a_son_rejet() {
    let (e, mut r) = installer(0);
    let b1 = e.bloc(1, &message(1)).unwrap();
    // Le vrai message 1 (origine 1), puis une copie falsifiée avec la même étiquette (origine 2).
    recevoir_de(&mut r, a_l_heure(1), &b1, &message(1), 1);
    recevoir_de(&mut r, a_l_heure(1) + 10, &b1, b"position falsifiee", 2);
    let b2 = e.bloc(2, &message(2)).unwrap();
    recevoir_de(&mut r, a_l_heure(2), &b2, &message(2), 1);
    let b3 = e.bloc(3, &message(3)).unwrap();
    let vus = recevoir_de(&mut r, a_l_heure(3), &b3, &message(3), 1);
    assert!(vus.contains(&(Vu::Ok(1, message(1)), 1)));
    assert!(vus.contains(&(Vu::Rejet(1, Raison::EtiquetteInvalide), 2)));
}

#[test]
fn rejets_immediats_portent_l_origine_de_la_trame_recue() {
    let (e, mut r) = installer(0);
    // Trop tard : le bloc 5 reçu pendant l'intervalle 7.
    let b5 = e.bloc(5, &message(5)).unwrap();
    assert_eq!(
        recevoir_de(&mut r, a_l_heure(7), &b5, &message(5), 33),
        [(Vu::Rejet(5, Raison::TropTard), 33)]
    );
    // Clé révélée fausse : origine de la trame qui la porte. (Récepteur neuf : le bloc 5
    // ci-dessus, bien que rejeté, a révélé K_3, et une K_1 ne serait plus examinée.)
    let (e, mut r) = installer(0);
    let mut b3 = e.bloc(3, &message(3)).unwrap();
    b3.cle_revelee[0] ^= 1;
    let vus = recevoir_de(&mut r, a_l_heure(3), &b3, &message(3), 44);
    assert!(vus.contains(&(Vu::Rejet(1, Raison::CleInvalide), 44)));
}

#[test]
fn intervalle_courant_de_l_emetteur() {
    let (e, _) = installer(100);
    assert_eq!(e.intervalle_a(DEBUT - 1), None);
    assert_eq!(e.intervalle_a(DEBUT), Some(0));
    assert_eq!(e.intervalle_a(DEBUT + 999), Some(0));
    assert_eq!(e.intervalle_a(DEBUT + 1000), Some(1));
}

#[test]
fn l_emetteur_ne_signe_ni_l_intervalle_0_ni_au_dela_de_la_chaine() {
    let (e, _) = installer(100);
    assert!(
        e.bloc(0, b"x").is_none(),
        "K_0 est publique : l'intervalle 0 ne peut rien signer"
    );
    assert!(e.bloc(1, b"x").is_some());
    assert!(
        e.bloc(22, b"x").is_some(),
        "20 + 2 : dernier bloc qui révèle encore une clé"
    );
    assert!(e.bloc(23, b"x").is_none());
}

#[test]
fn vol_nominal_tout_est_authentifie_avec_2_intervalles_de_retard() {
    let (e, mut r) = installer(100);
    let mut tout = Vec::new();
    for i in 1..=10 {
        let b = e.bloc(i, &message(i)).unwrap();
        let vus = recevoir(&mut r, a_l_heure(i), &b, &message(i));
        if i >= 3 {
            // Le bloc i révèle K_(i-2) : le message de i-2 devient authentifié.
            assert_eq!(vus, vec![Vu::Ok(i - 2, message(i - 2))], "au bloc {i}");
        } else {
            assert!(vus.is_empty(), "au bloc {i}, rien n'est encore vérifiable");
        }
        tout.extend(vus);
    }
    assert_eq!(tout.len(), 8); // messages 1 à 8 ; 9 et 10 attendent leur clé
    assert_eq!(r.en_attente(), 2);
}

#[test]
fn fin_du_vol_les_blocs_sans_message_revelent_les_dernieres_cles() {
    let (e, mut r) = installer(100);
    for i in 1..=20 {
        let b = e.bloc(i, &message(i)).unwrap();
        recevoir(&mut r, a_l_heure(i), &b, &message(i));
    }
    // Intervalles 21 et 22 : le drone n'a plus de clé pour signer, il ne fait que révéler.
    let b21 = e.bloc(21, b"").unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(21), &b21, b""),
        vec![Vu::Ok(19, message(19))]
    );
    let b22 = e.bloc(22, b"").unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(22), &b22, b""),
        vec![Vu::Ok(20, message(20))]
    );
    assert_eq!(r.en_attente(), 0);
}

#[test]
fn message_modifie_en_vol_refuse() {
    let (e, mut r) = installer(100);
    let b1 = e.bloc(1, &message(1)).unwrap();
    recevoir(&mut r, a_l_heure(1), &b1, b"position falsifiee");
    let b2 = e.bloc(2, &message(2)).unwrap();
    recevoir(&mut r, a_l_heure(2), &b2, &message(2));
    let b3 = e.bloc(3, &message(3)).unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(3), &b3, &message(3)),
        vec![Vu::Rejet(1, Raison::EtiquetteInvalide)]
    );
}

#[test]
fn rejeu_tardif_refuse_par_la_condition_de_securite() {
    // L'attaquant enregistre le bloc 5 et le réémet 2 intervalles plus tard, quand K_5 est
    // publique : il pourrait alors fabriquer n'importe quelle étiquette. Le récepteur doit refuser.
    let (e, mut r) = installer(100);
    let b5 = e.bloc(5, &message(5)).unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(7), &b5, &message(5)),
        vec![Vu::Rejet(5, Raison::TropTard)]
    );
}

#[test]
fn un_intervalle_de_retard_reste_acceptable() {
    // Avec d = 2, un bloc reçu dans l'intervalle suivant est encore sûr : K_5 n'est pas publiée.
    let (e, mut r) = installer(100);
    let b5 = e.bloc(5, &message(5)).unwrap();
    assert!(recevoir(&mut r, a_l_heure(6), &b5, &message(5)).is_empty());
    assert_eq!(r.en_attente(), 1);
}

#[test]
fn falsification_avec_la_cle_publiee_refusee() {
    // L'attaquant attend que K_5 soit révélée (bloc 7), forge un message pour l'intervalle 5
    // avec la bonne clé, et l'envoie : la condition de sécurité le rejette.
    let (e, mut r) = installer(100);
    let faux = e.bloc(5, b"position inventee").unwrap(); // même calcul que l'attaquant
    assert_eq!(
        recevoir(&mut r, a_l_heure(7) + 10, &faux, b"position inventee"),
        vec![Vu::Rejet(5, Raison::TropTard)]
    );
}

#[test]
fn pertes_de_paquets_rattrapees_par_la_chaine() {
    // Les blocs 3 à 6 sont perdus. Le bloc 7 révèle K_5 ; on remonte jusqu'à K_1 et K_2.
    let (e, mut r) = installer(100);
    for i in [1, 2] {
        let b = e.bloc(i, &message(i)).unwrap();
        recevoir(&mut r, a_l_heure(i), &b, &message(i));
    }
    let b7 = e.bloc(7, &message(7)).unwrap();
    let mut vus = recevoir(&mut r, a_l_heure(7), &b7, &message(7));
    vus.sort_by_key(|v| match v {
        Vu::Ok(i, _) | Vu::Rejet(i, _) | Vu::Alarme(i) => *i,
    });
    assert_eq!(vus, vec![Vu::Ok(1, message(1)), Vu::Ok(2, message(2))]);
    assert_eq!(r.derniere_cle_connue(), 5);
}

#[test]
fn cle_revelee_fausse_refusee_et_rien_n_est_authentifie() {
    let (e, mut r) = installer(100);
    for i in [1, 2] {
        let b = e.bloc(i, &message(i)).unwrap();
        recevoir(&mut r, a_l_heure(i), &b, &message(i));
    }
    let mut b3 = e.bloc(3, &message(3)).unwrap();
    b3.cle_revelee[0] ^= 1;
    assert_eq!(
        recevoir(&mut r, a_l_heure(3), &b3, &message(3)),
        vec![Vu::Rejet(1, Raison::CleInvalide)]
    );
    assert_eq!(r.derniere_cle_connue(), 0);
    // Le vrai bloc 4 arrive ensuite : K_2 se relie à K_0, et les messages 1 et 2 passent.
    let b4 = e.bloc(4, &message(4)).unwrap();
    let vus = recevoir(&mut r, a_l_heure(4), &b4, &message(4));
    assert!(vus.contains(&Vu::Ok(1, message(1))));
    assert!(vus.contains(&Vu::Ok(2, message(2))));
}

#[test]
fn usurpateur_sans_la_chaine_jamais_authentifie() {
    // L'usurpateur (DroneSim modifié) connaît les paramètres publics, mais pas les clés : il
    // fabrique sa propre chaîne. Ses clés ne se relient jamais à K_0.
    let (_, mut r) = installer(100);
    let usurpateur = Emetteur::nouveau([66; 16], ID, DEBUT, DUREE as u32, 20, 2);
    let mut vus = Vec::new();
    for i in 1..=10 {
        let b = usurpateur.bloc(i, &message(i)).unwrap();
        vus.extend(recevoir(&mut r, a_l_heure(i), &b, &message(i)));
    }
    assert!(vus.iter().all(|v| !matches!(v, Vu::Ok(..))), "{vus:?}");
    assert!(vus.contains(&Vu::Rejet(8, Raison::CleInvalide)));
}

#[test]
fn memoire_pleine_signalee() {
    // Le récepteur a 8 places. Un attaquant inonde l'intervalle 1 de faux messages.
    let (e, mut r) = installer(100);
    let b1 = e.bloc(1, &message(1)).unwrap();
    for _ in 0..8 {
        assert!(recevoir(&mut r, a_l_heure(1), &b1, &message(1)).is_empty());
    }
    assert_eq!(
        recevoir(&mut r, a_l_heure(1), &b1, &message(1)),
        vec![Vu::Rejet(1, Raison::MemoirePleine)]
    );
}

#[test]
fn message_trop_long_refuse() {
    let (e, mut r) = installer(100);
    let long = vec![0u8; 129];
    let b1 = e.bloc(1, &long).unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(1), &b1, &long),
        vec![Vu::Rejet(1, Raison::MessageTropLong)]
    );
}

#[test]
fn intervalle_hors_de_la_chaine_refuse() {
    let (e, mut r) = installer(100);
    let mut b = e.bloc(1, &message(1)).unwrap();
    b.intervalle = 23;
    assert_eq!(
        recevoir(&mut r, a_l_heure(1), &b, &message(1)),
        vec![Vu::Rejet(23, Raison::HorsChaine)]
    );
    b.intervalle = 0;
    assert_eq!(
        recevoir(&mut r, a_l_heure(1), &b, &message(1)),
        vec![Vu::Rejet(0, Raison::HorsChaine)]
    );
}

#[test]
fn horloge_en_avance_mais_dans_la_borne_tout_va_bien() {
    // L'horloge du récepteur avance de 400 ms ; il annonce une borne d'écart de 500 ms.
    let (e, mut r) = installer(500);
    let mut ok = 0;
    for i in 1..=6 {
        let b = e.bloc(i, &message(i)).unwrap();
        ok += recevoir(&mut r, a_l_heure(i) + 400, &b, &message(i))
            .iter()
            .filter(|v| matches!(v, Vu::Ok(..)))
            .count();
    }
    assert_eq!(ok, 4);
}

#[test]
fn bloc_arrive_avant_son_heure_refuse() {
    // Un bloc de l'intervalle 9 alors que l'horloge du récepteur dit « intervalle 5 au plus » :
    // impossible pour le vrai drone. Ici la clé est FAUSSE (un attaquant) : on refuse le bloc,
    // on n'utilise pas la clé, et il n'y a pas d'alarme.
    let (e, mut r) = installer(100);
    let mut b9 = e.bloc(9, &message(9)).unwrap();
    b9.cle_revelee[3] ^= 1;
    assert_eq!(
        recevoir(&mut r, a_l_heure(5), &b9, &message(9)),
        vec![Vu::Rejet(9, Raison::Prematuree)]
    );
    assert_eq!(
        r.derniere_cle_connue(),
        0,
        "la clé du bloc refusé n'a pas été utilisée"
    );
    assert!(!r.alarme());
}

#[test]
fn vraie_trame_en_avance_declenche_l_alarme_horloge() {
    // L'horloge du récepteur retarde de 3 s. Une VRAIE trame du drone (intervalle 5) arrive
    // alors qu'il se croit dans l'intervalle 2 : « en avance ». Sa clé K_3 se relie à la chaîne :
    // elle vient forcément du drone, personne d'autre ne la connaît. C'est la PREUVE que
    // l'horloge locale retarde : alarme, et le récepteur se met en sécurité.
    let (e, mut r) = installer(0);
    let b5 = e.bloc(5, &message(5)).unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(5) - 3000, &b5, &message(5)),
        vec![Vu::Rejet(5, Raison::Prematuree), Vu::Alarme(5)]
    );
    assert!(r.alarme());
}

#[test]
fn apres_l_alarme_tout_est_refuse_et_l_attente_videe() {
    // Un message forgé a été accepté en attente grâce à l'horloge en retard (voir le test
    // horloge_en_retard_le_rejeu_passe) ; puis une vraie trame en avance déclenche l'alarme :
    // le message en attente est jeté, et plus rien n'est accepté, même une trame valide.
    let (e, mut r) = installer(0);
    let retard = 3000;
    let faux = e.bloc(4, b"position inventee").unwrap();
    assert!(recevoir(&mut r, a_l_heure(7) - retard, &faux, b"position inventee").is_empty());
    let b8 = e.bloc(8, &message(8)).unwrap(); // vraie trame, arrivée directe : en avance
    assert_eq!(
        recevoir(&mut r, a_l_heure(8) - retard, &b8, &message(8)),
        vec![
            Vu::Rejet(8, Raison::Prematuree),
            Vu::Alarme(8),
            Vu::Rejet(4, Raison::HorlogeSuspecte)
        ]
    );
    assert_eq!(r.en_attente(), 0);
    let b6 = e.bloc(6, &message(6)).unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(9) - retard, &b6, &message(6)),
        vec![Vu::Rejet(6, Raison::HorlogeSuspecte)]
    );
}

#[test]
fn fausse_cle_en_avance_pas_d_alarme() {
    // Un usurpateur (sa propre chaîne) envoie des trames « en avance » : sa clé ne se relie pas,
    // donc pas d'alarme. Un attaquant ne peut pas déclencher l'alarme sans les vraies clés.
    let (_, mut r) = installer(0);
    let usurpateur = Emetteur::nouveau([66; 16], ID, DEBUT, DUREE as u32, 20, 2);
    let b5 = usurpateur.bloc(5, &message(5)).unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(5) - 3000, &b5, &message(5)),
        vec![Vu::Rejet(5, Raison::Prematuree)]
    );
    assert!(!r.alarme());
}

#[test]
fn cle_en_avance_trop_lointaine_pas_verifiee() {
    // Pour ne pas rouvrir le déni de service, on ne vérifie la clé d'une trame en avance que si
    // elle est à au plus LIMITE_CLE_EN_AVANCE (16) crans de la dernière clé connue. Ici, K_20
    // alors qu'on ne connaît que K_0 : trop loin, pas de vérification, pas d'alarme.
    let (e, mut r) = installer(0);
    let b22 = e.bloc(22, b"").unwrap();
    assert_eq!(
        recevoir(&mut r, a_l_heure(1), &b22, b""),
        vec![Vu::Rejet(22, Raison::Prematuree)]
    );
    assert!(!r.alarme());
}

#[test]
fn horloge_en_retard_le_rejeu_passe() {
    // LA LIMITE DE TESLA, démontrée : l'horloge du récepteur retarde de 3 s (par exemple après
    // un leurrage GPS) et il croit son écart nul.
    //
    // Au vrai intervalle 7, K_4 et K_5 sont déjà publiques. L'attaquant forge un message pour
    // l'intervalle 4 avec K_4 ; le récepteur, qui se croit dans l'intervalle 4, l'accepte.
    // Deux intervalles plus tard (pour le récepteur), l'attaquant lui livre K_4 dans un bloc
    // d'intervalle 6 : le faux message est « authentifié ». Tout repose sur l'horloge.
    let (e, mut r) = installer(0);
    let retard = 3000;
    let faux = e.bloc(4, b"position inventee").unwrap(); // calcul possible avec K_4 publique
    assert!(recevoir(&mut r, a_l_heure(7) - retard, &faux, b"position inventee").is_empty());
    let b6 = e.bloc(6, &message(6)).unwrap(); // révèle K_4, enregistré plus tôt
    let vus = recevoir(&mut r, a_l_heure(9) - retard, &b6, &message(6));
    assert!(
        vus.contains(&Vu::Ok(4, b"position inventee".to_vec())),
        "{vus:?}"
    );
}
