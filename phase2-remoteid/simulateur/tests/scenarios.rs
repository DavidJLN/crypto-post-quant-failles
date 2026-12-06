//! Tests des scénarios de vol simulés.
//!
//! Réglages par défaut (`Config::default()`) : 200 intervalles d'1 s, délai d = 2, canal parfait
//! (aucune perte, latence 5 ms, pas de gigue), horloge du récepteur exacte avec une borne d'écart
//! de 100 ms, aucun attaquant. Le drone émet à +100 ms dans chaque intervalle.

use simulateur::{Config, Raison, Source, simuler};

#[test]
fn vol_nominal_tout_est_authentifie_en_2_secondes() {
    let cfg = Config::default();
    let r = simuler::<64>(&cfg);
    let l = r.source(Source::Legitime);
    assert_eq!(l.emis, 200);
    assert_eq!(l.recus, 200);
    assert_eq!(l.authentifies, 200, "{r}");
    assert_eq!(l.total_rejets(), 0, "{r}");
    // Émis à +100 ms de l'intervalle i, authentifié à l'arrivée du bloc i+2 (+100 ms + 5 ms) :
    // 2 × 1000 + 5 = 2005 ms, pour tous les messages.
    assert_eq!(l.latence_moyenne_ms(), Some(2005.0));
    assert_eq!(l.latence_max_ms, 2005);
    assert_eq!(r.faux_acceptes(), 0);
}

#[test]
fn meme_graine_meme_rapport() {
    let cfg = Config {
        perte: 0.2,
        gigue_ms: 80,
        graine: 9,
        ..Config::default()
    };
    assert_eq!(simuler::<64>(&cfg), simuler::<64>(&cfg));
}

#[test]
fn pertes_rattrapees_par_la_chaine() {
    // 30 % de pertes : tout message REÇU doit finir authentifié, grâce à n'importe quelle clé
    // reçue plus tard (la chaîne permet de remonter). Exception possible : les tout derniers
    // messages, si les blocs de fin de vol sont perdus eux aussi.
    let cfg = Config {
        intervalles: 1000,
        perte: 0.3,
        gigue_ms: 50,
        graine: 3,
        ..Config::default()
    };
    let r = simuler::<64>(&cfg);
    let l = r.source(Source::Legitime);
    assert!((600..800).contains(&l.recus), "{r}");
    assert!(
        l.authentifies + 3 >= l.recus && l.authentifies <= l.recus,
        "{r}"
    );
    assert_eq!(l.rejets(Raison::EtiquetteInvalide), 0, "{r}");
    assert_eq!(r.faux_acceptes(), 0);
}

#[test]
fn attaques_avec_une_horloge_correcte_aucun_faux_accepte() {
    let cfg = Config {
        perte: 0.1,
        gigue_ms: 50,
        usurpateur_par_intervalle: 1,
        rejoueur_retard_ms: Some(2000),
        falsificateur_retard_ms: Some(0),
        graine: 5,
        ..Config::default()
    };
    let r = simuler::<64>(&cfg);
    assert_eq!(r.faux_acceptes(), 0, "{r}");
    // L'usurpateur n'a pas la chaîne : rien de lui n'est authentifié, ses étiquettes échouent
    // dès que la vraie clé de l'intervalle arrive.
    let u = r.source(Source::Usurpateur);
    assert_eq!(u.authentifies, 0, "{r}");
    assert!(u.rejets(Raison::EtiquetteInvalide) > 0, "{r}");
    // Rejeu 2 s plus tard et falsification avec une clé déjà publiée : trop tard, à chaque fois.
    let rj = r.source(Source::Rejoueur);
    assert_eq!(rj.authentifies, 0, "{r}");
    assert_eq!(rj.rejets(Raison::TropTard), rj.recus, "{r}");
    let f = r.source(Source::Falsificateur);
    assert!(f.recus > 0);
    assert_eq!(f.rejets(Raison::TropTard), f.recus, "{r}");
    // Le drone légitime, lui, passe toujours.
    let l = r.source(Source::Legitime);
    assert!(l.authentifies + 3 >= l.recus, "{r}");
}

#[test]
fn horloge_en_retard_l_alarme_coupe_court_a_l_attaque() {
    // Le récepteur retarde de 3 s et se croit exact (borne 0). L'attaquant le sait :
    // - il relaie les trames du drone avec 3 s de retard (elles paraissent « à l'heure ») ;
    // - il forge des messages pour l'intervalle j avec K_j, déjà publique, et les envoie 3 s
    //   après l'heure normale : pour le récepteur, ils sont dans les temps.
    // Mais les VRAIES trames du drone arrivent aussi directement, « en avance », avec une clé
    // qui se relie à la chaîne : alarme dès la 3e, avant le premier relais. Rien n'est accepté.
    let cfg = Config {
        decalage_horloge_ms: -3000,
        ecart_horloge_max_ms: 0,
        rejoueur_retard_ms: Some(3000),
        falsificateur_retard_ms: Some(3000),
        ..Config::default()
    };
    let r = simuler::<64>(&cfg);
    assert!(r.alarme_ms().is_some(), "{r}");
    assert_eq!(r.faux_acceptes(), 0, "{r}");
    let l = r.source(Source::Legitime);
    assert_eq!(l.authentifies, 0, "{r}");
    assert!(l.rejets(Raison::HorlogeSuspecte) > 0, "{r}");
}

#[test]
fn horloge_en_retard_et_brouillage_le_falsificateur_gagne() {
    // Même attaque, mais l'attaquant BROUILLE en plus les trames directes du drone : le
    // récepteur ne reçoit que les relais, tous « à l'heure ». Aucune trame en avance, donc pas
    // d'alarme possible : les faux messages passent. Limite de la détection : elle suppose que
    // le vrai drone soit entendu directement.
    let cfg = Config {
        decalage_horloge_ms: -3000,
        ecart_horloge_max_ms: 0,
        rejoueur_retard_ms: Some(3000),
        falsificateur_retard_ms: Some(3000),
        brouilleur: true,
        ..Config::default()
    };
    let r = simuler::<64>(&cfg);
    assert_eq!(r.alarme_ms(), None, "{r}");
    assert!(r.faux_acceptes() > 150, "{r}");
    assert_eq!(r.source(Source::Legitime).recus, 0, "{r}");
}

#[test]
fn inondation_par_un_usurpateur_sature_la_memoire() {
    // DÉNI DE SERVICE : le récepteur ne peut pas trier avant d'avoir les clés, donc il garde
    // tout. Avec 8 places et 10 fausses trames par intervalle, des messages légitimes sont
    // perdus faute de place. Aucun faux message n'est accepté pour autant.
    let cfg = Config {
        usurpateur_par_intervalle: 10,
        ..Config::default()
    };
    let r = simuler::<8>(&cfg);
    let l = r.source(Source::Legitime);
    assert!(l.rejets(Raison::MemoirePleine) > 0, "{r}");
    assert!(l.authentifies < l.recus, "{r}");
    assert_eq!(r.faux_acceptes(), 0);
}

#[test]
fn le_rapport_s_affiche() {
    let r = simuler::<64>(&Config::default());
    let texte = format!("{r}");
    assert!(texte.contains("Legitime"), "{texte}");
    assert!(texte.contains("authentifiés"), "{texte}");
}
