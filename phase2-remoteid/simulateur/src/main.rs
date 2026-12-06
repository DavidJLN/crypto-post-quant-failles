//! Ligne de commande du simulateur.
//!
//! ```text
//! cargo run --release -- --demo
//! cargo run --release -- --intervalles 3600 --perte 0.3 --gigue 80 --usurpateur 1
//! ```
//!
//! Options (toutes facultatives, valeurs par défaut entre crochets) :
//!   --graine N [1]          --intervalles N [200]     --duree MS [1000]   --delai D [2]
//!   --perte P [0]           --latence MS [5]          --gigue MS [0]
//!   --decalage MS [0]       (horloge du récepteur : négatif = en retard)
//!   --ecart MS [100]        (borne de retard d'horloge que le récepteur croit respecter)
//!   --usurpateur K [0]      (trames de l'usurpateur par intervalle)
//!   --rejoueur MS           (active le rejoueur avec ce retard)
//!   --falsificateur MS      (active le falsificateur avec ce retard)
//!   --brouilleur            (les trames directes du drone n'arrivent pas)
//!   --demo                  (joue les scénarios de référence de RESULTATS-2.2.md)

use simulateur::{Config, simuler};

/// Capacité d'attente du récepteur simulé.
const CAPACITE: usize = 64;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--demo") {
        demo();
        return;
    }
    match lire_config(&args) {
        Ok(cfg) => {
            println!("{cfg:?}\n");
            println!("{}", simuler::<CAPACITE>(&cfg));
        }
        Err(e) => {
            eprintln!("erreur : {e}");
            std::process::exit(2);
        }
    }
}

/// Lit les options `--nom valeur`.
fn lire_config(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut i = 0;
    while i < args.len() {
        let nom = args[i].as_str();
        if nom == "--brouilleur" {
            cfg.brouilleur = true;
            i += 1;
            continue;
        }
        let valeur = args.get(i + 1).ok_or(format!("{nom} attend une valeur"))?;
        // Convertit le texte en nombre, avec un message clair en cas d'erreur.
        fn lire<T: std::str::FromStr>(nom: &str, v: &str) -> Result<T, String> {
            v.parse()
                .map_err(|_| format!("valeur invalide pour {nom} : {v}"))
        }
        match nom {
            "--graine" => cfg.graine = lire(nom, valeur)?,
            "--intervalles" => cfg.intervalles = lire(nom, valeur)?,
            "--duree" => cfg.duree_ms = lire(nom, valeur)?,
            "--delai" => cfg.delai = lire(nom, valeur)?,
            "--perte" => cfg.perte = lire(nom, valeur)?,
            "--latence" => cfg.latence_ms = lire(nom, valeur)?,
            "--gigue" => cfg.gigue_ms = lire(nom, valeur)?,
            "--decalage" => cfg.decalage_horloge_ms = lire(nom, valeur)?,
            "--ecart" => cfg.ecart_horloge_max_ms = lire(nom, valeur)?,
            "--usurpateur" => cfg.usurpateur_par_intervalle = lire(nom, valeur)?,
            "--rejoueur" => cfg.rejoueur_retard_ms = Some(lire(nom, valeur)?),
            "--falsificateur" => cfg.falsificateur_retard_ms = Some(lire(nom, valeur)?),
            _ => return Err(format!("option inconnue : {nom}")),
        }
        i += 2;
    }
    if cfg.delai < 2 || cfg.duree_ms == 0 || cfg.intervalles == 0 {
        return Err("il faut delai ≥ 2, duree > 0 et intervalles > 0".into());
    }
    if !(0.0..=1.0).contains(&cfg.perte) {
        return Err("la perte est une probabilité entre 0 et 1".into());
    }
    Ok(cfg)
}

/// Les scénarios de référence : un vol d'une heure (3600 intervalles d'1 s).
fn demo() {
    let heure = Config {
        intervalles: 3600,
        ..Config::default()
    };
    let scenarios = [
        ("1. Vol nominal, canal parfait", heure.clone()),
        (
            "2. Canal dégradé : 30 % de pertes, gigue 80 ms",
            Config {
                perte: 0.3,
                gigue_ms: 80,
                ..heure.clone()
            },
        ),
        (
            "3. Attaques, horloge correcte : usurpateur, rejeu à 2 s, falsificateur ; 10 % de pertes",
            Config {
                perte: 0.1,
                gigue_ms: 50,
                usurpateur_par_intervalle: 1,
                rejoueur_retard_ms: Some(2000),
                falsificateur_retard_ms: Some(0),
                ..heure.clone()
            },
        ),
        (
            "4. Horloge du récepteur en retard de 3 s (se croit exacte) : relais + falsification",
            Config {
                decalage_horloge_ms: -3000,
                ecart_horloge_max_ms: 0,
                rejoueur_retard_ms: Some(3000),
                falsificateur_retard_ms: Some(3000),
                ..heure.clone()
            },
        ),
        (
            "4 bis. Même attaque, et l'attaquant brouille les trames directes du drone",
            Config {
                decalage_horloge_ms: -3000,
                ecart_horloge_max_ms: 0,
                rejoueur_retard_ms: Some(3000),
                falsificateur_retard_ms: Some(3000),
                brouilleur: true,
                ..heure.clone()
            },
        ),
        (
            "5. Horloge en retard de 3 s, mais borne annoncée de 3,5 s : même attaque",
            Config {
                decalage_horloge_ms: -3000,
                ecart_horloge_max_ms: 3500,
                rejoueur_retard_ms: Some(3000),
                falsificateur_retard_ms: Some(3000),
                ..heure.clone()
            },
        ),
        (
            "6. Inondation : 10 trames d'usurpateur par intervalle",
            Config {
                usurpateur_par_intervalle: 10,
                ..heure.clone()
            },
        ),
    ];
    for (titre, cfg) in scenarios {
        println!("== {titre}");
        println!("{}\n", simuler::<CAPACITE>(&cfg));
    }
}
