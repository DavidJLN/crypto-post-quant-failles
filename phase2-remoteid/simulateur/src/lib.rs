//! # Simulateur de vol pour tesla-rid
//!
//! Fait voler un drone pendant N intervalles et fait recevoir ses trames par un détecteur, sur
//! un canal radio simulé, en présence d'attaquants. Tout est en temps SIMULÉ : on fabrique
//! toutes les trames, on leur applique le canal, on les trie par heure d'arrivée, puis on les
//! donne au récepteur une par une.
//!
//! ## Les sources de trames
//!
//! | Source | Ce qu'elle fait |
//! |---|---|
//! | `Legitime` | le vrai drone : un message par intervalle, puis d blocs de fin de vol |
//! | `Usurpateur` | même identifiant, mais SA propre chaîne de clés (le cas DroneSim) |
//! | `Rejoueur` | renvoie les trames du drone, telles quelles, avec un retard |
//! | `Falsificateur` | forge des messages pour l'intervalle j avec K_j, dès qu'il l'a entendue |
//!
//! Option `brouilleur` : l'attaquant empêche les trames DIRECTES du drone d'arriver (le récepteur
//! n'entend plus que les relais). C'est ce qu'il doit faire pour échapper à l'alarme d'horloge.
//!
//! Les attaquants écoutent le drone sans perte (hypothèse défavorable au défenseur), mais leurs
//! propres trames passent par le même canal que les autres.
//!
//! ## Comment on attribue les verdicts
//!
//! Le récepteur ne sait pas qui a envoyé quoi : c'est tout l'enjeu. Le simulateur, lui, le sait,
//! et tient une liste « fantôme » des messages mis en attente, avec leur source. Un verdict
//! immédiat (trop tard, en avance, mémoire pleine…) concerne la trame en cours. Un verdict
//! différé (`Authentifie`) est rapproché de la liste par son couple (intervalle, message). Les
//! messages en attente dont la clé est désormais connue mais qui n'ont pas été authentifiés ont
//! forcément échoué (`EtiquetteInvalide`) : on vérifie que leur nombre égale celui des
//! événements `EtiquetteInvalide` émis par le récepteur.

pub mod alea;

use core::fmt;

use ml_dsa::{KeyGen, MlDsa44};
use tesla_rid::ancrage::{TAILLE_IDENTIFIANT, signer, verifier};
use tesla_rid::chaine::cle_de_mac;
use tesla_rid::emetteur::Emetteur;
use tesla_rid::etiquette::calculer;
use tesla_rid::format::Bloc;
use tesla_rid::recepteur::{Evenement, Recepteur};

pub use tesla_rid::recepteur::Raison;

use alea::Alea;

/// Début du vol (T_0) en temps simulé, en millisecondes.
const DEBUT_MS: u64 = 1_000_000;
/// Le drone émet 100 ms après le début de chaque intervalle.
const DECALAGE_EMISSION_MS: u64 = 100;
/// L'usurpateur émet 200 ms après le début de chaque intervalle (+1 ms par trame).
const DECALAGE_USURPATEUR_MS: u64 = 200;
/// L'identifiant (fictif) du drone, le même pour l'usurpateur.
const IDENTIFIANT: [u8; TAILLE_IDENTIFIANT] = *b"C5-LAB-TEST-0001\0\0\0\0";

/// Qui a émis une trame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Legitime,
    Usurpateur,
    Rejoueur,
    Falsificateur,
}

const SOURCES: [Source; 4] = [
    Source::Legitime,
    Source::Usurpateur,
    Source::Rejoueur,
    Source::Falsificateur,
];

impl Source {
    fn indice(self) -> usize {
        self as usize
    }
}

/// Les 8 raisons de rejet, dans l'ordre d'affichage.
const RAISONS: [Raison; 8] = [
    Raison::HorsChaine,
    Raison::Prematuree,
    Raison::TropTard,
    Raison::MessageTropLong,
    Raison::MemoirePleine,
    Raison::CleInvalide,
    Raison::EtiquetteInvalide,
    Raison::HorlogeSuspecte,
];

fn indice_raison(r: Raison) -> usize {
    match r {
        Raison::HorsChaine => 0,
        Raison::Prematuree => 1,
        Raison::TropTard => 2,
        Raison::MessageTropLong => 3,
        Raison::MemoirePleine => 4,
        Raison::CleInvalide => 5,
        Raison::EtiquetteInvalide => 6,
        Raison::HorlogeSuspecte => 7,
    }
}

/// Les réglages d'une simulation.
#[derive(Clone, Debug)]
pub struct Config {
    /// Graine du générateur : même graine, même simulation.
    pub graine: u64,
    /// N : nombre d'intervalles portant un message.
    pub intervalles: u32,
    /// Durée d'un intervalle.
    pub duree_ms: u32,
    /// d : délai de révélation des clés, en intervalles.
    pub delai: u32,
    /// Probabilité qu'une trame soit perdue (0 à 1).
    pub perte: f64,
    /// Temps de transmission fixe.
    pub latence_ms: u64,
    /// Retard supplémentaire aléatoire, entre 0 et cette valeur.
    pub gigue_ms: u64,
    /// Avance (positif) ou retard (négatif) de l'horloge du récepteur sur l'heure vraie.
    pub decalage_horloge_ms: i64,
    /// Borne de retard d'horloge que le récepteur CROIT respecter.
    pub ecart_horloge_max_ms: u64,
    /// Trames de l'usurpateur par intervalle (0 : pas d'usurpateur).
    pub usurpateur_par_intervalle: u32,
    /// Retard du rejoueur (`None` : pas de rejoueur).
    pub rejoueur_retard_ms: Option<u64>,
    /// Le falsificateur envoie son faux message de l'intervalle j à l'heure d'émission normale
    /// de j plus ce retard, et jamais avant d'avoir entendu K_j (`None` : pas de falsificateur).
    pub falsificateur_retard_ms: Option<u64>,
    /// L'attaquant brouille les trames directes du drone : seules ses copies arrivent.
    pub brouilleur: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            graine: 1,
            intervalles: 200,
            duree_ms: 1000,
            delai: 2,
            perte: 0.0,
            latence_ms: 5,
            gigue_ms: 0,
            decalage_horloge_ms: 0,
            ecart_horloge_max_ms: 100,
            usurpateur_par_intervalle: 0,
            rejoueur_retard_ms: None,
            falsificateur_retard_ms: None,
            brouilleur: false,
        }
    }
}

/// Ce qui est arrivé aux trames d'une source. Seules les trames qui PORTENT un message sont
/// comptées dans `emis`, `recus` et les rejets liés au message ; les blocs de fin de vol (sans
/// message) ne comptent que pour `CleInvalide`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub emis: u64,
    pub recus: u64,
    pub authentifies: u64,
    rejets: [u64; 8],
    pub latence_totale_ms: u64,
    pub latence_max_ms: u64,
}

impl Stats {
    /// Nombre de rejets pour une raison donnée.
    pub fn rejets(&self, raison: Raison) -> u64 {
        self.rejets[indice_raison(raison)]
    }

    /// Nombre total de rejets.
    pub fn total_rejets(&self) -> u64 {
        self.rejets.iter().sum()
    }

    /// Délai moyen entre l'émission d'un message et son authentification.
    pub fn latence_moyenne_ms(&self) -> Option<f64> {
        (self.authentifies > 0).then(|| self.latence_totale_ms as f64 / self.authentifies as f64)
    }
}

/// Le bilan d'une simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rapport {
    stats: [Stats; 4],
    alarme_ms: Option<u64>,
}

impl Rapport {
    /// Les chiffres d'une source.
    pub fn source(&self, s: Source) -> &Stats {
        &self.stats[s.indice()]
    }

    /// Quand l'alarme d'horloge a été levée, en ms depuis le début du vol (`None` : jamais).
    pub fn alarme_ms(&self) -> Option<u64> {
        self.alarme_ms
    }

    /// Messages FORGÉS acceptés : ceux de l'usurpateur et du falsificateur. (Un message rejoué
    /// et accepté est un vrai message du drone, reçu deux fois : il est compté à part.)
    pub fn faux_acceptes(&self) -> u64 {
        self.source(Source::Usurpateur).authentifies
            + self.source(Source::Falsificateur).authentifies
    }
}

impl fmt::Display for Rapport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for s in SOURCES {
            let st = self.source(s);
            if st.emis == 0 {
                continue;
            }
            write!(
                f,
                "{s:?} : émis {}, reçus {}, authentifiés {}",
                st.emis, st.recus, st.authentifies
            )?;
            if let Some(m) = st.latence_moyenne_ms() {
                write!(f, " (délai moyen {m:.0} ms, max {} ms)", st.latence_max_ms)?;
            }
            for r in RAISONS {
                let n = st.rejets(r);
                if n > 0 {
                    write!(f, ", {r:?} {n}")?;
                }
            }
            writeln!(f)?;
        }
        if let Some(t) = self.alarme_ms {
            writeln!(
                f,
                "ALARME HORLOGE levée à t = {t} ms (le récepteur refuse tout ensuite)"
            )?;
        }
        write!(f, "Faux messages acceptés : {}", self.faux_acceptes())
    }
}

/// Une trame en vol.
struct Trame {
    envoi_ms: u64,
    source: Source,
    bloc: Bloc,
    /// Vide pour un bloc de fin de vol.
    message: Vec<u8>,
}

/// Un message mis en attente par le récepteur, vu par le simulateur.
struct Fantome {
    intervalle: u32,
    message: Vec<u8>,
    source: Source,
    envoi_ms: u64,
}

/// Un événement du récepteur, recopié (le message emprunté ne vit que pendant l'appel).
enum Vu {
    Ok(u32, Vec<u8>),
    Rejet(Raison),
    Alarme,
}

/// Lance une simulation, avec un récepteur de `CAPACITE` places d'attente.
pub fn simuler<const CAPACITE: usize>(cfg: &Config) -> Rapport {
    let mut alea = Alea::nouveau(cfg.graine);
    let n = cfg.intervalles;
    let d = cfg.delai;
    let heure = |i: u32| DEBUT_MS + i as u64 * cfg.duree_ms as u64 + DECALAGE_EMISSION_MS;

    // --- Le drone, son ancrage signé, et le récepteur qui l'a vérifié.
    let drone = Emetteur::nouveau(alea.octets(), IDENTIFIANT, DEBUT_MS, cfg.duree_ms, n, d);
    let paire = MlDsa44::from_seed(&alea.octets::<32>().into());
    let parametres = *drone.parametres();
    let signature = signer(&parametres, paire.signing_key());
    let ancrage = verifier(&parametres.encoder(), &signature, paire.verifying_key())
        .expect("l'ancrage du drone simulé est valide");
    let mut recepteur = Recepteur::<CAPACITE>::nouveau(ancrage, cfg.ecart_horloge_max_ms);

    // --- Toutes les trames émises.
    let mut trames = Vec::new();
    let mut legitimes = Vec::new();
    for i in 1..=n + d {
        let message = if i <= n {
            format!("L {i} position").into_bytes()
        } else {
            Vec::new()
        };
        let bloc = drone.bloc(i, &message).expect("intervalle dans la chaîne");
        legitimes.push(Trame {
            envoi_ms: heure(i),
            source: Source::Legitime,
            bloc,
            message,
        });
    }
    if cfg.usurpateur_par_intervalle > 0 {
        let usurpateur =
            Emetteur::nouveau(alea.octets(), IDENTIFIANT, DEBUT_MS, cfg.duree_ms, n, d);
        for i in 1..=n {
            for k in 0..cfg.usurpateur_par_intervalle {
                let message = format!("U {i} {k}").into_bytes();
                let bloc = usurpateur
                    .bloc(i, &message)
                    .expect("intervalle dans la chaîne");
                let envoi_ms = heure(i) - DECALAGE_EMISSION_MS + DECALAGE_USURPATEUR_MS + k as u64;
                trames.push(Trame {
                    envoi_ms,
                    source: Source::Usurpateur,
                    bloc,
                    message,
                });
            }
        }
    }
    if let Some(retard) = cfg.rejoueur_retard_ms {
        for t in &legitimes {
            trames.push(Trame {
                envoi_ms: t.envoi_ms + retard,
                source: Source::Rejoueur,
                bloc: t.bloc,
                message: t.message.clone(),
            });
        }
    }
    if let Some(retard) = cfg.falsificateur_retard_ms {
        // K_j est révélée dans la trame légitime j + d (indice j + d - 1 dans `legitimes`).
        for j in 1..=n {
            let revelatrice = &legitimes[(j + d - 1) as usize];
            let k_j = revelatrice.bloc.cle_revelee;
            let message = format!("F {j} position inventee").into_bytes();
            let bloc = Bloc {
                intervalle: j,
                etiquette: calculer(&cle_de_mac(&k_j), j, &message),
                // Une clé déjà publique, n'importe laquelle : on reprend celle de la trame j.
                cle_revelee: legitimes[(j - 1) as usize].bloc.cle_revelee,
            };
            let envoi_ms = (heure(j) + retard).max(revelatrice.envoi_ms + 1);
            trames.push(Trame {
                envoi_ms,
                source: Source::Falsificateur,
                bloc,
                message,
            });
        }
    }
    trames.extend(legitimes);

    // --- Le canal : pertes, latence, gigue. Puis tri par heure d'arrivée (tri stable : à
    // égalité, l'ordre de fabrication est conservé, ce qui rend le résultat reproductible).
    let mut stats: [Stats; 4] = Default::default();
    let mut arrivees = Vec::new();
    for t in trames {
        if !t.message.is_empty() {
            stats[t.source.indice()].emis += 1;
        }
        let brouillee = cfg.brouilleur && t.source == Source::Legitime;
        // (On tire la perte même pour une trame brouillée : la suite du hasard reste la même.)
        if alea.avec_probabilite(cfg.perte) || brouillee {
            continue;
        }
        let arrivee = t.envoi_ms + cfg.latence_ms + alea.entre(0, cfg.gigue_ms);
        arrivees.push((arrivee, t));
    }
    arrivees.sort_by_key(|(arrivee, _)| *arrivee);

    // --- La réception.
    let mut fantomes: Vec<Fantome> = Vec::new();
    let mut alarme_ms = None;
    for (arrivee, t) in arrivees {
        let st = t.source.indice();
        let porte_un_message = !t.message.is_empty();
        if porte_un_message {
            stats[st].recus += 1;
        }
        // L'heure que LIT le récepteur sur son horloge.
        let locale = (arrivee as i64 + cfg.decalage_horloge_ms).max(0) as u64;

        let mut vus = Vec::new();
        // (Origine inutilisée ici : le simulateur suit ses messages avec `fantomes`.)
        recepteur.recevoir(locale, &t.bloc, &t.message, 0, &mut |e| match e {
            Evenement::Authentifie {
                intervalle,
                message,
                ..
            } => vus.push(Vu::Ok(intervalle, message.to_vec())),
            Evenement::Rejete { raison, .. } => vus.push(Vu::Rejet(raison)),
            Evenement::AlarmeHorloge { .. } => vus.push(Vu::Alarme),
        });

        let mut rejet_immediat = false;
        let mut etiquettes_invalides = 0;
        // Après l'événement `Alarme`, les `HorlogeSuspecte` du même appel sont la purge de la
        // file d'attente (traitée plus bas), pas un rejet de la trame en cours.
        let mut alarme_ici = false;
        let mut purges = 0;
        for vu in vus {
            match vu {
                Vu::Ok(intervalle, message) => {
                    let p = fantomes
                        .iter()
                        .position(|f| f.intervalle == intervalle && f.message == message)
                        .expect("un message authentifié a forcément été mis en attente");
                    let f = fantomes.remove(p);
                    let s = &mut stats[f.source.indice()];
                    s.authentifies += 1;
                    let latence = arrivee - f.envoi_ms;
                    s.latence_totale_ms += latence;
                    s.latence_max_ms = s.latence_max_ms.max(latence);
                }
                Vu::Rejet(Raison::CleInvalide) => {
                    stats[st].rejets[indice_raison(Raison::CleInvalide)] += 1;
                }
                Vu::Rejet(Raison::EtiquetteInvalide) => etiquettes_invalides += 1,
                Vu::Alarme => {
                    alarme_ici = true;
                    alarme_ms.get_or_insert(arrivee - DEBUT_MS);
                }
                Vu::Rejet(Raison::HorlogeSuspecte) if alarme_ici => purges += 1,
                Vu::Rejet(raison) => {
                    rejet_immediat = true;
                    if porte_un_message {
                        stats[st].rejets[indice_raison(raison)] += 1;
                    }
                }
            }
        }

        // Alarme : toute la file d'attente a été jetée.
        if alarme_ici {
            assert_eq!(purges, fantomes.len(), "purge de l'attente incohérente");
            for f in fantomes.drain(..) {
                stats[f.source.indice()].rejets[indice_raison(Raison::HorlogeSuspecte)] += 1;
            }
        }

        // Les messages dont la clé est connue et qui n'ont pas été authentifiés ont échoué.
        let v = recepteur.derniere_cle_connue();
        let mut echecs = 0;
        fantomes.retain(|f| {
            if f.intervalle <= v {
                stats[f.source.indice()].rejets[indice_raison(Raison::EtiquetteInvalide)] += 1;
                echecs += 1;
                false
            } else {
                true
            }
        });
        assert_eq!(
            echecs, etiquettes_invalides,
            "attribution des échecs incohérente"
        );

        // Le message de cette trame est-il maintenant en attente dans le récepteur ?
        if porte_un_message && !rejet_immediat && t.bloc.intervalle <= n {
            fantomes.push(Fantome {
                intervalle: t.bloc.intervalle,
                message: t.message,
                source: t.source,
                envoi_ms: t.envoi_ms,
            });
        }
    }
    assert_eq!(
        fantomes.len(),
        recepteur.en_attente(),
        "liste fantôme désynchronisée"
    );
    Rapport { stats, alarme_ms }
}
