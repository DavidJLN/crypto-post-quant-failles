//! Le détecteur du banc : capture les beacons Remote ID et vérifie TESLA, ou DRIP.
//!
//! ```text
//! detecteur --interface wlan1 --cle-publique ~/banc-rid/cle-publique.bin
//!           [--duree-s 70] [--ecart-ms 50] [--registre ~/banc-rid/registre.bin] [--verbeux]
//! detecteur --drip --interface wlan1 [--duree-s 70] [--tolerance-s 1] [--verbeux]
//! ```
//!
//! Avec `--drip` (étape 2.4), seule la clé de l'autorité est connue à l'avance (`banc::drip`) ;
//! le « délai d'ancrage » du bilan est alors celui du premier Link vérifié.
//!
//! Avec `--registre`, l'ancrage est lu dans ce fichier avant l'écoute (distribué hors radio,
//! option de l'étape 2.4) : le délai d'ancrage du bilan est alors 0, et les fragments ignorés.
//!
//! À la fin, le bilan : délai avant l'ancrage vérifié et avant la première position
//! authentifiée, puis les comptes de chaque signal, par adresse source.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use banc::bilan::{Bilan, adresse, adresse_texte, nom, nom_drip, origine};
use banc::cles::{lire_ancrage, lire_cle_publique};
use banc::drip::cle_autorite;
use banc::options::Options;
use banc::radio::Radio;
use banc::{horodatage_f3411, maintenant_ms};
use rid_auth::detecteur::{Detecteur, Signal};
use rid_drip::detecteur::{DetecteurDrip, SignalDrip};
use rid_trames::beacon::extraire;

/// Places du récepteur TESLA pour les messages en attente (d = 2, une trame bloc par seconde,
/// plus ce qu'un attaquant ajoute).
const CAPACITE: usize = 16;

fn principal() -> Result<(), String> {
    let o = Options::depuis(std::env::args().skip(1))?;
    let interface = o.texte("interface", "wlan1");
    let chemin = PathBuf::from(o.texte("cle-publique", "cle-publique.bin"));
    let duree_s: u64 = o.nombre("duree-s", 70)?;
    let verbeux = o.drapeau("verbeux");

    let mut radio = Radio::ouvrir(&interface, Duration::from_millis(50)).map_err(|e| {
        format!("{interface} : {e} (mode moniteur ? capacité cap_net_raw ? voir preparer.sh)")
    })?;
    if o.drapeau("drip") {
        return ecoute_drip(&o, &mut radio, &interface, duree_s, verbeux);
    }
    let cle = lire_cle_publique(&chemin).map_err(|e| format!("{} : {e}", chemin.display()))?;
    let ecart_ms = o.nombre("ecart-ms", 50)?;
    let registre = o.texte("registre", "");
    let debut = maintenant_ms();
    let mut bilan = Bilan::nouveau(debut);
    let mut detecteur = if registre.is_empty() {
        Detecteur::<CAPACITE>::nouveau(cle, ecart_ms)
    } else {
        let ancrage =
            lire_ancrage(&PathBuf::from(&registre)).map_err(|e| format!("{registre} : {e}"))?;
        let d = Detecteur::<CAPACITE>::avec_ancrage(cle, ecart_ms, &ancrage)
            .map_err(|e| format!("{registre} : ancrage refusé ({e:?})"))?;
        // Dans le bilan, la source 00:00:00:00:00:00 désigne le registre.
        bilan.noter(debut, [0; 6], &Signal::AncrageComplet);
        d
    };
    let mut trames = 0u64;
    println!("détecteur : écoute sur {interface} pendant {duree_s} s");

    while maintenant_ms() < debut + duree_s * 1000 {
        let Some(trame) = radio.recevoir().map_err(|e| e.to_string())? else {
            continue;
        };
        let Some(extrait) = extraire(trame) else {
            continue; // pas un beacon Remote ID
        };
        trames += 1;
        let t = maintenant_ms();
        // L'origine (adresse de la radio émettrice) suit chaque message en attente : un signal
        // est attribué à la trame qui portait le message, pas à celle qui révèle la clé.
        detecteur.traiter(
            t,
            extrait.pack,
            origine(&extrait.source),
            &mut |signal: Signal, o| {
                let source = adresse(o);
                if verbeux {
                    let detail = match &signal {
                        Signal::Authentifie {
                            intervalle,
                            position,
                            ..
                        } => format!(
                            " i={intervalle} lat={:.6} lon={:.6}",
                            position.latitude_deg(),
                            position.longitude_deg()
                        ),
                        Signal::Rejete { intervalle, .. }
                        | Signal::BlocAvantAncrage { intervalle } => {
                            format!(" i={intervalle}")
                        }
                        _ => String::new(),
                    };
                    println!(
                        "{:>7} ms  {}  {}{detail}",
                        t - debut,
                        adresse_texte(&source),
                        nom(&signal)
                    );
                }
                bilan.noter(t, source, &signal);
            },
        );
    }
    println!("--- bilan ({trames} beacons Remote ID reçus) ---");
    print!("{}", bilan.texte());
    Ok(())
}

/// La même écoute, vérifiée par DRIP.
fn ecoute_drip(
    o: &Options,
    radio: &mut Radio,
    interface: &str,
    duree_s: u64,
    verbeux: bool,
) -> Result<(), String> {
    let mut detecteur =
        DetecteurDrip::nouveau(cle_autorite().verifying_key(), o.nombre("tolerance-s", 1)?);
    let debut = maintenant_ms();
    let mut bilan = Bilan::nouveau(debut);
    let mut trames = 0u64;
    println!("détecteur DRIP : écoute sur {interface} pendant {duree_s} s");
    while maintenant_ms() < debut + duree_s * 1000 {
        let Some(trame) = radio.recevoir().map_err(|e| e.to_string())? else {
            continue;
        };
        let Some(extrait) = extraire(trame) else {
            continue;
        };
        trames += 1;
        let t = maintenant_ms();
        let source = extrait.source;
        detecteur.traiter(
            horodatage_f3411(t),
            extrait.pack,
            &mut |signal: SignalDrip| {
                if verbeux {
                    let detail = match &signal {
                        SignalDrip::Authentifie { position, .. } => format!(
                            " lat={:.6} lon={:.6}",
                            position.latitude_deg(),
                            position.longitude_deg()
                        ),
                        _ => String::new(),
                    };
                    println!(
                        "{:>7} ms  {}  {}{detail}",
                        t - debut,
                        adresse_texte(&source),
                        nom_drip(&signal)
                    );
                }
                bilan.noter_drip(t, source, &signal);
            },
        );
    }
    println!("--- bilan ({trames} beacons Remote ID reçus) ---");
    print!("{}", bilan.texte());
    Ok(())
}

fn main() -> ExitCode {
    match principal() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("detecteur : {e}");
            ExitCode::FAILURE
        }
    }
}
