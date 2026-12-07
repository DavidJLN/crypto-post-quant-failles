//! L'émetteur du banc : un drone légitime, ou un attaquant.
//!
//! ```text
//! emetteur --mode legitime      --interface wlan0 [--duree-s 60] [--trames 4] [--graine-cle 1]
//!                               [--cle-publique ~/banc-rid/cle-publique.bin]
//! emetteur --mode usurpateur    --interface wlan2 [--duree-s 60] [--trames 4]
//! emetteur --mode rejeu         --interface wlan2 [--duree-s 60] [--retard-ms 3000]
//! emetteur --mode falsification --interface wlan2 [--duree-s 60] [--decalage 10000]
//! ```
//!
//! - **legitime** : TESLA + ancrage ML-DSA, selon le calendrier (1 bloc + n − 1 fragments par
//!   seconde). Écrit la clé publique pour le détecteur (« pré-installation »).
//! - **usurpateur** : même identifiant, positions décalées de 1 km, aucune authentification.
//! - **rejeu** : écoute les beacons Remote ID des autres et les réémet `retard-ms` plus tard.
//! - **falsification** : écoute, déplace le drone (latitude + `decalage` × 1e-7 °) et réémet
//!   aussitôt, étiquette d'origine recopiée.
//!
//! Les attaquants émettent avec l'adresse MAC de leur propre radio : elle n'est pas authentifiée
//! (ils pourraient prendre celle du drone), mais elle permet de ventiler le bilan du détecteur.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use banc::attaque::{Rejoueur, falsifier};
use banc::calendrier::{Calendrier, Contenu};
use banc::cles::{ecrire_cle_publique, paire};
use banc::options::Options;
use banc::radio::{Radio, adresse_mac};
use banc::trajectoire::Trajectoire;
use banc::{beacon, horodatage_f3411, maintenant_ms};
use rid_auth::emission::{Trame, ancrage_en_octets, trame_bloc, trame_fragment};
use rid_trames::beacon::extraire;
use rid_trames::message::BasicId;
use rid_trames::pack::{TAILLE_MAX_PACK, encoder_pack};
use tesla_rid::ancrage::signer;
use tesla_rid::emetteur::Emetteur;

/// L'identifiant du drone du banc (numéro de série fictif).
const IDENTIFIANT: [u8; 20] = *b"BANC-RID-0001\0\0\0\0\0\0\0";
const DUREE_INTERVALLE_MS: u64 = 1000;
const DELAI: u32 = 2;

fn basic_id() -> BasicId {
    BasicId {
        type_aeronef: 2,
        type_id: 1,
        identifiant: IDENTIFIANT,
    }
}

fn paquet(messages: &[[u8; 25]]) -> Vec<u8> {
    let mut sortie = [0u8; TAILLE_MAX_PACK];
    let n = encoder_pack(messages, &mut sortie).expect("au plus 9 messages permis");
    sortie[..n].to_vec()
}

/// Attend jusqu'à l'instant `t_ms`.
fn attendre(t_ms: u64) {
    let maintenant = maintenant_ms();
    if t_ms > maintenant {
        std::thread::sleep(Duration::from_millis(t_ms - maintenant));
    }
}

/// 16 octets aléatoires du noyau : la graine de la chaîne TESLA.
fn graine_aleatoire() -> std::io::Result<[u8; 16]> {
    let mut g = [0u8; 16];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut g)?;
    Ok(g)
}

/// Un émetteur de trames : radio, adresse, numéro de séquence.
struct Antenne {
    radio: Radio,
    adresse: [u8; 6],
    sequence: u16,
    envoyees: u64,
}

impl Antenne {
    fn emettre(&mut self, pack: &[u8]) -> std::io::Result<()> {
        let trame = beacon(self.adresse, self.sequence, self.sequence as u8, pack);
        self.sequence = (self.sequence + 1) & 0x0FFF;
        self.envoyees += 1;
        self.radio.emettre(&trame)
    }
}

fn legitime(o: &Options, antenne: &mut Antenne) -> Result<(), String> {
    let duree_s: u32 = o.nombre("duree-s", 60)?;
    let calendrier = Calendrier::nouveau(DUREE_INTERVALLE_MS, o.nombre("trames", 4)?)
        .ok_or("--trames : au moins 2")?;
    let (cle_privee, cle_publique) = paire(o.nombre("graine-cle", 1)?);
    let chemin = PathBuf::from(o.texte("cle-publique", "cle-publique.bin"));
    ecrire_cle_publique(&chemin, &cle_publique)
        .map_err(|e| format!("{}: {e}", chemin.display()))?;

    // Intervalle 0 = la seconde en cours ; on émet à partir de l'intervalle 1.
    let t0 = maintenant_ms() / DUREE_INTERVALLE_MS * DUREE_INTERVALLE_MS;
    let n = duree_s + DELAI; // de quoi révéler les clés des dernières secondes
    let drone = Emetteur::nouveau(
        graine_aleatoire().map_err(|e| e.to_string())?,
        IDENTIFIANT,
        t0,
        DUREE_INTERVALLE_MS as u32,
        n,
        DELAI,
    );
    let ancrage = ancrage_en_octets(drone.parametres(), &signer(drone.parametres(), &cle_privee));
    let trajectoire = Trajectoire::paris();
    println!(
        "drone légitime : T0 = {t0}, {n} intervalles, {} trames/s, clé publique dans {}",
        o.nombre("trames", 4u32)?,
        chemin.display()
    );

    for i in 1..=duree_s {
        for (decalage, contenu) in calendrier.creneaux(i) {
            let t = t0 + u64::from(i) * DUREE_INTERVALLE_MS + decalage;
            attendre(t);
            let position = trajectoire.position((t - t0) as f64 / 1000.0);
            let horodatage = horodatage_f3411(t);
            let trame: Trame = match contenu {
                Contenu::Bloc => trame_bloc(&basic_id(), &position, &drone, i, horodatage),
                Contenu::Fragment(k) => {
                    trame_fragment(&basic_id(), &position, &ancrage, k, horodatage)
                }
            }
            .expect("intervalle et fragment dans les bornes");
            antenne
                .emettre(&paquet(trame.messages()))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn usurpateur(o: &Options, antenne: &mut Antenne) -> Result<(), String> {
    let duree_s: u64 = o.nombre("duree-s", 60)?;
    let trames: u64 = o.nombre("trames", 4)?;
    let debut = maintenant_ms();
    let trajectoire = Trajectoire::paris();
    let mut t = debut;
    while t < debut + duree_s * 1000 {
        t += 1000 / trames.max(1);
        attendre(t);
        let mut position = trajectoire.position((t - debut) as f64 / 1000.0);
        position.latitude += 90_000; // ≈ 1 km plus au nord
        antenne
            .emettre(&paquet(&[basic_id().encoder(), position.encoder()]))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Rejeu ou falsification : écoute et réémet.
fn ecoute(o: &Options, antenne: &mut Antenne, mode: &str) -> Result<(), String> {
    let duree_s: u64 = o.nombre("duree-s", 60)?;
    let mut rejoueur = Rejoueur::nouveau(o.nombre("retard-ms", 3000)?);
    let decalage: i32 = o.nombre("decalage", 10_000)?;
    let fin = maintenant_ms() + duree_s * 1000;
    while maintenant_ms() < fin {
        let entendu = match antenne.radio.recevoir().map_err(|e| e.to_string())? {
            Some(trame) => extraire(trame)
                .filter(|e| e.source != antenne.adresse) // pas nos propres trames
                .map(|e| e.pack.to_vec()),
            None => None,
        };
        if let Some(pack) = entendu {
            if mode == "rejeu" {
                rejoueur.ajouter(maintenant_ms(), pack);
            } else if let Some(faux) = falsifier(&pack, decalage) {
                antenne.emettre(&faux).map_err(|e| e.to_string())?;
            }
        }
        for pack in rejoueur.dues(maintenant_ms()) {
            antenne.emettre(&pack).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn principal() -> Result<(), String> {
    let o = Options::depuis(std::env::args().skip(1))?;
    let interface = o.texte("interface", "wlan0");
    let mode = o.texte("mode", "legitime");
    let mut antenne = Antenne {
        radio: Radio::ouvrir(&interface, Duration::from_millis(20)).map_err(|e| {
            format!("{interface} : {e} (mode moniteur ? capacité cap_net_raw ? voir preparer.sh)")
        })?,
        adresse: adresse_mac(&interface).map_err(|e| format!("{interface} : {e}"))?,
        sequence: 0,
        envoyees: 0,
    };
    match mode.as_str() {
        "legitime" => legitime(&o, &mut antenne)?,
        "usurpateur" => usurpateur(&o, &mut antenne)?,
        "rejeu" | "falsification" => ecoute(&o, &mut antenne, &mode)?,
        autre => return Err(format!("mode inconnu « {autre} »")),
    }
    println!("{mode} : {} trames émises", antenne.envoyees);
    Ok(())
}

fn main() -> ExitCode {
    match principal() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("emetteur : {e}");
            ExitCode::FAILURE
        }
    }
}
