//! Le banc virtuel : ce que partagent l'émetteur et le détecteur.
//!
//! Tout ici sauf `radio` est testé sans radio (`tests/banc.rs`) ; `radio` se teste sur le banc.

pub mod attaque;
pub mod bilan;
pub mod calendrier;
pub mod cles;
pub mod drip;
pub mod options;
pub mod radio;
pub mod trajectoire;

use std::time::{SystemTime, UNIX_EPOCH};

/// L'heure de la machine, en millisecondes depuis 1970. Émetteur et détecteur tournent sur la
/// même machine : même horloge (l'écart d'horloge, lui, a été étudié au simulateur, étape 2.2).
pub fn maintenant_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Un paquet F3411 emballé dans un beacon Wi-Fi (sans radiotap : `Radio::emettre` l'ajoute).
pub fn beacon(adresse: [u8; 6], sequence: u16, compteur: u8, pack: &[u8]) -> Vec<u8> {
    let parametres = rid_trames::beacon::ParametresBeacon {
        adresse,
        ssid: b"RID-BANC",
        intervalle_tu: 100,
        horodatage_us: maintenant_ms() * 1000,
        sequence,
    };
    let mut trame = vec![0u8; 512];
    let n = rid_trames::beacon::construire_beacon(&parametres, compteur, pack, &mut trame)
        .expect("paquet ≤ 228 octets, SSID de 8 octets : le beacon tient toujours");
    trame.truncate(n);
    trame
}

/// Secondes depuis le 1er janvier 2019 (horodatage des pages d'authentification F3411).
pub fn horodatage_f3411(t_ms: u64) -> u32 {
    const DEBUT_2019_S: u64 = 1_546_300_800;
    (t_ms / 1000).saturating_sub(DEBUT_2019_S) as u32
}
