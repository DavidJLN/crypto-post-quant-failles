//! Les étiquettes : le MAC tronqué joint aux messages d'un intervalle.
//!
//! ```text
//!   étiquette = 10 premiers octets de HMAC-SHA-256(clé = K'_i, message = i || message)
//! ```
//!
//! où i est le numéro d'intervalle sur 4 octets, gros-boutiste. Mettre i dans le calcul empêche
//! de recopier une étiquette valide d'un intervalle vers un autre.
//!
//! Pourquoi 10 octets (80 bits) : un faussaire doit DEVINER l'étiquette avant que la clé soit
//! révélée, sans pouvoir essayer en ligne plus d'une fois par message ; 2^-80 de chances par
//! essai est très largement suffisant. Galileo OSNMA descend jusqu'à 20 à 40 bits par étiquette,
//! en cumulant plusieurs étiquettes (voir RESULTATS-2.1.md, §5). Un ordinateur quantique
//! n'aide pas : l'algorithme de Grover ne s'applique pas à une devinette en ligne en temps limité.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::chaine::Cle;

/// Taille d'une étiquette : 80 bits.
pub const TAILLE_ETIQUETTE: usize = 10;

/// Une étiquette.
pub type Etiquette = [u8; TAILLE_ETIQUETTE];

/// Calcule l'étiquette de `message` pour l'intervalle `intervalle`, avec la clé de MAC K'_i.
pub fn calculer(cle_mac: &Cle, intervalle: u32, message: &[u8]) -> Etiquette {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(cle_mac).expect("HMAC accepte toute clé");
    mac.update(&intervalle.to_be_bytes());
    mac.update(message);
    let complet = mac.finalize().into_bytes();
    let mut e = [0u8; TAILLE_ETIQUETTE];
    e.copy_from_slice(&complet[..TAILLE_ETIQUETTE]);
    e
}

/// Vérifie une étiquette, en temps constant.
///
/// Une comparaison ordinaire (`==`) s'arrête au premier octet différent : en chronométrant,
/// un attaquant saurait combien d'octets il a devinés. `ct_eq` regarde toujours tous les octets.
pub fn verifier(cle_mac: &Cle, intervalle: u32, message: &[u8], etiquette: &Etiquette) -> bool {
    calculer(cle_mac, intervalle, message)
        .ct_eq(etiquette)
        .into()
}
