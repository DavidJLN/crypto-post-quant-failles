//! TESLA dans les trames Remote ID : fabrication des trames (drone) et détecteur (sol).
//!
//! Chaque trame porte un paquet F3411 : Basic ID + Location + **une** charge d'authentification
//! de type privé `0xA` (la référence range les pages par numéro : une seule charge par paquet).
//! Le premier octet de la charge dit ce qu'elle contient :
//!
//! ```text
//!   01 | bloc TESLA (31 o)                                  → 32 o, 2 pages
//!   02 | n° de fragment | nombre de fragments | ≤ 152 o d'ancrage   → ≤ 155 o, ≤ 7 pages
//! ```
//!
//! L'ancrage (2 477 octets = paramètres 57 + signature ML-DSA-44 2 420) voyage en 18 fragments :
//! le n° 0, la **tête**, porte l'empreinte de chacun des 17 **morceaux** (n° 1 à 17), qui portent
//! l'ancrage lui-même. Sans la tête, un seul faux morceau suffisait à faire échouer tout
//! l'ancrage, à chaque cycle (déni de service mesuré en 2.3c.4) ; avec elle, le détecteur écarte
//! les morceaux qui ne correspondent à aucune tête (voir `detecteur`).
//! L'étiquette TESLA d'une trame bloc couvre **les octets exacts du Basic ID et de la Location**
//! de cette trame : la position est authentifiée, et l'identifiant lié à celui de l'ancrage.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod detecteur;
pub mod emission;

use rid_trames::message::TAILLE_MESSAGE;
use tesla_rid::ancrage::{TAILLE_PARAMETRES, TAILLE_SIGNATURE};

/// Type d'authentification F3411 utilisé (0xA à 0xF : usage privé).
pub const TYPE_AUTH: u8 = 0xA;
/// Premier octet d'une charge « bloc TESLA ».
pub const SOUS_TYPE_BLOC: u8 = 1;
/// Premier octet d'une charge « fragment d'ancrage ».
pub const SOUS_TYPE_FRAGMENT: u8 = 2;

/// L'ancrage complet : paramètres puis signature.
pub const TAILLE_ANCRAGE: usize = TAILLE_PARAMETRES + TAILLE_SIGNATURE;
/// Octets d'ancrage par fragment : 7 pages (17 + 6 × 23 = 155 octets) moins 3 octets d'en-tête.
/// Avec le Basic ID et la Location, la trame fait alors 9 messages, le maximum d'un paquet.
pub const TAILLE_FRAGMENT: usize = 152;
/// Nombre de morceaux de l'ancrage (fragments n° 1 à 17).
pub const FRAGMENTS_DONNEES: usize = TAILLE_ANCRAGE.div_ceil(TAILLE_FRAGMENT);
/// Nombre total de fragments : la tête (n° 0) puis les morceaux.
pub const NOMBRE_FRAGMENTS: usize = 1 + FRAGMENTS_DONNEES;

/// Taille d'une empreinte de morceau : 8 octets de SHA-256.
///
/// Pourquoi 8 suffisent : pour qu'un faux morceau soit pris pour le vrai, il faudrait trouver un
/// autre contenu de même empreinte (seconde préimage), soit environ 2⁶⁴ calculs, pendant le vol.
/// Et même réussi, ce faux ferait seulement échouer la signature : un déni de service, pas une
/// falsification, que la signature ML-DSA empêche de toute façon.
pub const TAILLE_EMPREINTE: usize = 8;
/// Taille de la tête : une empreinte par morceau (136 octets, tient dans un fragment).
pub const TAILLE_TETE: usize = FRAGMENTS_DONNEES * TAILLE_EMPREINTE;
const _: () = assert!(TAILLE_TETE <= TAILLE_FRAGMENT);

/// L'empreinte du morceau n° `n` (1 à 17) : SHA-256(séparateur ‖ n ‖ morceau), tronqué.
/// Le numéro y entre : un vrai morceau présenté sous un autre numéro ne correspond pas.
pub fn empreinte(n: usize, morceau: &[u8]) -> [u8; TAILLE_EMPREINTE] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"rid-auth fragment v1");
    h.update([n as u8]);
    h.update(morceau);
    let complet = h.finalize();
    let mut e = [0u8; TAILLE_EMPREINTE];
    e.copy_from_slice(&complet[..TAILLE_EMPREINTE]);
    e
}

/// Le morceau n° `n` (1 à 17) de l'ancrage : ses octets `(n − 1) × 152` à `n × 152` (le dernier
/// est plus court : 45 octets).
pub fn morceau(ancrage: &[u8; TAILLE_ANCRAGE], n: usize) -> &[u8] {
    let debut = (n - 1) * TAILLE_FRAGMENT;
    &ancrage[debut..(debut + TAILLE_FRAGMENT).min(TAILLE_ANCRAGE)]
}

/// Ce que couvre l'étiquette TESLA : Basic ID puis Location, tels qu'émis.
pub const TAILLE_MESSAGE_AUTHENTIFIE: usize = 2 * TAILLE_MESSAGE;
