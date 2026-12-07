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
//! L'ancrage (2 477 octets = paramètres 57 + signature ML-DSA-44 2 420) voyage en 17 fragments.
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
/// Nombre de fragments de l'ancrage.
pub const NOMBRE_FRAGMENTS: usize = TAILLE_ANCRAGE.div_ceil(TAILLE_FRAGMENT);

/// Ce que couvre l'étiquette TESLA : Basic ID puis Location, tels qu'émis.
pub const TAILLE_MESSAGE_AUTHENTIFIE: usize = 2 * TAILLE_MESSAGE;
