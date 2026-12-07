//! Trames Remote ID (ASTM F3411 / ASD-STAN EN 4709-002) et beacon Wi-Fi, pour le banc virtuel.
//!
//! Format repris de la bibliothèque de référence opendroneid-core-c (la norme F3411 elle-même est
//! payante, non lue) ; les tests comparent chaque octet à cette référence.
//!
//! ```text
//!   trame 802.11 beacon
//!   └── élément « propre au fournisseur » (0xDD), OUI ASTM FA:0B:BC, type 0x0D
//!       └── compteur (1 octet) + paquet de messages (Message Pack, type 0xF)
//!           └── jusqu'à 9 messages de 25 octets : Basic ID, Location, pages d'Authentication…
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod beacon;
pub mod message;
pub mod pack;
