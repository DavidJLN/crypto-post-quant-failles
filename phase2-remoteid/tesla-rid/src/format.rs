//! Le « bloc TESLA » : les octets ajoutés aux messages Remote ID à chaque intervalle.
//!
//! ```text
//!   octet 0       version du format (1)
//!   octets 1..5   numéro d'intervalle i (gros-boutiste)
//!   octets 5..15  étiquette des messages de l'intervalle i
//!   octets 15..31 clé révélée K_(i-d)
//! ```
//!
//! 31 octets : tient dans 2 pages d'authentification F3411 (17 + 23 = 40 octets utiles), ou dans
//! un champ supplémentaire de la trame du signalement électronique français.
//!
//! Le numéro d'intervalle est écrit en clair (4 octets) plutôt que déduit de l'heure de
//! réception : près d'un changement d'intervalle, le récepteur hésiterait. L'indice de la clé
//! révélée, lui, se déduit (i - d) : inutile de le transmettre.
//!
//! Le découpage en pages F3411 est fait par le crate `rid-auth` (étape 2.3c.2) : charge
//! `01 | bloc`, 32 octets, 2 pages d'authentification de type privé 0xA.

use crate::chaine::{Cle, TAILLE_CLE};
use crate::etiquette::{Etiquette, TAILLE_ETIQUETTE};

/// Version du format.
pub const VERSION: u8 = 1;

/// Taille d'un bloc encodé.
pub const TAILLE_BLOC: usize = 1 + 4 + TAILLE_ETIQUETTE + TAILLE_CLE;

/// Un bloc décodé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bloc {
    /// L'intervalle i des messages qu'accompagne ce bloc.
    pub intervalle: u32,
    /// L'étiquette de ces messages.
    pub etiquette: Etiquette,
    /// La clé K_(i-d), révélée maintenant qu'elle ne protège plus rien.
    pub cle_revelee: Cle,
}

/// Pourquoi des octets ne forment pas un bloc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurFormat {
    /// Pas exactement `TAILLE_BLOC` octets.
    MauvaiseTaille,
    /// Version de format inconnue.
    VersionInconnue(u8),
}

impl Bloc {
    /// Encode le bloc en octets.
    pub fn encoder(&self) -> [u8; TAILLE_BLOC] {
        let mut o = [0u8; TAILLE_BLOC];
        o[0] = VERSION;
        o[1..5].copy_from_slice(&self.intervalle.to_be_bytes());
        o[5..15].copy_from_slice(&self.etiquette);
        o[15..31].copy_from_slice(&self.cle_revelee);
        o
    }

    /// Décode des octets reçus. On vérifie la taille et la version AVANT de lire quoi que ce
    /// soit : des octets venus de la radio ne sont jamais dignes de confiance.
    pub fn decoder(octets: &[u8]) -> Result<Bloc, ErreurFormat> {
        if octets.len() != TAILLE_BLOC {
            return Err(ErreurFormat::MauvaiseTaille);
        }
        if octets[0] != VERSION {
            return Err(ErreurFormat::VersionInconnue(octets[0]));
        }
        let mut intervalle = [0u8; 4];
        intervalle.copy_from_slice(&octets[1..5]);
        let mut etiquette = [0u8; TAILLE_ETIQUETTE];
        etiquette.copy_from_slice(&octets[5..15]);
        let mut cle_revelee = [0u8; TAILLE_CLE];
        cle_revelee.copy_from_slice(&octets[15..31]);
        Ok(Bloc {
            intervalle: u32::from_be_bytes(intervalle),
            etiquette,
            cle_revelee,
        })
    }
}
