//! Le bloc TESLA dans un Frame DRIP (RFC 9575, §4.5) : une authentification **hybride**.
//!
//! Spécification : `brouillon/draft-drip-tesla-frame-00.md`. En bref, chaque trame porte
//! Basic ID + Location + un Frame (SAM Type 0x04) de Frame Type expérimental 0xF0 :
//!
//! ```text
//!   Frame Type 0xF0 | bloc TESLA (31 o) | empreinte des messages couverts (8 o)
//! ```
//!
//! - Le Frame est signé par le drone en Ed25519, comme tout Frame : un observateur DRIP actuel
//!   vérifie la signature, et l'empreinte lui authentifie la position (comme un Wrapper).
//! - Le bloc TESLA porte l'étiquette de ces mêmes messages et la clé révélée K_(i−d) : un
//!   observateur qui a l'ancrage ML-DSA (reçu du registre) vérifie aussi l'étiquette. Il gagne
//!   la résistance au quantique (un faussaire qui casserait Ed25519 ne sait pas calculer
//!   l'étiquette) et le refus du rejeu au-delà de d intervalles.
//!
//! Les **messages couverts** sont ceux du paquet hors Authentication, rangés par Message Type
//! (la règle du Wrapper étendu) : ici Basic ID puis Location, les octets que couvrent déjà les
//! étiquettes de `rid-auth`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cshake;

pub use cshake::cshake128;

/// Taille de l'empreinte des messages couverts : 64 bits, comme dans un Manifest DRIP.
pub const TAILLE_EMPREINTE: usize = 8;

/// L'empreinte des Manifests DRIP pour un DET EdDSA/cSHAKE128 (RFC 9575, §4.4.3) :
/// cSHAKE128(octets, 64, "", "Remote ID Auth Hash").
pub fn empreinte(octets: &[u8]) -> [u8; TAILLE_EMPREINTE] {
    let mut e = [0u8; TAILLE_EMPREINTE];
    cshake128(octets, b"", b"Remote ID Auth Hash", &mut e);
    e
}

use ed25519_dalek::{SigningKey, VerifyingKey};
use rid_drip::emission::Messages;
use rid_drip::{ErreurDrip, Preuve, TAILLE_DET, TAILLE_FRAME_VIDE, TYPE_AUTH_SAM};
use rid_drip::{signer_frame, verifier_frame};
use rid_trames::auth::{PageAuth, Reassembleur, paginer};
use rid_trames::message::{Message, TAILLE_MESSAGE, TypeMessage, type_de};
use rid_trames::pack::MESSAGES_MAX as MESSAGES_PAQUET;
use tesla_rid::emetteur::Emetteur;
use tesla_rid::format::{Bloc, ErreurFormat, TAILLE_BLOC};

/// Frame Type du bloc TESLA : le premier de la plage expérimentale (RFC 9575, §8.1).
pub const TYPE_FRAME_TESLA: u8 = 0xF0;
/// Données du Frame : le bloc TESLA puis l'empreinte des messages couverts (39 octets).
pub const TAILLE_DONNEES: usize = TAILLE_BLOC + TAILLE_EMPREINTE;
/// Le Frame entier : 129 octets, 6 pages Authentication.
pub const TAILLE_FRAME_TESLA: usize = TAILLE_FRAME_VIDE + TAILLE_DONNEES;
/// Messages couverts au plus : un paquet de 9 messages moins les 6 pages du Frame.
pub const COUVERTS_MAX: usize = 3;

/// Pourquoi un paquet est refusé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurHybride {
    /// Pas de charge Authentication complète dans le paquet.
    SansCharge,
    /// Une charge d'un autre type d'authentification que DRIP (SAM, 5) : le type lu.
    TypeAuth(u8),
    /// Refusé par la couche DRIP : format, SAM Type ou signature.
    Drip(ErreurDrip),
    /// Un Frame valide, mais d'un autre Frame Type.
    TypeFrame(u8),
    /// Les données du Frame n'ont pas la taille d'un bloc TESLA et d'une empreinte.
    Longueur,
    /// Le bloc TESLA est illisible.
    Bloc(ErreurFormat),
    /// L'empreinte ne correspond pas aux messages du paquet : ils ont été modifiés.
    Empreinte,
    /// Plus de [`COUVERTS_MAX`] messages à couvrir.
    TropDeMessages,
    /// Intervalle hors de la chaîne TESLA : pas de bloc à émettre.
    HorsChaine,
}

/// Les messages couverts d'un paquet : hors Authentication, rangés par Message Type (ordre
/// stable), concaténés. C'est sur ces octets que portent l'étiquette TESLA et l'empreinte.
#[derive(Clone, Copy, Debug)]
pub struct Couverts {
    octets: [u8; COUVERTS_MAX * TAILLE_MESSAGE],
    longueur: usize,
}

impl Couverts {
    /// Range les messages du paquet.
    pub fn depuis(paquet: &[Message]) -> Result<Self, ErreurHybride> {
        let mut c = Self {
            octets: [0; COUVERTS_MAX * TAILLE_MESSAGE],
            longueur: 0,
        };
        for type_m in 0..16u8 {
            for m in paquet.iter().filter(|m| m[0] >> 4 == type_m) {
                if type_de(m[0]) == Some(TypeMessage::Authentification) {
                    continue;
                }
                let place = c
                    .octets
                    .get_mut(c.longueur..c.longueur + TAILLE_MESSAGE)
                    .ok_or(ErreurHybride::TropDeMessages)?;
                place.copy_from_slice(m);
                c.longueur += TAILLE_MESSAGE;
            }
        }
        Ok(c)
    }

    /// Les octets couverts.
    pub fn octets(&self) -> &[u8] {
        &self.octets[..self.longueur]
    }
}

/// Le paquet de l'intervalle `intervalle` : Basic ID, Location, puis le Frame (6 pages).
/// L'étiquette TESLA et l'empreinte couvrent Basic ID ‖ Location ; le Frame est signé par
/// `cle`, valide de `vnb` à `vna` (secondes depuis 2019). `horodatage_page` : celui de la
/// page 0.
#[allow(clippy::too_many_arguments)] // les champs du format, un par paramètre
pub fn paquet_hybride(
    cle: &SigningKey,
    det: &[u8; TAILLE_DET],
    vnb: u32,
    vna: u32,
    horodatage_page: u32,
    basic_id: &Message,
    position: &Message,
    emetteur: &Emetteur,
    intervalle: u32,
) -> Result<Messages, ErreurHybride> {
    let couverts = Couverts::depuis(&[*basic_id, *position])?;
    let bloc = emetteur
        .bloc(intervalle, couverts.octets())
        .ok_or(ErreurHybride::HorsChaine)?;
    let mut donnees = [0u8; TAILLE_DONNEES];
    donnees[..TAILLE_BLOC].copy_from_slice(&bloc.encoder());
    donnees[TAILLE_BLOC..].copy_from_slice(&empreinte(couverts.octets()));
    let (frame, n) = signer_frame(cle, vnb, vna, det, TYPE_FRAME_TESLA, &donnees)
        .map_err(ErreurHybride::Drip)?;
    let pages = paginer(TYPE_AUTH_SAM, horodatage_page, &frame[..n])
        .map_err(|_| ErreurHybride::Drip(ErreurDrip::Format))?;
    let mut m = [[0u8; TAILLE_MESSAGE]; MESSAGES_PAQUET];
    m[0] = *basic_id;
    m[1] = *position;
    for (place, page) in m[2..].iter_mut().zip(pages.iter()) {
        *place = *page;
    }
    Ok((m, 2 + pages.len()))
}

/// Un paquet dont la couche DRIP est vérifiée : signature Ed25519 et empreinte. Le bloc TESLA
/// reste à vérifier par un `Recepteur` (ancrage ML-DSA du registre), sur [`Self::messages`].
#[derive(Clone, Copy, Debug)]
pub struct FrameTesla {
    /// Période de validité et DET, signés.
    pub preuve: Preuve,
    /// Le bloc TESLA du Frame.
    pub bloc: Bloc,
    couverts: Couverts,
}

impl FrameTesla {
    /// Les messages couverts : ce que l'étiquette TESLA doit authentifier.
    pub fn messages(&self) -> &[u8] {
        self.couverts.octets()
    }
}

/// Vérifie la couche DRIP d'un paquet : recolle la charge Authentication, vérifie le Frame
/// (signature du drone, clé `cle` apprise par un Link), son Frame Type, puis l'empreinte des
/// messages couverts. La période de validité est à contrôler par l'appelant
/// ([`rid_drip::dans_la_fenetre`]).
pub fn verifier_paquet(
    cle: &VerifyingKey,
    paquet: &[Message],
) -> Result<FrameTesla, ErreurHybride> {
    let mut r = Reassembleur::new();
    let charge = paquet
        .iter()
        .filter(|m| type_de(m[0]) == Some(TypeMessage::Authentification))
        .filter_map(|m| PageAuth::decoder(m).ok())
        .find_map(|p| r.ajouter(&p))
        .ok_or(ErreurHybride::SansCharge)?;
    if charge.type_auth != TYPE_AUTH_SAM {
        return Err(ErreurHybride::TypeAuth(charge.type_auth));
    }
    let (preuve, type_frame, donnees) =
        verifier_frame(cle, charge.octets()).map_err(ErreurHybride::Drip)?;
    if type_frame != TYPE_FRAME_TESLA {
        return Err(ErreurHybride::TypeFrame(type_frame));
    }
    if donnees.len() != TAILLE_DONNEES {
        return Err(ErreurHybride::Longueur);
    }
    let (bloc, attendue) = donnees.split_at(TAILLE_BLOC);
    let bloc = Bloc::decoder(bloc).map_err(ErreurHybride::Bloc)?;
    let couverts = Couverts::depuis(paquet)?;
    if empreinte(couverts.octets()) != attendue {
        return Err(ErreurHybride::Empreinte);
    }
    Ok(FrameTesla {
        preuve,
        bloc,
        couverts,
    })
}
