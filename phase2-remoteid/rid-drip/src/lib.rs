//! DRIP (RFC 9575) : les formats *Link* et *Wrapper*, signés en Ed25519. C'est le point de
//! comparaison de l'étape 2.4 avec notre construction (TESLA + ancrage ML-DSA, `rid-auth`).
//!
//! Toutes les charges voyagent dans des messages Authentication F3411 de type 5 (« méthode
//! spécifique », SAM), dont le premier octet est le *SAM Type* :
//!
//! ```text
//!   Link    : 01 | VNB 4 | VNA 4 | DET enfant 16 | HI enfant 32 | DET parent 16 | signature 64
//!             → 137 octets, 7 pages ; signé par le parent (ici, l'autorité HDA) sur les champs
//!             VNB à DET parent
//!   Wrapper : 02 | VNB 4 | VNA 4 | messages (0 à 4 × 25) | DET 16 | signature 64
//!             → 89 à 189 octets ; signé par le drone sur VNB ‖ VNA ‖ messages ‖ DET
//! ```
//!
//! Le *Wrapper étendu* (§4.3.2), utilisé sur Wi-Fi : la charge ne contient aucun message (89
//! octets, 5 pages), mais la signature couvre les autres messages du même paquet, rangés par
//! type. VNB et VNA (*Valid Not Before / After*) bornent la période où la signature vaut : c'est
//! la seule protection de DRIP contre le rejeu (§9.1), environ 2 minutes selon la RFC.
//!
//! Hors du périmètre (le banc les remplace par une clé pré-installée) : la chaîne complète des
//! Links jusqu'à la racine, le *Manifest*, la correction d'erreurs du Bluetooth 4, et le calcul
//! du DET à partir de la clé (RFC 9374) : ici, le DET est un identifiant de 16 octets.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod detecteur;
pub mod emission;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rid_trames::message::{Message, TAILLE_MESSAGE, TypeMessage, type_de};

/// Type d'authentification F3411 des formats DRIP : 5, « méthode spécifique » (SAM).
pub const TYPE_AUTH_SAM: u8 = 5;
/// SAM Type du Link.
pub const SAM_LINK: u8 = 0x01;
/// SAM Type du Wrapper.
pub const SAM_WRAPPER: u8 = 0x02;

/// Taille d'un DET (*DRIP Entity Tag*, une adresse IPv6).
pub const TAILLE_DET: usize = 16;
/// Taille d'une clé publique Ed25519 (le *HI*, *Host Identity*).
pub const TAILLE_HI: usize = 32;
/// Taille d'une signature Ed25519 : le champ est fixe dans tous les formats DRIP.
pub const TAILLE_SIGNATURE: usize = 64;
/// Messages qu'un Wrapper peut signer au plus (§4.3).
pub const MESSAGES_MAX: usize = 4;

/// Taille d'un Link : SAM Type + 136 octets.
pub const TAILLE_LINK: usize = 1 + 4 + 4 + TAILLE_DET + TAILLE_HI + TAILLE_DET + TAILLE_SIGNATURE;
/// Taille d'un Wrapper étendu (sans message) : SAM Type + 88 octets.
pub const TAILLE_WRAPPER_ETENDU: usize = 1 + 4 + 4 + TAILLE_DET + TAILLE_SIGNATURE;

/// SAM Type du *Frame* (§4.5) : la structure signée, avec un *Frame Type* en tête de l'Evidence.
pub const SAM_FRAME: u8 = 0x04;
/// Taille d'un Frame sans données : SAM Type, VNB, VNA, Frame Type, DET, signature.
pub const TAILLE_FRAME_VIDE: usize = 1 + 4 + 4 + 1 + TAILLE_DET + TAILLE_SIGNATURE;
/// Données au plus dans un Frame (§4.5 : 111 octets après le Frame Type).
pub const FRAME_DONNEES_MAX: usize = 111;
/// Taille maximale d'un Frame (201 octets, la limite d'une charge).
pub const TAILLE_FRAME_MAX: usize = TAILLE_FRAME_VIDE + FRAME_DONNEES_MAX;

/// Pourquoi une charge DRIP est refusée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurDrip {
    /// Longueur ou nombre de messages incorrects (RFC 9575, figure 6), ou clé illisible.
    Format,
    /// Ce n'est pas le format attendu : le SAM Type lu.
    SamType(u8),
    /// La signature ne correspond pas.
    Signature,
}

/// Ce qu'un Wrapper vérifié atteste : la période de validité et l'identité du signataire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preuve {
    /// *Valid Not Before*, tel qu'écrit (secondes ; F3411 compte depuis le 1er janvier 2019).
    pub vnb: u32,
    /// *Valid Not After*, même unité.
    pub vna: u32,
    /// Le DET du drone signataire.
    pub det: [u8; TAILLE_DET],
}

/// Vrai si `maintenant` (même unité que VNB et VNA) est dans la période de validité, bornes
/// comprises.
pub fn dans_la_fenetre(preuve: &Preuve, maintenant: u32) -> bool {
    (preuve.vnb..=preuve.vna).contains(&maintenant)
}

/// Les messages à signer, hors messages Authentication, rangés par type (ordre stable). Au plus
/// [`MESSAGES_MAX`], sinon `Format`.
fn ranger(messages: &[Message]) -> Result<([Message; MESSAGES_MAX], usize), ErreurDrip> {
    let mut ranges = [[0u8; TAILLE_MESSAGE]; MESSAGES_MAX];
    let mut n = 0;
    for type_m in 0..16u8 {
        for m in messages.iter().filter(|m| m[0] >> 4 == type_m) {
            if type_de(m[0]) == Some(TypeMessage::Authentification) {
                continue;
            }
            *ranges.get_mut(n).ok_or(ErreurDrip::Format)? = *m;
            n += 1;
        }
    }
    Ok((ranges, n))
}

/// Ce que signe le drone : VNB ‖ VNA ‖ messages ‖ DET (au plus 4 + 4 + 100 + 16 octets).
struct Signe {
    octets: [u8; 8 + MESSAGES_MAX * TAILLE_MESSAGE + TAILLE_DET],
    longueur: usize,
}

impl Signe {
    fn nouveau(vnb: &[u8], vna: &[u8], messages: &[u8], det: &[u8]) -> Self {
        let mut s = Self {
            octets: [0; 8 + MESSAGES_MAX * TAILLE_MESSAGE + TAILLE_DET],
            longueur: 0,
        };
        for morceau in [vnb, vna, messages, det] {
            s.octets[s.longueur..s.longueur + morceau.len()].copy_from_slice(morceau);
            s.longueur += morceau.len();
        }
        s
    }

    fn octets(&self) -> &[u8] {
        &self.octets[..self.longueur]
    }
}

/// Signe un Wrapper étendu sur `messages` (ceux du paquet, au plus 4 hors Authentication).
pub fn signer_wrapper_etendu(
    cle: &SigningKey,
    vnb: u32,
    vna: u32,
    det: &[u8; TAILLE_DET],
    messages: &[Message],
) -> Result<[u8; TAILLE_WRAPPER_ETENDU], ErreurDrip> {
    let (ranges, n) = ranger(messages)?;
    let signe = Signe::nouveau(
        &vnb.to_le_bytes(),
        &vna.to_le_bytes(),
        ranges[..n].as_flattened(),
        det,
    );
    let signature = cle.sign(signe.octets());
    let mut w = [0u8; TAILLE_WRAPPER_ETENDU];
    w[0] = SAM_WRAPPER;
    w[1..5].copy_from_slice(&vnb.to_le_bytes());
    w[5..9].copy_from_slice(&vna.to_le_bytes());
    w[9..25].copy_from_slice(det);
    w[25..].copy_from_slice(&signature.to_bytes());
    Ok(w)
}

/// Vérifie un Wrapper. S'il contient des messages, la signature porte sur eux ; s'il n'en
/// contient aucun (Wrapper étendu), sur les messages de `paquet` hors Authentication.
pub fn verifier_wrapper(
    cle: &VerifyingKey,
    charge: &[u8],
    paquet: &[Message],
) -> Result<Preuve, ErreurDrip> {
    if charge.len() < TAILLE_WRAPPER_ETENDU {
        return Err(ErreurDrip::Format);
    }
    if charge[0] != SAM_WRAPPER {
        return Err(ErreurDrip::SamType(charge[0]));
    }
    let longueur_messages = charge.len() - TAILLE_WRAPPER_ETENDU;
    if !longueur_messages.is_multiple_of(TAILLE_MESSAGE)
        || longueur_messages / TAILLE_MESSAGE > MESSAGES_MAX
    {
        return Err(ErreurDrip::Format);
    }
    let (vnb, reste) = charge[1..].split_at(4);
    let (vna, reste) = reste.split_at(4);
    let (inclus, reste) = reste.split_at(longueur_messages);
    let (det, signature) = reste.split_at(TAILLE_DET);
    let (ranges, n) = ranger(paquet)?;
    let messages = if inclus.is_empty() {
        ranges[..n].as_flattened()
    } else {
        inclus
    };
    let signe = Signe::nouveau(vnb, vna, messages, det);
    let signature = Signature::from_slice(signature).map_err(|_| ErreurDrip::Format)?;
    cle.verify_strict(signe.octets(), &signature)
        .map_err(|_| ErreurDrip::Signature)?;
    let lire = |o: &[u8]| u32::from_le_bytes([o[0], o[1], o[2], o[3]]);
    Ok(Preuve {
        vnb: lire(vnb),
        vna: lire(vna),
        det: det.try_into().map_err(|_| ErreurDrip::Format)?,
    })
}

/// Signe un *Frame* (§4.5) : `type_frame` puis `donnees` forment l'Evidence de la structure
/// signée (§4.1). Rend les octets et leur nombre. Plus de [`FRAME_DONNEES_MAX`] : `Format`.
pub fn signer_frame(
    cle: &SigningKey,
    vnb: u32,
    vna: u32,
    det: &[u8; TAILLE_DET],
    type_frame: u8,
    donnees: &[u8],
) -> Result<([u8; TAILLE_FRAME_MAX], usize), ErreurDrip> {
    if donnees.len() > FRAME_DONNEES_MAX {
        return Err(ErreurDrip::Format);
    }
    let n = TAILLE_FRAME_VIDE + donnees.len();
    let mut f = [0u8; TAILLE_FRAME_MAX];
    f[0] = SAM_FRAME;
    f[1..5].copy_from_slice(&vnb.to_le_bytes());
    f[5..9].copy_from_slice(&vna.to_le_bytes());
    f[9] = type_frame;
    let fin_evidence = 10 + donnees.len();
    f[10..fin_evidence].copy_from_slice(donnees);
    f[fin_evidence..fin_evidence + TAILLE_DET].copy_from_slice(det);
    let signature = cle.sign(&f[1..fin_evidence + TAILLE_DET]);
    f[fin_evidence + TAILLE_DET..n].copy_from_slice(&signature.to_bytes());
    Ok((f, n))
}

/// Vérifie un *Frame* : rend la preuve, le *Frame Type* et les données. Comme le demande la RFC,
/// la signature est vérifiée quel que soit le Frame Type ; lire les données est l'affaire de
/// la spécification de ce type.
pub fn verifier_frame<'a>(
    cle: &VerifyingKey,
    charge: &'a [u8],
) -> Result<(Preuve, u8, &'a [u8]), ErreurDrip> {
    match charge.first() {
        Some(&SAM_FRAME) => {}
        Some(&autre) => return Err(ErreurDrip::SamType(autre)),
        None => return Err(ErreurDrip::Format),
    }
    if !(TAILLE_FRAME_VIDE..=TAILLE_FRAME_MAX).contains(&charge.len()) {
        return Err(ErreurDrip::Format);
    }
    let (signe, signature) = charge[1..].split_at(charge.len() - 1 - TAILLE_SIGNATURE);
    let signature = Signature::from_slice(signature).map_err(|_| ErreurDrip::Format)?;
    cle.verify_strict(signe, &signature)
        .map_err(|_| ErreurDrip::Signature)?;
    let (vnb, reste) = signe.split_at(4);
    let (vna, reste) = reste.split_at(4);
    let (evidence, det) = reste.split_at(reste.len() - TAILLE_DET);
    let lire = |o: &[u8]| u32::from_le_bytes([o[0], o[1], o[2], o[3]]);
    let preuve = Preuve {
        vnb: lire(vnb),
        vna: lire(vna),
        det: det.try_into().map_err(|_| ErreurDrip::Format)?,
    };
    Ok((preuve, evidence[0], &evidence[1..]))
}

/// Un Link décodé (*Broadcast Endorsement* : le parent atteste la clé de l'enfant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// *Valid Not Before*, posé par le parent.
    pub vnb: u32,
    /// *Valid Not After*, posé par le parent.
    pub vna: u32,
    /// DET de l'enfant (ici, le drone).
    pub det_enfant: [u8; TAILLE_DET],
    /// Clé publique de l'enfant.
    pub hi_enfant: [u8; TAILLE_HI],
    /// DET du parent (ici, l'autorité HDA).
    pub det_parent: [u8; TAILLE_DET],
    signature: [u8; TAILLE_SIGNATURE],
    signe: [u8; TAILLE_LINK - 1 - TAILLE_SIGNATURE],
}

impl Link {
    /// Vérifie la signature du parent.
    pub fn verifier(&self, cle_parent: &VerifyingKey) -> Result<(), ErreurDrip> {
        cle_parent
            .verify_strict(&self.signe, &Signature::from_bytes(&self.signature))
            .map_err(|_| ErreurDrip::Signature)
    }

    /// La clé publique de l'enfant, à n'utiliser qu'après [`Link::verifier`].
    pub fn cle_enfant(&self) -> Result<VerifyingKey, ErreurDrip> {
        VerifyingKey::from_bytes(&self.hi_enfant).map_err(|_| ErreurDrip::Format)
    }
}

/// Décode un Link (sans vérifier sa signature : voir [`Link::verifier`]).
pub fn decoder_link(charge: &[u8]) -> Result<Link, ErreurDrip> {
    if charge.len() != TAILLE_LINK {
        return Err(ErreurDrip::Format);
    }
    if charge[0] != SAM_LINK {
        return Err(ErreurDrip::SamType(charge[0]));
    }
    let c: &[u8; TAILLE_LINK] = charge.try_into().map_err(|_| ErreurDrip::Format)?;
    let mut signe = [0u8; TAILLE_LINK - 1 - TAILLE_SIGNATURE];
    signe.copy_from_slice(&c[1..TAILLE_LINK - TAILLE_SIGNATURE]);
    let mut link = Link {
        vnb: u32::from_le_bytes([c[1], c[2], c[3], c[4]]),
        vna: u32::from_le_bytes([c[5], c[6], c[7], c[8]]),
        det_enfant: [0; TAILLE_DET],
        hi_enfant: [0; TAILLE_HI],
        det_parent: [0; TAILLE_DET],
        signature: [0; TAILLE_SIGNATURE],
        signe,
    };
    link.det_enfant.copy_from_slice(&c[9..25]);
    link.hi_enfant.copy_from_slice(&c[25..57]);
    link.det_parent.copy_from_slice(&c[57..73]);
    link.signature.copy_from_slice(&c[73..]);
    Ok(link)
}

/// Le parent signe un Link qui atteste la clé `cle_enfant` du DET `det_enfant`.
pub fn signer_link(
    cle_parent: &SigningKey,
    vnb: u32,
    vna: u32,
    det_enfant: &[u8; TAILLE_DET],
    cle_enfant: &VerifyingKey,
    det_parent: &[u8; TAILLE_DET],
) -> [u8; TAILLE_LINK] {
    let mut l = [0u8; TAILLE_LINK];
    l[0] = SAM_LINK;
    l[1..5].copy_from_slice(&vnb.to_le_bytes());
    l[5..9].copy_from_slice(&vna.to_le_bytes());
    l[9..25].copy_from_slice(det_enfant);
    l[25..57].copy_from_slice(cle_enfant.as_bytes());
    l[57..73].copy_from_slice(det_parent);
    let signature = cle_parent.sign(&l[1..TAILLE_LINK - TAILLE_SIGNATURE]);
    l[TAILLE_LINK - TAILLE_SIGNATURE..].copy_from_slice(&signature.to_bytes());
    l
}
