//! DRIP sur le banc (étape 2.4) : les clés et le Link du vol.
//!
//! Modèle de confiance, pour comparer à égalité avec TESLA : le détecteur TESLA reçoit la clé
//! ML-DSA du drone à l'avance ; le détecteur DRIP reçoit à l'avance la clé de l'**autorité**
//! (HDA), et apprend celle du drone par le Link qu'elle a signé. C'est le modèle de la RFC 9575
//! réduit à un seul maillon (la chaîne jusqu'à la racine est hors du banc).
//!
//! Comme pour ML-DSA (`cles`), les clés sont dérivées de graines d'un octet : reproductible, et
//! **évidemment pas** une façon acceptable de produire une vraie clé.

use ed25519_dalek::{SigningKey, VerifyingKey};
use rid_drip::emission::{Messages, paquet_link, paquet_position};
use rid_drip::{TAILLE_DET, TAILLE_LINK, signer_link};
use rid_trames::message::Position;

use crate::calendrier::Contenu;

/// DET du drone du banc (un vrai DET est calculé à partir de la clé, RFC 9374).
pub const DET_DRONE: [u8; TAILLE_DET] = *b"DET-BANC-RID-001";
/// DET de l'autorité du banc.
pub const DET_AUTORITE: [u8; TAILLE_DET] = *b"DET-HDA-BANC-001";
/// Graine de l'autorité : sa clé publique est « pré-installée » dans le détecteur.
const GRAINE_AUTORITE: u8 = 0xA5;
/// Durée de validité du Link, à partir de son émission : une journée.
const VALIDITE_LINK_S: u32 = 86_400;

/// La clé Ed25519 du drone, dérivée de `graine`.
pub fn cle_drone(graine: u8) -> SigningKey {
    SigningKey::from_bytes(&[graine; 32])
}

/// La clé de l'autorité (HDA).
pub fn cle_autorite() -> SigningKey {
    SigningKey::from_bytes(&[GRAINE_AUTORITE; 32])
}

/// Le Link « l'autorité atteste la clé du drone », valide d'une minute avant `debut_s` à une
/// journée après (secondes depuis 2019).
pub fn link_du_vol(cle_drone: &VerifyingKey, debut_s: u32) -> [u8; TAILLE_LINK] {
    signer_link(
        &cle_autorite(),
        debut_s.saturating_sub(60),
        debut_s.saturating_add(VALIDITE_LINK_S),
        &DET_DRONE,
        cle_drone,
        &DET_AUTORITE,
    )
}

/// Le paquet du créneau `contenu` du calendrier, à `t_s` (secondes depuis 2019) : la position
/// signée, valide `validite_s` secondes, pour le créneau « bloc » ; le Link pour les autres.
pub fn paquet_du_creneau(
    contenu: Contenu,
    cle: &SigningKey,
    t_s: u32,
    validite_s: u32,
    position: &Position,
    link: &[u8; TAILLE_LINK],
) -> Messages {
    match contenu {
        Contenu::Bloc => paquet_position(
            cle,
            &DET_DRONE,
            t_s,
            t_s.saturating_add(validite_s),
            t_s,
            position,
        )
        .expect("Basic ID et Location : 2 messages, moins que les 4 permis"),
        Contenu::Fragment(_) => paquet_link(link, t_s),
    }
}
