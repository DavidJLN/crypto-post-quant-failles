//! La paire de clés ML-DSA du drone, et la clé publique « pré-installée » dans le détecteur.
//!
//! Sur le banc, la paire est dérivée d'une graine d'un octet (FIPS 204 `KeyGen` à partir d'une
//! graine de 32 octets, ici répétée) : c'est reproductible, et **évidemment pas** une façon
//! acceptable de produire une vraie clé. Un vrai drone tirerait sa graine d'un générateur
//! aléatoire matériel et ne la quitterait jamais.

use std::io;
use std::path::Path;

use ml_dsa::{EncodedVerifyingKey, KeyGen, MlDsa44};
use tesla_rid::ancrage::{CleDeSignature, CleDeVerification};

/// La paire de clés dérivée de `graine` (banc seulement).
pub fn paire(graine: u8) -> (CleDeSignature, CleDeVerification) {
    let p = MlDsa44::from_seed(&[graine; 32].into());
    (p.signing_key().clone(), p.verifying_key().clone())
}

/// Écrit la clé publique encodée (1 312 octets pour ML-DSA-44).
pub fn ecrire_cle_publique(chemin: &Path, cle: &CleDeVerification) -> io::Result<()> {
    std::fs::write(chemin, cle.encode().as_slice())
}

/// Relit une clé publique écrite par [`ecrire_cle_publique`].
pub fn lire_cle_publique(chemin: &Path) -> io::Result<CleDeVerification> {
    let octets = std::fs::read(chemin)?;
    let encodee = EncodedVerifyingKey::<MlDsa44>::try_from(octets.as_slice()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("clé publique de {} octets, 1312 attendus", octets.len()),
        )
    })?;
    Ok(CleDeVerification::decode(&encodee))
}

/// Le « registre » du banc : l'ancrage du vol, déposé par le drone au décollage, et lu par le
/// détecteur avant d'écouter (option de l'étape 2.4 : l'ancrage distribué hors radio).
pub fn ecrire_ancrage(chemin: &Path, ancrage: &[u8; rid_auth::TAILLE_ANCRAGE]) -> io::Result<()> {
    std::fs::write(chemin, ancrage)
}

/// Relit un ancrage écrit par [`ecrire_ancrage`] (2 477 octets).
pub fn lire_ancrage(chemin: &Path) -> io::Result<[u8; rid_auth::TAILLE_ANCRAGE]> {
    let octets = std::fs::read(chemin)?;
    octets.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ancrage de {} octets, {} attendus",
                octets.len(),
                rid_auth::TAILLE_ANCRAGE
            ),
        )
    })
}
