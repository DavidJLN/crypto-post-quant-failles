//! Côté drone : les paquets DRIP, selon la configuration recommandée pour le Wi-Fi (RFC 9575,
//! §6.4) : un paquet « Basic ID + Location + Wrapper étendu », et un paquet Link.

use ed25519_dalek::SigningKey;
use rid_trames::auth::paginer;
use rid_trames::message::{BasicId, Message, Position, TAILLE_MESSAGE};
use rid_trames::pack::MESSAGES_MAX;

use crate::{ErreurDrip, TAILLE_DET, TAILLE_LINK, TYPE_AUTH_SAM, signer_wrapper_etendu};

/// Les messages d'un paquet : `.1` messages valides au début de `.0`.
pub type Messages = ([Message; MESSAGES_MAX], usize);

/// Le Basic ID qui annonce le DET : type d'identifiant 4 (*Specific Session ID*), type de
/// session 0x01 (DRIP), puis les 16 octets du DET (RFC 9575, annexe B.2.1).
pub fn basic_id_drip(det: &[u8; TAILLE_DET]) -> BasicId {
    let mut identifiant = [0u8; 20];
    identifiant[0] = 0x01;
    identifiant[1..1 + TAILLE_DET].copy_from_slice(det);
    BasicId {
        type_aeronef: 2,
        type_id: 4,
        identifiant,
    }
}

/// Le paquet de position : Basic ID, Location, puis le Wrapper étendu qui les signe (5 pages),
/// valide de `vnb` à `vna`. `horodatage_page` : l'horodatage de la page 0 (secondes depuis 2019).
pub fn paquet_position(
    cle: &SigningKey,
    det: &[u8; TAILLE_DET],
    vnb: u32,
    vna: u32,
    horodatage_page: u32,
    position: &Position,
) -> Result<Messages, ErreurDrip> {
    let signes = [basic_id_drip(det).encoder(), position.encoder()];
    let wrapper = signer_wrapper_etendu(cle, vnb, vna, det, &signes)?;
    let pages =
        paginer(TYPE_AUTH_SAM, horodatage_page, &wrapper).map_err(|_| ErreurDrip::Format)?;
    let mut m = [[0u8; TAILLE_MESSAGE]; MESSAGES_MAX];
    m[..2].copy_from_slice(&signes);
    for (place, page) in m[2..].iter_mut().zip(pages.iter()) {
        *place = *page;
    }
    Ok((m, 2 + pages.len()))
}

/// Le paquet Link : ses 7 pages seules.
pub fn paquet_link(link: &[u8; TAILLE_LINK], horodatage_page: u32) -> Messages {
    let pages = paginer(TYPE_AUTH_SAM, horodatage_page, link).expect("137 octets : 7 pages");
    let mut m = [[0u8; TAILLE_MESSAGE]; MESSAGES_MAX];
    for (place, page) in m.iter_mut().zip(pages.iter()) {
        *place = *page;
    }
    (m, pages.len())
}
