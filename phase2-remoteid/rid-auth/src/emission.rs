//! Côté drone : fabriquer les trames. Le calendrier (quand envoyer un bloc, quand un fragment)
//! appartient au programme émetteur ; ici, seulement le contenu de chaque trame.

use rid_trames::auth::paginer;
use rid_trames::message::{BasicId, Message, Position, TAILLE_MESSAGE};
use rid_trames::pack::MESSAGES_MAX;
use tesla_rid::ancrage::{Parametres, SignatureAncrage, signature_en_octets};
use tesla_rid::emetteur::Emetteur;
use tesla_rid::format::TAILLE_BLOC;

use crate::{
    NOMBRE_FRAGMENTS, SOUS_TYPE_BLOC, SOUS_TYPE_FRAGMENT, TAILLE_ANCRAGE, TAILLE_FRAGMENT,
    TAILLE_MESSAGE_AUTHENTIFIE, TYPE_AUTH,
};

/// Les messages d'une trame, prêts à être mis en paquet (`rid_trames::pack::encoder_pack`).
#[derive(Clone, Copy, Debug)]
pub struct Trame {
    messages: [Message; MESSAGES_MAX],
    nombre: usize,
}

impl Trame {
    /// Les messages, dans l'ordre : Basic ID, Location, pages d'authentification.
    pub fn messages(&self) -> &[Message] {
        &self.messages[..self.nombre]
    }

    /// Basic ID + Location + les pages de `charge`.
    fn nouvelle(basic_id: &Message, position: &Message, charge: &[u8], horodatage: u32) -> Self {
        let pages = paginer(TYPE_AUTH, horodatage, charge)
            .expect("charges de 1 à 155 octets, type 0xA : pagination toujours possible");
        let mut messages = [[0u8; TAILLE_MESSAGE]; MESSAGES_MAX];
        messages[0] = *basic_id;
        messages[1] = *position;
        for (place, page) in messages[2..].iter_mut().zip(pages.iter()) {
            *place = *page;
        }
        Self {
            messages,
            nombre: 2 + pages.len(),
        }
    }
}

/// L'ancrage en octets : paramètres encodés puis signature.
pub fn ancrage_en_octets(
    parametres: &Parametres,
    signature: &SignatureAncrage,
) -> [u8; TAILLE_ANCRAGE] {
    let mut o = [0u8; TAILLE_ANCRAGE];
    let (p, s) = o.split_at_mut(tesla_rid::ancrage::TAILLE_PARAMETRES);
    p.copy_from_slice(&parametres.encoder());
    s.copy_from_slice(&signature_en_octets(signature));
    o
}

/// Les octets couverts par l'étiquette : Basic ID puis Location, encodés.
pub fn message_authentifie(
    basic_id: &Message,
    position: &Message,
) -> [u8; TAILLE_MESSAGE_AUTHENTIFIE] {
    let mut o = [0u8; TAILLE_MESSAGE_AUTHENTIFIE];
    o[..TAILLE_MESSAGE].copy_from_slice(basic_id);
    o[TAILLE_MESSAGE..].copy_from_slice(position);
    o
}

/// Trame « bloc » de l'intervalle `intervalle` : l'étiquette couvre CE Basic ID et CETTE
/// Location ; la clé révélée est K_(i−d). `None` si l'intervalle est hors de la chaîne.
/// `horodatage` : celui de la page 0 (secondes depuis 2019, voir `rid_trames::auth`).
pub fn trame_bloc(
    basic_id: &BasicId,
    position: &Position,
    emetteur: &Emetteur,
    intervalle: u32,
    horodatage: u32,
) -> Option<Trame> {
    let (b, p) = (basic_id.encoder(), position.encoder());
    let bloc = emetteur.bloc(intervalle, &message_authentifie(&b, &p))?;
    let mut charge = [0u8; 1 + TAILLE_BLOC];
    charge[0] = SOUS_TYPE_BLOC;
    charge[1..].copy_from_slice(&bloc.encoder());
    Some(Trame::nouvelle(&b, &p, &charge, horodatage))
}

/// Trame « fragment » n° `n` (0 à 16) de l'ancrage. `None` si `n` est trop grand.
/// La position de cette trame n'est PAS authentifiée.
pub fn trame_fragment(
    basic_id: &BasicId,
    position: &Position,
    ancrage: &[u8; TAILLE_ANCRAGE],
    n: usize,
    horodatage: u32,
) -> Option<Trame> {
    if n >= NOMBRE_FRAGMENTS {
        return None;
    }
    let debut = n * TAILLE_FRAGMENT;
    let morceau = &ancrage[debut..(debut + TAILLE_FRAGMENT).min(TAILLE_ANCRAGE)];
    let mut charge = [0u8; 3 + TAILLE_FRAGMENT];
    charge[0] = SOUS_TYPE_FRAGMENT;
    charge[1] = n as u8;
    charge[2] = NOMBRE_FRAGMENTS as u8;
    charge[3..3 + morceau.len()].copy_from_slice(morceau);
    Some(Trame::nouvelle(
        &basic_id.encoder(),
        &position.encoder(),
        &charge[..3 + morceau.len()],
        horodatage,
    ))
}
