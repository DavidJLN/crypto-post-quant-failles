//! Le paquet de messages (Message Pack) : plusieurs messages de 25 octets dans une même trame.
//!
//! ```text
//!   octet 0 : type 0xF | version
//!   octet 1 : taille d'un message (toujours 25)
//!   octet 2 : nombre de messages (1 à 9)
//!   puis les messages, bout à bout
//! ```
//!
//! Contenu permis (règle de la référence) : au plus 2 Basic ID, 16 pages d'authentification, et
//! un seul message de chacun des autres types ; pas de paquet dans un paquet.

use crate::auth::PAGES_MAX;
use crate::message::{Message, TAILLE_MESSAGE, TypeMessage, entete, type_de};

/// Nombre maximal de messages dans un paquet.
pub const MESSAGES_MAX: usize = 9;
/// Taille de l'en-tête du paquet.
pub const ENTETE_PACK: usize = 3;
/// Taille maximale d'un paquet encodé.
pub const TAILLE_MAX_PACK: usize = ENTETE_PACK + MESSAGES_MAX * TAILLE_MESSAGE;

/// Erreurs de construction ou de décodage d'un paquet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurPack {
    /// Aucun message, ou plus de 9.
    Nombre,
    /// Tampon de sortie trop petit, ou paquet reçu tronqué.
    Tampon,
    /// Contenu interdit (type inconnu, paquet imbriqué, trop de messages d'un même type).
    Contenu,
    /// Ce n'est pas un paquet.
    MauvaisType,
    /// Taille de message annoncée autre que 25.
    TailleMessage,
}

/// Vérifie le contenu d'une suite de messages, comme `checkPackContent` de la référence.
fn verifier_contenu<'a>(messages: impl Iterator<Item = &'a Message>) -> Result<(), ErreurPack> {
    let mut compte = [0usize; 6];
    for m in messages {
        match type_de(m[0]) {
            Some(t) if t != TypeMessage::Paquet => compte[t as usize] += 1,
            _ => return Err(ErreurPack::Contenu),
        }
    }
    let maximum = |t: TypeMessage| match t {
        TypeMessage::BasicId => 2,
        TypeMessage::Authentification => PAGES_MAX,
        _ => 1,
    };
    let types = [
        TypeMessage::BasicId,
        TypeMessage::Position,
        TypeMessage::Authentification,
        TypeMessage::SelfId,
        TypeMessage::Systeme,
        TypeMessage::Exploitant,
    ];
    if types.iter().any(|&t| compte[t as usize] > maximum(t)) {
        return Err(ErreurPack::Contenu);
    }
    Ok(())
}

/// Écrit le paquet dans `sortie` ; rend sa longueur (3 + 25 × nombre de messages).
pub fn encoder_pack(messages: &[Message], sortie: &mut [u8]) -> Result<usize, ErreurPack> {
    if messages.is_empty() || messages.len() > MESSAGES_MAX {
        return Err(ErreurPack::Nombre);
    }
    verifier_contenu(messages.iter())?;
    let longueur = ENTETE_PACK + messages.len() * TAILLE_MESSAGE;
    let sortie = sortie.get_mut(..longueur).ok_or(ErreurPack::Tampon)?;
    sortie[0] = entete(TypeMessage::Paquet);
    sortie[1] = TAILLE_MESSAGE as u8;
    sortie[2] = messages.len() as u8;
    let (zones, _) = sortie[ENTETE_PACK..].as_chunks_mut::<TAILLE_MESSAGE>();
    zones.copy_from_slice(messages);
    Ok(longueur)
}

/// Un paquet reçu, vérifié : une vue sur ses messages, sans copie.
#[derive(Clone, Copy, Debug)]
pub struct Pack<'a> {
    messages: &'a [u8],
}

impl<'a> Pack<'a> {
    /// Vérifie l'en-tête et le contenu ; les octets au-delà du dernier message sont ignorés.
    pub fn decoder(octets: &'a [u8]) -> Result<Self, ErreurPack> {
        let en_tete = octets.get(..ENTETE_PACK).ok_or(ErreurPack::Tampon)?;
        if type_de(en_tete[0]) != Some(TypeMessage::Paquet) {
            return Err(ErreurPack::MauvaisType);
        }
        if usize::from(en_tete[1]) != TAILLE_MESSAGE {
            return Err(ErreurPack::TailleMessage);
        }
        let nombre = usize::from(en_tete[2]);
        if nombre == 0 || nombre > MESSAGES_MAX {
            return Err(ErreurPack::Nombre);
        }
        let messages = octets
            .get(ENTETE_PACK..ENTETE_PACK + nombre * TAILLE_MESSAGE)
            .ok_or(ErreurPack::Tampon)?;
        let pack = Self { messages };
        verifier_contenu(pack.iter())?;
        Ok(pack)
    }

    /// Nombre de messages.
    pub fn len(&self) -> usize {
        self.messages.len() / TAILLE_MESSAGE
    }

    /// Toujours faux pour un paquet décodé (au moins un message).
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Les messages, dans l'ordre.
    pub fn iter(&self) -> impl Iterator<Item = &'a Message> + 'a {
        // La longueur est un multiple exact de 25 (vérifié par `decoder`) : pas de reste.
        self.messages.as_chunks::<TAILLE_MESSAGE>().0.iter()
    }
}
