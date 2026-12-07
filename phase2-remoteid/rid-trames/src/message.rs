//! Les messages F3411 de 25 octets : en-tête commun, Basic ID et Location.
//!
//! Tous les champs sur plusieurs octets sont en petit-boutiste (little-endian). Le premier octet de
//! chaque message porte le type (4 bits de poids fort) et la version du protocole (4 bits de poids
//! faible).

/// Taille d'un message F3411.
pub const TAILLE_MESSAGE: usize = 25;

/// Version du protocole écrite dans nos messages (2 = F3411-22, comme la référence).
pub const VERSION_PROTOCOLE: u8 = 2;

/// Un message encodé.
pub type Message = [u8; TAILLE_MESSAGE];

/// Les types de message (4 bits de poids fort du premier octet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeMessage {
    /// 0x0 : identifiant de l'aéronef.
    BasicId = 0x0,
    /// 0x1 : position, vitesse, altitudes.
    Position = 0x1,
    /// 0x2 : une page de données d'authentification.
    Authentification = 0x2,
    /// 0x3 : texte libre.
    SelfId = 0x3,
    /// 0x4 : position du télépilote, zone d'opération.
    Systeme = 0x4,
    /// 0x5 : identifiant de l'exploitant.
    Exploitant = 0x5,
    /// 0xF : paquet de plusieurs messages.
    Paquet = 0xF,
}

/// Le type d'un message, lu dans son premier octet ; `None` pour un type réservé.
pub fn type_de(octet0: u8) -> Option<TypeMessage> {
    Some(match octet0 >> 4 {
        0x0 => TypeMessage::BasicId,
        0x1 => TypeMessage::Position,
        0x2 => TypeMessage::Authentification,
        0x3 => TypeMessage::SelfId,
        0x4 => TypeMessage::Systeme,
        0x5 => TypeMessage::Exploitant,
        0xF => TypeMessage::Paquet,
        _ => return None,
    })
}

/// Premier octet d'un message de ce type.
pub(crate) fn entete(t: TypeMessage) -> u8 {
    ((t as u8) << 4) | VERSION_PROTOCOLE
}

/// Erreurs de décodage d'un message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurMessage {
    /// Le premier octet annonce un autre type de message.
    MauvaisType,
}

fn verifier_type(m: &Message, attendu: TypeMessage) -> Result<(), ErreurMessage> {
    match type_de(m[0]) {
        Some(t) if t == attendu => Ok(()),
        _ => Err(ErreurMessage::MauvaisType),
    }
}

// ---------------------------------------------------------------------------------------------
// Basic ID
// ---------------------------------------------------------------------------------------------

/// Message Basic ID : qui est l'aéronef.
///
/// ```text
///   octet 0      : type 0x0 | version
///   octet 1      : type d'identifiant (4 bits forts) | type d'aéronef (4 bits faibles)
///   octets 2-21  : identifiant (20 octets, complété par des zéros)
///   octets 22-24 : réservés (zéros)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicId {
    /// Type d'aéronef (0 à 15 ; 2 = hélicoptère ou multirotor).
    pub type_aeronef: u8,
    /// Type d'identifiant (0 à 15 ; 1 = numéro de série ANSI/CTA-2063-A).
    pub type_id: u8,
    /// L'identifiant lui-même.
    pub identifiant: [u8; 20],
}

impl BasicId {
    /// Encode le message (les champs de 4 bits sont tronqués à 4 bits).
    pub fn encoder(&self) -> Message {
        let mut m = [0u8; TAILLE_MESSAGE];
        m[0] = entete(TypeMessage::BasicId);
        m[1] = (self.type_id & 0x0F) << 4 | (self.type_aeronef & 0x0F);
        m[2..22].copy_from_slice(&self.identifiant);
        m
    }

    /// Décode le message.
    pub fn decoder(m: &Message) -> Result<Self, ErreurMessage> {
        verifier_type(m, TypeMessage::BasicId)?;
        let mut identifiant = [0u8; 20];
        identifiant.copy_from_slice(&m[2..22]);
        Ok(Self {
            type_aeronef: m[1] & 0x0F,
            type_id: m[1] >> 4,
            identifiant,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Location
// ---------------------------------------------------------------------------------------------

/// Message Location, champs gardés **sous leur forme encodée** (sans perte : encoder puis décoder
/// redonne les mêmes octets). Les méthodes `*_deg`, `*_m`, `*_m_s` donnent les grandeurs physiques,
/// avec les mêmes formules que la référence.
///
/// ```text
///   octet 0      : type 0x1 | version
///   octet 1      : statut (4 bits forts) | réservé | type de hauteur | est/ouest | multiplicateur
///   octet 2      : direction (0-179, + 180 si « ouest »)
///   octet 3      : vitesse horizontale (×0,25 m/s, ou 63,75 + ×0,75 m/s avec le multiplicateur)
///   octet 4      : vitesse verticale (signée, ×0,5 m/s)
///   octets 5-12  : latitude, longitude (signées, ×1e-7 degré)
///   octets 13-18 : altitude baro., altitude géo., hauteur (×0,5 m − 1000 m)
///   octets 19-20 : précisions (verticale | horizontale), (baro. | vitesse)
///   octets 21-22 : horodatage (dixièmes de seconde après l'heure pleine ; 0xFFFF inconnu)
///   octet 23     : précision de l'horodatage (4 bits faibles)
///   octet 24     : réservé
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    /// Statut (0 à 15 ; 2 = en vol).
    pub statut: u8,
    /// Type de hauteur (0 = au-dessus du décollage, 1 = au-dessus du sol).
    pub type_hauteur: u8,
    /// Direction ≥ 180° (on ajoute 180 à `direction`).
    pub ouest: bool,
    /// Vitesse horizontale au-delà de 63,75 m/s (pas de 0,75 m/s).
    pub multiplicateur_vitesse: bool,
    /// Direction encodée.
    pub direction: u8,
    /// Vitesse horizontale encodée.
    pub vitesse_h: u8,
    /// Vitesse verticale encodée (×0,5 m/s).
    pub vitesse_v: i8,
    /// Latitude, en 1e-7 degré.
    pub latitude: i32,
    /// Longitude, en 1e-7 degré.
    pub longitude: i32,
    /// Altitude barométrique encodée.
    pub altitude_baro: u16,
    /// Altitude géodésique (WGS84) encodée.
    pub altitude_geo: u16,
    /// Hauteur encodée.
    pub hauteur: u16,
    /// Précision horizontale (énumération, 0 à 15).
    pub precision_h: u8,
    /// Précision verticale (énumération, 0 à 15).
    pub precision_v: u8,
    /// Précision barométrique (énumération, 0 à 15).
    pub precision_baro: u8,
    /// Précision de la vitesse (énumération, 0 à 15).
    pub precision_vitesse: u8,
    /// Horodatage encodé.
    pub horodatage: u16,
    /// Précision de l'horodatage (énumération, 0 à 15).
    pub precision_temps: u8,
}

/// Horodatage « inconnu ».
pub const HORODATAGE_INCONNU: u16 = 0xFFFF;

fn altitude_m(encodee: u16) -> f64 {
    f64::from(encodee) * 0.5 - 1000.0
}

impl Position {
    /// Encode le message (les champs de 4 bits ou d'un bit sont tronqués).
    pub fn encoder(&self) -> Message {
        let mut m = [0u8; TAILLE_MESSAGE];
        m[0] = entete(TypeMessage::Position);
        m[1] = (self.statut & 0x0F) << 4
            | (self.type_hauteur & 1) << 2
            | u8::from(self.ouest) << 1
            | u8::from(self.multiplicateur_vitesse);
        m[2] = self.direction;
        m[3] = self.vitesse_h;
        m[4] = self.vitesse_v as u8;
        m[5..9].copy_from_slice(&self.latitude.to_le_bytes());
        m[9..13].copy_from_slice(&self.longitude.to_le_bytes());
        m[13..15].copy_from_slice(&self.altitude_baro.to_le_bytes());
        m[15..17].copy_from_slice(&self.altitude_geo.to_le_bytes());
        m[17..19].copy_from_slice(&self.hauteur.to_le_bytes());
        m[19] = (self.precision_v & 0x0F) << 4 | (self.precision_h & 0x0F);
        m[20] = (self.precision_baro & 0x0F) << 4 | (self.precision_vitesse & 0x0F);
        m[21..23].copy_from_slice(&self.horodatage.to_le_bytes());
        m[23] = self.precision_temps & 0x0F;
        m
    }

    /// Décode le message. Les bits réservés sont ignorés (et remis à zéro au ré-encodage).
    pub fn decoder(m: &Message) -> Result<Self, ErreurMessage> {
        verifier_type(m, TypeMessage::Position)?;
        let u16_a = |i: usize| u16::from_le_bytes([m[i], m[i + 1]]);
        let i32_a = |i: usize| i32::from_le_bytes([m[i], m[i + 1], m[i + 2], m[i + 3]]);
        Ok(Self {
            statut: m[1] >> 4,
            type_hauteur: (m[1] >> 2) & 1,
            ouest: m[1] & 0b10 != 0,
            multiplicateur_vitesse: m[1] & 1 != 0,
            direction: m[2],
            vitesse_h: m[3],
            vitesse_v: m[4] as i8,
            latitude: i32_a(5),
            longitude: i32_a(9),
            altitude_baro: u16_a(13),
            altitude_geo: u16_a(15),
            hauteur: u16_a(17),
            precision_h: m[19] & 0x0F,
            precision_v: m[19] >> 4,
            precision_vitesse: m[20] & 0x0F,
            precision_baro: m[20] >> 4,
            horodatage: u16_a(21),
            precision_temps: m[23] & 0x0F,
        })
    }

    /// Direction en degrés (361 = inconnue).
    pub fn direction_deg(&self) -> f64 {
        f64::from(self.direction) + if self.ouest { 180.0 } else { 0.0 }
    }

    /// Vitesse horizontale en m/s (255 = inconnue).
    pub fn vitesse_h_m_s(&self) -> f64 {
        if self.multiplicateur_vitesse {
            f64::from(self.vitesse_h) * 0.75 + 255.0 * 0.25
        } else {
            f64::from(self.vitesse_h) * 0.25
        }
    }

    /// Vitesse verticale en m/s, positive vers le haut (63 = inconnue).
    pub fn vitesse_v_m_s(&self) -> f64 {
        f64::from(self.vitesse_v) * 0.5
    }

    /// Latitude en degrés.
    pub fn latitude_deg(&self) -> f64 {
        f64::from(self.latitude) / 1e7
    }

    /// Longitude en degrés.
    pub fn longitude_deg(&self) -> f64 {
        f64::from(self.longitude) / 1e7
    }

    /// Altitude barométrique en mètres (−1000 = inconnue).
    pub fn altitude_baro_m(&self) -> f64 {
        altitude_m(self.altitude_baro)
    }

    /// Altitude géodésique en mètres (−1000 = inconnue).
    pub fn altitude_geo_m(&self) -> f64 {
        altitude_m(self.altitude_geo)
    }

    /// Hauteur en mètres (−1000 = inconnue).
    pub fn hauteur_m(&self) -> f64 {
        altitude_m(self.hauteur)
    }

    /// Secondes après l'heure pleine, ou `None` si inconnu.
    pub fn horodatage_s(&self) -> Option<f64> {
        (self.horodatage != HORODATAGE_INCONNU).then(|| f64::from(self.horodatage) / 10.0)
    }
}
