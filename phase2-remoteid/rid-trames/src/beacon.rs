//! La trame Wi-Fi qui porte le Remote ID : un beacon 802.11 avec un élément « propre au
//! fournisseur ». Même disposition que `odid_wifi_build_message_pack_beacon_frame` de la référence.
//!
//! ```text
//!   en-tête de gestion (24 o) : contrôle de trame 0x0080 (beacon), durée, destination
//!                               ff:ff:ff:ff:ff:ff, source, BSSID (= source), n° de séquence
//!   champs fixes du beacon (12 o) : horodatage (µs, 8 o), intervalle (TU, 2 o), capacités (2 o)
//!   éléments :  SSID (0x00), débits (0x01 : 6 Mb/s),
//!               propre au fournisseur (0xDD) : OUI FA:0B:BC, type 0x0D, compteur, paquet
//! ```
//!
//! À la capture et à l'émission sur une interface en mode moniteur, Linux ajoute (ou attend) devant
//! la trame un en-tête **radiotap** (débit, canal, puissance…) : voir [`sans_radiotap`] et
//! [`RADIOTAP_MINIMAL`].

/// OUI de l'ASD-STAN, qui identifie le Remote ID F3411 / EN 4709-002 dans un beacon.
pub const OUI_REMOTE_ID: [u8; 3] = [0xFA, 0x0B, 0xBC];
/// Type de l'élément Remote ID sous cet OUI.
pub const TYPE_OUI_REMOTE_ID: u8 = 0x0D;

const TAILLE_ENTETE_GESTION: usize = 24;
const TAILLE_CHAMPS_FIXES: usize = 12;
const ELEMENT_SSID: u8 = 0x00;
const ELEMENT_DEBITS: u8 = 0x01;
const ELEMENT_FOURNISSEUR: u8 = 0xDD;
/// Capacités : « short slot time » et « short preamble », comme la référence.
const CAPACITES: u16 = 0x0400 | 0x0020;

/// En-tête radiotap minimal pour l'émission : version 0, longueur 8, aucun champ. Le pilote
/// choisit alors débit et puissance lui-même.
pub const RADIOTAP_MINIMAL: [u8; 8] = [0, 0, 8, 0, 0, 0, 0, 0];

/// Ce qui change d'une trame à l'autre ou d'un émetteur à l'autre.
#[derive(Clone, Copy, Debug)]
pub struct ParametresBeacon<'a> {
    /// Adresse MAC de l'émetteur (source et BSSID).
    pub adresse: [u8; 6],
    /// Nom de réseau, 1 à 32 octets.
    pub ssid: &'a [u8],
    /// Intervalle entre beacons, en TU (1 TU = 1,024 ms).
    pub intervalle_tu: u16,
    /// Horodatage du beacon, en microsecondes.
    pub horodatage_us: u64,
    /// Numéro de séquence 802.11 (12 bits).
    pub sequence: u16,
}

/// Erreurs de construction d'un beacon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurBeacon {
    /// SSID vide ou de plus de 32 octets.
    Ssid,
    /// Paquet trop long pour un élément (255 octets au plus, en-tête compris).
    Paquet,
    /// Tampon de sortie trop petit.
    Tampon,
}

/// Écrit dans `sortie` un beacon portant `pack` (un paquet de messages encodé) ; rend sa longueur.
pub fn construire_beacon(
    p: &ParametresBeacon<'_>,
    compteur: u8,
    pack: &[u8],
    sortie: &mut [u8],
) -> Result<usize, ErreurBeacon> {
    if p.ssid.is_empty() || p.ssid.len() > 32 {
        return Err(ErreurBeacon::Ssid);
    }
    // Contenu de l'élément fournisseur : OUI (3) + type (1) + compteur (1) + paquet.
    let longueur_element = 3 + 1 + 1 + pack.len();
    if longueur_element > 255 {
        return Err(ErreurBeacon::Paquet);
    }
    let longueur = TAILLE_ENTETE_GESTION
        + TAILLE_CHAMPS_FIXES
        + (2 + p.ssid.len())
        + 3
        + (2 + longueur_element);
    let t = sortie.get_mut(..longueur).ok_or(ErreurBeacon::Tampon)?;

    // En-tête de gestion.
    t[0..2].copy_from_slice(&0x0080u16.to_le_bytes()); // type gestion, sous-type beacon
    t[2..4].copy_from_slice(&[0, 0]); // durée
    t[4..10].copy_from_slice(&[0xFF; 6]); // diffusion
    t[10..16].copy_from_slice(&p.adresse);
    t[16..22].copy_from_slice(&p.adresse);
    t[22..24].copy_from_slice(&((p.sequence & 0x0FFF) << 4).to_le_bytes());
    // Champs fixes.
    t[24..32].copy_from_slice(&p.horodatage_us.to_le_bytes());
    t[32..34].copy_from_slice(&p.intervalle_tu.to_le_bytes());
    t[34..36].copy_from_slice(&CAPACITES.to_le_bytes());
    // Éléments.
    let mut i = 36;
    t[i] = ELEMENT_SSID;
    t[i + 1] = p.ssid.len() as u8;
    t[i + 2..i + 2 + p.ssid.len()].copy_from_slice(p.ssid);
    i += 2 + p.ssid.len();
    t[i..i + 3].copy_from_slice(&[ELEMENT_DEBITS, 1, 0x8C]); // 6 Mb/s, débit de base
    i += 3;
    t[i] = ELEMENT_FOURNISSEUR;
    t[i + 1] = longueur_element as u8;
    t[i + 2..i + 5].copy_from_slice(&OUI_REMOTE_ID);
    t[i + 5] = TYPE_OUI_REMOTE_ID;
    t[i + 6] = compteur;
    t[i + 7..].copy_from_slice(pack);
    Ok(longueur)
}

/// Ce qu'un beacon Remote ID contient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extrait<'a> {
    /// Adresse MAC de l'émetteur (non authentifiée : n'importe qui peut la choisir).
    pub source: [u8; 6],
    /// Numéro de séquence 802.11.
    pub sequence: u16,
    /// Compteur de l'élément Remote ID.
    pub compteur: u8,
    /// Le paquet de messages, non vérifié (voir [`crate::pack::Pack::decoder`]).
    pub pack: &'a [u8],
}

/// Cherche l'élément Remote ID dans une trame 802.11 (sans radiotap). `None` si ce n'est pas un
/// beacon, s'il n'y a pas d'élément Remote ID, ou si la trame est malformée.
pub fn extraire(trame: &[u8]) -> Option<Extrait<'_>> {
    let en_tete = trame.get(..TAILLE_ENTETE_GESTION)?;
    // Contrôle de trame : version 0, type gestion (0), sous-type beacon (8) → premier octet 0x80.
    if en_tete[0] != 0x80 {
        return None;
    }
    let mut source = [0u8; 6];
    source.copy_from_slice(&en_tete[10..16]);
    let sequence = u16::from_le_bytes([en_tete[22], en_tete[23]]) >> 4;

    let mut elements = trame.get(TAILLE_ENTETE_GESTION + TAILLE_CHAMPS_FIXES..)?;
    while elements.len() >= 2 {
        let (id, longueur) = (elements[0], usize::from(elements[1]));
        let contenu = elements.get(2..2 + longueur)?;
        if id == ELEMENT_FOURNISSEUR
            && contenu.len() >= 5
            && contenu[..3] == OUI_REMOTE_ID
            && contenu[3] == TYPE_OUI_REMOTE_ID
        {
            return Some(Extrait {
                source,
                sequence,
                compteur: contenu[4],
                pack: &contenu[5..],
            });
        }
        elements = &elements[2 + longueur..];
    }
    None
}

/// Retire l'en-tête radiotap d'une trame capturée en mode moniteur. `None` si l'en-tête est
/// invalide (version autre que 0, ou longueur annoncée au-delà de la capture).
pub fn sans_radiotap(capture: &[u8]) -> Option<&[u8]> {
    let en_tete = capture.get(..4)?;
    if en_tete[0] != 0 {
        return None;
    }
    let longueur = usize::from(u16::from_le_bytes([en_tete[2], en_tete[3]]));
    if longueur < 8 {
        return None;
    }
    capture.get(longueur..)
}
