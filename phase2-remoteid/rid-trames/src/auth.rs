//! Les messages Authentication : des données (jusqu'à 255 octets) découpées en pages de 25 octets.
//!
//! ```text
//!   page 0       : type 0x2 | version, type d'auth. (4 bits forts) | n° de page 0 (4 bits faibles),
//!                  dernière page, longueur totale, horodatage (4 octets), 17 octets de données
//!   pages 1 à 15 : type 0x2 | version, type d'auth. | n° de page, 23 octets de données
//! ```
//!
//! L'horodatage de la page 0 compte les secondes depuis le 1er janvier 2019 à 00:00:00 UTC (selon
//! la référence ; l'unité exacte dans F3411 n'a pas pu être vérifiée, la norme étant payante).
//! Les types d'authentification 0xA à 0xF sont réservés à un usage privé : le banc utilise 0xA.

use crate::message::{Message, TAILLE_MESSAGE, TypeMessage, entete, type_de};

/// Données portées par la page 0.
pub const DONNEES_PAGE_0: usize = 17;
/// Données portées par chacune des pages suivantes.
pub const DONNEES_PAGE_N: usize = 23;
/// Nombre maximal de pages (n° 0 à 15).
pub const PAGES_MAX: usize = 16;
/// Longueur maximale des données : le champ « longueur » tient sur un octet.
pub const LONGUEUR_MAX: usize = 255;

/// Erreurs de pagination ou de décodage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurAuth {
    /// Données vides ou de plus de 255 octets.
    Longueur,
    /// Type d'authentification au-delà de 15.
    TypeAuth,
    /// Ce n'est pas un message Authentication.
    MauvaisType,
    /// Page 0 dont la longueur ne tient pas dans le nombre de pages annoncé, ou dernière page > 15.
    Incoherente,
}

/// Place disponible avec les pages 0 à `derniere`.
fn capacite(derniere: usize) -> usize {
    DONNEES_PAGE_0 + derniere * DONNEES_PAGE_N
}

/// Les pages d'une charge : `len()` pages valides au début de `pages`.
#[derive(Clone, Copy, Debug)]
pub struct Pages {
    pages: [Message; PAGES_MAX],
    nombre: usize,
}

impl Pages {
    /// Nombre de pages.
    pub fn len(&self) -> usize {
        self.nombre
    }

    /// Toujours faux (une charge fait au moins un octet, donc une page).
    pub fn is_empty(&self) -> bool {
        self.nombre == 0
    }

    /// Les pages, dans l'ordre.
    pub fn iter(&self) -> core::slice::Iter<'_, Message> {
        self.pages[..self.nombre].iter()
    }
}

impl core::ops::Index<usize> for Pages {
    type Output = Message;
    fn index(&self, i: usize) -> &Message {
        &self.pages[..self.nombre][i]
    }
}

/// Découpe `donnees` (1 à 255 octets) en pages d'authentification de type `type_auth`.
/// Les octets inutilisés de la dernière page sont mis à zéro, comme l'exige la norme.
pub fn paginer(type_auth: u8, horodatage: u32, donnees: &[u8]) -> Result<Pages, ErreurAuth> {
    if donnees.is_empty() || donnees.len() > LONGUEUR_MAX {
        return Err(ErreurAuth::Longueur);
    }
    if type_auth > 0x0F {
        return Err(ErreurAuth::TypeAuth);
    }
    // Plus petit nombre de pages suivantes qui laisse assez de place.
    let derniere = donnees
        .len()
        .saturating_sub(DONNEES_PAGE_0)
        .div_ceil(DONNEES_PAGE_N);
    let mut pages = [[0u8; TAILLE_MESSAGE]; PAGES_MAX];
    let mut reste = donnees;
    for (n, page) in pages.iter_mut().enumerate().take(derniere + 1) {
        page[0] = entete(TypeMessage::Authentification);
        page[1] = type_auth << 4 | n as u8;
        let (zone, place) = if n == 0 {
            page[2] = derniere as u8;
            page[3] = donnees.len() as u8;
            page[4..8].copy_from_slice(&horodatage.to_le_bytes());
            (&mut page[8..], DONNEES_PAGE_0)
        } else {
            (&mut page[2..], DONNEES_PAGE_N)
        };
        let k = place.min(reste.len());
        zone[..k].copy_from_slice(&reste[..k]);
        reste = &reste[k..];
    }
    Ok(Pages {
        pages,
        nombre: derniere + 1,
    })
}

/// Une page d'authentification décodée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageAuth {
    /// Type d'authentification (0 à 15).
    pub type_auth: u8,
    /// Numéro de la page (0 à 15).
    pub page: u8,
    /// Page 0 seulement : (dernière page, longueur totale, horodatage).
    pub entete: Option<(u8, u8, u32)>,
    /// Données de la page (17 octets utiles pour la page 0, puis des zéros ; 23 sinon).
    pub donnees: [u8; DONNEES_PAGE_N],
}

impl PageAuth {
    /// Décode une page, avec les mêmes contrôles que la référence.
    pub fn decoder(m: &Message) -> Result<Self, ErreurAuth> {
        if type_de(m[0]) != Some(TypeMessage::Authentification) {
            return Err(ErreurAuth::MauvaisType);
        }
        let type_auth = m[1] >> 4;
        let page = m[1] & 0x0F;
        let mut donnees = [0u8; DONNEES_PAGE_N];
        let entete = if page == 0 {
            let (derniere, longueur) = (m[2], m[3]);
            if usize::from(derniere) >= PAGES_MAX || capacite(derniere.into()) < longueur.into() {
                return Err(ErreurAuth::Incoherente);
            }
            donnees[..DONNEES_PAGE_0].copy_from_slice(&m[8..]);
            Some((
                derniere,
                longueur,
                u32::from_le_bytes([m[4], m[5], m[6], m[7]]),
            ))
        } else {
            donnees.copy_from_slice(&m[2..]);
            None
        };
        Ok(Self {
            type_auth,
            page,
            entete,
            donnees,
        })
    }
}

/// Une charge d'authentification reconstituée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charge {
    /// Type d'authentification.
    pub type_auth: u8,
    /// Horodatage de la page 0.
    pub horodatage: u32,
    donnees: [u8; LONGUEUR_MAX],
    longueur: usize,
}

impl Charge {
    /// Les octets de la charge.
    pub fn octets(&self) -> &[u8] {
        &self.donnees[..self.longueur]
    }
}

/// Recolle les pages d'une charge, dans n'importe quel ordre, éventuellement réparties sur
/// plusieurs trames.
///
/// **Aucune garantie d'intégrité** : rien dans F3411 ne relie entre elles les pages d'une même
/// charge (pas de numéro de charge). Si deux charges du même type s'entremêlent (pertes, ou un
/// attaquant qui injecte des pages), le résultat peut être un mélange des deux. C'est à la couche
/// au-dessus de le détecter (étiquette TESLA, signature de l'ancrage).
#[derive(Clone, Debug)]
pub struct Reassembleur {
    type_auth: Option<u8>,
    entete: Option<(u8, u8, u32)>,
    recues: [Option<[u8; DONNEES_PAGE_N]>; PAGES_MAX],
}

impl Default for Reassembleur {
    fn default() -> Self {
        Self::new()
    }
}

impl Reassembleur {
    /// Un réassembleur vide.
    pub fn new() -> Self {
        Self {
            type_auth: None,
            entete: None,
            recues: [None; PAGES_MAX],
        }
    }

    /// Ajoute une page. Rend la charge dès qu'elle est complète, puis repart à zéro.
    /// Une page d'un autre type d'authentification que les précédentes fait repartir à zéro.
    pub fn ajouter(&mut self, page: &PageAuth) -> Option<Charge> {
        if self.type_auth != Some(page.type_auth) {
            *self = Self::new();
            self.type_auth = Some(page.type_auth);
        }
        if let Some(e) = page.entete {
            self.entete = Some(e);
        }
        self.recues[usize::from(page.page)] = Some(page.donnees);

        let (derniere, longueur, horodatage) = self.entete?;
        let derniere = usize::from(derniere);
        if self.recues[..=derniere].iter().any(Option::is_none) {
            return None;
        }
        // Toutes les pages sont là : on recolle.
        let mut donnees = [0u8; LONGUEUR_MAX];
        let mut position = 0;
        for (n, recue) in self.recues[..=derniere].iter().enumerate() {
            let utile = if n == 0 {
                DONNEES_PAGE_0
            } else {
                DONNEES_PAGE_N
            };
            let k = utile.min(LONGUEUR_MAX - position);
            donnees[position..position + k].copy_from_slice(&recue.as_ref()?[..k]);
            position += k;
        }
        let charge = Charge {
            type_auth: page.type_auth,
            horodatage,
            donnees,
            longueur: usize::from(longueur),
        };
        *self = Self::new();
        Some(charge)
    }
}
