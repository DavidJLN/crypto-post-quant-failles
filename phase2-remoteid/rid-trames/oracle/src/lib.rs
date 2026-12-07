//! Accès sûr, depuis Rust, à la bibliothèque de référence opendroneid-core-c (voir `cale.c`).
//! Réservé aux tests de rid-trames.

use std::os::raw::{c_char, c_int};

/// Une position en grandeurs physiques, comme la référence les manipule (unités de F3411 :
/// degrés, m/s, mètres, secondes après l'heure pleine ; énumérations en nombres).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Physique {
    pub statut: f64,
    pub direction: f64,
    pub vitesse_h: f64,
    pub vitesse_v: f64,
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_baro: f64,
    pub altitude_geo: f64,
    pub type_hauteur: f64,
    pub hauteur: f64,
    pub precision_h: f64,
    pub precision_v: f64,
    pub precision_baro: f64,
    pub precision_vitesse: f64,
    pub precision_temps: f64,
    pub horodatage: f64,
}

unsafe extern "C" {
    fn cale_basic_id_encoder(
        sortie: *mut u8,
        type_aeronef: c_int,
        type_id: c_int,
        id: *const u8,
    ) -> c_int;
    fn cale_position_encoder(sortie: *mut u8, p: *const Physique) -> c_int;
    fn cale_position_decoder(entree: *const u8, p: *mut Physique) -> c_int;
    fn cale_auth_encoder(
        sortie: *mut u8,
        type_auth: c_int,
        page: c_int,
        derniere_page: c_int,
        longueur: c_int,
        horodatage: u32,
        donnees: *const u8,
    ) -> c_int;
    fn cale_pack_aller_retour(
        pack: *const u8,
        longueur: usize,
        sortie: *mut u8,
        taille: usize,
    ) -> c_int;
    fn cale_beacon(
        pack: *const u8,
        longueur: usize,
        mac: *const u8,
        ssid: *const c_char,
        longueur_ssid: usize,
        intervalle_tu: u16,
        compteur: u8,
        sortie: *mut u8,
        taille: usize,
    ) -> c_int;
}

/// Basic ID encodé par la référence.
pub fn basic_id(type_aeronef: u8, type_id: u8, id: &[u8; 20]) -> Option<[u8; 25]> {
    let mut m = [0u8; 25];
    // SAFETY : `m` fait 25 octets et `id` 20, comme le C l'attend.
    let r = unsafe {
        cale_basic_id_encoder(
            m.as_mut_ptr(),
            type_aeronef.into(),
            type_id.into(),
            id.as_ptr(),
        )
    };
    (r == 0).then_some(m)
}

/// Location encodé par la référence, ou `None` si elle refuse les valeurs.
pub fn position_encoder(p: &Physique) -> Option<[u8; 25]> {
    let mut m = [0u8; 25];
    // SAFETY : `m` fait 25 octets ; `p` est une structure #[repr(C)] identique à cale_position.
    let r = unsafe { cale_position_encoder(m.as_mut_ptr(), p) };
    (r == 0).then_some(m)
}

/// Location décodé par la référence.
pub fn position_decoder(m: &[u8; 25]) -> Option<Physique> {
    let mut p = Physique::default();
    // SAFETY : `m` fait 25 octets ; `p` est une structure #[repr(C)] identique à cale_position.
    let r = unsafe { cale_position_decoder(m.as_ptr(), &mut p) };
    (r == 0).then_some(p)
}

/// Une page d'authentification encodée par la référence.
pub fn page_auth(
    type_auth: u8,
    page: u8,
    derniere_page: u8,
    longueur: u8,
    horodatage: u32,
    donnees: &[u8; 23],
) -> Option<[u8; 25]> {
    let mut m = [0u8; 25];
    // SAFETY : `m` fait 25 octets et `donnees` 23, comme le C l'attend.
    let r = unsafe {
        cale_auth_encoder(
            m.as_mut_ptr(),
            type_auth.into(),
            page.into(),
            derniere_page.into(),
            longueur.into(),
            horodatage,
            donnees.as_ptr(),
        )
    };
    (r == 0).then_some(m)
}

/// Le paquet décodé puis ré-encodé par la référence.
pub fn pack_aller_retour(pack: &[u8]) -> Option<Vec<u8>> {
    let mut sortie = vec![0u8; 512];
    // SAFETY : longueurs passées avec les pointeurs ; la référence ne dépasse pas `taille`.
    let r = unsafe {
        cale_pack_aller_retour(pack.as_ptr(), pack.len(), sortie.as_mut_ptr(), sortie.len())
    };
    (r > 0).then(|| {
        sortie.truncate(r as usize);
        sortie
    })
}

/// Une trame beacon construite par la référence autour du paquet (voir `cale_beacon`).
pub fn beacon(
    pack: &[u8],
    mac: &[u8; 6],
    ssid: &[u8],
    intervalle_tu: u16,
    compteur: u8,
) -> Option<Vec<u8>> {
    let mut sortie = vec![0u8; 1024];
    // SAFETY : longueurs passées avec les pointeurs ; la référence ne dépasse pas `taille`.
    let r = unsafe {
        cale_beacon(
            pack.as_ptr(),
            pack.len(),
            mac.as_ptr(),
            ssid.as_ptr().cast(),
            ssid.len(),
            intervalle_tu,
            compteur,
            sortie.as_mut_ptr(),
            sortie.len(),
        )
    };
    (r > 0).then(|| {
        sortie.truncate(r as usize);
        sortie
    })
}
