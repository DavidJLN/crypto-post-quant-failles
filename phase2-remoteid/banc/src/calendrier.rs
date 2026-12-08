//! Quand le drone émet quoi.
//!
//! Chaque intervalle TESLA est découpé en `n` créneaux réguliers, au milieu de chacun :
//! le premier porte la trame bloc (position authentifiée), les `n − 1` suivants des fragments
//! de l'ancrage, à tour de rôle (0, 1, …, 16, 0, …). Exemple, n = 4 et intervalle de 1 s :
//!
//! ```text
//!   ms :  125      375         625         875
//!         bloc i   fragment k  fragment k+1  fragment k+2
//! ```

use rid_auth::NOMBRE_FRAGMENTS;

/// Ce que porte un créneau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contenu {
    /// La trame bloc de l'intervalle.
    Bloc,
    /// Le fragment d'ancrage de ce numéro.
    Fragment(usize),
}

/// Le calendrier d'émission.
#[derive(Clone, Copy, Debug)]
pub struct Calendrier {
    duree_ms: u64,
    trames: u32,
}

impl Calendrier {
    /// `trames` créneaux par intervalle de `duree_ms`. Il en faut au moins 2 (un bloc et un
    /// fragment), sinon l'ancrage ne serait jamais envoyé.
    pub fn nouveau(duree_ms: u64, trames: u32) -> Option<Self> {
        (duree_ms > 0 && trames >= 2).then_some(Self { duree_ms, trames })
    }

    /// Un seul créneau par intervalle, la trame bloc : pour un drone dont l'ancrage est
    /// distribué hors radio, par un registre (option de l'étape 2.4).
    pub fn sans_ancrage(duree_ms: u64) -> Self {
        Self {
            duree_ms: duree_ms.max(1),
            trames: 1,
        }
    }

    /// Les créneaux de l'intervalle `intervalle` (≥ 1) : (décalage depuis le début de
    /// l'intervalle en ms, contenu).
    pub fn creneaux(&self, intervalle: u32) -> impl Iterator<Item = (u64, Contenu)> + '_ {
        let n = u64::from(self.trames);
        // Fragments déjà envoyés avant cet intervalle.
        let deja = u64::from(intervalle.saturating_sub(1)) * (n - 1);
        (0..n).map(move |j| {
            let decalage = (2 * j + 1) * self.duree_ms / (2 * n);
            let contenu = if j == 0 {
                Contenu::Bloc
            } else {
                Contenu::Fragment(((deja + j - 1) % NOMBRE_FRAGMENTS as u64) as usize)
            };
            (decalage, contenu)
        })
    }

    /// Nombre d'intervalles pour envoyer une fois tout l'ancrage.
    /// 0 sans ancrage par radio.
    pub fn intervalles_amorcage(&self) -> u32 {
        if self.trames < 2 {
            return 0;
        }
        (NOMBRE_FRAGMENTS as u32).div_ceil(self.trames - 1)
    }
}
