//! L'émetteur : ce que fait le drone à chaque intervalle.
//!
//! Le temps est découpé en intervalles de durée fixe à partir de T_0 :
//!
//! ```text
//!   intervalle :   0          1          2          3          4      ...
//!               |----------|----------|----------|----------|------
//!               T_0      T_0+Δ      T_0+2Δ
//!   MAC avec   :   (rien)     K'_1       K'_2       K'_3       K'_4
//!   révèle     :   -          K_0        K_0        K_1        K_2      (avec d = 2)
//! ```
//!
//! L'intervalle 0 ne signe rien : K_0 est publique (elle est dans l'ancrage). Après la dernière
//! clé K_N, le drone émet encore d blocs SANS message, uniquement pour révéler K_(N-d+1) … K_N :
//! sans eux, les derniers messages du vol ne seraient jamais vérifiables (RFC 4082, §3.8).

use crate::ancrage::{Parametres, TAILLE_IDENTIFIANT};
use crate::chaine::{Chaine, Cle, cle_de_mac};
use crate::etiquette::{TAILLE_ETIQUETTE, calculer};
use crate::format::Bloc;

/// Le drone, avec sa chaîne de clés.
pub struct Emetteur {
    chaine: Chaine,
    parametres: Parametres,
}

impl Emetteur {
    /// Prépare un vol. `graine` doit venir d'un générateur aléatoire cryptographique.
    pub fn nouveau(
        graine: Cle,
        identifiant: [u8; TAILLE_IDENTIFIANT],
        debut_ms: u64,
        duree_intervalle_ms: u32,
        longueur: u32,
        delai: u32,
    ) -> Self {
        let chaine = Chaine::nouvelle(graine, longueur);
        let parametres = Parametres {
            identifiant,
            engagement: chaine.engagement(),
            debut_ms,
            duree_intervalle_ms,
            longueur,
            delai,
        };
        Self { chaine, parametres }
    }

    /// Les paramètres à signer et à diffuser (l'ancrage).
    pub fn parametres(&self) -> &Parametres {
        &self.parametres
    }

    /// L'intervalle dans lequel tombe l'instant `temps_ms`, ou `None` avant le début du vol.
    pub fn intervalle_a(&self, temps_ms: u64) -> Option<u32> {
        let ecoule = temps_ms.checked_sub(self.parametres.debut_ms)?;
        let i = ecoule / self.parametres.duree_intervalle_ms as u64;
        u32::try_from(i).ok()
    }

    /// Le bloc TESLA de l'intervalle `intervalle`, pour `message`.
    ///
    /// `None` pour l'intervalle 0 et au-delà de N + d. Entre N + 1 et N + d, le bloc ne fait
    /// que révéler une clé : son étiquette vaut zéro et `message` est ignoré.
    pub fn bloc(&self, intervalle: u32, message: &[u8]) -> Option<Bloc> {
        let n = self.parametres.longueur as u64;
        let d = self.parametres.delai;
        let i = intervalle as u64;
        if i == 0 || i > n + d as u64 {
            return None;
        }
        let etiquette = if i <= n {
            let ki = self.chaine.cle(intervalle)?;
            calculer(&cle_de_mac(&ki), intervalle, message)
        } else {
            [0u8; TAILLE_ETIQUETTE]
        };
        // Tant que i ≤ d, il n'y a encore rien à révéler : on répète K_0, déjà publique.
        let cle_revelee = self.chaine.cle(intervalle.saturating_sub(d))?;
        Some(Bloc {
            intervalle,
            etiquette,
            cle_revelee,
        })
    }
}
