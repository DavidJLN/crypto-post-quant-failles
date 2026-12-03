//! Fichier de configuration (format TOML) : périmètre et exceptions "données publiques".
//!
//! Exemple :
//! ```toml
//! # Seules les divisions qui touchent le code de ces crates sont signalées.
//! perimetre = ["ml-dsa"]
//!
//! [[public]]
//! fonction = "ntt::Ntt"             # sous-chaîne du nom de fonction
//! raison = "le diviseur et le dividende sont des compteurs de boucle"
//!
//! [[public]]
//! source = "core/src/slice/iter.rs" # sous-chaîne du chemin du fichier source
//! raison = "taille d'un tableau : publique"
//! ```

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

/// `#[derive(Deserialize)]` : serde génère tout seul le code qui lit le TOML
/// et remplit cette structure. `#[serde(default)]` : champ facultatif (vide par défaut).
#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub perimetre: Vec<String>,
    #[serde(default)]
    pub public: Vec<Exception>,
}

/// Une exception : une division dont on a vérifié (à la main) qu'elle ne porte
/// que sur des données publiques. Tous les champs donnés doivent correspondre.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// Sous-chaîne recherchée dans le nom de la fonction ou d'une fonction inlinée.
    pub fonction: Option<String>,
    /// Sous-chaîne recherchée dans le chemin du fichier source.
    pub source: Option<String>,
    /// Pourquoi c'est sans danger. Obligatoire : on doit pouvoir relire ce choix.
    pub raison: String,
}

impl Config {
    pub fn charger(chemin: &Path) -> Result<Config> {
        let texte = std::fs::read_to_string(chemin)
            .with_context(|| format!("lecture de {}", chemin.display()))?;
        toml::from_str(&texte).with_context(|| format!("format invalide dans {}", chemin.display()))
    }
}

impl Exception {
    /// `fonctions` : la fonction qui contient l'instruction + celles inlinées dedans.
    pub fn correspond(&self, fonctions: &[String], source: Option<&str>) -> bool {
        let ok_fonction = match &self.fonction {
            Some(motif) => fonctions.iter().any(|f| f.contains(motif.as_str())),
            None => true,
        };
        let ok_source = match &self.source {
            Some(motif) => source.is_some_and(|s| s.contains(motif.as_str())),
            None => true,
        };
        // Une exception sans aucun critère ne doit rien filtrer (sinon elle filtrerait TOUT).
        let a_un_critere = self.fonction.is_some() || self.source.is_some();
        a_un_critere && ok_fonction && ok_source
    }
}
