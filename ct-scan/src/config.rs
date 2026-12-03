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
//!
//! [[public]]
//! source = "fips204-0.1.1/src/ml_dsa.rs"
//! lignes = [175]                    # seulement ces lignes du fichier (exige `source`)
//! raison = "(Q-1)/(2*gamma2) : constantes publiques"
//! ```
//!
//! `fonction` cherche dans TOUTE la pile d'inlining ; `englobante` seulement dans la fonction qui
//! contient l'instruction dans le binaire (utile pour « les fonctions `_vartime` » : si une
//! fonction en temps constant en inlinait une, `fonction` la masquerait, pas `englobante`).
//!
//! Le fichier et la ligne sont comparés à CHAQUE étage de la pile d'inlining. Pour un étage
//! extérieur, la ligne est celle de l'APPEL : une division que le DWARF attribue à une fonction
//! de `core` peut donc être exceptée par la ligne de l'appelant, dans le code de la crate.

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
    /// Sous-chaîne recherchée SEULEMENT dans le nom de la fonction qui contient l'instruction
    /// dans le binaire (pas dans les fonctions inlinées dedans). Plus strict que `fonction`.
    pub englobante: Option<String>,
    /// Sous-chaîne recherchée dans le chemin du fichier source.
    pub source: Option<String>,
    /// Numéros de ligne acceptés dans ce fichier. Absent = tout le fichier. Exige `source`.
    pub lignes: Option<Vec<u32>>,
    /// Pourquoi c'est sans danger. Obligatoire : on doit pouvoir relire ce choix.
    pub raison: String,
}

impl Config {
    pub fn charger(chemin: &Path) -> Result<Config> {
        let texte = std::fs::read_to_string(chemin)
            .with_context(|| format!("lecture de {}", chemin.display()))?;
        Config::depuis_texte(&texte).with_context(|| format!("format invalide dans {}", chemin.display()))
    }

    /// Lit une configuration depuis du texte TOML, puis vérifie sa cohérence.
    pub fn depuis_texte(texte: &str) -> Result<Config> {
        let config: Config = toml::from_str(texte)?;
        for (i, e) in config.public.iter().enumerate() {
            // Message d'erreur : on numérote les exceptions à partir de 1, comme on les lit.
            let numero = i + 1;
            if let Some(lignes) = &e.lignes {
                if e.source.is_none() {
                    anyhow::bail!("exception n°{numero} : `lignes` exige `source` (une ligne de quel fichier ?)");
                }
                if lignes.is_empty() {
                    anyhow::bail!("exception n°{numero} : `lignes` est vide (retirer le champ pour viser tout le fichier)");
                }
            }
        }
        Ok(config)
    }
}

impl Exception {
    /// L'exception s'applique-t-elle à UN lieu ?
    /// `fonctions` : la fonction qui contient l'instruction (EN PREMIER) + celles inlinées dedans.
    /// `source`, `ligne` : fichier et ligne d'un étage de la pile d'inlining.
    pub fn correspond(&self, fonctions: &[String], source: Option<&str>, ligne: Option<u32>) -> bool {
        let ok_fonction = match &self.fonction {
            Some(motif) => fonctions.iter().any(|f| f.contains(motif.as_str())),
            None => true,
        };
        let ok_englobante = match &self.englobante {
            Some(motif) => fonctions.first().is_some_and(|f| f.contains(motif.as_str())),
            None => true,
        };
        let ok_source = match &self.source {
            Some(motif) => source.is_some_and(|s| s.contains(motif.as_str())),
            None => true,
        };
        // Ligne inconnue (pas de DWARF de ligne, ex. OUTLINED_FUNCTION) : une exception qui
        // exige des lignes ne s'applique pas. Dans le doute, on garde le suspect.
        let ok_ligne = match &self.lignes {
            Some(lignes) => ligne.is_some_and(|l| lignes.contains(&l)),
            None => true,
        };
        // Une exception sans aucun critère ne doit rien filtrer (sinon elle filtrerait TOUT).
        let a_un_critere = self.fonction.is_some() || self.englobante.is_some() || self.source.is_some();
        a_un_critere && ok_fonction && ok_englobante && ok_source && ok_ligne
    }

    /// L'exception s'applique-t-elle à une instruction dont voici la pile d'inlining ?
    /// `pile` : (fichier, ligne) de chaque étage, du plus profond au plus externe.
    /// Il suffit qu'UN étage corresponde ; le fichier et la ligne viennent du même étage.
    pub fn correspond_pile(&self, fonctions: &[String], pile: &[(Option<&str>, Option<u32>)]) -> bool {
        if pile.is_empty() {
            // Pas de DWARF : seuls les critères sans fichier peuvent s'appliquer.
            return self.correspond(fonctions, None, None);
        }
        pile.iter().any(|&(source, ligne)| self.correspond(fonctions, source, ligne))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lit une configuration écrite directement dans le test.
    fn lire(texte: &str) -> Config {
        Config::depuis_texte(texte).expect("configuration valide")
    }

    const FONCTIONS: &[&str] = &["fips204::ml_dsa::sign_finish::<4, 4>"];

    fn fonctions() -> Vec<String> {
        FONCTIONS.iter().map(|s| s.to_string()).collect()
    }

    const ML_DSA_RS: &str = "/home/u/.cargo/registry/src/index.crates.io-x/fips204-0.1.1/src/ml_dsa.rs";
    const RESULT_RS: &str = "/rustc/abc/library/core/src/result.rs";

    // --- Lecture du fichier TOML --------------------------------------------------------------

    #[test]
    fn lecture_des_lignes() {
        let c = lire(
            r#"
            [[public]]
            source = "fips204-0.1.1/src/ml_dsa.rs"
            lignes = [175, 153]
            raison = "test"
            "#,
        );
        assert_eq!(c.public[0].lignes, Some(vec![175, 153]));
    }

    #[test]
    fn lignes_facultatives() {
        let c = lire("[[public]]\nsource = \"x.rs\"\nraison = \"test\"\n");
        assert_eq!(c.public[0].lignes, None);
    }

    /// Une ligne sans fichier ne veut rien dire : la configuration est refusée.
    #[test]
    fn lignes_sans_source_refusees() {
        let erreur = Config::depuis_texte("[[public]]\nfonction = \"f\"\nlignes = [3]\nraison = \"test\"\n");
        assert!(erreur.is_err());
    }

    /// Une liste vide ne filtrerait rien : sans doute une erreur de frappe, on la refuse.
    #[test]
    fn liste_de_lignes_vide_refusee() {
        let erreur = Config::depuis_texte("[[public]]\nsource = \"x.rs\"\nlignes = []\nraison = \"test\"\n");
        assert!(erreur.is_err());
    }

    // --- Une exception face à UN lieu (fichier + ligne) ----------------------------------------

    #[test]
    fn sans_lignes_tout_le_fichier_correspond() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nraison = \"test\"\n");
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(175)));
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(999)));
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), None));
    }

    #[test]
    fn ligne_exacte_correspond() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(175)));
    }

    #[test]
    fn autre_ligne_ne_correspond_pas() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        assert!(!c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(176)));
    }

    /// Sans numéro de ligne (ex. OUTLINED_FUNCTION sur ARM), une exception par ligne ne s'applique pas.
    #[test]
    fn ligne_inconnue_ne_correspond_pas() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        assert!(!c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), None));
    }

    /// La bonne ligne, mais dans un AUTRE fichier : ne correspond pas.
    #[test]
    fn bonne_ligne_autre_fichier() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        assert!(!c.public[0].correspond(&fonctions(), Some(RESULT_RS), Some(175)));
    }

    #[test]
    fn plusieurs_lignes() {
        let c = lire("[[public]]\nsource = \"ml_dsa.rs\"\nlignes = [153, 175]\nraison = \"test\"\n");
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(153)));
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(175)));
        assert!(!c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(160)));
    }

    /// `fonction` et `lignes` ensemble : les deux doivent correspondre.
    #[test]
    fn fonction_et_ligne() {
        let c = lire(
            "[[public]]\nsource = \"ml_dsa.rs\"\nfonction = \"sign_finish\"\nlignes = [175]\nraison = \"test\"\n",
        );
        assert!(c.public[0].correspond(&fonctions(), Some(ML_DSA_RS), Some(175)));
        let autres = vec!["fips204::ml_dsa::verify_finish".to_string()];
        assert!(!c.public[0].correspond(&autres, Some(ML_DSA_RS), Some(175)));
    }

    // --- Une exception face à TOUTE la pile d'inlining -----------------------------------------

    /// Cas réel (fips204 0.1.1, ARM) : le DWARF attribue la division à core/src/result.rs:2176
    /// (cadre le plus profond), mais le cadre de sign_finish garde la ligne de l'APPEL, ml_dsa.rs:175.
    /// L'exception doit s'appliquer grâce à ce cadre-là.
    #[test]
    fn pile_un_cadre_exterieur_suffit() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        let pile = [(Some(RESULT_RS), Some(2176)), (Some(ML_DSA_RS), Some(175))];
        assert!(c.public[0].correspond_pile(&fonctions(), &pile));
    }

    /// Le fichier ET la ligne doivent venir du MÊME cadre : ml_dsa.rs d'un côté et 175 de l'autre
    /// ne suffisent pas.
    #[test]
    fn pile_fichier_et_ligne_du_meme_cadre() {
        let c = lire("[[public]]\nsource = \"fips204-0.1.1/src/ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        let pile = [(Some(RESULT_RS), Some(175)), (Some(ML_DSA_RS), Some(400))];
        assert!(!c.public[0].correspond_pile(&fonctions(), &pile));
    }

    /// Sans DWARF du tout (pile vide), seule une exception par nom de fonction peut s'appliquer.
    #[test]
    fn pile_vide() {
        let par_nom = lire("[[public]]\nfonction = \"sign_finish\"\nraison = \"test\"\n");
        assert!(par_nom.public[0].correspond_pile(&fonctions(), &[]));
        let par_ligne = lire("[[public]]\nsource = \"ml_dsa.rs\"\nlignes = [175]\nraison = \"test\"\n");
        assert!(!par_ligne.public[0].correspond_pile(&fonctions(), &[]));
    }

    // --- `englobante` : seulement la fonction qui CONTIENT l'instruction ----------------------

    /// `fonctions[0]` est la fonction du binaire qui contient l'instruction ; les suivantes sont
    /// celles qui ont été inlinées dedans.
    fn pile_de(noms: &[&str]) -> Vec<String> {
        noms.iter().map(|s| s.to_string()).collect()
    }

    const ISQRT_RS: &str = "/rustc/abc/library/core/src/num/imp/int_sqrt.rs";

    #[test]
    fn englobante_correspond() {
        let c = lire("[[public]]\nenglobante = \"_vartime\"\nraison = \"test\"\n");
        let f = pile_de(&["<BoxedUint>::floor_sqrt_assign_vartime", "core::num::isqrt"]);
        assert!(c.public[0].correspond(&f, Some(ISQRT_RS), Some(159)));
    }

    /// Le cas dangereux : une fonction `_vartime` inlinée dans une fonction en temps constant.
    /// `fonction` l'accepterait (elle regarde toute la pile), `englobante` doit la refuser.
    #[test]
    fn englobante_ignore_les_fonctions_inlinees() {
        let f = pile_de(&["<BoxedUint>::floor_sqrt", "<UintRef>::sqrt_assign_vartime", "core::num::isqrt"]);
        let large = lire("[[public]]\nfonction = \"_vartime\"\nraison = \"test\"\n");
        assert!(large.public[0].correspond(&f, Some(ISQRT_RS), Some(159)));
        let strict = lire("[[public]]\nenglobante = \"_vartime\"\nraison = \"test\"\n");
        assert!(!strict.public[0].correspond(&f, Some(ISQRT_RS), Some(159)));
    }

    /// `englobante` se combine avec les autres critères (ici : le fichier).
    #[test]
    fn englobante_et_source() {
        let c = lire("[[public]]\nenglobante = \"_vartime\"\nsource = \"crypto-bigint-\"\nraison = \"test\"\n");
        let f = pile_de(&["<BoxedUint>::wrapping_shl_vartime"]);
        assert!(c.public[0].correspond(&f, Some("/r/crypto-bigint-0.7.11/src/uint/boxed/shl.rs"), Some(120)));
        assert!(!c.public[0].correspond(&f, Some(ISQRT_RS), Some(120)));
    }

    /// `englobante` seul suffit comme critère (l'exception n'est pas vide).
    #[test]
    fn englobante_seul_est_un_critere() {
        let c = lire("[[public]]\nenglobante = \"u32_rem\"\nraison = \"test\"\n");
        let f = pile_de(&["crypto_bigint::primitives::u32_rem"]);
        assert!(c.public[0].correspond_pile(&f, &[]));
    }
}
