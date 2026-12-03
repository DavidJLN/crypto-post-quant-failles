//! Les règles de détection : quelles instructions ont un temps d'exécution variable.
//!
//! Phase 1 : uniquement les instructions dont la DURÉE dépend de la VALEUR des opérandes.
//! (Les branchements et accès mémoire, eux, demandent un suivi des secrets : phase 2.)

use object::Architecture;

/// Une famille d'instructions dangereuses pour une architecture.
pub struct Regle {
    pub arch: Architecture,
    /// Noms des instructions, tels que le désassembleur (Capstone) les écrit.
    pub mnemoniques: &'static [&'static str],
    /// Identifiant stable, sans espace ni accent (rapport SARIF : `ruleId`).
    pub id: &'static str,
    pub categorie: &'static str,
    pub explication: &'static str,
}

pub const REGLES: &[Regle] = &[
    Regle {
        arch: Architecture::X86_64,
        mnemoniques: &["div", "idiv"],
        id: "division-entiere",
        categorie: "division entière",
        explication: "la durée de DIV/IDIV dépend de la valeur des opérandes sur de nombreux processeurs x86",
    },
    Regle {
        arch: Architecture::Aarch64,
        mnemoniques: &["udiv", "sdiv"],
        id: "division-entiere",
        categorie: "division entière",
        explication: "la durée de UDIV/SDIV dépend de la valeur des opérandes sur la plupart des cœurs ARM",
    },
];

/// Cherche la règle qui correspond à une instruction, s'il y en a une.
pub fn trouver(arch: Architecture, mnemonique: &str) -> Option<&'static Regle> {
    REGLES
        .iter()
        .find(|r| r.arch == arch && r.mnemoniques.contains(&mnemonique))
}
