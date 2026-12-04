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

/// Divisions SANS instruction de division : le compilateur appelle une routine de la bibliothèque
/// `compiler_builtins` (ex. `u128 / u128` → `__udivti3`). Ces routines divisent en interne (et
/// leur durée dépend des valeurs), mais l'instruction vue dans la fonction n'est qu'un `call`.
pub const ROUTINES_DE_DIVISION: &[&str] = &[
    // 128 bits (cibles 64 bits)
    "__udivti3", "__umodti3", "__divti3", "__modti3", "__udivmodti4", "__divmodti4",
    // 64 bits (cibles 32 bits) ; au cas où ct-scan analyserait un jour de l'ARM 32 bits
    "__udivdi3", "__umoddi3", "__divdi3", "__moddi3", "__udivmoddi4", "__divmoddi4",
    "__aeabi_uidiv", "__aeabi_idiv", "__aeabi_uidivmod", "__aeabi_idivmod",
    "__aeabi_uldivmod", "__aeabi_ldivmod",
];

/// La règle des appels, une par architecture (mnémoniques d'appel et de saut).
pub const REGLES_APPEL: &[Regle] = &[
    Regle {
        arch: Architecture::X86_64,
        mnemoniques: &["call", "jmp"],
        id: "division-logicielle",
        categorie: "appel à une routine de division",
        explication: "routine de compiler_builtins (u128 / u128…) : elle divise en interne, sa durée dépend des valeurs",
    },
    Regle {
        arch: Architecture::Aarch64,
        mnemoniques: &["bl", "b"],
        id: "division-logicielle",
        categorie: "appel à une routine de division",
        explication: "routine de compiler_builtins (u128 / u128…) : elle divise en interne, sa durée dépend des valeurs",
    },
];

/// Une instruction d'appel (ou de saut) vers une routine de division ?
/// `cible` : nom du symbole visé par la relocation de l'instruction (nom exact, pas une sous-chaîne).
pub fn trouver_appel(arch: Architecture, mnemonique: &str, cible: &str) -> Option<&'static Regle> {
    if !ROUTINES_DE_DIVISION.contains(&cible) {
        return None;
    }
    REGLES_APPEL
        .iter()
        .find(|r| r.arch == arch && r.mnemoniques.contains(&mnemonique))
}

/// Une instruction qui transfère l'exécution à une autre fonction (appel, ou saut terminal) ?
/// Sert à construire le graphe d'appels. Mêmes mnémoniques que la règle des appels.
pub fn est_appel(arch: Architecture, mnemonique: &str) -> bool {
    REGLES_APPEL
        .iter()
        .any(|r| r.arch == arch && r.mnemoniques.contains(&mnemonique))
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Instructions d'appel (graphe d'appels) -----------------------------------------------

    #[test]
    fn appels_x86() {
        assert!(est_appel(Architecture::X86_64, "call"));
        // `jmp` vers une autre fonction = appel terminal (« tail call »).
        assert!(est_appel(Architecture::X86_64, "jmp"));
        assert!(!est_appel(Architecture::X86_64, "mov"));
        assert!(!est_appel(Architecture::X86_64, "bl"));
    }

    #[test]
    fn appels_arm() {
        assert!(est_appel(Architecture::Aarch64, "bl"));
        assert!(est_appel(Architecture::Aarch64, "b"));
        // `adrp` charge une adresse (pointeur de fonction, constante…) : ce n'est pas un appel.
        assert!(!est_appel(Architecture::Aarch64, "adrp"));
        assert!(!est_appel(Architecture::Aarch64, "call"));
    }

    #[test]
    fn division_materielle() {
        assert_eq!(trouver(Architecture::X86_64, "div").unwrap().id, "division-entiere");
        assert_eq!(trouver(Architecture::Aarch64, "sdiv").unwrap().id, "division-entiere");
        assert!(trouver(Architecture::X86_64, "mul").is_none());
        // Une instruction ARM n'est pas cherchée sur x86, et inversement.
        assert!(trouver(Architecture::X86_64, "udiv").is_none());
    }

    // --- Appels aux routines de division du compilateur ---------------------------------------

    /// u128 / u128 et u128 % u128 n'existent pas en une instruction : le compilateur APPELLE une
    /// routine de la bibliothèque `compiler_builtins` (__udivti3…), qui divise en interne.
    #[test]
    fn appel_division_128_bits_x86() {
        for cible in ["__udivti3", "__umodti3", "__divti3", "__modti3", "__udivmodti4", "__divmodti4"] {
            let r = trouver_appel(Architecture::X86_64, "call", cible).unwrap_or_else(|| panic!("{cible}"));
            assert_eq!(r.id, "division-logicielle");
        }
        // Appel terminal (« tail call ») : un saut au lieu d'un appel.
        assert!(trouver_appel(Architecture::X86_64, "jmp", "__umodti3").is_some());
    }

    #[test]
    fn appel_division_arm() {
        assert!(trouver_appel(Architecture::Aarch64, "bl", "__udivti3").is_some());
        assert!(trouver_appel(Architecture::Aarch64, "b", "__modti3").is_some());
    }

    #[test]
    fn autres_appels_ignores() {
        assert!(trouver_appel(Architecture::X86_64, "call", "memcpy").is_none());
        assert!(trouver_appel(Architecture::Aarch64, "bl", "fips204::ml_dsa::sign_finish").is_none());
        // Un nom qui CONTIENT un nom de routine n'est pas cette routine.
        assert!(trouver_appel(Architecture::X86_64, "call", "mon__udivti3_maison").is_none());
    }

    /// Le nom de la cible ne suffit pas : il faut une instruction d'appel ou de saut
    /// (une relocation peut aussi charger une adresse, sans appeler).
    #[test]
    fn seulement_les_instructions_d_appel() {
        assert!(trouver_appel(Architecture::X86_64, "mov", "__udivti3").is_none());
        assert!(trouver_appel(Architecture::X86_64, "lea", "__udivti3").is_none());
        assert!(trouver_appel(Architecture::Aarch64, "adrp", "__udivti3").is_none());
    }
}
