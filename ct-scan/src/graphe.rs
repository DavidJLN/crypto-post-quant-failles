//! Le graphe d'appels : qui appelle qui, pour combler l'angle mort du périmètre.
//!
//! Le problème :
//!   Une fonction utilitaire de `core` (ex. `ChunksExactMut::size`, qui divise une longueur)
//!   n'est pas toujours inlinée. Elle reste alors une fonction à part, et son code ne dit rien
//!   de ml-kem : ni son nom, ni son DWARF. ct-scan la classait « hors périmètre », même quand
//!   `ml_kem::sample_poly_cbd` l'appelle, peut-être sur une donnée secrète.
//!
//! La solution :
//!   On lit les appels (`call` / `bl`) de toutes les fonctions, et on remonte le graphe À
//!   L'ENVERS depuis la fonction qui divise, jusqu'à trouver une fonction du périmètre.
//!
//!     ml_kem::sample_poly_cbd  ──call──►  ChunksExactMut::size  (contient `div`)
//!            (périmètre)                       (hors périmètre)
//!
//!   → la division est signalée, avec le chemin « sample_poly_cbd → ChunksExactMut::size ».
//!
//! Le piège (fusion de fonctions, « MergeFunctions » de LLVM, surtout en -Oz) :
//!   deux fonctions au code machine identique sont fusionnées en UNE seule, qui garde UN des deux
//!   noms. Ses appelants peuvent alors n'avoir aucun rapport avec ce nom (cas vu :
//!   `<[u8] as CtAssign>::ct_assign` appelle `Chunks<Elem>::size`). Le graphe ne peut pas le
//!   deviner : on affiche le chemin complet pour que l'humain juge.
//!
//! Ce module ne lit aucun fichier : on lui donne des noms (des « clés »), il calcule.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Un endroit où une fonction en appelle une autre : la pile d'inlining de l'instruction d'appel.
/// Sert aux exceptions : `source` + `lignes` peuvent viser la ligne de l'APPEL, dans le périmètre.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Site {
    /// Noms complets des cadres d'inlining au point d'appel, du plus profond au plus externe.
    pub fonctions: Vec<String>,
    /// (fichier, ligne) de chaque cadre, dans le même ordre.
    pub lieux: Vec<(Option<String>, Option<u32>)>,
}

#[derive(Default)]
pub struct Graphe {
    /// Les fonctions (clés) qui appartiennent au périmètre.
    perimetre: HashSet<String>,
    /// Le graphe À L'ENVERS : appelée → (appelante → sites d'appel).
    /// `BTreeMap` : parcours dans un ordre fixe, pour un rapport identique d'une exécution à l'autre.
    appelants: HashMap<String, BTreeMap<String, Vec<Site>>>,
}

impl Graphe {
    /// Note que la fonction `cle` fait partie du périmètre.
    pub fn marquer_perimetre(&mut self, cle: &str) {
        self.perimetre.insert(cle.to_string());
    }

    pub fn dans_perimetre(&self, cle: &str) -> bool {
        self.perimetre.contains(cle)
    }

    /// Note que `appelante` appelle `appelee` à l'endroit `site`.
    pub fn ajouter_appel(&mut self, appelante: &str, appelee: &str, site: Site) {
        self.appelants
            .entry(appelee.to_string())
            .or_default()
            .entry(appelante.to_string())
            .or_default()
            .push(site);
    }

    /// Les sites où `appelante` appelle `appelee` (vide si aucun).
    pub fn sites(&self, appelante: &str, appelee: &str) -> &[Site] {
        self.appelants
            .get(appelee)
            .and_then(|a| a.get(appelante))
            .map_or(&[], |sites| sites.as_slice())
    }

    /// Les fonctions (clés) qui appellent DIRECTEMENT `appelee`, triées.
    pub fn appelants_directs(&self, appelee: &str) -> Vec<&str> {
        // Les clés d'une BTreeMap sont déjà triées.
        self.appelants
            .get(appelee)
            .map(|a| a.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Pour un chemin [P, H, …, F] : les sites d'appel des fonctions INTERMÉDIAIRES (H → …, … → F),
    /// mis bout à bout, du plus proche de F au plus proche de P. Ce sont les étages que le DWARF
    /// aurait donnés si ces fonctions avaient été inlinées : leur fichier (ex.
    /// « sha3-0.10.9/src/lib.rs ») devient visible pour le critère `source` des exceptions.
    /// Si une fonction intermédiaire appelle la suivante à plusieurs endroits, tous sont gardés.
    pub fn sites_intermediaires(&self, chemin: &[String]) -> Site {
        let mut tout = Site::default();
        // Arêtes (chemin[i] → chemin[i+1]) pour i = n-2 … 1 : de la plus proche de F à celle qui
        // suit P. L'arête i = 0 (P → …) est exclue.
        for i in (1..chemin.len().saturating_sub(1)).rev() {
            for site in self.sites(&chemin[i], &chemin[i + 1]) {
                tout.fonctions.extend(site.fonctions.iter().cloned());
                tout.lieux.extend(site.lieux.iter().cloned());
            }
        }
        tout
    }

    /// Les chemins d'appels qui mènent du périmètre à `fonction`, au plus `profondeur_max` appels.
    ///
    /// Chaque chemin va de la fonction du périmètre jusqu'à `fonction` : `[P, H, fonction]`
    /// veut dire « P appelle H, qui appelle fonction ». Un chemin par fonction du périmètre
    /// trouvée, le plus court. On s'arrête à la PREMIÈRE fonction du périmètre rencontrée sur
    /// chaque branche : ses propres appelants n'apportent rien de plus.
    ///
    /// Vide si `fonction` est elle-même dans le périmètre (elle est déjà analysée directement).
    pub fn chemins(&self, fonction: &str, profondeur_max: usize) -> Vec<Vec<String>> {
        if self.dans_perimetre(fonction) {
            return Vec::new();
        }
        // Parcours « en largeur » (BFS) : on explore d'abord tous les appelants directs, puis
        // les appelants des appelants, etc. Le premier chemin qui atteint une fonction est
        // donc le plus court.
        //
        // `deja_vues` : chaque fonction n'est visitée qu'une fois (c'est ce qui empêche un cycle
        // de faire tourner la recherche sans fin).
        let mut deja_vues: BTreeSet<&str> = BTreeSet::from([fonction]);
        // La file : (fonction à examiner, chemin de cette fonction jusqu'à `fonction`).
        let mut file: VecDeque<(&str, Vec<String>)> = VecDeque::from([(fonction, vec![fonction.to_string()])]);
        let mut trouves = Vec::new();

        while let Some((courante, chemin)) = file.pop_front() {
            // `chemin` contient n fonctions, donc n - 1 appels.
            if chemin.len() > profondeur_max {
                continue;
            }
            let Some(appelants) = self.appelants.get(courante) else { continue };
            for appelante in appelants.keys() {
                if !deja_vues.insert(appelante.as_str()) {
                    continue; // déjà atteinte par un chemin au moins aussi court
                }
                let mut plus_long = Vec::with_capacity(chemin.len() + 1);
                plus_long.push(appelante.clone());
                plus_long.extend(chemin.iter().cloned());
                if self.dans_perimetre(appelante) {
                    trouves.push(plus_long); // on n'explore pas au-delà
                } else {
                    file.push_back((appelante.as_str(), plus_long));
                }
            }
        }
        trouves.sort();
        trouves
    }
}

/// Les noms de fonctions que voient les exceptions pour un chemin d'appels, « comme si » tout le
/// chemin avait été inliné dans P, la fonction du périmètre :
///
/// - EN PREMIER P : c'est elle qui contiendrait la division. Une exception `englobante` la vise
///   (ex. `englobante = "_vartime"` : P est une fonction annoncée à temps variable) ;
/// - puis les noms de l'instruction elle-même (la fonction F qui divise, et ce qui est inliné dedans) ;
/// - puis les fonctions intermédiaires, de la plus proche de F à la plus proche de P ;
/// - enfin la pile d'inlining du point d'appel dans P.
///
/// `chemin` : noms complets [P, ..., F] ; `instruction` : noms complets [F, inlinés dans F...].
pub fn noms_du_contexte(chemin: &[String], instruction: &[String], site: &Site) -> Vec<String> {
    let mut noms = Vec::new();
    noms.extend(chemin.first().cloned()); // P
    noms.extend(instruction.iter().cloned()); // F et ce qui est inliné dans F
    // Intermédiaires : chemin sans P (début) ni F (fin), parcouru de F vers P.
    if chemin.len() > 2 {
        noms.extend(chemin[1..chemin.len() - 1].iter().rev().cloned());
    }
    noms.extend(site.fonctions.iter().cloned());
    noms
}

/// Les fonctions APPELÉES depuis P dans ce contexte (critère `appelee` des exceptions) :
/// le contexte de `noms_du_contexte`, sans P. Au point d'appel, le cadre le plus externe est P
/// lui-même : on l'enlève ; les fonctions inlinées dans P avant l'appel restent.
pub fn appelees_du_contexte(chemin: &[String], instruction: &[String], site: &Site) -> Vec<String> {
    let mut noms = instruction.to_vec();
    if chemin.len() > 2 {
        noms.extend(chemin[1..chemin.len() - 1].iter().rev().cloned());
    }
    // Le dernier cadre du site est P lui-même.
    let inlines_dans_p = site.fonctions.len().saturating_sub(1);
    noms.extend(site.fonctions[..inlines_dans_p].iter().cloned());
    noms
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Les noms vus par les exceptions ------------------------------------------------------

    fn noms(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// P → H → F, avec `isqrt_inner` inlinée dans F, et l'appel fait depuis `boucle` inlinée dans P.
    #[test]
    fn contexte_p_en_premier() {
        let site = Site { fonctions: noms(&["boucle", "P"]), lieux: vec![] };
        let c = noms_du_contexte(&noms(&["P", "H", "F"]), &noms(&["F", "isqrt_inner"]), &site);
        assert_eq!(c, noms(&["P", "F", "isqrt_inner", "H", "boucle", "P"]));
    }

    /// Pour le critère `appelee` : tout le contexte SAUF P. Au point d'appel, le cadre le plus
    /// externe est P lui-même (on l'enlève) ; les cadres inlinés dans P avant l'appel restent
    /// (ex. le code de sha3 inliné dans fips203::helpers::h, qui appelle ChunksExact::zip).
    #[test]
    fn appelees_sans_p() {
        let site = Site { fonctions: noms(&["sha3::absorb", "P"]), lieux: vec![] };
        let c = appelees_du_contexte(&noms(&["P", "H", "F"]), &noms(&["F", "isqrt_inner"]), &site);
        assert_eq!(c, noms(&["F", "isqrt_inner", "H", "sha3::absorb"]));
        // Site sans DWARF : rien à enlever.
        let c = appelees_du_contexte(&noms(&["P", "F"]), &noms(&["F"]), &Site::default());
        assert_eq!(c, noms(&["F"]));
    }

    /// Les étages « comme si c'était inliné » des fonctions intermédiaires : pour P → H → G → F,
    /// les sites où G appelle F, puis où H appelle G (du plus proche de F au plus proche de P).
    /// Le site de P (P → H) n'en fait pas partie : il est jugé à part, site par site.
    #[test]
    fn sites_intermediaires_du_chemin() {
        let mut g = Graphe::default();
        let site = |f: &str, fichier: &str, l| Site { fonctions: vec![f.into()], lieux: vec![(Some(fichier.into()), Some(l))] };
        g.ajouter_appel("P", "H", site("P", "p.rs", 1));
        g.ajouter_appel("H", "G", site("H", "sha3-0.10.9/src/lib.rs", 5));
        g.ajouter_appel("G", "F", site("G", "g.rs", 7));
        g.ajouter_appel("G", "F", site("G", "g.rs", 8));
        let s = g.sites_intermediaires(&noms(&["P", "H", "G", "F"]));
        assert_eq!(s.fonctions, noms(&["G", "G", "H"]));
        assert_eq!(
            s.lieux,
            vec![
                (Some("g.rs".into()), Some(7)),
                (Some("g.rs".into()), Some(8)),
                (Some("sha3-0.10.9/src/lib.rs".into()), Some(5)),
            ]
        );
        // Appel direct : aucun intermédiaire.
        assert_eq!(g.sites_intermediaires(&noms(&["P", "H"])), Site::default());
    }

    /// Appel direct P → F : aucune fonction intermédiaire.
    #[test]
    fn contexte_appel_direct() {
        let c = noms_du_contexte(&noms(&["P", "F"]), &noms(&["F"]), &Site::default());
        assert_eq!(c, noms(&["P", "F"]));
    }

    /// Construit un graphe : `appels` = (appelante, appelée), `perimetre` = clés du périmètre.
    fn graphe(appels: &[(&str, &str)], perimetre: &[&str]) -> Graphe {
        let mut g = Graphe::default();
        for &(a, b) in appels {
            g.ajouter_appel(a, b, Site::default());
        }
        for p in perimetre {
            g.marquer_perimetre(p);
        }
        g
    }

    fn chemin(noms: &[&str]) -> Vec<String> {
        noms.iter().map(|s| s.to_string()).collect()
    }

    /// Le cas réel de ml-kem : sample_poly_cbd (périmètre) appelle ChunksExactMut::size.
    #[test]
    fn appelant_direct_dans_le_perimetre() {
        let g = graphe(&[("sample_poly_cbd", "size")], &["sample_poly_cbd"]);
        assert_eq!(g.chemins("size", 8), vec![chemin(&["sample_poly_cbd", "size"])]);
    }

    /// Personne ne l'appelle (ou seulement depuis du code hors des fichiers analysés).
    #[test]
    fn aucun_appelant() {
        let g = graphe(&[], &["sample_poly_cbd"]);
        assert!(g.chemins("size", 8).is_empty());
    }

    /// Appelée seulement depuis du code hors périmètre (ex. une fonction de sha3) : rien.
    #[test]
    fn appelants_tous_hors_perimetre() {
        let g = graphe(&[("sha3::keccak", "size")], &["sample_poly_cbd"]);
        assert!(g.chemins("size", 8).is_empty());
    }

    /// Chaîne indirecte : P → H (hors périmètre) → F.
    #[test]
    fn appelant_indirect() {
        let g = graphe(&[("P", "H"), ("H", "F")], &["P"]);
        assert_eq!(g.chemins("F", 8), vec![chemin(&["P", "H", "F"])]);
    }

    /// On s'arrête à la première fonction du périmètre : P1 → P2 → F ne donne que [P2, F].
    #[test]
    fn arret_au_premier_appelant_du_perimetre() {
        let g = graphe(&[("P1", "P2"), ("P2", "F")], &["P1", "P2"]);
        assert_eq!(g.chemins("F", 8), vec![chemin(&["P2", "F"])]);
    }

    /// Deux appelants du périmètre : deux chemins, dans un ordre fixe (alphabétique ici).
    #[test]
    fn plusieurs_appelants() {
        let g = graphe(&[("encaps", "F"), ("decaps", "F")], &["encaps", "decaps"]);
        assert_eq!(g.chemins("F", 8), vec![chemin(&["decaps", "F"]), chemin(&["encaps", "F"])]);
    }

    /// Une fonction du périmètre atteinte par deux branches : un seul chemin, le plus court.
    #[test]
    fn un_chemin_par_appelant_le_plus_court() {
        let g = graphe(&[("P", "F"), ("P", "H"), ("H", "F")], &["P"]);
        assert_eq!(g.chemins("F", 8), vec![chemin(&["P", "F"])]);
    }

    /// Un cycle hors périmètre (H ↔ G) ne doit pas faire boucler la recherche.
    #[test]
    fn cycle_sans_fin() {
        let g = graphe(&[("H", "G"), ("G", "H"), ("G", "F")], &[]);
        assert!(g.chemins("F", 8).is_empty());
        // Et une fonction récursive (elle s'appelle elle-même).
        let r = graphe(&[("F", "F"), ("P", "F")], &["P"]);
        assert_eq!(r.chemins("F", 8), vec![chemin(&["P", "F"])]);
    }

    /// Profondeur limitée : P → A → B → F demande 3 appels.
    #[test]
    fn profondeur_maximale() {
        let g = graphe(&[("P", "A"), ("A", "B"), ("B", "F")], &["P"]);
        assert_eq!(g.chemins("F", 3), vec![chemin(&["P", "A", "B", "F"])]);
        assert!(g.chemins("F", 2).is_empty());
    }

    /// La fonction est déjà dans le périmètre : elle est analysée directement, pas par ses appelants.
    #[test]
    fn fonction_deja_dans_le_perimetre() {
        let g = graphe(&[("P", "F")], &["P", "F"]);
        assert!(g.chemins("F", 8).is_empty());
    }

    /// Les sites d'appel sont gardés (plusieurs appels de P vers F = plusieurs sites).
    /// Les appelants DIRECTS d'une fonction (critère `appelants` des exceptions), dans un ordre fixe.
    #[test]
    fn appelants_directs_tries() {
        let g = graphe(&[("B", "F"), ("A", "F"), ("A", "G"), ("C", "A")], &[]);
        assert_eq!(g.appelants_directs("F"), vec!["A", "B"]);
        // Seulement les directs : C appelle A, pas F.
        assert_eq!(g.appelants_directs("A"), vec!["C"]);
        assert!(g.appelants_directs("C").is_empty());
        assert!(g.appelants_directs("inconnue").is_empty());
    }

    #[test]
    fn sites_d_appel() {
        let mut g = Graphe::default();
        let site = |l| Site { fonctions: vec!["P".into()], lieux: vec![(Some("p.rs".into()), Some(l))] };
        g.ajouter_appel("P", "F", site(10));
        g.ajouter_appel("P", "F", site(20));
        assert_eq!(g.sites("P", "F"), &[site(10), site(20)]);
        assert!(g.sites("F", "P").is_empty());
        assert!(g.sites("X", "Y").is_empty());
    }
}
