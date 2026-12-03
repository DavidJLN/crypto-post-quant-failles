//! Rendre lisibles les noms de fonctions et les chemins de fichiers source.

use regex::Regex;
use std::sync::LazyLock;

// `LazyLock` : la valeur est construite une seule fois, au premier usage.
// Compiler une expression régulière coûte cher : on ne veut pas le refaire à chaque appel.

/// Les identifiants de crate dans les noms démanglés : `ml_dsa[e43b8792c16cff08]`.
static HASH_CRATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[0-9a-f]{8,16}\]").unwrap());

/// Un "étage" d'entier typenum : `UInt<N, B1>` vaut 2·N + 1.
static TYPENUM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"UInt<(UTerm|\d+), B([01])>").unwrap());

/// Un chemin de module (`ml_dsa::module_lattice::algebra::`) devant un nom de type (`Elem`).
static CHEMIN_MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:[a-z_][a-z0-9_]*::)+([A-Z])").unwrap());

/// Nom complet démanglé, sans identifiants de crate, avec les entiers typenum
/// convertis en nombres décimaux.
///
/// `_RNvXs1_NtCs...` → `<ml_dsa::...::Elem<...> as ml_dsa::algebra::Decompose>::decompose::<523776>`
pub fn nom_complet(brut: &str) -> String {
    // `{:#}` = format "alternatif" : sans le hash final (`::h1234abcd...`).
    let demangle = format!("{:#}", rustc_demangle::demangle(brut));
    let mut s = HASH_CRATE.replace_all(&demangle, "").into_owned();

    // typenum écrit les constantes en binaire sous forme de types imbriqués :
    //   UInt<UInt<UInt<UTerm, B1>, B0>, B1>  =  0b101  =  5
    // On remplace l'étage le plus profond par sa valeur, et on recommence
    // jusqu'à ce qu'il n'y ait plus rien à remplacer.
    s = s.replace("typenum::uint::", "").replace("typenum::bit::", "");
    loop {
        let suivant = TYPENUM
            .replace_all(&s, |c: &regex::Captures| {
                let haut: u128 = if &c[1] == "UTerm" { 0 } else { c[1].parse().unwrap_or(0) };
                let bit: u128 = c[2].parse().unwrap_or(0);
                haut.saturating_mul(2).saturating_add(bit).to_string()
            })
            .into_owned();
        if suivant == s {
            break;
        }
        s = suivant;
    }
    s
}

/// Nom court, pour l'affichage : on enlève les chemins de modules devant les types.
///
/// `<ml_dsa::module_lattice::algebra::Elem<ml_dsa::algebra::BaseField> as ml_dsa::algebra::Decompose>::decompose::<523776>`
/// → `<Elem<BaseField> as Decompose>::decompose::<523776>`
pub fn nom_court(complet: &str) -> String {
    CHEMIN_MODULE.replace_all(complet, "$1").into_owned()
}

/// D'où vient un fichier source ?
#[derive(Clone, Debug)]
pub struct Origine {
    /// Nom de la crate : "ml-dsa", "core", "sha3"... ou "local".
    pub krate: String,
    /// Chemin raccourci pour l'affichage : "ml-dsa-0.1.0-rc.2/src/algebra.rs" (crates.io)
    /// ou "ml-kem@b26db85/src/algebra.rs" (dépôt git, au commit b26db85).
    pub court: String,
}

/// Déduit la crate d'origine à partir du chemin enregistré dans le DWARF.
pub fn origine(chemin: &str) -> Origine {
    let chemin = chemin.replace('\\', "/");

    // Crate téléchargée depuis crates.io :
    //   ~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ml-dsa-0.1.0-rc.2/src/algebra.rs
    if let Some(i) = chemin.find("/registry/src/") {
        let reste = &chemin[i + "/registry/src/".len()..];
        // On saute le dossier de l'index ("index.crates.io-...").
        if let Some((_, apres_index)) = reste.split_once('/') {
            let dossier = apres_index.split('/').next().unwrap_or("");
            return Origine { krate: nom_sans_version(dossier), court: apres_index.to_string() };
        }
    }

    // Crate prise directement dans un dépôt git (code pas encore publié) :
    //   ~/.cargo/git/checkouts/kems-4c9a1e0f2b3d5a67/b26db85/ml-kem/src/algebra.rs
    //                          ^ dépôt-hash          ^ commit ^ crate (si workspace)
    if let Some(i) = chemin.find("/git/checkouts/") {
        let reste = &chemin[i + "/git/checkouts/".len()..];
        let mut morceaux = reste.splitn(3, '/');
        if let (Some(depot), Some(commit), Some(dans_le_depot)) = (morceaux.next(), morceaux.next(), morceaux.next()) {
            // Le dossier de la crate est celui qui contient `src/`.
            let (krate, fichier) = match dans_le_depot.split_once("/src/") {
                // Workspace : « ml-kem/src/algebra.rs ». On garde le dernier dossier avant src
                // (une crate peut être rangée dans un sous-dossier : « crates/ml-kem/src »).
                Some((dossier, apres)) if !dans_le_depot.starts_with("src/") => {
                    let nom = dossier.rsplit('/').next().unwrap_or(dossier);
                    (nom.to_string(), format!("src/{apres}"))
                }
                // Le dépôt est la crate : « src/uint/shl.rs ». Nom = dépôt sans le hash de Cargo.
                _ => {
                    let nom = depot.rsplit_once('-').map_or(depot, |(n, _)| n);
                    (nom.to_string(), dans_le_depot.to_string())
                }
            };
            let court = format!("{krate}@{commit}/{fichier}");
            return Origine { krate, court };
        }
    }

    // Bibliothèque standard de Rust : /rustc/<hash>/library/core/src/slice/iter.rs
    if let Some(i) = chemin.find("/library/") {
        let apres = &chemin[i + "/library/".len()..];
        let krate = apres.split('/').next().unwrap_or("std").to_string();
        return Origine { krate, court: apres.to_string() };
    }

    // Sinon : notre propre code (harness...). On garde les 3 derniers éléments du chemin.
    let morceaux: Vec<&str> = chemin.rsplit('/').take(3).collect();
    let court = morceaux.into_iter().rev().collect::<Vec<_>>().join("/");
    Origine { krate: "local".into(), court }
}

/// "ml-dsa-0.1.0-rc.2" → "ml-dsa" : on coupe au premier tiret suivi d'un chiffre.
fn nom_sans_version(dossier: &str) -> String {
    let octets = dossier.as_bytes();
    for (i, &c) in octets.iter().enumerate() {
        if c == b'-' && octets.get(i + 1).is_some_and(|d| d.is_ascii_digit()) {
            return dossier[..i].to_string();
        }
    }
    dossier.to_string()
}

/// Les noms de crate s'écrivent "ml-dsa" sur crates.io mais "ml_dsa" dans le code.
pub fn normaliser_crate(nom: &str) -> String {
    nom.replace('-', "_")
}

/// Un étage de la pile d'inlining, pour l'affichage : « nom  @ crate-version/fichier:ligne ».
/// Pour un étage extérieur, la ligne est celle de l'APPEL vers l'étage du dessous : c'est elle
/// qu'il faut mettre dans une exception par numéro de ligne (`lignes = [...]`).
pub fn etage(nom: &str, fichier: Option<&str>, ligne: Option<u32>) -> String {
    match (fichier, ligne) {
        (Some(f), Some(l)) => format!("{nom}  @ {}:{l}", origine(f).court),
        (Some(f), None) => format!("{nom}  @ {}", origine(f).court),
        (None, _) => nom.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typenum_decode() {
        // 0b101 = 5
        let s = "f::<typenum::uint::UInt<typenum::uint::UInt<typenum::uint::UInt<typenum::uint::UTerm, typenum::bit::B1>, typenum::bit::B0>, typenum::bit::B1>>";
        assert_eq!(nom_complet(s), "f::<5>");
    }

    #[test]
    fn nom_court_enleve_les_modules() {
        let s = "<ml_dsa::module_lattice::algebra::Elem<ml_dsa::algebra::BaseField> as ml_dsa::algebra::Decompose>::decompose::<523776>";
        assert_eq!(nom_court(s), "<Elem<BaseField> as Decompose>::decompose::<523776>");
    }

    #[test]
    fn origine_registry() {
        let o = origine("/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ml-dsa-0.1.0-rc.2/src/algebra.rs");
        assert_eq!(o.krate, "ml-dsa");
        assert_eq!(o.court, "ml-dsa-0.1.0-rc.2/src/algebra.rs");
    }

    /// Un étage de la pile, pour l'affichage : « nom  @ crate-version/fichier:ligne ».
    #[test]
    fn etage_avec_fichier_et_ligne() {
        let f = "/home/u/.cargo/registry/src/index.crates.io-x/fips204-0.1.1/src/ml_dsa.rs";
        assert_eq!(etage("sign_finish::<4, 4>", Some(f), Some(175)), "sign_finish::<4, 4>  @ fips204-0.1.1/src/ml_dsa.rs:175");
        assert_eq!(etage("sign_finish::<4, 4>", Some(f), None), "sign_finish::<4, 4>  @ fips204-0.1.1/src/ml_dsa.rs");
    }

    #[test]
    fn etage_sans_fichier() {
        assert_eq!(etage("decompose", None, Some(3)), "decompose");
    }

    /// Dépendance git (`ml-kem = { git = "...", rev = "..." }`) dans un dépôt qui contient
    /// plusieurs crates (workspace). Cargo extrait le dépôt dans :
    ///   ~/.cargo/git/checkouts/<dépôt>-<hash>/<commit court>/<dossier de la crate>/src/...
    /// La crate est le dossier juste avant `src` ; on affiche « crate@commit/src/... ».
    #[test]
    fn origine_git_workspace() {
        let o = origine("/home/u/.cargo/git/checkouts/kems-4c9a1e0f2b3d5a67/b26db85/ml-kem/src/algebra/montgomery.rs");
        assert_eq!(o.krate, "ml-kem");
        assert_eq!(o.court, "ml-kem@b26db85/src/algebra/montgomery.rs");
    }

    /// Dépôt qui EST la crate (src/ directement sous le commit) : on prend le nom du dépôt,
    /// sans le hash ajouté par Cargo (qui peut commencer par une lettre : on coupe au DERNIER tiret).
    #[test]
    fn origine_git_crate_seule() {
        let o = origine("/home/u/.cargo/git/checkouts/crypto-bigint-ab12cd34ef56ab78/1a2b3c4/src/uint/shl.rs");
        assert_eq!(o.krate, "crypto-bigint");
        assert_eq!(o.court, "crypto-bigint@1a2b3c4/src/uint/shl.rs");
    }

    /// Le périmètre compare les noms de crate : une crate git doit s'y retrouver comme une crate crates.io.
    #[test]
    fn origine_git_meme_crate_que_registry() {
        let git = origine("/home/u/.cargo/git/checkouts/kems-4c9a1e0f2b3d5a67/b26db85/module-lattice/src/encoding.rs");
        let reg = origine("/home/u/.cargo/registry/src/index.crates.io-x/module-lattice-0.2.4/src/encoding.rs");
        assert_eq!(normaliser_crate(&git.krate), normaliser_crate(&reg.krate));
    }

    #[test]
    fn origine_std() {
        let o = origine("/rustc/abc123/library/core/src/slice/iter.rs");
        assert_eq!(o.krate, "core");
    }
}
