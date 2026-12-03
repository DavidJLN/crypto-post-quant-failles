//! ct-scan : cherche, dans le code machine compilé, les instructions à temps variable
//! (divisions matérielles) qui pourraient faire fuiter des secrets.
//!
//! Usage :
//!   ct-scan [--config fichier.toml] [--verbeux] <fichier.rlib | fichier.o | dossier>...
//!
//! Code de sortie : 0 = rien de suspect, 1 = au moins un suspect, 2 = erreur.

mod config;
mod noms;
mod objet;
mod regles;
mod sarif;

use anyhow::{Context as _, Result};
use capstone::prelude::*;
use clap::Parser;
use object::Architecture;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// `#[derive(Parser)]` : clap génère la lecture des arguments à partir de cette structure.
/// Les commentaires `///` deviennent l'aide affichée par `ct-scan --help`.
#[derive(Parser)]
#[command(version, about = "Détecte les divisions matérielles (temps variable) dans du code Rust compilé")]
struct Arguments {
    /// Fichiers .rlib / .a / .o, ou dossiers à parcourir.
    #[arg(required = true)]
    chemins: Vec<PathBuf>,

    /// Fichier de configuration (périmètre, exceptions "données publiques").
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Affiche aussi le détail des résultats classés "publics" ou "hors périmètre".
    #[arg(short, long)]
    verbeux: bool,

    /// Écrit aussi un rapport SARIF 2.1.0 dans ce fichier (pour GitHub ou VS Code).
    #[arg(long)]
    sarif: Option<PathBuf>,

    /// Catégorie du rapport SARIF (ex. "harness-mlkem/x86_64/O3") : GitHub l'exige pour
    /// distinguer plusieurs rapports envoyés pour le même dépôt.
    #[arg(long, requires = "sarif")]
    sarif_categorie: Option<String>,
}

/// Le verdict pour une instruction trouvée.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Statut {
    /// À examiner : rien ne permet de dire que les données sont publiques.
    Suspect,
    /// Exception de la configuration : on a vérifié que les données sont publiques.
    Public(String),
    /// Ne touche pas les crates du périmètre.
    HorsPerimetre,
}

/// Un résultat, regroupé par (architecture, ligne source, instruction).
/// La même ligne peut produire plusieurs instructions (une par jeu de paramètres, par exemple).
struct Constat {
    statut: Statut,
    regle_id: &'static str,
    categorie: &'static str,
    /// Fichier source (forme courte) et ligne, séparés : le rapport SARIF en a besoin.
    fichier: Option<String>,
    ligne: Option<u32>,
    explication: &'static str,
    /// Exemples d'instructions : "div ecx".
    instructions: BTreeSet<String>,
    /// Fonctions (symboles) qui contiennent l'instruction.
    fonctions: BTreeSet<String>,
    /// Chaîne d'inlining, du plus profond au plus externe, avec fichier:ligne de chaque étage
    /// (premier exemplaire trouvé ; les noms seuls font partie de la clé de regroupement).
    pile_lieux: Vec<String>,
    /// Fichiers objets concernés.
    objets: BTreeSet<String>,
    occurrences: usize,
}

fn main() {
    // On sépare `main` (codes de sortie) et `executer` (la logique) :
    // `?` dans `executer` remonte proprement les erreurs.
    match executer() {
        Ok(suspects) => std::process::exit(if suspects > 0 { 1 } else { 0 }),
        Err(e) => {
            eprintln!("erreur : {e:#}");
            std::process::exit(2);
        }
    }
}

fn executer() -> Result<usize> {
    let args = Arguments::parse();
    let config = match &args.config {
        Some(chemin) => config::Config::charger(chemin)?,
        None => config::Config::default(),
    };
    let perimetre: Vec<String> = config.perimetre.iter().map(|c| noms::normaliser_crate(c)).collect();

    // 1. Trouver tous les fichiers à analyser.
    let mut fichiers = Vec::new();
    for chemin in &args.chemins {
        collecter(chemin, &mut fichiers)?;
    }
    fichiers.sort();
    fichiers.dedup();

    // 2. Les analyser. Clé de regroupement : (architecture, fichier:ligne, catégorie, pile d'inlining).
    //    La pile fait partie de la clé : une même ligne de `core` (ex. div_ceil) peut être
    //    appelée dans des contextes différents, l'un public, l'autre peut-être pas.
    let mut constats: BTreeMap<(String, String, &'static str, Vec<String>), Constat> = BTreeMap::new();
    let mut nb_objets = 0;
    let mut nb_fonctions = 0;
    let mut archs = BTreeSet::new();

    for fichier in &fichiers {
        for obj in objet::charger_fichier(fichier)? {
            let Some(cs) = desassembleur(obj.arch)? else { continue };
            nb_objets += 1;
            archs.insert(nom_arch(obj.arch));

            for f in &obj.fonctions {
                nb_fonctions += 1;
                // Capstone traduit les octets en instructions lisibles.
                let Ok(instructions) = cs.disasm_all(&f.octets, f.adresse) else { continue };

                for insn in instructions.iter() {
                    let mnemonique = insn.mnemonic().unwrap_or("");
                    // Deux façons de diviser : une instruction de division, ou un appel à une
                    // routine de division (dont on lit le nom dans la relocation de l'instruction).
                    let (regle, texte) = if let Some(r) = regles::trouver(obj.arch, mnemonique) {
                        (r, format!("{} {}", mnemonique, insn.op_str().unwrap_or("")))
                    } else {
                        let taille = insn.bytes().len() as u64;
                        let cible = obj.cible_appel(insn.address(), taille).unwrap_or("");
                        let Some(r) = regles::trouver_appel(obj.arch, mnemonique, cible) else { continue };
                        (r, format!("{mnemonique} {cible}"))
                    };

                    let constat = analyser(&obj, f, insn.address(), &perimetre, &config);
                    let cle = (
                        nom_arch(obj.arch).to_string(),
                        constat.lieu.clone(),
                        regle.categorie,
                        constat.pile.clone(),
                    );
                    let entree = constats.entry(cle).or_insert_with(|| Constat {
                        statut: constat.statut.clone(),
                        regle_id: regle.id,
                        categorie: regle.categorie,
                        fichier: constat.fichier.clone(),
                        ligne: constat.ligne,
                        explication: regle.explication,
                        instructions: BTreeSet::new(),
                        fonctions: BTreeSet::new(),
                        pile_lieux: constat.pile_lieux.clone(),
                        objets: BTreeSet::new(),
                        occurrences: 0,
                    });
                    entree.instructions.insert(texte);
                    entree.fonctions.insert(constat.fonction);
                    entree.objets.insert(obj.nom.clone());
                    entree.occurrences += 1;
                    // Si un seul exemplaire est suspect, toute la ligne l'est.
                    if constat.statut < entree.statut {
                        entree.statut = constat.statut;
                    }
                }
            }
        }
    }

    // 3. Afficher le rapport.
    println!(
        "ct-scan : {} fichier(s), {} objet(s), {} fonction(s) analysée(s) [{}]",
        fichiers.len(),
        nb_objets,
        nb_fonctions,
        archs.into_iter().collect::<Vec<_>>().join(", ")
    );
    if !perimetre.is_empty() {
        println!("périmètre : {}", config.perimetre.join(", "));
    }
    println!();

    let mut compte = BTreeMap::new();
    for ((arch, lieu, _, _), c) in &constats {
        let etiquette = match &c.statut {
            Statut::Suspect => "SUSPECT",
            Statut::Public(_) => "public",
            Statut::HorsPerimetre => "hors périmètre",
        };
        *compte.entry(etiquette).or_insert(0) += 1;
        if c.statut != Statut::Suspect && !args.verbeux {
            continue;
        }
        afficher(arch, lieu, c, etiquette);
    }

    if let Some(chemin) = &args.sarif {
        ecrire_sarif(chemin, args.sarif_categorie.as_deref(), &constats)?;
    }

    let suspects = compte.get("SUSPECT").copied().unwrap_or(0);
    println!(
        "résumé : {} suspect(s), {} public(s), {} hors périmètre{}",
        suspects,
        compte.get("public").copied().unwrap_or(0),
        compte.get("hors périmètre").copied().unwrap_or(0),
        if args.verbeux { "" } else { "  (--verbeux pour tout voir)" }
    );
    Ok(suspects)
}

/// Écrit le rapport SARIF : les suspects et les publics, pas ce qui est hors périmètre.
fn ecrire_sarif(
    chemin: &Path,
    categorie: Option<&str>,
    constats: &BTreeMap<(String, String, &'static str, Vec<String>), Constat>,
) -> Result<()> {
    let resultats: Vec<sarif::Resultat> = constats
        .iter()
        .filter_map(|((arch, lieu, categorie, pile), c)| {
            let raison_publique = match &c.statut {
                Statut::Suspect => None,
                Statut::Public(raison) => Some(raison.clone()),
                Statut::HorsPerimetre => return None,
            };
            Some(sarif::Resultat {
                regle_id: c.regle_id.to_string(),
                regle_nom: c.categorie.to_string(),
                regle_aide: c.explication.to_string(),
                raison_publique,
                arch: arch.clone(),
                fichier: c.fichier.clone(),
                ligne: c.ligne,
                fonctions: c.fonctions.iter().cloned().collect(),
                instructions: c.instructions.iter().cloned().collect(),
                pile: c.pile_lieux.clone(),
                // La clé de regroupement : stable d'une analyse à l'autre (pas d'adresse, pas de hash).
                empreinte: format!("{arch}|{lieu}|{categorie}|{}", pile.join(" ← ")),
            })
        })
        .collect();
    let rapport = sarif::rapport(&resultats, env!("CARGO_PKG_VERSION"), categorie);
    let texte = serde_json::to_string_pretty(&rapport)?;
    std::fs::write(chemin, texte).with_context(|| format!("écriture de {}", chemin.display()))?;
    println!("rapport SARIF : {} ({} résultat(s))", chemin.display(), resultats.len());
    Ok(())
}

/// Résultat de l'analyse d'UNE instruction.
struct Analyse {
    statut: Statut,
    /// "ml-dsa-0.1.0-rc.2/src/algebra.rs:67", ou le nom de la fonction si pas de DWARF.
    lieu: String,
    /// Les deux morceaux de `lieu`, séparés.
    fichier: Option<String>,
    ligne: Option<u32>,
    fonction: String,
    pile: Vec<String>,
    pile_lieux: Vec<String>,
}

fn analyser(
    obj: &objet::ObjetCharge,
    f: &objet::Fonction,
    adresse: u64,
    perimetre: &[String],
    config: &config::Config,
) -> Analyse {
    let fonction_complete = noms::nom_complet(&f.nom_brut);
    let fonction = noms::nom_court(&fonction_complete);
    let cadres = obj.pile(adresse);

    // Le cadre le plus profond donne la ligne source exacte de l'instruction.
    let profond = cadres.first();
    let source = profond.and_then(|c| c.fichier.clone());
    let origine = source.as_deref().map(noms::origine);
    let ligne = profond.and_then(|c| c.ligne);
    let lieu = match (&origine, ligne) {
        (Some(o), Some(ligne)) => format!("{}:{}", o.court, ligne),
        (Some(o), None) => o.court.clone(),
        _ => format!("(pas de DWARF) {fonction}"),
    };
    let fichier = origine.as_ref().map(|o| o.court.clone());

    // Noms complets de toutes les fonctions concernées (pour les exceptions et le périmètre).
    let mut noms_complets = vec![fonction_complete.clone()];
    noms_complets.extend(cadres.iter().filter_map(|c| c.fonction.as_deref()).map(noms::nom_complet));
    let pile: Vec<String> = cadres
        .iter()
        .filter_map(|c| c.fonction.as_deref())
        .map(|n| noms::nom_court(&noms::nom_complet(n)))
        .collect();
    let pile_lieux: Vec<String> = cadres
        .iter()
        .filter_map(|c| {
            let nom = noms::nom_court(&noms::nom_complet(c.fonction.as_deref()?));
            Some(noms::etage(&tronquer(&nom, 70), c.fichier.as_deref(), c.ligne))
        })
        .collect();

    // Périmètre : l'instruction est concernée si elle vient d'une crate du périmètre,
    // ou si elle est inlinée dans une fonction d'une crate du périmètre (par exemple
    // une fonction de `core` appelée par ml-dsa sur une donnée qui peut être secrète).
    let dans_perimetre = perimetre.is_empty()
        || perimetre.iter().any(|p| {
            origine.as_ref().is_some_and(|o| &noms::normaliser_crate(&o.krate) == p)
                || cadres.iter().any(|c| {
                    c.fichier.as_deref().is_some_and(|s| &noms::normaliser_crate(&noms::origine(s).krate) == p)
                })
                || noms_complets.iter().any(|n| n.contains(&format!("{p}::")))
        });

    // (fichier, ligne) de chaque étage de la pile : c'est ce que regardent les exceptions.
    let lieux: Vec<(Option<&str>, Option<u32>)> =
        cadres.iter().map(|c| (c.fichier.as_deref(), c.ligne)).collect();

    let statut = if !dans_perimetre {
        Statut::HorsPerimetre
    } else if let Some(e) = config.public.iter().find(|e| e.correspond_pile(&noms_complets, &lieux)) {
        Statut::Public(e.raison.clone())
    } else {
        Statut::Suspect
    };

    Analyse { statut, lieu, fichier, ligne, fonction, pile, pile_lieux }
}

fn afficher(arch: &str, lieu: &str, c: &Constat, etiquette: &str) {
    println!("[{etiquette}] {} ({arch}) — {lieu}", c.categorie);
    println!("    instruction : {}", c.instructions.iter().cloned().collect::<Vec<_>>().join(" | "));
    if c.pile_lieux.len() > 1 {
        // Pile d'inlining, du plus profond au plus externe. Pour chaque étage extérieur,
        // fichier:ligne est l'endroit de l'APPEL (utile pour une exception `lignes = [...]`).
        println!("    inlining    : {}", c.pile_lieux.join("\n                  ← "));
    }
    let n = c.fonctions.len();
    for (i, f) in c.fonctions.iter().enumerate().take(3) {
        let prefixe = if i == 0 { "    dans      " } else { "              " };
        println!("{prefixe}  : {}", tronquer(f, 110));
    }
    if n > 3 {
        println!("                ... et {} autre(s) fonction(s)", n - 3);
    }
    println!("    occurrences : {} dans {} objet(s)", c.occurrences, c.objets.len());
    match &c.statut {
        Statut::Suspect => println!("    pourquoi    : {}", c.explication),
        Statut::Public(raison) => println!("    ignoré      : {raison}"),
        Statut::HorsPerimetre => {}
    }
    println!();
}

fn tronquer(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

/// Parcourt un dossier (récursivement) à la recherche de .rlib, .a et .o.
fn collecter(chemin: &Path, sortie: &mut Vec<PathBuf>) -> Result<()> {
    if chemin.is_dir() {
        for entree in std::fs::read_dir(chemin)? {
            collecter(&entree?.path(), sortie)?;
        }
    } else if matches!(chemin.extension().and_then(|e| e.to_str()), Some("rlib" | "a" | "o")) {
        sortie.push(chemin.to_path_buf());
    } else if chemin == chemin.file_name().map(Path::new).unwrap_or(chemin) && !chemin.exists() {
        anyhow::bail!("introuvable : {}", chemin.display());
    }
    Ok(())
}

/// Crée le désassembleur Capstone adapté, ou `None` si l'architecture n'est pas gérée.
fn desassembleur(arch: Architecture) -> Result<Option<Capstone>> {
    let cs = match arch {
        Architecture::X86_64 => Capstone::new().x86().mode(arch::x86::ArchMode::Mode64).build(),
        Architecture::Aarch64 => Capstone::new().arm64().mode(arch::arm64::ArchMode::Arm).build(),
        _ => return Ok(None),
    };
    Ok(Some(cs.map_err(|e| anyhow::anyhow!("capstone : {e}"))?))
}

fn nom_arch(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86_64 => "x86_64",
        Architecture::Aarch64 => "aarch64",
        _ => "autre",
    }
}
