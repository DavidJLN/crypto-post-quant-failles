//! ct-scan : cherche, dans le code machine compilé, les instructions à temps variable
//! (divisions matérielles) qui pourraient faire fuiter des secrets.
//!
//! Usage :
//!   ct-scan [--config fichier.toml] [--verbeux] <fichier.rlib | fichier.o | dossier>...
//!
//! Code de sortie : 0 = rien de suspect, 1 = au moins un suspect, 2 = erreur.

mod config;
mod graphe;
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

    /// Ne suit pas le graphe d'appels : une division dans une fonction hors périmètre reste
    /// « hors périmètre », même si une fonction du périmètre l'appelle (comportement d'avant).
    #[arg(long)]
    sans_appels: bool,

    /// Affiche, pour chaque exception, le nombre de cas qu'elle couvre, et combien elle est la
    /// SEULE à couvrir. 0 cas = exception inutile ici ; 0 seule = redondante avec une autre.
    #[arg(long)]
    bilan_exceptions: bool,
}

/// Utilisation d'une exception pendant l'analyse.
#[derive(Clone, Default)]
struct Usage {
    /// Cas (instruction × chemin × site d'appel) où l'exception correspond.
    cas: usize,
    /// Cas où elle est la seule à correspondre : sans elle, ils seraient suspects.
    seule: usize,
}

/// Nombre maximal d'appels remontés depuis une fonction hors périmètre pour trouver le périmètre.
/// Au-delà, le lien avec le code crypto devient trop indirect pour être utile.
const PROFONDEUR_APPELS: usize = 8;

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
    /// Division hors périmètre atteinte par des appels : chemin d'appels → verdict de ce chemin.
    appels: BTreeMap<String, Statut>,
}

/// Une division trouvée pendant la lecture, en attente de son verdict : le graphe d'appels
/// n'est complet qu'une fois TOUS les fichiers lus (l'appelant peut être dans un autre .o).
struct Occurrence {
    arch: &'static str,
    objet: String,
    /// Clé de la fonction qui contient l'instruction, dans le graphe d'appels.
    cle_fonction: String,
    regle: &'static regles::Regle,
    texte: String,
    analyse: Analyse,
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

    // 2. Première passe : lire chaque fonction, noter ses divisions ET ses appels.
    let mut occurrences: Vec<Occurrence> = Vec::new();
    let mut graphe = graphe::Graphe::default();
    let mut nb_objets = 0;
    let mut nb_fonctions = 0;
    let mut nb_fonctions_perimetre = 0;
    let mut archs = BTreeSet::new();

    for fichier in &fichiers {
        for obj in objet::charger_fichier(fichier)? {
            let Some(cs) = desassembleur(obj.arch)? else { continue };
            nb_objets += 1;
            archs.insert(nom_arch(obj.arch));

            // Les noms des fonctions LOCALES de cet objet, et les fonctions par adresse de début
            // (pour les appels sans relocation, vers la même section).
            let locales: BTreeSet<&str> =
                obj.fonctions.iter().filter(|f| f.locale).map(|f| f.nom_brut.as_str()).collect();
            let par_adresse: BTreeMap<u64, &str> =
                obj.fonctions.iter().map(|f| (f.adresse, f.nom_brut.as_str())).collect();
            let cle = |nom: &str| cle_graphe(nom, locales.contains(nom), &obj.nom);

            for f in &obj.fonctions {
                nb_fonctions += 1;
                let cle_f = cle(&f.nom_brut);
                if fonction_dans_perimetre(&obj, f, &perimetre) {
                    graphe.marquer_perimetre(&cle_f);
                    nb_fonctions_perimetre += 1;
                }
                // Capstone traduit les octets en instructions lisibles.
                let Ok(instructions) = cs.disasm_all(&f.octets, f.adresse) else { continue };

                for insn in instructions.iter() {
                    let mnemonique = insn.mnemonic().unwrap_or("");
                    let operandes = insn.op_str().unwrap_or("");
                    let taille = insn.bytes().len() as u64;
                    // La fonction visée par un appel : d'après la relocation, sinon d'après
                    // l'adresse en clair (appel dans la même section).
                    let cible = obj.cible_appel(insn.address(), taille).or_else(|| {
                        objet::adresse_immediate(operandes).and_then(|a| par_adresse.get(&a).copied())
                    });

                    // a. Un appel : une arête du graphe.
                    if regles::est_appel(obj.arch, mnemonique) {
                        if let Some(c) = cible {
                            let site = site_d_appel(&obj, insn.address());
                            graphe.ajouter_appel(&cle_f, &cle(c), site);
                        }
                    }

                    // b. Une division : une instruction de division, ou un appel à une routine de
                    //    division (dont on lit le nom dans la relocation de l'instruction).
                    let (regle, texte) = if let Some(r) = regles::trouver(obj.arch, mnemonique) {
                        (r, format!("{mnemonique} {operandes}"))
                    } else {
                        let cible = cible.unwrap_or("");
                        let Some(r) = regles::trouver_appel(obj.arch, mnemonique, cible) else { continue };
                        (r, format!("{mnemonique} {cible}"))
                    };
                    occurrences.push(Occurrence {
                        arch: nom_arch(obj.arch),
                        objet: obj.nom.clone(),
                        cle_fonction: cle_f.clone(),
                        regle,
                        texte,
                        analyse: analyser(&obj, f, insn.address(), &perimetre),
                    });
                }
            }
        }
    }
    // Avant toute conclusion : l'analyse a-t-elle vraiment porté sur quelque chose ?
    verifier_couverture(nb_objets, nb_fonctions_perimetre, &config.perimetre)?;

    // 3. Seconde passe : le verdict de chaque division, puis le regroupement.
    //    Clé de regroupement : (architecture, fichier:ligne, catégorie, pile d'inlining).
    //    La pile fait partie de la clé : une même ligne de `core` (ex. div_ceil) peut être
    //    appelée dans des contextes différents, l'un public, l'autre peut-être pas.
    let mut constats: BTreeMap<(String, String, &'static str, Vec<String>), Constat> = BTreeMap::new();
    let mut usages = vec![Usage::default(); config.public.len()];
    for occ in occurrences {
        let profondeur = if args.sans_appels { 0 } else { PROFONDEUR_APPELS };
        let (statut, appels) = verdict(&occ, &graphe, profondeur, &config, &mut usages);
        let a = occ.analyse;
        let cle = (occ.arch.to_string(), a.lieu.clone(), occ.regle.categorie, a.pile.clone());
        let entree = constats.entry(cle).or_insert_with(|| Constat {
            statut: statut.clone(),
            regle_id: occ.regle.id,
            categorie: occ.regle.categorie,
            fichier: a.fichier.clone(),
            ligne: a.ligne,
            explication: occ.regle.explication,
            instructions: BTreeSet::new(),
            fonctions: BTreeSet::new(),
            pile_lieux: a.pile_lieux.clone(),
            objets: BTreeSet::new(),
            occurrences: 0,
            appels: BTreeMap::new(),
        });
        entree.instructions.insert(occ.texte);
        entree.fonctions.insert(a.fonction);
        entree.objets.insert(occ.objet);
        entree.occurrences += 1;
        for (chemin, s) in appels {
            let actuel = entree.appels.entry(chemin).or_insert_with(|| s.clone());
            if s < *actuel {
                *actuel = s;
            }
        }
        // Si un seul exemplaire est suspect, toute la ligne l'est.
        if statut < entree.statut {
            entree.statut = statut;
        }
    }

    // 4. Afficher le rapport.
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

    if args.bilan_exceptions {
        println!("bilan des exceptions (cas couverts / dont seule à les couvrir) :");
        for (i, (e, u)) in config.public.iter().zip(&usages).enumerate() {
            println!("  n°{:<3} {:>5} / {:<5} {}", i + 1, u.cas, u.seule, tronquer(&e.resume(), 110));
        }
        println!();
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
                appels: c.appels.keys().cloned().collect(),
            })
        })
        .collect();
    let rapport = sarif::rapport(&resultats, env!("CARGO_PKG_VERSION"), categorie);
    let texte = serde_json::to_string_pretty(&rapport)?;
    std::fs::write(chemin, texte).with_context(|| format!("écriture de {}", chemin.display()))?;
    println!("rapport SARIF : {} ({} résultat(s))", chemin.display(), resultats.len());
    Ok(())
}

/// Résultat de l'analyse d'UNE instruction (avant le verdict).
struct Analyse {
    /// L'instruction touche-t-elle directement le périmètre (nom ou DWARF) ?
    dans_perimetre: bool,
    /// "ml-dsa-0.1.0-rc.2/src/algebra.rs:67", ou le nom de la fonction si pas de DWARF.
    lieu: String,
    /// Les deux morceaux de `lieu`, séparés.
    fichier: Option<String>,
    ligne: Option<u32>,
    fonction: String,
    pile: Vec<String>,
    pile_lieux: Vec<String>,
    /// Pour les exceptions : la fonction qui contient l'instruction (EN PREMIER), puis celles
    /// inlinées dedans ; et (fichier, ligne) de chaque étage de la pile d'inlining.
    noms_complets: Vec<String>,
    lieux: Vec<(Option<String>, Option<u32>)>,
}

/// Clé d'une fonction dans le graphe d'appels : son nom, ou « nom@objet » pour un symbole local
/// (chaque objet a ses propres OUTLINED_FUNCTION_n).
fn cle_graphe(nom: &str, locale: bool, objet: &str) -> String {
    if locale { format!("{nom}@{objet}") } else { nom.to_string() }
}

/// Le nom (brut) d'une clé du graphe. Les noms manglés de Rust ne contiennent jamais « @ ».
fn nom_de_cle(cle: &str) -> &str {
    cle.split('@').next().unwrap_or(cle)
}

/// Une instruction touche le périmètre si un étage de sa pile d'inlining vient d'un fichier d'une
/// crate du périmètre, ou si un des noms de fonctions contient `crate::` (par exemple une fonction
/// de `core` instanciée pour un type de ml-dsa).
fn touche_perimetre(perimetre: &[String], noms_complets: &[String], cadres: &[objet::Cadre]) -> bool {
    perimetre.is_empty()
        || perimetre.iter().any(|p| {
            cadres.iter().any(|c| {
                c.fichier.as_deref().is_some_and(|s| &noms::normaliser_crate(&noms::origine(s).krate) == p)
            }) || noms_complets.iter().any(|n| n.contains(&format!("{p}::")))
        })
}

/// Une FONCTION est dans le périmètre d'après son nom et la pile d'inlining de sa première instruction.
fn fonction_dans_perimetre(obj: &objet::ObjetCharge, f: &objet::Fonction, perimetre: &[String]) -> bool {
    let nom = noms::nom_complet(&f.nom_brut);
    let cadres = obj.pile(f.adresse);
    let mut noms_complets = vec![nom];
    noms_complets.extend(cadres.iter().filter_map(|c| c.fonction.as_deref()).map(noms::nom_complet));
    touche_perimetre(perimetre, &noms_complets, &cadres)
}

/// La pile d'inlining d'une instruction d'appel : sert aux exceptions qui visent la ligne de l'appel.
fn site_d_appel(obj: &objet::ObjetCharge, adresse: u64) -> graphe::Site {
    let cadres = obj.pile(adresse);
    graphe::Site {
        fonctions: cadres.iter().filter_map(|c| c.fonction.as_deref()).map(noms::nom_complet).collect(),
        lieux: cadres.into_iter().map(|c| (c.fichier, c.ligne)).collect(),
    }
}

/// L'exception qui s'applique (public), ou suspect.
/// `appelees` : fonctions du chemin d'appels autres que celle du périmètre (vide sans chemin).
/// `appelants` : appelants directs de la fonction englobante (graphe d'appels).
/// La PREMIÈRE exception qui correspond donne le verdict ; toutes sont comptées dans `usages`.
fn statut_selon_exceptions(
    config: &config::Config,
    noms_complets: &[String],
    appelees: &[String],
    appelants: &[String],
    lieux: &[(Option<String>, Option<u32>)],
    usages: &mut [Usage],
) -> Statut {
    let lieux: Vec<(Option<&str>, Option<u32>)> = lieux.iter().map(|(f, l)| (f.as_deref(), *l)).collect();
    let trouvees = config.correspondances(noms_complets, appelees, appelants, &lieux);
    for &i in &trouvees {
        usages[i].cas += 1;
        if trouvees.len() == 1 {
            usages[i].seule += 1;
        }
    }
    match trouvees.first() {
        Some(&i) => Statut::Public(config.public[i].raison.clone()),
        None => Statut::Suspect,
    }
}

/// Le verdict d'une division, et (si elle est hors périmètre mais atteinte par des appels) le
/// verdict de chaque chemin d'appels.
///
/// Pour un chemin [P, H, F] (P du périmètre appelle H qui appelle F, qui divise), on juge
/// l'instruction comme si F et H avaient été inlinés dans P : les exceptions voient P (en premier,
/// pour `englobante`), F, H et la pile du site d'appel dans P (voir graphe::noms_du_contexte). Un chemin par site d'appel de P (P peut appeler H à
/// deux endroits : chaque ligne doit être exceptée).
fn verdict(
    occ: &Occurrence,
    graphe: &graphe::Graphe,
    profondeur: usize,
    config: &config::Config,
    usages: &mut [Usage],
) -> (Statut, Vec<(String, Statut)>) {
    let a = &occ.analyse;
    // Les appelants directs d'une fonction, en noms complets (critère `appelants`).
    let appelants_de = |cle: &str| -> Vec<String> {
        graphe.appelants_directs(cle).into_iter().map(|c| noms::nom_complet(nom_de_cle(c))).collect()
    };
    if a.dans_perimetre {
        let appelants = appelants_de(&occ.cle_fonction);
        return (statut_selon_exceptions(config, &a.noms_complets, &[], &appelants, &a.lieux, usages), Vec::new());
    }
    let chemins = if profondeur == 0 { Vec::new() } else { graphe.chemins(&occ.cle_fonction, profondeur) };
    if chemins.is_empty() {
        return (Statut::HorsPerimetre, Vec::new());
    }

    let mut pire = Statut::HorsPerimetre;
    let mut appels = Vec::new();
    for chemin in &chemins {
        // chemin = [P, ..., F], en noms complets (pour les exceptions) et courts (pour l'affichage).
        let chemin_complet: Vec<String> = chemin.iter().map(|c| noms::nom_complet(nom_de_cle(c))).collect();
        let suite: Vec<String> =
            chemin[1..].iter().map(|c| noms::nom_court(&noms::nom_complet(nom_de_cle(c)))).collect();

        // Les sites d'appel de P vers la fonction suivante du chemin (au moins un, par construction).
        let sites = graphe.sites(&chemin[0], &chemin[1]);
        let defaut = [graphe::Site::default()];
        let sites = if sites.is_empty() { &defaut[..] } else { sites };
        // Les étages des fonctions intermédiaires (comme si elles avaient été inlinées).
        let intermediaires = graphe.sites_intermediaires(chemin);
        for site_p in sites {
            // Pile complète du point de vue des exceptions : intermédiaires d'abord (plus profonds),
            // puis le site dans P (dont le dernier cadre est P lui-même).
            let site = &graphe::Site {
                fonctions: intermediaires.fonctions.iter().chain(&site_p.fonctions).cloned().collect(),
                lieux: intermediaires.lieux.iter().chain(&site_p.lieux).cloned().collect(),
            };
            let noms_complets = graphe::noms_du_contexte(&chemin_complet, &a.noms_complets, site);
            let appelees = graphe::appelees_du_contexte(&chemin_complet, &a.noms_complets, site);
            let mut lieux = a.lieux.clone();
            lieux.extend(site.lieux.iter().cloned());
            // Pour un chemin, la fonction « englobante » est P : ce sont ses appelants qui comptent.
            let appelants = appelants_de(&chemin[0]);
            let statut = statut_selon_exceptions(config, &noms_complets, &appelees, &appelants, &lieux, usages);

            // Affichage : P avec la ligne de l'appel dans P (étage le plus externe du site),
            // puis les fonctions appelées jusqu'à F.
            let nom_p = tronquer(&noms::nom_court(&noms::nom_complet(nom_de_cle(&chemin[0]))), 70);
            let (fichier, ligne) = site_p.lieux.last().cloned().unwrap_or((None, None));
            let mut texte = noms::etage(&nom_p, fichier.as_deref(), ligne);
            for s in &suite {
                texte.push_str(" → ");
                texte.push_str(&tronquer(s, 70));
            }

            if statut < pire {
                pire = statut.clone();
            }
            appels.push((texte, statut));
        }
    }
    (pire, appels)
}

fn analyser(obj: &objet::ObjetCharge, f: &objet::Fonction, adresse: u64, perimetre: &[String]) -> Analyse {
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
    // (Le cadre le plus profond, qui donne `origine`, fait partie de `cadres`.)
    let dans_perimetre = touche_perimetre(perimetre, &noms_complets, &cadres);

    // (fichier, ligne) de chaque étage de la pile : c'est ce que regardent les exceptions.
    let lieux = cadres.into_iter().map(|c| (c.fichier, c.ligne)).collect();

    Analyse { dans_perimetre, lieu, fichier, ligne, fonction, pile, pile_lieux, noms_complets, lieux }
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
    if !c.appels.is_empty() {
        // Les suspects d'abord (Statut::Suspect est le plus petit), puis les chemins exceptés.
        let mut appels: Vec<(&Statut, &String)> = c.appels.iter().map(|(t, s)| (s, t)).collect();
        appels.sort();
        for (i, (s, texte)) in appels.iter().enumerate().take(5) {
            let prefixe = if i == 0 { "    appelée par " } else { "                " };
            let marque = if **s == Statut::Suspect { "" } else { "  [excepté]" };
            println!("{prefixe}: {texte}{marque}");
        }
        if appels.len() > 5 {
            println!("                  ... et {} autre(s) chemin(s)", appels.len() - 5);
        }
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

/// Refuse de conclure quand l'analyse n'a rien couvert : « 0 suspect » ne veut alors rien dire.
/// Ex. : mauvais dossier (rustc 1.85 range les .rlib dans deps/, pas build/), crate du périmètre
/// mal orthographiée, ou entièrement absente du binaire.
fn verifier_couverture(nb_objets: usize, nb_fonctions_perimetre: usize, perimetre: &[String]) -> Result<()> {
    if nb_objets == 0 {
        anyhow::bail!(
            "aucun fichier objet analysé (x86_64 ou aarch64) : mauvais dossier ? \
             Rien à conclure, « 0 suspect » serait trompeur."
        );
    }
    // Périmètre vide = tout est dans le périmètre : le test ci-dessus suffit.
    if !perimetre.is_empty() && nb_fonctions_perimetre == 0 {
        anyhow::bail!(
            "aucune fonction du périmètre ({}) dans les {nb_objets} objet(s) analysé(s) : \
             nom de crate mal écrit, ou mauvais dossier ? Rien à conclure.",
            perimetre.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perimetre(crates: &[&str]) -> Vec<String> {
        crates.iter().map(|c| c.to_string()).collect()
    }

    #[test]
    fn couverture_normale_acceptee() {
        assert!(verifier_couverture(12, 300, &perimetre(&["ml-dsa"])).is_ok());
    }

    #[test]
    fn aucun_objet_refuse() {
        let e = verifier_couverture(0, 0, &perimetre(&["ml-dsa"])).unwrap_err().to_string();
        assert!(e.contains("aucun fichier objet"), "{e}");
    }

    #[test]
    fn perimetre_absent_refuse() {
        let e = verifier_couverture(12, 0, &perimetre(&["ml-dsa", "subtle"])).unwrap_err().to_string();
        assert!(e.contains("aucune fonction du périmètre"), "{e}");
        assert!(e.contains("ml-dsa, subtle"), "le message doit rappeler le périmètre : {e}");
    }

    #[test]
    fn sans_perimetre_seuls_les_objets_comptent() {
        // Sans configuration, tout est dans le périmètre : il suffit d'avoir analysé quelque chose.
        assert!(verifier_couverture(3, 0, &[]).is_ok());
        assert!(verifier_couverture(0, 0, &[]).is_err());
    }
}
