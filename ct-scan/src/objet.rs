//! Lecture des fichiers compilés : archives (.rlib, .a) et fichiers objets (.o).
//!
//! Pourquoi des .o et pas un exécutable ?
//!   Un .rlib (bibliothèque Rust compilée) est une ARCHIVE qui contient des .o.
//!   Lire les .o directement évite de devoir "lier" le programme (étape de l'éditeur
//!   de liens), ce qui demanderait un éditeur de liens ARM pour analyser du code ARM.
//!
//! La difficulté : dans un .o, rien n'est encore à sa place définitive.
//!   - Chaque fonction est dans sa propre section, et toutes commencent à l'adresse 0.
//!   - Les informations de débogage (DWARF) qui disent "l'instruction à l'adresse X
//!     vient de algebra.rs:67" contiennent des TROUS ("relocations") que l'éditeur
//!     de liens devrait remplir.
//! On fait donc nous-mêmes ce petit travail :
//!   1. on range chaque section de code à une adresse virtuelle différente ;
//!   2. on remplit les trous des sections DWARF avec ces adresses.

use addr2line::gimli;
use anyhow::{Context as _, Result, bail};
use object::{
    Architecture, Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionIndex, SectionKind,
    SymbolKind,
};
use std::collections::HashMap;
use std::rc::Rc;

/// Le type de "lecteur" DWARF utilisé par gimli : des octets partagés (`Rc`), little-endian.
type Lecteur = gimli::EndianRcSlice<gimli::RunTimeEndian>;

/// Une fonction trouvée dans un fichier objet.
pub struct Fonction {
    /// Nom tel qu'il est stocké dans le binaire ("manglé").
    pub nom_brut: String,
    /// Adresse virtuelle (attribuée par nous) de la première instruction.
    pub adresse: u64,
    /// Le code machine de la fonction.
    pub octets: Vec<u8>,
}

/// Un étage de la "pile d'inlining" d'une instruction.
/// Si `decompose` a été fondue dans `high_bits`, elle-même fondue dans `sign_internal`,
/// une instruction de `decompose` a 3 cadres : decompose (le plus profond), high_bits, sign_internal.
pub struct Cadre {
    pub fonction: Option<String>,
    pub fichier: Option<String>,
    pub ligne: Option<u32>,
}

/// Un fichier objet chargé en mémoire, prêt à être analysé.
pub struct ObjetCharge {
    /// Pour l'affichage : "libharness.rlib(harness-abc.rcgu.o)".
    pub nom: String,
    pub arch: Architecture,
    pub fonctions: Vec<Fonction>,
    /// Le contexte DWARF (absent si le binaire a été compilé sans informations de débogage).
    dwarf: Option<addr2line::Context<Lecteur>>,
}

/// Charge un fichier : soit une archive (.rlib, .a) qui contient des .o, soit un .o.
pub fn charger_fichier(chemin: &std::path::Path) -> Result<Vec<ObjetCharge>> {
    let donnees = std::fs::read(chemin).with_context(|| format!("lecture de {}", chemin.display()))?;
    let nom_fichier = chemin.file_name().unwrap_or_default().to_string_lossy().to_string();
    let mut objets = Vec::new();

    if let Ok(archive) = object::read::archive::ArchiveFile::parse(&*donnees) {
        for membre in archive.members() {
            let membre = membre?;
            let nom_membre = String::from_utf8_lossy(membre.name()).to_string();
            // Un .rlib contient aussi "lib.rmeta" (métadonnées Rust) : on ne garde que les .o.
            if !nom_membre.ends_with(".o") {
                continue;
            }
            let octets = membre.data(&*donnees)?;
            let nom = format!("{nom_fichier}({nom_membre})");
            objets.push(charger_objet(nom, octets)?);
        }
    } else {
        objets.push(charger_objet(nom_fichier, &donnees)?);
    }
    Ok(objets)
}

fn charger_objet(nom: String, octets: &[u8]) -> Result<ObjetCharge> {
    let fichier = object::File::parse(octets).with_context(|| format!("format inconnu : {nom}"))?;
    if !fichier.is_little_endian() {
        bail!("{nom} : seules les architectures little-endian sont gérées");
    }

    // --- 1. On attribue une adresse virtuelle à chaque section de code. ---
    // On commence à 0x1000 pour qu'aucune fonction ne soit à l'adresse 0
    // (0 sert souvent à dire "pas d'adresse" dans le DWARF).
    let mut bases: HashMap<SectionIndex, u64> = HashMap::new();
    let mut prochaine = 0x1000u64;
    for section in fichier.sections() {
        if section.kind() == SectionKind::Text {
            let alignement = section.align().max(1);
            prochaine = prochaine.div_ceil(alignement) * alignement;
            bases.insert(section.index(), prochaine);
            prochaine += section.size();
        }
    }

    // --- 2. On récupère chaque fonction (symbole de code) et ses octets. ---
    let mut fonctions = Vec::new();
    for symbole in fichier.symbols() {
        if symbole.kind() != SymbolKind::Text || !symbole.is_definition() || symbole.size() == 0 {
            continue;
        }
        let Some(index) = symbole.section_index() else { continue };
        let Some(&base) = bases.get(&index) else { continue };
        let section = fichier.section_by_index(index)?;
        let donnees = section.data()?;

        let debut = (symbole.address() - section.address()) as usize;
        let fin = debut + symbole.size() as usize;
        let Some(code) = donnees.get(debut..fin) else { continue };

        fonctions.push(Fonction {
            nom_brut: symbole.name().unwrap_or("?").to_string(),
            adresse: base + debut as u64,
            octets: code.to_vec(),
        });
    }

    // --- 3. On charge le DWARF en remplissant ses trous (relocations). ---
    let a_du_dwarf = fichier.section_by_name(".debug_info").is_some();
    let dwarf = if a_du_dwarf {
        let charger = |id: gimli::SectionId| -> Result<Lecteur, gimli::Error> {
            let octets = section_relogee(&fichier, id.name(), &bases).unwrap_or_default();
            Ok(gimli::EndianRcSlice::new(Rc::from(octets.as_slice()), gimli::RunTimeEndian::Little))
        };
        let dwarf = gimli::Dwarf::load(charger)?;
        Some(addr2line::Context::from_dwarf(dwarf)?)
    } else {
        None
    };

    Ok(ObjetCharge { nom, arch: fichier.architecture(), fonctions, dwarf })
}

/// Lit une section (par exemple ".debug_line") et applique ses relocations :
/// à chaque "trou", on écrit l'adresse de la cible + le décalage ("addend").
fn section_relogee(
    fichier: &object::File,
    nom: &str,
    bases: &HashMap<SectionIndex, u64>,
) -> Result<Vec<u8>> {
    let Some(section) = fichier.section_by_name(nom) else { return Ok(Vec::new()) };
    let mut octets = section.uncompressed_data()?.into_owned();

    for (position, relocation) in section.relocations() {
        // L'adresse de ce vers quoi pointe le trou.
        let cible = match relocation.target() {
            RelocationTarget::Symbol(index) => {
                let symbole = fichier.symbol_by_index(index)?;
                // Une section de code a notre adresse virtuelle ; les sections DWARF restent à 0.
                let base = symbole.section_index().and_then(|s| bases.get(&s)).copied().unwrap_or(0);
                base + symbole.address()
            }
            RelocationTarget::Section(index) => bases.get(&index).copied().unwrap_or(0),
            _ => 0,
        };
        let valeur = (cible as i64).wrapping_add(relocation.addend()) as u64;

        // On écrit la valeur sur 4 ou 8 octets, selon la taille du trou.
        let p = position as usize;
        match relocation.size() {
            64 => {
                if let Some(dest) = octets.get_mut(p..p + 8) {
                    dest.copy_from_slice(&valeur.to_le_bytes());
                }
            }
            32 => {
                if let Some(dest) = octets.get_mut(p..p + 4) {
                    dest.copy_from_slice(&(valeur as u32).to_le_bytes());
                }
            }
            _ => {} // Autres tailles : inutiles pour les tables de lignes.
        }
    }
    Ok(octets)
}

impl ObjetCharge {
    /// Pour une adresse, renvoie la pile d'inlining, du plus profond au plus externe.
    pub fn pile(&self, adresse: u64) -> Vec<Cadre> {
        let Some(ctx) = &self.dwarf else { return Vec::new() };
        let mut cadres = Vec::new();

        if let Ok(mut iter) = ctx.find_frames(adresse).skip_all_loads() {
            while let Ok(Some(cadre)) = iter.next() {
                cadres.push(Cadre {
                    fonction: cadre
                        .function
                        .as_ref()
                        .and_then(|f| f.raw_name().ok())
                        .map(|n| n.to_string()),
                    fichier: cadre.location.as_ref().and_then(|l| l.file).map(String::from),
                    ligne: cadre.location.as_ref().and_then(|l| l.line),
                });
            }
        }

        // Si les informations d'inlining manquent, on se contente de la table de lignes.
        if cadres.is_empty() {
            if let Ok(Some(lieu)) = ctx.find_location(adresse) {
                cadres.push(Cadre { fonction: None, fichier: lieu.file.map(String::from), ligne: lieu.line });
            }
        }
        cadres
    }
}
