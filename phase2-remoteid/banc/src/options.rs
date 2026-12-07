//! Options de la ligne de commande : `--nom valeur` ou `--drapeau` seul.
//! (Sans dépendance : les deux programmes n'en ont que quelques-unes.)

use std::collections::HashMap;
use std::str::FromStr;

/// Les options lues.
#[derive(Debug, Default)]
pub struct Options {
    valeurs: HashMap<String, Option<String>>,
}

impl Options {
    /// Lit les arguments (sans le nom du programme).
    pub fn depuis(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut valeurs = HashMap::new();
        let mut args = args.into_iter().peekable();
        while let Some(a) = args.next() {
            let nom = a
                .strip_prefix("--")
                .ok_or_else(|| format!("argument inattendu « {a} » (attendu : --nom valeur)"))?;
            let valeur = args.next_if(|suivant| !suivant.starts_with("--"));
            valeurs.insert(nom.to_string(), valeur);
        }
        Ok(Self { valeurs })
    }

    /// La valeur texte de `nom`, ou `defaut`.
    pub fn texte(&self, nom: &str, defaut: &str) -> String {
        match self.valeurs.get(nom) {
            Some(Some(v)) => v.clone(),
            _ => defaut.to_string(),
        }
    }

    /// La valeur numérique de `nom`, ou `defaut` ; erreur si elle ne se lit pas.
    pub fn nombre<T: FromStr>(&self, nom: &str, defaut: T) -> Result<T, String> {
        match self.valeurs.get(nom) {
            Some(Some(v)) => v
                .parse()
                .map_err(|_| format!("--{nom} : « {v} » n'est pas un nombre valide")),
            _ => Ok(defaut),
        }
    }

    /// Vrai si `--nom` est présent.
    pub fn drapeau(&self, nom: &str) -> bool {
        self.valeurs.contains_key(nom)
    }
}
