//! Rapport au format SARIF 2.1.0 (Static Analysis Results Interchange Format).
//!
//! SARIF est un format JSON standard (OASIS) pour les résultats d'analyse de code. GitHub sait
//! l'afficher (onglet « Security » → « Code scanning »), tout comme VS Code (extension « SARIF Viewer »).
//!
//! Ce qu'on y met :
//!   - chaque SUSPECT devient un résultat de niveau `error` ;
//!   - chaque division PUBLIQUE devient un résultat de niveau `note`, marqué « supprimé » avec la
//!     raison de l'exception : GitHub le cache, mais on garde la trace de la décision ;
//!   - ce qui est HORS PÉRIMÈTRE n'est pas écrit.
//!
//! Le module ne fait que construire le JSON : il ne lit ni n'écrit aucun fichier (facile à tester).

use serde_json::{Value, json};

/// Un résultat, sous une forme simple et indépendante du reste de ct-scan.
pub struct Resultat {
    pub regle_id: String,
    pub regle_nom: String,
    pub regle_aide: String,
    /// `None` = suspect ; `Some(raison)` = public, excepté par la configuration.
    pub raison_publique: Option<String>,
    pub arch: String,
    /// Fichier source, forme courte (« ml-dsa-0.1.0-rc.2/src/algebra.rs »), si le DWARF le donne.
    pub fichier: Option<String>,
    pub ligne: Option<u32>,
    pub fonctions: Vec<String>,
    pub instructions: Vec<String>,
    /// Pile d'inlining, déjà mise en forme (« nom  @ fichier:ligne »), du plus profond au plus externe.
    pub pile: Vec<String>,
    /// Identifiant stable du résultat, d'une analyse à l'autre.
    pub empreinte: String,
    /// Division dans une fonction hors périmètre : chemins d'appels depuis le périmètre,
    /// déjà mis en forme (« P  @ fichier:ligne → H → F »). Vide sinon.
    pub appels: Vec<String>,
}

/// Construit le rapport SARIF complet.
/// `categorie` : nom de la configuration (ex. « harness-mlkem/x86_64/O3 ») ; GitHub en a besoin pour
/// distinguer plusieurs rapports du même outil sur le même dépôt.
pub fn rapport(resultats: &[Resultat], version: &str, categorie: Option<&str>) -> Value {
    // 1. La liste des règles, sans doublon, dans l'ordre d'apparition.
    let mut regles: Vec<&Resultat> = Vec::new();
    for r in resultats {
        if !regles.iter().any(|x| x.regle_id == r.regle_id) {
            regles.push(r);
        }
    }
    let regles_json: Vec<Value> = regles
        .iter()
        .map(|r| {
            json!({
                "id": r.regle_id,
                "name": r.regle_nom,
                "shortDescription": { "text": format!("{} : temps d'exécution variable", r.regle_nom) },
                "fullDescription": { "text": r.regle_aide },
                "defaultConfiguration": { "level": "error" },
            })
        })
        .collect();

    // 2. Les résultats.
    let resultats_json: Vec<Value> = resultats
        .iter()
        .map(|r| {
            // `position` est sûr : chaque règle utilisée a été ajoutée à la liste juste au-dessus.
            let index = regles.iter().position(|x| x.regle_id == r.regle_id).unwrap_or(0);
            resultat(r, index)
        })
        .collect();

    // 3. L'enveloppe : un seul « run » (une exécution de l'outil).
    let mut run = json!({
        "tool": {
            "driver": {
                "name": "ct-scan",
                "version": version,
                "rules": regles_json,
            }
        },
        "results": resultats_json,
    });
    if let Some(c) = categorie {
        // Convention GitHub : la catégorie est la partie de l'id qui précède le dernier « / ».
        let id = if c.ends_with('/') { c.to_string() } else { format!("{c}/") };
        run["automationDetails"] = json!({ "id": id });
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}

/// Un résultat SARIF.
fn resultat(r: &Resultat, index_regle: usize) -> Value {
    // Message lisible seul : tout ce qu'affiche le rapport texte.
    let mut message = format!(
        "{} ({}) : {}. Dans : {}.",
        r.regle_nom,
        r.arch,
        r.instructions.join(" | "),
        r.fonctions.join(", ")
    );
    match (&r.fichier, r.ligne) {
        (Some(f), Some(l)) => message.push_str(&format!(" Lieu : {f}:{l}.")),
        (Some(f), None) => message.push_str(&format!(" Lieu : {f} (pas de numéro de ligne).")),
        (None, _) => message.push_str(" Lieu : inconnu (pas de DWARF)."),
    }
    if r.pile.len() > 1 {
        message.push_str(&format!(" Inlining : {}.", r.pile.join(" ← ")));
    }
    if !r.appels.is_empty() {
        message.push_str(&format!(" Appelée depuis : {}.", r.appels.join(" ; ")));
    }
    if let Some(raison) = &r.raison_publique {
        message.push_str(&format!(" Exception : {raison}"));
    } else {
        message.push_str(&format!(" Pourquoi : {}", r.regle_aide));
    }

    // Emplacement : « physique » (fichier, ligne) si le DWARF le donne, toujours « logique » (fonction).
    let mut lieu = json!({});
    if let Some(fichier) = &r.fichier {
        let mut physique = json!({ "artifactLocation": { "uri": fichier } });
        if let Some(ligne) = r.ligne {
            physique["region"] = json!({ "startLine": ligne });
        }
        lieu["physicalLocation"] = physique;
    }
    if let Some(fonction) = r.fonctions.first() {
        lieu["logicalLocations"] = json!([{ "fullyQualifiedName": fonction, "kind": "function" }]);
    }

    let mut res = json!({
        "ruleId": r.regle_id,
        "ruleIndex": index_regle,
        "level": if r.raison_publique.is_some() { "note" } else { "error" },
        "message": { "text": message },
        "locations": [lieu],
        "partialFingerprints": { "ctScan/v1": r.empreinte },
        "properties": { "architecture": r.arch },
    });
    if let Some(raison) = &r.raison_publique {
        // « external » : la décision est prise hors du code source, dans le fichier de configuration.
        res["suppressions"] = json!([{ "kind": "external", "status": "accepted", "justification": raison }]);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un résultat type : la faille ml-dsa rc.2.
    fn suspect() -> Resultat {
        Resultat {
            regle_id: "division-entiere".into(),
            regle_nom: "division entière".into(),
            regle_aide: "la durée de DIV/IDIV dépend de la valeur des opérandes".into(),
            raison_publique: None,
            arch: "x86_64".into(),
            fichier: Some("ml-dsa-0.1.0-rc.2/src/algebra.rs".into()),
            ligne: Some(67),
            fonctions: vec!["<Elem<BaseField> as Decompose>::decompose::<523776>".into()],
            instructions: vec!["div ecx".into()],
            pile: vec!["decompose  @ ml-dsa-0.1.0-rc.2/src/algebra.rs:67".into()],
            empreinte: "x86_64|ml-dsa-0.1.0-rc.2/src/algebra.rs:67|division entière|decompose".into(),
            appels: vec![],
        }
    }

    fn public() -> Resultat {
        Resultat {
            raison_publique: Some("longueur d'un tableau : publique".into()),
            ..suspect()
        }
    }

    fn un_resultat(r: Resultat) -> Value {
        let rapport = rapport(&[r], "0.1.0", None);
        rapport["runs"][0]["results"][0].clone()
    }

    // --- Structure générale -------------------------------------------------------------------

    #[test]
    fn entete_sarif() {
        let r = rapport(&[], "0.1.0", None);
        assert_eq!(r["version"], "2.1.0");
        assert!(r["$schema"].as_str().unwrap().contains("sarif"));
        assert_eq!(r["runs"].as_array().unwrap().len(), 1);
        assert_eq!(r["runs"][0]["tool"]["driver"]["name"], "ct-scan");
        assert_eq!(r["runs"][0]["tool"]["driver"]["version"], "0.1.0");
    }

    /// Aucun résultat : la liste existe quand même (vide). Un rapport vide dit « rien trouvé ».
    #[test]
    fn rapport_vide() {
        let r = rapport(&[], "0.1.0", None);
        assert_eq!(r["runs"][0]["results"], serde_json::json!([]));
    }

    /// Plusieurs résultats de la même règle : la règle n'est décrite qu'une fois.
    #[test]
    fn regles_sans_doublon() {
        let r = rapport(&[suspect(), public()], "0.1.0", None);
        let regles = r["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(regles.len(), 1);
        assert_eq!(regles[0]["id"], "division-entiere");
        assert_eq!(regles[0]["name"], "division entière");
        assert!(regles[0]["fullDescription"]["text"].as_str().unwrap().contains("DIV/IDIV"));
        for res in r["runs"][0]["results"].as_array().unwrap() {
            assert_eq!(res["ruleId"], "division-entiere");
            assert_eq!(res["ruleIndex"], 0);
        }
    }

    /// La catégorie distingue les 6 configurations quand on envoie plusieurs rapports à GitHub.
    #[test]
    fn categorie() {
        let r = rapport(&[], "0.1.0", Some("harness/x86_64/O3"));
        assert_eq!(r["runs"][0]["automationDetails"]["id"], "harness/x86_64/O3/");
        let sans = rapport(&[], "0.1.0", None);
        assert!(sans["runs"][0].get("automationDetails").is_none());
    }

    // --- Un résultat --------------------------------------------------------------------------

    #[test]
    fn suspect_niveau_error() {
        let res = un_resultat(suspect());
        assert_eq!(res["level"], "error");
        assert!(res.get("suppressions").is_none());
    }

    #[test]
    fn public_supprime_avec_sa_raison() {
        let res = un_resultat(public());
        assert_eq!(res["level"], "note");
        assert_eq!(res["suppressions"][0]["kind"], "external");
        assert_eq!(res["suppressions"][0]["justification"], "longueur d'un tableau : publique");
    }

    #[test]
    fn emplacement_fichier_et_ligne() {
        let res = un_resultat(suspect());
        let lieu = &res["locations"][0]["physicalLocation"];
        assert_eq!(lieu["artifactLocation"]["uri"], "ml-dsa-0.1.0-rc.2/src/algebra.rs");
        assert_eq!(lieu["region"]["startLine"], 67);
    }

    /// Fichier connu, ligne inconnue (OUTLINED_FUNCTION sur ARM) : pas de `region`.
    #[test]
    fn emplacement_sans_ligne() {
        let res = un_resultat(Resultat { ligne: None, ..suspect() });
        let lieu = &res["locations"][0]["physicalLocation"];
        assert_eq!(lieu["artifactLocation"]["uri"], "ml-dsa-0.1.0-rc.2/src/algebra.rs");
        assert!(lieu.get("region").is_none());
    }

    /// Ni fichier ni ligne (pas de DWARF) : seulement le nom de la fonction (emplacement « logique »).
    #[test]
    fn emplacement_sans_fichier() {
        let res = un_resultat(Resultat { fichier: None, ligne: None, ..suspect() });
        assert!(res["locations"][0].get("physicalLocation").is_none());
        assert_eq!(
            res["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            "<Elem<BaseField> as Decompose>::decompose::<523776>"
        );
    }

    /// Le message se lit seul : architecture, instruction, fonction, pile d'inlining.
    #[test]
    fn message_complet() {
        let res = un_resultat(suspect());
        let texte = res["message"]["text"].as_str().unwrap();
        for attendu in ["x86_64", "div ecx", "decompose::<523776>", "algebra.rs:67"] {
            assert!(texte.contains(attendu), "« {attendu} » absent de : {texte}");
        }
    }

    /// Division dans une fonction hors périmètre, atteinte par un appel depuis le périmètre :
    /// le message donne le chemin d'appels (sinon, on ne comprend pas pourquoi c'est signalé).
    #[test]
    fn message_avec_chemin_d_appels() {
        let r = Resultat {
            appels: vec!["sample_poly_cbd  @ ml-kem-0.3.4/src/pke.rs:40 → ChunksExactMut<i16>::size".into()],
            ..suspect()
        };
        let texte = un_resultat(r)["message"]["text"].as_str().unwrap().to_string();
        assert!(texte.contains("Appelée depuis : sample_poly_cbd"), "{texte}");
        // Sans chemin d'appels, pas de mention.
        let sans = un_resultat(suspect())["message"]["text"].as_str().unwrap().to_string();
        assert!(!sans.contains("Appelée depuis"), "{sans}");
    }

    /// L'empreinte permet à GitHub de reconnaître le même résultat d'une analyse à l'autre.
    #[test]
    fn empreinte() {
        let res = un_resultat(suspect());
        assert_eq!(
            res["partialFingerprints"]["ctScan/v1"],
            "x86_64|ml-dsa-0.1.0-rc.2/src/algebra.rs:67|division entière|decompose"
        );
    }
}
