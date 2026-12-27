//! Detect It Easy : compilateur, éditeur de liens, empaquetage.

use crate::outils;
use serde_json::Value;
use std::path::Path;

#[derive(serde::Serialize)]
pub struct Detection {
    /// "compiler", "linker", "packer"... tel que donné par diec
    pub genre: String,
    pub nom: String,
    pub version: String,
    pub info: String,
}

impl Detection {
    pub fn est_un_empaquetage(&self) -> bool {
        ["packer", "protector", "cryptor"]
            .iter()
            .any(|g| self.genre.eq_ignore_ascii_case(g))
    }
}

pub fn lancer(fichier: &Path, dossier: &Path) -> Result<Vec<Detection>, String> {
    lire(&outils::lancer_json("diec", fichier, dossier, 300)?)
}

pub fn lire(json: &str) -> Result<Vec<Detection>, String> {
    let racine: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let blocs = racine["detects"].as_array().ok_or("champ « detects » absent")?;
    let texte = |v: &Value, cle: &str| v[cle].as_str().unwrap_or_default().to_string();

    let mut resultat = Vec::new();
    for bloc in blocs {
        for v in bloc["values"].as_array().into_iter().flatten() {
            resultat.push(Detection {
                genre: texte(v, "type"),
                nom: texte(v, "name"),
                version: texte(v, "version"),
                info: texte(v, "info"),
            });
        }
    }
    Ok(resultat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lit_les_detections_et_repere_l_empaquetage() {
        let json = r#"{"detects":[{"values":[
            {"type":"compiler","name":"Microsoft Visual C/C++","version":"19.38","info":"LTCG/C"},
            {"type":"Packer","name":"UPX","version":"4.0","info":""}]}]}"#;
        let d = lire(json).unwrap();
        assert_eq!(d.len(), 2);
        assert!(!d[0].est_un_empaquetage());
        assert!(d[1].est_un_empaquetage());
    }
}
