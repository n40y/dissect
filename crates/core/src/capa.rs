use crate::outils;
use serde_json::Value;
use std::path::Path;

#[derive(serde::Serialize)]
pub struct Capacite {
    pub nom: String,
    pub categorie: String,
    pub adresses: Vec<u64>,
}

pub fn lancer(fichier: &Path, dossier: &Path) -> Result<Vec<Capacite>, String> {
    lire(&outils::lancer_json("capa", fichier, dossier, 300)?)
}

pub fn lire(json: &str) -> Result<Vec<Capacite>, String> {
    let racine: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let regles = racine["rules"].as_object().ok_or("champ « rules » absent")?;

    Ok(regles
        .iter()
        .filter(|(_, r)| r["meta"]["lib"] != true)
        .map(|(nom, r)| Capacite {
            nom: nom.clone(),
            categorie: r["meta"]["namespace"].as_str().unwrap_or("").to_string(),
            adresses: r["matches"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m[0]["value"].as_u64())
                .collect(),
        })
        .collect())
}
