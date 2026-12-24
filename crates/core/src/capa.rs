//! crates/core/src/capa.rs

use serde_json::Value;
use std::{fs, fs::File, path::Path, process::Command, time::Duration};
use wait_timeout::ChildExt;

pub struct Capacite {
    pub nom: String,
    pub categorie: String,
    pub adresses: Vec<u64>,
}

pub fn lancer(fichier: &Path, dossier: &Path) -> Result<Vec<Capacite>, String> {
    fs::create_dir_all(dossier).map_err(|e| e.to_string())?;
    let sortie = dossier.join("capa.json");
    let journal = dossier.join("capa.log");

    // Sorties vers des fichiers : un gros JSON ne bloque pas le processus
    let mut enfant = Command::new("capa")
        .arg("-j")
        .arg(fichier)
        .stdout(File::create(&sortie).map_err(|e| e.to_string())?)
        .stderr(File::create(&journal).map_err(|e| e.to_string())?)
        .spawn()
        .map_err(|e| format!("capa introuvable ou non lançable : {e}"))?;

    match enfant.wait_timeout(Duration::from_secs(300)).map_err(|e| e.to_string())? {
        Some(statut) if statut.success() => {}
        Some(statut) => return Err(format!("capa a échoué ({statut}), voir capa.log")),
        None => {
            let _ = enfant.kill();
            let _ = enfant.wait();
            return Err("capa : délai dépassé".into());
        }
    }

    lire(&fs::read_to_string(&sortie).map_err(|e| e.to_string())?)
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
