//! crates/core/src/regles.rs


use crate::loader::Import;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::collections::HashSet;

#[derive(Debug, Deserialize)]
pub struct Regles {
    #[serde(default)]
    pub api: Vec<RegleApi>,
    #[serde(default)]
    pub combinaison: Vec<Combinaison>,
}

#[derive(Debug, Deserialize)]
pub struct RegleApi {
    pub nom: String,
    pub categorie: String,
    pub explication: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Niveau {
    Faible, 
    Moyen,
    Eleve,
}

#[derive(Debug, Deserialize)]
pub struct Combinaison {
    pub nom: String,
    pub apis: Vec<String>,
    pub niveau: Niveau,
    pub explication: String,
}

/// un résultat d'analyse avec ses preuves
#[derive(Debug, Serialize)]
pub struct Constat {
    pub niveau: Niveau,
    pub titre: String,
    pub explication: String,
    pub preuves: Vec<String>,
}

pub fn charger(chemin: &Path) -> Result<Regles> {
    let texte = std::fs::read_to_string(chemin)
        .with_context(|| format!("impossible de lire {}", chemin.display()))?;
    toml::from_str(&texte)
        .with_context(|| format!("règles invalides dans {}", chemin.display()))
}

/// On croise les imports de l'exécutable avec les règles.
pub fn evaluer(imports: &[Import], regles: &Regles) -> Vec<Constat> {
    let importees: HashSet<&str> = imports
        .iter()
        .map(|i| i.fonction.as_str())
        .collect();
    
    let mut constats = Vec::new();
    for combi in &regles.combinaison {
        let mut trouvees = Vec::new();

        for api in &combi.apis {
            if importees.contains(api.as_str()) {
                trouvees.push(api.clone());
            }
        }

        if !combi.apis.is_empty() && trouvees.len() == combi.apis.len() {
            constats.push(Constat {
                niveau: combi.niveau,
                titre: combi.nom.clone(),
                explication: combi.explication.clone(),
                preuves: trouvees,
            });
        }
    }

    constats
}


#[cfg(test)]
mod tests {
    use super::*;

    // Outils pour ne pas répéter le meme code dans chaque test.
    fn import(nom: &str) -> Import {
        Import {
            bibliotheque: "kernel32.dll".into(),
            fonction: nom.into(),
        }
    }

    fn regles_avec(apis: &[&str]) -> Regles {
        Regles {
            api: vec![],
            combinaison: vec![Combinaison {
                nom: "Test".into(),
                apis: apis.iter().map(|a| a.to_string()).collect(),
                niveau: Niveau::Eleve,
                explication: "x".into(),
            }],
        }
    }

    #[test]
    fn detecte_une_combinaison_complete() {
        let imports = vec![import("A"), import("B"), import("C")];
        let regles = regles_avec(&["A", "B"]);

        let constats = evaluer(&imports, &regles);

        assert_eq!(constats.len(), 1);
        assert_eq!(constats[0].preuves, vec!["A", "B"]);
    }

    #[test]
    fn ignore_une_combinaison_partielle() {
        let imports = vec![import("A")];
        let regles = regles_avec(&["A", "B"]);

        let constats = evaluer(&imports, &regles);

        assert!(constats.is_empty());
    }

    #[test]
    fn ignore_une_regle_vide() {
        let imports = vec![import("A")];
        let regles = regles_avec(&[]);

        let constats = evaluer(&imports, &regles);
        
        assert!(constats.is_empty());
    }
}