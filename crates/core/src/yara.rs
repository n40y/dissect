//! YARA-X : recherche de motifs à partir de règles.

use crate::outils;
use serde_json::Value;
use std::{ffi::OsStr, path::Path};

#[derive(serde::Serialize)]
pub struct Motif {
    pub identifiant: String,
    pub decalage: u64,
    pub texte: String,
}

#[derive(serde::Serialize)]
pub struct Correspondance {
    pub regle: String,
    pub motifs: Vec<Motif>,
}

/// Exécute `yr scan` puis décode son résultat.
pub fn lancer(fichier: &Path, regles: &Path, dossier: &Path) -> Result<Vec<Correspondance>, String> {
    let arguments = [
        OsStr::new("scan"),
        OsStr::new("--output-format=json"),
        OsStr::new("--print-strings"),
        regles.as_os_str(),
        fichier.as_os_str(),
    ];
    lire(&outils::lancer_commande("yr", &arguments, dossier, 300)?)
}

pub fn lire(json: &str) -> Result<Vec<Correspondance>, String> {
    let racine: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let trouvees = racine["matches"].as_array().ok_or("champ « matches » absent")?;
    let texte = |v: &Value, cle: &str| v[cle].as_str().unwrap_or_default().to_string();

    let mut resultat = Vec::new();
    for m in trouvees {
        let mut motifs = Vec::new();
        for s in m["strings"].as_array().into_iter().flatten() {
            motifs.push(Motif {
                identifiant: texte(s, "identifier"),
                decalage: s["offset"].as_u64().unwrap_or_default(),
                texte: texte(s, "match"),
            });
        }
        resultat.push(Correspondance { regle: texte(m, "rule"), motifs });
    }
    Ok(resultat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lit_une_correspondance() {
        let json = r#"{"version":"1.25.0","matches":[{"rule":"test_entete_pe",
            "strings":[{"identifier":"$a","offset":78,"match":"DOS"}]}]}"#;
        let c = lire(json).unwrap();
        assert_eq!(c[0].regle, "test_entete_pe");
        assert_eq!(c[0].motifs[0].decalage, 78);
    }

    #[test]
    fn aucune_correspondance() {
        let c = lire(r#"{"version":"1.25.0","matches":[]}"#).unwrap();
        assert!(c.is_empty());
    }
}