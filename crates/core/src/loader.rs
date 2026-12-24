//! crates/core/src/loader.rs

use anyhow::{bail, Context, Result};
use serde::Serialize;
use object::{Object, ObjectSection};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Refuse de lire le fichier si on dépasse la taille maximum.
const TAILLE_MAX: u64 = 256 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct Section {
    pub nom: String,
    pub adresse: u64,
    pub taille: u64,
    pub entropie: f64,
}

#[derive(Debug, Serialize)]
pub struct Import {
    pub bibliotheque: String,
    pub fonction: String,
}

#[derive(Debug, Serialize)]
pub struct InfoBinaire {
    pub sha256: String,
    pub format: String,
    pub architecture: String,
    pub point_entree: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
}

/// Remplace les caractères de contrôle, pour qu'une chaîne venant du
/// fichier ne puisse pas manipuler le terminal à l'affichage.
fn nettoyer(octets: &[u8]) -> String {
    String::from_utf8_lossy(octets)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Entropie de Shannon (0 = uniforme, 8 = aléatoire). Une valeur proche
/// de 8 suggère des données chiffrées ou compressées.
fn entropie(donnees: &[u8]) -> f64 {
    if donnees.is_empty() {
        return 0.0;
    }
    let mut compteurs = [0usize; 256];
    for &o in donnees {
        compteurs[o as usize] += 1;
    }
    let total = donnees.len() as f64;
    compteurs
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Lit et analyse un exécutable SANS jamais l'exécuter.
pub fn analyser(chemin: &Path) -> Result<InfoBinaire> {
    let meta = std::fs::metadata(chemin)
        .with_context(|| format!("impossible de lire {}", chemin.display()))?;
    if meta.len() > TAILLE_MAX {
        bail!("fichier trop gros ({} octets), refusé", meta.len());
    }

    let donnees = std::fs::read(chemin)?;
    let sha256 = format!("{:x}", Sha256::digest(&donnees));

    let fichier = object::File::parse(&*donnees)
        .context("fichier non reconnu comme un exécutable valide")?;

    let sections = fichier
        .sections()
        .map(|s| Section {
            nom: nettoyer(s.name().unwrap_or("?").as_bytes()),
            adresse: s.address(),
            taille: s.size(),
            entropie: entropie(s.data().unwrap_or(&[])),
        })
        .collect();

    let imports = fichier
        .imports()
        .unwrap_or_default()
        .iter()
        .map(|i| Import {
            bibliotheque: nettoyer(i.library()),
            fonction: nettoyer(i.name()),
        })
        .collect();

    Ok(InfoBinaire {
        sha256,
        format: format!("{:?}", fichier.format()),
        architecture: format!("{:?}", fichier.architecture()),
        point_entree: fichier.entry(),
        sections,
        imports,
    })
}