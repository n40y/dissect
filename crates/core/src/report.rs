//! crates/core/src/report.rs
//! Rapport unique d'une analyse, écrit en JSON.

use crate::{capa, die, floss, loader, outils, regles, preuve, yara};
use anyhow::Result;
use serde::Serialize;
use std::{collections::BTreeMap, path::Path, time::SystemTime};

#[derive(Serialize)]
pub struct Rapport {
    pub version_schema: u32,
    pub version_dissect: &'static str,
    /// Secondes depuis le 1er janvier 1970
    pub analyse_le: u64,
    pub fichier: String,
    pub binaire: loader::InfoBinaire,
    pub constats: Vec<ConstatRapport>,
    pub elements: Vec<preuve::Element>,
    pub detections: Vec<die::Detection>,
    pub capacites: Vec<capa::Capacite>,
    pub chaines: Chaines,
    pub correspondances: Vec<yara::Correspondance>,
    pub outils: Vec<Outil>,
    pub angles_morts: Vec<String>,
}

#[derive(Serialize)]
pub struct ConstatRapport {
    /// Un import présent ne prouve pas qu'il est appelé
    pub statut: &'static str,
    #[serde(flatten)]
    pub constat: regles::Constat,
}

#[derive(Serialize, Default)]
pub struct Chaines {
    /// Nombre total extrait ; la liste complète est dans raw/floss.json
    pub total: usize,
    pub reconstruites: Vec<floss::Chaine>,
    pub adresses_possibles: Vec<floss::Chaine>,
}

#[derive(Serialize)]
pub struct Outil {
    pub nom: &'static str,
    pub version: Option<String>,
    pub reussi: bool,
}

/// `suivi` reçoit le nom de l'étape en cours, pour l'afficher.
pub fn construire(
    fichier: &Path,
    fichier_regles: &Path,
    dossier_brut: &Path,
    suivi: impl Fn(&str),
) -> Result<Rapport> {
    let binaire = loader::analyser(fichier)?;
    let regles = regles::charger(fichier_regles)?;
    let constats: Vec<ConstatRapport> = regles::evaluer(&binaire.imports, &regles)
    .into_iter()
    .map(|constat| ConstatRapport { statut: "déduit", constat })
    .collect();

    let mut elements: Vec<preuve::Element> = constats
    .iter()
    .map(|c| preuve::Element::from(&c.constat))
    .collect();

    let mut angles_morts = Vec::new();
    let mut outils_lances = Vec::new();

    suivi("diec");
    let resultat = die::lancer(fichier, dossier_brut);
    outils_lances.push(decrire("diec", resultat.is_ok()));
    let detections = resultat.unwrap_or_else(|e| {
        angles_morts.push(e);
        Vec::new()
    });
    for d in detections.iter().filter(|d| d.est_un_empaquetage()) {
        angles_morts.push(format!(
            "Empaquetage ou protection détecté ({}) : imports, capacités et chaînes sont probablement incomplets",
            d.nom
        ));
    }

    elements.extend(detections.iter().map(preuve::Element::from));

    suivi("capa");
    let resultat = capa::lancer(fichier, dossier_brut);
    outils_lances.push(decrire("capa", resultat.is_ok()));
    let mut capacites = resultat.unwrap_or_else(|e| {
        angles_morts.push(e);
        Vec::new()
    });
    capacites.sort_by(|a, b| (&a.categorie, &a.nom).cmp(&(&b.categorie, &b.nom)));
    elements.extend(capacites.iter().map(preuve::Element::from));

    suivi("floss");
    let resultat = floss::lancer(fichier, dossier_brut);
    outils_lances.push(decrire("floss", resultat.is_ok()));
    let toutes = resultat.unwrap_or_else(|e| {
        angles_morts.push(e);
        Vec::new()
    });
    let mut chaines = Chaines { total: toutes.len(), ..Default::default() };
    for c in toutes {
        if floss::ressemble_a_une_adresse(&c.texte) {
            chaines.adresses_possibles.push(c);
        } else if c.genre != "statique" {
            chaines.reconstruites.push(c);
        }
    }

    // Seulement les chaînes utiles, pas les milliers de chaînes extraites
    elements.extend(
        chaines
            .adresses_possibles
            .iter()
            .chain(&chaines.reconstruites)
            .map(preuve::Element::from),
    );

    suivi("yara");
    // rules/imports.toml -> rules/yara
    let dossier_yara = fichier_regles.with_file_name("yara");
    let resultat = yara::lancer(fichier, &dossier_yara, dossier_brut);
    outils_lances.push(decrire("yr", resultat.is_ok()));
    let correspondances = resultat.unwrap_or_else(|e| {
        angles_morts.push(e);
        Vec::new()
    });
    elements.extend(correspondances.iter().map(preuve::Element::from));

    if binaire.imports.iter().any(|i| i.fonction == "GetProcAddress") {
        angles_morts.push(
            "GetProcAddress est importé : des fonctions peuvent être résolues à l'exécution, \
             absentes de la liste des imports"
                .to_string(),
        );
    }

    Ok(Rapport {
        version_schema: 6,
        version_dissect: env!("CARGO_PKG_VERSION"),
        analyse_le: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        fichier: fichier.display().to_string(),
        binaire,
        constats,
        elements,
        detections,
        capacites,
        chaines,
        correspondances,
        outils: outils_lances,
        angles_morts,
    })
}

fn decrire(nom: &'static str, reussi: bool) -> Outil {
    Outil { nom, version: outils::version(nom), reussi }
}

/// Nombre d'imports par bibliothèque, pour le résumé.
pub fn imports_par_bibliotheque(imports: &[loader::Import]) -> BTreeMap<&str, usize> {
    let mut comptes = BTreeMap::new();
    for i in imports {
        *comptes.entry(i.bibliotheque.as_str()).or_insert(0) += 1;
    }
    comptes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compte_les_imports_par_bibliotheque() {
        let import = |b: &str| loader::Import { bibliotheque: b.into(), fonction: "f".into() };
        let imports = [import("A.dll"), import("B.dll"), import("A.dll")];
        let comptes = imports_par_bibliotheque(&imports);
        assert_eq!(comptes["A.dll"], 2);
        assert_eq!(comptes["B.dll"], 1);
    }
}
