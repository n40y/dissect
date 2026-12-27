//! crates/core/src/preuve.rs

use crate::regles::{Constat, Niveau};
use crate::die::Detection;

/// Format commun des résultats : Fait / Preuve / Source / Limite.
#[derive(serde::Serialize)]
pub struct Element {
    pub fait:       String,
    pub preuves:    Vec<String>,
    pub source:     &'static str,
    pub limite:     String,
    pub niveau:     Option<Niveau>,
    pub explication: String,
}

pub const SOURCE_REGLES: &str = "règles sur les imports de dissect";

impl From<&Constat> for Element {
    fn from(c: &Constat) -> Self {
        Element {
            fait: c.titre.clone(),
            preuves: c.preuves.clone(),
            source: SOURCE_REGLES,
            limite: "Un import présent ne prouve pas que la fonction est appelée.".to_string(),
            niveau: Some(c.niveau),
            explication: c.explication.clone(),
        }
    }
}

pub const SOURCE_DIEC: &str = "Detect It Easy";

impl From<&Detection> for Element {
    fn from(d: &Detection) -> Self {
        Element {
            fait : format!("{} : {}", d.genre, d.nom),
            preuves: vec![format!("version : {}", d.version)],
            source: SOURCE_DIEC,
            limite: "Reconnaissance par signatures : elles peuvent être imitées ou effacées.".to_string(),
            niveau: None,
            explication: "Indice sur la façon dont le programme a été construit ou protégé.".to_string(),
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reprend_le_titre_et_les_preuves() {
        let constat = Constat {
            niveau: Niveau::Eleve,
            titre: "Injection de code".to_string(),
            explication: "Écrit dans un autre programme".to_string(),
            preuves: vec!["VirtualAllocEx".to_string()],
        };

        let element = Element::from(&constat);

        assert_eq!(element.fait, "Injection de code");
        assert_eq!(element.preuves, vec!["VirtualAllocEx"]);
    }

    #[test]
    fn ajoute_la_source_et_la_limite() {
        let constat = Constat {
            niveau: Niveau::Eleve,
            titre: "Dépassement de mémoire".to_string(),
            explication: "Dépasse la taille d'allocation mémoire dans le registre".to_string(),
            preuves: vec!["BufferOverflow".to_string()],
        };

        let element = Element::from(&constat);

        assert_eq!(element.source, SOURCE_REGLES);
        assert!(element.limite.contains("ne prouve pas"));
        assert_eq!(element.niveau, Some(Niveau::Eleve));
        assert_eq!(element.explication, constat.explication);
    }
}