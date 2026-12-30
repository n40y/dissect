//! crates/core/src/preuve.rs

use crate::regles::{Constat, Niveau};
use crate::die::Detection;
use crate::capa::Capacite;
use crate::floss::{self, Chaine};
use crate::yara::Correspondance;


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
            // Pas de version connue : pas de preuve vide dans le rapport
            preuves: if d.version.is_empty() {
                Vec::new()
            } else {
                vec![format!("version : {}", d.version)]
            },
            source: SOURCE_DIEC,
            limite: "Reconnaissance par signatures : elles peuvent être imitées ou effacées.".to_string(),
            niveau: None,
            explication: "Indice sur la façon dont le programme a été construit ou protégé.".to_string(),
        }
    }
}


pub const SOURCE_CAPA: &str = "capa";

const LIMITE_CAPA: &str = "Le code qui permet ce comportement est présent, mais rien ne prouve qu'il sera exécuté ni dans quel but.";

impl From<&Capacite> for Element {
    fn from(c: &Capacite) -> Self {
        Element {
            fait: c.nom.clone(),
            // Chaque adresse devient un texte lisible, en hexadécimal
            preuves: c.adresses.iter().map(|a| format!("adresse 0x{a:x}")).collect(),
            source: SOURCE_CAPA,
            limite: LIMITE_CAPA.to_string(),
            // capa décrit un comportement, il ne juge pas de sa gravité
            niveau: None,
            explication: format!("Comportement repéré par capa dans le code (catégorie : {})", c.categorie),
        }
    }
}


pub const SOURCE_FLOSS: &str = "FLOSS";

const LIMITE_ADRESSE: &str = "Ce texte peut ressembler à une adresse sans en être une, et rien ne prouve que le programme la contacte.";

const LIMITE_RECONSTRUITE: &str = "Reconstruire une chaîne n'est pas forcément malveillant : le compilateur peut le faire pour optimiser.";

impl From<&Chaine> for Element {
    fn from(c: &Chaine) -> Self {
        // Deux cas : le fait, la limite et l'explication changent ensemble
        let (nature, limite, explication) = if floss::ressemble_a_une_adresse(&c.texte) {
            (
                "Adresse possible",
                LIMITE_ADRESSE,
                "Ce texte a la forme d'une URL ou d'une adresse IP.",
            )
        } else {
            (
                "Chaîne reconstruite",
                LIMITE_RECONSTRUITE,
                "Le programme assemble ou décode ce texte pendant son exécution.",
            )
        };

        // `if let` n'ajoute une preuve que si la position est connue
        let mut preuves = Vec::new();
        if let Some(d) = c.decalage_fichier {
            preuves.push(format!("décalage dans le fichier 0x{d:x}"));
        }
        if let Some(a) = c.adresse_fonction {
            preuves.push(format!("fonction à l'adresse 0x{a:x}"));
        }

        Element {
            fait: format!("{nature} : {}", c.texte),
            preuves,
            source: SOURCE_FLOSS,
            limite: limite.to_string(),
            niveau: None,
            explication: explication.to_string(),
        }
    }
}


pub const SOURCE_YARA: &str = "YARA-X";

impl From<&Correspondance> for Element {
    fn from(c: &Correspondance) -> Self {
        Element {
            fait: format!("Règle YARA correspondante : {}", c.regle),
            preuves: c.motifs.iter()
                .map(|m| format!("{} au décalage 0x{:x} : {}", m.identifiant, m.decalage, m.texte))
                .collect(),
            source: SOURCE_YARA,
            limite: "Un motif présent ne prouve pas que le fichier est malveillant.".to_string(),
            niveau: None,
            explication: "Le fichier contient les motifs décrits par cette règle.".to_string(),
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

    // Fabrique une détection, pour ne pas répéter le code dans les tests
    fn detection(version: &str) -> Detection {
        Detection {
            genre: "compiler".to_string(),
            nom: "Microsoft Visual C/C++".to_string(),
            version: version.to_string(),
            info: String::new(),
        }
    }

    #[test]
    fn convertit_une_detection() {
        let element = Element::from(&detection("19.38"));

        assert_eq!(element.fait, "compiler : Microsoft Visual C/C++");
        assert_eq!(element.preuves, vec!["version : 19.38"]);
        assert_eq!(element.source, SOURCE_DIEC);
        assert_eq!(element.niveau, None);
    }

    #[test]
    fn sans_version_pas_de_preuve() {
        let element = Element::from(&detection(""));

        assert!(element.preuves.is_empty());
    }

    #[test]
    fn convertit_une_capacite() {
        let capacite = Capacite {
            nom: "create process".to_string(),
            categorie: "host-interaction/process/create".to_string(),
            adresses: vec![4096],
        };

        let element = Element::from(&capacite);

        assert_eq!(element.fait, "create process");
        assert_eq!(element.preuves, vec!["adresse 0x1000"]);
        assert_eq!(element.source, SOURCE_CAPA);
        assert!(element.explication.contains("host-interaction"));
    }

    #[test]
    fn convertit_une_adresse_possible() {
        let chaine = Chaine {
            genre: "statique",
            texte: "http://exemple.test".to_string(),
            decalage_fichier: Some(255),
            adresse_fonction: None,
        };

        let element = Element::from(&chaine);

        assert_eq!(element.fait, "Adresse possible : http://exemple.test");
        assert_eq!(element.preuves, vec!["décalage dans le fichier 0xff"]);
        assert_eq!(element.source, SOURCE_FLOSS);
    }

    #[test]
    fn convertit_une_chaine_reconstruite() {
        let chaine = Chaine {
            genre: "pile",
            texte: "Lucida C".to_string(),
            decalage_fichier: None,
            adresse_fonction: Some(4096),
        };

        let element = Element::from(&chaine);

        assert_eq!(element.fait, "Chaîne reconstruite : Lucida C");
        assert_eq!(element.preuves, vec!["fonction à l'adresse 0x1000"]);
    }
}
