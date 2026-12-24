use crate::outils;
use serde_json::Value;
use std::{net::Ipv4Addr, path::Path};

#[derive(serde::Serialize)]
pub struct Chaine {
    /// "statique", "pile", "compacte" ou "décodée"
    pub genre: &'static str,
    pub texte: String,
    /// Chaînes statiques : emplacement en octets dans le fichier
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decalage_fichier: Option<u64>,
    /// Autres chaînes : adresse de la fonction qui les construit ou les décode
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adresse_fonction: Option<u64>,
}

pub fn lancer(fichier: &Path, dossier: &Path) -> Result<Vec<Chaine>, String> {
    lire(&outils::lancer_json("floss", fichier, dossier, 300)?)
}

pub fn lire(json: &str) -> Result<Vec<Chaine>, String> {
    let racine: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let chaines = racine["strings"].as_object().ok_or("champ « strings » absent")?;

    // (clé dans le JSON, genre affiché, champ qui donne la position)
    let familles = [
        ("static_strings", "statique", "offset"),
        ("stack_strings", "pile", "function"),
        ("tight_strings", "compacte", "function"),
        ("decoded_strings", "décodée", "decoding_routine"),
    ];

    let mut resultat = Vec::new();
    for (cle, genre, champ) in familles {
        for c in chaines.get(cle).and_then(Value::as_array).into_iter().flatten() {
            if let Some(texte) = c["string"].as_str() {
                let valeur = c[champ].as_u64();
                let statique = genre == "statique";
                resultat.push(Chaine {
                    genre,
                    texte: texte.to_string(),
                    decalage_fichier: valeur.filter(|_| statique),
                    adresse_fonction: valeur.filter(|_| !statique),
                });
            }
        }
    }
    Ok(resultat)
}

/// Repère les URL et les adresses IPv4. C'est une piste, pas une preuve :
/// un numéro de version comme 10.0.0.1 ressemble à une adresse.
pub fn ressemble_a_une_adresse(texte: &str) -> bool {
    let minuscules = texte.to_ascii_lowercase();
    if ["http://", "https://", "ftp://"].iter().any(|p| minuscules.contains(p)) {
        return true;
    }
    texte
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|morceau| morceau.parse::<Ipv4Addr>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lit_les_chaines_et_leur_position() {
        let json = r#"{"strings":{"static_strings":[{"string":"abc","offset":77}],
            "stack_strings":[{"string":"Lucida C","function":4096}]}}"#;
        let c = lire(json).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].decalage_fichier, Some(77));
        assert_eq!(c[0].adresse_fonction, None);
        assert_eq!(c[1].decalage_fichier, None);
        assert_eq!(c[1].adresse_fonction, Some(4096));
        assert_eq!(c[1].genre, "pile");
    }

    #[test]
    fn repere_les_adresses() {
        assert!(ressemble_a_une_adresse("GET http://exemple.test/a"));
        assert!(ressemble_a_une_adresse("203.0.113.7:8080"));
        assert!(!ressemble_a_une_adresse("Lucida Console"));
        assert!(!ressemble_a_une_adresse("version 1.2"));
    }
}
