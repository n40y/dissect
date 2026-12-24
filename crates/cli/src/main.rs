//! crates/cli/src/main.rs

/// Parsing args + appel core

use anyhow::Result;
use clap::Parser;
use dissect_core::regles::{self, Niveau};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(about = "Analyse statique d'un exécutable (il n'est jamais lancé)")]
struct Args {
    /// Chemin du fichier à analyser
    fichier: PathBuf,

    /// Fichier de règles à appliquer
    #[arg(long, default_value = "rules/imports.toml")]
    regles: PathBuf,
}

fn etiquette(niveau: Niveau) -> &'static str {
    match niveau {
        Niveau::Faible => "FAIBLE",
        Niveau::Moyen => "MOYEN",
        Niveau::Eleve => "ÉLEVÉ",
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let info = dissect_core::loader::analyser(&args.fichier)?;
    let regles = regles::charger(&args.regles)?;
    let constats = regles::evaluer(&info.imports, &regles);

    println!("SHA-256 : {}", info.sha256);
    println!("Format  : {} ({})", info.format, info.architecture);
    println!("Entrée  : {:#x}", info.point_entree);

    println!("\nConstats ({}) :", constats.len());
    if constats.is_empty() {
        println!("  Aucune combinaison suspecte détectée.");
    }
    for c in &constats {
        println!("  [{}] {}", etiquette(c.niveau), c.titre);
        println!("      {}", c.explication);
        println!("      Preuves : {}", c.preuves.join(", "));
    }

    // capa est long : on prévient avant de le lancer
    println!("\nAnalyse capa en cours...");
    match dissect_core::capa::lancer(&args.fichier, Path::new("raw")) {
        Ok(mut capacites) => {
            capacites.sort_by(|a, b| a.categorie.cmp(&b.categorie));
            println!("Capacités ({}) :", capacites.len());
            for c in &capacites {
                let adresses: Vec<String> = c.adresses.iter().take(3).map(|a| format!("{a:#x}")).collect();
                let ou = if adresses.is_empty() { "fichier entier".to_string() } else { adresses.join(", ") };
                println!("  [{}] {} ({})", c.categorie, c.nom, ou);
            }
        }
        Err(e) => println!("Angle mort : {e}"),
    }

    println!("\nAnalyse FLOSS en cours...");
    match dissect_core::floss::lancer(&args.fichier, Path::new("raw")) {
        Ok(chaines) => {
            println!("Chaînes extraites : {}", chaines.len());

            let cachees: Vec<_> = chaines.iter().filter(|c| c.genre != "statique").collect();
            println!("Chaînes reconstruites ou décodées ({}) :", cachees.len());
            for c in cachees.iter().take(20) {
                // {:?} neutralise les caractères de contrôle venant du fichier analysé
                println!("  [{}] {:?} (fonction {:#x})", c.genre, c.texte, c.position.unwrap_or(0));
            }

            let adresses: Vec<_> = chaines
                .iter()
                .filter(|c| dissect_core::floss::ressemble_a_une_adresse(&c.texte))
                .collect();
            println!("URL ou adresses IP possibles ({}) :", adresses.len());
            for c in adresses.iter().take(20) {
                println!("  [{}] {:?} ({:#x})", c.genre, c.texte, c.position.unwrap_or(0));
            }
        }
        Err(e) => println!("Angle mort : {e}"),
    }

    println!("\nSections :");
    for s in &info.sections {
        println!(
            "  {:<10} adresse {:#010x}  taille {:>8}  entropie {:.2}",
            s.nom, s.adresse, s.taille, s.entropie
        );
    }

    println!("\nImports ({}) :", info.imports.len());
    for i in &info.imports {
        println!("  {} -> {}", i.bibliotheque, i.fonction);
    }
    Ok(())
}