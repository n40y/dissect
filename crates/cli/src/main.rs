//! crates/cli/src/main.rs

/// Parsing args + appel core

use anyhow::Result;
use clap::Parser;
use dissect_core::regles::{self, Niveau};
use std::path::PathBuf;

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