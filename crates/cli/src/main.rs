//! crates/cli/src/main.rs

/// Parsing args + appel core

use anyhow::{Context, Result};
use clap::Parser;
use dissect_core::{html, regles::Niveau, report};
use std::{fs, path::{Path, PathBuf}};

#[derive(Parser)]
#[command(about = "Analyse statique d'un exécutable (il n'est jamais lancé)")]
struct Args {
    /// Chemin du fichier à analyser
    fichier: PathBuf,

    /// Fichier de règles à appliquer
    #[arg(long, default_value = "rules/imports.toml")]
    regles: PathBuf,

    /// Fichier JSON où écrire le rapport
    #[arg(long, default_value = "rapport.json")]
    sortie: PathBuf,

    /// Rapport HTML à écrire
    #[arg(long, default_value = "rapport.html")]
    html: PathBuf,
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
    let r = report::construire(&args.fichier, &args.regles, Path::new("raw"), |etape| {
        println!("Analyse {etape} en cours...");
    })?;

    let json = serde_json::to_string_pretty(&r)?;
    fs::write(&args.sortie, json)
        .with_context(|| format!("impossible d'écrire {}", args.sortie.display()))?;

    fs::write(&args.html, html::generer(&r))
        .with_context(|| format!("impossible d'écrire {}", args.html.display()))?;

    println!("\nSHA-256 : {}", r.binaire.sha256);
    println!("Format  : {} ({})", r.binaire.format, r.binaire.architecture);

    println!("\nConstats ({}) :", r.constats.len());
    for c in &r.constats {
        let k = &c.constat;
        println!("  [{}] {} ({})", etiquette(k.niveau), k.titre, c.statut);
        println!("      {}", k.explication);
        println!("      Preuves : {}", k.preuves.join(", "));
    }

    println!("\nDétections ({}) :", r.detections.len());
    for d in &r.detections {
        println!("  - {} : {} {}", d.genre, d.nom, d.version);
    }

    println!("\nCapacités : {}", r.capacites.len());
    println!(
        "Chaînes : {} extraites, {} reconstruites, {} adresses possibles",
        r.chaines.total,
        r.chaines.reconstruites.len(),
        r.chaines.adresses_possibles.len()
    );
    let bibliotheques = report::imports_par_bibliotheque(&r.binaire.imports);
    println!(
        "Imports : {} dans {} bibliothèques",
        r.binaire.imports.len(),
        bibliotheques.len()
    );

    println!("\nAngles morts ({}) :", r.angles_morts.len());
    for a in &r.angles_morts {
        println!("  - {a}");
    }

    println!("\nRapport complet : {}", args.sortie.display());
    println!("Rapport visuel  : {}", args.html.display());
    Ok(())
}
