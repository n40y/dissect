//! crates/core/src/outils.rs
//! Lancement commun des outils externes, avec limite de temps.

use std::{ffi::OsStr, fs, fs::File, path::Path, process::Command, time::Duration};
use wait_timeout::ChildExt;

/// Lance `nom -j fichier` (diec, capa, floss).
pub fn lancer_json(nom: &str, fichier: &Path, dossier: &Path, limite_s: u64) -> Result<String, String> {
    lancer_commande(nom, &[OsStr::new("-j"), fichier.as_os_str()], dossier, limite_s)
}

/// Lance `nom` avec ses arguments, écrit `nom.json` et `nom.log` dans `dossier`,
/// puis renvoie le contenu du JSON.
pub fn lancer_commande(
    nom: &str,
    arguments: &[&OsStr],
    dossier: &Path,
    limite_s: u64,
) -> Result<String, String> {
    fs::create_dir_all(dossier).map_err(|e| e.to_string())?;
    let sortie = dossier.join(format!("{nom}.json"));
    let journal = dossier.join(format!("{nom}.log"));

    // Sorties vers des fichiers : un gros JSON ne bloque pas le processus
    let mut enfant = Command::new(nom)
        .args(arguments)
        .stdout(File::create(&sortie).map_err(|e| e.to_string())?)
        .stderr(File::create(&journal).map_err(|e| e.to_string())?)
        .spawn()
        .map_err(|e| format!("{nom} introuvable ou non lançable : {e}"))?;

    match enfant.wait_timeout(Duration::from_secs(limite_s)).map_err(|e| e.to_string())? {
        Some(statut) if statut.success() => {}
        Some(statut) => return Err(format!("{nom} a échoué ({statut}), voir {nom}.log")),
        None => {
            let _ = enfant.kill();
            let _ = enfant.wait();
            return Err(format!("{nom} : délai de {limite_s} s dépassé"));
        }
    }

    fs::read_to_string(&sortie).map_err(|e| e.to_string())
}

/// Première ligne de `nom --version`, si l'outil répond.
pub fn version(nom: &str) -> Option<String> {
    let s = Command::new(nom).arg("--version").output().ok()?;
    let texte = if s.stdout.is_empty() { s.stderr } else { s.stdout };
    String::from_utf8_lossy(&texte).lines().next().map(str::to_string)
}