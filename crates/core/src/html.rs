//! Rapport HTML autonome : aucun script, aucune ressource externe.
//! Tout texte venant du fichier analysé passe par `echapper`.

use crate::report::Rapport;
use std::fmt::Write;

const SEUIL: f64 = 7.2;
const L: f64 = 1000.0; // largeur du dessin
const H: f64 = 240.0; // hauteur de la zone de courbe

/// Un malware peut contenir du HTML : on neutralise les caractères actifs.
pub fn echapper(t: &str) -> String {
    t.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn courbe(r: &Rapport) -> String {
    let b = &r.binaire;
    let taille = b.taille_fichier.max(1) as f64;
    let x = |octet: u64| 40.0 + octet as f64 / taille * L;
    let y = |e: f64| 10.0 + H - e / 8.0 * H;
    let mut s = format!(
        r#"<svg viewBox="0 0 1050 290" role="img" aria-label="Entropie le long du fichier">"#
    );

    // Bandes des sections, une sur deux colorée
    for (i, sec) in b.sections.iter().filter(|s| s.taille_fichier > 0).enumerate() {
        let (debut, large) = (x(sec.decalage_fichier), sec.taille_fichier as f64 / taille * L);
        let _ = write!(
            s,
            r#"<rect class="bande{}" x="{debut:.1}" y="10" width="{large:.1}" height="{H}"/>"#,
            i % 2
        );
        if large > 40.0 {
            let _ = write!(s, r#"<text x="{:.1}" y="268">{}</text>"#, debut + 3.0, echapper(&sec.nom));
        }
    }

    for e in [0.0, 2.0, 4.0, 6.0, 8.0] {
        let _ = write!(s, r#"<text x="22" y="{:.1}">{e}</text>"#, y(e) + 4.0);
    }
    let _ = write!(s, r#"<line class="seuil" x1="40" x2="1040" y1="{0:.1}" y2="{0:.1}"/>"#, y(SEUIL));

    // La courbe : un palier par bloc
    let mut points = String::new();
    for (i, &e) in b.entropie_blocs.iter().enumerate() {
        let debut = (i * b.taille_bloc) as u64;
        let fin = (debut + b.taille_bloc as u64).min(b.taille_fichier);
        let _ = write!(points, "{:.1},{:.1} {:.1},{:.1} ", x(debut), y(e), x(fin), y(e));
    }
    let _ = write!(s, r#"<polyline class="courbe" points="{points}"/>"#);

    // Zones invisibles : la valeur s'affiche au survol
    for (i, &e) in b.entropie_blocs.iter().enumerate() {
        let debut = (i * b.taille_bloc) as u64;
        let _ = write!(
            s,
            r#"<rect class="survol" x="{:.1}" y="10" width="{:.1}" height="{H}"><title>décalage 0x{debut:x} : {e:.2}</title></rect>"#,
            x(debut),
            b.taille_bloc as f64 / taille * L
        );
    }
    s.push_str("</svg>");
    s
}

pub fn generer(r: &Rapport) -> String {
    let b = &r.binaire;
    let mut sections = String::new();
    for s in &b.sections {
        let _ = write!(
            sections,
            "<tr><td>{}</td><td>0x{:x}</td><td>{}</td><td>{:.2}</td></tr>",
            echapper(&s.nom), s.decalage_fichier, s.taille_fichier, s.entropie
        );
    }

    let mut resultats = String::new();
    for e in &r.elements {
        let _ = write!(
            resultats,
            "<details><summary>{} <small>{}</small></summary><p>{}</p><p><b>Preuves :</b> {}</p><p><b>Limite :</b> {}</p></details>",
            echapper(&e.fait),
            echapper(e.source),
            echapper(&e.explication),
            echapper(&e.preuves.join(", ")),
            echapper(&e.limite)
        );
    }

    let angles: String = r.angles_morts.iter().map(|a| format!("<li>{}</li>", echapper(a))).collect();

    format!(
        r#"<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dissect</title>
<style>
:root{{color-scheme:light dark}}
body{{font-family:system-ui,sans-serif;max-width:70rem;margin:auto;padding:1rem}}
svg{{width:100%;height:auto}} text{{font-size:12px;fill:currentColor}}
.bande0{{fill:#8882}} .bande1{{fill:#8884}}
.courbe{{fill:none;stroke:#2f81f7;stroke-width:1.5}}
.seuil{{stroke:#e5534b;stroke-width:2;stroke-dasharray:6 4}}
.survol{{fill:transparent}} .survol:hover{{fill:#2f81f733}}
table{{border-collapse:collapse}} td,th{{padding:.3rem .8rem;border-bottom:1px solid #8886;text-align:left}}
details{{border-bottom:1px solid #8886;padding:.4rem 0;overflow-wrap:anywhere}} small{{opacity:.7}}
</style></head><body>
<h1>dissect</h1>
<p>{fichier}<br>SHA-256 : <code>{sha}</code></p>
<h2>Entropie le long du fichier</h2>
{courbe}
<p>Au-dessus de la ligne rouge ({SEUIL}), les octets semblent aléatoires. <b>Limite :</b> cela évoque une compression ou un chiffrement sans le prouver (images et archives font de même). Bloc : {bloc} octets.</p>
<h2>Sections</h2>
<table><tr><th>Nom</th><th>Décalage</th><th>Octets</th><th>Entropie</th></tr>{sections}</table>
<h2>Résultats ({n})</h2>{resultats}
<h2>Angles morts</h2><ul>{angles}</ul>
</body></html>"#,
        fichier = echapper(&r.fichier),
        sha = echapper(&b.sha256),
        courbe = courbe(r),
        bloc = b.taille_bloc,
        n = r.elements.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralise_le_html() {
        assert_eq!(echapper("<script>\"&'"), "&lt;script&gt;&quot;&amp;&#39;");
    }
}
