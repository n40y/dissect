[English](README.md) | **Français**

# dissect

![Rust](https://img.shields.io/badge/Rust-2021-orange?style=for-the-badge&logo=rust&logoColor=white)

**S'appuie sur :** [capa](https://github.com/mandiant/capa) · [FLOSS](https://github.com/mandiant/flare-floss) · [Detect It Easy](https://github.com/horsicq/Detect-It-Easy)

Analyseur **statique** d'exécutables, écrit en Rust, pour la défense informatique.

L'objectif : comprendre en profondeur et de façon automatisée ce que fait un programme, **sans jamais l'exécuter**, et dire clairement ce qui est prouvé, ce qui est déduit et ce qui reste inconnu.

> Projet en cours de développement. La section [État d'avancement](#état-davancement) distingue ce qui fonctionne de ce qui est prévu.

## Fonctionnement actuel

```
fichier ──> 1. Identité (Rust) ──> 2. Règles sur les imports ──> 3. Detect It Easy ──> 4. capa ──> 5. FLOSS ──> rapport.json
```

1. **Identité** : SHA-256, format, architecture, point d'entrée, sections avec leur entropie, imports. Les fichiers de plus de 256 Mio sont refusés.
2. **Règles** : les imports sont croisés avec des combinaisons de fonctions décrites en TOML. Une combinaison ne se déclenche que si **toutes** ses fonctions sont importées.
3. **Detect It Easy** : identifie le compilateur, l'éditeur de liens et les éventuels empaqueteurs ou protections. Un empaquetage détecté est signalé dans les angles morts.
4. **capa** : liste les capacités du programme (ce qu'il sait faire) et leurs emplacements.
5. **FLOSS** : extrait les chaînes, y compris celles construites ou décodées par le programme. dissect met en avant les chaînes reconstruites et les URL ou adresses IPv4 possibles.

Detect It Easy, capa et FLOSS sont lancés avec une limite de 300 s chacun. Si l'un d'eux échoue ou est absent, l'analyse continue et l'échec est noté dans les **angles morts** du rapport.

## Installation

Prérequis :

- [Rust et Cargo](https://rustup.rs/)
- [Detect It Easy](https://github.com/horsicq/DIE-engine), accessible dans le `PATH` sous le nom `diec` (sous Kali : `sudo apt install detect-it-easy`)
- [capa](https://github.com/mandiant/capa), accessible dans le `PATH` sous le nom `capa`
- [FLOSS](https://github.com/mandiant/flare-floss), accessible dans le `PATH` sous le nom `floss` (fichiers Windows PE)

```bash
git clone https://github.com/n40y/dissect
cd dissect
cargo build --release
```

## Utilisation

Lancer la commande depuis la racine du dépôt (le chemin des règles par défaut est relatif) :

```bash
cargo run --release -p dissect-cli -- chemin/vers/fichier.exe
```

| Option | Rôle | Valeur par défaut |
|---|---|---|
| `--regles` | Fichier de règles à appliquer | `rules/imports.toml` |
| `--sortie` | Rapport JSON à écrire | `rapport.json` |

Les sorties brutes des outils sont écrites dans `raw/` (`diec.json`, `capa.json`, `floss.json` et leurs journaux `.log`). Elles sont **écrasées** à chaque analyse.

## Le rapport

| Champ | Contenu |
|---|---|
| `binaire` | Empreinte, format, sections, imports |
| `elements` | **Tous les résultats utiles, au format commun** (voir ci-dessous) |
| `constats` | Règles déclenchées, avec niveau (`faible`, `moyen`, `eleve`), explication et preuves |
| `detections` | Résultats de Detect It Easy : compilateur, éditeur de liens, empaquetage |
| `capacites` | Résultats de capa |
| `chaines` | Nombre total, chaînes reconstruites, adresses possibles |
| `outils` | Outils lancés, version et succès |
| `angles_morts` | Ce que l'analyse n'a pas pu voir |

### Le format commun

Chaque entrée de `elements` indique ce qui est observé, ce qui le montre, qui l'a trouvé et ce que cela **ne prouve pas** :

```json
{
  "fait": "Règle de test",
  "preuves": ["CreateProcessW", "TerminateProcess"],
  "source": "règles sur les imports de dissect",
  "limite": "Un import présent ne prouve pas que la fonction est appelée.",
  "niveau": "faible",
  "explication": "Règle de test: doit s'afficher sur Notepad."
}
```

`niveau` vaut `null` lorsque la source ne juge pas de la gravité (Detect It Easy, capa, FLOSS). Pour FLOSS, seules les adresses possibles et les chaînes reconstruites sont reprises.

## Écrire une règle

```toml
[[combinaison]]
nom = "Injection de code"
apis = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
niveau = "eleve"
explication = "Réserve de la mémoire dans un autre programme, y écrit du code, puis le lance."
```

`rules/test.toml` contient une règle de test prévue pour Notepad :

```bash
cargo run --release -p dissect-cli -- C:\Windows\System32\notepad.exe --regles rules/test.toml
```

## Ce que je souhaite faire

### Des recoupements entre les sources

Le format commun est en place. L'étape suivante est de relier les résultats entre eux, par exemple :

| Élément | Exemple (inventé) |
|---|---|
| Fait | L'adresse `203.0.113.7` est présente dans le fichier |
| Preuve | Section `.rdata`, décalage `0x4A20` |
| Source | FLOSS, puis comparaison avec ThreatFox (liste du 24/12) |
| Limite | Aucun appel réseau relié à cette chaîne pour l'instant |

### La chaîne d'analyse visée

| Étape | Outil | Apport | État |
|---|---|---|---|
| 1. Identité | Code Rust de dissect | SHA-256, sections, entropie, imports | Fait |
| 2. Emballage | Detect It Easy (`diec -j`) | Compilateur, compression ou protection | Fait |
| 3. Comportements | capa (`capa -j`) | Capacités et emplacements | Fait |
| 4. Chaînes | FLOSS (`floss -j`) | Chaînes simples et cachées | Fait |
| 5. Signatures | YARA-X | Familles et motifs connus, selon mes règles | À faire |
| 6. Remontée des appels | Rizin, puis éventuellement `iced-x86` | Fonctions et références croisées | À faire |

### Indicateurs de compromission

Comparer les empreintes, URL et adresses trouvées avec [ThreatFox](https://threatfox.abuse.ch/api/), pour voir si un élément de la chaîne de création du programme a déjà été signalé ailleurs.

- L'API exige une clé `Auth-Key` gratuite ([auth.abuse.ch](https://auth.abuse.ch/)), à ne jamais versionner.
- Seuls les indicateurs seront envoyés, jamais le fichier analysé.
- L'absence de correspondance ne prouvera pas que le fichier est sain.

### Comprendre ce qui est normal

Lancer l'outil sur des programmes légitimes de Windows 11 (`notepad.exe`, `calc.exe`) pour établir une référence et ne pas prendre un comportement courant pour une menace.

## État d'avancement

**En place** : identité, règles sur les imports, intégration de Detect It Easy, capa et FLOSS, rapport JSON, format Fait / Preuve / Source / Limite, angles morts.

**Ébauches non compilées** : graphe de flot de contrôle (`cfg.rs`), représentation intermédiaire (`ir.rs`), détection de boucles XOR (`passes/xor_loop.rs`). Ces modules sont désactivés dans `lib.rs`.

**À faire** : ThreatFox, YARA-X, Rizin, recoupements entre les sources.

## Limites

- Un import présent ne prouve pas que la fonction est appelée : les constats sont marqués « déduit ».
- La correspondance des noms est exacte : une variante (`CreateRemoteThreadEx`, par exemple) n'est pas reconnue par une règle qui vise `CreateRemoteThread`.
- Des fonctions résolues à l'exécution (`GetProcAddress`) n'apparaissent pas dans les imports.
- Une chaîne qui ressemble à une adresse IP peut être un simple numéro de version.
- L'absence de constat ne signifie pas que le fichier est inoffensif.

## Précautions

- dissect n'exécute pas le fichier analysé, mais il le fait lire par des bibliothèques et des outils tiers. Analyser les échantillons suspects dans une machine virtuelle isolée.
- Ne jamais versionner d'échantillons : `testdata/` et les extensions courantes sont exclus par `.gitignore`.
- Outil destiné à un usage défensif, légal et autorisé.
