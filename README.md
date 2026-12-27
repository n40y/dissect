**English** | [Français](README.fr.md)

# dissect

![Rust](https://img.shields.io/badge/Rust-2021-orange?style=for-the-badge&logo=rust&logoColor=white)

**Built on:** [capa](https://github.com/mandiant/capa) · [FLOSS](https://github.com/mandiant/flare-floss) · [Detect It Easy](https://github.com/horsicq/Detect-It-Easy)

A **static** analyzer for executables, written in Rust, for defensive security.

The goal: understand in depth, and automatically, what a program does **without ever running it**, and state clearly what is proven, what is inferred and what remains unknown.

> Work in progress. See [Project status](#project-status) for what works today and what is planned.
>
> Command-line messages, option names, rules and report fields are currently in French.

## How it works today

```
file ──> 1. Identity (Rust) ──> 2. Import rules ──> 3. Detect It Easy ──> 4. capa ──> 5. FLOSS ──> rapport.json
```

1. **Identity**: SHA-256, format, architecture, entry point, sections with their entropy, imports. Files larger than 256 MiB are rejected.
2. **Rules**: imports are matched against function combinations written in TOML. A combination only triggers if **all** of its functions are imported.
3. **Detect It Easy**: identifies the compiler, the linker and any packer or protector. Detected packing is reported in the blind spots.
4. **capa**: lists the program's capabilities (what it can do) and where they are.
5. **FLOSS**: extracts strings, including those built or decoded by the program. dissect highlights reconstructed strings and possible URLs or IPv4 addresses.

Detect It Easy, capa and FLOSS each have a 300 s time limit. If one of them fails or is missing, the analysis continues and the failure is recorded in the report's **blind spots**.

## Installation

Requirements:

- [Rust and Cargo](https://rustup.rs/)
- [Detect It Easy](https://github.com/horsicq/DIE-engine), available in your `PATH` as `diec` (on Kali: `sudo apt install detect-it-easy`)
- [capa](https://github.com/mandiant/capa), available in your `PATH` as `capa`
- [FLOSS](https://github.com/mandiant/flare-floss), available in your `PATH` as `floss` (Windows PE files)

```bash
git clone https://github.com/n40y/dissect
cd dissect
cargo build --release
```

## Usage

Run the command from the repository root (the default rules path is relative):

```bash
cargo run --release -p dissect-cli -- path/to/file.exe
```

| Option | Purpose | Default |
|---|---|---|
| `--regles` | Rules file to apply | `rules/imports.toml` |
| `--sortie` | JSON report to write | `rapport.json` |

Raw tool outputs are written to `raw/` (`diec.json`, `capa.json`, `floss.json` and their `.log` files). They are **overwritten** on each run.

## The report

| Field | Content |
|---|---|
| `binaire` | Hash, format, sections, imports |
| `elements` | **All useful results, in a common format** (see below) |
| `constats` | Findings: triggered rules, with level (`faible` = low, `moyen` = medium, `eleve` = high), explanation and evidence |
| `detections` | Detect It Easy results: compiler, linker, packing |
| `capacites` | capa results |
| `chaines` | Total string count, reconstructed strings, possible addresses |
| `outils` | Tools run, version and success |
| `angles_morts` | Blind spots: what the analysis could not see |

### The common format

Each entry in `elements` states what was observed, what shows it, which tool found it and what it does **not** prove:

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

The keys are `fait` (fact), `preuves` (evidence), `source`, `limite` (limit), `niveau` (level) and `explication` (explanation). `niveau` is `null` when the source does not rate severity (Detect It Easy, capa, FLOSS). From FLOSS, only possible addresses and reconstructed strings are included.

## Writing a rule

```toml
[[combinaison]]
nom = "Code injection"
apis = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
niveau = "eleve"
explication = "Allocates memory in another program, writes code into it, then runs it."
```

`rules/test.toml` contains a test rule meant for Notepad:

```bash
cargo run --release -p dissect-cli -- C:\Windows\System32\notepad.exe --regles rules/test.toml
```

## Goals

### Cross-checking between sources

The common format is in place. The next step is to link results together, for example:

| Item | Example (made up) |
|---|---|
| Fact | The address `203.0.113.7` is present in the file |
| Evidence | Section `.rdata`, offset `0x4A20` |
| Source | FLOSS, then comparison with ThreatFox (list dated December 24) |
| Limit | No network call linked to this string so far |

### Target analysis pipeline

| Step | Tool | Contribution | Status |
|---|---|---|---|
| 1. Identity | dissect's Rust code | SHA-256, sections, entropy, imports | Done |
| 2. Packing | Detect It Easy (`diec -j`) | Compiler, compression or protection | Done |
| 3. Behaviors | capa (`capa -j`) | Capabilities and locations | Done |
| 4. Strings | FLOSS (`floss -j`) | Plain and hidden strings | Done |
| 5. Signatures | YARA-X | Known families and patterns, using my rules | To do |
| 6. Call tracing | Rizin, then possibly `iced-x86` | Functions and cross-references | To do |

### Indicators of compromise

Compare hashes, URLs and addresses with [ThreatFox](https://threatfox.abuse.ch/api/), to see whether any part of the program's creation chain has already been reported elsewhere.

- The API requires a free `Auth-Key` ([auth.abuse.ch](https://auth.abuse.ch/)), which must never be committed.
- Only indicators will be sent, never the analyzed file.
- No match will not prove that a file is safe.

### Knowing what is normal

Run the tool on legitimate Windows 11 programs (`notepad.exe`, `calc.exe`) to build a baseline and avoid mistaking common behavior for a threat.

## Project status

**Working**: identity, import rules, Detect It Easy, capa and FLOSS integration, JSON report, Fact / Evidence / Source / Limit format, blind spots.

**Drafts, not compiled**: control flow graph (`cfg.rs`), intermediate representation (`ir.rs`), XOR loop detection (`passes/xor_loop.rs`). These modules are disabled in `lib.rs`.

**To do**: ThreatFox, YARA-X, Rizin, cross-checking between sources.

## Limitations

- An imported function is not necessarily called: findings are marked `déduit` (inferred).
- Name matching is exact: a variant (such as `CreateRemoteThreadEx`) is not matched by a rule targeting `CreateRemoteThread`.
- Functions resolved at runtime (`GetProcAddress`) do not appear in the imports.
- A string that looks like an IP address may just be a version number.
- No findings does not mean the file is harmless.

## Safety

- dissect does not run the analyzed file, but third-party libraries and tools parse it. Analyze suspicious samples in an isolated virtual machine.
- Never commit samples: `testdata/` and common extensions are excluded by `.gitignore`.
- Intended for defensive, legal and authorized use.
