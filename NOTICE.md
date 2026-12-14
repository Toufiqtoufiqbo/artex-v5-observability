# NOTICE

This repository contains software derived from **ARTEX**.

## Origin

- **Original project:** ARTEX, created by [@Autumn-27](https://github.com/Autumn-27).
- **Original repository:** `https://github.com/Autumn-27/ARTEX` — no longer available at that URL as of 2026-12-14.
- **Community continuation:** [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), licensed AGPL-3.0.
- **This repository:** [Toufiqtoufiqbo/artex-v5-observability](https://github.com/Toufiqtoufiqbo/artex-v5-observability), maintained by [@Toufiqtoufiqbo](https://github.com/Toufiqtoufiqbo).

## License

This repository is distributed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [`LICENSE`](LICENSE) for the full text. All copyright notices, attribution notices and license terms from the original project remain in effect and must be preserved in redistributions.

## Independence

This repository is an **independent derivative** of the ARTEX codebase. It is **not** the upstream project, is **not** a GitHub fork of the community continuation, and is **not affiliated with, sponsored by, or endorsed by** the original author or the maintainers of `BaaRai/ARTEX`. The name "ARTEX" is used descriptively to identify the origin of the software.

## Modifications in this repository

Relative to the upstream codebase it was derived from, this repository adds or changes, among other things:

- execution observability: optional telemetry, a `diagnostics` CLI, and read-only HTTP diagnostics endpoints;
- intent and finding deduplication;
- benchmark suites with oracles, datasets, matchers, metrics and saved artifacts;
- validation and security hardening work documented under `docs/validation/` and `docs/security/`;
- a disposable-lab setup script and a quickstart guide with reproducible commands.

The authoritative description of these changes is the source code, the commit history and the reports in this repository.

## Reports and redaction

Documents under `reports/` and `docs/` were produced during the ARTEX v5 development phases (IX.1 – IX.2.4). For public release, local filesystem paths and user-home paths were replaced with placeholders as described in [`reports/README.md`](reports/README.md). Benchmark run IDs, fingerprints, ground-truth data and measurements were not altered. No credentials, connection strings, cookies or private evidence bodies are included.

## Security and legal use

ARTEX is offensive security tooling. Use it only against systems you own or have explicit written authorization to test. An empty scope is default-allow in the current code; always set an explicit scope. The software is provided **without warranty of any kind**, as stated in the AGPL-3.0.
