# Blocker catalog

Source catalog of Android SDK rules, component descriptions, and curated general
rules for [Blocker](https://github.com/lihenggui/blocker).

Reviewed source files and bytecode evidence live on `main`. Builds write
generated artifacts under `out/` (gitignored), and the publish workflow uploads
the v2 catalog (`v2-catalog.json`, `v2-rules.json.gz`, `v2-sdks.json.gz`,
`v2-components.jsonl.gz`, and `v2-icons.zip`) to
[GitHub Releases](https://github.com/lihenggui/blocker-catalog/releases/latest/download/v2-catalog.json)
and
[GitLab Releases](https://gitlab.com/mercuryli/blocker-catalog/-/releases/permalink/latest/downloads/v2-catalog.json).
Older clients continue to read `blocker-general-rules`.

## Contributing

You can add SDK rules or Android component descriptions by hand or with any AI
coding agent (Claude Code, Codex, Antigravity, Cursor, Gemini CLI, etc.).

- **AI-assisted contributions**: Read [CONTRIBUTING.md](CONTRIBUTING.md) for
  quick-start prompts and [AGENTS.md](AGENTS.md) for the full SDK (AAR) and
  local APK workflows.
- **SDK rules (`data/sdks/`)**: Must be verified against the original SDK AAR
  using `scripts/contribute.py sdk prepare` and `scripts/contribute.py sdk apply`.
  New SDKs should belong to advertising, analytics/tracking, push messaging,
  crash reporting, or geofencing/proximity.
- **Component descriptions (`data/components/`)**: Use one YAML file per fully
  qualified class name (for example,
  `data/components/com/google/android/gms/ads/AdActivity.yaml`), with
  `recommendToBlock` and `i18n.en.description`.
- **Blocking recommendations**: Set `recommendToBlock: true` only when disabling
  the component clearly benefits the user (less tracking, ads, background
  wake-ups, or battery drain) and keeps the app's main features working. Default
  to `false` whenever evidence is incomplete or core functionality could break.

## Repository layout

| Path | Contents |
| --- | --- |
| `data/sdks/<id>.yaml` | AAR-verified SDK detection rules, initialization hooks, and SDK-owned components |
| `evidence/sdks/<id>.json` | Pinned AAR digests, declarations, and capability bytecode evidence |
| `data/components/<class path>.yaml` | Global component descriptions and blocking recommendations |
| `data/rules/<slug>.yaml` | Curated general rules, brand links, and legacy search keywords |
| `data/icons/` | Rule icons (normalized SVG or 256 px PNG) |
| `config/` | Brand metadata (`brands.yaml`), icon attribution (`icons.yaml`), crawler seeds, and functional prefixes |
| `upstream/exodus/` | Exodus tracker snapshot, reviewed exclusions, and link candidates |
| `evidence/` | Package-prefix attribution (`prefixes.json`) and coverage reports (`reports/`) |
| `scripts/contribute.py` | Contributor CLI for SDK analysis jobs and pre-PR checks |
| `scripts/rules/` | Catalog build, schema validation, PR policy checks, public Maven AAR verification, and Exodus sync |
| `scripts/crawl/` | Resumable Maven crawler, AAR analyzer, and tests |
| `scripts/icons/` | SVG normalization and safety checks |
| `scripts/publish/` | GitHub/GitLab release publisher and tests |
| `legacy/` | Frozen English and Chinese component snapshot for older Blocker versions |
| `.agents/skills/` | Reusable Markdown workflows for SDK and local APK contributions |
| `.github/workflows/` | Validation, public AAR verification, publishing, weekly crawler, and weekly Exodus sync |

## Local setup and validation

Requires Python 3.11+ (CI uses Python 3.12). Running SDK AAR analysis or crawler
tests also requires `javac` and `javap` on `PATH`.

```sh
python3 -m pip install -r scripts/requirements.txt

# Run PR contribution checks and byte-identical v2 build verification
python3 scripts/contribute.py check

# Run the full test suites
python3 -m unittest discover -s scripts/rules -p 'test_*.py'
python3 -m unittest discover -s scripts/crawl -p 'test_*.py'
python3 -m unittest discover -s scripts/publish -p 'test_*.py'

# Build catalog outputs into out/
python3 scripts/rules/build.py
python3 scripts/rules/build.py --check
```

`scripts/contribute.py check` runs both `scripts/rules/check_contribution.py`
and `scripts/rules/validate.py --check`. Pull requests touching `data/sdks/` or
`evidence/sdks/` also run independent bytecode verification against Maven
Central and Google Maven in CI (`.github/workflows/verify-sdk.yml`).

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md): setup, contributor scope, and AI agent quick-start prompts
- [AGENTS.md](AGENTS.md): step-by-step workflows and rules for AI coding agents
- [docs/maintenance.md](docs/maintenance.md): curated general rules, icon standards, component guidelines, publishing, Exodus sync, and crawler operations
- [schema/v2.md](schema/v2.md): published v2 catalog schema
- [scripts/crawl/sdk-analysis.md](scripts/crawl/sdk-analysis.md): SDK declaration, initialization, and capability evidence format
- [legacy/README.md](legacy/README.md): frozen legacy component snapshot details
