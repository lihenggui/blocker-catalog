# Blocker catalog

The rule and component database behind [Blocker](https://github.com/lihenggui/blocker).
It helps Blocker identify advertising, analytics, push, crash, and location SDKs
inside installed Android apps, explain what individual components do, and
control SDK initialization.

## For Blocker users

You do not need to download anything from this repository by hand. Blocker
fetches updates automatically from
[GitHub Releases](https://github.com/lihenggui/blocker-catalog/releases/latest)
and the [GitLab mirror](https://gitlab.com/mercuryli/blocker-catalog/-/releases).

If an app uses an SDK that Blocker does not recognize yet, or a component
description is missing or wrong, you can
[report an SDK lead](https://github.com/lihenggui/blocker-catalog/issues/new?template=sdk-lead.yml) or contribute the
rule yourself.

## Contribute with an AI agent

You can use any local AI coding agent (Claude Code, Codex, Antigravity, Cursor,
Gemini CLI, etc.) to inspect an SDK or a local APK and open a verified pull
request.

### 1. Clone and install dependencies

Requires Python 3.11+. Analyzing SDK AARs also requires a JDK with `javap` on
`PATH`. For APKs, your agent can use whatever local tools you already have
(`jadx`, `apktool`, `aapt2`, `dexdump`, `androguard`, `adb`, etc.).

```sh
git clone https://github.com/lihenggui/blocker-catalog.git
cd blocker-catalog
python3 -m pip install -r scripts/requirements.txt
```

### 2. Ask your agent to analyze an SDK or local APK

**Add or update an SDK** (from Maven or a local `.aar` file):

> Read `AGENTS.md` and contribute SDK rules for `group:artifact:version` (or `group:artifact@version=/path/to/sdk.aar`). Verify the result with `scripts/contribute.py check` and prepare a PR summary.

**Add component descriptions from a local APK**:

> Read `AGENTS.md` and analyze `/path/to/app.apk` using whatever local tools you prefer. Add verified component descriptions under `data/components/` for uncovered components, list any untracked third-party SDK leads separately, and verify with `scripts/contribute.py check`.

### 3. Verify and open a pull request

```sh
python3 scripts/contribute.py check
```

Keep these guidelines in mind:

- **No binaries in Git**: Never commit `.apk`, `.aar`, `.dex`, or decompiled files.
- **No secrets or literal app IDs**: Never paste API keys, tokens, or app IDs (such as WeChat `wx...` IDs) into descriptions; CI runs `gitleaks` on every PR.
- **Real AAR evidence for SDKs**: New SDKs should cover advertising, analytics/tracking,
  push messaging, crash reporting, or geofencing/proximity, and must be verified
  against the original AAR rather than an obfuscated app APK.
- **Full component coverage for APKs**: When analyzing a local APK, aim to describe every
  uncovered declared component (activities, activity-aliases, services, receivers, and
  providers) using bytecode, manifest, and resource evidence so Blocker can explain what
  each component does.
- **Conservative blocking defaults**: Leave `recommendToBlock: false` unless
  bytecode clearly shows disabling the component helps the user (fewer ads,
  trackers, or background wake-ups) without breaking core app features.

Pull requests touching `data/sdks/` or `evidence/sdks/` are automatically
re-verified in CI against Maven Central, Google Maven, and allowlisted vendor
Maven repositories.

See [CONTRIBUTING.md](CONTRIBUTING.md) for more examples and
[AGENTS.md](AGENTS.md) for the exact agent instructions.

## Edit rules by hand

- **Component descriptions**: Add or edit
  `data/components/<package/path>/<ClassName>.yaml` with `recommendToBlock` and
  `i18n.en.description` (Chinese translations and `disableEffect` are optional).
- **SDK rules**: Use `scripts/contribute.py sdk prepare` and `sdk apply` so
  declarations, components, initialization hooks, and capability paths stay
  pinned to real AAR bytecode.
- **Curated general rules (`data/rules/`)**: Frozen compatibility and fallback
  layer for legacy clients and SDKs without verified AAR coverage yet. Add new
  SDK detection under `data/sdks/` rather than creating new general rules; see
  [docs/maintenance.md](docs/maintenance.md) for maintenance guidelines.

Run `python3 scripts/contribute.py check` before opening a pull request.

## Repository overview

| Path | What lives here |
| --- | --- |
| `data/sdks/` | AAR-verified SDK detection rules, initialization hooks, and SDK components |
| `evidence/sdks/` | Pinned AAR digests and bytecode evidence for `data/sdks/` |
| `data/components/` | Per-class Android component descriptions and blocking recommendations |
| `data/rules/` | Frozen compatibility and fallback general rules, brand links, and icons (`data/icons/`) |
| `scripts/contribute.py` | Contributor CLI for SDK jobs and pre-PR validation |
| `.agents/skills/` | Step-by-step workflows used by AI coding agents |

## Further reading

- [CONTRIBUTING.md](CONTRIBUTING.md): contributor guide, scope, and prompt templates
- [AGENTS.md](AGENTS.md): detailed workflows and constraints for AI coding agents
- [docs/maintenance.md](docs/maintenance.md): full repository layout, tests, offline builds, curated rules, icons, release publishing, Exodus sync, and crawler operations
- [schema/v2.md](schema/v2.md): published v2 catalog format (`v2-catalog.json`)
- [scripts/crawl/sdk-analysis.md](scripts/crawl/sdk-analysis.md): SDK declaration and capability evidence specification
- [legacy/README.md](legacy/README.md): frozen snapshot for older Blocker versions
