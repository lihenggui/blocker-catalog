# Contributing to Blocker catalog

You can contribute SDK rules and Android component descriptions manually or with any AI
coding agent (Claude Code, Codex, Antigravity, Cursor, Gemini CLI, etc.).

## Setup

- Python 3.11+
- For SDK AAR analysis (`scripts/contribute.py sdk`), a JDK with `javap` on `PATH`

```sh
git clone https://github.com/lihenggui/blocker-catalog.git
cd blocker-catalog
python3 -m pip install -r scripts/requirements.txt
```

For APK inspection, your agent can use whatever local reverse-engineering or inspection
tools you already have installed (`jadx`, `apktool`, `aapt2`, `dexdump`, `androguard`,
`adb`, etc.).

## Quick-start prompts for AI agents

### 1. Contribute an SDK (from Maven or a local AAR)

Open your agent in the `blocker-catalog` directory and ask:

> Read `AGENTS.md` and contribute SDK rules for `group:artifact:version` (or `group:artifact@version=/path/to/sdk.aar`). Verify the output with `scripts/contribute.py check` and prepare a PR summary.

### 2. Contribute app component descriptions (from a local APK)

Pull or export a local APK copy first, then open your agent in `blocker-catalog` and ask:

> Read `AGENTS.md` and analyze `/path/to/app.apk` using whatever local tools you prefer. Add verified component descriptions under `data/components/` for uncovered app components, list any untracked third-party SDK leads separately, and verify with `scripts/contribute.py check`.

## Scope and review guidelines

- **SDK scope vs. APK coverage**: New SDK entries should cover advertising, analytics/tracking
  (attribution, session replay, fingerprinting, audience profiling), push messaging, crash
  reporting, or geofencing/proximity (ordinary developer, UI, and networking libraries are
  out of scope). For local APK contributions, aim to cover **every uncovered declared
  component** in the app—not just ads or background services—so Blocker can explain what each
  component does.
- **SDK rules come from AARs, not obfuscated APKs**: App APKs are great for describing
  app-specific components and discovering missing SDKs, but SDK identity and initialization
  hook rules must be verified against the original SDK AAR.
- **Conservative blocking recommendations**: Default `recommendToBlock` to `false` unless
  bytecode clearly shows the component is non-essential (for example, ads or telemetry).
- **Focused PRs**: Keep each PR scoped to one SDK module or one app. For large apps with
  hundreds of uncovered components, splitting across multiple PRs by component type or
  feature module is welcome.
- **No binaries or decompiled code in Git**: Keep `.apk`, `.aar`, `.dex`, and decompiled
  files outside Git (or under `.local/`, which is gitignored).
- **No hardcoded credentials or app IDs**: Do not include literal API keys, tokens, or
  third-party app IDs (such as WeChat `wx...` or QQ `tencent...` schemes) in component or
  SDK descriptions. Skip ephemeral single-letter-package obfuscated classes (such as
  `o.abc`) that change on every app build.

## Verification checks

Before opening a pull request, run:

```sh
python3 scripts/contribute.py check
```

Pull requests also run automated CI checks:

- Schema, determinism, secret scanning (`gitleaks`), and contribution policy checks
  (`.github/workflows/validate.yml`).
- Independent bytecode verification against allowlisted public Maven repositories for
  changed SDK releases (`.github/workflows/verify-sdk.yml`). Artifacts not hosted on Maven
  Central, Google Maven, or an allowlisted vendor Maven repository, or updates touching
  more than 25 historical releases, fail automated verification and require manual
  maintainer review.
