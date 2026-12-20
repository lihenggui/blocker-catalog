# Catalog maintenance reference

Operational reference for editing curated general rules, icons, and component
metadata, and for running tests, offline builds, releases, Exodus sync, and the
Maven crawler.

## Full repository layout

| Path | Contents |
| --- | --- |
| `data/sdks/<id>.yaml` | AAR-verified SDK detection rules, initialization hooks, and SDK-owned components |
| `evidence/sdks/<id>.json` | Pinned AAR digests, declarations, and capability bytecode evidence |
| `data/components/<class path>.yaml` | Global component descriptions and blocking recommendations |
| `data/rules/<slug>.yaml` | Curated general rules, brand links, and legacy search keywords |
| `data/icons/` | Rule icons (normalized SVG or 256 px PNG) |
| `config/` | Brand metadata (`brands.yaml`), icon attribution (`icons.yaml`), approved sibling namespace roots (`sdk-namespaces.yaml`), archived out-of-scope SDK index (`sdk-archive.json`), crawler seeds, SDK overrides, and functional prefixes |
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
| `out/` | Gitignored build outputs (`out/legacy/`, `out/v2/`, `out/release/`) |

## Running tests and offline builds

Requires Python 3.11+ (CI uses Python 3.12). Crawler and SDK AAR tests also
require `javac` and `javap` on `PATH`.

```sh
python3 -m pip install -r scripts/requirements.txt
python3 -m unittest discover -s scripts/rules -p 'test_*.py'
python3 -m unittest discover -s scripts/crawl -p 'test_*.py'
python3 -m unittest discover -s scripts/publish -p 'test_*.py'
python3 scripts/rules/build.py
python3 scripts/rules/build.py --check
python3 scripts/rules/validate.py --check
```

## Curated general rules (`data/rules/`)

`data/rules/` is the frozen compatibility and fallback layer for legacy clients
and SDKs without verified AAR coverage yet. Preserve existing rule IDs,
localized metadata, icons, and keywords. Add new SDK detection under
`data/sdks/` rather than creating new general rules; maintainers may link
verified SDKs to existing general rules through `v2RuleId`.

Store one YAML file per rule under `data/rules/`. Each file defines a unique
positive integer `id`, a `keywords` list (which may be empty), and an `i18n.en`
mapping. An optional `upstream.exodus` field links the rule to the separate
Exodus tracker ID namespace.

### ID allocation and reserved IDs

Assigned app IDs are permanent. Allocate new IDs above the current maximum
source ID and never reuse retired IDs.

Historical collision mappings are recorded in
`scripts/rules/migration_manifest.json`:

- Teemo moved from `35` to `468`, FidZup from `36` to `469`, and Audience Studio
  (Krux) from `37` to `470`.
- Sohu keeps `465` and Honor keeps `466`.
- Two stray records using `467` were removed after merging their network and
  website data into Gigya (`168`) and AppLovin (`101`). Keep `467` reserved.

### Localization and brand metadata

Store `name`, `description`, `sideEffect`, and `company` under `i18n.<lang>`.

- `i18n.en.name` must be non-empty after rendering. Local English text overrides
  text from a linked Exodus tracker.
- The v2 client falls back to English per missing Chinese field.
- `safeToBlock` and `sideEffect` are always local editorial decisions.
- Language-neutral fields share the same values across languages. When merging
  contributor lists, keep the English order and append Chinese-only names.
- Use the SDK owner's short brand name in `i18n.en.company` and its established
  Chinese name in `i18n.zh-CN.company` (or repeat the English name if no
  established Chinese name exists). Add the rule ID to the matching entry in
  `config/brands.yaml` and keep brand and rule IDs sorted and unique. Omit both
  fields if public sources do not establish ownership.

### Keyword and signature merging

The build merges upstream Exodus signatures before local signatures.

- Code keywords are compared after stripping trailing dots, with local spelling
  taking precedence (for example, local `com.facebook.ads.` replaces upstream
  `com.facebook.ads`).
- Because the app performs case-insensitive literal substring matching, a local
  prefix such as `com.google.android.gms.ads.` suppresses a more specific
  upstream keyword like `com.google.android.gms.ads.AdView`. Local keywords are
  kept intact; `excludeKeywords` uses the same normalization.
- Network signatures use exact deduplication and exact
  `excludeNetworkSignatures` matching (including trailing dots).
- Empty rendered search signatures produce a validation warning. Legacy rules
  with `useRegexSearch: true` require every rendered signature to compile.

## Icons (`data/icons/`)

Reference an icon from a legacy rule with `iconUrl: icon/<file>`, or from an SDK
module in `data/sdks/` with `icon: icon/<file>`. Prefer the product's own mark
when users recognize the SDK by product name.

- **Brand icons**: Add `icon` (filename), `iconSource`, and `iconLicense`
  together on the matching entry in `config/brands.yaml`.
- **Product and other non-brand icons**: List each icon once in
  `config/icons.yaml` with `file`, `source`, and `license`. For retained legacy
  icons with unverified provenance, set `source` and `license` to `unknown`.

### Sourcing and contrast rules

Prefer [Simple Icons](https://github.com/simple-icons/simple-icons), then an
official SVG from the vendor's website, press kit, or repository, keeping the
original paths intact. Avoid logo aggregators, wallpaper sites, icon packs, and
redrawn, traced, or AI-generated marks.

Check legibility at 48 px against both `#FFFBFE` (light) and `#1C1B1F` (dark):

- If a monochrome mark drops below 3:1 contrast on either surface, use the
  official app icon or place the white symbol at roughly 70% width on a
  brand-color square with a 20% corner radius.
- For wordmark-only brands, prefer the official vector app icon. Otherwise place
  white official wordmark paths on the same tile if the text is five characters
  or fewer and remains legible at 48 px.

Normalize and check SVGs with:

```sh
python3 scripts/icons/normalize.py SOURCE OUTPUT
```

For a single-path mark, pass `--brand-color '#RRGGBB'` to apply the brand hex
and add a contrast tile when needed. Pass `--contrast-tile` when a wordmark
needs the tile regardless of contrast ratio. SVGs must use a square `viewBox`,
stay under 32 KiB, and contain no scripts, event handlers, external references,
raster images, stylesheets, or editor metadata.

If no eligible vector is available from permitted sources, use an official PNG
from the brand's site, press kit, SDK repository, or app store listing. Start
from at least 256 x 256 px (square or padded to square, transparent or official
app-icon background) and save a lossless 256 x 256 PNG under 64 KiB with
metadata stripped. Omit the icon if no verified mark is available.

## Component descriptions (`data/components/`)

Store one YAML file per fully qualified class name. Example for
`data/components/com/google/android/gms/ads/AdActivity.yaml`:

```yaml
recommendToBlock: false
i18n:
  en:
    description: English component description
    disableEffect: Optional English effect
  zh-CN:
    description: 中文组件说明
```

- `recommendToBlock` and `i18n.en.description` are required; `disableEffect`,
  `i18n.zh-CN`, and `lastUpdateTime` are optional. Omit `contributor` on new
  records. Never include literal credentials, tokens, or third-party app IDs in
  text fields.
- Quote `lastUpdateTime` so YAML preserves the ISO instant and fractional
  digits. Use Java identifiers for path segments, including `$` for nested
  classes. The build derives `name` from the file path.
- Cross-product shared SDK components omit `sdkRuleId`. Otherwise, the build
  uses the owning SDK's `v2RuleId` if present, or falls back to the longest
  case-insensitive literal keyword match (lowest rule ID breaks ties).
- The v2 client falls back to English per missing translation; explicit empty
  strings stay empty. Leave `legacy/` untouched (it serves older clients and is
  protected by checksum verification).

### Blocking recommendation criteria

Recommend blocking (`recommendToBlock: true`) only when both conditions hold:

1. Disabling the component benefits the user (fewer ads, trackers, analytics,
   background wake-ups, or lower battery usage).
2. The app's core features keep working.

Default to `false` for metadata holders, startup providers, `FileProvider`
subclasses, generic base classes, and shared schedulers (such as WorkManager's
system services and reschedule receivers). Check carefully for impact on push
notifications, messaging, sign-in/OAuth, billing, camera, locale support,
user-facing location and media, user-initiated downloads, accessibility,
home-screen widgets, app startup, and library initialization.

Good candidates for `true` include ad-only activities and ad download services,
analytics and install attribution, SDK-only wake-ups and telemetry uploaders,
optional in-app marketing, and debug/preview/test components. For crash
reporting, check whether disabling it also breaks user-submitted reports or
recovery flows.

## Offline builds and release publishing

`build.py` accepts `--sequence` (non-negative integer, default `0`),
`--source-commit` (default empty), and `--published-at` (UTC ISO instant ending
in `Z`, default `1970-01-01T00:00:00Z`). Pass the same flags to
`build.py --check` to verify existing outputs without rewriting them.

`validate.py` checks source files and frozen checksums; `validate.py --check`
compares two clean builds byte for byte and validates the v2 catalog. CI
(`.github/workflows/validate.yml`) also runs `gitleaks` against `.gitleaks.toml`
to block accidental commits of credentials or hardcoded app IDs.

The **Publish catalog** workflow (`.github/workflows/publish.yml`) verifies the
build, publishes changed catalog assets (`v<format>-*`) to GitHub and GitLab as
`catalog-<sequence>` (title `Catalog <sequence>`), mirrors `main` to GitLab, and
updates the legacy `blocker-general-rules` endpoint. If catalog files have not
changed, it checks the existing release and finishes any pending mirror or
legacy updates. Releases are immutable; fixes ship as a new release with the
next sequence number (starting above `CATALOG_SEQUENCE_FLOOR` when no published
releases exist yet).

- Publishing runs automatically on pushes to `main` (set the repository
  variable `PUBLISH_ENABLED` to `false` to pause automatic publishing). Legacy
  `blocker-general-rules` sync runs only when `LEGACY_DEPLOY_KEY` is configured.
- Preview the next release without modifying remote providers:
  ```sh
  python3 scripts/publish/publish.py --dry-run
  ```

## Exodus snapshot updates

Because `data/rules/` is frozen as a compatibility fallback layer, the weekly
and manually dispatched `.github/workflows/sync-exodus.yml` workflow refreshes
only `upstream/exodus/trackers.json` (`--snapshot-only`) and opens a pull
request from `automation/sync-exodus` for manual review without creating or
auto-merging general rules. The Exodus tracker API is public; `EXODUS_API_TOKEN`
is sent only when configured.

Local workflow (snapshot refresh only; do not run `link_exodus.py` or
`sync_exodus.py --from-snapshot` unless intentionally modifying frozen fallback
rules):

```sh
python3 scripts/rules/sync_exodus.py --snapshot-only --summary-file .local/exodus-fetch.md
python3 scripts/rules/validate.py --check
```

- Snapshots store tracker IDs, names, code/network signatures, websites,
  descriptions, and categories sorted by tracker ID. Failed fetches leave the
  previous snapshot intact. `--from-snapshot` runs offline, and `--input FILE`
  reads a saved API response for local testing.
- Auto-linking requires a unique, reciprocal keyword match after stripping
  trailing dots. Prefix-only, substring-overlap, and conflicting candidates are
  written to `upstream/exodus/link_candidates.md` for manual review. New app IDs
  are allocated only to eligible trackers with non-empty code signatures.
- Record reviewed exclusions in `upstream/exodus/ignore.yaml` as `{id, reason}`.
  For example, Exodus tracker `363` (Pangle) is excluded because its signature
  is too broad for the ByteDance namespace; keep the narrower local Pangle
  keywords instead.
- Linking keeps existing app IDs, local copy, and safety choices. If an upstream
  tracker disappears, local rule data is preserved and validation warns.

## Maven crawler

The weekly and manually dispatched `.github/workflows/crawl.yml` workflow runs
five stages:

1. `discover`: collects Google Maven, Maven Central, configured seeds,
   repository URLs found in Android Gradle builds on GitHub, and repositories
   declared in fetched POMs.
2. `probe`: checks listing support (Google/Central indexes, Nexus, Artifactory,
   directory listings, or metadata-only) and skips Maven Central proxy mirrors.
3. `enumerate`: lists artifacts or queries known coordinates when listings are
   unavailable.
4. `fetch` and `extract`: reads AAR manifests (using HTTP range requests when
   supported) and records component declarations per artifact.
5. `group`, `prefixes`, and `report`: builds SDK coverage, attributes package
   prefixes to rules, and reports uncovered or co-occurring prefixes. Add
   reviewed non-tracker prefixes to `config/functional.yaml` and reviewed
   tracker keywords to `data/rules/`.

The crawler stores manifest extracts in `artifacts/`, discovered repositories in
`repositories.json`, and progress in `state/progress.json` under `--state-dir`,
stopping cleanly at `--max-minutes`. CI keeps the latest checkpoint as a single
commit on `crawl-state`, caches manifests in `.cache/manifests/`, and opens or
updates a PR from `automation/crawl` (staying open after failed crawls until a
clean run succeeds).

Run locally (check out `crawl-state` into `.crawl-state/` first if resuming the
published checkpoint):

```sh
python3 scripts/crawl/crawl.py all --max-minutes 60
```

GitHub code search uses `CODE_SEARCH_TOKEN` if set and falls back to
`GITHUB_TOKEN`. Both automation workflows require the repository setting that
allows GitHub Actions to open pull requests and merge via
`.github/actions/merge-update`, which also dispatches `publish.yml` when
`PUBLISH_ENABLED` is `true` (since merges made with the workflow token do not
trigger downstream push workflows).
