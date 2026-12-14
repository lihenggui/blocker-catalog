# Blocker catalog

This repository is the canonical catalog of Android SDK rules and component
descriptions used by Blocker. Manual edits, Exodus sync updates, crawler
evidence, and generated descriptions arrive through pull requests. The
`main` branch holds reviewed sources and evidence. Builds generate app data
under the gitignored `out/` directory.

Published app data comes from this repository's releases, and
`blocker-general-rules` remains the endpoint for older app versions.

## Repository layout

| Path | Contents |
| --- | --- |
| `data/rules/<slug>.yaml` | One SDK rule per file |
| `data/components/<class path>.yaml` | One component description and its metadata per file |
| `data/icons/` | App rule icons |
| `upstream/exodus/` | Trimmed tracker snapshot, reviewed exclusions, and link candidates |
| `evidence/prefixes.json` | Package-prefix attribution |
| `evidence/reports/` | Component coverage reports |
| `config/brands.yaml` | Reviewed company names, SDK rule IDs, and brand icon sources |
| `config/icons.yaml` | Sources and licenses for product and other non-brand icons |
| `config/` | Repository seeds, SDK group overrides, and reviewed functional prefixes |
| `scripts/rules/` | Build, validation, Exodus sync and linking, and tests |
| `scripts/icons/` | SVG icon normalization and safety checks |
| `scripts/crawl/` | Resumable crawler, fixtures, and tests |
| `scripts/publish/` | Release publisher and tests |
| `.github/workflows/` | Validation, publishing, weekly crawler, and weekly Exodus sync |
| `legacy/` | Frozen English and Chinese components and their SHA-256 checksums |
| `out/legacy/` | Current `rules/<lang>/general.json`, frozen `components/<lang>/**/*.json`, and `icon/` |
| `out/v2/` | Uncompressed catalog, rules, components, and icons |
| `out/release/` | `v2-catalog.json`, `v2-rules.json.gz`, `v2-components.jsonl.gz`, and `v2-icons.zip` |

See [the v2 format](schema/v2.md) and [the frozen snapshot](legacy/README.md).

## Analyze an SDK and its components together

Run one analysis per SDK module. The same answer supplies recognizable declarations, startup information, component ownership, localized descriptions and disable effects. See the [analyst contract](scripts/crawl/sdk-analysis.md) for the exact YAML format.

```sh
python3 scripts/crawl/sdk_analysis.py prepare 'dev.example:metrics@1.0=metrics.aar'
python3 scripts/crawl/sdk_analysis.py analyze 'dev.example:metrics@1.0=metrics.aar' \
  --context reviewed-source.txt --agent my-local-analyzer
python3 scripts/crawl/sdk_analysis.py analyze 'dev.example:metrics@1.0=metrics.aar' --response answer.yaml
python3 scripts/rules/validate.py --check
```

Choose either the agent or replay command. Replace `my-local-analyzer` with a trusted, read-only command that accepts the brief on stdin and emits only the YAML document on stdout. The tool never executes commands from model output. Run the command in an isolated working copy. Only supply excerpts that may be sent to your selected model. JDK tools must be on PATH. The optional `--state-dir` reads crawler context. A range download may have hashed only the manifest. Verification always reads the complete local AAR.

Review the module under `data/sdks/` together with its generated evidence under `evidence/sdks/`. Reanalysis preserves older version records. Use a new variant key when identification or initialization changes, even if two versions share the same core classes. Only code declarations in `allOf` determine SDK presence. Each optional `initialization` item binds a route to one entry point. Its declarations are verified against every listed AAR independently of whether a host keeps that path. The client checks installed providers, startup metadata and static calls separately. The importer checks the AAR namespace, exact class and method declarations and manifest entries. AARs without a usable manifest namespace, shared infrastructure and conflicting owners must be resolved before import. Reviewers still need to verify the proposed purpose, ownership, startup routes and side effects. CI checks the structural records offline. It does not reanalyze private artifacts.

The compiler projects the module into two outputs.

- The v2 component catalog uses the existing schema. Hand-authored component records retain their metadata. Records attributed to `blocker-component-index` may be superseded by the reviewed SDK unit in the generated output. Explicit links to existing general rules take precedence over the previous keyword fallback. The importer leaves existing component YAML untouched.
- `out/sdk/rules.json` contains stable IDs, declared facts, known routes, entry points and typed component names. It carries no executable instructions or enable decisions. The serialized publish job places the manifest and immutable `rules/<sha256>.json` together on the `sdk-v1` branch, then mirrors that commit to GitLab. Unchanged bytes retain the sequence. Revert the source and evidence together on main to restore earlier rules under a higher sequence. Never rewind the distribution branch. A rerun repairs an interrupted mirror.

## Edit SDK rules

Use one YAML file per rule in `data/rules/`. Set a positive, unique app
`id`, local `keywords` (which may be empty), and an `i18n.en` mapping.
An optional `upstream.exodus` value links to the separate namespace of
Exodus tracker IDs. Keep assigned app IDs permanent. Allocate new IDs
above the maximum source ID and reserve retired IDs.

The legacy collision mappings are recorded in
`scripts/rules/migration_manifest.json`. Teemo moved from 35 to 468,
FidZup from 36 to 469, and Audience Studio (Krux) from 37 to 470.
Sohu keeps 465, and Honor keeps its published ID of 466. The two stray
records with ID 467 were removed after their network and website data
was retained under Gigya (168) and AppLovin (101). Keep 467 reserved.

Store `name`, `description`, `sideEffect`, and `company` under
`i18n.<lang>`. Use a nonempty rendered English name. Local English text
takes precedence over text from the linked tracker. The v2 client falls back
to English for each missing Chinese field. `safeToBlock` and `sideEffect` are
local decisions. Language-neutral fields use the same values for both
languages. Where contributor names are combined, retain the English order
and append Chinese-only contributors.

Use the SDK owner's short brand name in `i18n.en.company` and its established
Chinese name in `i18n.zh-CN.company`. Use the English name in both fields when
the brand has no established Chinese name. Add the rule ID to the matching
entry in `config/brands.yaml` and keep brand IDs and rule IDs sorted and unique.
Omit both fields when public sources do not establish the owner. Exodus supplies
no company field.

Set `iconUrl: icon/<file>` to use an icon from `data/icons/`. Prefer the
product's own mark when users know an SDK by its product name. For a company
icon, add `icon`, `iconSource`, and `iconLicense` together to its entry in
`config/brands.yaml`. Set `icon` to the filename. List each other icon once in
`config/icons.yaml` with `file`, `source`, and `license`. For a retained
legacy icon with unverified origin, use `unknown` for the source and license.

Prefer [Simple Icons](https://github.com/simple-icons/simple-icons), then an
official brand or media kit or developer documentation that publishes the
mark, then a licensed Wikimedia Commons file. Also use logos and favicons
served by the brand's own site, including inline SVGs, or vector logos and
launcher icons from its official SDK, sample app, or published SDK artifact.
Android vector drawables can be converted to SVG with their geometry intact.
For an offline brand site, use an official page or asset preserved by the
Wayback Machine. Record the exact source page or file and its license or
stated usage terms. Include the version or commit for repository and SDK
assets and the timestamp for Wayback Machine captures.

Use a square symbol in the brand's colors. To extract it from a lockup, use
a separate element or group that has clear space from the lettering and
preserve its paths. Use verified artwork and skip logo aggregators,
wallpaper sites, icon packs, and redrawn, traced, or generated marks. Check
the icon at 48 px on `#FFFBFE` and `#1C1B1F`. When a monochrome mark falls
below 3:1 contrast on either surface, use the official app icon or put the
white symbol at about 70% of the side on a brand-color square with a 20%
corner radius. For a wordmark-only brand, prefer its official vector app
icon. Otherwise use the official wordmark paths in white on the same tile
if it has at most five characters and is legible at 48 px.

Run `python3 scripts/icons/normalize.py SOURCE OUTPUT` to pad and clean SVGs.
For a single-path mark, pass `--brand-color '#RRGGBB'` to apply its published
hex and add a contrast tile when needed. Add `--contrast-tile` for a wordmark
that requires the tile at any contrast ratio. SVG files use a square viewBox
and fit within 32 KiB. SVG validation rejects scripts, event handlers, external
references, raster content, stylesheets, and editor metadata.

When the permitted sources offer no eligible vector, use an official PNG
from the brand's site, press material, SDK repository, or its own app's store
listing. Start with an image at least 256 × 256 px that is square or can be
padded to square and uses transparency or the official app-icon background.
Save it as a lossless 256 × 256 PNG under 64 KiB with metadata removed.
Leave the rule without an icon if you cannot verify a suitable mark.

The build merges upstream signatures before local signatures. Code keywords
are compared with trailing dots removed and local spellings take precedence.
For example, local `com.facebook.ads.` replaces upstream `com.facebook.ads`.
The app uses case-insensitive substring search for literal keywords, so a local
`com.google.android.gms.ads.` also suppresses an upstream
`com.google.android.gms.ads.AdView`. Local keywords are retained and
`excludeKeywords` uses the same normalization. Network signatures use exact
deduplication and exact `excludeNetworkSignatures`, including trailing dots.
Empty search signatures produce a validation warning. Legacy
`useRegexSearch: true` requires every rendered signature to compile.

## Edit component descriptions

Use one YAML file per fully qualified class. This example describes
`data/components/com/google/android/gms/ads/AdActivity.yaml`.

```yaml
recommendToBlock: false
contributor: Mercury
lastUpdateTime: '2023-11-19T16:45:01.937788900Z'
i18n:
  en:
    description: English component description
    disableEffect: Optional English effect
  zh-CN:
    description: 中文组件说明
```

`recommendToBlock` and `i18n.en.description` are required.
`contributor`, `lastUpdateTime`, `disableEffect`, and Chinese text are
optional. Use only the fields shown above. Quote `lastUpdateTime` to preserve
the ISO instant and fractional digits. Use Java identifiers for path segments,
including `$` for nested classes. The build derives `name` from the path.
It selects `sdkRuleId` by the longest case-insensitive literal keyword match,
with the lowest rule ID breaking ties. With no match, it omits `sdkRuleId`.
The v2 client falls back to English separately for each missing translation.
Explicit empty strings remain empty. Older apps receive the snapshot in
`legacy/`, which must remain unedited.

### Blocking recommendations

> **Recommend blocking only when disabling the component benefits the user (less tracking, ads,
> analytics, background wake-ups or battery use) and the app's main features keep working.** If
> disabling it can affect push notifications, sign-in, payments, the camera, language, maps, media
> playback, downloads the user started, accessibility, widgets the user placed, app start-up or
> library initialization, do not recommend it. When the available evidence does not establish both
> conditions, do not recommend it.

Use this definition for manual and generated entries. Default
`recommendToBlock` to `false` for metadata holders, startup providers,
`FileProvider`s, generic base classes, and shared job schedulers such as
WorkManager's system services and reschedule receiver. Check push and
messaging, authentication and OAuth, billing, camera and locale support,
user-facing location and media, downloads, accessibility, and home-screen
widgets for effects on those features.

Use `true` when the component's role and disable effect establish both
conditions. Examples include ad-only screens and download services,
analytics and install attribution, SDK-only wake-ups and telemetry uploads,
optional in-app marketing, and development-only previews, tests, and tracing.
Check whether crash reporting also supports recovery or reports users submit.

## Build and validate

Use Python 3.11 or newer. CI uses Python 3.12.

```sh
python3 -m pip install -r scripts/requirements.txt
python3 -m unittest discover -s scripts/rules -p 'test_*.py'
python3 -m unittest discover -s scripts/crawl -p 'test_*.py'
python3 -m unittest discover -s scripts/publish -p 'test_*.py'
python3 scripts/rules/build.py
python3 scripts/rules/build.py --check
python3 scripts/rules/validate.py --check
```

The offline build accepts `--sequence` (non-negative integer, default `0`),
`--source-commit` (default empty), and `--published-at` (UTC ISO instant
ending in `Z`, default `1970-01-01T00:00:00Z`). Use the same options with
`build.py --check` to verify the existing outputs without writing to them.
`validate.py` checks sources and frozen checksums. `validate.py --check` also
compares two clean builds byte for byte and verifies the v2 catalog.
Validation runs on pull requests and pushes to `main`.

## Publishing

The **Publish catalog** workflow verifies the build, publishes changed
catalog data to GitHub and GitLab as `catalog-<sequence>` (title
`Catalog <sequence>`), and updates the legacy `blocker-general-rules`
endpoint. Release assets use the `v<format>-` prefix. If catalog files
are unchanged, the workflow checks the existing release and completes
any pending mirror or legacy updates. Published releases are immutable.
A correction is a new release with a higher sequence.

Run the workflow manually for the first publication. Set the repository
variable `PUBLISH_ENABLED` to `true` to also publish on pushes to `main`.
Use `python3 scripts/publish/publish.py --dry-run` to check the next
publication without writing files or changing either provider.

Format 2 clients fetch the manifest from
[GitHub](https://github.com/lihenggui/blocker-catalog/releases/latest/download/v2-catalog.json)
or [GitLab](https://gitlab.com/mercuryli/blocker-catalog/-/releases/permalink/latest/downloads/v2-catalog.json).

## Exodus updates

The weekly and manually dispatched workflow fetches one snapshot, links
existing rules conservatively, and imports eligible unlinked trackers. It
opens or updates a pull request from `automation/sync-exodus` and merges it
when the tests and `validate.py --check` pass. A pull request opened with the
workflow token starts no other workflow, so the job runs these checks itself
and then starts the publish workflow. The tracker endpoint is public and needs
no API key. The fetch step sends `EXODUS_API_TOKEN` only when that secret exists.

```sh
python3 scripts/rules/sync_exodus.py --snapshot-only --summary-file .local/exodus-fetch.md
python3 scripts/rules/link_exodus.py --dry-run
python3 scripts/rules/link_exodus.py --summary-file .local/exodus-links.md
python3 scripts/rules/sync_exodus.py --from-snapshot --summary-file .local/exodus-sync.md
python3 scripts/rules/validate.py --check
```

The snapshot keeps tracker IDs, names, code and network signatures, websites,
descriptions, and categories, sorted by tracker ID. A failed fetch leaves the
previous snapshot intact. `--from-snapshot` works offline, and `--input FILE`
accepts a saved API response for local testing.

Automatic linking requires a unique, reciprocal keyword match with an exact
match after stripping trailing dots. Review prefix-only and conflicting
matches in `upstream/exodus/link_candidates.md`. Sync also checks for
case-insensitive substring overlap in either direction after stripping leading
and trailing dots. It lists overlaps for manual linking and allocates fresh
app IDs only to eligible trackers with nonempty code signatures.

Use `upstream/exodus/ignore.yaml` to record reviewed exclusions as
`{id, reason}` entries. Exodus tracker 363 (Pangle) is excluded because its
signature covers the ByteDance namespace. Keep the specific reviewed local
Pangle keywords. Review imported rules for translations and safety after they merge.
Linking preserves app IDs and local text and safety decisions. If an upstream
tracker disappears, the rule retains its local data and validation warns.

## Crawler evidence

The weekly and manually dispatched crawler runs these stages.

1. `discover` collects built-in repositories (Google Maven and Maven Central),
   configured seeds, repository URLs from Android Gradle builds found on
   GitHub, and repositories declared by fetched POMs.
2. `probe` identifies listing capabilities, including Google and Central
   indexes, Nexus, Artifactory, directory listing, and metadata-only access.
   It skips proxy mirrors of Maven Central.
3. `enumerate` lists artifacts or queries known coordinates where repository
   listings are unavailable.
4. `fetch` and `extract` read AAR manifests with HTTP range requests when
   available and record component declarations per artifact.
5. `group`, `prefixes`, and `report` prepare SDK coverage, attribute package
   prefixes to rules, and report uncovered or co-occurring prefixes using
   the catalog's rendered keywords. Record reviewed functional prefixes in
   `config/functional.yaml` to remove them from the review lists. Add
   reviewed tracker keywords to the corresponding files in `data/rules/`.

The crawler saves manifest extracts in `artifacts/`, discovered repositories
in `repositories.json`, and progress in `state/progress.json` under
`--state-dir`. It stops at `--max-minutes` and resumes from the saved state.
The workflow keeps the latest checkpoint as a single commit on `crawl-state`
and caches extracted manifests in `.cache/manifests/`. Evidence changes open
or update a pull request from `automation/crawl`. The job runs the same checks
as the Exodus sync and merges the pull request when they pass and the crawl
reported no failure. After a failed crawl the pull request stays open, and the
next successful crawl updates and merges it.

For a local run, use `.crawl-state/` or pass a separate state path. To
resume the published checkpoint, check out `crawl-state` into that directory
before running the crawler.

```sh
python3 scripts/crawl/crawl.py all --max-minutes 60
```

GitHub code search uses `CODE_SEARCH_TOKEN` when configured and falls back to
`GITHUB_TOKEN`. Both automation workflows use the repository setting that
allows GitHub Actions to create pull requests. They merge through
`.github/actions/merge-update`, which also starts the publish workflow when
`PUBLISH_ENABLED` is `true`, because a merge made with the workflow token
does not trigger it. Publishing also mirrors `main` to GitLab.
