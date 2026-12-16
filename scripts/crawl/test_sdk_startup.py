"""Fixture-only tests for resumable startup initialization review over existing SDK entries."""

import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import yaml
import sdk_review
import sdk_startup
from rulelib import write_text
from sdk_review import aar_relpath, discover_sdks, job_dir, main, prompt_instructions, review
from sdk_rules import compile_rules, read_evidence
from sdk_startup import ingest_startup
from test_sdk_capability_import import archive, compile_classes, sha256
from test_support import FixtureClient, FixtureTest


def make_aar(package, classes, *, components=(), providers=(), initializers=(), extra=None):
    parts = [f'<{kind} android:name="{name}"/>' for kind, name in components]
    for name, enabled in providers:
        flag = "" if enabled is None else f' android:enabled="{enabled}"'
        parts.append(f'<provider android:name="{name}"{flag}/>')
    if initializers:
        metas = "".join(
            f'<meta-data android:name="{name}" android:value="androidx.startup"/>'
            for name in initializers
        )
        parts.append(f'<provider android:name="androidx.startup.InitializationProvider">{metas}</provider>')
    manifest = (
        f'<manifest package="{package}" xmlns:android="http://schemas.android.com/apk/res/android">'
        f"<application>{''.join(parts)}</application></manifest>"
    )
    entries = {"AndroidManifest.xml": manifest, "classes.jar": archive(classes)}
    if extra:
        entries.update(extra)
    return archive(entries)


def init_yaml(*items):
    return yaml.safe_dump({"initialization": list(items)}, sort_keys=False)


class SdkStartupReviewTest(FixtureTest):
    @classmethod
    def setUpClass(cls):
        base = compile_classes({
            "sample/sdk/Core.java": (
                "package sample.sdk;"
                "public class Core {"
                "  public static void init() { Engine.boot(); }"
                "  public void start() { Engine.boot(); }"
                "  public static void track(String e) { Engine.send(e); }"
                "}"
                "class Engine { static void boot() {} static void send(String e) {} }"
            ),
            "sample/sdk/InitProvider.java": "package sample.sdk; public class InitProvider {}",
            "sample/sdk/SdkInitializer.java": "package sample.sdk; public class SdkInitializer {}",
            "sample/sdk/EventsService.java": "package sample.sdk; public class EventsService {}",
            "sample/sdk/SharedReceiver.java": "package sample.sdk; public class SharedReceiver {}",
            "extra/startup/Launcher.java": "package extra.startup; public class Launcher { public static void boot() {} }",
            "extra/startup/sub/SubLauncher.java": "package extra.startup.sub; public class SubLauncher { public static void boot() {} }",
            "outside/pkg/Unowned.java": "package outside.pkg; public class Unowned { public static void boot() {} }",
            "bundled/pkg/BundledInit.java": "package bundled.pkg; public class BundledInit { public static void boot() {} }",
            "other/sdk/Owned.java": "package other.sdk; public class Owned { public static void init() {} }",
            "sample/abs/Api.java": "package sample.abs; public interface Api { void start(); }",
            "sample/abs/ApiImpl.java": "package sample.abs; public class ApiImpl implements Api { public void start() {} }",
        })
        primary = {k: v for k, v in base.items() if k.startswith(("sample/sdk/", "extra/", "outside/"))}
        bundled = archive({k: v for k, v in base.items() if k.startswith("bundled/")})
        cls.core_sha = sha256(primary["sample/sdk/Core.class"])
        cls.aar_v1 = make_aar("sample.sdk", {k: primary[k] for k in ("sample/sdk/Core.class", "sample/sdk/Engine.class")})
        cls.aar_v2 = make_aar(
            "sample.sdk", primary,
            components=[("receiver", "sample.sdk.SharedReceiver")],
            providers=[("sample.sdk.InitProvider", "true"), ("sample.sdk.DisabledProvider", "false")],
            extra={"libs/bundled.jar": bundled},
        )
        cls.aar_v2_extra = make_aar("sample.sdk", primary, providers=[("sample.sdk.InitProvider", "true")], extra={"R.txt": "1\n"})
        cls.aar_v3 = make_aar("sample.sdk", primary, initializers=["sample.sdk.SdkInitializer"])
        rich_comps = [("service", "sample.sdk.EventsService"), ("receiver", "sample.sdk.SharedReceiver")]
        cls.aar_rich_v1 = make_aar("sample.sdk", primary, components=rich_comps)
        cls.aar_rich_v2 = make_aar("sample.sdk", primary, components=rich_comps, extra={"R.txt": "2\n"})
        cls.aar_abs_only = make_aar("sample.abs", {"sample/abs/Api.class": base["sample/abs/Api.class"]})
        cls.aar_abs_impl = make_aar("sample.abs", {k: v for k, v in base.items() if k.startswith("sample/abs/")})
        cls.aar_other = make_aar(
            "other.sdk",
            {"other/sdk/Owned.class": base["other/sdk/Owned.class"], "sample/sdk/SharedReceiver.class": base["sample/sdk/SharedReceiver.class"]},
            components=[("receiver", "sample.sdk.SharedReceiver")],
        )

    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        write_text(self.root / "data/components/sample/sdk/SharedReceiver.yaml", yaml.safe_dump({
            "recommendToBlock": False, "i18n": {"en": {"description": "Shared.", "disableEffect": "None."}},
        }, sort_keys=False))
        self.work = self.root / ".local/sdk-review"
        self.messages = io.StringIO()

    def add_sdk(self, sdk_id, *, name="Sample SDK", category="utilities", variants=None, groups=None, **extra):
        if groups is None:
            groups = [{"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"], "versions": {"1.0": sha256(self.aar_v1)}}]
        if variants is None:
            variants = {"standard": {"sources": {groups[0]["module"]: sorted(groups[0]["versions"])}, "allOf": list(groups[0]["declarations"])}}
        doc = {"id": sdk_id, "name": name, "category": category, **extra, "variants": variants}
        src = self.root / "data/sdks" / f"{sdk_id}.yaml"
        ev = self.root / "evidence/sdks" / f"{sdk_id}.json"
        write_text(src, yaml.safe_dump(doc, sort_keys=False))
        write_text(ev, json.dumps({"groups": groups}, indent=2) + "\n")
        return src, ev

    def put_aar(self, ref, data):
        path = self.work / aar_relpath(ref)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def run_review(self, mode, selectors=(), **kwargs):
        self.messages = io.StringIO()
        with redirect_stdout(self.messages), redirect_stderr(self.messages):
            return review(self.store, self.work, mode, selectors, **kwargs)

    def test_startup_ordering_and_selectors(self):
        init = [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V"}]
        def cap(kind):
            return [{"kind": kind, "allOf": ["class:sample.sdk.Core"]}]
        done_group = [{"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core", init[0]["entryPoint"]], "versions": {"1.0": sha256(self.aar_v1)}}]
        done_var = {"standard": {"sources": {"sample:sdk": ["1.0"]}, "allOf": ["class:sample.sdk.Core"], "initialization": init}}

        self.add_sdk("z.ads.missing", name="Plain Z", capabilities=cap("ad-serving"))
        self.add_sdk("a.track.partial", name="Plain A", capabilities=cap("behavior-analytics"), variants={
            "v1": {"sources": {"sample:sdk": ["1.0"]}, "allOf": ["class:sample.sdk.Core"], "initialization": init},
            "v2": {"sources": {"sample:sdk": ["2.0"]}, "allOf": ["class:sample.sdk.Core"]},
        }, groups=[
            done_group[0],
            {"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"], "versions": {"2.0": sha256(self.aar_v2)}},
        ])
        self.add_sdk("b.measure.missing", name="Ad Measurement", category="analytics", capabilities=cap("ad-measurement"))
        self.add_sdk("c.plain.missing", name="Math Helper")
        self.add_sdk("a.ads.done", name="Done Ads", category="advertising", capabilities=cap("ad-serving"), variants=done_var, groups=done_group)
        self.add_sdk("a.plain.done", name="Done Plain", variants=done_var, groups=done_group)

        expected = ["z.ads.missing", "a.track.partial", "b.measure.missing", "c.plain.missing", "a.ads.done", "a.plain.done"]
        self.assertEqual([e.sdk_id for e in discover_sdks(self.store, startup=True)], expected)
        self.assertEqual([e.sdk_id for e in discover_sdks(self.store, ["a.plain.done", "z.ads.missing"], startup=True)], ["a.plain.done", "z.ads.missing"])
        self.assertEqual([e.sdk_id for e in discover_sdks(self.store, startup=False)][:2], ["a.ads.done", "b.measure.missing"])

        no_http = FixtureClient(handler=lambda url, **kw: (_ for _ in ()).throw(AssertionError("no HTTP on list")))
        self.assertEqual(self.run_review("list", client=no_http, startup=True), 0)
        self.assertEqual([line.split("\t")[0] for line in self.messages.getvalue().splitlines() if "\t" in line], expected)
        self.assertFalse(self.work.exists())

    def test_variant_split_uniform_and_all_routes(self):
        groups = [
            {"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"],
             "versions": {"1.0": sha256(self.aar_v1), "2.0": sha256(self.aar_v2), "3.0": sha256(self.aar_v3)}},
            {"module": "sample:extra", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"],
             "versions": {"2.0": sha256(self.aar_v2_extra)}},
        ]
        variants = {"standard": {"sources": {"sample:sdk": ["1.0", "2.0", "3.0"], "sample:extra": ["2.0"]}, "allOf": ["class:sample.sdk.Core"]}}
        src, ev = self.add_sdk("sample.split", category="analytics", variants=variants, groups=groups)
        files = {
            "sample:sdk@1.0": self.put_aar("sample:sdk@1.0", self.aar_v1),
            "sample:sdk@2.0": self.put_aar("sample:sdk@2.0", self.aar_v2),
            "sample:sdk@3.0": self.put_aar("sample:sdk@3.0", self.aar_v3),
            "sample:extra@2.0": self.put_aar("sample:extra@2.0", self.aar_v2_extra),
        }

        self.assertEqual(self.run_review("prepare", offline=True, startup=True), 0, self.messages.getvalue())
        brief, = (self.work / "startup-jobs").rglob("brief.txt")
        self.assertIn("only the `initialization` key", brief.read_text(encoding="utf-8"))

        proposals = [
            {"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V", "sources": {"sample:sdk": ["2.0"], "sample:extra": ["2.0"]}},
            {"route": "automatic", "entryPoint": "component:provider:sample.sdk.InitProvider", "sources": {"sample:sdk": ["2.0"], "sample:extra": ["2.0"]}},
            {"route": "deferred", "entryPoint": "instance:Lsample/sdk/Core;->start()V", "sources": {"sample:sdk": ["3.0"]}},
            {"route": "automatic", "entryPoint": "initializer:sample.sdk.SdkInitializer", "sources": {"sample:sdk": ["3.0"]}},
        ]
        brief.with_name("response.yaml").write_text(init_yaml(*proposals), encoding="utf-8")
        self.assertEqual(self.run_review("apply", offline=True, startup=True), 0, self.messages.getvalue())

        got = yaml.safe_load(src.read_text(encoding="utf-8"))["variants"]
        self.assertEqual(len(got), 3)
        self.assertEqual(got["standard"], {"sources": {"sample:sdk": ["1.0"]}, "allOf": ["class:sample.sdk.Core"]})
        by_src = {tuple(sorted(v["sources"])): v for k, v in got.items() if k != "standard"}
        self.assertEqual(by_src[("sample:extra", "sample:sdk")]["initialization"], [
            {"route": "automatic", "entryPoint": "component:provider:sample.sdk.InitProvider"},
            {"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V"},
        ])
        self.assertEqual(by_src[("sample:sdk",)]["initialization"], [
            {"route": "automatic", "entryPoint": "initializer:sample.sdk.SdkInitializer"},
            {"route": "deferred", "entryPoint": "instance:Lsample/sdk/Core;->start()V"},
        ])
        recs = read_evidence(ev)
        self.assertIn("class:sample.sdk.InitProvider", recs["sample:sdk@2.0"]["declarations"])
        self.assertIn("class:sample.sdk.SdkInitializer", recs["sample:sdk@3.0"]["declarations"])
        compile_rules(self.root, {1})

        # Deterministic re-run produces byte-identical output.
        first = (src.read_text(encoding="utf-8"), ev.read_text(encoding="utf-8"))
        self.add_sdk("sample.split", category="analytics", variants=variants, groups=groups)
        ingest_startup(self.root, "sample.split", proposals, files)
        self.assertEqual((src.read_text(encoding="utf-8"), ev.read_text(encoding="utf-8")), first)

        # Uniform entry set does not split variant.
        src.unlink()
        ev.unlink()
        src_u, _ = self.add_sdk("sample.uniform", variants={"standard": {"sources": {"sample:sdk": ["1.0", "2.0"]}, "allOf": ["class:sample.sdk.Core"]}},
                                groups=[{"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"],
                                         "versions": {"1.0": sha256(self.aar_v1), "2.0": sha256(self.aar_v2)}}])
        ingest_startup(self.root, "sample.uniform", [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V", "sources": {"sample:sdk": ["1.0", "2.0"]}}],
                       {"sample:sdk@1.0": files["sample:sdk@1.0"], "sample:sdk@2.0": files["sample:sdk@2.0"]})
        self.assertEqual(list(yaml.safe_load(src_u.read_text(encoding="utf-8"))["variants"]), ["standard"])

        # All releases end up with distinct routes while preserving the existing variant key.
        ingest_startup(self.root, "sample.uniform", [{"route": "deferred", "entryPoint": "instance:Lsample/sdk/Core;->start()V", "sources": {"sample:sdk": ["2.0"]}}],
                       {"sample:sdk@1.0": files["sample:sdk@1.0"], "sample:sdk@2.0": files["sample:sdk@2.0"]})
        distinct = yaml.safe_load(src_u.read_text(encoding="utf-8"))["variants"]
        self.assertIn("standard", distinct)
        self.assertEqual(distinct["standard"]["sources"], {"sample:sdk": ["1.0"]})
        self.assertEqual(distinct["standard"]["initialization"], [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V"}])
        other_v, = [v for k, v in distinct.items() if k != "standard"]
        self.assertEqual(other_v["sources"], {"sample:sdk": ["2.0"]})
        self.assertEqual(other_v["initialization"], [
            {"route": "deferred", "entryPoint": "instance:Lsample/sdk/Core;->start()V"},
            {"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V"},
        ])

    def test_preserves_metadata_components_and_behavior(self):
        write_text(self.root / "data/components/sample/sdk/EventsService.yaml", yaml.safe_dump({
            "recommendToBlock": False, "i18n": {"en": {"description": "Events.", "disableEffect": "None."}},
        }, sort_keys=False))
        behavior = {
            "classes": {"sample.sdk.Core": self.core_sha},
            "paths": [{"kind": "behavior-analytics", "path": ["Lsample/sdk/Core;->track(Ljava/lang/String;)V", "Lsample/sdk/Engine;->send(Ljava/lang/String;)V"]}],
        }
        self.add_sdk("other.peer", additionalPackages=["sample.sdk"], sharedComponents=["sample.sdk.SharedReceiver"],
                     variants={"standard": {"sources": {"other:sdk": ["1.0"]}, "allOf": ["class:other.sdk.Owned"]}},
                     groups=[{"module": "other:sdk", "namespace": "other.sdk", "declarations": ["class:other.sdk.Owned"],
                              "components": ["component:receiver:sample.sdk.SharedReceiver"], "versions": {"1.0": sha256(self.aar_other)}}])
        src, ev = self.add_sdk(
            "sample.rich", category="analytics", v2RuleId=1, additionalPackages=["extra.startup"],
            capabilities=[{"kind": "behavior-analytics", "allOf": ["class:sample.sdk.Core"]}],
            sharedComponents=["sample.sdk.SharedReceiver"], components={"sample.sdk.EventsService": None},
            variants={"standard": {"sources": {"sample:sdk": ["1.0", "2.0"]}, "allOf": ["class:sample.sdk.Core"],
                                   "initialization": [{"route": "explicit", "entryPoint": "method:Lextra/startup/Launcher;->boot()V"}]}},
            groups=[{"module": "sample:sdk", "namespace": "sample.sdk",
                     "declarations": ["class:sample.sdk.Core", "method:Lextra/startup/Launcher;->boot()V"],
                     "components": ["component:receiver:sample.sdk.SharedReceiver", "component:service:sample.sdk.EventsService"],
                     "behavior": behavior, "versions": {"1.0": sha256(self.aar_rich_v1), "2.0": sha256(self.aar_rich_v2)}}],
        )
        ingest_startup(
            self.root, "sample.rich",
            [{"route": "deferred", "entryPoint": "instance:Lsample/sdk/Core;->start()V", "sources": {"sample:sdk": ["2.0"]}}],
            {"sample:sdk@1.0": self.put_aar("sample:sdk@1.0", self.aar_rich_v1), "sample:sdk@2.0": self.put_aar("sample:sdk@2.0", self.aar_rich_v2)},
        )
        doc = yaml.safe_load(src.read_text(encoding="utf-8"))
        self.assertEqual((doc["v2RuleId"], doc["additionalPackages"], doc["sharedComponents"]), (1, ["extra.startup"], ["sample.sdk.SharedReceiver"]))
        self.assertEqual(doc["components"], {"sample.sdk.EventsService": None})
        self.assertEqual(read_evidence(ev)["sample:sdk@2.0"]["behavior"], behavior)
        compile_rules(self.root, {1})

    def test_rejects_malformed_digest_abstract_and_scope_violations(self):
        src, ev = self.add_sdk(
            "sample.strict", additionalPackages=["extra.startup"], sharedComponents=["sample.sdk.SharedReceiver"],
            variants={"standard": {"sources": {"sample:sdk": ["2.0"]}, "allOf": ["class:sample.sdk.Core"],
                                   "initialization": [
                                       {"route": "explicit", "entryPoint": "method:Lextra/startup/Launcher;->boot()V"},
                                       {"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V"},
                                   ]}},
            groups=[{"module": "sample:sdk", "namespace": "sample.sdk",
                     "declarations": ["class:sample.sdk.Core", "method:Lextra/startup/Launcher;->boot()V", "method:Lsample/sdk/Core;->init()V"],
                     "components": ["component:receiver:sample.sdk.SharedReceiver"], "versions": {"2.0": sha256(self.aar_v2)}}],
        )
        before = (src.read_bytes(), ev.read_bytes())
        self.put_aar("sample:sdk@2.0", self.aar_v2)
        self.assertEqual(self.run_review("prepare", offline=True, startup=True), 0)
        resp = next((self.work / "startup-jobs").rglob("brief.txt")).with_name("response.yaml")

        s2 = {"sample:sdk": ["2.0"]}
        bad_answers = [
            ("", "empty startup response"),
            ("id: sample.strict\ninitialization: []\n", "unexpected"),
            ("initialization: null\n", "expected initialization list"),
            (init_yaml({"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->init()V", "sources": {"sample:sdk": ["9.9"]}}), "unknown release"),
            (init_yaml({"route": "automatic", "entryPoint": "method:Lsample/sdk/Core;->init()V", "sources": s2}), "unsupported entry point"),
            (init_yaml({"route": "deferred", "entryPoint": "method:Lsample/sdk/Core;->init()V", "sources": s2}), "inconsistent route"),
            (init_yaml({"route": "explicit", "entryPoint": "method:Lsample/sdk/Core;->start()V", "sources": s2}), "Missing AAR declarations"),
            (init_yaml({"route": "automatic", "entryPoint": "component:provider:sample.sdk.DisabledProvider", "sources": s2}), "Disabled automatic provider"),
            (init_yaml({"route": "automatic", "entryPoint": "initializer:sample.sdk.SdkInitializer", "sources": s2}), "Missing AAR declarations"),
            (init_yaml({"route": "automatic", "entryPoint": "initializer:sample.sdk.SharedReceiver", "sources": s2}), "shared component"),
            (init_yaml({"route": "explicit", "entryPoint": "method:Loutside/pkg/Unowned;->boot()V", "sources": s2}), "outside SDK namespace"),
            (init_yaml({"route": "explicit", "entryPoint": "method:Lextra/startup/sub/SubLauncher;->boot()V", "sources": s2}), "outside SDK namespace"),
            (init_yaml({"route": "explicit", "entryPoint": "method:Lbundled/pkg/BundledInit;->boot()V", "sources": s2}), "Missing AAR declarations"),
        ]
        for body, expected in bad_answers:
            with self.subTest(expected=expected):
                resp.write_text(body, encoding="utf-8")
                self.assertEqual(self.run_review("apply", ["sample.strict"], offline=True, startup=True), 1)
                self.assertIn(expected, self.messages.getvalue())
                self.assertEqual((src.read_bytes(), ev.read_bytes()), before)

        # Tampered AAR digest rejected without writes.
        tampered = self.root / "tampered.aar"
        tampered.write_bytes(self.aar_v2 + b"bad")
        with self.assertRaisesRegex(ValueError, "AAR digest does not match"):
            ingest_startup(self.root, "sample.strict", [{"route": "deferred", "entryPoint": "instance:Lsample/sdk/Core;->start()V", "sources": s2}], {"sample:sdk@2.0": tampered})
        self.assertEqual((src.read_bytes(), ev.read_bytes()), before)

        # Abstract method requires concrete implementation in the same AAR.
        src.unlink()
        ev.unlink()
        src_abs, ev_abs = self.add_sdk("sample.abs", variants={"standard": {"sources": {"sample:abs": ["1.0"]}, "allOf": ["class:sample.abs.Api"]}},
                                       groups=[{"module": "sample:abs", "namespace": "sample.abs", "declarations": ["class:sample.abs.Api"], "versions": {"1.0": sha256(self.aar_abs_only)}}])
        f_abs = self.put_aar("sample:abs@1.0", self.aar_abs_only)
        with self.assertRaisesRegex(ValueError, "Missing AAR implementation for abstract method"):
            ingest_startup(self.root, "sample.abs", [{"route": "explicit", "entryPoint": "instance:Lsample/abs/Api;->start()V", "sources": {"sample:abs": ["1.0"]}}], {"sample:abs@1.0": f_abs})
        self.add_sdk("sample.abs", variants={"standard": {"sources": {"sample:abs": ["1.0"]}, "allOf": ["class:sample.abs.Api"]}},
                     groups=[{"module": "sample:abs", "namespace": "sample.abs", "declarations": ["class:sample.abs.Api"], "versions": {"1.0": sha256(self.aar_abs_impl)}}])
        ingest_startup(self.root, "sample.abs", [{"route": "explicit", "entryPoint": "instance:Lsample/abs/Api;->start()V", "sources": {"sample:abs": ["1.0"]}}],
                       {"sample:abs@1.0": self.put_aar("sample:abs@1.0", self.aar_abs_impl)})
        self.assertEqual(yaml.safe_load(src_abs.read_text(encoding="utf-8"))["variants"]["standard"]["initialization"],
                         [{"route": "explicit", "entryPoint": "instance:Lsample/abs/Api;->start()V"}])

    def test_noop_resume_idempotence_stale_and_job_separation(self):
        src_none, ev_none = self.add_sdk("sample.none")
        src, ev = self.add_sdk("sample.flow", category="analytics",
                               variants={"standard": {"sources": {"sample:sdk": ["1.0", "2.0"]}, "allOf": ["class:sample.sdk.Core"]}},
                               groups=[{"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"],
                                        "versions": {"1.0": sha256(self.aar_v1), "2.0": sha256(self.aar_v2)}}])
        before_none = (src_none.read_bytes(), ev_none.read_bytes())
        orig_flow = (src.read_bytes(), ev.read_bytes())
        self.put_aar("sample:sdk@1.0", self.aar_v1)
        self.put_aar("sample:sdk@2.0", self.aar_v2)

        # No-op empty response preserves files and marks done.
        with patch("sdk_analysis.ask_agent", return_value="initialization: []\n") as mocked:
            self.assertEqual(self.run_review("run", ["sample.none"], agent=["fake"], offline=True, startup=True), 0)
        self.assertEqual(mocked.call_count, 1)
        self.assertEqual((src_none.read_bytes(), ev_none.read_bytes()), before_none)
        with patch("sdk_analysis.ask_agent", side_effect=AssertionError("must not call agent")):
            self.assertEqual(self.run_review("run", ["sample.none"], agent=["fake"], offline=True, startup=True), 0)
        src_none.unlink()
        ev_none.unlink()

        # Capability review and startup review use separate job dirs without collision.
        cap_answer = yaml.safe_dump({"capabilities": [{"kind": "behavior-analytics", "allOf": ["class:sample.sdk.Core"],
                                                       "paths": [["Lsample/sdk/Core;->track(Ljava/lang/String;)V", "Lsample/sdk/Engine;->send(Ljava/lang/String;)V"]]}]})
        with patch("sdk_analysis.ask_agent", return_value=cap_answer):
            self.assertEqual(self.run_review("run", ["sample.flow"], agent=["fake"], offline=True), 0)
        cap_dir = next((self.work / "jobs").rglob("brief.txt")).parent
        cap_applied = (cap_dir / "applied").read_bytes()

        startup_answer = init_yaml({"route": "automatic", "entryPoint": "component:provider:sample.sdk.InitProvider", "sources": {"sample:sdk": ["2.0"]}})
        self.assertEqual(self.run_review("prepare", ["sample.flow"], offline=True, startup=True), 0)
        startup_dir = next((self.work / "startup-jobs" / "sample.flow").rglob("brief.txt")).parent
        self.assertNotEqual(startup_dir, cap_dir)
        (startup_dir / "response.yaml").write_text(startup_answer, encoding="utf-8")
        self.assertEqual(self.run_review("apply", ["sample.flow"], offline=True, startup=True), 0, self.messages.getvalue())
        self.assertEqual((cap_dir / "applied").read_bytes(), cap_applied)

        # Idempotent resume after split: list=done, run/apply/prepare skip HTTP & agent.
        self.assertEqual(self.run_review("list", ["sample.flow"], offline=True, startup=True), 0)
        self.assertIn("\tdone", self.messages.getvalue())
        no_http = FixtureClient(handler=lambda url, **kw: (_ for _ in ()).throw(AssertionError("no HTTP when done")))
        with patch("sdk_analysis.ask_agent", side_effect=AssertionError("must not call agent")):
            for mode in ("run", "apply", "prepare"):
                self.assertEqual(self.run_review(mode, ["sample.flow"], agent=["fake"] if mode == "run" else None, client=no_http, startup=True), 0)

        # Manual edit withdrawing startup marks job stale; prepare archives response.1.yaml.
        doc = yaml.safe_load(src.read_text(encoding="utf-8"))
        for v in doc["variants"].values():
            v.pop("initialization", None)
        write_text(src, yaml.safe_dump(doc, sort_keys=False))
        self.assertEqual(self.run_review("list", ["sample.flow"], offline=True, startup=True), 0)
        self.assertIn("\tstale", self.messages.getvalue())
        self.assertEqual(self.run_review("apply", ["sample.flow"], offline=True, startup=True), 1)
        self.assertIn("stale applied response", self.messages.getvalue())
        self.assertEqual(self.run_review("prepare", ["sample.flow"], offline=True, startup=True), 0)
        self.assertEqual((startup_dir / "response.1.yaml").read_text(encoding="utf-8"), startup_answer)

        # New release or prompt version change creates a new startup job dir; CLI --startup works.
        self.add_sdk("sample.flow", category="analytics",
                     variants={"standard": {"sources": {"sample:sdk": ["1.0", "2.0", "3.0"]}, "allOf": ["class:sample.sdk.Core"]}},
                     groups=[{"module": "sample:sdk", "namespace": "sample.sdk", "declarations": ["class:sample.sdk.Core"],
                              "versions": {"1.0": sha256(self.aar_v1), "2.0": sha256(self.aar_v2), "3.0": sha256(self.aar_v3)}}])
        self.put_aar("sample:sdk@3.0", self.aar_v3)
        self.assertEqual(self.run_review("prepare", ["sample.flow"], offline=True, startup=True), 0)
        with patch.object(sdk_startup, "STARTUP_INSTRUCTIONS", sdk_startup.STARTUP_INSTRUCTIONS + "\n# v2\n"):
            self.assertEqual(self.run_review("prepare", ["sample.flow"], offline=True, startup=True), 0)
        self.assertEqual(len(list((self.work / "startup-jobs").rglob("brief.txt"))), 4)  # sample.none + 3 sample.flow dirs

        with patch.object(sdk_review, "ROOT", self.root):
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(buf):
                self.assertEqual(main(["list", "--startup", "sample.flow", "--work-dir", str(self.work), "--offline"]), 0)
            self.assertIn("sample.flow\t3\t", buf.getvalue())

        src.write_bytes(orig_flow[0])
        ev.write_bytes(orig_flow[1])
        entry = discover_sdks(self.store, ["sample.flow"])[0]
        self.assertEqual(job_dir(self.work, entry, hashlib.sha256(prompt_instructions().encode()).hexdigest()), cap_dir)
        self.assertNotEqual(job_dir(self.work, entry, hashlib.sha256(prompt_instructions(startup=True).encode()).hexdigest(), startup=True), cap_dir)

    def test_cli_flag_positions_and_agent_remainder(self):
        cases = (
            (["--startup", "--offline", "--work-dir", str(self.work), "list", "sample.flow"], "list", ["sample.flow"], None),
            (["list", "--startup", "sample.flow", "--offline", "--work-dir", str(self.work)], "list", ["sample.flow"], None),
            (["--startup", "--offline", "--work-dir", str(self.work), "run", "sample.flow", "--agent", "tool", "--flag", "v"],
             "run", ["sample.flow"], ["tool", "--flag", "v"]),
            (["run", "--startup", "sample.flow", "--offline", "--work-dir", str(self.work), "--agent", "tool", "--flag", "v"],
             "run", ["sample.flow"], ["tool", "--flag", "v"]),
        )
        with patch.object(sdk_review, "ROOT", self.root):
            for argv, mode, sdks, agent in cases:
                with self.subTest(argv=argv), patch.object(sdk_review, "review", return_value=0) as mocked:
                    self.assertEqual(main(argv), 0)
                    mocked.assert_called_once()
                    args, kwargs = mocked.call_args
                    self.assertEqual((args[1], args[2], args[3]), (self.work, mode, sdks))
                    self.assertEqual(kwargs, {"agent": agent, "offline": True, "startup": True})

    def test_constructor_startup_apply_and_false_positives(self):
        compiled = compile_classes({
            "sample/sdk/Tracker.java": (
                "package sample.sdk;"
                "public class Tracker {"
                "  public Tracker(String key) {}"
                "  public Tracker(int id) {}"
                "  private Tracker(boolean flag) {}"
                "  public static void init() {}"
                "}"
            ),
            "outside/pkg/Unowned.java": "package outside.pkg; public class Unowned { public Unowned() {} }",
            "bundled/pkg/Bundled.java": "package bundled.pkg; public class Bundled { public Bundled() {} }",
        })
        primary = {k: v for k, v in compiled.items() if not k.startswith("bundled/")}
        bundled = archive({k: v for k, v in compiled.items() if k.startswith("bundled/")})
        aar = make_aar("sample.sdk", primary, extra={"libs/bundled.jar": bundled})
        src, ev = self.add_sdk(
            "sample.ctor",
            variants={"standard": {
                "sources": {"sample:sdk": ["1.0"]},
                "allOf": ["class:sample.sdk.Tracker"],
                "initialization": [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Tracker;->init()V"}],
            }},
            groups=[{
                "module": "sample:sdk", "namespace": "sample.sdk",
                "declarations": ["class:sample.sdk.Tracker", "method:Lsample/sdk/Tracker;->init()V"],
                "versions": {"1.0": sha256(aar)},
            }],
        )
        before = (src.read_bytes(), ev.read_bytes())
        self.put_aar("sample:sdk@1.0", aar)
        self.assertEqual(self.run_review("prepare", ["sample.ctor"], offline=True, startup=True), 0, self.messages.getvalue())
        resp = next((self.work / "startup-jobs").rglob("brief.txt")).with_name("response.yaml")

        s1 = {"sample:sdk": ["1.0"]}
        for entry in (
            "constructor:Lsample/sdk/Tracker;-><init>(Z)V",
            "constructor:Lsample/sdk/Tracker;-><init>()V",
            "constructor:Loutside/pkg/Unowned;-><init>()V",
            "constructor:Lbundled/pkg/Bundled;-><init>()V",
        ):
            with self.subTest(entry=entry):
                resp.write_text(init_yaml({"route": "explicit", "entryPoint": entry, "sources": s1}), encoding="utf-8")
                self.assertNotEqual(self.run_review("apply", ["sample.ctor"], offline=True, startup=True), 0)
                self.assertEqual((src.read_bytes(), ev.read_bytes()), before)

        before_compiled = compile_rules(self.root, {1})
        proposals = [
            {"route": "explicit", "entryPoint": "constructor:Lsample/sdk/Tracker;-><init>(Ljava/lang/String;)V", "sources": s1},
            {"route": "deferred", "entryPoint": "constructor:Lsample/sdk/Tracker;-><init>(I)V", "sources": s1},
        ]
        resp.write_text(init_yaml(*proposals), encoding="utf-8")
        self.assertEqual(self.run_review("apply", ["sample.ctor"], offline=True, startup=True), 0, self.messages.getvalue())

        saved = yaml.safe_load(src.read_text(encoding="utf-8"))["variants"]["standard"]
        self.assertEqual(saved["initialization"], [
            {"route": "deferred", "entryPoint": "constructor:Lsample/sdk/Tracker;-><init>(I)V"},
            {"route": "explicit", "entryPoint": "constructor:Lsample/sdk/Tracker;-><init>(Ljava/lang/String;)V"},
            {"route": "explicit", "entryPoint": "method:Lsample/sdk/Tracker;->init()V"},
        ])
        self.assertEqual(read_evidence(ev)["sample:sdk@1.0"]["declarations"], [
            "class:sample.sdk.Tracker",
            "constructor:Lsample/sdk/Tracker;-><init>(I)V",
            "constructor:Lsample/sdk/Tracker;-><init>(Ljava/lang/String;)V",
            "method:Lsample/sdk/Tracker;->init()V",
        ])
        after_compiled = compile_rules(self.root, {1})
        self.assertEqual(after_compiled.payload, before_compiled.payload)
        self.assertEqual(after_compiled.legacy_payload, before_compiled.legacy_payload)

    def test_protected_startup_apply_and_false_positives(self):
        compiled = compile_classes({
            "host/framework/BasePlugin.java": (
                "package host.framework;"
                "public abstract class BasePlugin { protected void onRegistered() {} }"
            ),
            "sample/sdk/Plugin.java": (
                "package sample.sdk;"
                "import host.framework.BasePlugin;"
                "public class Plugin extends BasePlugin {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "  private void hidden() { active = true; }"
                "  public static void init() {}"
                "}"
            ),
            "sample/sdk/Plain.java": (
                "package sample.sdk;"
                "public class Plain { private boolean active; protected void onRegistered() { active = true; } }"
            ),
            "outside/pkg/Unowned.java": (
                "package outside.pkg;"
                "import host.framework.BasePlugin;"
                "public class Unowned extends BasePlugin { private boolean active; protected void onRegistered() { active = true; } }"
            ),
            "bundled/pkg/Bundled.java": (
                "package bundled.pkg;"
                "import host.framework.BasePlugin;"
                "public class Bundled extends BasePlugin { private boolean active; protected void onRegistered() { active = true; } }"
            ),
        })
        primary = {k: v for k, v in compiled.items() if k.startswith(("sample/", "outside/"))}
        bundled = archive({k: v for k, v in compiled.items() if k.startswith("bundled/")})
        aar = make_aar("sample.sdk", primary, extra={"libs/bundled.jar": bundled})
        src, ev = self.add_sdk(
            "sample.prot",
            variants={"standard": {
                "sources": {"sample:sdk": ["1.0"]},
                "allOf": ["class:sample.sdk.Plugin"],
                "initialization": [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Plugin;->init()V"}],
            }},
            groups=[{
                "module": "sample:sdk", "namespace": "sample.sdk",
                "declarations": ["class:sample.sdk.Plugin", "method:Lsample/sdk/Plugin;->init()V"],
                "versions": {"1.0": sha256(aar)},
            }],
        )
        before = (src.read_bytes(), ev.read_bytes())
        self.put_aar("sample:sdk@1.0", aar)
        self.assertEqual(self.run_review("prepare", ["sample.prot"], offline=True, startup=True), 0, self.messages.getvalue())
        startup_brief = next((self.work / "startup-jobs").rglob("brief.txt"))
        self.assertIn("protected:Lsample/sdk/Plugin;->onRegistered()V", startup_brief.read_text(encoding="utf-8"))
        self.assertEqual(self.run_review("prepare", ["sample.prot"], offline=True, startup=False), 0, self.messages.getvalue())
        cap_brief = next((self.work / "jobs").rglob("brief.txt"))
        self.assertNotIn("protected:", cap_brief.read_text(encoding="utf-8"))
        resp = startup_brief.with_name("response.yaml")

        s1 = {"sample:sdk": ["1.0"]}
        for route, entry in (
            ("explicit", "protected:Lsample/sdk/Plugin;->onRegistered()V"),
            ("automatic", "protected:Lsample/sdk/Plugin;->onRegistered()V"),
            ("deferred", "protected:Lsample/sdk/Plugin;->hidden()V"),
            ("deferred", "protected:Lsample/sdk/Plain;->onRegistered()V"),
            ("deferred", "protected:Loutside/pkg/Unowned;->onRegistered()V"),
            ("deferred", "protected:Lbundled/pkg/Bundled;->onRegistered()V"),
        ):
            with self.subTest(route=route, entry=entry):
                resp.write_text(init_yaml({"route": route, "entryPoint": entry, "sources": s1}), encoding="utf-8")
                self.assertNotEqual(self.run_review("apply", ["sample.prot"], offline=True, startup=True), 0)
                self.assertEqual((src.read_bytes(), ev.read_bytes()), before)

        before_compiled = compile_rules(self.root, {1})
        resp.write_text(
            init_yaml({"route": "deferred", "entryPoint": "protected:Lsample/sdk/Plugin;->onRegistered()V", "sources": s1}),
            encoding="utf-8",
        )
        self.assertEqual(self.run_review("apply", ["sample.prot"], offline=True, startup=True), 0, self.messages.getvalue())

        saved = yaml.safe_load(src.read_text(encoding="utf-8"))["variants"]["standard"]
        self.assertEqual(saved["initialization"], [
            {"route": "explicit", "entryPoint": "method:Lsample/sdk/Plugin;->init()V"},
            {"route": "deferred", "entryPoint": "protected:Lsample/sdk/Plugin;->onRegistered()V"},
        ])
        self.assertEqual(read_evidence(ev)["sample:sdk@1.0"]["declarations"], [
            "class:sample.sdk.Plugin",
            "method:Lsample/sdk/Plugin;->init()V",
            "protected:Lsample/sdk/Plugin;->onRegistered()V",
        ])
        after_compiled = compile_rules(self.root, {1})
        self.assertEqual(after_compiled.payload, before_compiled.payload)
        self.assertEqual(after_compiled.legacy_payload, before_compiled.legacy_payload)

    def test_registrar_startup_review_and_proposal_import(self):
        def reg(pkg, cls):
            return (
                f"package {pkg}; import host.pkg.Registrar; public class {cls} implements Registrar"
                f" {{ private int n; public {cls}() {{}} public Object get() {{ n += 1; return this; }} }}"
            )

        compiled = compile_classes({
            "host/pkg/Registrar.java": "package host.pkg; public interface Registrar { Object get(); }",
            "sample/sdk/Api.java": "package sample.sdk; public class Api { public static void init() {} }",
            "sample/sdk/SdkRegistrar.java": reg("sample.sdk", "SdkRegistrar"),
            "sample/sdk/BundledRegistrar.java": reg("sample.sdk", "BundledRegistrar"),
            "outside/pkg/ForeignRegistrar.java": reg("outside.pkg", "ForeignRegistrar"),
        })
        primary = {
            k: v for k, v in compiled.items()
            if k.startswith(("sample/", "outside/")) and not k.endswith("BundledRegistrar.class")
        }
        meta = "".join(
            f'<meta-data android:name="host.pkg.reg:{c}" android:value="host.pkg.Registrar"/>'
            for c in ("sample.sdk.SdkRegistrar", "sample.sdk.BundledRegistrar", "outside.pkg.ForeignRegistrar")
        )
        manifest = f'<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android"><application><service android:name="host.pkg.RegistryService">{meta}</service></application></manifest>'
        aar = archive({
            "AndroidManifest.xml": manifest,
            "classes.jar": archive(primary),
            "libs/bundled.jar": archive({k: v for k, v in compiled.items() if k.endswith("BundledRegistrar.class")}),
        })
        src, ev = self.add_sdk(
            "sample.reg",
            variants={"standard": {
                "sources": {"sample:sdk": ["1.0"]}, "allOf": ["class:sample.sdk.Api"],
                "initialization": [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Api;->init()V"}],
            }},
            groups=[{"module": "sample:sdk", "namespace": "sample.sdk",
                     "declarations": ["class:sample.sdk.Api", "method:Lsample/sdk/Api;->init()V"],
                     "versions": {"1.0": sha256(aar)}}],
        )
        before = (src.read_bytes(), ev.read_bytes())
        self.put_aar("sample:sdk@1.0", aar)
        prefix = "registrar:host.pkg.RegistryService:host.pkg.Registrar:host.pkg.reg:"
        reg_sig = prefix + "sample.sdk.SdkRegistrar"

        self.assertEqual(self.run_review("prepare", ["sample.reg"], offline=True, startup=True), 0, self.messages.getvalue())
        startup_brief = next((self.work / "startup-jobs").rglob("brief.txt"))
        self.assertIn(reg_sig, startup_brief.read_text(encoding="utf-8"))
        self.assertEqual(self.run_review("prepare", ["sample.reg"], offline=True, startup=False), 0, self.messages.getvalue())
        self.assertNotIn("registrar:", next((self.work / "jobs").rglob("brief.txt")).read_text(encoding="utf-8"))

        resp = startup_brief.with_name("response.yaml")
        s1 = {"sample:sdk": ["1.0"]}
        for route, entry in (
            ("explicit", reg_sig), ("deferred", reg_sig),
            ("automatic", prefix + "sample.sdk.BundledRegistrar"),
            ("automatic", prefix + "outside.pkg.ForeignRegistrar"),
        ):
            with self.subTest(route=route, entry=entry):
                resp.write_text(init_yaml({"route": route, "entryPoint": entry, "sources": s1}), encoding="utf-8")
                self.assertNotEqual(self.run_review("apply", ["sample.reg"], offline=True, startup=True), 0)
                self.assertEqual((src.read_bytes(), ev.read_bytes()), before)

        before_compiled = compile_rules(self.root, {1})
        resp.write_text(init_yaml({"route": "automatic", "entryPoint": reg_sig, "sources": s1}), encoding="utf-8")
        self.assertEqual(self.run_review("apply", ["sample.reg"], offline=True, startup=True), 0, self.messages.getvalue())
        self.assertEqual(yaml.safe_load(src.read_text(encoding="utf-8"))["variants"]["standard"]["initialization"], [
            {"route": "explicit", "entryPoint": "method:Lsample/sdk/Api;->init()V"},
            {"route": "automatic", "entryPoint": reg_sig},
        ])
        self.assertEqual(read_evidence(ev)["sample:sdk@1.0"]["declarations"], [
            "class:sample.sdk.Api", "class:sample.sdk.SdkRegistrar", "method:Lsample/sdk/Api;->init()V", reg_sig,
        ])
        after_compiled = compile_rules(self.root, {1})
        self.assertEqual((after_compiled.payload, after_compiled.legacy_payload), (before_compiled.payload, before_compiled.legacy_payload))


if __name__ == "__main__":
    import unittest
    unittest.main()
