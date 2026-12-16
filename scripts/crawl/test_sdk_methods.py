"""Exercise the same class reader as the production index with a tiny local Android library."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from indexlib.sdk import PinnedAar, inspect_aar, inspect_identity_classes
from sdk_analysis import analyze, artifact_files, brief, ingest, ingest_capabilities
from sdk_startup import ingest_startup
from test_sdk_capability_import import compile_classes
from test_support import FixtureTest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rules"))
from rulelib import RuleError, render_v2_components
from sdk_rules import compile_rules, read_evidence, read_module


def archive(entries):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as output:
        for name, data in entries.items():
            output.writestr(name, data)
    return buffer.getvalue()


class SdkFixture(FixtureTest):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "Api.java"
            source.write_text("""package sample.sdk;
                public class Api {
                    public static boolean init(String key) { return false; }
                    public static void init(int n) {}
                    public static boolean isInitialized() { return false; }
                    public static void start() {}
                    public static void startup() {}
                    public static Api sharedInstance(String key) { return new Api(); }
                    public static Api getDefaultInstance() { return new Api(); }
                    public static Api instanceWithConfig(String key) { return new Api(); }
                    public static Api getOrCreateInstance() { return new Api(); }
                    public void initialize() {}
                    public void onCreate(Api config) {}
                    public interface Client { void start(); }
                    public abstract static class Base { public abstract void configure(); }
                    public static class Impl extends Base implements Client {
                        public void start() {}
                        public void configure() {}
                    }
                    private void initHidden() {}
                    private static void initPrivate() {}
                }
                class Events {}
                class MetricsCore { public void record() {} }
            """)
            subprocess.run(["javac", "-proc:none", "-d", folder, str(source)], check=True)
            cls.jar = archive({f"sample/sdk/{name}.class": (Path(folder) / f"sample/sdk/{name}.class").read_bytes()
                               for name in ("Api", "Api$Client", "Api$Base", "Api$Impl", "MetricsCore", "Events")})
        cls.aar = archive({"AndroidManifest.xml": """<manifest package="sample.sdk"
            xmlns:android="http://schemas.android.com/apk/res/android"><application>
            <service android:name=".Events"/></application></manifest>""", "classes.jar": cls.jar})
        cls.digest = hashlib.sha256(cls.aar).hexdigest()


class SdkMethodTest(SdkFixture):
    def test_given_class_without_startup_methods_when_preparing_then_offers_independent_identity(self):
        self.assertIn("class:sample.sdk.MetricsCore", inspect_aar(self.aar)["declarations"])

    def test_discovery_includes_startup_and_singleton_factories(self):
        facts = inspect_aar(self.aar)["declarations"]
        self.assertIn("method:Lsample/sdk/Api;->startup()V", facts)
        self.assertIn("method:Lsample/sdk/Api;->sharedInstance(Ljava/lang/String;)Lsample/sdk/Api;", facts)
        self.assertIn("method:Lsample/sdk/Api;->getDefaultInstance()Lsample/sdk/Api;", facts)
        self.assertIn("method:Lsample/sdk/Api;->instanceWithConfig(Ljava/lang/String;)Lsample/sdk/Api;", facts)
        self.assertIn("method:Lsample/sdk/Api;->getOrCreateInstance()Lsample/sdk/Api;", facts)

    def test_given_overloads_when_verified_then_only_requested_exact_declarations_are_recorded(self):
        facts = {"class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"}
        self.assertEqual(inspect_aar(self.aar, facts), {"aarSha256": self.digest, "namespace": "sample.sdk", "declarations": sorted(facts)})
        for bad in ["method:Lsample/sdk/Api;->init(I)Z", "method:Lsample/sdk/Api;->initialize()V",
                    "method:Lsample/sdk/Api;->initPrivate()V", "class:sample.sdk.Absent"]:
            with self.assertRaisesRegex(ValueError, "Missing AAR"):
                inspect_aar(self.aar, {bad})

    def test_public_instance_methods_keep_their_dispatch_kind(self):
        expected = {"instance:Lsample/sdk/Api;->onCreate(Lsample/sdk/Api;)V",
                    "instance:Lsample/sdk/Api;->initialize()V", "instance:Lsample/sdk/Api$Client;->start()V",
                    "instance:Lsample/sdk/Api$Base;->configure()V"}
        self.assertTrue(expected.issubset(inspect_aar(self.aar)["declarations"]))
        self.assertEqual(inspect_aar(self.aar, expected)["declarations"], sorted(expected))
        for target in ("instance:Lsample/sdk/Api;->init(I)V", "instance:Lsample/sdk/Api;->initHidden()V",
                       "method:Lsample/sdk/Api$Client;->start()V", "instance:Lsample/sdk/Api;->initialize(I)V"):
            with self.assertRaisesRegex(ValueError, "Missing AAR"):
                inspect_aar(self.aar, {target})

    def test_abstract_startup_needs_a_concrete_override_in_the_same_aar(self):
        with ZipFile(BytesIO(self.jar)) as jar:
            classes = archive({name: jar.read(name) for name in jar.namelist() if "Impl" not in name})
        with ZipFile(BytesIO(self.aar)) as aar:
            raw = archive({"AndroidManifest.xml": aar.read("AndroidManifest.xml"), "classes.jar": classes})
        for target in ("instance:Lsample/sdk/Api$Client;->start()V", "instance:Lsample/sdk/Api$Base;->configure()V"):
            self.assertIn(target, inspect_aar(raw)["declarations"])
            with self.assertRaisesRegex(ValueError, "Missing AAR implementation"):
                inspect_aar(raw, {target})

    def test_public_constructors_discover_and_verify_exact_visibility_owner_overloads_and_synthetic_defaults(self):
        compiled = compile_classes({
            "android/content/Context.java": "package android.content; public class Context {}",
            "kotlin/jvm/internal/DefaultConstructorMarker.java": (
                "package kotlin.jvm.internal; public final class DefaultConstructorMarker {}"
            ),
            "sample/sdk/Api.java": """package sample.sdk;
                import android.content.Context;
                import kotlin.jvm.internal.DefaultConstructorMarker;
                public class Api {
                    public static class Tracker {
                        public Tracker() {}
                        public Tracker(Context context) {}
                        public <T> Tracker(T token, int id) {}
                        protected Tracker(boolean flag) {}
                        Tracker(long id) {}
                        private Tracker(double score) {}
                        public Tracker(String key, int mask, DefaultConstructorMarker marker) {}
                    }
                    public abstract static class AbstractTracker {
                        public AbstractTracker(String key) {}
                    }
                    public static class ConcreteTracker extends AbstractTracker {
                        public ConcreteTracker(String key) { super(key); }
                    }
                }
                class HiddenTracker { public HiddenTracker(String key) {} }
            """,
        })
        jar = archive({k: v for k, v in compiled.items() if k.startswith("sample/")})
        raw = archive({
            "AndroidManifest.xml": '<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>',
            "classes.jar": jar,
        })
        with patch("indexlib.sdk.MAX_IDENTITY_HINTS", 0):
            discovered = inspect_aar(raw)["declarations"]
        self.assertIn("constructor:Lsample/sdk/Api$Tracker;-><init>(Landroid/content/Context;)V", discovered)
        self.assertNotIn("constructor:Lsample/sdk/Api$Tracker;-><init>()V", discovered)
        self.assertNotIn(
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Ljava/lang/String;ILkotlin/jvm/internal/DefaultConstructorMarker;)V",
            discovered,
        )
        valid = {
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Landroid/content/Context;)V",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Ljava/lang/Object;I)V",
            "constructor:Lsample/sdk/Api$ConcreteTracker;-><init>(Ljava/lang/String;)V",
        }
        self.assertEqual(inspect_aar(raw, valid)["declarations"], sorted(valid))
        for bad in (
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Z)V",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(J)V",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(D)V",
            "constructor:Lsample/sdk/HiddenTracker;-><init>(Ljava/lang/String;)V",
            "constructor:Lsample/sdk/Api$AbstractTracker;-><init>(Ljava/lang/String;)V",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Ljava/lang/String;I)V",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Landroid/content/Context;)I",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Landroid/content/Context;)Lsample/sdk/Api$Tracker;",
            "method:Lsample/sdk/Api$Tracker;-><init>(Landroid/content/Context;)V",
            "instance:Lsample/sdk/Api$Tracker;-><init>(Landroid/content/Context;)V",
            "constructor:Lsample/sdk/Api$Tracker;-><init>(Ljava/lang/String;ILkotlin/jvm/internal/DefaultConstructorMarker;)V",
        ):
            with self.subTest(target=bad), self.assertRaises(ValueError):
                inspect_aar(raw, {bad})

    def test_protected_callbacks_discover_and_verify_exact_bytecode_and_owner_rules(self):
        compiled = compile_classes({
            "android/app/Activity.java": "package android.app; public class Activity { protected void onCreate() {} }",
            "host/framework/BasePlugin.java": (
                "package host.framework;"
                "public abstract class BasePlugin<T> {"
                "  protected void onRegistered() {}"
                "  protected void registerPlugin() {}"
                "  protected T createHandle() { return null; }"
                "}"
            ),
            "sample/sdk/PublicPlugin.java": (
                "package sample.sdk;"
                "import host.framework.BasePlugin;"
                "public class PublicPlugin extends BasePlugin<String> {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "  protected void registerPlugin() { active = true; }"
                "  protected void onNetworkInitialize() { active = true; }"
                "  protected void checkAndInitializeSdk() { active = true; }"
                "  protected void onInitialize() { active = true; }"
                "  protected void initializeNetwork() { active = true; }"
                "  protected void emptyHook() {}"
                "  @Override protected String createHandle() { active = true; return \"ok\"; }"
                "  protected static void staticHook() { System.getProperty(\"sdk.active\"); }"
                "  protected native void nativeHook();"
                "  public void publicHook() { active = true; }"
                "  void packageHook() { active = true; }"
                "  private void privateHook() { active = true; }"
                "}"
            ),
            "sample/sdk/PackagePlugin.java": (
                "package sample.sdk;"
                "import host.framework.BasePlugin;"
                "class PackagePlugin extends BasePlugin<Object> {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "  protected void onNetworkInitialize() { active = true; }"
                "}"
            ),
            "sample/sdk/AbstractPlugin.java": (
                "package sample.sdk;"
                "import host.framework.BasePlugin;"
                "public abstract class AbstractPlugin extends BasePlugin<Object> {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "  protected abstract void abstractHook();"
                "}"
            ),
            "sample/sdk/ObjectOwner.java": (
                "package sample.sdk;"
                "public class ObjectOwner {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "}"
            ),
            "sample/sdk/PlatformSub.java": (
                "package sample.sdk;"
                "import android.app.Activity;"
                "public class PlatformSub extends Activity {"
                "  private boolean active;"
                "  protected void onCreate() { active = true; }"
                "}"
            ),
            "android/app/PlatformOwner.java": (
                "package android.app;"
                "import host.framework.BasePlugin;"
                "public class PlatformOwner extends BasePlugin<Object> {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "}"
            ),
            "bundled/pkg/BundledPlugin.java": (
                "package bundled.pkg;"
                "import host.framework.BasePlugin;"
                "public class BundledPlugin extends BasePlugin<Object> {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "}"
            ),
            "sample/sdk/BundledSameNsPlugin.java": (
                "package sample.sdk;"
                "import host.framework.BasePlugin;"
                "public class BundledSameNsPlugin extends BasePlugin<Object> {"
                "  private boolean active;"
                "  protected void onRegistered() { active = true; }"
                "}"
            ),
        })
        primary = {
            k: v for k, v in compiled.items()
            if k.startswith(("sample/", "android/app/PlatformOwner")) and not k.endswith("BundledSameNsPlugin.class")
        }
        bundled = archive({
            k: v for k, v in compiled.items()
            if k.startswith("bundled/") or k.endswith("BundledSameNsPlugin.class")
        })
        raw = archive({
            "AndroidManifest.xml": '<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>',
            "classes.jar": archive(primary),
            "libs/bundled.jar": bundled,
        })
        with patch("indexlib.sdk.MAX_IDENTITY_HINTS", 0):
            discovered = inspect_aar(raw)["declarations"]
        for expected in (
            "protected:Lsample/sdk/PublicPlugin;->registerPlugin()V",
            "protected:Lsample/sdk/PublicPlugin;->onRegistered()V",
            "protected:Lsample/sdk/PublicPlugin;->onNetworkInitialize()V",
            "protected:Lsample/sdk/PublicPlugin;->checkAndInitializeSdk()V",
            "protected:Lsample/sdk/PublicPlugin;->onInitialize()V",
            "protected:Lsample/sdk/PublicPlugin;->initializeNetwork()V",
            "protected:Lsample/sdk/PackagePlugin;->onRegistered()V",
            "protected:Lsample/sdk/PackagePlugin;->onNetworkInitialize()V",
        ):
            self.assertIn(expected, discovered)
        self.assertNotIn("protected:Lsample/sdk/PlatformSub;->onCreate()V", discovered)
        self.assertNotIn("protected:Lsample/sdk/BundledSameNsPlugin;->onRegistered()V", discovered)

        valid = {
            "protected:Lsample/sdk/PublicPlugin;->onRegistered()V",
            "protected:Lsample/sdk/PublicPlugin;->registerPlugin()V",
            "protected:Lsample/sdk/PublicPlugin;->createHandle()Ljava/lang/String;",
            "protected:Lsample/sdk/PackagePlugin;->onRegistered()V",
        }
        self.assertEqual(inspect_aar(raw, valid)["declarations"], sorted(valid))

        for bad in (
            "protected:Lsample/sdk/PublicPlugin;->emptyHook()V",
            "protected:Lsample/sdk/PublicPlugin;->createHandle()Ljava/lang/Object;",  # synthetic bridge
            "protected:Lsample/sdk/PublicPlugin;->staticHook()V",
            "protected:Lsample/sdk/PublicPlugin;->nativeHook()V",
            "protected:Lsample/sdk/PublicPlugin;->publicHook()V",
            "protected:Lsample/sdk/PublicPlugin;->packageHook()V",
            "protected:Lsample/sdk/PublicPlugin;->privateHook()V",
            "protected:Lsample/sdk/PublicPlugin;-><init>()V",
            "protected:Lsample/sdk/PublicPlugin;-><clinit>()V",
            "protected:Lsample/sdk/PublicPlugin;->onRegistered(I)V",
            "protected:Lsample/sdk/AbstractPlugin;->onRegistered()V",
            "protected:Lsample/sdk/AbstractPlugin;->abstractHook()V",
            "protected:Lsample/sdk/ObjectOwner;->onRegistered()V",
            "protected:Lsample/sdk/PlatformSub;->onCreate()V",
            "protected:Landroid/app/PlatformOwner;->onRegistered()V",
            "protected:Lbundled/pkg/BundledPlugin;->onRegistered()V",
            "protected:Lsample/sdk/BundledSameNsPlugin;->onRegistered()V",
        ):
            with self.subTest(target=bad), self.assertRaises(ValueError):
                inspect_aar(raw, {bad})

    def test_registrar_discovery_and_verification_enforces_manifest_and_class_rules(self):
        def reg_src(pkg, cls, iface="Registrar", mod="", ctor=None, body="private int n; public Object get() { n += 1; return this; }"):
            c = f"public {cls}() {{}}" if ctor is None else ctor
            return f"package {pkg}; import host.pkg.{iface}; public {mod} class {cls} implements {iface} {{ {c} {body} }}"

        compiled = compile_classes({
            "host/pkg/Registrar.java": "package host.pkg; public interface Registrar { Object get(); }",
            "host/pkg/OtherIface.java": "package host.pkg; public interface OtherIface { Object get(); }",
            "sample/sdk/DirectReg.java": reg_src("sample.sdk", "DirectReg"),
            "sample/sdk/PrefixedReg.java": reg_src("sample.sdk", "PrefixedReg"),
            "sample/sdk/TrivialReg.java": reg_src("sample.sdk", "TrivialReg", body="public Object get() { return null; }"),
            "sample/sdk/NoZeroArgReg.java": reg_src("sample.sdk", "NoZeroArgReg", ctor="public NoZeroArgReg(int x) {}"),
            "sample/sdk/AbstractReg.java": reg_src("sample.sdk", "AbstractReg", mod="abstract"),
            "sample/sdk/WrongIfaceReg.java": reg_src("sample.sdk", "WrongIfaceReg", iface="OtherIface"),
            "sample/sdk/IndirectReg.java": "package sample.sdk; public class IndirectReg extends DirectReg {}",
            "sample/sdk/UnlistedReg.java": reg_src("sample.sdk", "UnlistedReg"),
            "sample/sdk/BundledReg.java": reg_src("sample.sdk", "BundledReg"),
            "android/app/PlatformReg.java": reg_src("android.app", "PlatformReg"),
        })
        primary = {
            k: v for k, v in compiled.items()
            if k.startswith(("sample/", "android/app/PlatformReg")) and not k.endswith("BundledReg.class")
        }
        bundled = archive({k: v for k, v in compiled.items() if k.endswith("BundledReg.class")})
        reg_meta = "".join(
            f'<meta-data android:name="host.pkg.reg:{cls}" android:value="host.pkg.Registrar"/>'
            for cls in (
                "sample.sdk.PrefixedReg", "sample.sdk.TrivialReg", "sample.sdk.NoZeroArgReg",
                "sample.sdk.AbstractReg", "sample.sdk.WrongIfaceReg", "sample.sdk.IndirectReg",
                "sample.sdk.MissingReg", "sample.sdk.BundledReg", "android.app.PlatformReg",
            )
        )
        manifest = f"""<manifest package="sample.sdk"
            xmlns:android="http://schemas.android.com/apk/res/android"
            xmlns:tools="http://schemas.android.com/tools">
          <application>
            <service android:name=".LocalHostService">
              <meta-data android:name="sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
            </service>
            <service android:name="host.pkg.RegistryService">
              {reg_meta}
              <meta-data android:name="host.pkg.reg:sample.sdk.DirectReg" android:value="host.pkg.Registrar" tools:node="remove"/>
              <meta-data android:name="host.pkg.ambig:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
              <meta-data android:name="host.pkg.ambig:sample.sdk.DirectReg" android:value="host.pkg.OtherIface"/>
              <meta-data android:name="host.pkg.missing:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
              <meta-data android:name="host.pkg.missing:sample.sdk.DirectReg"/>
              <meta-data android:name="host.pkg.res:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
              <meta-data android:name="host.pkg.res:sample.sdk.DirectReg" android:resource="@string/r"/>
              <meta-data android:name="host.pkg.both:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
              <meta-data android:name="host.pkg.both:sample.sdk.DirectReg" android:value="host.pkg.Registrar" android:resource="@string/r"/>
              <meta-data android:name="host.pkg.onlyboth:sample.sdk.DirectReg" android:value="host.pkg.Registrar" android:resource="@string/r"/>
            </service>
            <service android:name="host.pkg.DisabledService" android:enabled="false">
              <meta-data android:name="host.pkg.reg:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
            </service>
            <service android:name="host.pkg.RemovedService" tools:node="remove">
              <meta-data android:name="host.pkg.reg:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
            </service>
          </application>
          <application android:enabled="false">
            <service android:name="host.pkg.DisabledAppService">
              <meta-data android:name="host.pkg.reg:sample.sdk.DirectReg" android:value="host.pkg.Registrar"/>
            </service>
          </application>
        </manifest>"""
        raw = archive({"AndroidManifest.xml": manifest, "classes.jar": archive(primary), "libs/bundled.jar": bundled})
        direct_sig = "registrar:sample.sdk.LocalHostService:host.pkg.Registrar:sample.sdk.DirectReg"
        prefixed_sig = "registrar:host.pkg.RegistryService:host.pkg.Registrar:host.pkg.reg:sample.sdk.PrefixedReg"
        with patch("indexlib.sdk.MAX_IDENTITY_HINTS", 0):
            discovered = [d for d in inspect_aar(raw)["declarations"] if d.startswith("registrar:")]
        self.assertEqual(discovered, sorted([direct_sig, prefixed_sig]))
        self.assertEqual(inspect_aar(raw, {direct_sig, prefixed_sig})["declarations"], sorted([direct_sig, prefixed_sig]))
        svc = "registrar:host.pkg.RegistryService:host.pkg.Registrar:"
        for bad in (
            *(svc + f"host.pkg.reg:{cls}" for cls in (
                "sample.sdk.UnlistedReg", "sample.sdk.MissingReg", "sample.sdk.TrivialReg",
                "sample.sdk.NoZeroArgReg", "sample.sdk.AbstractReg", "sample.sdk.WrongIfaceReg",
                "sample.sdk.IndirectReg", "sample.sdk.BundledReg", "android.app.PlatformReg",
                "sample.sdk.DirectReg",
            )),
            *(svc + f"host.pkg.{k}:sample.sdk.DirectReg" for k in ("ambig", "missing", "res", "both", "onlyboth")),
            "registrar:host.pkg.DisabledService:host.pkg.Registrar:host.pkg.reg:sample.sdk.DirectReg",
            "registrar:host.pkg.RemovedService:host.pkg.Registrar:host.pkg.reg:sample.sdk.DirectReg",
            "registrar:host.pkg.DisabledAppService:host.pkg.Registrar:host.pkg.reg:sample.sdk.DirectReg",
        ):
            with self.subTest(target=bad), self.assertRaises(ValueError):
                inspect_aar(raw, {bad})

    def test_component_ownership_requires_a_shipped_class_in_the_same_release(self):
        xml = """<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android">
            <application><service android:name=".Events"/><service android:name=".Missing"/></application></manifest>"""
        raw = archive({"AndroidManifest.xml": xml, "classes.jar": self.jar})
        report = inspect_aar(raw, {"class:sample.sdk.Api"}, {"sample.sdk.Events", "sample.sdk.Missing", "sample.sdk.Api"})
        self.assertEqual(report["components"], ["component:service:sample.sdk.Events"])
        self.assertEqual(report["declarations"], ["class:sample.sdk.Api"])

    def test_cross_package_declarations_must_come_from_the_primary_jar(self):
        manifest = """<manifest package="sample.main" xmlns:android="http://schemas.android.com/apk/res/android">
            <application><service android:name="sample.sdk.Events"/></application></manifest>"""
        target = "method:Lsample/sdk/Api;->init(I)V"
        component = "sample.sdk.Events"
        primary = archive({"AndroidManifest.xml": manifest, "classes.jar": self.jar})
        report = inspect_aar(primary, {target}, {component})
        self.assertEqual(report["declarations"], [target])
        self.assertEqual(report["components"], ["component:service:" + component])
        dependency = archive({"AndroidManifest.xml": manifest, "libs/api.jar": self.jar})
        with self.assertRaisesRegex(ValueError, "Missing AAR declarations"):
            inspect_aar(dependency, {target})
        self.assertNotIn("components", inspect_aar(dependency, set(), {component}))

    def test_component_class_must_match_its_jar_path(self):
        with ZipFile(BytesIO(self.jar)) as jar:
            body = jar.read("sample/sdk/Api.class")
        fake = archive({"sample/sdk/Api.class": body, "sample/sdk/Events.class": body})
        with ZipFile(BytesIO(self.aar)) as aar:
            raw = archive({"AndroidManifest.xml": aar.read("AndroidManifest.xml"), "classes.jar": fake})
        with self.assertRaisesRegex(ValueError, "JAR path"):
            inspect_aar(raw, {"class:sample.sdk.Api"}, {"sample.sdk.Events"})

    def test_given_disabled_provider_when_verifying_then_only_component_ownership_is_allowed(self):
        xml = """<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android">
            <application><provider android:name=".Api" android:enabled="false"/></application></manifest>"""
        raw = archive({"AndroidManifest.xml": xml, "classes.jar": self.jar})
        target = "component:provider:sample.sdk.Api"
        report = inspect_aar(raw, {"class:sample.sdk.MetricsCore"}, {"sample.sdk.Api"})
        self.assertEqual(report["components"], [target])
        with self.assertRaisesRegex(ValueError, "Disabled automatic provider"):
            inspect_aar(raw, {"class:sample.sdk.Api", target})

    def test_given_nested_jar_when_preparing_then_reports_initializer_and_expands_relative_provider(self):
        manifest = """<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android">
            <application><provider android:name="androidx.startup.InitializationProvider">
                <meta-data android:name="sample.Auto" android:value="@string/androidx_startup"/>
                <meta-data xmlns:tools="http://schemas.android.com/tools" tools:node="remove"
                    android:name="sample.Gone" android:value="androidx.startup"/>
                <meta-data android:name="sample.Other" android:value="unrelated"/>
            </provider><provider android:name=".Bridge"/></application></manifest>"""
        raw = archive({"AndroidManifest.xml": manifest, "libs/api.jar": self.jar})
        facts = inspect_aar(raw)["declarations"]
        self.assertIn("component:provider:sample.sdk.Bridge", facts)
        self.assertIn("initializer:sample.Auto", facts)
        self.assertNotIn("initializer:sample.Other", facts)
        self.assertNotIn("initializer:sample.Gone", facts)
        self.assertIn("method:Lsample/sdk/Api;->init(Ljava/lang/String;)Z", facts)

    def test_repeated_import_preserves_module_order_and_version_gaps(self):
        self.write_rule(1, ["sample.sdk"])
        path = self.root / "fixture.aar"
        path.write_bytes(self.aar)
        answer = """id: sample.metrics
name: Example
category: analytics
variants:
  current:
    sources: {"sample:sdk": ["1.2"], "sample:sdk-ktx": ["1.0"]}
    allOf: ["class:sample.sdk.Api"]
  original:
    sources: {"sample:sdk": ["1.0"]}
    allOf: ["class:sample.sdk.MetricsCore"]
"""
        files = dict.fromkeys(["sample:sdk@1.0", "sample:sdk@1.2", "sample:sdk-ktx@1.0"], path)
        source, proof = ingest(self.root, answer, files)
        saved = (self.root / source).read_bytes()
        ingest(self.root, answer, files)
        self.assertEqual((self.root / source).read_bytes(), saved)
        variants = read_module(self.root / source, {1})["variants"]
        self.assertEqual(variants["current"]["sources"], {"sample:sdk-ktx": ["1.0"], "sample:sdk": ["1.2"]})
        self.assertEqual(variants["original"]["sources"], {"sample:sdk": ["1.0"]})
        self.assertEqual(read_evidence(self.root / proof).keys(), files.keys())
        with self.assertRaisesRegex(ValueError, "exactly the AARs"):
            ingest(self.root, answer, files | {"sample:sdk@1.1": path})

    def test_given_an_analyst_answer_when_recording_then_pins_full_aar_and_checks_sources(self):
        path = self.root / "fixture.aar"
        path.write_bytes(self.aar)
        files = artifact_files([f"sample:sdk@1={path}"])
        data = self.root / "data/rules"
        data.mkdir(parents=True, exist_ok=True)
        (data / "base.yaml").write_text('id: 1\nkeywords: [sample.sdk]\ni18n: {en: {name: Example}}\n')
        answer = self.root / "response.yaml"
        answer.write_text("""id: sample.metrics
name: Example
category: analytics
v2RuleId: 1
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
    initialization:
      - route: explicit
        entryPoint: 'method:Lsample/sdk/Api;->init(I)V'
components:
  sample.sdk.Events:
    recommendToBlock: false
    i18n:
      en: {description: Upload service}
      zh-CN: {description: 上传服务}
""")
        self.assertIn(self.digest, brief(self.root, files))
        agent = [sys.executable, "-c",
                 "import sys; assert 'sample.sdk.Events' in sys.stdin.read(); print(open(sys.argv[1]).read())",
                 str(answer)]
        paths = analyze(self.root, files, agent=agent)
        saved = [(self.root / p).read_bytes() for p in paths]
        legacy = answer.read_text().replace("default:", 'default:\n    sources: ["sample:sdk@1"]')
        ingest(self.root, legacy, files)
        self.assertEqual([(self.root / p).read_bytes() for p in paths], saved)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ingest(self.root, legacy.replace('["sample:sdk@1"]', '["sample:sdk@1", "sample:sdk@1"]'), files)
        self.assertEqual(read_evidence(self.root / paths[1])["sample:sdk@1"]["aarSha256"], self.digest)
        analyze(self.root, files, response=answer)
        self.assertEqual([(self.root / p).read_bytes() for p in paths], saved)
        self.assertFalse((self.root / "data/components/sample/sdk/Events.yaml").exists())
        result = compile_rules(self.root, {1})
        self.assertEqual(json.loads(result.payload)["rules"][0]["components"], ["component:service:sample.sdk.Events"])
        row, = render_v2_components(result.merge_components([]), [], result.links)
        self.assertEqual((row["sdkRuleId"], row["i18n"]["zh-CN"]["description"]), (1, "上传服务"))
        with self.assertRaisesRegex(ValueError, "component declarations"):
            ingest(self.root, answer.read_text().replace(".Events:", ".Missing:"), files)
        self.assertEqual([(self.root / p).read_bytes() for p in paths], saved)
        with self.assertRaisesRegex(ValueError, "Missing AAR"):
            ingest(self.root, answer.read_text().replace("init(I)V", "missing()V"), files)
        with self.assertRaisesRegex(ValueError, "new variant"):
            ingest(self.root, answer.read_text().replace("explicit", "deferred"), {"sample:sdk@2": path})
        self.assertEqual([(self.root / p).read_bytes() for p in paths], saved)
        ingest(self.root, answer.read_text().split("components:")[0], {"sample:sdk@2": path})
        group, = json.loads((self.root / paths[1]).read_bytes())["groups"]
        self.assertEqual(group["versions"], {"1": self.digest, "2": self.digest})

        # A later release can keep its identity but replace its startup API.
        newer = answer.read_text().replace("default:", "modern:").replace("init(I)V", "start()V")
        ingest(self.root, newer, {"sample:sdk@3": path})
        variants = json.loads(compile_rules(self.root, {1}).payload)["rules"][0]["variants"]
        self.assertEqual(variants["default"]["allOf"], variants["modern"]["allOf"])
        groups = json.loads((self.root / paths[1]).read_bytes())["groups"]
        self.assertEqual([list(g["versions"]) for g in groups], [["1", "2"], ["3"]])
        saved_variants = read_module(self.root / paths[0], {1})["variants"]
        self.assertEqual(saved_variants["default"]["sources"], {"sample:sdk": ["1", "2"]})
        self.assertEqual(saved_variants["modern"]["sources"], {"sample:sdk": ["3"]})
        records = read_evidence(self.root / paths[1])
        self.assertEqual(records["sample:sdk@1"]["declarations"],
                         ["class:sample.sdk.MetricsCore", "method:Lsample/sdk/Api;->init(I)V"])
        self.assertEqual(records["sample:sdk@3"]["declarations"],
                         ["class:sample.sdk.MetricsCore", "method:Lsample/sdk/Api;->start()V"])

    def test_given_an_incorrect_class_path_when_verifying_then_rejects_the_declaration(self):
        with ZipFile(BytesIO(self.jar)) as jar:
            fake = archive({"sample/sdk/Fake.class": jar.read("sample/sdk/Api.class")})
        with self.assertRaisesRegex(ValueError, "JAR path"):
            inspect_aar(archive({"AndroidManifest.xml": "<manifest/>", "classes.jar": fake}), {"class:sample.sdk.Fake"})

    def test_given_duplicate_classes_when_reading_then_rejects_ambiguous_inputs(self):
        raw = archive({"AndroidManifest.xml": "<manifest/>", "classes.jar": self.jar, "libs/again.jar": self.jar})
        with self.assertRaisesRegex(ValueError, "Duplicate SDK class"):
            inspect_aar(raw)

    def test_pinned_aar_inspects_oversized_archive_and_enforces_verification_and_limits(self):
        with ZipFile(BytesIO(self.aar)) as aar:
            big_raw = archive({
                "AndroidManifest.xml": aar.read("AndroidManifest.xml"),
                "classes.jar": aar.read("classes.jar"),
                "jni/arm64-v8a/libnative.so": b"ELF" + bytes(range(256)) * 16,
            })
        big_digest = hashlib.sha256(big_raw).hexdigest()
        expected = inspect_aar(big_raw, {"class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"}, {"sample.sdk.Events"})
        path = self.root / "oversized.aar"
        path.write_bytes(big_raw)
        st = os.stat(path)
        pinned = PinnedAar(path, big_digest, len(big_raw), st.st_dev, st.st_ino)
        threshold = len(self.aar) + 64
        self.assertGreater(len(big_raw), threshold)

        with patch("indexlib.sdk.MAX_AAR", threshold):
            with self.assertRaisesRegex(ValueError, "Oversized AAR"):
                inspect_aar(big_raw)
            with self.assertRaises(TypeError):
                inspect_aar(path)
            self.assertEqual(
                inspect_aar(pinned, {"class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"}, {"sample.sdk.Events"}),
                expected,
            )
            self.assertEqual(inspect_aar(self.aar)["aarSha256"], self.digest)

        with patch("indexlib.sdk.MAX_CONTENT", 16):
            with self.assertRaisesRegex(ValueError, "exceeds size limit"):
                inspect_aar(pinned)

        for bad_args in (
            (Path("relative.aar"), big_digest, len(big_raw)),
            (self.root / ".." / "oversized.aar", big_digest, len(big_raw)),
            (path, "not-a-sha256", len(big_raw)),
            (path, big_digest, -1),
            (path, big_digest, len(big_raw), st.st_dev, None),
        ):
            with self.assertRaises(ValueError):
                PinnedAar(*bad_args)

        # In-place same-size byte mutation fails digest verification.
        mutated = bytearray(big_raw)
        mutated[-1] ^= 0xFF
        path.write_bytes(bytes(mutated))
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            inspect_aar(pinned)

        # Size change fails before reading zip contents.
        path.write_bytes(big_raw + b"x")
        with self.assertRaisesRegex(ValueError, "size changed"):
            inspect_aar(pinned)

        # Replacing the file with a new inode fails even when bytes match.
        replacement = self.root / "replacement.aar"
        replacement.write_bytes(big_raw)
        replacement.replace(path)
        with self.assertRaisesRegex(ValueError, "replaced"):
            inspect_aar(pinned)

        # Symlink swap is refused via O_NOFOLLOW.
        target = self.root / "target.aar"
        target.write_bytes(big_raw)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises(OSError):
            inspect_aar(PinnedAar(path, big_digest, len(big_raw)))


class ReviewedIdentityClassTest(FixtureTest):
    @classmethod
    def setUpClass(cls):
        compiled = compile_classes({
            "com/vendor/mobile/Analytics.java": (
                "package com.vendor.mobile;"
                "public class Analytics {"
                "  private Analytics() {}"
                "  public static void registerExtension() { System.getProperty(\"analytics\"); }"
                "}"
            ),
            "com/vendor/mobile/AnalyticsV2.java": (
                "package com.vendor.mobile;"
                "public class AnalyticsV2 {"
                "  public static void registerExtension() { System.getProperty(\"analytics.v2\"); }"
                "}"
            ),
            "com/vendor/mobile/analytics/LocalApi.java": (
                "package com.vendor.mobile.analytics;"
                "public class LocalApi {"
                "  public static void init() { System.getProperty(\"local\"); }"
                "}"
            ),
            "com/vendor/mobile/PackageOnly.java": (
                "package com.vendor.mobile;"
                "class PackageOnly { public static void run() { System.getProperty(\"x\"); } }"
            ),
            "com/vendor/mobile/AbstractApi.java": (
                "package com.vendor.mobile;"
                "public abstract class AbstractApi { public static void run() { System.getProperty(\"x\"); } }"
            ),
            "com/vendor/mobile/IfaceApi.java": (
                "package com.vendor.mobile;"
                "public interface IfaceApi { void run(); }"
            ),
            "com/vendor/mobile/EnumApi.java": (
                "package com.vendor.mobile;"
                "public enum EnumApi { A; public void run() { System.getProperty(\"x\"); } }"
            ),
            "com/vendor/mobile/AnnoApi.java": (
                "package com.vendor.mobile;"
                "public @interface AnnoApi {}"
            ),
            "com/vendor/mobile/EmptyApi.java": (
                "package com.vendor.mobile;"
                "public class EmptyApi {}"
            ),
            "com/vendor/mobile/StubApi.java": (
                "package com.vendor.mobile;"
                "public class StubApi {"
                "  public static void noop() {}"
                "  public static boolean nope() { return false; }"
                "  public static String ver() { return \"1.0\"; }"
                "  public static int num() { return 42; }"
                "  private static void hiddenWork() { System.getProperty(\"x\"); }"
                "}"
            ),
            "com/vendor/mobile/BundledOnly.java": (
                "package com.vendor.mobile;"
                "public class BundledOnly { public static void run() { System.getProperty(\"x\"); } }"
            ),
        })
        compiled_v2_alt = compile_classes({
            "com/vendor/mobile/Analytics.java": (
                "package com.vendor.mobile;"
                "public class Analytics {"
                "  private Analytics() {}"
                "  public static void registerExtension() { System.getProperty(\"analytics.updated\"); }"
                "}"
            ),
        })

        manifest_ns1 = '<manifest package="com.vendor.mobile.analytics" xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>'
        other_manifest = '<manifest package="com.vendor.mobile" xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>'
        primary_entries = {k: v for k, v in compiled.items() if not k.endswith("BundledOnly.class")}
        bundled_jar = archive({k: v for k, v in compiled.items() if k.endswith("BundledOnly.class")})

        cls.aar_v1 = archive({
            "AndroidManifest.xml": manifest_ns1,
            "classes.jar": archive(primary_entries),
            "libs/bundled.jar": bundled_jar,
        })
        cls.aar_v1_same_cls = archive({
            "AndroidManifest.xml": manifest_ns1,
            "classes.jar": archive(primary_entries),
            "libs/bundled.jar": bundled_jar,
            "R.txt": "int id a 0x1\n",
        })
        alt_primary = dict(primary_entries)
        alt_primary["com/vendor/mobile/Analytics.class"] = compiled_v2_alt["com/vendor/mobile/Analytics.class"]
        cls.aar_v2_diff_cls = archive({
            "AndroidManifest.xml": manifest_ns1,
            "classes.jar": archive(alt_primary),
        })
        cls.aar_wrong_internal = archive({
            "AndroidManifest.xml": manifest_ns1,
            "classes.jar": archive({
                "com/vendor/mobile/Spoofed.class": compiled["com/vendor/mobile/Analytics.class"],
            }),
        })
        cls.aar_dup_bundled = archive({
            "AndroidManifest.xml": manifest_ns1,
            "classes.jar": archive({"com/vendor/mobile/Analytics.class": compiled["com/vendor/mobile/Analytics.class"]}),
            "libs/dup.jar": archive({"com/vendor/mobile/Analytics.class": compiled["com/vendor/mobile/Analytics.class"]}),
        })
        cls.aar_other = archive({
            "AndroidManifest.xml": other_manifest,
            "classes.jar": archive({
                "com/vendor/mobile/Analytics.class": compiled["com/vendor/mobile/Analytics.class"],
                "com/vendor/mobile/AnalyticsV2.class": compiled["com/vendor/mobile/AnalyticsV2.class"],
            }),
        })
        cls.sha_v1 = hashlib.sha256(compiled["com/vendor/mobile/Analytics.class"]).hexdigest()
        cls.sha_v2 = hashlib.sha256(compiled_v2_alt["com/vendor/mobile/Analytics.class"]).hexdigest()

    @staticmethod
    def make_answer(all_of="class:com.vendor.mobile.Analytics", *, sdk_id="vendor.analytics",
                    variant_key="standard", extra_packages=None, init=None, extra_top=""):
        lines = [f"id: {sdk_id}", "name: Vendor Analytics", "category: analytics"]
        if extra_packages:
            lines.append("additionalPackages: " + json.dumps(list(extra_packages)))
        if extra_top:
            lines.append(extra_top)
        lines.append("variants:")
        lines.append(f"  {variant_key}:")
        lines.append(f"    allOf: [{json.dumps(all_of)}]")
        if init:
            lines.append("    initialization:")
            for route, target in init:
                lines.append(f"      - route: {route}")
                lines.append(f"        entryPoint: {json.dumps(target)}")
        return "\n".join(lines) + "\n"

    def write_aars(self):
        self.write_rule(1, ["com.vendor.mobile"])
        paths = {}
        for name, data in (
            ("v1", self.aar_v1),
            ("v1_same", self.aar_v1_same_cls),
            ("v2_diff", self.aar_v2_diff_cls),
            ("other", self.aar_other),
        ):
            path = self.root / f"{name}.aar"
            path.write_bytes(data)
            paths[name] = path
        return paths

    def test_identity_class_bytecode_inspection(self):
        self.assertNotEqual(self.sha_v1, self.sha_v2)
        self.assertEqual(
            inspect_identity_classes(self.aar_v1, ("com.vendor.mobile.Analytics",)),
            {"com.vendor.mobile.Analytics": self.sha_v1},
        )
        cases = (
            (self.aar_v1, "com.vendor.mobile.BundledOnly", "bundled libs"),
            (self.aar_v1, "com.vendor.mobile.Missing", "Missing primary identity class"),
            (self.aar_v1, "com.vendor.mobile.PackageOnly", "public and concrete"),
            (self.aar_v1, "com.vendor.mobile.AbstractApi", "public and concrete"),
            (self.aar_v1, "com.vendor.mobile.IfaceApi", "public and concrete"),
            (self.aar_v1, "com.vendor.mobile.EnumApi", "public and concrete"),
            (self.aar_v1, "com.vendor.mobile.AnnoApi", "public and concrete"),
            (self.aar_v1, "com.vendor.mobile.EmptyApi", "non-trivial public method"),
            (self.aar_v1, "com.vendor.mobile.StubApi", "non-trivial public method"),
            (self.aar_wrong_internal, "com.vendor.mobile.Spoofed", "JAR path"),
            (self.aar_dup_bundled, "com.vendor.mobile.Analytics", "Duplicate SDK class"),
        )
        for aar, cls_name, pattern in cases:
            with self.subTest(cls=cls_name, pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                inspect_identity_classes(aar, (cls_name,))

    def test_identity_class_ingest_rejections(self):
        p_v1 = self.write_aars()["v1"]
        bad_ingests = [
            ("missing approval", self.make_answer(), (), RuleError, "outside SDK namespace"),
            ("additionalPackages alone", self.make_answer(extra_packages=["com.vendor.mobile"]), (), RuleError, "outside SDK namespace"),
            ("wrong arg type str", self.make_answer(), "com.vendor.mobile.Analytics", RuleError, "expected reviewed identity class names"),
            ("duplicate approval", self.make_answer(), ("com.vendor.mobile.Analytics", "com.vendor.mobile.Analytics"), RuleError, "duplicate reviewed identity class"),
            ("extra unused approval", self.make_answer(), ("com.vendor.mobile.Analytics", "com.vendor.mobile.AnalyticsV2"), RuleError, "unused reviewed identity classes"),
            ("in-namespace approval", self.make_answer("class:com.vendor.mobile.analytics.LocalApi"), ("com.vendor.mobile.analytics.LocalApi",), RuleError, "unused reviewed identity classes"),
            ("bundled only", self.make_answer("class:com.vendor.mobile.BundledOnly"), ("com.vendor.mobile.BundledOnly",), ValueError, "Missing AAR declarations|bundled libs"),
            ("platform class", self.make_answer("class:androidx.vendor.PlatformApi"), ("androidx.vendor.PlatformApi",), RuleError, "invalid reviewed identity class"),
            ("nonpublic class", self.make_answer("class:com.vendor.mobile.PackageOnly"), ("com.vendor.mobile.PackageOnly",), ValueError, "public and concrete"),
            ("stub class", self.make_answer("class:com.vendor.mobile.StubApi"), ("com.vendor.mobile.StubApi",), ValueError, "non-trivial public method"),
            ("generated BuildConfig", self.make_answer("class:com.vendor.mobile.BuildConfig"), ("com.vendor.mobile.BuildConfig",), RuleError, "invalid reviewed identity class"),
            ("generated R$id", self.make_answer("class:com.vendor.mobile.R$id"), ("com.vendor.mobile.R$id",), RuleError, "invalid reviewed identity class"),
            ("generated databinding", self.make_answer("class:com.vendor.mobile.databinding.MainBinding"), ("com.vendor.mobile.databinding.MainBinding",), RuleError, "invalid reviewed identity class"),
            ("anonymous class", self.make_answer("class:com.vendor.mobile.AnonHost$1"), ("com.vendor.mobile.AnonHost$1",), RuleError, "invalid reviewed identity class"),
            ("YAML cannot supply identityClasses", self.make_answer(extra_top='identityClasses: {"com.vendor.mobile.Analytics": "' + self.sha_v1 + '"}'), ("com.vendor.mobile.Analytics",), RuleError, "unexpected"),
            ("startup still needs additionalPackages", self.make_answer(init=[("explicit", "method:Lcom/vendor/mobile/Analytics;->registerExtension()V")]), ("com.vendor.mobile.Analytics",), RuleError, "outside SDK namespace"),
            ("unused additionalPackages with identity alone", self.make_answer(extra_packages=["com.vendor.mobile"]), ("com.vendor.mobile.Analytics",), RuleError, "unused additional packages"),
        ]
        for label, ans, approved, exc_type, pattern in bad_ingests:
            with self.subTest(case=label), self.assertRaisesRegex(exc_type, pattern):
                ingest(self.root, ans, {"com.vendor:analytics@1.0": p_v1}, reviewed_identity_classes=approved)
            self.assertFalse((self.root / "data/sdks/vendor.analytics.yaml").exists())
            self.assertFalse((self.root / "evidence/sdks/vendor.analytics.json").exists())

    def test_identity_class_ingest_round_trip_and_reingest(self):
        aars = self.write_aars()
        p_v1, p_v1_same, p_v2_diff, p_other = aars["v1"], aars["v1_same"], aars["v2_diff"], aars["other"]

        # Happy path: reviewed identity alone without additionalPackages.
        source, proof = ingest(
            self.root,
            self.make_answer(),
            {"com.vendor:analytics@1.0": p_v1},
            reviewed_identity_classes=("com.vendor.mobile.Analytics",),
        )
        saved_mod = read_module(self.root / source, {1})
        self.assertNotIn("additionalPackages", saved_mod)
        recs = read_evidence(self.root / proof)
        self.assertEqual(recs["com.vendor:analytics@1.0"]["identityClasses"], {"com.vendor.mobile.Analytics": self.sha_v1})
        compiled_v1 = compile_rules(self.root, {1})
        self.assertNotIn(b"identityClasses", compiled_v1.payload)
        self.assertNotIn(b"identityClasses", compiled_v1.legacy_payload)
        self.assertEqual(
            json.loads(compiled_v1.payload),
            {"rules": [{
                "id": "vendor.analytics",
                "name": "Vendor Analytics",
                "category": "analytics",
                "variants": {"standard": {"allOf": ["class:com.vendor.mobile.Analytics"]}},
            }]},
        )

        # Unreviewed new release is NOT auto-authorized, even with identical AAR bytes.
        before_snap = (self.root / source).read_bytes(), (self.root / proof).read_bytes()
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            ingest(self.root, self.make_answer(), {"com.vendor:analytics@1.1": p_v1})
        self.assertEqual(((self.root / source).read_bytes(), (self.root / proof).read_bytes()), before_snap)

        # Explicitly reviewed new releases keep prior evidence and group naturally by identityClasses hash.
        ingest(
            self.root,
            self.make_answer(),
            {"com.vendor:analytics@1.1": p_v1_same, "com.vendor:analytics@2.0": p_v2_diff},
            reviewed_identity_classes=("com.vendor.mobile.Analytics",),
        )
        groups = json.loads((self.root / proof).read_text())["groups"]
        self.assertEqual([sorted(g["versions"]) for g in groups], [["1.0", "1.1"], ["2.0"]])
        self.assertEqual(groups[0]["identityClasses"], {"com.vendor.mobile.Analytics": self.sha_v1})
        self.assertEqual(groups[1]["identityClasses"], {"com.vendor.mobile.Analytics": self.sha_v2})

        # Updating with an in-namespace new release retains and verifies prior exceptional evidence without needing new approval.
        ingest(
            self.root,
            self.make_answer("class:com.vendor.mobile.analytics.LocalApi", variant_key="modern"),
            {"com.vendor:analytics@3.0": p_v1},
        )
        recs = read_evidence(self.root / proof)
        self.assertEqual(recs["com.vendor:analytics@1.0"]["identityClasses"], {"com.vendor.mobile.Analytics": self.sha_v1})
        self.assertNotIn("identityClasses", recs["com.vendor:analytics@3.0"])

        # Capability and startup backfill preserve prior identityClasses and still require exact additionalPackages for outside facts.
        all_files = {
            "com.vendor:analytics@1.0": p_v1,
            "com.vendor:analytics@1.1": p_v1_same,
            "com.vendor:analytics@2.0": p_v2_diff,
            "com.vendor:analytics@3.0": p_v1,
        }
        outside_cap = [{
            "kind": "behavior-analytics",
            "allOf": ["class:com.vendor.mobile.Analytics"],
            "paths": [[
                "Lcom/vendor/mobile/Analytics;->registerExtension()V",
                "Ljava/lang/System;->getProperty(Ljava/lang/String;)Ljava/lang/String;",
            ]],
        }]
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            ingest_capabilities(self.root, "vendor.analytics", outside_cap, all_files)
        ingest_capabilities(
            self.root, "vendor.analytics", outside_cap, all_files,
            approved_packages=("com.vendor.mobile",),
        )
        ingest_startup(
            self.root,
            "vendor.analytics",
            [{
                "route": "explicit",
                "entryPoint": "method:Lcom/vendor/mobile/Analytics;->registerExtension()V",
                "sources": {"com.vendor:analytics": ["1.0"]},
            }],
            all_files,
        )
        recs = read_evidence(self.root / proof)
        self.assertEqual(recs["com.vendor:analytics@1.0"]["identityClasses"], {"com.vendor.mobile.Analytics": self.sha_v1})
        compile_rules(self.root, {1})

        # Another SDK cannot claim the exceptional identity class during ingest.
        other_ans = (
            "id: vendor.peer\nname: Peer\ncategory: analytics\nvariants:\n  standard:\n"
            "    allOf: ['class:com.vendor.mobile.Analytics', 'class:com.vendor.mobile.AnalyticsV2']\n"
        )
        with self.assertRaisesRegex(RuleError, "shared identity class"):
            ingest(self.root, other_ans, {"com.vendor:peer@1.0": p_other})
        self.assertFalse((self.root / "data/sdks/vendor.peer.yaml").exists())

        # Tampered prior identityClasses hash is rejected on re-ingest of that release.
        tampered_text = (self.root / proof).read_text().replace(self.sha_v1, "f" * 64)
        (self.root / proof).write_text(tampered_text)
        with self.assertRaisesRegex(RuleError, "Changed identity class digest"):
            ingest(
                self.root,
                self.make_answer(
                    extra_packages=["com.vendor.mobile"],
                    init=[("explicit", "method:Lcom/vendor/mobile/Analytics;->registerExtension()V")],
                ),
                {"com.vendor:analytics@1.0": p_v1},
            )
