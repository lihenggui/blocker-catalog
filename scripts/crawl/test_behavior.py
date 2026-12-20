"""Fixture-only tests for extracting AAR invocation edges from JVM bytecode."""
import hashlib
import os
import struct
import subprocess
import tempfile
import warnings
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import BadZipFile, ZipFile

from indexlib.behavior import inspect_behavior
from indexlib.sdk import MAX_AAR, PinnedAar, inspect_aar
from test_support import FixtureTest


def archive(entries):
    output = BytesIO()
    with ZipFile(output, "w") as jar:
        for name, data in entries.items():
            jar.writestr(name, data)
    return output.getvalue()


def aar(class_entries, extra=None):
    payload = {"classes.jar": archive(class_entries)}
    if extra:
        payload.update(extra)
    return archive(payload)


def synthetic_class(internal_name: str, methods: list[tuple[str, str]]) -> bytes:
    """Build a minimal JVM class file with the given internal name and empty methods."""
    pool = []

    def add_utf8(text: str) -> int:
        raw = text.encode("utf-8")
        pool.append(struct.pack(">BH", 1, len(raw)) + raw)
        return len(pool)

    def add_class(name: str) -> int:
        idx = add_utf8(name)
        pool.append(struct.pack(">BH", 7, idx))
        return len(pool)

    this_cls = add_class(internal_name)
    super_cls = add_class("java/lang/Object")
    method_entries = [(add_utf8(name), add_utf8(desc)) for name, desc in methods]

    out = bytearray(struct.pack(">IHHH", 0xCAFEBABE, 0, 52, len(pool) + 1))
    for entry in pool:
        out.extend(entry)
    out.extend(struct.pack(">HHHHH", 0x0021, this_cls, super_cls, 0, 0))
    out.extend(struct.pack(">H", len(method_entries)))
    for name_idx, desc_idx in method_entries:
        out.extend(struct.pack(">HHHH", 0x0001, name_idx, desc_idx, 0))
    out.extend(struct.pack(">H", 0))
    return bytes(out)


class BehaviorTest(FixtureTest):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Behavior.java"
            source.write_text("""package sample.behavior;
                import java.util.function.Consumer;
                interface Sink { void emit(String value); }
                abstract class Base { abstract void stub(); }
                public class Behavior extends Base implements Sink {
                    static { Helper.send("clinit"); }
                    public Behavior(String tag) { Helper.send(tag); }
                    public void emit(String value) { Helper.send(value); }
                    public void stub() {}
                    public void run() {
                        Helper.send("first");
                        Helper.send(2);
                        this.emit("local");
                        new Helper().instance();
                    }
                    public void viaLambda() {
                        Runnable task = () -> Helper.send("lambda");
                        task.run();
                    }
                    public Runnable uninvokedLambda() {
                        return () -> Helper.send("never");
                    }
                    public Consumer<String> uninvokedMethodRef() {
                        return Helper::send;
                    }
                    public void switchesAndTrickyOpcodes(int n, int[] arr) {
                        String fakeHeader = "class fake.Header {";
                        int[][] grid = new int[2][3];
                        int[] cloned = arr.clone();
                        switch (n) {
                            case 0: Helper.send(fakeHeader); break;
                            case 1: Helper.send(grid.length); break;
                            case 2: Helper.send(cloned.length); break;
                            default: break;
                        }
                        switch (n) {
                            case 10: Helper.send("ten"); break;
                            case 1000: Helper.send("thousand"); break;
                            default: break;
                        }
                    }
                    public void overloaded(int value) { Helper.send(value); }
                    public void overloaded(String value) { Helper.send(value); }
                    public static class Helper {
                        static void send(String value) {}
                        static void send(int value) {}
                        void instance() {}
                    }
                }
            """)
            dep = root / "Dep.java"
            dep.write_text("""package other.dep;
                public class Dep {
                    public static void ping() {}
                }
            """)
            bundled = root / "Bundled.java"
            bundled.write_text("""package sample.behavior;
                public class Bundled {
                    public static void ping() { other.dep.Dep.ping(); }
                }
            """)
            subprocess.run(["javac", "-proc:none", "-d", directory, str(source), str(dep), str(bundled)], check=True)
            cls.entries = {}
            cls.bundled_entries = {}
            for path in (root / "sample/behavior").glob("*.class"):
                rel = path.relative_to(root).as_posix()
                if path.name == "Bundled.class":
                    cls.bundled_entries[rel] = path.read_bytes()
                else:
                    cls.entries[rel] = path.read_bytes()
            cls.dep_entries = {}
            for path in (root / "other/dep").glob("*.class"):
                cls.dep_entries[path.relative_to(root).as_posix()] = path.read_bytes()
        cls.raw = aar(cls.entries)

    def test_given_overloads_and_dispatch_kinds_when_inspected_then_edges_are_exact_and_sorted(self):
        report = inspect_behavior(self.raw)
        behavior = report["sample.behavior.Behavior"]
        expected = "Lsample/behavior/Behavior;->run()V"
        self.assertEqual(behavior["calls"][expected], sorted([
            "Lsample/behavior/Behavior;->emit(Ljava/lang/String;)V",
            "Lsample/behavior/Behavior$Helper;-><init>()V",
            "Lsample/behavior/Behavior$Helper;->instance()V",
            "Lsample/behavior/Behavior$Helper;->send(I)V",
            "Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V",
        ]))
        self.assertEqual(behavior["calls"]["Lsample/behavior/Behavior;->overloaded(I)V"],
                         ["Lsample/behavior/Behavior$Helper;->send(I)V"])
        self.assertEqual(behavior["calls"]["Lsample/behavior/Behavior;->overloaded(Ljava/lang/String;)V"],
                         ["Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V"])
        self.assertEqual(behavior["calls"]["Lsample/behavior/Behavior;-><init>(Ljava/lang/String;)V"], [
            "Lsample/behavior/Base;-><init>()V",
            "Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V",
        ])
        self.assertEqual(behavior["calls"]["Lsample/behavior/Behavior;-><clinit>()V"], [
            "Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V",
        ])
        self.assertEqual(report["sample.behavior.Behavior$Helper"]["calls"], {
            "Lsample/behavior/Behavior$Helper;-><init>()V": ["Ljava/lang/Object;-><init>()V"],
            "Lsample/behavior/Behavior$Helper;->instance()V": [],
            "Lsample/behavior/Behavior$Helper;->send(I)V": [],
            "Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V": [],
        })

    def test_given_invokedynamic_lambda_and_method_reference_when_inspected_then_not_counted_as_direct_call(self):
        calls = inspect_behavior(self.raw)["sample.behavior.Behavior"]["calls"]
        self.assertEqual(calls["Lsample/behavior/Behavior;->viaLambda()V"], ["Ljava/lang/Runnable;->run()V"])
        self.assertEqual(calls["Lsample/behavior/Behavior;->uninvokedLambda()Ljava/lang/Runnable;"], [])
        self.assertEqual(calls["Lsample/behavior/Behavior;->uninvokedMethodRef()Ljava/util/function/Consumer;"], [])
        lambda_bodies = [m for m in calls if "->lambda$viaLambda$" in m]
        self.assertEqual(len(lambda_bodies), 1)
        self.assertEqual(calls[lambda_bodies[0]], ["Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V"])

    def test_given_switches_and_array_clone_when_inspected_then_edges_are_accurate(self):
        calls = inspect_behavior(self.raw)["sample.behavior.Behavior"]["calls"]
        switch_edges = calls["Lsample/behavior/Behavior;->switchesAndTrickyOpcodes(I[I)V"]
        self.assertEqual(switch_edges, [
            "Lsample/behavior/Behavior$Helper;->send(I)V",
            "Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V",
        ])

    def test_given_interface_implementation_and_empty_stub_when_inspected_then_no_edges_are_fabricated(self):
        report = inspect_behavior(self.raw)
        behavior = report["sample.behavior.Behavior"]["calls"]
        self.assertEqual(behavior["Lsample/behavior/Behavior;->emit(Ljava/lang/String;)V"],
                         ["Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V"])
        self.assertEqual(behavior["Lsample/behavior/Behavior;->stub()V"], [])
        base = report["sample.behavior.Base"]["calls"]
        self.assertEqual(base["Lsample/behavior/Base;->stub()V"], [])

    def test_given_owner_filter_and_namespace_when_inspected_then_only_matching_classes_are_returned(self):
        report = inspect_behavior(self.raw, {"sample.behavior.Behavior$Helper"})
        self.assertEqual(list(report), ["sample.behavior.Behavior$Helper"])
        with_libs = aar(self.entries, {
            "libs/bundled.jar": archive(self.bundled_entries),
            "libs/dep.jar": archive(self.dep_entries),
        })
        # Full inspection (with or without namespace) only returns primary classes.jar.
        for kwargs in ({}, {"namespace": "sample.behavior"}):
            filtered = inspect_behavior(with_libs, **kwargs)
            self.assertNotIn("sample.behavior.Bundled", filtered)
            self.assertNotIn("other.dep.Dep", filtered)
            self.assertIn("sample.behavior.Behavior", filtered)
        # Bundled-only AARs have no primary behavior classes.
        bundled_only = archive({
            "libs/bundled.jar": archive(self.bundled_entries),
            "libs/dep.jar": archive(self.dep_entries),
        })
        self.assertEqual(inspect_behavior(bundled_only), {})
        self.assertEqual(inspect_behavior(bundled_only, namespace="sample.behavior"), {})
        # Primary classes (including out-of-namespace ones in classes.jar) are inspectable by owner.
        with_primary_dep = aar(self.entries | self.dep_entries)
        self.assertEqual(list(inspect_behavior(with_primary_dep, {"other.dep.Dep"}, namespace="sample.behavior")),
                         ["other.dep.Dep"])
        self.assertIn("other.dep.Dep", inspect_behavior(with_primary_dep, namespace="sample.behavior"))
        self.assertEqual(list(inspect_behavior(with_libs, {"sample.behavior.Behavior"}, namespace="sample.behavior")),
                         ["sample.behavior.Behavior"])
        # Genuinely absent owners remain absent.
        self.assertEqual(inspect_behavior(with_libs, {"sample.behavior.Absent", "other.dep.Absent"},
                                          namespace="sample.behavior"), {})
        # Explicit owners present only in libs/*.jar (in-namespace or out-of-namespace) must raise.
        for owner in ("sample.behavior.Bundled", "other.dep.Dep"):
            for kwargs in ({}, {"namespace": "sample.behavior"}):
                with self.assertRaisesRegex(ValueError, owner.replace(".", r"\.")):
                    inspect_behavior(with_libs, {owner}, **kwargs)
        with self.assertRaisesRegex(ValueError, r"other\.dep\.Dep"):
            inspect_behavior(with_libs, {"sample.behavior.Behavior", "other.dep.Dep"}, namespace="sample.behavior")

    def test_given_class_bytes_when_inspected_then_hash_covers_full_class_file(self):
        report = inspect_behavior(self.raw)
        for name, data in self.entries.items():
            owner = name[:-6].replace("/", ".")
            self.assertEqual(report[owner]["sha256"], hashlib.sha256(data).hexdigest())
        report["sample.behavior.Behavior"]["calls"]["Lsample/behavior/Behavior;->stub()V"].append("mutated")
        self.assertEqual(inspect_behavior(self.raw)["sample.behavior.Behavior"]["calls"]["Lsample/behavior/Behavior;->stub()V"], [])

    def test_given_malicious_or_corrupt_inputs_when_inspected_then_rejected_safely(self):
        report = inspect_behavior(self.raw, {"-J-Xmx8g", "../../tmp/Pwned", "sample.behavior.Behavior"})
        self.assertEqual(list(report), ["sample.behavior.Behavior"])
        behavior_bytes = self.entries["sample/behavior/Behavior.class"]
        for bad_name in ("-version.class", "sample/behavior/Other.class", "sample.behavior/Behavior.class",
                         "sample//behavior/Behavior.class", "/sample/behavior/Behavior.class",
                         "sample\\behavior\\Behavior.class"):
            with self.assertRaisesRegex(ValueError, "Class name does not match"):
                inspect_behavior(aar({bad_name: behavior_bytes}))
        with self.assertRaisesRegex(ValueError, "Class name does not match"):
            inspect_behavior(aar({"sample.behavior/Behavior.class": behavior_bytes}), {"sample.behavior.Behavior"})
        with self.assertRaisesRegex(ValueError, "Class name does not match"):
            inspect_aar(archive({
                "AndroidManifest.xml": '<manifest package="sample.behavior"/>',
                "classes.jar": archive({"sample.behavior/Behavior.class": behavior_bytes}),
            }), {"class:sample.behavior.Behavior"})
        forged_dot = synthetic_class("sample.behavior/Forged", [("run", "()V")])
        with self.assertRaisesRegex(ValueError, "Class name does not match"):
            inspect_behavior(aar({"sample.behavior/Forged.class": forged_dot}))
        duplicate_owner = aar(self.entries, {"libs/dup.jar": archive(self.entries)})
        with self.assertRaisesRegex(ValueError, "Duplicate SDK class"):
            inspect_behavior(duplicate_owner)
        libs_first_dup = archive({"libs/dup.jar": archive(self.entries), "classes.jar": archive(self.entries)})
        with self.assertRaisesRegex(ValueError, "Duplicate SDK class"):
            inspect_behavior(libs_first_dup, {"sample.behavior.Behavior"}, namespace="sample.behavior")
        dup_jar = BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with ZipFile(dup_jar, "w") as jar:
                jar.writestr("sample/behavior/Behavior.class", behavior_bytes)
                jar.writestr("sample/behavior/Behavior.class", behavior_bytes)
        with self.assertRaisesRegex(ValueError, "Duplicate SDK class"):
            inspect_behavior(archive({"classes.jar": dup_jar.getvalue()}))
        duplicate_method = synthetic_class("sample/behavior/Dup", [("run", "()V"), ("run", "()V")])
        with self.assertRaisesRegex(ValueError, "Duplicate method"):
            inspect_behavior(aar({"sample/behavior/Dup.class": duplicate_method}))
        bad_magic = aar({"sample/behavior/Broken.class": b"NOT_A_CLASS_FILE"})
        with self.assertRaisesRegex(ValueError, "Invalid JVM class magic"):
            inspect_behavior(bad_magic)
        truncated = aar({"sample/behavior/Behavior.class": behavior_bytes[:24]})
        with self.assertRaisesRegex(ValueError, "Truncated class file"):
            inspect_behavior(truncated)
        with self.assertRaisesRegex(ValueError, "Oversized AAR"):
            inspect_behavior(b"x" * (MAX_AAR + 1))

    def test_pinned_aar_inspects_behavior_over_size_threshold_and_rejects_tampering(self):
        big_raw = aar(self.entries, {"jni/arm64-v8a/libnative.so": b"ELF" + bytes(range(256)) * 16})
        big_digest = hashlib.sha256(big_raw).hexdigest()
        expected = inspect_behavior(self.raw)
        path = self.root / "behavior-big.aar"
        path.write_bytes(big_raw)
        st = os.stat(path)
        pinned = PinnedAar(path, big_digest, len(big_raw), st.st_dev, st.st_ino)
        threshold = len(self.raw) + 64
        self.assertGreater(len(big_raw), threshold)

        with patch("indexlib.sdk.MAX_AAR", threshold):
            with self.assertRaisesRegex(ValueError, "Oversized AAR"):
                inspect_behavior(big_raw)
            with self.assertRaises(TypeError):
                inspect_behavior(path)
            self.assertEqual(inspect_behavior(pinned), expected)
            self.assertEqual(
                list(inspect_behavior(pinned, {"sample.behavior.Behavior$Helper"}, namespace="sample.behavior")),
                ["sample.behavior.Behavior$Helper"],
            )
            self.assertEqual(inspect_behavior(self.raw), expected)

        # In-place mutation is caught before zip parsing.
        mutated = bytearray(big_raw)
        mutated[-1] ^= 0x01
        path.write_bytes(bytes(mutated))
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            inspect_behavior(pinned)

        # Corrupt pinned non-zip archive fails safely after digest verification.
        corrupt = b"not a zip archive" * 200
        corrupt_path = self.root / "corrupt.aar"
        corrupt_path.write_bytes(corrupt)
        corrupt_st = os.stat(corrupt_path)
        corrupt_pinned = PinnedAar(corrupt_path, hashlib.sha256(corrupt).hexdigest(), len(corrupt), corrupt_st.st_dev, corrupt_st.st_ino)
        with self.assertRaises(BadZipFile):
            inspect_behavior(corrupt_pinned)

    def test_given_approved_bundled_libs_when_inspected_then_only_declared_namespaces_are_included(self):
        bundled_sdk = archive({
            "AndroidManifest.xml": '<manifest package="com.example.wrapper"/>',
            "classes.jar": archive({}),
            "libs/sdk.jar": archive(self.entries),
            "libs/dep.jar": archive(self.dep_entries),
        })
        # Without include_bundled_libs, libs/*.jar classes outside manifest namespace are excluded.
        self.assertEqual(
            inspect_behavior(bundled_sdk, namespace="com.example.wrapper", allowed_roots=("sample.behavior",)),
            {},
        )
        with self.assertRaisesRegex(ValueError, r"sample\.behavior\.Behavior"):
            inspect_behavior(
                bundled_sdk,
                {"sample.behavior.Behavior"},
                namespace="com.example.wrapper",
                allowed_roots=("sample.behavior",),
            )
        # With include_bundled_libs=True, only classes in approved roots (or manifest namespace) are inspected.
        inspected = inspect_behavior(
            bundled_sdk,
            {"sample.behavior.Behavior"},
            namespace="com.example.wrapper",
            allowed_roots=("sample.behavior",),
            include_bundled_libs=True,
        )
        self.assertEqual(list(inspected), ["sample.behavior.Behavior"])
        self.assertIn(
            "Lsample/behavior/Behavior$Helper;->send(Ljava/lang/String;)V",
            inspected["sample.behavior.Behavior"]["calls"]["Lsample/behavior/Behavior;->emit(Ljava/lang/String;)V"],
        )
        # Unrelated third-party libraries in libs/*.jar are STILL excluded and rejected if claimed.
        full = inspect_behavior(
            bundled_sdk,
            namespace="com.example.wrapper",
            allowed_roots=("sample.behavior",),
            include_bundled_libs=True,
        )
        self.assertIn("sample.behavior.Behavior", full)
        self.assertNotIn("other.dep.Dep", full)
        with self.assertRaisesRegex(ValueError, r"other\.dep\.Dep"):
            inspect_behavior(
                bundled_sdk,
                {"other.dep.Dep"},
                namespace="com.example.wrapper",
                allowed_roots=("sample.behavior",),
                include_bundled_libs=True,
            )
        # inspect_aar likewise allows declared roots in libs/*.jar while rejecting unrelated libs.
        aar_report = inspect_aar(
            bundled_sdk,
            {"class:sample.behavior.Behavior"},
            allowed_roots=("sample.behavior",),
            include_bundled_libs=True,
        )
        self.assertEqual(aar_report["declarations"], ["class:sample.behavior.Behavior"])
        with self.assertRaisesRegex(ValueError, "Missing AAR declarations"):
            inspect_aar(
                bundled_sdk,
                {"class:other.dep.Dep"},
                allowed_roots=("sample.behavior",),
                include_bundled_libs=True,
            )
