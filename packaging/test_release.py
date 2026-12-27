"""Focused packaging seam tests; do not launch runtime/remote operations."""
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import release


def fixture():
    parent = release.ROOT / "work/tasks/release-v010-20261227/packaging-checks"
    parent.mkdir(parents=True, exist_ok=True)
    # Retained task evidence; owner file-deletion confirmation is separate.
    return Path(tempfile.mkdtemp(prefix="fixture-", dir=parent))


class ReleaseTests(unittest.TestCase):
    def test_only_exact_objc2_versions_select_offered_zlib_and_ship_full_terms(self):
        for name in ("objc2-core-foundation", "objc2-io-kit"):
            package = {"name": name, "version": "0.3.2", "license": "Zlib OR Apache-2.0 OR MIT"}
            self.assertEqual(release.select_objc2_license(package), "Zlib")
            for changed in ({"license": "MIT"}, {"license": "Zlib AND MIT"},
                            {"version": "0.3.3"}, {"name": "unapproved-crate"}):
                with self.assertRaises(ValueError):
                    release.select_objc2_license({**package, **changed})
        terms = release.read(release.ROOT / "packaging/vendor-licenses/SPDX-Zlib-v3.29.0.txt")
        self.assertEqual(release.sha(terms), release.SPDX_ZLIB_SHA256)
        self.assertIn(b"Permission is granted to anyone", terms)
        self.assertIn(b"3. This notice may not be removed or altered", terms)
        root = fixture()
        payload = {"third-party/objc2-core-foundation-0.3.2/SPDX-Zlib-v3.29.0.txt": (terms, 0o644)}
        tag = release.payload_snapshot(payload, {"prefix": "mitnc-notices", "format": ".tar.gz"})
        release.archive(payload, root / "terms.tar.gz", "mitnc-notices", tag)
        release.verify_archive(root / "terms.tar.gz", payload, "mitnc-notices")

    def test_archive_members_bytes_modes_and_determinism(self):
        payload = {"LICENSE": (b"license\n", 0o644), "bin/program": (b"synthetic\x00", 0o755)}
        payload["SHA256.json"] = (release.inventory(payload, "a" * 40, "synthetic"), 0o644)
        root = fixture()
        if root.is_dir():
            for extension in (".zip", ".tar.gz"):
                first, second = root / ("a" + extension), root / ("b" + extension)
                tag = release.payload_snapshot(payload, {"prefix": "mitnc-test", "format": extension})
                release.archive(payload, first, "mitnc-test", tag)
                release.archive(payload, second, "mitnc-test", tag)
                self.assertEqual(first.read_bytes(), second.read_bytes())
                with self.assertRaises(ValueError):
                    release.archive(payload, first, "mitnc-test", tag)
                wrong = {**payload, "unexpected": (b"x", 0o644)}
                with self.assertRaises(ValueError):
                    release.verify_archive(first, wrong, "mitnc-test")

    def test_stale_snapshot_has_zero_archive_effects(self):
        root = fixture()
        payload = {"a": (b"before", 0o644)}
        tag = release.payload_snapshot(payload, {"prefix": "mitnc-test", "format": ".zip"})
        payload["a"] = (b"after", 0o644)
        with self.assertRaises(ValueError):
            release.archive(payload, root / "stale.zip", "mitnc-test", tag)
        self.assertEqual(list(root.iterdir()), [])

    def test_zip_symlink_refused(self):
        root = fixture()
        path = root / "symlink.zip"
        with zipfile.ZipFile(path, "x") as handle:
            entry = zipfile.ZipInfo("mitnc-test/a")
            entry.create_system = 3
            entry.external_attr = 0o120644 << 16
            handle.writestr(entry, b"destination")
        with self.assertRaises(ValueError):
            release.verify_archive(path, {"a": (b"destination", 0o644)}, "mitnc-test")

    def test_private_and_escaping_paths_refused(self):
        for name in ("../secret", "/absolute", "a\\b", "C:/secret", "work/a", "target/a",
                     ".git/HEAD", "config-doctensa.toml", "dir/.env", "credential.key"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                release.safe_name(name)

    def test_root_inventory_exact_set(self):
        root = fixture()
        if root.is_dir():
            target = "x86_64-pc-windows-msvc"
            for name in (f"mitnc-{release.VERSION}-{target}.zip", f"mitnc-{release.VERSION}-source.tar.gz"):
                (root / name).write_bytes(b"synthetic archive")
            args = type("Args", (), {"out": str(root), "targets": [target]})()
            release.checksums(args)
            data = json.loads((root / "SHA256SUMS.json").read_text())
            self.assertEqual(len(data["files"]), 2)
            with self.assertRaises(ValueError):
                release.checksums(args)

    def test_download_readback_and_changed_asset_rejected(self):
        root = fixture()
        target = "x86_64-pc-windows-msvc"
        for label, extension in ((target, ".zip"), ("source", ".tar.gz")):
            payload = {"LICENSE": (b"synthetic license", 0o644)}
            payload["SHA256.json"] = (release.inventory(payload, "a" * 40, label), 0o644)
            prefix = f"mitnc-{release.VERSION}-{label}"
            tag = release.payload_snapshot(payload, {"prefix": prefix, "format": extension})
            release.archive(payload, root / (prefix + extension), prefix, tag)
        args = type("Args", (), {"out": str(root), "targets": [target]})()
        release.checksums(args)
        release.verify_assets(args)
        path = root / f"mitnc-{release.VERSION}-{target}.zip"
        path.write_bytes(path.read_bytes() + b"changed")
        with self.assertRaises(ValueError):
            release.verify_assets(args)


if __name__ == "__main__":
    unittest.main()
