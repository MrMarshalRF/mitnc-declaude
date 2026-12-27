#!/usr/bin/env python3
"""Allowlisted release archives, byte manifests, and full in-memory readback.

Python 3.11+; standard library only. No upload, signing, or credential handling.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.0"
TARGETS = {
    "x86_64-pc-windows-msvc": (
        "mitnc-exec.exe", "mitnc-sync.exe", "mitnc_ffi.dll",
        "mitnc_ffi.dll.lib", "mitnc_ffi.lib"),
    "x86_64-unknown-linux-gnu": (
        "mitnc-exec", "mitnc-sync", "libmitnc_ffi.so", "libmitnc_ffi.a"),
    "aarch64-apple-darwin": (
        "mitnc-exec", "mitnc-sync", "libmitnc_ffi.dylib", "libmitnc_ffi.a"),
    "x86_64-apple-darwin": (
        "mitnc-exec", "mitnc-sync", "libmitnc_ffi.dylib", "libmitnc_ffi.a"),
}
DOCUMENTS = (
    "LICENSE", "README.md", "SECURITY.md", "CHANGELOG.md", "SUPPORT.md",
    "THIRD_PARTY_NOTICES.md", "mitnc.example.toml", "docs/releases.md",
    "examples/ffi_check.c", "examples/ffi_check.py",
)
SOURCE_FILES = {
    "Cargo.toml", "Cargo.lock", "LICENSE", "README.md", "SECURITY.md",
    "CHANGELOG.md", "SUPPORT.md", "THIRD_PARTY_NOTICES.md",
    "mitnc.example.toml", ".gitignore", "Dockerfile", ".dockerignore",
}
SOURCE_PREFIXES = ("src/", "crates/", "examples/", "docs/", "packaging/", ".github/workflows/")
DENIED_PARTS = {".git", "target", "work", "__pycache__", "node_modules"}
OBJC2_LICENSE_OVERRIDES = {("objc2-core-foundation", "0.3.2"), ("objc2-io-kit", "0.3.2")}
SPDX_ZLIB_SOURCE = "https://raw.githubusercontent.com/spdx/license-list-data/31ba1a50e5397e00a304dbadc76531740e89ee48/text/Zlib.txt"
SPDX_ZLIB_SHA256 = "bfb1112d49db5b1daecdfef24bd7e2f3ea0bafb33aa67aa0ab51e2bf8407c03d"


def run(*args):
    return subprocess.check_output(args, cwd=ROOT).decode("utf-8").strip()


def git(*args):
    return run("git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def validator(namespace, value):
    return f'"mitnc-{namespace}-v1-{sha(canonical(value))}"'


def payload_snapshot(payload, scope):
    return validator("payload", {"scope": scope, "version": VERSION,
        "files": [{"path": safe_name(name), "sha256": sha(data), "bytes": len(data), "mode": mode}
                  for name, (data, mode) in sorted(payload.items())]})


def committed_file(commit, name):
    safe_name(name)
    return subprocess.check_output(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                                    "show", f"{commit}:{name}"], cwd=ROOT)


def select_objc2_license(package):
    """Select only an explicitly offered Zlib OR branch for two exact crates."""
    if (package.get("name"), package.get("version")) not in OBJC2_LICENSE_OVERRIDES:
        raise ValueError("no license override approved for this package/version")
    expression = package.get("license") or ""
    if (not re.fullmatch(r"[A-Za-z0-9.+-]+(?: OR [A-Za-z0-9.+-]+)*", expression)
            or "Zlib" not in expression.split(" OR ")):
        raise ValueError("package does not explicitly offer a standalone Zlib option")
    return "Zlib"


def read(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"not a regular input: {path.name}")
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError(f"oversized input: {path.name}")
    return path.read_bytes()


def safe_name(name):
    path = PurePosixPath(name)
    if (not name or path.is_absolute() or "\\" in name or ":" in name
            or any(p in DENIED_PARTS or p in {"..", "."} for p in path.parts)
            or str(path) != name):
        raise ValueError(f"unsafe payload name: {name}")
    if any(p.startswith(".env") or p.startswith("config-doctensa.toml") for p in path.parts):
        raise ValueError(f"private input excluded: {name}")
    if path.suffix.lower() in {".key", ".pem", ".pfx", ".p12", ".sqlite", ".log"}:
        raise ValueError(f"private input excluded: {name}")
    return name


def revision(expected):
    if not re.fullmatch(r"[0-9a-f]{40}", expected):
        raise ValueError("revision must be an exact 40-character Git commit")
    if git("rev-parse", "HEAD") != expected:
        raise ValueError("checkout does not match accepted revision")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("tracked checkout must be clean before release generation")
    package = tomllib.loads((ROOT / "Cargo.toml").read_text())
    if package["package"]["version"] != VERSION:
        raise ValueError("unexpected package version")
    return expected


def dependency_notices(cargo="cargo", target=None):
    if target not in TARGETS:
        raise ValueError("dependency inventory requires the exact supported producer target")
    metadata = json.loads(run(cargo, "metadata", "--format-version", "1", "--locked", "--all-features",
                              "--filter-platform", target))
    resolved_ids = {node["id"] for node in metadata["resolve"]["nodes"]}
    locked = {(p["name"], p["version"], p.get("source")): p
              for p in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]}
    payload = {}
    packages = []
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if package["source"] is None or package["id"] not in resolved_ids:
            continue
        if not package["source"].startswith("registry+"):
            raise ValueError("non-registry dependency needs explicit release review")
        base = Path(package["manifest_path"]).parent
        texts = []
        for candidate in sorted(base.iterdir()):
            upper = candidate.name.upper()
            if not any(upper == n or upper.startswith(n + ".") or upper.startswith(n + "-")
                       for n in ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")):
                continue
            if candidate.is_file():
                texts.append(candidate)
        license_file = package.get("license_file")
        if license_file:
            candidate = (base / license_file).resolve()
            if not candidate.is_relative_to(base.resolve()):
                raise ValueError("dependency license escapes its registry package")
            if candidate not in texts:
                texts.append(candidate)
        upstream_document = None
        selected_license = None
        if not texts and (package["name"], package["version"]) in OBJC2_LICENSE_OVERRIDES:
            selected_license = select_objc2_license(package)
            vcs = json.loads(read(base / ".cargo_vcs_info.json"))
            if vcs["git"]["sha1"] != "7b1abfd750a2cacaea71d6a56ecfb83cb7de560b":
                raise ValueError("upstream objc2 license source revision differs")
            candidate = ROOT / "packaging/vendor-licenses/objc2-0.3.2-LICENSE.md"
            if sha(read(candidate)) != "7f976f7e9cb2d87df7230606feb932c3f21ac0e664045a775b600046ff850c54":
                raise ValueError("reviewed upstream license document bytes differ")
            texts.append(candidate)
            terms = ROOT / "packaging/vendor-licenses/SPDX-Zlib-v3.29.0.txt"
            if sha(read(terms)) != SPDX_ZLIB_SHA256:
                raise ValueError("canonical SPDX Zlib terms bytes differ")
            texts.append(terms)
            upstream_document = "https://raw.githubusercontent.com/madsmtm/objc2/7b1abfd750a2cacaea71d6a56ecfb83cb7de560b/LICENSE.md"
        if not texts:
            raise ValueError(f"license text requires review: {package['name']} {package['version']}")
        files = []
        for path in sorted(texts):
            relative = path.name if upstream_document else path.relative_to(base).as_posix()
            destination = safe_name(f"third-party/{package['name']}-{package['version']}/{relative}")
            data = read(path)
            if destination in payload:
                raise ValueError("duplicate dependency notice")
            payload[destination] = (data, 0o644)
            files.append({"path": destination, "sha256": sha(data), "bytes": len(data),
                          "documentSource": (SPDX_ZLIB_SOURCE if path.name == "SPDX-Zlib-v3.29.0.txt"
                                             else upstream_document if upstream_document else package["source"])})
        packages.append({"name": package["name"], "version": package["version"],
                         "license": package["license"], "source": package["source"],
                         "registryChecksum": locked[(package["name"], package["version"], package["source"])]["checksum"],
                         "upstreamLicenseDocument": upstream_document,
                         "selectedLicense": selected_license,
                         "selectedLicenseTermsSource": SPDX_ZLIB_SOURCE if selected_license else None,
                         "upstreamSourceRevision": "7b1abfd750a2cacaea71d6a56ecfb83cb7de560b" if upstream_document else None,
                         "authors": package.get("authors", []),
                         "authorsStatus": "provided by package metadata" if package.get("authors") else "not provided by package metadata",
                         "licenseDocumentKind": (
                             "selected Zlib full canonical terms plus upstream licensing overview with links and SDK caveat"
                             if upstream_document else "license/notice files supplied in the registry package"),
                         "repository": package.get("repository"), "files": files})
    index = {
        "schemaVersion": 1, "scope": "Cargo.lock resolved registry packages for this target; all workspace features including dev/build dependencies",
        "target": target,
        "cargoLockSha256": sha(read(ROOT / "Cargo.lock")), "packages": packages}
    index["inputEtag"] = payload_snapshot(payload, "third-party license document bytes")
    index["etag"] = validator("dependency-index", index)
    payload["third-party/DEPENDENCIES.json"] = (canonical(index), 0o644)
    return payload


def inventory(payload, commit, target, rustc=None):
    return canonical({"schemaVersion": 1, "version": VERSION, "revision": commit,
                      "target": target, "rustc": rustc,
                      "scope": "All archive files except this self-referential manifest; archive SHA-256 is external",
                      "files": [{"path": safe_name(name), "bytes": len(data),
                                 "sha256": sha(data), "mode": oct(mode)}
                                for name, (data, mode) in sorted(payload.items())]})


def archive(payload, destination, prefix, expected_etag):
    """Create exclusively, then read every member and compare exact bytes/modes."""
    scope = {"prefix": prefix, "format": ".zip" if destination.suffix == ".zip" else ".tar.gz"}
    input_etag = payload_snapshot(payload, scope)
    if expected_etag != input_etag:
        raise ValueError("missing/stale payload inputEtag; no archive created")
    if destination.exists():
        raise ValueError("output already exists; reconcile original operation")
    if not destination.parent.is_dir():
        raise ValueError("output parent does not exist")
    prefix = safe_name(prefix)
    if destination.suffix == ".zip":
        with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as handle:
            for name, (data, mode) in sorted(payload.items()):
                entry = zipfile.ZipInfo(f"{prefix}/{safe_name(name)}", (1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = (0o100000 | mode) << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                handle.writestr(entry, data)
    else:
        with destination.open("xb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0, compresslevel=9) as zipped:
                with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as handle:
                    for name, (data, mode) in sorted(payload.items()):
                        entry = tarfile.TarInfo(f"{prefix}/{safe_name(name)}")
                        entry.size, entry.mode, entry.mtime = len(data), mode, 0
                        entry.uid = entry.gid = 0
                        handle.addfile(entry, io.BytesIO(data))
    verify_archive(destination, payload, prefix)
    result = {"path": destination.name, "bytes": destination.stat().st_size,
              "sha256": sha(read(destination)), "inputEtag": input_etag}
    result["etag"] = validator("archive-result", result)
    return result


def verify_archive(path, payload, prefix):
    observed = {}
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as handle:
            if handle.testzip() is not None:
                raise ValueError("archive CRC failed")
            for entry in handle.infolist():
                if entry.filename in observed or not stat.S_ISREG(entry.external_attr >> 16) or entry.is_dir():
                    raise ValueError("duplicate archive member")
                observed[entry.filename] = (handle.read(entry), (entry.external_attr >> 16) & 0o777)
    else:
        # Read all gzip bytes, including trailer/CRC, before parsing members.
        with gzip.open(path, "rb") as handle:
            raw = handle.read()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as handle:
            for entry in handle:
                if not entry.isfile() or entry.name in observed:
                    raise ValueError("unexpected archive member type/duplicate")
                observed[entry.name] = (handle.extractfile(entry).read(), entry.mode & 0o777)
    expected = {f"{prefix}/{safe_name(name)}": item for name, item in payload.items()}
    if observed != expected:
        raise ValueError("archive membership/bytes/modes differ from exact inventory")


def native(args):
    commit = revision(args.revision)
    rustc = run(args.rustc, "-vV")
    host = next(line.removeprefix("host: ") for line in rustc.splitlines() if line.startswith("host: "))
    if host != args.target or host not in TARGETS:
        raise ValueError("target must match this actual native Rust producer")
    payload = {name: (committed_file(commit, name), 0o644) for name in DOCUMENTS}
    payload["include/mitnc.h"] = (committed_file(commit, "crates/mitnc-ffi/include/mitnc.h"), 0o644)
    for name in TARGETS[host]:
        folder = "bin" if name.startswith(("mitnc-exec", "mitnc-sync")) else "lib"
        payload[f"{folder}/{name}"] = (read(ROOT / "target" / host / "release" / name),
                                       0o755 if folder == "bin" else 0o644)
    payload.update(dependency_notices(args.cargo, host))
    payload["SHA256.json"] = (inventory(payload, commit, host, rustc), 0o644)
    prefix = f"mitnc-{VERSION}-{host}"
    extension = ".zip" if "windows" in host else ".tar.gz"
    expected = payload_snapshot(payload, {"prefix": prefix, "format": extension})
    result = archive(payload, Path(args.out) / (prefix + extension), prefix, expected)
    print(canonical(result).decode(), end="")


def source(args):
    commit = revision(args.revision)
    payload = {}
    for entry in git("ls-tree", "-r", commit).splitlines():
        info, name = entry.split("\t", 1)
        safe_name(name)
        if not (name in SOURCE_FILES or name.startswith(SOURCE_PREFIXES)):
            raise ValueError(f"tracked source outside release allowlist: {name}")
        mode, kind, blob = info.split()
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise ValueError("source symlinks/submodules need explicit review")
        data = subprocess.check_output(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                                        "cat-file", "blob", blob], cwd=ROOT)
        payload[name] = (data, int(mode[-3:], 8))
    payload["SHA256.json"] = (inventory(payload, commit, "source"), 0o644)
    prefix = f"mitnc-{VERSION}-source"
    expected = payload_snapshot(payload, {"prefix": prefix, "format": ".tar.gz"})
    result = archive(payload, Path(args.out) / (prefix + ".tar.gz"), prefix, expected)
    print(canonical(result).decode(), end="")


def checksums(args):
    directory = Path(args.out)
    paths = sorted(directory.iterdir())
    targets = list(args.targets)
    if getattr(args, "macos_native", False):
        macs = [t for t in TARGETS if t.endswith("apple-darwin")
                and (directory / f"mitnc-{VERSION}-{t}.tar.gz").is_file()]
        if len(macs) != 1:
            raise ValueError("expected exactly one actual native macOS producer")
        targets.extend(macs)
    expected = {f"mitnc-{VERSION}-{target}" + (".zip" if "windows" in target else ".tar.gz")
                for target in targets}
    expected.add(f"mitnc-{VERSION}-source.tar.gz")
    if {p.name for p in paths} != expected:
        raise ValueError("release assets differ from explicit expected target inventory")
    records = [{"path": p.name, "sha256": sha(read(p)), "bytes": p.stat().st_size} for p in paths]
    manifest = {"schemaVersion": 1, "files": records,
                "inputEtag": validator("assets-input", {"targets": sorted(targets), "files": records})}
    manifest["etag"] = validator("assets-result", manifest)
    for name, data in (("SHA256SUMS.json", canonical(manifest)),
                       ("SHA256SUMS", "".join(f"{r['sha256']}  {r['path']}\n" for r in records).encode())):
        with (directory / name).open("xb") as handle:
            handle.write(data)
    print("verified final release asset inventory; checksums are unsigned")


def verify_assets(args):
    directory = Path(args.out)
    manifest = json.loads(read(directory / "SHA256SUMS.json"))
    core = {key: value for key, value in manifest.items() if key != "etag"}
    if manifest.get("etag") != validator("assets-result", core):
        raise ValueError("final inventory validator mismatch")
    records = manifest["files"]
    names = [r["path"] for r in records]
    if len(names) != len(set(names)) or set(p.name for p in directory.iterdir()) != set(names + ["SHA256SUMS", "SHA256SUMS.json"]):
        raise ValueError("downloaded final inventory differs")
    text = "".join(f"{r['sha256']}  {r['path']}\n" for r in records).encode()
    if read(directory / "SHA256SUMS") != text:
        raise ValueError("checksum formats disagree")
    for record in records:
        path = directory / safe_name(record["path"])
        data = read(path)
        if len(data) != record["bytes"] or sha(data) != record["sha256"]:
            raise ValueError("downloaded archive hash/size mismatch")
        if path.name.endswith(".zip"):
            with zipfile.ZipFile(path) as handle:
                manifests = [n for n in handle.namelist() if n.endswith("/SHA256.json")]
                if len(manifests) != 1:
                    raise ValueError("missing or duplicate payload inventory")
                manifest_name = manifests[0]
                inner_data = handle.read(manifest_name)
                get_member = handle.read
                inner = json.loads(inner_data)
                prefix = manifest_name.removesuffix("/SHA256.json")
                payload = {r["path"]: (get_member(f"{prefix}/{safe_name(r['path'])}"), int(r["mode"], 8))
                           for r in inner["files"]}
        else:
            raw = gzip.decompress(data)
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as handle:
                manifests = [e for e in handle if e.name.endswith("/SHA256.json")]
                if len(manifests) != 1:
                    raise ValueError("missing or duplicate payload inventory")
                manifest_name = manifests[0].name
                inner_data = handle.extractfile(manifests[0]).read()
                inner = json.loads(inner_data)
                prefix = manifest_name.removesuffix("/SHA256.json")
                payload = {r["path"]: (handle.extractfile(f"{prefix}/{safe_name(r['path'])}").read(), int(r["mode"], 8))
                           for r in inner["files"]}
        if inner["version"] != VERSION:
            raise ValueError("wrong payload version")
        for entry in inner["files"]:
            content = payload[entry["path"]][0]
            if len(content) != entry["bytes"] or sha(content) != entry["sha256"]:
                raise ValueError("payload inventory mismatch")
        payload["SHA256.json"] = (inner_data, 0o644)
        verify_archive(path, payload, prefix)
    print("verified complete downloaded release assets and archive payload readback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("native", "source"):
        child = commands.add_parser(name)
        child.add_argument("--revision", required=True)
        child.add_argument("--out", required=True)
        if name == "native":
            child.add_argument("--target", required=True, choices=TARGETS)
            child.add_argument("--rustc", default="rustc")
            child.add_argument("--cargo", default="cargo")
    child = commands.add_parser("checksums")
    child.add_argument("--out", required=True)
    child.add_argument("--targets", required=True, nargs="+", choices=TARGETS)
    child.add_argument("--macos-native", action="store_true")
    child = commands.add_parser("verify-assets")
    child.add_argument("--out", required=True)
    child = commands.add_parser("notices")
    child.add_argument("--out", required=True)
    child.add_argument("--cargo", default="cargo")
    child.add_argument("--target", required=True, choices=TARGETS)
    args = parser.parse_args()
    if args.command == "notices":
        for name, (data, _) in dependency_notices(args.cargo, args.target).items():
            path = Path(args.out) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as handle:
                handle.write(data)
    else:
        {"native": native, "source": source, "checksums": checksums,
         "verify-assets": verify_assets}[args.command](args)


if __name__ == "__main__":
    main()
