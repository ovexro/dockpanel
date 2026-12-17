#!/usr/bin/env python3
"""Write an SPDX 2.3 SBOM of what a release binary is built from.

Usage: sbom.py <crate-dir> <artifact-name> > <artifact-name>.spdx.json

A lockfile lists every crate for every platform, so it is not a description of
a static musl binary. The package set here is what `cargo tree` resolves for the
targets the release ships (normal and build dependencies, never dev ones),
hashes come from Cargo.lock, and the C libraries that crates compile into the
binary are listed as packages of their own.
"""

import datetime
import json
import os
import re
import subprocess
import sys
import tomllib
import uuid

TARGETS = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
REPOSITORY = "https://github.com/ovexro/dockpanel"


def cargo(crate_dir, *args):
    cmd = ["cargo", args[0], "--manifest-path", os.path.join(crate_dir, "Cargo.toml"), "--locked", *args[1:]]
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, text=True).stdout


def built_set(crate_dir):
    """(name, version) of every package compiled for any shipped target."""
    built = set()
    for target in TARGETS:
        out = cargo(crate_dir, "tree", "--target", target, "-e", "normal,build", "--prefix", "none", "--format", "{p}")
        for line in out.splitlines():
            if line.strip():
                name, version = line.split()[:2]
                built.add((name, version.removeprefix("v")))
    return built


def aws_lc_version(package):
    header = os.path.join(os.path.dirname(package["manifest_path"]), "aws-lc", "include", "openssl", "base.h")
    with open(header, encoding="utf-8") as f:
        return re.search(r'#define AWSLC_VERSION_NUMBER_STRING "([^"]+)"', f.read()).group(1)


def jemalloc_version(package):
    # tikv-jemalloc-sys carries the upstream version as build metadata: 0.7.1+5.3.1-0-g<commit>
    return re.search(r"\+(\d+\.\d+\.\d+)", package["version"]).group(1)


# crate -> (C library it compiles into the binary, where it comes from, version)
C_LIBRARIES = {
    "aws-lc-sys": ("AWS-LC", "https://github.com/aws/aws-lc", aws_lc_version),
    "tikv-jemalloc-sys": ("jemalloc", "https://github.com/jemalloc/jemalloc", jemalloc_version),
}


def spdx_package(spdx_id, name, version, download, license_expression):
    return {
        "SPDXID": spdx_id,
        "name": name,
        "versionInfo": version,
        "downloadLocation": download,
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": license_expression,
        "copyrightText": "NOASSERTION",
    }


def generate(crate_dir, artifact):
    built = built_set(crate_dir)

    packages = {}  # cargo package id -> metadata package, for the built set only
    edges = set()  # (from id, to id, kind)
    root_id = None
    for target in TARGETS:
        meta = json.loads(cargo(crate_dir, "metadata", "--format-version", "1", "--filter-platform", target))
        root_id = meta["resolve"]["root"]
        for p in meta["packages"]:
            if (p["name"], p["version"]) in built:
                packages[p["id"]] = p
        for node in meta["resolve"]["nodes"]:
            for dep in node["deps"]:
                for kind in dep["dep_kinds"]:
                    if kind["kind"] != "dev" and node["id"] in packages and dep["pkg"] in packages:
                        edges.add((node["id"], dep["pkg"], kind["kind"] or "normal"))

    found = {(p["name"], p["version"]) for p in packages.values()}
    if found != built or len(found) != len(packages):
        sys.exit(f"sbom: cargo tree and cargo metadata disagree: {sorted(built ^ found)}")
    orphans = set(packages) - {to for _, to, _ in edges} - {root_id}
    if orphans:
        sys.exit(f"sbom: no dependency path to: {sorted(orphans)}")

    with open(os.path.join(crate_dir, "Cargo.lock"), "rb") as f:
        checksums = {(p["name"], p["version"]): p.get("checksum") for p in tomllib.load(f)["package"]}

    ids = {}
    for pid, p in sorted(packages.items(), key=lambda kv: (kv[1]["name"], kv[1]["version"])):
        base = "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", f"{p['name']}-{p['version']}")
        spdx_id, n = base, 1
        while spdx_id in ids.values():
            n += 1
            spdx_id = f"{base}-{n}"
        ids[pid] = spdx_id

    out_packages, relationships = [], []
    for pid, spdx_id in ids.items():
        p = packages[pid]
        name, version = p["name"], p["version"]
        # "MIT/Apache-2.0" is Cargo's old spelling of an SPDX "OR".
        license_expression = (p["license"] or "NOASSERTION").replace("/", " OR ")
        registry = (p["source"] or "").startswith("registry+")
        if registry:
            download = f"https://crates.io/api/v1/crates/{name}/{version}/download"
        elif pid == root_id:
            download = REPOSITORY
        else:
            download = "NOASSERTION"
        entry = spdx_package(spdx_id, name, version, download, license_expression)
        if registry:
            checksum = checksums.get((name, version))
            if not checksum:
                sys.exit(f"sbom: Cargo.lock has no checksum for {name} {version}")
            entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
            entry["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:cargo/{name}@{version}",
            }]
        out_packages.append(entry)

        if name in C_LIBRARIES:
            library, url, read_version = C_LIBRARIES[name]
            library_id = f"SPDXRef-Library-{library}"
            out_packages.append(spdx_package(library_id, library, read_version(p), url, "NOASSERTION"))
            relationships.append((spdx_id, "CONTAINS", library_id))

    for source, target, kind in edges:
        if kind == "build":
            relationships.append((ids[target], "BUILD_DEPENDENCY_OF", ids[source]))
        else:
            relationships.append((ids[source], "DEPENDS_ON", ids[target]))
    relationships.append(("SPDXRef-DOCUMENT", "DESCRIBES", ids[root_id]))

    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    now = datetime.datetime.fromtimestamp(int(epoch), datetime.UTC) if epoch else datetime.datetime.now(datetime.UTC)
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": artifact,
        "documentNamespace": f"https://spdx.org/spdxdocs/{artifact}-{uuid.uuid4()}",
        "creationInfo": {
            "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: dockpanel-sbom.py"],
        },
        "packages": out_packages,
        "relationships": [
            {"spdxElementId": a, "relationshipType": kind, "relatedSpdxElement": b}
            for a, kind, b in sorted(set(relationships))
        ],
    }


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    json.dump(generate(sys.argv[1], sys.argv[2]), sys.stdout, indent=2)
    print()
