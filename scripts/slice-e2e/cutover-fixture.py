# SPDX-License-Identifier: AGPL-3.0-or-later
"""Two immutable releases per protocol, a fallback origin and a recording proxy."""

import base64
import gzip
import hashlib
import http.client
import http.server
import io
import json
import ssl
import sys
import tarfile
import threading
import zipfile
from pathlib import Path

client, previous, edge, gateway = sys.argv[1:]
versions = ["1.0.0", "1.1.0"] if client == "go" else ["1.0.0", "2.0.0"]
files = {}


def encode(obj):
    return json.dumps(obj).encode()


def tar(name, data):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def tar_entries(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in entries.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def zipped(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in entries.items():
            archive.writestr(zipfile.ZipInfo(name), data)
    return out.getvalue()


def sha512(data):
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def registry(version):
    root = "/v2/team/trial/"
    if client == "docker":
        layer = tar("version", version.encode())
        config = {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [digest(layer)]},
        }
        config_type = "application/vnd.oci.image.config.v1+json"
        layer_type = "application/vnd.oci.image.layer.v1.tar+gzip"
    else:
        config = {"apiVersion": "v2", "name": "trial", "version": version}
        layer = tar("trial/Chart.yaml", encode(config))
        config_type = "application/vnd.cncf.helm.config.v1+json"
        layer_type = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

    def blob(kind, body):
        files[root + "blobs/" + digest(body)] = body
        return {"mediaType": kind, "size": len(body), "digest": digest(body)}

    archive = gzip.compress(layer, mtime=0)
    manifest = encode(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": blob(config_type, encode(config)),
            "layers": [blob(layer_type, archive)],
        }
    )
    for ref in (version, digest(manifest)):
        files[root + "manifests/" + ref] = manifest
    Path(version + ".digest").write_text(digest(manifest))
    Path(version + ".layer").write_bytes(archive)


npm = {}
wheels = []
releases = {}
ruby_info_lines = []
cargo_lines = []
composer_versions = []
for v in versions:
    if client == "npm":
        path = f"/trial/-/trial-{v}.tgz"
        package = {"name": "trial", "version": v}
        files[path] = gzip.compress(
            tar("package/package.json", encode(package)), mtime=0
        )
        npm[v] = dict(
            package,
            dist={
                "tarball": previous + path,
                "integrity": "sha512-" + sha512(files[path]),
            },
        )
    elif client == "pip":
        name = f"trial-{v}-py3-none-any.whl"
        info = f"trial-{v}.dist-info/"
        entries = {
            "trial.py": f'__version__ = "{v}"',
            f"{info}METADATA": f"Metadata-Version: 2.1\nName: trial\nVersion: {v}\n",
            f"{info}WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        }
        entries[info + "RECORD"] = "".join(
            f"{p},,\n" for p in [*entries, info + "RECORD"]
        )
        path = "/files/trial/" + name
        files[path] = zipped(entries)
        hashes = {"sha256": hashlib.sha256(files[path]).hexdigest()}
        wheels.append({"filename": name, "url": previous + path, "hashes": hashes})
        releases[v] = [{"filename": name, "digests": hashes}]
    elif client == "maven":
        path = f"/test/trial/{v}/trial-{v}.pom"
        files[path] = (
            f"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>"
            f"<artifactId>trial</artifactId><version>{v}</version><packaging>pom</packaging></project>"
        ).encode()
        files[path + ".sha1"] = hashlib.sha1(files[path]).hexdigest().encode()
    elif client == "dotnet":
        path = f"/v3-flatcontainer/trial/{v}/trial.{v}.nupkg"
        files[path] = zipped(
            {
                "trial.nuspec": f"<package><metadata><id>trial</id><version>{v}</version>"
                "<authors>test</authors><description>trial</description></metadata></package>"
            }
        )
        leaf = f"/v3/registration5-gz-semver2/trial/{v}.json"
        catalog = f"/catalog/{v}.json"
        files[leaf] = encode(
            {"@id": previous + leaf, "catalogEntry": previous + catalog}
        )
        files[catalog] = encode(
            {
                "id": "trial",
                "version": v,
                "packageHash": sha512(files[path]),
                "packageHashAlgorithm": "SHA512",
            }
        )
    elif client == "go":
        gv = f"v{v}"
        mod = "module example.com/trial\n\ngo 1.22\n"
        z = zipped(
            {
                f"example.com/trial@{gv}/go.mod": mod,
                f"example.com/trial@{gv}/trial.go": f"package trial\nconst Version = {gv!r}\n",
            }
        )
        files[f"/example.com/trial/@v/{gv}.info"] = encode(
            {"Version": gv, "Time": "2026-01-01T00:00:00Z"}
        )
        files[f"/example.com/trial/@v/{gv}.mod"] = mod.encode()
        files[f"/example.com/trial/@v/{gv}.zip"] = z
    elif client == "rubygems":
        data_gz = gzip.compress(
            tar("lib/trial.rb", f'TRIAL_VERSION = "{v}"\n'.encode()), mtime=0
        )
        metadata_yaml = (
            "--- !ruby/object:Gem::Specification\n"
            "name: trial\n"
            "version: !ruby/object:Gem::Version\n"
            f"  version: {v}\n"
            "platform: ruby\n"
            "authors:\n- Example\n"
            "date: 2026-01-01 00:00:00.000000000 Z\n"
            "dependencies: []\n"
            "files:\n- lib/trial.rb\n"
            "licenses:\n- MIT\n"
            "require_paths:\n- lib\n"
            "required_ruby_version: !ruby/object:Gem::Requirement\n"
            "  requirements:\n"
            '  - - ">="\n'
            "    - !ruby/object:Gem::Version\n"
            "      version: '0'\n"
            "required_rubygems_version: !ruby/object:Gem::Requirement\n"
            "  requirements:\n"
            '  - - ">="\n'
            "    - !ruby/object:Gem::Version\n"
            "      version: '0'\n"
            "rubygems_version: 3.6.7\n"
            "specification_version: 4\n"
            "summary: trial\n"
        ).encode()
        metadata_gz = gzip.compress(metadata_yaml, mtime=0)
        checksums_yaml = (
            "---\n"
            "SHA256:\n"
            f"  metadata.gz: {hashlib.sha256(metadata_gz).hexdigest()}\n"
            f"  data.tar.gz: {hashlib.sha256(data_gz).hexdigest()}\n"
            "SHA512:\n"
            f"  metadata.gz: {hashlib.sha512(metadata_gz).hexdigest()}\n"
            f"  data.tar.gz: {hashlib.sha512(data_gz).hexdigest()}\n"
        ).encode()
        checksums_gz = gzip.compress(checksums_yaml, mtime=0)
        gem_out = io.BytesIO()
        with tarfile.open(fileobj=gem_out, mode="w") as archive:
            for member_name, member_bytes in (
                ("metadata.gz", metadata_gz),
                ("data.tar.gz", data_gz),
                ("checksums.yaml.gz", checksums_gz),
            ):
                entry = tarfile.TarInfo(member_name)
                entry.size = len(member_bytes)
                archive.addfile(entry, io.BytesIO(member_bytes))
        gem_bytes = gem_out.getvalue()
        files[f"/gems/trial-{v}.gem"] = gem_bytes
        ruby_info_lines.append(
            f"{v} |checksum:{hashlib.sha256(gem_bytes).hexdigest()}\n"
        )
    elif client == "cargo":
        crate_tar = tar_entries(
            {
                f"trial-{v}/Cargo.toml": (
                    f'[package]\nname = "trial"\nversion = "{v}"\nedition = "2021"\n'
                ).encode(),
                f"trial-{v}/src/lib.rs": f'pub const VERSION: &str = "{v}";\n'.encode(),
            }
        )
        crate_bytes = gzip.compress(crate_tar, mtime=0)
        path = f"/files/crates/trial/{v}/download"
        files[path] = crate_bytes
        cksum = hashlib.sha256(crate_bytes).hexdigest()
        cargo_lines.append(
            json.dumps(
                {
                    "name": "trial",
                    "vers": v,
                    "deps": [],
                    "cksum": cksum,
                    "features": {},
                    "yanked": False,
                },
                separators=(",", ":"),
            )
        )
    elif client == "composer":
        pkg_json = encode({"name": "example/trial", "version": v, "type": "library"})
        z = zipped(
            {
                f"example-trial-{v}/composer.json": pkg_json,
                f"example-trial-{v}/trial.php": f"<?php const VERSION = {v!r};\n".encode(),
            }
        )
        path = f"/files/example/trial-{v}.zip"
        files[path] = z
        ref = hashlib.sha1(f"example/trial-{v}".encode()).hexdigest()
        shasum = hashlib.sha1(z).hexdigest()
        composer_versions.append(
            {
                "name": "example/trial",
                "version": v,
                "version_normalized": f"{v}.0",
                "type": "library",
                "dist": {
                    "type": "zip",
                    "url": previous + path,
                    "reference": ref,
                    "shasum": shasum,
                },
            }
        )
    else:
        registry(v)

files["/trial"] = encode(
    {"name": "trial", "versions": npm, "dist-tags": {"latest": versions[-1]}}
)
files["/simple/trial/"] = encode(
    {"meta": {"api-version": "1.0"}, "name": "trial", "files": wheels}
)
files["/pypi/trial/json"] = encode({"releases": releases})
files["/v3/index.json"] = encode(
    {
        "version": "3.0.0",
        "resources": [
            {
                "@id": previous + "/v3-flatcontainer/",
                "@type": "PackageBaseAddress/3.0.0",
            }
        ],
    }
)
files["/v3-flatcontainer/trial/index.json"] = encode({"versions": versions})
files["/example.com/trial/@v/list"] = "".join(f"v{v}\n" for v in versions).encode()
files["/example.com/trial/@latest"] = encode(
    {"Version": f"v{versions[-1]}", "Time": "2026-01-01T00:00:00Z"}
)
ruby_info = ("---\n" + "".join(ruby_info_lines)).encode()
files["/info/trial"] = ruby_info
files["/names"] = b"---\ntrial\n"
files["/versions"] = (
    f"created_at: 2026-01-01T00:00:00Z\n---\ntrial {','.join(versions)} {hashlib.md5(ruby_info).hexdigest()}\n"
).encode()
files["/config.json"] = encode({"dl": previous + "/files/crates"})
files["/tr/ia/trial"] = ("\n".join(cargo_lines) + "\n").encode() if cargo_lines else b""
files["/packages.json"] = encode(
    {"packages": [], "metadata-url": previous + "/p2/%package%.json"}
)
files["/p2/example/trial.json"] = encode(
    {
        "minified": "composer/2.0",
        "packages": {"example/trial": list(reversed(composer_versions))},
    }
)
files["/v2/"] = b"{}"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never record headers or token queries.

    def do_GET(self):
        path = self.path.split("?")[0]
        if self.server.proxy:
            conn = http.client.HTTPConnection(
                gateway, timeout=30, source_address=("127.0.0.2", 0)
            )
            headers = {
                k: v for k, v in self.headers.items() if k.lower() != "x-forwarded-for"
            }
            headers["X-Forwarded-For"] = self.client_address[0]
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            conn.request(self.command, self.path, body=body, headers=headers)
            response = conn.getresponse()
            print(
                "proxy",
                self.command,
                path,
                response.status,
                response.getheader("X-Request-Id"),
                flush=True,
            )
            self.send_response_only(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ("connection", "transfer-encoding"):
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(response.read())
            conn.close()
            return

        if "Authorization" in self.headers:
            Path("credential-leak").touch()
            return self.send_error(401)
        if path not in files:
            return self.send_error(404)
        data = files[path]
        print("origin", self.command, path, digest(data), flush=True)
        self.send_response(200)
        mime = "application/json"
        if path.startswith("/simple/"):
            mime = "application/vnd.pypi.simple.v1+json"
        elif path in ("/names", "/versions") or path.startswith("/info/"):
            mime = "text/plain; charset=utf-8"
            b64 = base64.b64encode(hashlib.sha256(data).digest()).decode()
            self.send_header("Repr-Digest", f"sha-256=:{b64}:")
            self.send_header("ETag", f'"{hashlib.md5(data).hexdigest()}"')
        elif path.endswith(".gem"):
            mime = "application/octet-stream"
        elif path == "/tr/ia/trial":
            mime = "text/plain; charset=utf-8"
        elif path.startswith("/files/crates/"):
            mime = "application/octet-stream"
        if "/manifests/" in path:
            mime = "application/vnd.oci.image.manifest.v1+json"
            self.send_header("Docker-Content-Digest", digest(data))
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(data)

    do_HEAD = do_POST = do_GET


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("cert.pem", "key.pem")
for url, proxy in [(previous, False), (edge, True)]:
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", int(url.split(":")[-1])), Handler
    )
    server.proxy = proxy
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
