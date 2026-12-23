#!/usr/bin/env python3
"""Regenerates the signed registry law fixtures from the Hirsel registry wire spec.

Writes publish_fixture.hirsel (publish_laws) and
registry_auth/auth_fixture.hirsel (auth_laws). Every value is built here,
independently of the registry code under test: package content `C` (packages.md §1, encoding
7), library roots, `hirsel-intent-v1` intents with `publish-v5` bodies, grant sets, Ed25519,
SSHSIG and ML-DSA-65 signatures, EdDSA JWTs under the `github`, `gitlab` and `forgejo` claim
profiles and status leaf hashes.

Signing keys are test keys only: each Ed25519 seed is SHA-256 of a fixed label below, so a
rerun reproduces every byte. The SSHSIG key is the OpenSSH oracle key `ed` of
hirsel-lang/ssh laws.hirsel, and each blob built here is checked with `ssh-keygen -Y
check-novalidate` when OpenSSH is installed. The ML-DSA-65 key is NIST ACVP keyGen tgId 2
tcId 26, signed by mldsa65_sign.py, which first reproduces ACVP's own signatures. Run from the
repository root:

    python3 fixtures/generate.py

Needs the `cryptography` package.
"""

import base64
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import mldsa65_sign

HERE = pathlib.Path(__file__).resolve().parent
PUBLISH_OUT = HERE.parent / "publish_fixture.hirsel"
AUTH_OUT = HERE.parent / "registry_auth" / "auth_fixture.hirsel"

MIN_HIRSEL = "0.6.0"
SOURCE_COMMIT = "ab" * 20


# hirsel-lang/ssh laws.hirsel: the private seed of its OpenSSH key `ed`.
OPENSSH_ED_SEED = bytes.fromhex("182e1f66579280b89da5ee31e24365921f882cade437fcca3151f4c002364b91")


class Key:
    def __init__(self, label, seed=None):
        if seed is None:
            seed = hashlib.sha256(f"hirsel registry law fixture key: {label}".encode()).digest()
        self._private = Ed25519PrivateKey.from_private_bytes(seed)
        self.public = self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign(self, message):
        return self._private.sign(message)

    def b64(self):
        return base64.b64encode(self.public).decode()

    def jwk_x(self):
        return b64url(self.public)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def sha256(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def jwt(key, claims, kid="ci"):
    header = b64url(wire({"alg": "EdDSA", "kid": kid}).encode())
    payload = b64url(wire(claims).encode())
    signing_input = f"{header}.{payload}".encode()
    return f"{header}.{payload}.{b64url(key.sign(signing_input))}"


# packages.md §1: the encoding of `C`. Numbers are unsigned LEB128; text is its byte length
# followed by its UTF-8 bytes.
def number(n):
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def text(s):
    raw = s.encode()
    return number(len(raw)) + raw


FLOOR = 2

# budgets.md MEM-34: the default comptime `steps`, `bytes`, `activations` and `package_steps`.
COMPTIME = (16777216, 67108864, 4096, 33554432)


def content(name, major, minimum, bindings, files, *, patch=0):
    out = bytearray(number(7))
    for part in minimum.split("."):
        out += number(int(part))
    out += text(name) + number(major) + number(0) + number(patch) + text("") + text("charge-v1")
    out += b"".join(number(n) for n in COMPTIME)
    out += number(len(bindings))
    for alias, child, child_major, tested, minor, patch in bindings:
        out += text(alias) + text(child) + number(child_major) + number(FLOOR)
        out += bytes.fromhex(tested) + number(minor) + number(patch)
    out += number(len(files))
    for path, module, source in files:
        out += text(path) + number(1) + text(module) + text(source)
    out += number(0)
    out += number(0)
    return bytes(out)


def library_root(c):
    domain = b"hirsel.library-root.v1"
    return sha256(struct.pack("<Q", len(domain)) + domain + struct.pack("<Q", len(c)) + c)


def intent(origin, action, scope, generation, root, body):
    return wire(["hirsel-intent-v1", origin, action, scope, str(generation), root, body])


def publish_body(
    identity, version, description, enrollment, ceilings, minimum=MIN_HIRSEL, docs=None, license=None,
    source_commit=None,
):
    return [
        "publish-v5", identity, version, minimum, description, license, source_commit, enrollment, ceilings, docs,
    ]


def docs_digest(payload):
    domain = b"hirsel.package-docs.v1"
    framed = b"".join(struct.pack("<Q", len(part)) + part for part in (domain, payload))
    return "sha256:" + sha256(framed)


def ed25519_subject(key):
    return ["ed25519", key.b64()]


def owner(subject):
    return ["owner", subject]


def publisher_grant(subject, packages=None, advise=False):
    return ["publisher", subject, packages, ["advise", "publish"] if advise else ["publish"]]


# Registry §1: a grant set is sorted by the canonical bytes of each grant's subject.
def grant_set(*grants):
    return sorted(grants, key=lambda grant: wire(grant[1]).encode())


def ssh_string(data):
    return struct.pack(">I", len(data)) + data


# Registry §1 base32 (registry.md:28): RFC 4648, lowercase, no padding.
def base32(data):
    return base64.b32encode(data).decode().lower().rstrip("=")


# Registry §1 proof line (registry.md:199-204) of a canonical enrollment value.
def proof_line(value):
    return "hirsel-enroll=" + base32(hashlib.sha256(value.encode()).digest())


# Registry §1 self-certifying spelling (registry.md:235-238), H the length-framed SHA-256.
def key_scope(grants):
    domain = b"hirsel.key-scope.v1"
    data = wire(grants).encode()
    framed = struct.pack("<Q", len(domain)) + domain + struct.pack("<Q", len(data)) + data
    return "k.hirsel.ai/" + base32(hashlib.sha256(framed).digest())[:26]


# An OpenSSH authorized_keys line whose blob names `kind` and carries `key` as its key field.
def ssh_line(kind, key, comment):
    blob = ssh_string(kind.encode()) + ssh_string(key)
    return f"{kind} {base64.b64encode(blob).decode()} {comment}"


# The same proof line with its last digit changed: a line for some other enrollment.
def tampered(line):
    return line[:-1] + ("a" if line[-1] != "a" else "b")


# OpenSSH PROTOCOL.sshsig version 1: an `ssh-ed25519` signature of `message` under `namespace`
# with hash sha512, as the binary blob.
def sshsig(key, namespace, message):
    public = ssh_string(b"ssh-ed25519") + ssh_string(key.public)
    tail = ssh_string(namespace.encode()) + ssh_string(b"") + ssh_string(b"sha512")
    signed = b"SSHSIG" + tail + ssh_string(hashlib.sha512(message).digest())
    signature = ssh_string(b"ssh-ed25519") + ssh_string(key.sign(signed))
    blob = b"SSHSIG" + struct.pack(">I", 1) + ssh_string(public) + tail + ssh_string(signature)
    if shutil.which("ssh-keygen"):
        armored = base64.encodebytes(blob).decode()
        with tempfile.TemporaryDirectory() as scratch:
            path = pathlib.Path(scratch) / "sig"
            path.write_text(
                f"-----BEGIN SSH SIGNATURE-----\n{armored}-----END SSH SIGNATURE-----\n"
            )
            subprocess.run(
                ["ssh-keygen", "-Y", "check-novalidate", "-n", namespace, "-s", str(path)],
                input=message,
                check=True,
                capture_output=True,
            )
    return blob


def leaf_hash(entry):
    return sha256(b"\x00" + wire(entry).encode())


def hirsel_string(value):
    out = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    assert "\\(" not in out.replace("\\\\", "")
    return f'"{out}"'


def render(header, constants):
    lines = [f"// {line}" if line else "//" for line in header]
    for index, (name, value) in enumerate(constants):
        literal = hirsel_string(value)
        single = f"const {name}: String = {literal}"
        # `hirsel fmt` keeps the first constant directly under the header comment.
        if index:
            lines.append("")
        if len(single) <= 100:
            lines.append(single)
        else:
            lines.append(f"const {name}: String =")
            lines.append(f"    {literal}")
    return "\n".join(lines) + "\n"


def publish_fixture():
    origin = "https://pkg.example"
    scope = "acme.dev"
    time = "1369353600"
    publisher = Key("publish_laws publisher")
    rebound = Key("publish_laws rebound publisher")
    legal = Key("publish_laws legal")
    ci = Key("publish_laws OIDC issuer")
    ci_subject = ["oidc", "https://issuer.example", "123", ".github/workflows/p.yml", "release"]
    unbound = [*ci_subject[:-1], None]
    unbound_grants = grant_set(owner(ed25519_subject(publisher)), publisher_grant(unbound))
    enrollment = grant_set(owner(ed25519_subject(publisher)), publisher_grant(ci_subject))

    proof = proof_line(wire(["hirsel-enroll-v1", origin, scope, enrollment]))
    # RFC 1035 response to the _hirsel.acme.dev TXT question, with one answer.
    txt = proof.encode()
    dns_answer = (
        struct.pack("!6H", 0, 0x8180, 1, 1, 0, 0)
        + b"\x07_hirsel\x04acme\x03dev\x00\x00\x10\x00\x01"
        + struct.pack("!HHHIHB", 0xC00C, 16, 1, 60, len(txt) + 1, len(txt))
        + txt
    )

    leaf_files = [("leaf.hirsel", "leaf", "pub fn one() -> u64 { 1 }\n")]
    first_c = content("acme.dev/leaf", 1, MIN_HIRSEL, [], leaf_files)
    first_root = library_root(first_c)
    next_c = content("acme.dev/leaf", 1, MIN_HIRSEL, [], leaf_files, patch=1)
    next_root = library_root(next_c)
    child_c = content(
        "acme.dev/consumer",
        1,
        MIN_HIRSEL,
        [("dep", "acme.dev/leaf", 1, first_root, 0, 0)],
        [("consumer.hirsel", "consumer", "pub fn value() -> u64 { dep.one() }\n")],
    )
    child_root = library_root(child_c)
    wrong_floor_c = content(
        "acme.dev/consumer",
        1,
        MIN_HIRSEL,
        [("dep", "acme.dev/leaf", 1, first_root, 1, 0)],
        [("consumer.hirsel", "consumer", "pub fn value() -> u64 { dep.one() }\n")],
    )
    wrong_floor_root = library_root(wrong_floor_c)
    # Well formed and signed, but its body is a String where the signature says u64.
    mistyped_c = content(
        "acme.dev/consumer", 1, MIN_HIRSEL, [],
        [("consumer.hirsel", "consumer", "pub fn value() -> u64 { \"one\" }\n")],
    )
    mistyped_root = library_root(mistyped_c)
    extra_c = content(
        "acme.dev/extra", 1, MIN_HIRSEL, [],
        [("extra.hirsel", "extra", "pub fn two() -> u64 { 2 }\n")],
    )
    extra_root = library_root(extra_c)

    def signed(action, generation, root, body, key, frames, children, scope=scope):
        wire_intent = intent(origin, action, scope, generation, root, body)
        signature = base64.b64encode(key.sign(wire_intent.encode())).decode()
        meta = [json.loads(wire_intent), ed25519_subject(key), signature, frames, children]
        return wire(meta), wire_intent, signature

    def github_publish(generation, body, subject=ci_subject, **overrides):
        message = intent(origin, "publish", scope, generation, first_root, body)
        claims = {
            "aud": f"{origin}/intent/publish/{first_root}/{sha256(message)}",
            "exp": 1369357200,
            "iat": 1369353500,
            "iss": "https://issuer.example",
            "repository": "acme/build",
            "repository_id": "123",
            "repository_owner": "acme",
            "repository_owner_id": "42",
            "workflow_ref": "acme/build/.github/workflows/p.yml@refs/heads/main",
            "environment": "release",
            "event_name": "workflow_dispatch",
            "sha": SOURCE_COMMIT,
            **overrides,
        }
        token = jwt(ci, {k: v for k, v in claims.items() if v is not None})
        return wire([json.loads(message), subject, token, [first_root], []])

    first_body = publish_body(
        "acme.dev/leaf@1", "1.0.0", "leaf", enrollment, [], license="MIT OR Apache-2.0",
        source_commit=SOURCE_COMMIT,
    )
    first_meta = github_publish(0, first_body)
    token = json.loads(first_meta)[2]
    first_key_meta, _, _ = signed(
        "publish", 0, first_root, first_body, publisher, [first_root], []
    )

    def docs_meta(payload):
        body = publish_body(
            "acme.dev/leaf@1", "1.0.0", "leaf", enrollment, [],
            docs=docs_digest(payload), license="MIT OR Apache-2.0",
        )
        return signed("publish", 0, first_root, body, publisher, [first_root], [])[0]

    # One independent known-answer vector at the full entry cap. Keep the large
    # repeated suffix out of the generated source; the law reconstructs it.
    raw_root = bytes.fromhex(first_root)
    readme = "# λ package\n<script>alert(1)</script>\n".encode()
    usage = b"# Usage\n"
    prefix = raw_root + b"\x01" + number(len(readme)) + readme + b"\x01"
    padding = 65536 - len(prefix) - 3 - len(usage)
    prefix += number(len(usage) + padding) + usage
    both = prefix + b"x" * padding
    assert len(both) == 65536
    wrong_root = bytes(32) + both[32:]
    bad_utf8 = raw_root + b"\x01\x01\xff\x00"
    nonminimal = raw_root + b"\x01\x80\x00\x00"

    # Registry §2 release entries over signed intents, with the smallest checked facts the
    # directory reads.
    license_facts = wire({
        "authority": {"carried": {}, "reached": {}, "verdict": "pure"},
        "bindings": [],
        "header": {"identity": "acme.dev/leaf@1", "version": "1.0.0"},
        "interface": {"modules": []},
        "root": first_root,
    })

    def replayed(body):
        meta, wire_intent, signature = signed(
            "publish", 1, first_root, body, publisher, [first_root], []
        )
        auth = [ed25519_subject(publisher), sha256(wire_intent), None, signature]
        entry = [
            "release", *body[1:4], first_root, *body[4:-3], time, "1", "11" * 32,
            sha256(license_facts), "5045", auth,
        ]
        return meta, wire(entry)

    def leaf_body(license):
        return publish_body("acme.dev/leaf@1", "1.0.0", "leaf", None, [], license=license)

    licensed = replayed(leaf_body("MIT OR Apache-2.0"))
    unlicensed = replayed(leaf_body(None))
    malformed_license = replayed(leaf_body("MIT OR"))
    v4 = replayed(["publish-v4", *leaf_body(None)[1:5], *leaf_body(None)[6:]])

    child_hint = [["acme.dev/leaf@1", "1.0.0", first_root, "1"]]

    def child(ceilings, minimum=MIN_HIRSEL):
        body = publish_body("acme.dev/consumer@1", "1.0.0", "consumer", None, ceilings, minimum)
        return signed("publish", 1, child_root, body, publisher, [child_root], child_hint)[0]

    rebind_meta, _, _ = signed(
        "scope-rebind", 1, None, grant_set(owner(ed25519_subject(rebound))), publisher, [], []
    )

    # Registry §1 "Intents": a standalone `enroll` at generation "0" with a null root, signed by
    # the owner's key, and the CI publisher's first release at the generation that bind commits.
    def enroll(grants, key=publisher):
        return signed("enroll", 0, None, grants, key, [], [])[0]

    ci_body = publish_body(
        "acme.dev/leaf@1", "1.0.0", "leaf", None, [], source_commit=SOURCE_COMMIT
    )
    ci_without_commit = publish_body("acme.dev/leaf@1", "1.0.0", "leaf", None, [])

    fixed_token = jwt(
        ci,
        {
            "aud": origin,
            "exp": 1369357200,
            "iat": 1369353600,
            "iss": "https://gitlab.com",
            "project_id": "77",
            "project_path": "fixtures/replay",
            "pipeline_source": "push",
            "ci_config_ref_uri": "gitlab.com/fixtures/replay//.gitlab-ci.yml@refs/heads/main",
        },
    )

    advise_doc = (
        '{"affected":[{"package":{"ecosystem":"Hirsel","name":"acme.dev/leaf"},'
        '"versions":["1.0.0"]}],"aliases":["CVE-fixture"],"id":"OSV-1",'
        '"modified":"2013-05-24T00:00:00Z"}'
    )
    withdraw_doc = advise_doc[:-1] + ',"withdrawn":"2013-05-24T00:00:00Z"}'

    status = []
    previous = None
    for action, generation, key, payload, fields in [
        ("retire", 2, rebound, ["deprecated", "retired"], ["deprecated", "retired"]),
        ("reinstate", 2, rebound, ["active"], ["active"]),
        ("advise", 2, rebound, ["OSV-1", sha256(advise_doc)], ["OSV-1", sha256(advise_doc)]),
        ("advise", 2, rebound, ["OSV-1", sha256(withdraw_doc)], ["OSV-1", sha256(withdraw_doc)]),
        ("takedown", 0, legal, ["legal", "removed"], ["legal", "removed"]),
    ]:
        meta, wire_intent, signature = signed(
            action, generation, first_root, [previous, payload], key, [], []
        )
        auth = [ed25519_subject(key), sha256(wire_intent), None, signature]
        previous = leaf_hash([action, first_root, previous, *fields, time, auth])
        status.append((meta, previous))

    names = ["RETIRE", "REINSTATE", "ADVISE", "WITHDRAW", "TAKEDOWN"]
    return render(
        [
            "Generated by fixtures/generate.py; do not edit.",
            "Package content C (encoding 7), publish-v5 intents, Ed25519 signatures, an EdDSA JWT",
            "and status leaf hashes, built from the registry and packages specs with test keys.",
        ],
        [
            (
                "SERVICE_JWKS",
                wire(
                    {
                        "keys": [
                            {
                                "alg": "EdDSA",
                                "crv": "Ed25519",
                                "kid": "ci",
                                "kty": "OKP",
                                "x": ci.jwk_x(),
                            }
                        ]
                    }
                ),
            ),
            # The publisher domain's .well-known/hirsel-enroll line (registry.md:226).
            ("SERVICE_ENROLLMENT", proof),
            ("SERVICE_DNS_SHA256", sha256(dns_answer)),
            ("SERVICE_TOKEN", token),
            ("FIXED_SERVICE_TOKEN", fixed_token),
            *[
                (f"FIXED_ROOT_{i}", library_root(first_c.replace(b"acme.dev", f"ci{i}.test".encode())))
                for i in range(4)
            ],
            ("FIRST_META", first_meta),
            ("FIRST_KEY_META", first_key_meta),
            ("LICENSE_FACTS", license_facts),
            ("LICENSED_META", licensed[0]),
            ("LICENSED_ENTRY", licensed[1]),
            ("UNLICENSED_META", unlicensed[0]),
            ("UNLICENSED_ENTRY", unlicensed[1]),
            ("MALFORMED_LICENSE_META", malformed_license[0]),
            ("V4_META", v4[0]),
            ("V4_ENTRY", v4[1]),
            ("DOCS_META", docs_meta(both)),
            ("DOCS_PREFIX", prefix.hex()),
            ("DOCS_README", readme.hex()),
            ("DOCS_NEXT_VERSION_META", signed(
                "publish", 3, next_root,
                publish_body("acme.dev/leaf@1", "1.0.1", "no docs", None, []),
                publisher, [next_root], [],
            )[0]),
            ("DOCS_NEXT_C", next_c.hex()),
            ("DOCS_WRONG_ROOT_META", docs_meta(wrong_root)),
            ("DOCS_INVALID_UTF8_META", docs_meta(bad_utf8)),
            ("DOCS_INVALID_UTF8", bad_utf8.hex()),
            ("DOCS_NONMINIMAL_META", docs_meta(nonminimal)),
            ("DOCS_NONMINIMAL", nonminimal.hex()),
            ("CHILD_META", child([["dep", ["Clock", "Net"]]])),
            ("UNPUBLISHED_CHILD_META", signed(
                "publish", 0, child_root,
                publish_body("acme.dev/consumer@1", "1.0.0", "consumer", enrollment, [["dep", []]]),
                publisher, [child_root], child_hint,
            )[0]),
            ("WRONG_FLOOR_META", signed(
                "publish", 1, wrong_floor_root,
                publish_body("acme.dev/consumer@1", "1.0.0", "consumer", None, [["dep", []]]),
                publisher, [wrong_floor_root], child_hint,
            )[0]),
            ("MISTYPED_META", signed(
                "publish", 1, mistyped_root,
                publish_body("acme.dev/consumer@1", "1.0.0", "consumer", None, []),
                publisher, [mistyped_root], [],
            )[0]),
            # The consumer's intent declaring a minimum its head does not carry.
            ("MISMATCH_META", child([["dep", ["Clock", "Net"]]], "0.4.5")),
            ("WRONG_ALIAS_META", child([["other", []]])),
            ("CHANGED_GRANT_META", child([["dep", []]])),
            ("FIRST_C", first_c.hex()),
            ("CHILD_C", child_c.hex()),
            ("WRONG_FLOOR_C", wrong_floor_c.hex()),
            ("MISTYPED_C", mistyped_c.hex()),
            ("FIRST_ROOT", first_root),
            ("CHILD_ROOT", child_root),
            ("LEGAL_PK", legal.public.hex()),
            ("REBIND_META", rebind_meta),
            ("ENROLL_META", enroll(enrollment)),
            ("ADMIN_EXTRA_C", extra_c.hex()),
            ("ADMIN_EXTRA_ROOT", extra_root),
            ("ADMIN_GRANT_META", signed(
                "scope-rebind", 1, None,
                grant_set(*enrollment, publisher_grant(ed25519_subject(rebound))),
                publisher, [], [],
            )[0]),
            ("ADMIN_REVOKE_META", signed("scope-rebind", 2, None, enrollment, publisher, [], [])[0]),
            ("ADMIN_GRANTED_PUBLISH_META", signed(
                "publish", 2, extra_root,
                publish_body("acme.dev/extra@1", "1.0.0", "extra", None, []),
                rebound, [extra_root], [],
            )[0]),
            ("ADMIN_REVOKED_PUBLISH_META", signed(
                "publish", 3, extra_root,
                publish_body("acme.dev/extra@1", "1.0.1", "extra again", None, []),
                rebound, [extra_root], [],
            )[0]),
            ("GITLAB_ENROLL_META", signed(
                "enroll", 0, None, grant_set(owner(ed25519_subject(publisher))),
                publisher, [], [], "gitlab.com/alice",
            )[0]),
            ("GITLAB_WRONG_USER_META", signed(
                "enroll", 0, None, grant_set(owner(ed25519_subject(publisher))),
                publisher, [], [], "gitlab.com/bob",
            )[0]),
            ("GITLAB_SERVICE_KEYS", wire([
                {"id": 41, "usage_type": "auth_and_signing",
                 "key": ssh_line("ssh-ed25519", publisher.public, "owner@fixture")},
            ])),
            # A second enrollment of the same scope, by another key for its own grant set.
            ("ENROLL_OTHER_META", enroll(grant_set(owner(ed25519_subject(rebound))), rebound)),
            ("ENROLL_NO_OWNER_META", enroll([publisher_grant(ed25519_subject(publisher))])),
            (
                "ENROLL_CI_OWNER_META",
                enroll(grant_set(owner(ed25519_subject(publisher)), owner(ci_subject))),
            ),
            ("ENROLL_UNBOUND_META", enroll(unbound_grants)),
            ("PUBLISH_UNBOUND_META", signed(
                "publish", 0, first_root,
                publish_body("acme.dev/leaf@1", "1.0.0", "leaf", unbound_grants, []),
                publisher, [first_root], [],
            )[0]),
            ("CI_SUBJECT", wire(ci_subject)),
            ("CI_UNBOUND", wire(unbound)),
            ("CI_PUBLISH_META", github_publish(1, ci_body)),
            ("CI_PUSH", github_publish(1, ci_body, event_name="push")),
            ("CI_RELEASE", github_publish(1, ci_body, event_name="release")),
            ("CI_PULL_REQUEST", github_publish(1, ci_body, event_name="pull_request")),
            ("CI_TARGET", github_publish(1, ci_body, event_name="pull_request_target")),
            ("CI_WORKFLOW_RUN", github_publish(1, ci_body, event_name="workflow_run")),
            ("CI_SCHEDULE", github_publish(1, ci_body, event_name="schedule")),
            ("CI_NO_EVENT", github_publish(1, ci_body, event_name=None)),
            ("CI_WRONG_SHA", github_publish(1, ci_body, sha="cd" * 20)),
            ("CI_NO_SHA", github_publish(1, ci_body, sha=None)),
            ("CI_NO_COMMIT", github_publish(1, ci_without_commit)),
            ("CI_NO_ENVIRONMENT", github_publish(1, ci_body, subject=unbound)),
            ("CI_OTHER_ENVIRONMENT", github_publish(1, ci_body, environment="staging")),
            ("ADVISE_DOC", advise_doc),
            ("WITHDRAW_DOC", withdraw_doc),
        ]
        + [
            item
            for name, (meta, digest) in zip(names, status)
            for item in [(f"{name}_META", meta), (f"{name}_HASH", digest)]
        ],
    )


def auth_fixture():
    origin = "https://pkg.hirsel.ai"
    issuer = "https://token.actions.example"
    gitlab = "https://gitlab.example"
    forgejo = "https://forgejo.example"
    scope = "github.com/acme"
    domain = "acme.dev"
    root_a = "3fa0b782d93c5e3eb44c73c26e2ba180862253051ca63e3f6c003f121e43dee9"
    root_b = "187d1e1208b41f7d6d91e120805544e5fe2fb6ceef85d14949f54e1b2b0b04be"
    ci = Key("auth_laws OIDC issuer")
    rotated = Key("auth_laws rotated issuer")
    publisher = Key("auth_laws publisher")
    ssh = Key("OpenSSH oracle key ed", OPENSSH_ED_SEED)
    assert ssh.public.hex() == "ae6842f8287a96eb0ab0710b38f7dd3e3c96c36b7571bc2b59055dd965153c6f"
    mldsa65_sign.self_check()
    mldsa_seed, mldsa_public, _ = mldsa65_sign.acvp_key()
    _, mldsa_secret = mldsa65_sign.key_gen(mldsa_seed)
    workflow = ".github/workflows/publish.yml"
    ci_subject = ["oidc", issuer, "123", workflow, "release"]
    grants = grant_set(owner(ed25519_subject(publisher)), publisher_grant(ci_subject))

    def release(release_scope, generation, enrollment):
        body = publish_body(
            f"{release_scope}/pkg@1", "1.0.0", "fixture", enrollment, [], license="MIT OR Apache-2.0",
            source_commit=SOURCE_COMMIT if release_scope == scope else None,
        )
        return intent(origin, "publish", release_scope, generation, root_a, body)

    def token(
        key,
        aud,
        iss=issuer,
        owner_login="acme",
        repo_id="123",
        flow="publish",
        ref="refs/heads/main",
        environment="release",
        event="workflow_dispatch",
        sha=SOURCE_COMMIT,
        kid="ci",
    ):
        claims = {
            "iss": iss,
            "aud": aud,
            "exp": 200,
            "iat": 90,
            "nbf": 90,
            "repository_owner": owner_login,
            "repository_owner_id": "42",
            "repository_id": repo_id,
            "repository": f"{owner_login}/build",
            "workflow_ref": f"{owner_login}/build/.github/workflows/{flow}.yml@{ref}",
        }
        if environment is not None:
            claims["environment"] = environment
        if event is not None:
            claims["event_name"] = event
        if sha is not None:
            claims["sha"] = sha
        return jwt(key, claims, kid)

    # Registry §1 claim profile `gitlab`: the audience is exactly the origin.
    def gitlab_token(source="push", project_path="acme/build", config_path="acme/build", exp=200):
        return jwt(
            ci,
            {
                "iss": gitlab,
                "aud": origin,
                "exp": exp,
                "iat": 90,
                "project_id": "77",
                "project_path": project_path,
                "pipeline_source": source,
                "ci_config_ref_uri": f"gitlab.example/{config_path}//.gitlab-ci.yml@refs/heads/main",
            },
        )

    # Registry §1 claim profile `forgejo`: GitHub's claims under a fixed audience.
    def forgejo_token(repo_id="321", environment=None, null_environment=False):
        claims = {
            "iss": forgejo,
            "aud": origin,
            "exp": 200,
            "iat": 90,
            "repository_owner": "acme",
            "repository_owner_id": "42",
            "repository_id": repo_id,
            "repository": "acme/build",
            "workflow_ref": "acme/build/.forgejo/workflows/publish.yml@refs/heads/main",
        }
        if environment is not None or null_environment:
            claims["environment"] = environment
        return jwt(ci, claims)

    def publish_aud(wire_intent):
        return f"{origin}/intent/publish/{root_a}/{sha256(wire_intent)}"

    first_intent = release(scope, 0, grants)
    renamed = publish_aud(release(scope, 1, None))
    first = token(ci, publish_aud(first_intent))
    domain_grants = grant_set(owner(ed25519_subject(publisher)))
    domain_intent = release(domain, 0, domain_grants)
    later_intent = release(domain, 1, None)
    status_intent = intent(
        origin, "retire", domain, 1, root_a, [None, ["security", "broken"]]
    )
    # Registry §1 "Intents": the standalone `enroll` of the same scope and grant set, and the
    # CI job's PerIntent token for it, whose audience names "-" for the null root.
    enroll_intent = intent(origin, "enroll", scope, 0, None, grants)
    enroll_aud = f"{origin}/intent/enroll/-/{sha256(enroll_intent)}"
    advise = intent(origin, "advise", scope, 1, root_a, [None, ["OSV-1", root_b]])
    advise_aud = f"{origin}/intent/advise/{root_a}/{sha256(advise)}"

    def jwks(key, kid="ci"):
        return wire(
            {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": key.jwk_x(), "alg": "EdDSA"}]}
        )

    def b64(data):
        return base64.b64encode(data).decode()

    def value(enroll_scope):
        return wire(["hirsel-enroll-v1", origin, enroll_scope, domain_grants])

    def line(enroll_scope):
        return proof_line(value(enroll_scope))

    owner_line = ssh_line("ssh-ed25519", publisher.public, "owner@fixture")
    self_scope = key_scope(domain_grants)

    def account(ident, field, text, login):
        return wire({"login": login, "id": ident, field: text})

    def keys(*lines):
        return wire([{"id": i + 1, "key": k, "title": "fixture"} for i, k in enumerate(lines)])

    def enroll_sig(enroll_scope):
        body = intent(origin, "enroll", enroll_scope, 0, None, domain_grants)
        return b64(publisher.sign(body.encode()))

    genesis = [
        ("LINE_DNS", line("acme.dev")),
        ("LINE_DNS_BAD", tampered(line("bad-dns.dev"))),
        ("LINE_SPLIT", line("split.dev")),
        ("LINE_WEB", line("web.dev")),
        ("LINE_WEB_BAD", tampered(line("bad-web.dev"))),
        # The removed JSON-equality domain record: the canonical value itself as the document.
        ("OLD_DOCUMENT", value("old.dev")),
        ("ORG_ACME", account(42, "description", "Builds\n" + line("github.com/acme"), "acme")),
        ("ORG_BAD", account(48, "description", tampered(line("github.com/badorg")), "badorg")),
        ("USER_ALICE", account(43, "bio", None, "alice")),
        ("USER_CAROL", account(44, "bio", None, "carol")),
        ("USER_BOB", account(45, "bio", "no proof here", "bob")),
        ("USER_DAVE", account(46, "bio", "Hello\n" + line("github.com/dave"), "dave")),
        ("USER_EVE", account(47, "bio", tampered(line("github.com/eve")), "eve")),
        ("TEAM_ORG", account(7, "description", line("git.acme.dev/team"), "team")),
        # GitLab Users API: GET /users?username= returns an array with username and id.
        ("GITLAB_USERS", wire([
            {"id": 71, "username": "Alice", "bio": None},
            {"id": 72, "username": "other", "bio": line("gitlab.com/alice")},
        ])),
        ("GITLAB_AMBIGUOUS", wire([
            {"id": 73, "username": "ambiguous", "bio": None},
            {"id": 74, "username": "Ambiguous", "bio": line("gitlab.com/ambiguous")},
        ])),
        ("GITLAB_OWNER_KEYS", wire([{"id": 75, "usage_type": "signing", "key": owner_line}])),
        ("GITLAB_ENROLL_SIG", enroll_sig("gitlab.com/alice")),
        ("GITLAB_AMBIGUOUS_SIG", enroll_sig("gitlab.com/ambiguous")),
        ("CACHE_LINE", line("cache.example")),
        ("CACHE_ENROLL_SIG", enroll_sig("cache.example")),
        ("OWNER_SSH", owner_line),
        ("SIGNING_OWNER", keys(owner_line)),
        # An RSA blob carrying the owner's 32 key bytes: a key type that never matches.
        ("RSA_SSH", ssh_line("ssh-rsa", publisher.public, "rsa@fixture")),
        ("SIGNING_RSA", keys(ssh_line("ssh-rsa", publisher.public, "rsa@fixture"))),
        ("SIGNING_OTHER", keys(ssh_line("ssh-ed25519", ssh.public, "other@fixture"))),
        ("SIGNING_NONE", "[]"),
        ("SELF_SCOPE", self_scope),
        ("SELF_SCOPE_BAD", tampered(self_scope)),
        (
            "SELF_EVIDENCE",
            wire(["self-certified", None, None, json.loads(value(self_scope)), []]),
        ),
        # Registry §1 evidence (registry.md:283-293) up to the first fetch's time: the login
        # list match, its account, the value, and the user record read first.
        (
            "LOGIN_EVIDENCE_HEAD",
            wire(["forge-keys", "login", ["github", "https://api.github.com", "44"],
                  json.loads(value("github.com/carol"))])[:-1]
            + ',[["https://api.github.com/users/carol",',
        ),
    ]

    return render(
        [
            "Generated by fixtures/generate.py; do not edit.",
            "Registry §1 and §3 intents and grant sets, EdDSA JWTs under the github, gitlab and forgejo",
            "claim profiles, and Ed25519, SSHSIG (OpenSSH oracle key) and ML-DSA-65 (ACVP keyGen tgId 2",
            "tcId 26) signatures, built from the spec with test keys.",
        ],
        [
            ("ORIGIN", origin),
            ("ISSUER", issuer),
            ("GITLAB", gitlab),
            ("FORGEJO", forgejo),
            ("SCOPE", scope),
            ("DOMAIN", domain),
            ("ROOT_A", root_a),
            ("ROOT_B", root_b),
            ("JWKS", jwks(ci)),
            ("ROTATED_JWKS", jwks(rotated, "next")),
            ("ROTATED_JOB", token(rotated, renamed, kid="next")),
            ("SOURCE_COMMIT", SOURCE_COMMIT),
            ("PUBLIC_KEY", publisher.b64()),
            ("FIRST", first),
            # The same job after its organization was renamed, run from a tag.
            ("RENAME", token(ci, renamed, owner_login="renamed", ref="refs/tags/release-12")),
            ("BAD_ISSUER", token(ci, renamed, iss=gitlab)),
            ("OTHER_REPO", token(ci, renamed, repo_id="124")),
            ("OTHER_FLOW", token(ci, renamed, flow="other")),
            ("EXTRA_AUD", token(ci, [renamed, "extra"])),
            ("BARE_AUD", token(ci, origin)),
            ("NO_ENVIRONMENT", token(ci, renamed, environment=None)),
            ("IN_STAGING", token(ci, renamed, environment="staging")),
            ("GITLAB_JOB", gitlab_token()),
            ("GITLAB_MERGE_REQUEST", gitlab_token(source="merge_request_event")),
            ("GITLAB_OTHER_PROJECT", gitlab_token(config_path="mallory/fork")),
            ("GITLAB_LONG", gitlab_token(exp=90 + 3601)),
            ("FORGEJO_JOB", forgejo_token()),
            ("FORGEJO_NULL_ENVIRONMENT", forgejo_token(null_environment=True)),
            ("FORGEJO_OTHER_REPO", forgejo_token(repo_id="322")),
            ("FORGEJO_IN_RELEASE", forgejo_token(environment="release")),
            ("DOMAIN_SIG", b64(publisher.sign(domain_intent.encode()))),
            ("STATUS_SIG", b64(publisher.sign(status_intent.encode()))),
            ("SSH_KEY", ssh.b64()),
            ("SSH_SIG", b64(sshsig(ssh, "hirsel-intent", later_intent.encode()))),
            # The same key and intent under OpenSSH's file-signing namespace.
            ("SSH_FILE_SIG", b64(sshsig(ssh, "file", later_intent.encode()))),
            ("MLDSA_KEY", b64(mldsa_public)),
            ("MLDSA_SIG", b64(mldsa65_sign.sign(mldsa_secret, later_intent.encode()))),
            *genesis,
            ("FIRST_INTENT", first_intent),
            ("FIRST_ROW", wire([ci_subject, sha256(first_intent), sha256(first), None])),
            ("ENROLL_INTENT", enroll_intent),
            ("ENROLL_TOKEN", token(ci, enroll_aud, sha=None)),
            ("ENROLL_NO_EVENT", token(ci, enroll_aud, event=None, sha=None)),
            ("ADVISE_TOKEN", token(ci, advise_aud, sha=None)),
            ("ADVISE_SCHEDULED", token(ci, advise_aud, event="schedule", sha=None)),
        ],
    )


def main():
    PUBLISH_OUT.write_text(publish_fixture())
    AUTH_OUT.write_text(auth_fixture())


if __name__ == "__main__":
    main()
