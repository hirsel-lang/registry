#!/usr/bin/env python3
"""Regenerates the signed registry law fixtures from the wire rules of docs/spec/registry.md.

Writes core/programs/registry/publish_fixture.hirsel (publish_laws) and
core/programs/registry_auth/auth_fixture.hirsel (auth_laws). Every value is built here,
independently of the registry code under test: package content `C` (packages.md §1, encoding
4), library roots, `hirsel-intent-v1` intents with `publish-v3` bodies, Ed25519 signatures,
EdDSA JWTs and status leaf hashes.

Signing keys are test keys only: each Ed25519 seed is SHA-256 of a fixed label below, so a
rerun reproduces every byte. Run from the repository root:

    python3 core/programs/registry/fixtures/generate.py

Needs the `cryptography` package.
"""

import base64
import hashlib
import json
import pathlib
import struct

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = pathlib.Path(__file__).resolve().parent
PUBLISH_OUT = HERE.parent / "publish_fixture.hirsel"
AUTH_OUT = HERE.parent.parent / "registry_auth" / "auth_fixture.hirsel"

MIN_HIRSEL = "0.4.4"


class Key:
    def __init__(self, label):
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


def jwt(key, claims):
    header = b64url(wire({"alg": "EdDSA", "kid": "ci"}).encode())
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


def content(name, major, minimum, bindings, files):
    out = bytearray(number(4))
    for part in minimum.split("."):
        out += number(int(part))
    out += text(name) + number(major) + number(0) + number(0) + text("") + text("charge-v1")
    out += number(len(bindings))
    for alias, child, child_major, tested, minor, patch in bindings:
        out += text(alias) + text(child) + number(child_major) + number(FLOOR)
        out += bytes.fromhex(tested) + number(minor) + number(patch)
    out += number(len(files))
    for path, module, source in files:
        out += text(path) + number(1) + text(module) + text(source)
    out += number(0)
    return bytes(out)


def library_root(c):
    domain = b"hirsel.library-root.v1"
    return sha256(struct.pack("<Q", len(domain)) + domain + struct.pack("<Q", len(c)) + c)


def intent(origin, action, scope, generation, root, body):
    return wire(["hirsel-intent-v1", origin, action, scope, str(generation), root, body])


def publish_body(identity, version, description, enrollment, ceilings, minimum=MIN_HIRSEL):
    return ["publish-v3", identity, version, minimum, description, None, enrollment, ceilings]


def ed25519_subject(key):
    return ["ed25519", key.b64()]


def leaf_hash(entry):
    return sha256(b"\x00" + wire(entry).encode())


def hirsel_string(value):
    out = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    assert "\\(" not in out.replace("\\\\", "")
    return f'"{out}"'


def render(header, constants):
    lines = [f"// {line}" if line else "//" for line in header]
    for name, value in constants:
        literal = hirsel_string(value)
        single = f"const {name}: String = {literal}"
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
    ci_subject = [
        "oidc",
        "https://issuer.example",
        "repo/123",
        "123/.github/workflows/p.yml@refs/heads/main",
    ]
    enrollment = [ed25519_subject(publisher), ci_subject]

    first_c = content(
        "acme.dev/leaf", 1, MIN_HIRSEL, [], [("leaf.hirsel", "leaf", "pub fn one() -> u64 { 1 }\n")]
    )
    first_root = library_root(first_c)
    child_c = content(
        "acme.dev/consumer",
        1,
        MIN_HIRSEL,
        [("dep", "acme.dev/leaf", 1, first_root, 0, 0)],
        [("consumer.hirsel", "consumer", "pub fn value() -> u64 { dep.one() }\n")],
    )
    child_root = library_root(child_c)

    def signed(action, generation, root, body, key, frames, children):
        wire_intent = intent(origin, action, scope, generation, root, body)
        signature = base64.b64encode(key.sign(wire_intent.encode())).decode()
        meta = [json.loads(wire_intent), ed25519_subject(key), signature, frames, children]
        return wire(meta), wire_intent, signature

    first_body = publish_body("acme.dev/leaf@1", "1.0.0", "leaf", enrollment, [])
    first_intent = intent(origin, "publish", scope, 0, first_root, first_body)
    token = jwt(
        ci,
        {
            "aud": f"{origin}/intent/publish/{first_root}/{sha256(first_intent)}",
            "exp": 1369357200,
            "iat": 1369353500,
            "iss": "https://issuer.example",
            "repository": "acme/build",
            "repository_id": "123",
            "repository_owner": "acme",
            "repository_owner_id": "42",
            "workflow_ref": "acme/build/.github/workflows/p.yml@refs/heads/main",
        },
    )
    first_meta = wire([json.loads(first_intent), ci_subject, token, [first_root], []])
    first_key_meta, _, _ = signed(
        "publish", 0, first_root, first_body, publisher, [first_root], []
    )

    child_hint = [["acme.dev/leaf@1", "1.0.0", first_root, "1"]]

    def child(ceilings, minimum=MIN_HIRSEL):
        body = publish_body("acme.dev/consumer@1", "1.0.0", "consumer", None, ceilings, minimum)
        return signed("publish", 1, child_root, body, publisher, [child_root], child_hint)[0]

    rebind_meta, _, _ = signed(
        "scope-rebind", 1, None, [ed25519_subject(rebound)], publisher, [], []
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
            "Generated by core/programs/registry/fixtures/generate.py; do not edit.",
            "Package content C (encoding 4), publish-v3 intents, Ed25519 signatures, an EdDSA JWT",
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
            ("SERVICE_ENROLLMENT", wire(["hirsel-enroll-v1", origin, scope, enrollment])),
            ("SERVICE_TOKEN", token),
            ("FIRST_META", first_meta),
            ("FIRST_KEY_META", first_key_meta),
            ("CHILD_META", child([["dep", ["Clock", "Net"]]])),
            # The consumer's intent declaring a minimum its head does not carry.
            ("MISMATCH_META", child([["dep", ["Clock", "Net"]]], "0.4.5")),
            ("WRONG_ALIAS_META", child([["other", []]])),
            ("CHANGED_GRANT_META", child([["dep", []]])),
            ("FIRST_C", first_c.hex()),
            ("CHILD_C", child_c.hex()),
            ("FIRST_ROOT", first_root),
            ("CHILD_ROOT", child_root),
            ("LEGAL_PK", legal.public.hex()),
            ("REBIND_META", rebind_meta),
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
    forge_two = "https://ci.other.example"
    scope = "github.com/acme"
    domain = "acme.dev"
    root_a = "3fa0b782d93c5e3eb44c73c26e2ba180862253051ca63e3f6c003f121e43dee9"
    root_b = "187d1e1208b41f7d6d91e120805544e5fe2fb6ceef85d14949f54e1b2b0b04be"
    ci = Key("auth_laws OIDC issuer")
    other_ci = Key("auth_laws second OIDC issuer")
    publisher = Key("auth_laws publisher")
    workflow = "123/.github/workflows/publish.yml@refs/heads/main"
    ci_subject = ["oidc", issuer, "owner/42", workflow]
    moved_subject = [
        "oidc",
        forge_two,
        "repo/77",
        "77/.github/workflows/publish.yml@refs/heads/main",
    ]

    def release(release_scope, generation, enrollment):
        body = publish_body(f"{release_scope}/pkg@1", "1.0.0", "fixture", enrollment, [])
        return intent(origin, "publish", release_scope, generation, root_a, body)

    def token(key, aud, iss=issuer, owner="acme", owner_id="42", repo_id="123", flow="publish"):
        return jwt(
            key,
            {
                "iss": iss,
                "aud": aud,
                "exp": 200,
                "iat": 90,
                "nbf": 90,
                "repository_owner": owner,
                "repository_owner_id": owner_id,
                "repository_id": repo_id,
                "repository": f"{owner}/build",
                "workflow_ref": f"{owner}/build/.github/workflows/{flow}.yml@refs/heads/main",
            },
        )

    def publish_aud(wire_intent):
        return f"{origin}/intent/publish/{root_a}/{sha256(wire_intent)}"

    first_intent = release(scope, 0, [ci_subject])
    renamed = publish_aud(release(scope, 1, None))
    first = token(ci, publish_aud(first_intent))
    move_intent = intent(origin, "scope-rebind", scope, 1, None, [moved_subject])
    domain_intent = release(domain, 0, [ed25519_subject(publisher)])
    status_intent = intent(
        origin, "retire", domain, 1, root_a, [None, ["security", "broken"]]
    )
    enrollment_document = ["hirsel-enroll-v1", origin, scope, [ci_subject]]

    def jwks(key):
        return wire(
            {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "ci", "x": key.jwk_x(), "alg": "EdDSA"}]}
        )

    return render(
        [
            "Generated by core/programs/registry/fixtures/generate.py; do not edit.",
            "Registry §1 and §3 intents, EdDSA JWTs and Ed25519 signatures built from the spec with",
            "test keys: distinct issuer and publisher keys.",
        ],
        [
            ("ORIGIN", origin),
            ("ISSUER", issuer),
            ("FORGE_TWO", forge_two),
            ("SCOPE", scope),
            ("DOMAIN", domain),
            ("ROOT_A", root_a),
            ("ROOT_B", root_b),
            ("JWKS", jwks(ci)),
            ("OTHER_JWKS", jwks(other_ci)),
            ("PUBLIC_KEY", publisher.b64()),
            ("FIRST", first),
            ("RENAME", token(ci, renamed, owner="renamed")),
            ("BAD_ISSUER", token(ci, renamed, iss=forge_two)),
            ("OTHER_OWNER", token(ci, renamed, owner_id="43")),
            ("OTHER_REPO", token(ci, renamed, repo_id="124")),
            ("OTHER_FLOW", token(ci, renamed, flow="other")),
            ("EXTRA_AUD", token(ci, [renamed, "extra"])),
            (
                "MOVE",
                token(
                    ci,
                    f"{origin}/intent/scope-rebind/-/{sha256(move_intent)}",
                    owner="renamed",
                ),
            ),
            (
                "AFTER_MOVE",
                token(
                    other_ci,
                    publish_aud(release(scope, 2, None)),
                    iss=forge_two,
                    owner="new",
                    owner_id="7",
                    repo_id="77",
                ),
            ),
            ("DOMAIN_SIG", base64.b64encode(publisher.sign(domain_intent.encode())).decode()),
            ("STATUS_SIG", base64.b64encode(publisher.sign(status_intent.encode())).decode()),
            (
                "ORG_DOCUMENT",
                wire(
                    {
                        "login": "acme",
                        "id": 42,
                        "description": "Builds\nhirsel-enroll-v1="
                        + sha256(wire(enrollment_document)),
                    }
                ),
            ),
            (
                "DOMAIN_DOCUMENT",
                wire(["hirsel-enroll-v1", origin, domain, [ed25519_subject(publisher)]]),
            ),
            ("FIRST_INTENT", first_intent),
            ("FIRST_ROW", wire([ci_subject, sha256(first_intent), sha256(first), None])),
            (
                "FIRST_EVIDENCE",
                wire([issuer, "https://api.github.com/orgs/acme", enrollment_document]),
            ),
        ],
    )


def main():
    PUBLISH_OUT.write_text(publish_fixture())
    AUTH_OUT.write_text(auth_fixture())


if __name__ == "__main__":
    main()
