#!/usr/bin/env python3
"""Apply the package edge policy with the operator's sourced Cloudflare environment."""

import argparse
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.request

DIRECTORY = Path(__file__).resolve().parent
API = "https://api.cloudflare.com/client/v4"
HOST = "pkg.hirsel.ai"
WORKER = "hirsel-pkg-edge"
TIERED = "/cache/tiered_cache_smart_topology_enable"


class CloudflareError(Exception):
    def __init__(self, status, errors):
        super().__init__(f"Cloudflare HTTP {status}, error codes {errors}")
        self.status = status
        self.errors = errors


def call(method, path, body=None, *, content_type="application/json"):
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    request = urllib.request.Request(
        API + path, data=body, method=method,
        headers={
            "Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"],
            "Content-Type": content_type,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            result = json.load(reply)
    except urllib.error.HTTPError as error:
        # Never print an API body, which can include submitted data.
        try:
            errors = [item["code"] for item in json.load(error).get("errors", [])]
        except (ValueError, KeyError):
            errors = []
        raise CloudflareError(error.code, errors) from None
    if not result["success"]:
        raise CloudflareError(200, [item["code"] for item in result["errors"]])
    return result["result"]


def zone(method, path, body=None):
    return call(method, "/zones/" + os.environ["CLOUDFLARE_ZONE_ID"] + path, body)


def ruleset(phase, method="GET", rules=None):
    return zone(method, "/rulesets/phases/" + phase + "/entrypoint",
                None if rules is None else {"rules": rules})


def install_rule(phase, rule, *, last=False):
    """Update an owned rule without disturbing other rules in a shared phase."""
    try:
        live = ruleset(phase)
    except CloudflareError as error:
        if error.status != 404 or 10003 not in error.errors:
            raise
        return ruleset(phase, "PUT", [rule])
    entry = "/rulesets/" + live["id"] + "/rules"
    for current in live["rules"]:
        if current.get("ref") == rule["ref"]:
            body = rule
            if last and current != live["rules"][-1]:
                body = rule | {"position": {"after": live["rules"][-1]["id"]}}
            return zone("PATCH", entry + "/" + current["id"], body)
    return zone("POST", entry, rule)


def set_cache(policy, hold):
    rules = policy["cache_rules"].copy()
    if hold:
        rules.append({
            "ref": "hirsel_pkg_generation_hold",
            "description": "Bypass Registry generation-dependent URLs during re-genesis",
            "action": "set_cache_settings",
            "action_parameters": {"cache": False, "browser_ttl": {"mode": "respect_origin"}},
            "expression": policy["genesis"]["expression"],
            "enabled": True,
        })
    # Keep other host policies in relative order, including temporary staging rules.
    live = ruleset("http_request_cache_settings")
    owned = {rule["ref"] for rule in rules} | {
        "4d77fad7eaf647de9f48afd4baceb0cc",
        "92793c0c65d14338b2c5ffb4027fb679",
        "hirsel_pkg_generation_hold",
    }
    writable = ("id", "ref", "description", "expression", "action", "action_parameters", "enabled")
    other_rules = [
        {key: rule[key] for key in writable if key in rule}
        for rule in live["rules"] if rule.get("ref") not in owned
    ]
    result = ruleset("http_request_cache_settings", "PUT", other_rules + rules)
    print(f"Cache ruleset v{result['version']}, generation hold {'on' if hold else 'off'}")


def upload_worker(canary_host):
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    boundary = "hirsel-pkg-edge-upload"
    settings = {"main_module": "edge.mjs", "compatibility_date": "2026-11-01"}
    if canary_host != HOST:
        settings["bindings"] = [{"name": "CANARY_HOST", "type": "plain_text", "text": canary_host}]
    metadata = json.dumps(settings)
    bundle = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n'
        f"Content-Type: application/json\r\n\r\n{metadata}\r\n"
        f'--{boundary}\r\nContent-Disposition: form-data; name="edge.mjs"; filename="edge.mjs"\r\n'
        "Content-Type: application/javascript+module\r\n\r\n"
    ).encode() + (DIRECTORY / "edge.mjs").read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    call("PUT", f"/accounts/{account}/workers/scripts/{WORKER}", bundle,
         content_type="multipart/form-data; boundary=" + boundary)
    print("Registry edge Worker uploaded")


def route_worker(host):
    path = "/workers/routes"
    desired = {"pattern": host + "/*", "script": WORKER}
    for route in zone("GET", path):
        if route["pattern"] == desired["pattern"]:
            if route.get("script") != WORKER:
                raise SystemExit(f"Existing Worker route owns {host}")
            return
    zone("POST", path, desired)


def purge_genesis(policy):
    rules = ruleset("http_request_cache_settings")
    if not any(r.get("ref") == "hirsel_pkg_generation_hold" and r["enabled"] for r in rules["rules"]):
        raise SystemExit("Apply hold-genesis before purging generation-dependent URLs")
    zone("POST", "/purge_cache", {"prefixes": policy["genesis"]["purge_prefixes"]})
    zone("POST", "/purge_cache", {"files": policy["genesis"]["purge_files"]})
    print("Purged both log families and derived URLs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("status", "tiered", "upload-worker", "route-worker",
                                            "apply-rules", "hold-genesis", "purge-genesis", "resume-genesis"))
    parser.add_argument("--host", default=HOST)
    args = parser.parse_args()
    policy = json.loads((DIRECTORY / "cloudflare.json").read_text())
    if policy["schema_version"] != 1:
        raise SystemExit("Unsupported cloudflare.json schema version")
    match args.command:
        case "status":
            print(f"Cache ruleset v{ruleset('http_request_cache_settings')['version']}")
            print(f"Smart Tiered Cache {zone('GET', TIERED)['value']}")
        case "tiered":
            print(f"Smart Tiered Cache {zone('PATCH', TIERED, {'value': policy['smart_tiered_cache']})['value']}")
        case "upload-worker":
            upload_worker(args.host)
        case "route-worker":
            route_worker(args.host)
        case "apply-rules":
            live = ruleset("http_request_cache_settings")
            if any(rule.get("ref") == "hirsel_pkg_generation_hold" for rule in live["rules"]):
                raise SystemExit("Generation hold in effect. Use resume-genesis after the second purge.")
            install_rule("http_request_firewall_custom", policy["request_guard"])
            install_rule("http_response_compression", policy["compression"], last=True)
            set_cache(policy, hold=False)
        case "hold-genesis":
            set_cache(policy, hold=True)
        case "purge-genesis":
            purge_genesis(policy)
        case "resume-genesis":
            set_cache(policy, hold=False)


if __name__ == "__main__":
    try:
        main()
    except (CloudflareError, urllib.error.URLError, KeyError) as error:
        sys.exit(f"Cloudflare operation failed: {error}")
