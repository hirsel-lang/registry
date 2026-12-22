# Hirsel package registry

This repository contains the package writer, signed log, package directory and deployment configuration for [pkg.hirsel.ai](https://pkg.hirsel.ai). The wire protocol and client commands are documented in [Hirsel](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/registry.md).

The workspace keeps the identities `hirsel.ai/registry@1`, `hirsel.ai/registry_auth@1` and `hirsel.ai/tlog@1`. Its lock and `core/vendor` hold the published dependency closure.

## Toolchain

CI runs on the `bootstrap-53d77cb7` compiler seed, which the pinned [`setup-hirsel-direct`](https://github.com/hirsel-lang/.github/blob/main/.github/actions/setup-hirsel-direct/action.yml) action downloads and checks. The registry reads `registry.Settings` through the `registry_policy@1` package bundled with Hirsel.

With the seed on PATH, run these for each of `.`, `registry_auth` and `tlog`:

```sh
hirsel lock . --frozen --package-store core/vendor
hirsel check registry_auth --frozen --package-store core/vendor
hirsel test registry_auth --all --frozen --package-store core/vendor --grant Tasks --grant Clock --grant Net --grant Random --rerun --test-timeout 300 -j 2
```

The seed cannot build `.` because it predates `core.compiler`, and it cannot run the `tlog` laws because it lacks `secret.sign`. Those jobs, the front checks and the end-to-end run stay red until CI moves to a seed with both.

Run the Unix origin, readiness, and local edge checks with that same compiler.

```sh
python3 tools/registry_front.py --hirsel "$(command -v hirsel)" -v
```

See the [deployment runbook](deploy/README.md) and [qualification runbook](deploy/QUALIFY.md). The fixture generator needs the Hirsel [ML-DSA-65 ACVP vector directory](https://github.com/hirsel-lang/hirsel/tree/main/core/core/tests/vectors/mldsa65/acvp):

```sh
HIRSEL_ACVP_DIR=/path/to/hirsel/core/core/tests/vectors/mldsa65/acvp python3 fixtures/generate.py
```

## Publisher documents

A `publish-v5` intent can authenticate a `README.md` and `USAGE.md` without changing the package code root. Request them explicitly at `/p/<identity>/<version>/README.md` or `/p/<identity>/<version>/USAGE.md`. The `.md` routes return the original UTF-8 bytes as plain text; the `.json` routes wrap the original text, and the `.html` routes show escaped excerpts. Successful responses include `X-Hirsel-Content-Trust: Untrusted publisher text`; JSON and HTML also show that label in the body. Responses are not cached. Unpublished documents return 404 with a link to the checked, generated `overview.md`.

## Local boot

The `Registry local boot` workflow cuts a `local-boot-<sha>` release whose asset `registry-local-boot-linux-x86_64-<sha>.tar.gz` holds a loopback Front and writer, [`deploy/local/boot`](deploy/local/boot) and the pinned toolchain; its `.sha256` sits beside it. Cut one from an hl checkout with `tools/ci-dispatch local-boot.yml main -R hirsel-lang/registry`, or pack one locally with `sh deploy/local/pack.sh TOOLCHAIN OUTDIR`.

```sh
tar -xzf registry-local-boot-linux-x86_64-<sha>.tar.gz
registry-local-boot-linux-x86_64-<sha>/boot
```

`boot` serves HTTPS on `127.0.0.1` at an ephemeral port, keeps the registry in memory under a CA, signing keys and state directory made for the run, and prints one JSON line once it serves:

```json
{"url":"https://127.0.0.1:PORT","ca":"STATE/ca.pem","release_key":"...","status_key":"...","legal_key":"...","state":"STATE"}
```

Point a client at it with `SSL_CERT_FILE` set to `ca` and a `user_v1.Route(prefix: Global, url, release_key, status_key, legal_key, quorum: Preview)`. It admits self-certifying scopes only (`hirsel registry enroll --self-certified`). Submissions need a toolchain with the compiler workers under `libexec/hirsel` and a cgroup that delegates `memory` and `pids` to the user; without them every submission answers 503. SIGTERM or SIGINT stops both processes and removes the state directory.
