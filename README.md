# Hirsel package registry

This repository contains the package writer, signed log, package directory and deployment configuration for [pkg.hirsel.ai](https://pkg.hirsel.ai). The wire protocol and client commands are documented in [Hirsel](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/registry.md).

The workspace keeps the identities `hirsel.ai/registry@1`, `hirsel.ai/registry_auth@1` and `hirsel.ai/tlog@1`. Its lock and `core/vendor` hold the published dependency closure.

## Toolchain

CI builds Hirsel from the single `HIRSEL_REVISION` in [`.github/workflows/toolchain.yml`](.github/workflows/toolchain.yml). The registry reads `registry.Settings` through the `registry_policy@1` package shipped with Hirsel, so a local toolchain must include `core-packages/registry_policy-1.hpkg`.

With a toolchain built at that revision on PATH, run:

```sh
hirsel lock . --frozen --package-store core/vendor
hirsel check . --frozen --package-store core/vendor
hirsel test --workspace . --frozen --package-store core/vendor --rerun --test-timeout 300 -j 2 --backend cranelift,llvm
```

Each push to `main` publishes the deploy image to `ghcr.io/hirsel-lang/registry-local`. The run summary of the `Registry laws` workflow names its digest; consumers pin that digest, never a tag.

Run the Unix origin, readiness, and local edge checks with that same compiler.

```sh
python3 tools/registry_front.py --hirsel "$(command -v hirsel)" -v
```

See the [deployment runbook](deploy/README.md) and [qualification runbook](deploy/QUALIFY.md). The fixture generator needs the Hirsel [ML-DSA-65 ACVP vector directory](https://github.com/hirsel-lang/hirsel/tree/main/core/core/tests/vectors/mldsa65/acvp):

```sh
HIRSEL_ACVP_DIR=/path/to/hirsel/core/core/tests/vectors/mldsa65/acvp python3 fixtures/generate.py
```
