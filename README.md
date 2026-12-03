# Hirsel package registry

This repository contains the package writer, signed log, package directory and deployment configuration for [pkg.hirsel.ai](https://pkg.hirsel.ai). The wire protocol and client commands are documented in [Hirsel](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/registry.md).

The workspace keeps the identities `hirsel.ai/registry@1`, `hirsel.ai/registry_auth@1` and `hirsel.ai/tlog@1`. Its lock and `core/vendor` hold the published dependency closure.

## Local split candidate

The registry reads `registry.Settings` through the `registry_policy@1` package shipped with Hirsel. Use a toolchain that includes `core-packages/registry_policy-1.hpkg`.

With an installed toolchain on PATH, run:

```sh
hirsel lock . --frozen --package-store core/vendor
hirsel check . --frozen --package-store core/vendor
hirsel test --workspace . --frozen --package-store core/vendor --rerun --test-timeout 300 -j 2 --backend cranelift,llvm
```

See the [deployment runbook](deploy/README.md) and [qualification runbook](deploy/QUALIFY.md). The fixture generator needs the Hirsel [ML-DSA-65 ACVP vector directory](https://github.com/hirsel-lang/hirsel/tree/main/core/core/tests/vectors/mldsa65/acvp):

```sh
HIRSEL_ACVP_DIR=/path/to/hirsel/core/core/tests/vectors/mldsa65/acvp python3 fixtures/generate.py
```
