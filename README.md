# Hirsel package registry

This repository contains the package writer, signed log, package directory and deployment configuration for [pkg.hirsel.ai](https://pkg.hirsel.ai). The wire protocol and client commands are documented in [Hirsel](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/registry.md).

The workspace keeps the identities `hirsel.ai/registry@1`, `hirsel.ai/registry_auth@1` and `hirsel.ai/tlog@1`. Its lock and `core/vendor` hold the published dependency closure.

## Local split candidate

The Registry uses `registry_policy@1` and the Unix HTTP ingress added in Hirsel
commit `359ace5868b096a8e23b9f30147b3d9e56b20c90`. For local qualification,
use the checked `//:hirsel-toolchain` target at that revision. Production uses
a compatible signed kit.

With an installed toolchain on PATH, run:

```sh
hirsel lock . --frozen --package-store core/vendor
hirsel check . --frozen --package-store core/vendor
hirsel test --workspace . --frozen --package-store core/vendor --rerun --test-timeout 300 -j 2 --backend cranelift,llvm
```

Run the Unix origin, readiness, and local edge checks with that same compiler.

```sh
python3 tools/registry_front.py --hirsel "$(command -v hirsel)" -v
```

See the [deployment runbook](deploy/README.md) and [qualification runbook](deploy/QUALIFY.md). The fixture generator needs the Hirsel [ML-DSA-65 ACVP vector directory](https://github.com/hirsel-lang/hirsel/tree/main/core/core/tests/vectors/mldsa65/acvp):

```sh
HIRSEL_ACVP_DIR=/path/to/hirsel/core/core/tests/vectors/mldsa65/acvp python3 fixtures/generate.py
```
