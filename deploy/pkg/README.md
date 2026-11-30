# pkg.hirsel.ai preview

Fly terminates TLS. A single Machine runs the registry writer, the discovery service and nginx. The private Tigris bucket holds both logs and package objects. The volume at `/data` holds the rebuildable discovery projection. The public config pins the operator keys and selects zero witnesses. The enrollment document authorizes the publisher for `pkg.hirsel.ai`.

From the repository root, prepare Buck2 and build `//:hirsel-toolchain` and `//:core-driver-runtime-pic` with `--show-output`. Pass the resulting toolchain directory and runtime archive paths to the build script. Use an empty image directory outside the checkout. The host bundle uses the release installation layout and supplies both services' compiler worker at `/opt/hirsel/hirsel`, beside the registration and all bundled packages.

```sh
deploy/pkg/build.sh "$toolchain" "$runtime" "$image_dir"
"$image_dir/prepare-directory.sh" "$projection_capacity_bytes" "$install_available_bytes"
(cd "$image_dir" && fly deploy --local-only --ha=false)
```

Finalize the image's discovery settings before running `prepare-directory.sh` on the Linux release host.
Measure the mounted target projection filesystem before preparing. Pass its total data bytes
(`statvfs.f_blocks * f_frsize`) and the bytes available to install the new generation
(`f_bavail * f_frsize`, less any required rollback reserve). Preparation and discovery both use
the total as the Store writer share. Preparation checks the closed generation against the install
allowance, and installation checks current free space again.
The candidate reads public signed objects from the still-serving Registry, folds the search indexes
and closes the Store. The image build requires this prepared Directory. Release preparation uses
a systemd user service with delegated memory and PID controllers for the compiler worker.

At cutover the supervisor installs the prepared generation on the projection volume with an atomic
rename. Restarts reuse the installed generation. A Store format or Directory schema change selects
a new directory. Check that the mounted projection filesystem has space for the prepared directory
alongside any generations retained for rollback before replacing the Machine.
The single volume requires a Machine restart. Fly checks `GET /v1/discovery/ready` through nginx.
Discovery reads the writer on loopback during startup, verifies the pin's release prefix, and applies
the same fresh signed status check to health and queries.

Fly attaches the bucket's `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` secrets. Supply the release and status signers through `REGISTRY_LOG_DER` and `REGISTRY_STATUS_DER` as base64-encoded Ed25519 PKCS#8 DER. The launcher delivers each signer to the writer through a private FIFO. The legal signer stays in operator custody and Fly secrets. Discovery receives a Compiler grant for the `source` tool and reads the writer on loopback.

Frames carry `s-maxage` because `settings.hcfg` sets `host.registry.purge` to the Cloudflare purge-by-URL endpoint of the hirsel.ai zone. Fly writes `settings.hcfg` and the `REGISTRY_PURGE_TOKEN` secret (base64 of a Cache Purge token scoped to that zone) into `/etc/hirsel/registry` through `[[files]]`. Cloudflare evaluates cache rules with method `PURGE` during a single-file purge, so every cache rule covering `/c/` must match `PURGE` as well as `GET` and `HEAD`, or a takedown purge reports success without evicting the frame.

Browsers get a read-only view of the Directory. Discovery's JSON listener on port 8113 answers `GET /` with HTML when the `Accept` field names `text/html`, and with the preview text otherwise. It also answers `/search` and `/p/<name>@<major>[/<version>]`. nginx serves `/assets/` from the image: the Inter and Archivo Black fonts (SIL Open Font License 1.1, copied from hirsel-site) and the favicon. If discovery is down, `/` falls back to the preview text.

The single-container Fly guest starts with memory and PID controls on cgroup v1. The launcher checks that both guest hierarchies are empty and unlimited before moving their controllers to v2. It delegates a separate subtree to each service UID so the existing compiler worker can enforce its memory, swap and process limits. Fly continues to enforce the Machine's allocation outside the guest.

The supervisor starts each prebuilt service with `/opt/hirsel/hirsel launcher run` under
its service UID. The launcher supplies the resolver channel using the image’s network grants.
Use `/opt/hirsel/hirsel launcher run /opt/registry/discovery_cli -- ...` for one-shot read-only queries under
the discovery UID. The writer supplies the signed status checkpoint on loopback port 8111.
The discovery daemon and CLI use the same versioned Store generation.

At startup the supervisor reserves a private ext4 image on `/data` for discovery.
The kernel enforces one capacity across Store files, the journal and compaction.
The reservation, including older projection files on the volume, fits within 1 GiB
and 70 percent of the volume. It leaves 30 percent free after sibling allocations.
The supervisor checks free space every second while discovery runs. It stops
discovery if sibling allocations consume the reserve. The guest needs ext4
and loop-device support. If the reservation or mount fails,
the writer and nginx continue serving and the discovery routes return 503.
The original flat projection remains on the outer volume. A restart reopens the
same image, restores its full reservation and verifies it before mounting it. The
image is created with its inode tables and journal initialized, because lazy
initialization would punch holes in the reservation through the loop device.
