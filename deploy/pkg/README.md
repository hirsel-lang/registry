# pkg.hirsel.ai preview

Fly terminates TLS. A single Machine runs the registry writer, the discovery service and nginx. The private Tigris bucket holds both logs and package objects. Machines are stateless: each boot hydrates the discovery projection from a Directory snapshot in a second Tigris bucket. The public config pins the operator keys and selects zero witnesses. The enrollment document authorizes the publisher for `pkg.hirsel.ai`.

From the repository root, prepare Buck2 and build `//:hirsel-toolchain` and `//:core-driver-runtime-pic` with `--show-output`. Pass the resulting toolchain directory and runtime archive paths to the build script. Use an empty image directory outside the checkout. The host bundle uses the release installation layout and supplies both services' compiler worker at `/opt/hirsel/hirsel`, beside the registration and all bundled packages.

```sh
deploy/pkg/build.sh "$toolchain" "$runtime" "$image_dir"
(cd "$image_dir" && fly deploy --local-only)
```

`config/snapshots.json` names the snapshot bucket (`endpoint`, `aws_region`, `bucket`,
`prefix`). Fly attaches its scoped key as `SNAPSHOT_ACCESS_KEY_ID` and
`SNAPSHOT_SECRET_ACCESS_KEY`; only `snapshot_length` and `prepare_directory` receive them.
The key reads, conditionally writes and deletes objects under `directory/` in that bucket.

Deploys are bluegreen. Fly's release command (`start.py release`) runs on a temporary Machine
with the app's secrets and no writer. It sizes and mounts the projection image, then runs
`prepare_directory` against the still-serving Registry's public signed objects: hydrate the
current generation's snapshot and replay its tail, or replay from empty when the generation has
no usable snapshot, then publish the snapshot and advance `directory/<generation>/head`. A failed
release command stops the deploy before any new Machine boots.

At every boot the supervisor starts the writer and nginx, waits for the writer's loopback port,
then runs `prepare_directory` the same way against the writer, so the Machine replays only the
tail since the last published snapshot. Discovery starts afterwards whether or not preparation
succeeded, and replays whatever the projection lacks.

Fly checks
`GET /v1/discovery/ready` through nginx. Discovery reads the writer on loopback during startup,
verifies the pin's release prefix, and stays unready until its pin reaches the release head it
verified at boot, so a restarted Machine replays its tail before it serves. A Store that refuses to
bind its schema leaves discovery unready. Bluegreen covers deploys only.

Fly attaches the bucket's `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` secrets. Supply the release and status signers through `REGISTRY_LOG_DER` and `REGISTRY_STATUS_DER` as base64-encoded Ed25519 PKCS#8 DER. The launcher delivers each signer to the writer through a private FIFO. The legal signer stays in operator custody and Fly secrets. Discovery receives a Compiler grant for the `source` tool and reads the writer on loopback.

Frames carry `s-maxage` because `settings.hcfg` sets `host.registry.purge` to the Cloudflare purge-by-URL endpoint of the hirsel.ai zone. Fly writes `settings.hcfg` and the `REGISTRY_PURGE_TOKEN` secret (base64 of a Cache Purge token scoped to that zone) into `/etc/hirsel/registry` through `[[files]]`. Cloudflare evaluates cache rules with method `PURGE` during a single-file purge, so every cache rule covering `/c/` must match `PURGE` as well as `GET` and `HEAD`, or a takedown purge reports success without evicting the frame.

Browsers get a read-only view of the Directory. Discovery's JSON listener on port 8113 answers `GET /` with HTML when the `Accept` field names `text/html`, and with the preview text otherwise. It also answers `/search` and `/p/<name>@<major>[/<version>]`. nginx serves `/assets/` from the image: the Inter and Archivo Black fonts (SIL Open Font License 1.1, copied from hirsel-site) and the favicon. If discovery is down, `/` falls back to the preview text.

The single-container Fly guest starts with memory and PID controls on cgroup v1. The launcher checks that both guest hierarchies are empty and unlimited before moving their controllers to v2. It delegates a separate subtree to each service UID so the existing compiler worker can enforce its memory, swap and process limits. Fly continues to enforce the Machine's allocation outside the guest.

The supervisor starts each prebuilt service with `/opt/hirsel/hirsel launcher run` under
its service UID. The launcher supplies the resolver channel using the image’s network grants.
Use `/opt/hirsel/hirsel launcher run /opt/registry/discovery_cli -- ...` for one-shot read-only queries under
the discovery UID. The writer supplies the signed status checkpoint on loopback port 8111.
The discovery daemon and CLI use the same versioned Store generation.

At startup the supervisor creates a fresh, fully reserved ext4 image at
`/var/lib/registry/search.ext4` on the root filesystem and mounts it at `/data/projection`.
The kernel enforces one capacity across Store files, the journal and compaction. `snapshot_length` prints the
current pointer's length (the generation's nonzero bytes; snapshots are uncompressed), and the image
size comes from it: the Store's resident need at schema bind
(1.8 bytes per generation byte), doubled, divided by the share the Store funds as resident
(78 percent) and the ext4 data fraction (95 percent), rounded up to 256 MiB, and at least
1 GiB. A 448,655,360 B generation gets a 2.25 GiB image. With no pointer the image takes the
4 GiB maximum, half of Fly's 8 GB root filesystem; a generation needing more is refused. The guest needs ext4 and
loop-device support. If the reservation or mount fails, the writer and nginx continue
serving and the discovery routes return 503. The image is created with its inode tables
and journal initialized, because lazy initialization would punch holes in the reservation
through the loop device.

The writer's compiler worker keeps the packages it has checked as package images under
`/var/cache/registry-check-images` (`host.registry.check.images`), bounded by
`host.registry.check.image_bytes` (1 GiB). `start.py` creates the directory `0700` for the
writer UID on the root filesystem, and the compiler supervisor stages and promotes images inside
it, so every rename stays on one filesystem. Fly bluegreen
deploys take no volumes and the root filesystem resets at boot, so the cache lasts one Machine
lifetime: a dependency is checked once per boot. `runner`, `store` and the other toolchain
libraries need no warm-up, because their images ship in `/opt/hirsel/core-packages/images`.

The forge profile's `org_credential` names a file under `/etc/hirsel/registry`.
The GitHub profile reads `github-read-token`, which the deploy configuration supplies from
`REGISTRY_GITHUB_READ_TOKEN` (base64 of the read token).
