# pkg.hirsel.ai preview

Cloudflare terminates public TLS. An authenticated Cloudflare Tunnel connects to
cloudflared on the Fly Machine. It forwards `pkg.hirsel.ai` to
`unix:/run/registry-tunnel/origin.sock`. The origin socket's
parent directory lets the Registry front UID create the socket and the connector
group traverse the directory. The front uses `CF-Connecting-IP` on this listener
for visitor limits and strips proxy identity headers before forwarding to the
loopback services. The front reserves pending Unix request heads independently
of its per-client connection limit. The Fly app has no public IPs
or service listeners. The only TCP listener outside loopback is the private Fly
readiness check on port 8081.

The private Tigris bucket holds both logs and package objects. Each boot hydrates
the discovery projection from a Directory snapshot in a second Tigris bucket.
The public config pins the operator keys and selects zero witnesses. The
enrollment document authorizes the publisher for `pkg.hirsel.ai`.

Install the signed Linux Hirsel toolchain. Pass the directory containing the installed compiler `hirsel` and its `hirsel-core-toolchain.json` to the build script. Get that directory from the receipt path in `hirsel version`. Use an empty image directory outside the checkout. The host bundle uses the release installation layout and supplies both services' compiler worker at `/opt/hirsel/hirsel`, beside the registration and all bundled packages.

The supervisor is a workspace member that depends only on `std@1`. Its manifest holds its
grants and root limit. The grants and root limits of the services, and of the loopback programs
that the local boot and the checks run, are in `app.hirsel`. The root `hirsel.hdata` declares
every grant that one of them takes and each secret's policy and source; the supervisor names
the source again when it starts a program. The loopback ports and the snapshot bucket's host in
`app.hirsel` must match `config/registry.json`; a service is denied any other. Unpack the compiler seed
that the Registry laws workflow uses into `$seed`, and check out `hirsel-lang/hirsel` at
the revision pinned in that workflow as `$direct_source` for the runtime object builder.
The checked supervisor has a 64 MiB root limit, read-only config, seven named
environment inputs, arguments, clock and standard streams. Its private socketpair
connects to a Hirsel Linux launcher that owns the mounts, cgroups, credentials
and process groups. Service processes inherit neither end.

```sh
export HIRSEL_MAX_JOBS=2
export HIRSEL_DIRECT="$seed/hirsel" HIRSEL_RT_BUILD="$direct_source/compiler/registry-rt-build"
(cd "$direct_source/compiler" && "$HIRSEL_DIRECT" build hirsel-runtime-build --frozen -o registry-rt-build)
deploy/build.sh "$toolchain" "$image_dir"
```

The build asks you to approve the grants that reach beyond the checkout. Without a terminal it
prints them and stops. Review them, then repeat the command with `--approve` and the printed
digest.

To verify the supervisor alone, use an empty output directory. This build approves
its own grants, because only the tests run it. The Linux tests use passwordless sudo, isolated
PID, mount and network namespaces, a chroot, synthetic cgroups and a disposable loop device.
Allow 4 GiB free disk space.

```sh
"$HIRSEL_DIRECT" test deploy/supervisor --frozen --package-store core/vendor --all \
    --filter projection --rerun --test-timeout 300 -j 2
deploy/build.sh supervisor "$out"
REGISTRY_SUPERVISOR_BIN="$out" python3 deploy/test_qualify.py NativeSupervisorTest -v
```

Deploy only with separate production approval.

```sh
(cd "$image_dir" && fly deploy --local-only --no-public-ips)
tools/ci-dispatch canary.yml main -R hirsel-lang/registry -f mode=post-deploy  # from an hl checkout
```

The post-deploy canary (`deploy/canary.py`) reads the edge's read-only `CANARY_HOST` once a minute
for 30 minutes, then runs `hirsel new`, `add` and `check` against live. Every request must
answer 200 within 5 s, the window's p99 must stay under 1 s, and readiness and status must be
`no-store`. A red p99 window logs each request that crossed the limit with its start time,
connection setup (including DNS and TLS), time from connection to response headers, and body
read time. A red canary is a red deploy.

Between deploys the hourly schedule starts a five-hour watch with 20 windows about 15 minutes
apart. Each window samples all six routes with 5 s between rounds for at least 60 s and at
least 60 requests, then runs `hirsel new`, `add` and `check`. A non-200 response, a request
taking 5 s or more, missing `no-store` on readiness or status, or a failed CLI probe ends
the watch immediately. Starting with the fifth window, the p99 of all requests in the
latest five windows (at least 300 requests) must stay below 1 s. Every request taking
1 s or more logs its timing split, even during warmup or a green watch. Dispatching
`scheduled` manually runs five consecutive windows with the same checks.

GitHub starts `schedule` runs only every few hours under load. A concurrency group keeps
one watch running and the next queued.

`config/registry.json` holds the deployment's trust pins, listener ports, enrollment keys
and storage generation. Its `release_exempt_scopes` lists canonical scopes exempt from the
rolling release count. Frame, byte and abuse limits still apply. The writer and Directory
tools read the config directly. The image build uses `registry_config.py` to write the front's host and loopback ports,
the built-in route for the Directory's install instructions, and the static
enrollment document, and to give the public host to the App build. The two buckets
share `storage.prefix`. If both use
the same physical bucket, the writer and snapshot tool append `registry/` and `snapshots/`
respectively.

Fly attaches the snapshot bucket's scoped key as `SNAPSHOT_ACCESS_KEY_ID` and
`SNAPSHOT_SECRET_ACCESS_KEY`; only `snapshot_length` and `prepare_directory` receive them.
The key reads, conditionally writes and deletes objects under `directory/` in that bucket.

Stage the connector credential as the Fly secret `REGISTRY_TUNNEL_TOKEN`. The
launcher passes it to cloudflared's environment. The remotely managed tunnel
configuration uses the Unix service above and a final `http_status:404` ingress.
The proxied package CNAME points to the tunnel. Fly's release command
(`/opt/registry/registry-init release`) runs on a temporary Machine
with the app's secrets and no writer. It sizes and mounts the projection image, then runs
`prepare_directory` against the still-serving Registry's public signed objects: hydrate the
current generation's snapshot and replay its tail, or replay from empty when the generation has
no usable snapshot, then publish the snapshot and advance `directory/<generation>/head`. A failed
release command stops the deploy before any new Machine boots.

At every boot the supervisor starts the Hirsel front, writer and Tunnel. It
waits for the writer's loopback port, then runs `prepare_directory` the same way against the writer, so the Machine replays only the
tail since the last published snapshot. Once the volume and runtime config are ready, Discovery can resume a partial
replay even when preparation exits nonzero. A failed probe, invalid volume or failed
mount keeps Discovery offline. The writer and ingress continue serving.

Fly checks the front's own `GET /healthz` on the private `:8081` listener, so a slow or failing
projection never restarts the Machine. Operators read Discovery readiness at
`GET /v1/discovery/ready` on the same listener. Discovery reads the writer on loopback during
startup, verifies the pin's release prefix, and stays unready until its pin reaches the release
head it verified at boot. A Store that refuses to bind its schema leaves discovery unready.
When a projection fails, for example when the Store refuses a commit, Discovery logs the error
with the replay stage that raised it and keeps serving its last complete pin, even one behind the
boot head. Readiness then answers `{"degraded":"<error>"}` with the release lag headers. It
retries after 1 s, doubling to 5 minutes, and starts again from 1 s when the release head moves.
The supervisor restarts an exiting Discovery process after delays of 1, 2 and 4
seconds while the writer and ingress continue serving. A fourth failure exits the
supervisor and stops the remaining services so Fly can restart the Machine. A process
that runs for at least 60 seconds restores the restart allowance. The supervisor logs
each exit and reports when it exhausts the allowance.
When changing ingress, verify a candidate Machine and tunnel while the serving
Machine continues to take traffic. Promote the verified connector and retire the
old Machine after the production path serves the same release catalog.

Fly attaches the bucket's `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` secrets. Supply the release and status signers through `REGISTRY_LOG_DER` and `REGISTRY_STATUS_DER` as base64-encoded Ed25519 PKCS#8 DER. The launcher delivers each signer to the writer through a private FIFO. The writer first signs a test line with each and exits, naming the signer, if one doesn't match its public key in `trust`. The legal signer stays in operator custody and Fly secrets. Discovery receives a Compiler grant for the `source` tool and reads the writer on loopback.

Frames carry an edge TTL because `settings.hdata` sets `host.registry.purge` to
the Cloudflare purge-by-URL endpoint of the hirsel.ai zone. Fly writes
`settings.hdata` and the `REGISTRY_PURGE_TOKEN` secret (base64 of a Cache Purge
token scoped to that zone) into `/etc/hirsel/registry` through `[[files]]`.
Cloudflare evaluates cache rules with method `PURGE` during a single-file purge.
The rules match `PURGE` on the same canonical frame key as `GET` and `HEAD`.
The request guard rejects public PURGE.

## Cloudflare policy

Source the Cloudflare operator environment in a subshell with export enabled.
Run `cloudflare.py upload-worker`, `cloudflare.py route-worker`,
`cloudflare.py apply-rules` and `cloudflare.py tiered` after verifying the
origin. The Worker validates request targets, redirects HTTP to HTTPS and removes
cookies from anonymous static reads. Cloudflare cache rules leave the HTTPS URL as the cache key
and apply origin freshness and validators. The front sends the long TTL for
positional tiles and frames only to Cloudflare. Other recipients revalidate
these URLs immediately.

Before re-genesis, run `cloudflare.py hold-genesis` and verify that both log
families bypass the edge. Then run `cloudflare.py purge-genesis`. Keep the hold
in place while routing to the new generation. Use a separate Tunnel for the
candidate generation so a connector for each generation cannot answer for the
same production origin. After the old origin has drained,
run `cloudflare.py purge-genesis` again, verify the new signed heads and
install a package with the intended pins. Run `cloudflare.py resume-genesis`
to restore caching. Cloudflare cannot recall a year-long tile cached by a
browser before the origin began requiring revalidation.

Browsers get a read-only view of the Directory. Discovery's JSON listener on port 8113 answers `GET /` with HTML when the `Accept` field names `text/html`, and with the preview text otherwise. It also answers `/search`, `/p/<name>@<major>[/<version>]`, and the uncached
machine reads at `/index.json` and the exact-version `metadata.json` and
`overview.md` paths. Assets serves `/assets/` from the image, including the
Inter and Archivo Black fonts (SIL Open Font License 1.1) and the favicon.
If discovery is unavailable, the front answers `GET` and `HEAD` on `/`
with 503, `Retry-After` and `Cache-Control: no-store`.

The single-container Fly guest starts with memory and PID controls on cgroup v1. The launcher checks that both guest hierarchies are empty and unlimited before moving their controllers to v2. It delegates a separate subtree to each service UID so the existing compiler worker can enforce its memory, swap and process limits. Fly continues to enforce the Machine's allocation outside the guest.

The supervisor starts each prebuilt service with `/opt/hirsel/hirsel launcher run` under
its service UID. The launcher supplies the resolver channel using the image’s network grants.
Use `/opt/hirsel/hirsel launcher run /opt/registry/discovery_cli -- ...` for one-shot read-only queries under
the discovery UID. The writer supplies the signed status checkpoint on loopback port 8111.
The discovery daemon and CLI use the same versioned Store generation.

At startup the supervisor creates a fresh, fully reserved ext4 image at
`/var/lib/registry/search.ext4` on the root filesystem and mounts it at `/data/projection`.
The kernel enforces one capacity across Store files, the journal and compaction.
`snapshot_length` prints the current pointer's compressed snapshot length. The
image estimate accounts for compression, generation growth and filesystem overhead.
It rounds up to 256 MiB, with a 2 GiB floor and a 4 GiB ceiling. With no pointer the
image takes the 4 GiB maximum, half of Fly's 8 GB root filesystem. The launcher writes
the mounted volume capacity as the snapshot unpack limit. It separately funds the
Store writer, preparation and CLI with a 1.5 GiB Store share. Discovery adds 256 MiB
for replay and indexing work alongside its Store. The guest needs ext4 and
loop-device support. If the reservation or mount fails, the writer and front continue
serving and the discovery routes return 503. The image is created with its inode tables
and journal initialized, because lazy initialization would punch holes in the reservation
through the loop device.

The launcher checks each submission in the toolchain's compiler workers
(`libexec/hirsel/hirsel-read-source` and `hirsel-check-library`), inside a cgroup it makes beside
its own under the group the supervisor delegates. If the workers or that group are missing the
writer still starts. A publish that needs a compiler check returns HTTP 503
`["unavailable"]`. Writer stderr distinguishes an absent compiler worker from
a worker that cannot be confined. The writer keeps no checked package images,
so each submission checks its dependencies again.

The writer stages each admitted upload's frames in `/var/cache/registry-stage`, which
the supervisor also creates `0700` for the writer UID. Each stage file loses its name before any
payload is written, and the writer streams the verified expanded bytes from it into the
compiler's staged input, so expanded package content never sits in writer memory. At startup
the writer removes any empty `upload-` name an interrupted stage left behind.

The forge profile's `org_credential` names a file under `/etc/hirsel/registry`.
The GitHub profile reads `github-read-token`, which the deploy configuration supplies from
`REGISTRY_GITHUB_READ_TOKEN` (base64 of the read token).
