# Qualify a staging registry

Use a new `hirsel-pkg-stage-*` Fly app, a new `pkg-staging-*.hirsel.ai` hostname and a new run ID. Keep the staging image and throwaway keys in separate directories. Record the registry commit and the installed Linux toolchain version. Set `HIRSEL_DIRECT` and `HIRSEL_RT_BUILD` as described in the [image build instructions](README.md). Pass the directory containing the installed compiler and its toolchain manifest to the staging image builder.

```sh
python3 deploy/qualify.py build "$toolchain" "$image" "$keys" "$client" \
  --app "$app" --host "$host" --run "$run"
```

Approve the grants as the image build instructions describe. The builder copies the deployment templates, substitutes the staging hostname in the HTTP origin and TLS grants, and sets new trust pins and distinct object prefixes under `divine-glitter-523/or-qualify-5198/<run>/`. The app serves only the staging namespace. The grant set has a throwaway ML-DSA-65 owner and an Ed25519 publisher that signs the enrollment and releases. Add the emitted `enrollment_txt` as a TXT record at `_hirsel.$host` and verify it through both configured DoH resolvers before enrollment. Create a separate Cloudflare Tunnel with ingress for `$host` at `unix:/run/registry-tunnel/origin.sock` and a final `http_status:404` fallback. Point a proxied staging CNAME at that Tunnel. The Fly app uses private readiness and needs no public IPs or services.

Copy the production cache rules to staging-specific rules that match only `$host`. Include provider `PURGE` in the eligible rule so Cloudflare invalidates the same key used by GET and HEAD. For a v7 comparison, cache only frames and evidence with origin TTL and bypass other staging requests. The production Worker routes only the public registry and its read-only canary. Staging submits go through its own Tunnel to the Registry front.

Stage the dev Tigris key as both `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` and `SNAPSHOT_ACCESS_KEY_ID` / `SNAPSHOT_SECRET_ACCESS_KEY`. Import the Ed25519 log and status signers as `REGISTRY_LOG_DER` and `REGISTRY_STATUS_DER`, using base64 of `openssl pkey -outform DER` for each corresponding throwaway PEM. Stage the staging Tunnel connector credential as `REGISTRY_TUNNEL_TOKEN`. Use a staging purge token as `REGISTRY_PURGE_TOKEN` with Fly's base64 file encoding. Pipe all secrets to `flyctl secrets import --stage -a "$app"` over stdin. Source `cloudflare.env` only in a subshell.

## Cold boot, replay and install

Deploy the copied image with `flyctl deploy --local-only --no-public-ips --skip-release-command -a "$app"` from the image directory. The first generation has no serving predecessor. Record the empty release and status checkpoints and the first ready response. The Fly configuration uses 2 GiB Machines. After initial readiness, run the signed enrollment and publish the staging catalog in dependency order.

```sh
python3 deploy/qualify.py enroll "$keys" --host "$host"
python3 deploy/qualify.py publish "$toolchain/hirsel" "$client" "$publish_work" "$catalog" "$keys" --host "$host"
```

If the CLI reports that the covering head is missing, save the refusal and check the signed release head with `Cache-Control: no-cache`. A release can be committed while Cloudflare still serves the pre-submit checkpoint. To continue the replay and withdrawal checks in that case, add a temporary cache bypass for `/log/checkpoint` on the staging hostname, verify that it returns `DYNAMIC`, and publish the same fixtures from a fresh work directory. Remove the bypass before the offload run and report the original refusal.

Delete only the run's `snapshots/` objects and restart the staging Machine. Reconcile the ready timestamp with the Fly start event and check the preparation log for `replayed from empty` and the populated snapshot head. Record `qualification prepare_seconds` and `child_peak_rss_kib` from the staging log. Read `VmHWM` in `/proc/<pid>/status` for the serving processes after readiness. Repeat with the populated snapshot still present to verify hydration. During replay verify the release and status checkpoints and the Directory view of the dependency. Install every exact release into its own empty store and confirm its content root and frozen check.

```sh
python3 deploy/qualify.py install "$toolchain/hirsel" "$client" "$install_work" "$catalog" --host "$host"
```

After the staging origin serves the populated generation, redeploy with the default Fly release command. Confirm the release Machine used the public staging origin and exited successfully, then verify the next boot and ready check.

## Offload and withdrawal

Generate a workload from the published catalog. Add `--extended-cache-rules` only when the staging hostname uses the expanded allowlist. Run the same mix from independent egresses and confirm at least three actual Cloudflare PoPs from `CF-Ray` for cacheable requests in each phase. Start the cold phase after purging the eligible staging URLs. Prime the same URLs on the measurement egresses under a separate run ID that does not start with the measurement run ID. Then collect enough warm rounds for at least 1,000 cacheable requests. Leave any new PoP, miss or revalidation in the measured sample. Record the request rate and egresses, since the five-second checkpoint, historical-head and version-hint TTLs can expire between visits. Start expiry at least 60 seconds after the last evidence fetch. The builder applies that TTL only to evidence so the withdrawal probe can check the default frame TTL.

```sh
python3 deploy/qualify.py workload "$catalog" --host "$host" --extended-cache-rules > "$routes"
python3 deploy/qualify.py probe "$routes" --host "$host" --run "$run" --phase cold > cold-fra.jsonl
python3 deploy/qualify.py probe "$routes" --host "$host" --run "$run" --phase warm --rounds "$rounds" > warm-fra.jsonl
```

Save the staging front's JSON response receipts from Fly logs before each replacement. Concatenate the rows with `ray`, `id`, `status`, and `bytes` fields. Summarize them with the client captures. Origin reads per 1,000 counts origin transactions, including revalidation and retries. Request offload counts client requests with no origin counterpart. Both rates exclude separately reported edge refusals. The front records the response body size after buffering or from the declared
length for a streamed response. A chunked response with no declared size has
`bytes: null`. A cacheable origin response with an unknown size fails the
warm gate.

The Arm-3 warm gate requires a sample of at least 1,000 warm cacheable reads across at least three PoPs, and evaluates immutable/long-TTL routes separately from short-TTL routes:

- **Immutable / long-TTL routes** (`/c/*.zst`, `/log/tile/*`, `/status/tile/*`, and any cacheable route without a bounded short TTL): at least `99.9%` warm request offload (`<= 1.00` origin transaction per `1,000` warm reads), `0` cache misses, and `0` full-body `200` origin fetches.
- **Short-TTL routes** (`max-age=5` checkpoints, historical heads, and version hints; `max-age=60` assets, static pages, and enrollment metadata; and staging's 60-second `/e/*` evidence TTL): `0` cache misses, `100%` byte offload (`0` full-body `200` origin fetches and `0` origin response bytes on warm reads), and per-`(path, PoP)` conditional `304 REVALIDATED` counts bounded by the theoretical TTL revalidation budget `min(reads, floor(window_s / ttl_s) + 1)` for that PoP's warm measurement window.

The warm row also reports those transactions by cache status and counts those whose URL and PoP pair was absent from the cold capture. Cold, expiry, all-read and aggregate rates describe the workload without a 99.9% target. The all-read population includes MCP search and other routes that require a fresh origin response.

```sh
python3 deploy/qualify.py summarize "$origin_log" "$edge_logs"/*.jsonl --run "$run"
```

For withdrawal, use a route file containing only the `withdraw` frame and repeat the probe until it records a HIT at two of the PoPs. From inside the staging Machine, request the frame through the restricted origin socket with `Host: $host` and a test `CF-Connecting-IP`. Compare `Cache-Control` there and beyond Cloudflare, and capture `Cloudflare-CDN-Cache-Control` at the origin because Cloudflare consumes that header. Submit the real legal signature using the root from the catalog. Require a completed receipt and 410 from those same PoPs. Use the independent `repeat` frame for the failure case. Warm it while purge credentials are working, then deploy a rejected purge credential and resend the same signed takedown twice. Require both submits to withhold completion while purge fails. Restore a valid credential and record eventual 410. Save the two checkpoint heads and response receipts with the captures.

```sh
python3 deploy/qualify.py takedown "$keys" "$withdraw_root" --host "$host"
```

Destroy the staging Fly app and any probe apps. Remove the staging DNS records, Tunnel and cache rules. Revoke the temporary purge token. Delete all objects under the run prefix and verify that the prefix lists empty. Remove the throwaway keys and client stores.
