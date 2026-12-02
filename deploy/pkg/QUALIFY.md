# Qualify a staging registry

Use a new `hirsel-pkg-stage-*` Fly app, a new `pkg-staging-*.hirsel.ai` hostname and a new run ID. Keep the staging image and throwaway keys in separate directories. Record the main SHA and build `//:hirsel-toolchain` and `//:core-driver-runtime-pic` on Buck2's `//tools/buck2:release` platform. Pass their outputs to the staging image builder from the repository root.

```sh
python3 deploy/pkg/qualify.py build "$toolchain" "$runtime" "$image" "$keys" "$client" \
  --app "$app" --host "$host" --run "$run"
```

The builder copies the deployment templates, substitutes the staging hostname in the HTTP origin and TLS grants, and sets new trust pins and distinct object prefixes under `divine-glitter-523/or-qualify-5198/<run>/`. The app serves only the staging namespace. The grant set has a throwaway ML-DSA-65 owner and an Ed25519 publisher that signs the enrollment and releases. Add the emitted `enrollment_txt` as a TXT record at `_hirsel.$host` and verify it through both configured DoH resolvers before enrollment. Create a separate Cloudflare Tunnel with ingress for `$host` at `unix:/run/registry-tunnel/origin.sock` and a final `http_status:404` fallback. Point a proxied staging CNAME at that Tunnel. The Fly app uses private readiness and needs no public IPs or services.

Copy the production cache rules to staging-specific rules that match only `$host`. Include provider `PURGE` in the eligible rule so Cloudflare invalidates the same key used by GET and HEAD. For a v7 comparison, cache only frames and evidence with origin TTL and bypass other staging requests. The production Worker routes only the public registry and its read-only canary. Staging submits go through its own Tunnel to nginx.

Stage the dev Tigris key as both `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` and `SNAPSHOT_ACCESS_KEY_ID` / `SNAPSHOT_SECRET_ACCESS_KEY`. Import the Ed25519 log and status signers as `REGISTRY_LOG_DER` and `REGISTRY_STATUS_DER`, using base64 of `openssl pkey -outform DER` for each corresponding throwaway PEM. Stage the staging Tunnel connector credential as `REGISTRY_TUNNEL_TOKEN`. Use a staging purge token as `REGISTRY_PURGE_TOKEN` with Fly's base64 file encoding. Pipe all secrets to `flyctl secrets import --stage -a "$app"` over stdin. Source `cloudflare.env` only in a subshell.

## Cold boot, replay and install

Deploy the copied image with `flyctl deploy --local-only --no-public-ips --skip-release-command -a "$app"` from the image directory. The first generation has no serving predecessor. Record the empty release and status checkpoints and the first ready response. The Fly configuration uses 2 GiB Machines. After initial readiness, run the signed enrollment and publish the staging catalog in dependency order.

```sh
python3 deploy/pkg/qualify.py enroll "$keys" --host "$host"
python3 deploy/pkg/qualify.py publish "$toolchain/hirsel" "$client" "$publish_work" "$catalog" "$keys" --host "$host"
```

If the CLI reports that the covering head is missing, save the refusal and check the signed release head with `Cache-Control: no-cache`. A release can be committed while Cloudflare still serves the pre-submit checkpoint. To continue the replay and withdrawal checks in that case, add a temporary cache bypass for `/log/checkpoint` on the staging hostname, verify that it returns `DYNAMIC`, and publish the same fixtures from a fresh work directory. Remove the bypass before the offload run and report the original refusal.

Delete only the run's `snapshots/` objects and restart the staging Machine. Reconcile the ready timestamp with the Fly start event and check the preparation log for `replayed from empty` and the populated snapshot head. Record `qualification prepare_seconds` and `child_peak_rss_kib` from the staging log. Read `VmHWM` in `/proc/<pid>/status` for the serving processes after readiness. Repeat with the populated snapshot still present to verify hydration. During replay verify the release and status checkpoints and the Directory view of the dependency. Install every exact release into its own empty store and confirm its content root and frozen check.

```sh
python3 deploy/pkg/qualify.py install "$toolchain/hirsel" "$client" "$install_work" "$catalog" --host "$host"
```

After the staging origin serves the populated generation, redeploy with the default Fly release command. Confirm the release Machine used the public staging origin and exited successfully, then verify the next boot and ready check.

## Offload and withdrawal

Generate a workload from the published catalog. Add `--extended-cache-rules` only when the staging hostname uses the expanded allowlist. Run the same workload from at least three Cloudflare PoPs in each phase. Record the actual PoPs from `CF-Ray`. Start the cold phase with a fresh cache, sample the warm phase, and measure after the staging evidence object's 60-second TTL expires. The builder applies that TTL only to evidence so the withdrawal probe can still check the default frame TTL. Include the MCP search in the all-read population.

```sh
python3 deploy/pkg/qualify.py workload "$catalog" --host "$host" --extended-cache-rules > "$routes"
python3 deploy/pkg/qualify.py probe "$routes" --host "$host" --run "$run" --phase cold > cold-fra.jsonl
```

Copy staging nginx's `/var/log/nginx/qualification.jsonl` before every replacement and concatenate the origin logs. Summarize them with the client captures. Origin reads per 1,000 counts origin transactions, including revalidation and retries. Request offload counts client requests with no origin counterpart. Both rates exclude separately reported edge refusals. Bytes count HTTP response bodies on each side.

```sh
python3 deploy/pkg/qualify.py summarize "$origin_log" "$edge_logs"/*.jsonl --run "$run"
```

For withdrawal, use a route file containing only the `withdraw` frame and repeat the probe until it records a HIT at two of the PoPs. From inside the staging Machine, request the frame through nginx's Unix socket with `Host: $host`. Compare `Cache-Control` there and beyond Cloudflare, and capture `Cloudflare-CDN-Cache-Control` at nginx because Cloudflare consumes that header. Submit the real legal signature using the root from the catalog. Require a completed receipt and 410 from those same PoPs. Use the independent `repeat` frame for the failure case. Warm it while purge credentials are working, then deploy a rejected purge credential and resend the same signed takedown twice. Require both submits to withhold completion while purge fails. Restore a valid credential and record eventual 410. Save the two checkpoint heads and response receipts with the captures.

```sh
python3 deploy/pkg/qualify.py takedown "$keys" "$withdraw_root" --host "$host"
```

Destroy the staging Fly app and any probe apps. Remove the staging DNS records, Tunnel and cache rules. Revoke the temporary purge token. Delete all objects under the run prefix and verify that the prefix lists empty. Remove the throwaway keys and client stores.
