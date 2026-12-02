# Qualify a staging registry

Use a new `hirsel-pkg-stage-*` Fly app, a new `pkg-staging-*.hirsel.ai` hostname and a new run ID. Keep the staging image and throwaway keys in separate directories. Record the main SHA and build `//:hirsel-toolchain` and `//:core-driver-runtime-pic` on Buck2's `//tools/buck2:release` platform. Pass their outputs to the staging image builder from the repository root.

```sh
python3 deploy/pkg/qualify.py build "$toolchain" "$runtime" "$image" "$keys" "$client" \
  --app "$app" --host "$host" --run "$run"
```

The builder copies the deployment templates, substitutes the staging TLS resolver grant and trust pins, and sets distinct object prefixes under `divine-glitter-523/or-qualify-5198/<run>/`. The app serves only the staging namespace. Add the emitted `enrollment_txt` as a TXT record at `_hirsel.$host`. Give the app a TLS certificate and proxy the hostname with Cloudflare. Apply the current cache policy to the staging hostname. For a v7 comparison, cache frames and evidence with origin TTL, include provider `PURGE` in the rule and bypass other requests.

Stage the dev Tigris key as both `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` and `SNAPSHOT_ACCESS_KEY_ID` / `SNAPSHOT_SECRET_ACCESS_KEY`. Import the Ed25519 log and status signers as `REGISTRY_LOG_DER` and `REGISTRY_STATUS_DER`, using base64 of `openssl pkey -outform DER` for each corresponding throwaway PEM. Use a staging purge token as `REGISTRY_PURGE_TOKEN` with Fly's base64 file encoding. Pipe all secrets to `flyctl secrets import --stage -a "$app"` over stdin. Source `cloudflare.env` only in a subshell.

## Cold boot, replay and install

Deploy the copied image with `flyctl deploy --local-only --skip-release-command -a "$app"` from the image directory. The first generation has no serving predecessor. Record the empty release and status checkpoints and the first ready response. The Fly configuration uses 2 GiB Machines. After initial readiness, run the signed enrollment and publish the staging catalog in dependency order.

```sh
python3 deploy/pkg/qualify.py enroll "$keys" --host "$host"
python3 deploy/pkg/qualify.py publish "$toolchain/hirsel" "$client" "$publish_work" "$catalog" "$keys" --host "$host"
```

Delete only the run's `snapshots/` objects and restart the staging Machine. Reconcile the ready timestamp with the Fly start event and check the preparation log for `replayed from empty` and the populated snapshot head. Record `qualification prepare_seconds` and `child_peak_rss_kib` from the staging log. Read `VmHWM` in `/proc/<pid>/status` for the serving processes after readiness. Repeat with the populated snapshot still present to verify hydration. During replay verify the release and status checkpoints and the Directory view of the dependency. Install every exact release into its own empty store and confirm its content root and frozen check.

```sh
python3 deploy/pkg/qualify.py install "$toolchain/hirsel" "$client" "$install_work" "$catalog" --host "$host"
```

After the staging origin serves the populated generation, redeploy with the default Fly release command. Confirm the release Machine used the public staging origin and exited successfully, then verify the next boot and ready check.

## Offload and withdrawal

Generate a workload from the published catalog. Add `--extended-cache-rules` only when the staging hostname uses the expanded allowlist. Run the same workload from at least three Cloudflare PoPs in each phase. Record the actual PoPs from `CF-Ray`. Start the cold phase with a fresh cache, sample the warm phase, and measure after the staging evidence object's 60-second TTL expires. The builder applies that TTL only to evidence so the withdrawal probe can still check the default frame TTL. Include the MCP search in the all-read population.

```sh
python3 deploy/pkg/qualify.py workload "$catalog" --host "$host" --origin-ip "$fly_ip" > "$routes"
python3 deploy/pkg/qualify.py probe "$routes" --host "$host" --run "$run" --phase cold > cold-fra.jsonl
```

Copy staging nginx's `/var/log/nginx/qualification.jsonl` before every replacement and concatenate the origin logs. Summarize them with the client captures. Origin reads per 1,000 counts origin transactions, including revalidation and retries. Request offload counts client requests with no origin counterpart. Both rates exclude separately reported edge refusals. Bytes count HTTP response bodies on each side.

```sh
python3 deploy/pkg/qualify.py summarize "$origin_log" "$edge_logs"/*.jsonl --run "$run"
```

For withdrawal, use a route file containing only the `withdraw` frame and repeat the probe until it records a HIT at two of the PoPs. Use `--origin-ip` for a probe directly to Fly with the same hostname and check `Cache-Control` there and beyond Cloudflare. Submit the real legal signature using the root from the catalog. Require a completed receipt and 410 from those same PoPs. Use the independent `repeat` frame for the failure case. Warm it while purge credentials are working, then deploy a rejected purge credential and resend the same signed takedown twice. Require both submits to withhold completion while purge fails. Restore a valid credential and record eventual 410. Save the two checkpoint heads and response receipts with the captures.

```sh
python3 deploy/pkg/qualify.py takedown "$keys" "$withdraw_root" --host "$host"
```

Destroy both the staging service and any client Apps. Remove the staging DNS records and rules. Revoke the temporary purge token. Delete all objects under the run prefix and verify that the prefix lists empty. Remove the throwaway keys and client stores.
