# In-place updates of pre-signed development IPAs

The guest can check one signed IPA locally and request an in-place upgrade of its installed parent app. The guest uses the existing team, iPad and public certificate comparison from local provisioning settings. It does not sign, provision, import credentials or change those settings.

## Guest commands

Run from the Henge checkout. Set `IPA` to the local signed file and `OLD` to the exact installed `CFBundleVersion`. The offline check validates the proposed transition and signed package. It cannot establish device state.

```sh
python3 -I -B tools/henge-update-241.py --check --from-build "$OLD" "$IPA"
```

Only after a host with `extended-update-v1` is in use, the owner has backed up important data and a device update is intended, run

```sh
python3 -I -B tools/henge-update-241.py --update --from-build "$OLD" "$IPA"
```

The second command repeats local verification automatically. Keep Henge in front with the guest running, JIT live, WireGuard active and SideStore closed. Never use Henge to replace itself.

**Optional automatic checks.** Tap with four fingers to reveal the controls, then tap the shield for **Auto-Approve Checks**. On narrow screens, use the session menu. A red background means automatic approval is on. Tap again to turn it off. It starts off each session and cannot be enabled from the guest.

While enabled, requests from the guest can check the connection, look up an app's build and signing summary, and check an update without prompting. These checks leave installed apps and their data alone. Preflight still receives and removes a temporary IPA copy. The checks continue to run in full. **Install and Update always require a tap.** Compare the details with Terminal before approving either one.

With automatic checks off, the normal sequence is

1. Confirm the existing read-only app inspection. Before any IPA transfer the guest requires a successful lookup with the expected build and the exact `extended-update-v1` capability. The marker is an extra field in the existing `inspect-app-v2` success reply. Older hosts stop here.
2. Compare the target, builds, byte count and SHA-256 prefix against Terminal and approve Check. The host receives a copy for preflight. This phase never calls Upgrade.
3. Approve Update only for the same candidate. The host matches the complete digest, size, bundle and builds with the successful preflight, requires a fresh nonce and consumes the preflight within 60 seconds. Cancellation stops the operation. Do not insert other lookups between Check and Update.

The guest sends the same private snapshot for both phases through the original transport. The host hashes each received archive and checks the digest and byte count again while uploading for Upgrade. It checks the staged length, repeats the installed lookup before writing, uses only Upgrade, cleans up its own staging path and reconnects to verify the result. There is no fresh-install fallback.

If the outcome is uncertain, inspect the target before considering any retry. Set `BUNDLE` to the parent identifier.

```sh
python3 -I -B tools/henge-auto-241.py --inspect-app "$BUNDLE"
```

Verify application data separately after launch. A matching build and identity cannot prove that application-specific migrations, companion apps or saves work.

## Compatibility and trust

- The signed parent must match one installed user app, including the exact old build, team, application identifier with prefix and complete entitlement dictionary. Only increasing numeric builds qualify. Parent claims can include development debugging, increased memory and App Groups alongside the identity fields.
- One direct extension may accompany the parent. Its identifier must fall under the parent, with the same team, prefix, build and version, its own profile and a declared extension point. Extension claims are limited to identity and optional development debugging. The host has no independent historical record of the installed extension.
- Flat dynamic frameworks and loose libraries under `Frameworks` must have signed arm64 library code without entitlements. The package must contain one application with regular files, safe paths and no unexpected code. Limits remain 64 MiB compressed, 256 MiB expanded, 4,096 members and 16 MiB per executable.
- The guest checks Apple signatures, local certificate validity, the signing team, the actual leaf on all nested code and current development profiles covering this iPad and signer. A valid same-team certificate different from the saved fingerprint produces one warning per run. An absent, unauthorized or invalid certificate fails. The guest never needs the original private key. iPadOS enforces final signature and profile trust.
- Keep release inventories, library names, activation rules, app-specific compatibility checks and companion lookups in the private application workspace. The generic host checks package structure and the approved transaction. It has no compiled per-release allowlist. A companion lookup before or after the operation does not guarantee its state during the write.
- Existing unsigned signing, fresh-install and dedicated fixture commands remain separate. The three original guest scripts retain their previous hashes.

## Offline regression tests

Use `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer HENGE_TEST_IOS_CLANG=1 python3 -I -B tests/test_presigned_update.py` to exercise simulated transport, certificate policy, the native Swift approval gate and a synthetic ad hoc package without an iPad. To export synthetic cases, set `HENGE_TEST_UPDATE_DIR` to a new private directory for that run.

For the optional Rust test, set the same directory and `HENGE_TEST_SIGNED_UPDATE` to a private, signed development IPA with extended claims. In the prepared offline Rust test crate with the current sources, run `cargo test --offline --locked --release --lib offline_extended_updates -- --ignored`. It checks both archives and malformed variants without pairing or starting an installer. Synthetic profiles are for structural tests only.
