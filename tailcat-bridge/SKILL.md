---
name: tailremote-tailcat
description: Use when operating the TailRemote bridge. Verify local status.
---

# TailRemote Tailcat Bridge Agent Skill

## Principles
Reply in the user's language. Operate only on authorized hosts/viewers; keep TailRemote authentication, use a known controller node key, and never publish `tc...`, token URLs, or webhook secrets. Do not change networking or deploy infrastructure without separate approval.

## 1. Inspect
Run `tailremote-tailcat status` and `tailremote status`. Parse each status line at the first `: `; check `TailcatAvailable`, `TailRemoteBinary`, `DirectPort`, and `CustomDERP`. `CustomDERP` shows configured map metadata, not a network probe. Override executable with `--tailcat-bin /absolute/path`. The bridge defaults to 7443; stock Direct Network uses 7444.

## 2. Start and hand off
```sh
tailremote-tailcat host --direct-port 7443 --allow "$CONTROLLER_NODE_KEY" --dry-run
tailremote-tailcat host --direct-port 7443 --allow "$CONTROLLER_NODE_KEY" --json
tailremote-tailcat connect --remote-port 7443 --local-port 17443 "$TC_ADDRESS"
```
Keep each live process in the foreground and run connect on the authorized viewer. `host` normally emits `Address: …`; `host --json` emits one JSON object with capitalized `Address`. Read stdout separately from diagnostic stderr. `connect` emits `URL: …` after bind; use `--open-browser` optionally, and `--https` only when the target already speaks TLS. Neither `status` nor `connect` supports `--json`. Share the URL privately and preserve TailRemote auth. Stop with Ctrl+C.

## 3. Custom DERP and troubleshooting
- Pin a relay with `host --derp-region derp.xdove.win --allow "$CONTROLLER_NODE_KEY"`. Without an explicit key name, the bridge makes a temporary key. Alternatively, pass `--derpmap-url https://derp.xdove.win/derpmap.json` on both host and connect. `derp-config --domain derp.xdove.win` only emits templates.
- No `Address`: check binary, key-generation errors and relay configuration, then review `--dry-run`. Do not disable the allowlist to debug.
- No `URL`: check the port is free, bind is loopback, and the address was handed off unmodified. URL emitted but HTTP fails: confirm the target locally on the host, match host and remote ports, and check authentication and relay logs.
- UI loads but media fails: check WebRTC ICE/decoded frames separately. The bridge only forwards TCP, not ephemeral UDP. Verify DNS/TLS, TCP 443 and UDP 3478 for the relay; do not infer a working relay from status alone.
- Report exact results with secrets redacted. Test from the bridge directory with `/home/hi/.local/bin/go test -v ./...`.
