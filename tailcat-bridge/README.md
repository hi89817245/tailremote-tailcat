# TailRemote × Tailcat Bridge / 技術手冊

## 架構 / Architecture

```text
TailRemote Direct Mode (TCP 7443) ↔ tailremote-tailcat host ↔ tailcat serve
                                                             ↕ WireGuard P2P or DERP relay
Viewer (127.0.0.1:17443)         ↔ tailremote-tailcat connect ↔ tailcat forward
```

橋接器只轉送指定 TCP 埠，不終止 TLS、不取代 TailRemote 驗證，也不自動轉送 WebRTC 的 UDP 媒體。7443 是橋接預設值；原版 Direct Network 通常用 7444，請以 `tailremote status` 確認，再成對指定 `host --direct-port 7444`、`connect --remote-port 7444`。

The bridge forwards a single TCP port. It neither terminates TLS nor replaces TailRemote authentication, and it does not carry WebRTC UDP automatically. The bridge defaults to 7443; stock Direct Network uses 7444. Verify with `tailremote status` and override both ends if needed. Validate decoded media separately from signaling.

## 編譯與操作 / Build and operate

從 `tailcat-bridge/` 執行 / Run from `tailcat-bridge/`:

```sh
/home/hi/.local/bin/go test -v ./...
mkdir -p bin
/home/hi/.local/bin/go build -o bin/tailremote-tailcat .
./bin/tailremote-tailcat status
./bin/tailremote-tailcat host --direct-port 7443 --allow "$CONTROLLER_NODE_KEY" --dry-run
```

需事先安裝官方 `tailcat`（CLI 以 v0.8.0 為準）並啟動授權的 TailRemote 主機。橋接器查找 PATH 和 `~/.local/bin`，亦可指定 `--tailcat-bin /path/to/tailcat`。Host 端的 `--target-host` 預設是 `127.0.0.1`；建議 `--allow` 指定用戶端公開 nodekey。不要公開 `tc...` 或 TailRemote token。去掉 `--dry-run` 後保持 host 前景執行，在授權的用戶端使用下列命令；以 Ctrl+C 結束。

Install official `tailcat` first (v0.8.0 CLI), then start the authorized TailRemote host. The bridge searches PATH and `~/.local/bin`; use `--tailcat-bin /path/to/tailcat` to override. The host target defaults to loopback. Supply the approved controller public node key. Keep both the access code and TailRemote token private. Remove `--dry-run` for foreground operation, then run on the authorized viewer:

```sh
./bin/tailremote-tailcat connect --local-port 17443 --remote-port 7443 "$TC_ADDRESS"
```

`connect` 的 `--bind` 僅接受 loopback IP。`--open-browser` 在本地 bind 後開啟瀏覽器；`--https` 僅改 URL，不提供 TLS。`status` 與 `connect` 回傳 `Key: Value`，只有 `host --json` 輸出 `{"Address":"…"}`；狀態不是連線測試。Host 另支援 `--key`、`--full-address`、實驗性 `--hybrid`、HTTPS `--webhook` 與 `--webhook-secret`（優先從 `TAILREMOTE_TAILCAT_WEBHOOK_SECRET` 注入無 padding 的 32-byte base64url 秘密）。

`connect --bind` only accepts loopback IPs. `--open-browser` runs after local bind; `--https` changes the URL, not the transport. `status` and `connect` report `Key: Value`; only `host --json` emits an address object. Status does not probe connectivity. Host also supports `--key`, `--full-address`, experimental `--hybrid`, and an encrypted HTTPS `--webhook` (prefer injecting its 32-byte unpadded base64url secret via `TAILREMOTE_TAILCAT_WEBHOOK_SECRET`).

## 自建 DERP / Custom DERP

```sh
./bin/tailremote-tailcat derp-config --domain derp.xdove.win
./bin/tailremote-tailcat host --allow "$CONTROLLER_NODE_KEY" --derp-region derp.xdove.win
./bin/tailremote-tailcat host --allow "$CONTROLLER_NODE_KEY" --derpmap-url https://derp.xdove.win/derpmap.json
./bin/tailremote-tailcat connect --derpmap-url https://derp.xdove.win/derpmap.json "$TC_ADDRESS"
```

兩條 `host` 是替代方案。`--derp-region` 透過 `genkey --region` 將選定 relay 編入位址；無 `--key` 或 `--key new` 使用暫存私鑰。Map 方案由兩端載入 HTTPS map。`derp-config` 僅印出範本；map 需獨立提供 HTTPS，不會部署服務。確認 TLS、TCP 443、UDP 3478，及 relay 實際可用性後，才宣告可用。

The two host commands are alternatives. `--derp-region` uses `genkey --region` to encode the relay in the address; omit `--key` or use `--key new` for a temporary private key. Use the same HTTPS map at both ends for map-based operation. `derp-config` only prints templates; serve the map separately and verify TLS, TCP 443, UDP 3478 and an actual relay connection.

## 上游隔離與授權 / Upstream isolation and licensing

獨立 Go module、測試與文件全置於 `tailcat-bridge/`；不改上游建置、程式或設定。未來在乾淨的整合分支（先確認 `upstream` 指向 `LewisOrton/tailremote` 並保留橋接工作）執行 `git fetch upstream && git merge upstream/main`，再確認差異仍只在 `tailcat-bridge/` 並重跑測試。隔離降低衝突風險，但若上游新增同路徑，仍需人工處理，不能保證永不衝突。

The bridge is a separate Go module with all code, tests and docs under `tailcat-bridge/`; upstream files remain untouched. In a clean integration branch with bridge work preserved and `upstream` pointing to TailRemote, run `git fetch upstream && git merge upstream/main`. Check that local divergence is still bridge-only and rerun tests. Isolation minimizes conflicts, but cannot guarantee a clean merge if upstream adopts the same paths.

本橋接器 / This bridge: **AGPL-3.0-only**, see [LICENSE](LICENSE). 上游歸屬 / Upstream attribution: [LewisOrton/tailremote](https://github.com/LewisOrton/tailremote) (AGPL-3.0); [tailscale/tailcat](https://github.com/tailscale/tailcat) (BSD-3-Clause, invoked as a separate executable). Retain applicable notices and satisfy AGPL corresponding-source obligations when distributing or operating a modified covered version over a network.
