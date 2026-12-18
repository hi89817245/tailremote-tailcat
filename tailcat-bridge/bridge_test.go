// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var testAddr = "tc" + strings.Repeat("A_9-", 12)

func TestHostArguments(t *testing.T) {
	allow := "nodekey:" + strings.Repeat("a", 64)
	c := hostConfig{7443, "::1", allow, "derp.xdove.win", "https://relay.example/map.json", "demo", true, true}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	gen, serve := c.commands(c.key)
	wantGen := []string{"genkey", "--key=demo", "--region=derp.xdove.win", "--derpmap-url=https://relay.example/map.json"}
	wantServe := []string{"serve", "--derpmap-url=https://relay.example/map.json", "--key=demo", "--allow=" + allow, "--hybrid", "--full-address", "7443:[::1]:7443"}
	if !reflect.DeepEqual(gen, wantGen) || !reflect.DeepEqual(serve, wantServe) {
		t.Fatalf("got %q / %q", gen, serve)
	}
	for _, bad := range []string{"127.0.0.1,all", "unix:/tmp/path", "host:80", "--serve=all"} {
		c.target = bad
		if c.validate() == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConnectArguments(t *testing.T) {
	c := connectConfig{18443, 7444, "::1", "https://relay.example/map.json"}
	got, err := c.args(testAddr)
	want := []string{"forward", "--bind=::1", "--derpmap-url=https://relay.example/map.json", testAddr, "18443:7444"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := c.args("--serve=all"); err == nil {
		t.Fatal("accepted flag as address")
	}
	c.bind = "0.0.0.0"
	if _, err := c.args(testAddr); err == nil {
		t.Fatal("accepted non-loopback bind")
	}
}

func TestAddressParsingAndMasking(t *testing.T) {
	for _, line := range []string{"# 🐈 Server listening with new address: ", `# 🐈 Server listening with saved key "key": `} {
		if got := parseAddress(line + testAddr); got != testAddr {
			t.Fatalf("parse failed for %q", line)
		}
	}
	if got := parseAddress("unexpected " + testAddr); got != "" {
		t.Fatal("accepted unrelated line")
	}
	if got := maskAddresses("invalid " + testAddr + ": tc.example"); got != "invalid <redacted-tc-address>: tc.example" {
		t.Fatal(got)
	}
}

func TestWebhookRoundTrip(t *testing.T) {
	secret := bytes.Repeat([]byte{19}, 32)
	msg, err := sealAddress(testAddr, secret)
	if err != nil {
		t.Fatal(err)
	}
	next, err := sealAddress(testAddr, secret)
	if err != nil || msg.Nonce == next.Nonce {
		t.Fatal("nonce reused or second seal failed")
	}
	raw, err := json.Marshal(msg)
	if err != nil || bytes.Contains(raw, []byte(testAddr)) {
		t.Fatal("invalid envelope or plaintext leaked")
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	nonce, ct, tag := decode(msg.Nonce), decode(msg.Ciphertext), decode(msg.Signature)
	enc, mac, err := webhookKeys(secret)
	if err != nil || bytes.Equal(enc, mac) {
		t.Fatal("key derivation failed")
	}
	if msg.Version != 1 || !hmac.Equal(tag, signature(mac, nonce, ct)) {
		t.Fatal("authentication failed")
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(webhookAAD))
	if err != nil || string(plain) != testAddr {
		t.Fatal("decryption failed")
	}
	ct[0] ^= 1
	if hmac.Equal(tag, signature(mac, nonce, ct)) {
		t.Fatal("HMAC accepted tampering")
	}
	if _, err := gcm.Open(nil, nonce, ct, []byte(webhookAAD)); err == nil {
		t.Fatal("GCM accepted tampering")
	}
}

// Exercise the actual entrypoint in a subprocess without re-building it.
func TestCLIHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[2] != "--" {
		return
	}
	os.Args = append([]string{os.Args[0]}, os.Args[3:]...)
	main()
	os.Exit(0)
}

func cli(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestCLIHelper$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "TAILCAT_DERPMAP_URL=")
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return string(b)
}

func TestCLI(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-tailcat")
	got := cli(t, "host", "--tailcat-bin", missing, "--derp-region", "derp.xdove.win", "--dry-run")
	for _, s := range []string{`"genkey"`, `"--region=derp.xdove.win"`, `"serve"`, `"7443:127.0.0.1:7443"`} {
		if !strings.Contains(got, s) {
			t.Fatalf("missing %q: %s", s, got)
		}
	}
	got = cli(t, "connect", testAddr, "--tailcat-bin", missing, "--https", "--dry-run")
	if strings.Contains(got, testAddr) || !strings.Contains(got, "URL: https://127.0.0.1:17443") {
		t.Fatal("incorrect dry run or exposed secret")
	}
	got = cli(t, "--tailcat-bin", missing, "status")
	if !strings.Contains(got, "\nTailRemoteBinary: ") {
		t.Errorf("missing TailRemoteBinary: %s", got)
	}
	for _, s := range []string{"Version: " + version, "License: AGPL-3.0-only", "TailcatBinary: " + missing, "TailcatAvailable: false", "DirectPort: 7443", "CustomDERP: false", "UpstreamIsolation: tailcat-bridge-only"} {
		if !strings.Contains(got, s+"\n") {
			t.Errorf("missing %q: %s", s, got)
		}
	}
	got = cli(t, "derp-config", "--domain", "derp.xdove.win")
	_, data, ok := strings.Cut(got, "# derpmap.json (serve separately over HTTPS)\n")
	if !ok || !json.Valid([]byte(data)) || !strings.Contains(data, `"HostName": "derp.xdove.win"`) {
		t.Fatal("invalid DERP map")
	}
}

func TestGitIsolation(t *testing.T) {
	if _, err := os.Stat("../.git"); os.IsNotExist(err) {
		t.Skip("not in the parent Git checkout")
	}
	for _, args := range [][]string{{"diff", "--name-only", "-z", "HEAD"}, {"ls-files", "--others", "--exclude-standard", "-z"}} {
		cmd := exec.Command("git", append([]string{"-C", ".."}, args...)...)
		b, err := cmd.Output()
		if err != nil {
			t.Fatal(fmt.Errorf("git isolation: %w", err))
		}
		for _, name := range strings.Split(string(b), "\x00") {
			if name != "" && !strings.HasPrefix(name, "tailcat-bridge/") {
				t.Errorf("change outside bridge: %q", name)
			}
		}
	}
}
