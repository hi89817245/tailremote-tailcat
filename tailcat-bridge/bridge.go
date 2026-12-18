// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	addressPattern = regexp.MustCompile(`^tc[A-Za-z0-9_-]{20,}$`)
	addressReady   = regexp.MustCompile(`^# .*Server listening with (new address|saved key .*): (tc[A-Za-z0-9_-]{20,})$`)
	addressLog     = regexp.MustCompile(`\btc[A-Za-z0-9_-]{20,}`)
)

func parseAddress(line string) string {
	m := addressReady.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil || len(m[2]) > 4096 {
		return ""
	}
	return m[2]
}

func maskAddresses(s string) string { return addressLog.ReplaceAllString(s, "<redacted-tc-address>") }

// Consume lines to EOF before Wait; stop the child if the stream or callback fails.
func runTailcat(ctx context.Context, bin string, args []string, line func(string) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	for _, entry := range cmd.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(name, "TAILCAT_ADDR_FILE") && !strings.EqualFold(name, "TAILREMOTE_TAILCAT_WEBHOOK_SECRET") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tailcat: %w", err)
	}
	scanner := bufio.NewScanner(stderr)
	var scanErr error
	for scanner.Scan() {
		if scanErr = line(scanner.Text()); scanErr != nil {
			break
		}
	}
	if scanErr == nil {
		scanErr = scanner.Err()
	}
	if scanErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if scanErr != nil {
		return scanErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("tailcat %s: %w", args[0], waitErr)
	}
	return nil
}

const webhookAAD = "tailremote-tailcat/webhook/v1"

type envelope struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Signature  string `json:"signature"`
}

func webhookKeys(secret []byte) (enc, mac []byte, err error) {
	if len(secret) != 32 {
		return nil, nil, errors.New("webhook secret must be 32 random bytes encoded as base64url without padding")
	}
	derive := func(label string) []byte {
		h := hmac.New(sha256.New, secret)
		h.Write([]byte(webhookAAD + "/" + label))
		return h.Sum(nil)
	}
	return derive("aes"), derive("hmac"), nil
}

func signature(mac, nonce, ciphertext []byte) []byte {
	h := hmac.New(sha256.New, mac)
	h.Write([]byte(webhookAAD))
	h.Write(nonce)
	h.Write(ciphertext)
	return h.Sum(nil)
}

func sealAddress(addr string, secret []byte) (envelope, error) {
	enc, mac, err := webhookKeys(secret)
	if err != nil {
		return envelope{}, err
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return envelope{}, err
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(addr), []byte(webhookAAD))
	encode := base64.RawURLEncoding.EncodeToString
	return envelope{1, encode(nonce), encode(ciphertext), encode(signature(mac, nonce, ciphertext))}, nil
}

func sendWebhook(ctx context.Context, endpoint, addr string, secret []byte) error {
	msg, err := sealAddress(addr, secret)
	if err != nil {
		return err
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("webhook HTTPS request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", res.StatusCode)
	}
	return nil
}

func dryCommand(out io.Writer, bin string, args []string) error {
	argv := make([]string, 0, len(args)+1)
	for _, val := range append([]string{bin}, args...) {
		argv = append(argv, maskAddresses(val))
	}
	data, err := json.Marshal(argv)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Command: %s\n", data)
	return err
}
