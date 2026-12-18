// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

func binary(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	if filepath.Base(name) == name {
		if home, err := os.UserHomeDir(); err == nil {
			if p, err := exec.LookPath(filepath.Join(home, ".local", "bin", name)); err == nil {
				return p, true
			}
		}
	}
	return name, false
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, maskAddresses(err.Error()))
		os.Exit(1)
	}
}

func run(ctx context.Context, argv []string, out, diag io.Writer) error {
	const usage = "usage: tailremote-tailcat [--tailcat-bin PATH] {host|connect|status|derp-config} [flags]"
	name := "tailcat"
	if len(argv) > 0 && argv[0] == "--tailcat-bin" && len(argv) >= 2 {
		name, argv = argv[1], argv[2:]
	} else if len(argv) > 0 && strings.HasPrefix(argv[0], "--tailcat-bin=") {
		name, argv = strings.TrimPrefix(argv[0], "--tailcat-bin="), argv[1:]
	}
	if len(argv) == 0 {
		return errors.New(usage)
	}
	if argv[0] == "--help" || argv[0] == "-h" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	cmd, args := argv[0], argv[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // Flag errors can include secret arguments.
	fs.StringVar(&name, "tailcat-bin", name, "tailcat executable path")
	parse := func(n int) error {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fs.SetOutput(out)
				fmt.Fprintf(out, "Usage: tailremote-tailcat %s [flags]\n", cmd)
				fs.PrintDefaults()
				return err
			}
			return fmt.Errorf("invalid %s flags; use %s --help", cmd, cmd)
		}
		if fs.NArg() != n {
			return fmt.Errorf("wrong number of %s arguments; use %s --help", cmd, cmd)
		}
		return nil
	}
	switch cmd {
	case "host":
		var c hostConfig
		fs.IntVar(&c.port, "direct-port", directPort, "target TCP port (stock Direct Network uses 7444)")
		fs.StringVar(&c.target, "target-host", "127.0.0.1", "target hostname or IP")
		fs.StringVar(&c.allow, "allow", "", "comma-separated client node keys, or none")
		fs.StringVar(&c.region, "derp-region", "", "custom DERP DNS hostname")
		fs.StringVar(&c.mapURL, "derpmap-url", "", "HTTPS DERP map URL")
		fs.StringVar(&c.key, "key", "", "key name (with --derp-region, create a new key without overwrite)")
		fs.BoolVar(&c.hybrid, "hybrid", false, "experimental ML-KEM handshake")
		fs.BoolVar(&c.full, "full-address", false, "embed DERP information")
		endpoint := fs.String("webhook", "", "HTTPS endpoint for encrypted address")
		secret := fs.String("webhook-secret", "", "base64url 32-byte secret; prefer TAILREMOTE_TAILCAT_WEBHOOK_SECRET")
		asJSON := fs.Bool("json", false, "output address as JSON")
		dry := fs.Bool("dry-run", false, "print argv without executing")
		if err := parse(0); err != nil {
			return err
		}
		if err := c.validate(); err != nil {
			return err
		}
		var secretBytes []byte
		if *endpoint != "" {
			if !validURL(*endpoint) {
				return errors.New("--webhook requires an HTTPS URL without credentials or fragment")
			}
			if *secret == "" {
				*secret = os.Getenv("TAILREMOTE_TAILCAT_WEBHOOK_SECRET")
			}
			var err error
			secretBytes, err = base64.RawURLEncoding.Strict().DecodeString(*secret)
			if err != nil || len(secretBytes) != 32 {
				return errors.New("webhook secret must be 32 random bytes encoded as base64url without padding")
			}
		} else if *secret != "" {
			return errors.New("--webhook-secret requires --webhook")
		}
		bin, available := binary(name)
		if !*dry && !available {
			return errors.New("tailcat not found; use --tailcat-bin")
		}
		key := c.key
		if c.region != "" && (key == "" || key == "new") {
			key = "<temporary-key>"
			if !*dry {
				dir, err := os.MkdirTemp("", "tailremote-tailcat-")
				if err != nil {
					return err
				}
				defer os.RemoveAll(dir)
				key = filepath.Join(dir, "relay.private.json")
			}
		}
		gen, serve := c.commands(key)
		if *dry {
			if len(gen) != 0 {
				if err := dryCommand(out, bin, gen); err != nil {
					return err
				}
			}
			return dryCommand(out, bin, serve)
		}
		log := func(s string) error { _, err := fmt.Fprintln(diag, maskAddresses(s)); return err }
		if len(gen) != 0 {
			if err := runTailcat(ctx, bin, gen, log); err != nil {
				return err
			}
		}
		if c.allow == "" {
			fmt.Fprintln(diag, "Warning: no node allowlist; keep the access code private and retain TailRemote authentication")
		}
		ready := false
		err := runTailcat(ctx, bin, serve, func(s string) error {
			addr := parseAddress(s)
			if addr == "" {
				return log(s)
			}
			if ready {
				return nil
			}
			ready = true
			if *endpoint != "" {
				if err := sendWebhook(ctx, *endpoint, addr, secretBytes); err != nil {
					return err
				}
			}
			if *asJSON {
				return json.NewEncoder(out).Encode(map[string]string{"Address": addr})
			}
			_, err := fmt.Fprintln(out, "Address: "+addr)
			return err
		})
		if err == nil && !ready {
			return errors.New("tailcat exited without announcing an address")
		}
		return err
	case "connect":
		var c connectConfig
		fs.IntVar(&c.local, "local-port", 17443, "local TCP port")
		fs.IntVar(&c.remote, "remote-port", directPort, "remote TCP port")
		fs.StringVar(&c.bind, "bind", "127.0.0.1", "loopback listener IP")
		fs.StringVar(&c.mapURL, "derpmap-url", "", "HTTPS DERP map URL")
		open := fs.Bool("open-browser", false, "open browser after local bind succeeds")
		tls := fs.Bool("https", false, "use HTTPS URL (target must already serve TLS)")
		dry := fs.Bool("dry-run", false, "print redacted argv without executing")
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			args = append(append([]string{}, args[1:]...), args[0])
		}
		if err := parse(1); err != nil {
			return err
		}
		forward, err := c.args(fs.Arg(0))
		if err != nil {
			return err
		}
		bin, available := binary(name)
		scheme := "http"
		if *tls {
			scheme = "https"
		}
		listen := net.JoinHostPort(c.bind, fmt.Sprint(c.local))
		localURL := scheme + "://" + listen
		if *dry {
			if err := dryCommand(out, bin, forward); err != nil {
				return err
			}
			_, err := fmt.Fprintln(out, "URL: "+localURL)
			return err
		}
		if !available {
			return errors.New("tailcat not found; use --tailcat-bin")
		}
		ready := false
		err = runTailcat(ctx, bin, forward, func(s string) error {
			if !ready && strings.HasPrefix(s, "# forwarding "+listen+" -> remote ") {
				ready = true
				if _, err := fmt.Fprintln(out, "URL: "+localURL); err != nil {
					return err
				}
				if *open {
					if err := openBrowser(localURL); err != nil {
						fmt.Fprintln(diag, "Warning: could not open browser; use URL manually")
					}
				}
				return nil
			}
			_, err := fmt.Fprintln(diag, maskAddresses(s))
			return err
		})
		if err == nil && !ready {
			return errors.New("tailcat exited before announcing the listener")
		}
		return err
	case "status":
		derp := fs.String("derpmap-url", os.Getenv("TAILCAT_DERPMAP_URL"), "report configured custom DERP map; no network probe")
		port := fs.Int("direct-port", directPort, "report configured bridge port")
		if err := parse(0); err != nil {
			return err
		}
		if *port < 1 || *port > 65535 {
			return errors.New("invalid direct port")
		}
		bin, ok := binary(name)
		tr, found := binary("tailremote")
		if !found {
			tr = "not found"
		}
		_, err := fmt.Fprintf(out, "Version: %s\nLicense: AGPL-3.0-only\nTailcatBinary: %s\nTailcatAvailable: %t\nTailRemoteBinary: %s\nDirectPort: %d\nCustomDERP: %t\nUpstreamIsolation: tailcat-bridge-only\n", version, bin, ok, tr, *port, *derp != "")
		return err
	case "derp-config":
		d := fs.String("domain", "", "DERP public TLS hostname")
		if err := parse(0); err != nil {
			return err
		}
		if !domain(*d) {
			return errors.New("--domain requires a DNS hostname")
		}
		_, err := io.WriteString(out, derpConfig(*d))
		return err
	default:
		return errors.New(usage)
	}
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
