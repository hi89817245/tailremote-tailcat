// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

const (
	version    = "0.2.0"
	directPort = 7443
)

var (
	label   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	keyName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	nodeKey = regexp.MustCompile(`^nodekey:[0-9a-fA-F]{64}$`)
)

func hostname(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}

func domain(s string) bool {
	_, err := netip.ParseAddr(s)
	return err != nil && hostname(s) && strings.Contains(s, ".")
}

func validURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func derpArgs(args []string, mapURL string) []string {
	if mapURL != "" {
		return append(args, "--derpmap-url="+mapURL)
	}
	return args
}

type hostConfig struct {
	port                               int
	target, allow, region, mapURL, key string
	hybrid, full                       bool
}

func (c hostConfig) validate() error {
	ip, err := netip.ParseAddr(c.target)
	if c.port < 1 || c.port > 65535 || (!hostname(c.target) && (err != nil || ip.Zone() != "")) {
		return fmt.Errorf("invalid direct port or target host")
	}
	if c.allow != "" && c.allow != "none" {
		for _, k := range strings.Split(c.allow, ",") {
			if !nodeKey.MatchString(k) {
				return fmt.Errorf("--allow requires comma-separated nodekey: public keys or none")
			}
		}
	}
	if c.region != "" && !domain(c.region) {
		return fmt.Errorf("--derp-region requires a DNS hostname")
	}
	if c.key != "" && !keyName.MatchString(c.key) {
		return fmt.Errorf("--key requires a saved key name or new")
	}
	if c.mapURL != "" && !validURL(c.mapURL) {
		return fmt.Errorf("--derpmap-url requires an HTTPS URL without credentials or fragment")
	}
	return nil
}

// In v0.8.0 --region belongs to genkey, not serve. Never overwrite a saved key.
func (c hostConfig) commands(key string) (gen, serve []string) {
	if c.region != "" {
		gen = derpArgs([]string{"genkey", "--key=" + key, "--region=" + c.region}, c.mapURL)
	}
	serve = derpArgs([]string{"serve"}, c.mapURL)
	if key != "" {
		serve = append(serve, "--key="+key)
	}
	if c.allow != "" {
		serve = append(serve, "--allow="+c.allow)
	}
	if c.hybrid {
		serve = append(serve, "--hybrid")
	}
	if c.full {
		serve = append(serve, "--full-address")
	}
	return gen, append(serve, fmt.Sprintf("%d:%s", c.port, net.JoinHostPort(c.target, fmt.Sprint(c.port))))
}

type connectConfig struct {
	local, remote int
	bind, mapURL  string
}

func (c connectConfig) args(addr string) ([]string, error) {
	ip, err := netip.ParseAddr(c.bind)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return nil, fmt.Errorf("--bind requires a loopback IP")
	}
	if c.local < 1 || c.local > 65535 || c.remote < 1 || c.remote > 65535 {
		return nil, fmt.Errorf("ports must be 1–65535")
	}
	if c.mapURL != "" && !validURL(c.mapURL) {
		return nil, fmt.Errorf("--derpmap-url requires an HTTPS URL without credentials or fragment")
	}
	if len(addr) > 4096 || !addressPattern.MatchString(addr) {
		return nil, fmt.Errorf("expected a tc... access code")
	}
	return append(derpArgs([]string{"forward", "--bind=" + c.bind}, c.mapURL), addr, fmt.Sprintf("%d:%d", c.local, c.remote)), nil
}

func derpConfig(domain string) string {
	return fmt.Sprintf(`# compose.yaml
services:
  derper:
    image: golang:1.25.4
    command:
      - sh
      - -ec
      - >-
        go install tailscale.com/cmd/derper@v1.88.4 &&
        exec /go/bin/derper -hostname=%[1]s -a=:443 -http-port=80
        -certmode=letsencrypt -certdir=/state/certs -c=/state/derper.key
    ports:
      - "80:80/tcp"
      - "443:443/tcp"
      - "3478:3478/udp"
    volumes:
      - derp-state:/state
volumes:
  derp-state:
---
# derpmap.json (serve separately over HTTPS)
{
  "OmitDefaultRegions": true,
  "Regions": {
    "901": {
      "RegionID": 901,
      "RegionCode": "selfhost",
      "RegionName": "Self-hosted DERP",
      "Nodes": [{"Name": "901a", "RegionID": 901, "HostName": "%[1]s", "DERPPort": 443, "STUNPort": 3478}]
    }
  }
}
`, domain)
}
