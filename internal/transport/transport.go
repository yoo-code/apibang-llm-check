// Package transport provides the outbound network boundary for untrusted URLs.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var ErrBlocked = errors.New("upstream address is not permitted")
var ErrFakeIP = fmt.Errorf("%w: DNS returned a proxy Fake-IP; enable -allow-fake-ip (or LLM_CHECK_ALLOW_FAKE_IP=true) when using a trusted local proxy", ErrBlocked)

// Policy keeps local proxy compatibility separate from unrestricted private
// network access. Fake-IP opt-in applies only to DNS answers for hostnames.
type Policy struct {
	AllowPrivate bool
	AllowFakeIP  bool
}

var fakeIPRange = netip.MustParsePrefix("198.18.0.0/15")

var reserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("64:ff9b::/96"),
}

func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func ValidateURL(raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return errors.New("invalid base URL: use an origin or /v1 URL without credentials, query or fragment")
	}
	if u.Scheme != "https" && !(allowPrivate && u.Scheme == "http") {
		return errors.New("HTTPS is required (HTTP requires explicit private-network opt-in)")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if strings.Contains(host, "%") {
		return ErrBlocked
	}
	if !allowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
			return ErrBlocked
		}
		if ip, err := netip.ParseAddr(host); err == nil && !PublicIP(ip) {
			return ErrBlocked
		}
	}
	return nil
}

// New pins each connection to a validated resolved address. It deliberately does
// not inherit HTTP_PROXY and never follows redirects carrying credentials.
func New(policy Policy, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: timeout, MaxIdleConns: 32, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 1 << 20, ForceAttemptHTTP2: true}
	tr.DialContext = guardedDial(policy, net.DefaultResolver.LookupNetIP, dialer.DialContext)
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)
type dialFunc func(context.Context, string, string) (net.Conn, error)

func guardedDial(policy Policy, lookup lookupFunc, dial dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrBlocked
		}
		ips, err := lookup(ctx, "ip", host)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("upstream DNS lookup failed")
		}
		_, literalErr := netip.ParseAddr(host)
		isHostname := literalErr != nil
		permitted, sawFakeIP := false, false
		for _, ip := range ips {
			ip = ip.Unmap()
			fake := fakeIPRange.Contains(ip)
			sawFakeIP = sawFakeIP || fake
			if !policy.AllowPrivate && !PublicIP(ip) && !(policy.AllowFakeIP && isHostname && fake) {
				continue
			}
			permitted = true
			conn, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		if !permitted {
			if sawFakeIP && isHostname {
				return nil, ErrFakeIP
			}
			return nil, ErrBlocked
		}
		return nil, errors.New("upstream connection failed")
	}
}
