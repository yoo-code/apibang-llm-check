package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestAddressPolicy(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "0.0.0.0", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "2001:db8::1", "2002:7f00:1::", "64:ff9b::7f00:1"} {
		if PublicIP(netip.MustParseAddr(s)) {
			t.Errorf("accepted reserved IP %s", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !PublicIP(netip.MustParseAddr(s)) {
			t.Errorf("blocked public IP %s", s)
		}
	}
	for _, s := range []string{"http://example.com", "https://user:" + "password@example.com", "https://example.com/?key=x", "https://example.com/?", "https://example.com/#x", "https://localhost", "https://127.0.0.1", "https://[::1]", "file:///tmp/a"} {
		if ValidateURL(s, false) == nil {
			t.Errorf("accepted unsafe URL %s", s)
		}
	}
}
func TestResolvedLoopbackBlockedAndOptIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	blocked := New(Policy{}, time.Second)
	defer blocked.CloseIdleConnections()
	if resp, err := blocked.Get(server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("dialed private address")
	}
	allowed := New(Policy{AllowPrivate: true}, time.Second)
	defer allowed.CloseIdleConnections()
	resp, err := allowed.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestGuardedDialFiltersEachDNSAnswer(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		ips        []string
		policy     Policy
		want       []string
		wantErr    error
	}{
		{name: "mixed private and public", host: "relay.example", ips: []string{"10.0.0.1", "8.8.8.8", "::1"}, want: []string{"8.8.8.8:443"}},
		{name: "mixed public and blocked IPv6", host: "relay.example", ips: []string{"2001:db8::1", "1.1.1.1"}, want: []string{"1.1.1.1:443"}},
		{name: "fake IP blocked by default", host: "relay.example", ips: []string{"198.18.0.2"}, wantErr: ErrFakeIP},
		{name: "fake IP opt in", host: "relay.example", ips: []string{"198.18.0.2"}, policy: Policy{AllowFakeIP: true}, want: []string{"198.18.0.2:443"}},
		{name: "mapped fake IP", host: "relay.example", ips: []string{"::ffff:198.19.0.2"}, policy: Policy{AllowFakeIP: true}, want: []string{"198.19.0.2:443"}},
		{name: "fake opt in still blocks private", host: "relay.example", ips: []string{"10.0.0.1", "127.0.0.1", "169.254.169.254", "fc00::1"}, policy: Policy{AllowFakeIP: true}, wantErr: ErrBlocked},
		{name: "fake literal stays blocked", host: "198.18.0.2", ips: []string{"198.18.0.2"}, policy: Policy{AllowFakeIP: true}, wantErr: ErrBlocked},
		{name: "private opt in", host: "localhost", ips: []string{"127.0.0.1"}, policy: Policy{AllowPrivate: true}, want: []string{"127.0.0.1:443"}},
		{name: "no DNS answers", host: "relay.example", wantErr: ErrBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ips := []netip.Addr{}
			for _, s := range tc.ips {
				ips = append(ips, netip.MustParseAddr(s))
			}
			lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				if host != tc.host {
					t.Fatal("wrong DNS hostname")
				}
				return ips, nil
			}
			var addresses []string
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				addresses = append(addresses, address)
				a, b := net.Pipe()
				_ = b.Close()
				return a, nil
			}
			conn, err := guardedDial(tc.policy, lookup, dial)(t.Context(), "tcp", net.JoinHostPort(tc.host, "443"))
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error=%v want=%v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(addresses, tc.want) {
				t.Fatalf("dialed %v, want %v", addresses, tc.want)
			}
		})
	}
}

func TestFailedPublicDialDoesNotFallBackToPrivateAddress(t *testing.T) {
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	calls := 0
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		calls++
		if address != "8.8.8.8:443" {
			t.Fatal("blocked address dialed")
		}
		return nil, errors.New("unreachable")
	}
	_, err := guardedDial(Policy{}, lookup, dial)(t.Context(), "tcp", "relay.example:443")
	if err == nil || errors.Is(err, ErrBlocked) || calls != 1 {
		t.Fatalf("wrong connection error: %v calls=%d", err, calls)
	}
}

func TestFakeIPTransportPreservesTLSHostnameVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.TLS.ServerName != "example.com" {
			t.Errorf("original authority lost: %s", r.Host)
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.2")}, nil
	}
	dialer := &net.Dialer{}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "198.18.0.2:443" {
			t.Errorf("did not pin Fake-IP: %s", address)
		}
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}
	client := New(Policy{AllowFakeIP: true}, time.Second)
	defer client.CloseIdleConnections()
	tr := client.Transport.(*http.Transport)
	tr.DialContext = guardedDial(Policy{AllowFakeIP: true}, lookup, dial)
	tr.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	response, err := client.Get("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	response, err = client.Get("https://wrong-host.example")
	if err == nil {
		response.Body.Close()
		t.Fatal("invalid certificate hostname accepted")
	}
}
