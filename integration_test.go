package ipp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestIntegration creates and removes TXT records through the real
// IP-Projects API and checks them on the zone's authoritative nameserver.
// It is skipped unless these environment variables are set:
//
//	IPP_API_TOKEN  ACME API key from the IP-Projects customer portal
//	IPP_TEST_ZONE  a zone the key can manage, e.g. example.com
//
// Run it with: go test -run TestIntegration -v -timeout 15m
func TestIntegration(t *testing.T) {
	token, zone := os.Getenv("IPP_API_TOKEN"), os.Getenv("IPP_TEST_ZONE")
	if token == "" || zone == "" {
		t.Skip("set IPP_API_TOKEN and IPP_TEST_ZONE to run against the real API")
	}
	zone = strings.TrimSuffix(zone, ".")

	nameserver := authoritativeNS(t, zone)
	t.Logf("checking records on %s", nameserver)

	// Names below the zone apex are what a certificate for *.sub.<zone> or
	// a.sub.<zone> needs; the apex itself is left alone so live certificates
	// for the zone are not disturbed.
	for _, name := range []string{
		"_acme-challenge.libdns-ipp-test",
		"_acme-challenge.a.libdns-ipp-test",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			p := &Provider{APIToken: token}
			fqdn := name + "." + zone
			record := libdns.TXT{Name: name, Text: "libdns-ipp-test-" + randomHex(t)}

			added, err := p.AppendRecords(ctx, zone+".", []libdns.Record{record})
			if err != nil {
				t.Fatalf("AppendRecords: %v", err)
			}
			t.Cleanup(func() { _, _ = p.DeleteRecords(context.Background(), zone+".", added) })
			waitForTXT(t, nameserver, fqdn, record.Text, true)

			if _, err := p.DeleteRecords(ctx, zone+".", added); err != nil {
				t.Fatalf("DeleteRecords: %v", err)
			}
			waitForTXT(t, nameserver, fqdn, record.Text, false)
		})
	}
}

func authoritativeNS(t *testing.T, zone string) string {
	t.Helper()
	nss, err := net.LookupNS(zone)
	if err != nil || len(nss) == 0 {
		t.Fatalf("look up nameservers of %s: %v", zone, err)
	}
	return net.JoinHostPort(strings.TrimSuffix(nss[0].Host, "."), "53")
}

// waitForTXT polls the nameserver until value is present (or absent).
func waitForTXT(t *testing.T, nameserver, fqdn, value string, present bool) {
	t.Helper()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, nameserver)
		},
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		txts, err := resolver.LookupTXT(ctx, fqdn)
		cancel()
		var dnsErr *net.DNSError
		if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			t.Logf("lookup %s: %v", fqdn, err)
		}
		if contains(txts, value) == present {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("TXT %q at %s: present=%v not reached within 5m (have %q)", value, fqdn, present, txts)
		}
		time.Sleep(10 * time.Second)
	}
}

func randomHex(t *testing.T) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
