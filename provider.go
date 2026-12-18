// Package ipp implements a DNS record management client compatible with the
// libdns interfaces for IP-Projects (https://www.ip-projects.de).
//
// It uses the IP-Projects ACME API, which can only create and remove TXT
// records for ACME DNS-01 challenges. Listing and updating records is not
// possible with this API, so Provider implements only libdns.RecordAppender
// and libdns.RecordDeleter (together libdns' requirements for ACME DNS
// solvers such as certmagic/Caddy). Code that needs a libdns.RecordGetter or
// libdns.RecordSetter fails to compile instead of failing at runtime.
package ipp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// apiBase is the base URL of the IP-Projects ACME API; the action ("add" or
// "remove") is appended to it.
const apiBase = "https://api.ip-projects.de/v1/dns/acme/"

// httpClient is shared by all providers; http.Client is safe for concurrent use.
var httpClient = &http.Client{Timeout: 15 * time.Second}

// Provider facilitates TXT record manipulation with the IP-Projects ACME API.
type Provider struct {
	// APIToken is the ACME API key shown in the IP-Projects customer portal.
	APIToken string `json:"api_token,omitempty"`
}

// AppendRecords creates the given TXT records in the zone and returns the
// records that were created. Records of any other type are rejected.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.changeRecords(ctx, zone, records, "add")
}

// DeleteRecords removes the given TXT records from the zone and returns the
// records that were removed. Each record must carry the exact name and text
// value it was created with. Records of any other type are rejected.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.changeRecords(ctx, zone, records, "remove")
}

func (p *Provider) changeRecords(ctx context.Context, zone string, records []libdns.Record, action string) ([]libdns.Record, error) {
	if p.APIToken == "" {
		return nil, fmt.Errorf("ipp: API token is not set")
	}

	// The API expects names without the trailing dot of an FQDN.
	zone = strings.TrimSuffix(zone, ".")

	done := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		rr := record.RR()
		if rr.Type != "TXT" {
			return done, fmt.Errorf("ipp: unsupported record type %q for %q: the IP-Projects ACME API only manages TXT records", rr.Type, rr.Name)
		}

		// The record name is relative to the zone; the API wants the full name.
		name := libdns.AbsoluteName(rr.Name, zone)
		if err := p.post(ctx, action, payload{Domain: zone, Key: name, Value: rr.Data}); err != nil {
			return done, fmt.Errorf("ipp: %s TXT record %q: %w", action, name, err)
		}
		done = append(done, record)
	}
	return done, nil
}

// payload is the request body for both API actions.
type payload struct {
	Domain string `json:"domain"` // the zone, e.g. "example.com"
	Key    string `json:"key"`    // the full record name, e.g. "_acme-challenge.example.com"
	Value  string `json:"value"`  // the TXT record text
}

func (p *Provider) post(ctx context.Context, action string, body payload) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase+action, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", p.APIToken)

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("HTTP 403: invalid API token, or the token has no access to domain %q", body.Domain)
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if s := strings.TrimSpace(string(msg)); s != "" {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, s)
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}

// Interface guards
var (
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
