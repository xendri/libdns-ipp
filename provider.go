// Package libdnstemplate implements a DNS record management client compatible
// with the libdns interfaces for <PROVIDER NAME>. TODO: This package is a
// template only. Customize all godocs for actual implementation.
package ipp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

// TODO: Providers must not require additional provisioning steps by the callers; it
// should work simply by populating a struct and calling methods on it. If your DNS
// service requires long-lived state or some extra provisioning step, do it implicitly
// when methods are called; sync.Once can help with this, and/or you can use a
// sync.(RW)Mutex in your Provider struct to synchronize implicit provisioning.

const (
	apiPath = "https://api.ip-projects.de/v1/dns/acme/"
)

// Provider facilitates DNS record manipulation with <TODO: PROVIDER NAME>.
type Provider struct {
	// TODO: Put config fields here (with snake_case json struct tags on exported fields), for example:
	APIToken string `json:"api_token,omitempty"`

	client *http.Client
	mu     sync.Mutex
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	// Make sure to return RR-type-specific structs, not libdns.RR structs.
	return nil, fmt.Errorf("IP-Projects API does not support listing records, only creating and deleting. Use AppendRecords and DeleteRecords instead.")
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.changeRecords(ctx, zone, records, "add")
}

// SetRecords sets the records in the zone, either by updating existing records or creating new ones.
// It returns the updated records.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	// Make sure to return RR-type-specific structs, not libdns.RR structs.
	return nil, fmt.Errorf("IP-Projects API does not support updating records, only creating and deleting. Use AppendRecords and DeleteRecords instead.")
}

// DeleteRecords deletes the specified records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.changeRecords(ctx, zone, records, "remove")
}

func (p *Provider) changeRecords(ctx context.Context, zone string, records []libdns.Record, action string) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.client == nil {
		p.client = &http.Client{Timeout: 15 * time.Second}
	}

	zone = strings.TrimSuffix(zone, ".")

	completed := make([]libdns.Record, 0, len(records))
	for i, record := range records {
		if record == nil {
			return completed, fmt.Errorf("record %d is nil", i)
		}

		rawRecord, err := record.RR().Parse()
		if err != nil {
			return completed, fmt.Errorf("could not parse record %d: %w", i, err)
		}
		txtRecord, ok := rawRecord.(libdns.TXT)
		if !ok {
			return completed, fmt.Errorf("ipp provider only supports TXT records")
		}

		fqdn := libdns.AbsoluteName(txtRecord.Name, zone)
		body, err := buildPayload(zone, fqdn, txtRecord.Text)
		if err != nil {
			return completed, fmt.Errorf("build payload for %s: %w", fqdn, err)
		}
		if err := p.post(ctx, action, body); err != nil {
			return completed, fmt.Errorf("%s %s: %w", action, fqdn, err)
		}
		completed = append(completed, record)
	}
	return completed, nil
}

func buildPayload(domain, recordName, value string) ([]byte, error) {
	return json.Marshal(struct {
		Domain string `json:"domain"`
		Key    string `json:"key"`
		Value  string `json:"value"`
	}{
		Domain: domain,
		Key:    recordName,
		Value:  value,
	})
}

func (p *Provider) post(ctx context.Context, action string, body []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, apiPath+action, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-API-Key", p.APIToken)

	response, err := p.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		return nil
	}

	errorBody, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode == http.StatusForbidden {
		return fmt.Errorf("IP-Projects API returned HTTP 403: check the API key and domain access")
	}
	if readErr != nil {
		return fmt.Errorf("IP-Projects API returned HTTP %d (could not read error body: %w)", response.StatusCode, readErr)
	}
	message := strings.TrimSpace(string(errorBody))
	if message == "" {
		return fmt.Errorf("IP-Projects API returned HTTP %d", response.StatusCode)
	}
	return fmt.Errorf("IP-Projects API returned HTTP %d: %s", response.StatusCode, message)
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
