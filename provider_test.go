package ipp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/libdns/libdns"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeAPI replaces the HTTP client for one test and records the requests sent.
func fakeAPI(t *testing.T, status int, body string) *[]*http.Request {
	t.Helper()
	var requests []*http.Request
	old := httpClient
	httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r)
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
	t.Cleanup(func() { httpClient = old })
	return &requests
}

func TestAppendAndDeleteSendCertbotCompatibleRequests(t *testing.T) {
	requests := fakeAPI(t, http.StatusOK, "")
	p := &Provider{APIToken: "secret"}
	records := []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "token-value"}}

	added, err := p.AppendRecords(context.Background(), "example.com.", records)
	if err != nil || len(added) != 1 {
		t.Fatalf("AppendRecords = %v, %v", added, err)
	}
	if _, err := p.DeleteRecords(context.Background(), "example.com.", added); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}

	if len(*requests) != 2 {
		t.Fatalf("got %d requests, want 2", len(*requests))
	}
	for i, action := range []string{"add", "remove"} {
		r := (*requests)[i]
		if want := apiBase + action; r.Method != http.MethodPost || r.URL.String() != want {
			t.Errorf("request %d: %s %s, want POST %s", i, r.Method, r.URL, want)
		}
		if got := r.Header.Get("X-API-Key"); got != "secret" {
			t.Errorf("request %d: X-API-Key = %q", i, got)
		}
		var got payload
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("request %d: decode body: %v", i, err)
		}
		want := payload{Domain: "example.com", Key: "_acme-challenge.example.com", Value: "token-value"}
		if got != want {
			t.Errorf("request %d: body = %+v, want %+v", i, got, want)
		}
	}
}

// For a name below the zone apex (as for a certificate for *.sub.example.com),
// certbot sends the certificate's domain ("sub.example.com") while libdns only
// knows the zone, so "domain" is the zone and "key" carries the full name.
// TestIntegration checks against the real API that this is accepted.
func TestSubdomainRecordUsesZoneAsDomain(t *testing.T) {
	requests := fakeAPI(t, http.StatusOK, "")
	p := &Provider{APIToken: "secret"}
	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.a.sub", Text: "token-value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got payload
	if err := json.NewDecoder((*requests)[0].Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	want := payload{Domain: "example.com", Key: "_acme-challenge.a.sub.example.com", Value: "token-value"}
	if got != want {
		t.Errorf("body = %+v, want %+v", got, want)
	}
}

func TestRejectsNonTXTRecords(t *testing.T) {
	requests := fakeAPI(t, http.StatusOK, "")
	p := &Provider{APIToken: "secret"}
	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1"},
	})
	if err == nil || !strings.Contains(err.Error(), "only manages TXT records") {
		t.Fatalf("err = %v, want unsupported type error", err)
	}
	if len(*requests) != 0 {
		t.Fatalf("sent %d requests for a rejected record", len(*requests))
	}
}

func TestReportsAPIErrors(t *testing.T) {
	fakeAPI(t, http.StatusForbidden, "")
	p := &Provider{APIToken: "wrong"}
	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "x"},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid API token") {
		t.Fatalf("err = %v, want 403 explanation", err)
	}
}

func TestRequiresAPIToken(t *testing.T) {
	_, err := (&Provider{}).AppendRecords(context.Background(), "example.com.", nil)
	if err == nil {
		t.Fatal("expected an error without an API token")
	}
}
