IP-Projects for [`libdns`](https://github.com/libdns/libdns)
=======================

[![Go Reference](https://pkg.go.dev/badge/github.com/xendri/libdns-ipp.svg)](https://pkg.go.dev/github.com/xendri/libdns-ipp)

This package implements the [libdns interfaces](https://github.com/libdns/libdns) for [IP-Projects](https://www.ip-projects.de), allowing you to solve ACME DNS-01 challenges (for example with [Caddy](https://github.com/xendri/caddy-dns-ipp) or [certmagic](https://github.com/caddyserver/certmagic)).

It talks to the IP-Projects ACME API (`https://api.ip-projects.de/v1/dns/acme/`), the same API used by the official [certbot-dns-ipp](https://github.com/ipp-gmbh/certbot-dns-ipp) plugin, which this implementation is based on.

## Authenticating

Create an ACME API key in the IP-Projects customer portal and set it as `APIToken`.

## Example

```go
import "github.com/xendri/libdns-ipp"

provider := &ipp.Provider{APIToken: os.Getenv("IPP_API_TOKEN")}

added, err := provider.AppendRecords(ctx, "example.com.", []libdns.Record{
	libdns.TXT{Name: "_acme-challenge", Text: "token-value"},
})
// ...
_, err = provider.DeleteRecords(ctx, "example.com.", added)
```

## Caveats

- **Only TXT records.** The ACME API can only create and remove TXT records; other record types are rejected with an error.
- **Only append and delete.** The API cannot list or update records, so `Provider` implements `libdns.RecordAppender` and `libdns.RecordDeleter` but not `RecordGetter` or `RecordSetter`. This is enough for ACME DNS solvers; using it where a getter or setter is required is a compile-time error.
- **Deleting needs the exact value.** `DeleteRecords` removes a record by name *and* text, so pass the records returned by `AppendRecords`.
- **TTL is ignored.** The API sets the TTL itself.
- **Propagation.** New records can take a while to reach all IP-Projects nameservers; with Caddy a `propagation_delay` of about 60s has worked well.

## Testing

```sh
mise run test          # offline unit tests
IPP_API_TOKEN=... IPP_TEST_ZONE=example.com mise run integration
```

The integration test creates TXT records below the zone apex (`_acme-challenge.libdns-ipp-test.<zone>` and one level deeper) through the real API, checks them on the zone's authoritative nameserver, and removes them again.
