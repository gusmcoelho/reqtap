# reqtap

Local HTTP reverse proxy that records recent requests in memory, exports `curl` commands, and replays captured calls against the upstream target.

Zero external dependencies; built on the Go 1.23 standard library.

## Requirements

- Go 1.23 or newer

## Build and Run

```sh
go build -o reqtap .
./reqtap --target https://httpbin.org --listen :8080 --admin 127.0.0.1:9090
```

Send traffic through `:8080`:

```sh
curl -s -X POST http://127.0.0.1:8080/anything -H "Authorization: Bearer secret" -d '{"hello":"world"}'
```

Proxy access log output:

```text
#1 200 POST /anything 312ms req=17B resp=428B
```

## Admin API

Inspect captured exchanges on `--admin` (default `127.0.0.1:9090`):

- `GET /requests` - list stored requests (query filters: `method`, `status` exact or `2xx`/`4xx`/`5xx`, `path` prefix, `limit`)
- `GET /requests/{id}` - fetch full headers, body, sizes, and SHA-256 hashes for one request
- `GET /requests/{id}/curl` - print a POSIX-escaped `curl` command for the request
- `POST /requests/{id}/replay` - replay the request against `--target` and compare status, duration, and response SHA-256
- `DELETE /requests` - clear the ring buffer

Example:

```sh
curl -s http://127.0.0.1:9090/requests/1/curl
# curl -X 'POST' -H 'Authorization: [REDACTED]' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary '{"hello":"world"}' 'https://httpbin.org/anything'

curl -s -X POST http://127.0.0.1:9090/requests/1/replay
```

Redaction applies only to the stored copy served by the admin API. Live requests and responses forwarded through the proxy keep their original headers and are never truncated by `--max-body`.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--target` | (required) | Upstream base URL (`http` or `https`) |
| `--listen` | `:8080` | Reverse proxy listen address |
| `--admin` | `127.0.0.1:9090` | Admin JSON API listen address |
| `--max-entries` | `500` | Ring buffer capacity |
| `--max-body` | `1048576` | Max captured body bytes per side |
| `--timeout` | `30s` | Upstream request timeout |
| `--redact` | `""` | Comma-separated extra headers to redact |
| `--raw` | `false` | Store unredacted sensitive headers |
| `--json` | `false` | Emit access logs as NDJSON |

## Tests

```sh
go vet ./...
go test -v ./...
```

## License

MIT
