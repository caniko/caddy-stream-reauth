# caddy-stream-reauth

A small Caddy v2 handler that closes proxied WebSockets when their users'
authorization is revoked.

## Why

Caddy's [`forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth)
runs **once, at request time**. After `reverse_proxy` upgrades a connection
(hijacks it), the stream is no longer a request. It can outlast the session
that opened it by hours, even after revocation, logout, or disablement.
Another request-time check cannot help: there is no second request.

`stream_reauth` runs before `reverse_proxy` and polls the same auth endpoint
while the stream is open. It closes the WebSocket stream on a `3xx` or `4xx`
response returned by the HTTP client.

## Behaviour

The handler wraps requests with both a `Connection: upgrade` token and
`Upgrade: websocket`, plus HTTP/2 and HTTP/3 extended CONNECT WebSocket requests
(RFC 8441/9220). Everything else passes through unchanged.

| Auth endpoint result | Action |
| --- | --- |
| `2xx` response returned by the HTTP client | keep the stream open |
| `3xx`, `4xx` response returned by the HTTP client | close the WebSocket stream and log at info |
| `5xx` response returned by the HTTP client | keep the stream open and log at warn |
| HTTP client returns an error (timeout, transport error, or invalid redirect `Location`) | keep the stream open and log the error at warn |

Each check sends `GET <uri>` with the configured copied headers plus
`X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host`,
`X-Forwarded-Proto`, and `X-Forwarded-For` (unlike `forward_auth`,
`stream_reauth` derives these directly from the incoming request rather than
preserving forwarding values from trusted proxies, so an auth gateway behind a
proxy can see different client IP, scheme, or host values on later polls).
Redirects are not followed. The handler does not log copied request headers.

The first close—whether from the reauth check or `reverse_proxy` itself—signals
the per-connection watcher goroutine to stop (the underlying connection may
still receive more than one `Close` call). On config reload, `Cleanup()` stops
the checks without closing the connections; `reverse_proxy` keeps ownership of
stream shutdown.

## Configuration

| Field | Type | Default | Rules |
| --- | --- | --- | --- |
| `uri` | string | — | required, absolute `http`/`https` URL |
| `interval` | duration | `15s` | at least `1s` |
| `timeout` | duration | `5s` | per check, must be less than `interval` |
| `copy_headers` | []string | `["Cookie", "Authorization"]` | request headers copied on each check |

### Caddyfile

Use a `route` block to run the handler before `reverse_proxy` without global
ordering:

```caddyfile
app.example.com {
	handle /_circle/auth* {
		reverse_proxy 10.0.0.2:8032
	}

	route /ws* {
		forward_auth 10.0.0.2:8032 {
			uri /_circle/auth
		}

		stream_reauth {
			uri http://10.0.0.2:8032/_circle/auth
			interval 15s
			timeout 5s
			copy_headers Cookie Authorization
		}

		reverse_proxy 10.0.0.3:8080
	}
}
```

Outside a `route` block the directive needs an explicit order:

```caddyfile
{
	order stream_reauth after forward_auth
	# or: order stream_reauth before reverse_proxy
}
```

### JSON

Route fragment for a listening HTTP server (configure `listen` on `srv0` and
keep a request-time authorization handler before `stream_reauth`, since
`stream_reauth` does not gate the initial handshake and runs its first poll
after one `interval`):

```json
{
  "apps": {
    "http": {
      "servers": {
        "srv0": {
          "routes": [
            {
              "match": [{ "path": ["/ws*"] }],
              "handle": [
                {
                  "handler": "stream_reauth",
                  "uri": "http://10.0.0.2:8032/_circle/auth",
                  "interval": "15s",
                  "timeout": "5s",
                  "copy_headers": ["Cookie", "Authorization"]
                },
                {
                  "handler": "reverse_proxy",
                  "upstreams": [{ "dial": "10.0.0.3:8080" }]
                }
              ]
            }
          ]
        }
      }
    }
  }
}
```

## Build

With xcaddy, pin the Caddy version this module was built against:

```sh
xcaddy build v2.11.7 --with github.com/caniko/caddy-stream-reauth
```

For local development, use the local module checkout:

```sh
xcaddy build v2.11.7 --with github.com/caniko/caddy-stream-reauth=.
```

With Nix, add the module to Caddy's plugin set:

```nix
caddy.withPlugins {
  plugins = [ "github.com/caniko/caddy-stream-reauth@v0.1.0" ];
  hash = "sha256-...";
}
```

Then check that the built xcaddy binary lists the module (for Nix builds, run
`bin/caddy` from the built package instead):

```sh
./caddy list-modules | grep stream_reauth
```

## Limitations

- HTTP/1.1 upgrades are closed through the hijacked connection. HTTP/2 and
  HTTP/3 WebSockets (extended CONNECT, RFC 8441/9220) are not hijacked;
  `reverse_proxy` reads their client side from the request body, so the
  handler closes that body instead. Caddy v2.11.7 disables HTTP/2 extended
  CONNECT by default—set `GODEBUG=http2xconnect=1` on the Caddy process to
  enable it; Caddy's HTTP/3 server advertises extended CONNECT without that
  setting.
- The handler watches only WebSockets. Other long-lived responses (SSE, long
  polling) end on their own; forward_auth checks again on the next request.
- The auth endpoint must tolerate being polled once per interval per open
  stream. Keep `interval` sensible for the number of streams you expect.

## License

MIT. See [LICENSE](LICENSE).
