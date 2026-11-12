# caddy-stream-reauth

A small Caddy v2 handler that closes a proxied WebSocket connection when its
user's authorization is revoked.

## Why

Caddy's [`forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth)
runs **once, at request time**. Once `reverse_proxy` upgrades a connection
(hijacks it), the stream is no longer a request: it can live for hours after
the session that opened it was revoked, logged out, or disabled. Adding another
request-time check does not help, because there is no second request.

`stream_reauth` sits in front of `reverse_proxy`, keeps the hijacked
`net.Conn`, and polls the same auth endpoint while the stream is open. When
the endpoint answers 3xx/4xx, the connection is closed.

## Behaviour

Only requests with a `Connection: upgrade` token **and** an `Upgrade` header
are wrapped; everything else passes through unchanged.

| Auth endpoint result | Action |
| --- | --- |
| `2xx` | keep the stream open |
| `3xx`, `4xx` | close the connection and log at info |
| `5xx` | keep the stream open and log at warn |
| timeout / transport error | keep the stream open and log at warn |

The check sends `GET <uri>` with the configured copied headers plus
`X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host`,
`X-Forwarded-Proto`, and `X-Forwarded-For`. Redirects are not followed, and
header values are never logged.

The connection is closed exactly once, from whichever side closes it first:
the reauth check or `reverse_proxy` itself. Either way the per-connection
goroutine exits. On config reload, `Cleanup()` stops the checks without
closing the connections; `reverse_proxy` keeps ownership of stream shutdown.

## Configuration

| Field | Type | Default | Rules |
| --- | --- | --- | --- |
| `uri` | string | — | required, absolute `http`/`https` URL |
| `interval` | duration | `15s` | at least `1s` |
| `timeout` | duration | `5s` | per check, must be less than `interval` |
| `copy_headers` | []string | `["Cookie", "Authorization"]` | request headers copied on each check |

### Caddyfile

Use a `route` block so the handler runs before `reverse_proxy` without any
global ordering:

```caddyfile
app.example.com {
	handle /_circle/auth* {
		reverse_proxy 10.0.0.2:8032
	}

	route /ws* {
		forward_auth 10.0.0.2:8032 {
			uri /_circle/auth
			copy_headers Cookie Authorization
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

With xcaddy, pinning the same Caddy version the module was built against:

```sh
xcaddy build v2.11.7 --with github.com/caniko/caddy-stream-reauth
```

For local development, point the module at the checkout:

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

Then check that it is registered:

```sh
./caddy list-modules | grep stream_reauth
```

## Limitations

- HTTP/1.1 upgrades are closed through the hijacked connection. HTTP/2 and
  HTTP/3 WebSockets (extended CONNECT, RFC 8441/9220) are not hijacked;
  `reverse_proxy` reads their client side from the request body, so the
  handler closes that body instead. Caddy's HTTP/3 server always advertises
  extended CONNECT.
- Only WebSockets are watched. Other long-lived responses (SSE, long
  polling) end on their own and are re-checked by forward_auth on the next
  request.
- The auth endpoint must tolerate being polled once per interval per open
  stream. Keep `interval` sensible for the number of streams you expect.

## License

MIT. See [LICENSE](LICENSE).
