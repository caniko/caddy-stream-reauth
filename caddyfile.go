package streamreauth

import (
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("stream_reauth", parseCaddyfile)
}

// parseCaddyfile sets up the handler from a Caddyfile directive.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m Handler
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return &m, nil
}

// UnmarshalCaddyfile parses these subdirectives:
//
//	stream_reauth {
//		uri <absolute http(s) URL>
//		interval <duration>
//		timeout <duration>
//		copy_headers <header...>
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for d.NextBlock(0) {
			switch d.Val() {
			case "uri":
				if !d.NextArg() {
					return d.ArgErr()
				}
				h.URI = d.Val()
			case "interval":
				dur, err := parseDurationArg(d)
				if err != nil {
					return err
				}
				h.Interval = caddy.Duration(dur)
			case "timeout":
				dur, err := parseDurationArg(d)
				if err != nil {
					return err
				}
				h.Timeout = caddy.Duration(dur)
			case "copy_headers":
				args := d.RemainingArgs()
				if len(args) == 0 {
					return d.ArgErr()
				}
				h.CopyHeaders = append(h.CopyHeaders, args...)
			default:
				return d.Errf("unrecognized subdirective %q", d.Val())
			}
		}
	}
	return nil
}

func parseDurationArg(d *caddyfile.Dispenser) (time.Duration, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	dur, err := caddy.ParseDuration(d.Val())
	if err != nil {
		return 0, d.Errf("invalid duration %q: %v", d.Val(), err)
	}
	return dur, nil
}

var _ caddyfile.Unmarshaler = (*Handler)(nil)
