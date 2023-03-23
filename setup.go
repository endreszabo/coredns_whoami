package eeaao

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"

	//	clog "github.com/coredns/coredns/plugin/pkg/log"

	"github.com/coredns/caddy"
)

var log = clog.NewWithPlugin("eeaao")

func init() { plugin.Register("eeaao", setup) }

func setup(c *caddy.Controller) error {
	re, err := parse(c)
	if err != nil {
		return plugin.Error("eeaao", err)
	}
	ctx, cancel := context.WithCancel(context.Background())

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		re.Next = next
		return re
	})
	c.OnShutdown(func() error { cancel(); return nil })
	return nil
}

func parse(c *caddy.Controller) (*Eeaao, error) {
	re := New()

	for c.Next() {
		// cache [ttl] [zones..]
		origins := make([]string, len(c.ServerBlockKeys))
		copy(origins, c.ServerBlockKeys)
		args := c.RemainingArgs()

		if len(args) > 0 {
			// first args may be just a number, then it is the ttl, if not it is a zone
			ttl, err := strconv.Atoi(args[0])
			if err == nil {
				// Reserve 0 (and smaller for future things)
				if ttl <= 0 {
					return nil, fmt.Errorf("cache TTL can not be zero or negative: %d", ttl)
				}
				args = args[1:]
			}
			if len(args) > 0 {
				copy(origins, args)
			}
		}

		// Refinements? In an extra block.
		for c.NextBlock() {
			switch c.Val() {
			case "server":
				args := c.RemainingArgs()
				if len(args) < 1 {
					return nil, c.ArgErr()
				}
				h, _, err := net.SplitHostPort(args[0])
				if err != nil && strings.Contains(err.Error(), "missing port in address") {
					if x := net.ParseIP(args[0]); x == nil {
						return nil, fmt.Errorf("failed to parse IP: %s", args[0])
					}

					re.addr = net.JoinHostPort(args[0], "6379")
					continue
				}
				if err != nil {
					return nil, err
				}
				// h should be a valid IP
				if x := net.ParseIP(h); x == nil {
					return nil, fmt.Errorf("failed to parse IP: %s", h)
				}
				re.addr = args[0]
			case "db":
				args := c.RemainingArgs()
				if len(args) < 1 {
					return nil, c.ArgErr()
				}
				re.dbnumber = args[0]

			case "auth":
				args := c.RemainingArgs()
				if len(args) < 1 {
					return nil, c.ArgErr()
				}
				re.auth = args[0]

			default:
				return nil, c.ArgErr()
			}
		}

		for i := range origins {
			origins[i] = plugin.Host(origins[i]).Normalize()
		}
		re.Zones = origins

		return re, nil
	}

	return nil, nil
}

func (re *Eeaao) Name() string { return "eeaao" }

var once sync.Once
