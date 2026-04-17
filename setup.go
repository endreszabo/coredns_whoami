package defzone

import (
	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

//var log = clog.NewWithPlugin("redis")

func init() { plugin.Register("whoami", setup) }

func setup(c *caddy.Controller) error {
	wh := Whoami{}

	for c.Next() {
		if c.NextBlock() {
			switch c.Val() {
			case "callwords":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return plugin.Error("whoami", c.Errf("callwords option requires exactly one argument"))
				}
			default:
				return plugin.Error("whoami", c.Errf("unknown configuration option '%s'", c.Val()))
			}
			if !c.NextArg() {
				break
			}
		}
	}

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		wh.Next = next
		return wh
	})

	return nil
}
