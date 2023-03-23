package eeaao

import (
	"strings"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"

	//	clog "github.com/coredns/coredns/plugin/pkg/log"
	"golang.org/x/exp/maps"
)

//var log = clog.NewWithPlugin("redis")

func init() { plugin.Register("eeaao", setup) }

func setup(c *caddy.Controller) error {
	c.Next()
	if c.NextArg() {
		return plugin.Error("eeaao", c.ArgErr())
	}

	wh := Eeaao{}

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		wh.Next = next
		return wh
	})

	var spf = []string{"v=spf1"}
	for idx, nodename := range MailServers {
		//Populate MX records for fallback domains
		MxHosts["y7"] = append(MxHosts["y7"], mxRecord{
			uint8(10 + idx*10),
			nodename, // + ".{{ .tld }}",
		})

		//Add actual IP addresses to SPF records
		for _, ipAddress := range staticHosts[nodename].ipv4 {
			spf = append(spf, "ip4:"+ipAddress.String())
		}
		for _, ipAddress := range staticHosts[nodename].ipv6 {
			spf = append(spf, "ip6:"+ipAddress.String())
		}
	}

	staticHostKeys = maps.Keys(staticHosts)

	//and finally, the policy
	spf = append(spf, "-all")
	spfRecords["y7"] = strings.Join(spf, " ")

	return nil
}
