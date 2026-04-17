package defzone

import (
	"context"
	"strconv"

	"github.com/coredns/coredns/plugin"
	//	"github.com/coredns/coredns/coremain"

	"github.com/coredns/coredns/request"

	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
	//    "golang.org/x/exp/slices"
)

const name = "wohami"

var utc = time.FixedZone("UTC", 0)

// Whoami is a plugin that returns your IP address, port and the protocol used for connecting
// to CoreDNS.
type Whoami struct {
	callwords []string
	Next      plugin.Handler
}

func Contains[T comparable](s []T, e T) bool {
	for _, v := range s {
		if v == e {
			return true
		}
	}
	return false
}

func (wh Whoami) whoami(state request.Request, res *dns.Msg) error {
	ip := state.IP()
	txt := new(dns.TXT)

	rr := new(dns.TXT)
	rr.Hdr = dns.RR_Header{Name: state.QName(), Rrtype: dns.TypeTXT, Class: state.QClass(), Ttl: 5}
	rr.Txt = []string{ip}
	res.Answer = append(res.Answer, rr)

	switch state.Family() {
	case 1:
		txt.Txt = append(txt.Txt, "ip_family=ipv4")
	case 2:
		txt.Txt = append(txt.Txt, "ip_family=ipv6")
	}

	txt.Hdr = dns.RR_Header{Name: state.QName(), Rrtype: dns.TypeTXT, Class: state.QClass(), Ttl: 5}
	if hostname, err := os.Hostname(); err == nil {
		txt.Txt = append(txt.Txt, "final_nameserver="+hostname)
	}
	txt.Txt = append(txt.Txt, "source_address="+ip)

	txt.Txt = append(txt.Txt, "dns_id="+strconv.Itoa(int(res.Id)))
	txt.Txt = append(txt.Txt, "ip_protocol="+state.Proto())
	txt.Txt = append(txt.Txt, "source_port="+state.Port())
	//	txt.Txt = append(txt.Txt, "git_commit="+coremain.GitCommit)

	if timeText, err := time.Now().In(utc).MarshalText(); err == nil {
		txt.Txt = append(txt.Txt, "hit_time="+string(timeText))
	}

	res.Extra = append(res.Extra, txt)

	return nil
}

// ServeDNS implements the plugin.Handler interface.
func (wh Whoami) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	var fqdn = state.Name()
	var parts = strings.Split(fqdn, ".")

	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true

	if Contains(wh.callwords, parts[0]) {
		wh.whoami(state, m)
	}

	w.WriteMsg(m)

	return 0, nil
}

// Name implements the Handler interface.
func (wh Whoami) Name() string { return name }
