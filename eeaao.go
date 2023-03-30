package eeaao

import (
	"context"
	"net"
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

const name = "eeaao"

// Eeaao is a plugin that returns your IP address, port and the protocol used for connecting
// to CoreDNS.
type Eeaao struct {
	Next plugin.Handler
}

/*
type nameserver struct {
	nodename string
	ipv4     []net.IP
	ipv6     []net.IP
}
*/

type ipset struct {
	ipv4 []net.IP
	ipv6 []net.IP
}

var MailServers = []string{"iedub0", "hubud0"}
var nameServers = []string{"hubud0", "iedub0"}

var domainsWithGoogleMailservers = []string{"end.re.", "urbnet.hu.", "y7.hu."}

var staticHosts = map[string]ipset{
	"iedub0": {
		[]net.IP{net.ParseIP("54.77.48.44")},
		[]net.IP{net.ParseIP("2a05:d018:563:7900::25")},
	},
	"hubud0": {
		[]net.IP{net.ParseIP("88.151.99.71")},
		[]net.IP{net.ParseIP("2a01:270:9047::1")},
	},
	"atvie1": {
		[]net.IP{net.ParseIP("158.255.211.76")},
		[]net.IP{net.ParseIP("2a03:f80:ed15:158:255:211:76:0")},
	},
	"nldro0": {
		[]net.IP{net.ParseIP("5.255.100.45")},
		[]net.IP{net.ParseIP("2a04:52c0:105:bc73::1")},
	},
	"defra1": {
		[]net.IP{net.ParseIP("141.144.248.37")},
		[]net.IP{net.ParseIP("2603:c020:800a:5f00::22")},
	},
}

type mxRecord struct {
	priority uint8
	value    string
}

var MxHosts = map[string][]mxRecord{
	"google": {
		{10, "aspmx.l.google.com."},
		{20, "alt1.aspmx.l.google.com."},
		{20, "alt2.aspmx.l.google.com."},
		{30, "aspmx2.googlemail.com."},
		{30, "aspmx3.googlemail.com."},
		{30, "aspmx4.googlemail.com."},
		{30, "aspmx5.googlemail.com."},
	},
	"y7": {},
}

func Contains[T comparable](s []T, e T) bool {
	for _, v := range s {
		if v == e {
			return true
		}
	}
	return false
}

var spfRecords = map[string]string{
	"google": "v=spf1 include:_spf.google.com ~all",
}

var utc = time.FixedZone("UTC", 0)

func (wh Eeaao) createSOA(md EeaaoReqMetadata, res *dns.Msg) error {
	soa := new(dns.SOA)
	soa.Hdr = dns.RR_Header{Name: md.tld + ".", Rrtype: dns.TypeSOA, Class: md.state.QClass(), Ttl: 3600}
	soa.Ns = "iedub0." + md.fqtn
	soa.Mbox = "dnsadm." + md.fqtn
	soa.Serial = 2022040901
	soa.Refresh = 10800
	soa.Retry = 3600
	soa.Expire = 604800
	soa.Minttl = 3600

	if md.fqdn == md.fqtn {
		res.Answer = append(res.Answer, soa)
	} else {
		res.Ns = append(res.Answer, soa)

	}

	return nil
}

func (wh Eeaao) createDKIM(md EeaaoReqMetadata, res *dns.Msg) error {
	dkim := new(dns.TXT)
	dkim.Hdr = dns.RR_Header{Name: md.fqdn, Rrtype: dns.TypeTXT, Class: md.state.QClass(), Ttl: 86400}
	dkim.Txt = []string{"v=DKIM1;p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtyuKITb4kbBKqmB8jPgUOxPSf/B3CV9l1LPpWcfk7j+BdWFR1gblhvR0sE0pk3tSXmRXpxQqNCY2+qS9jOGj+9Bzs4xgKu9ijzOmTr/1F5YLOoF6fXAibpjgkO8dOz1bUCINxN6A2XiRccN2bQpE/S+sU1JkjVAKeIybS3ScCeN35x3YO+E/YNWziDwbzeiW0Gd5TD+Wp", "51DlmQf+bX3sGSkyre5rsZ83cqRw6fmyp0kcrz0CEIaVlE8PSxUYG8l2EVLxPo6EtdhkCawWp+UdMZdwUV51iUsqofMA15BwYdyjNiV7SL7BgRuKHYUdaTjhynGjUi4rwHlzmGGvutMPQIDAQAB"}
	res.Answer = append(res.Answer, dkim)

	return nil
}

func (wh Eeaao) createDMARC(md EeaaoReqMetadata, res *dns.Msg) error {
	dkim := new(dns.TXT)
	dkim.Hdr = dns.RR_Header{Name: md.fqdn, Rrtype: dns.TypeTXT, Class: md.state.QClass(), Ttl: 864000}
	dkim.Txt = []string{"v=DMARC1; p=none; adkim=r; aspf=r;rua=mailto:dmarc-rua@dmarc." + md.tld + "; ruf=mailto:dmarc-ruf@dmarc." + md.tld + "; pct=100"}
	res.Answer = append(res.Answer, dkim)

	return nil
}

func (wh Eeaao) createSPF(md EeaaoReqMetadata, res *dns.Msg) error {
	dkim := new(dns.TXT)
	dkim.Hdr = dns.RR_Header{Name: md.fqdn, Rrtype: dns.TypeTXT, Class: md.state.QClass(), Ttl: 86400}
	targetSPFRecord := "y7"
	if Contains(domainsWithGoogleMailservers, md.fqdn) {
		targetSPFRecord = "google"
	}
	dkim.Txt = []string{spfRecords[targetSPFRecord]}
	res.Answer = append(res.Answer, dkim)

	return nil
}

func (wh Eeaao) whoami(state request.Request, res *dns.Msg) error {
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

	/*
		if option := res.IsEdns0(); option != nil {
			var exists bool

			for _, o := range option.Option {
				if e, ok := o.(*dns.EDNS0_NSID); ok {
					e.Code = dns.EDNS0NSID
					e.Nsid = hex.EncodeToString([]byte(hostname))
					exists = true
				}
			}

			// Append the NSID if it doesn't exist in EDNS0 options
			if !exists {
				option.Option = append(option.Option, &dns.EDNS0_NSID{
					Code: dns.EDNS0NSID,
					Nsid: hex.EncodeToString([]byte(hostname)),
				})
			}
		}
	*/
	return nil
}

func (wh Eeaao) returnHost(md EeaaoReqMetadata, res *dns.Msg) error {
	host := staticHosts[md.parts[0]]
	switch md.state.QType() {
	case dns.TypeA:
		for _, address := range host.ipv4 {
			var rr dns.RR = new(dns.A)
			rr.(*dns.A).Hdr = dns.RR_Header{Name: md.state.QName(), Rrtype: dns.TypeA, Class: md.state.QClass(), Ttl: 3600}
			rr.(*dns.A).A = address
			res.Answer = append(res.Answer, rr)
		}
	case dns.TypeAAAA:
		for _, address := range host.ipv6 {
			var rr dns.RR = new(dns.AAAA)
			rr.(*dns.AAAA).Hdr = dns.RR_Header{Name: md.state.QName(), Rrtype: dns.TypeAAAA, Class: md.state.QClass(), Ttl: 3600}
			rr.(*dns.AAAA).AAAA = address
			res.Answer = append(res.Answer, rr)
		}
	}
	return nil
}

func (wh Eeaao) hasHost(nodeName string) bool {
	host, ok := staticHosts[nodeName]
	if !ok {
		return false
	}
	if len(host.ipv4) == 0 && len(host.ipv6) == 0 {
		return false
	}
	return true
}

func (wh Eeaao) createNS(md EeaaoReqMetadata, res *dns.Msg) error {
	for _, server := range nameServers {
		ns := new(dns.NS)
		nsName := server + "." + md.fqtn
		ns.Hdr = dns.RR_Header{Name: md.state.QName(), Rrtype: dns.TypeNS, Class: md.state.QClass(), Ttl: 3600}
		ns.Ns = nsName
		res.Answer = append(res.Answer, ns)

		//Additional A/AAAA glue records for the nameservers
		for _, address := range staticHosts[server].ipv4 {
			var rr dns.RR = new(dns.A)
			rr.(*dns.A).Hdr = dns.RR_Header{Name: nsName, Rrtype: dns.TypeA, Class: md.state.QClass(), Ttl: 86400}
			rr.(*dns.A).A = address
			res.Extra = append(res.Extra, rr)
		}
		for _, address := range staticHosts[server].ipv6 {
			var rr dns.RR = new(dns.AAAA)
			rr.(*dns.AAAA).Hdr = dns.RR_Header{Name: nsName, Rrtype: dns.TypeAAAA, Class: md.state.QClass(), Ttl: 86400}
			rr.(*dns.AAAA).AAAA = address
			res.Extra = append(res.Extra, rr)
		}
	}

	return nil
}

func (wh Eeaao) createMX(md EeaaoReqMetadata, res *dns.Msg) error {
	targetMailservers := "y7"
	if Contains(domainsWithGoogleMailservers, md.fqdn) {
		targetMailservers = "google"
	}
	for _, server := range MxHosts[targetMailservers] {
		mx := new(dns.MX)
		mailserverName := server.value
		if targetMailservers == "y7" {
			mailserverName += "." + md.fqtn
		}
		mx.Hdr = dns.RR_Header{Name: md.state.QName(), Rrtype: dns.TypeMX, Class: md.state.QClass(), Ttl: 60}
		mx.Mx = mailserverName
		mx.Preference = uint16(server.priority)
		res.Answer = append(res.Answer, mx)

		//Additional A/AAAA glue records for the mail servers
		for _, address := range staticHosts[server.value].ipv4 {
			var rr dns.RR = new(dns.A)
			rr.(*dns.A).Hdr = dns.RR_Header{Name: mailserverName, Rrtype: dns.TypeA, Class: md.state.QClass(), Ttl: 86400}
			rr.(*dns.A).A = address
			res.Extra = append(res.Extra, rr)
		}
		for _, address := range staticHosts[server.value].ipv6 {
			var rr dns.RR = new(dns.AAAA)
			rr.(*dns.AAAA).Hdr = dns.RR_Header{Name: mailserverName, Rrtype: dns.TypeAAAA, Class: md.state.QClass(), Ttl: 86400}
			rr.(*dns.AAAA).AAAA = address
			res.Extra = append(res.Extra, rr)
		}
	}

	return nil
}

type EeaaoReqMetadata struct {
	fqdn  string
	fqtn  string
	parts []string
	tld   string
	state request.Request
}

// ServeDNS implements the plugin.Handler interface.
func (wh Eeaao) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	res := new(dns.Msg)
	res.SetReply(r)
	res.Authoritative = true
	var fqdn = state.QName()
	var parts = strings.Split(fqdn, ".")
	parts = parts[:len(parts)-1]

	if len(parts) >= 2 {
		var tld = strings.Join(parts[len(parts)-2:], ".")
		var fqtn = strings.Join(parts[len(parts)-2:], ".") + "."
		var md = EeaaoReqMetadata{
			fqdn, fqtn, parts, tld, state,
		}
		//log.Debugf("[%s] [%s] [%s] [%s]", fqdn, fqtn, tld, parts)

		if state.QType() == dns.TypeSOA {
			Eeaao.createSOA(wh, md, res)
		} else if len(parts) == 2 && state.QType() == dns.TypeNS {
			Eeaao.createNS(wh, md, res)
		} else if state.QType() == dns.TypeNS {
			Eeaao.createSOA(wh, md, res)
		} else if state.QType() == dns.TypeMX {
			Eeaao.createMX(wh, md, res)
		} else if state.QType() == dns.TypeTXT {
			if parts[0] == "may2017" && parts[1] == "_domainkey" {
				Eeaao.createDKIM(wh, md, res)
			} else if parts[0] == "_dmarc" {
				Eeaao.createDMARC(wh, md, res)
			} else if len(parts) == 3 && parts[0] == "myip" {
				//				if w.request.IsEdns0() != nil && res.IsEdns0() == nil {
				//					res.SetEdns0(w.request.IsEdns0().UDPSize(), true)
				//				}
				Eeaao.whoami(wh, state, res)
			} else {
				Eeaao.createSPF(wh, md, res)
			}
		} else if len(parts) == 3 && Eeaao.hasHost(wh, parts[0]) {
			Eeaao.returnHost(wh, md, res)
		} else if len(parts) == 3 && parts[0] == "myip" {
			Eeaao.whoami(wh, state, res)
		} else {
			return plugin.NextOrFailure(wh.Name(), wh.Next, ctx, w, r)
		}
	}

	w.WriteMsg(res)

	return 0, nil
}

// Name implements the Handler interface.
func (wh Eeaao) Name() string { return name }
