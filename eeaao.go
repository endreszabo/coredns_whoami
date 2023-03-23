package eeaao

import (
	"errors"
	"net"
	"strings"

	//	"time"
	"context"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/log"
	//	"github.com/coredns/coredns/plugin/metrics"
	"github.com/coredns/coredns/request"

	"github.com/mediocregopher/radix/v4"
	"github.com/miekg/dns"
)

/*
// Add adds the message m under k in Redis.
func Add(p *pool.Pool, key int, m *dns.Msg, duration time.Duration) error {
	// SETEX key duration m
	conn, err := p.Get()
	if err != nil {
		return err
	}
	defer p.Put(conn)

	resp := conn.Cmd("SETEX", strconv.Itoa(key), int(duration.Seconds()), ToString(m))

	return resp.Err
}
*/

// Get returns the message under key from Redis.
func GetRange(ctx context.Context, p radix.Client, key string, rrtype string) ([]string, uint32, error) {
	var rv []string
	mn := radix.Maybe{Rcv: &rv}

	err := p.Do(ctx, radix.Cmd(&mn, "LRANGE", key+"/"+rrtype, "0", "5"))
	if err != nil {
		log.Debugf("could not get redis LRANGE values; key='%s', err='%v'", key, err)
		return rv, 0, err
	} else if mn.Null {
		log.Debugf("could not get redis value; key='%s', err='%v'", key, err)
		return rv, 0, errors.New("redis does not have key")
	} else if len(rv) == 0 {
		log.Debugf("could not get redis value; key='%s', err='%v'", key, err)
		return rv, 0, errors.New("range has zero length")
	}

	var respTTL int

	err = p.Do(ctx, radix.Cmd(&respTTL, "TTL", key+"/"+rrtype))
	if err == nil {
		return rv, uint32(respTTL), nil
	} else {
		log.Debugf("Could not get redis TTL; key='%s', err='%v'", key, err)
		return rv, 0, err
	}
}

func Get(ctx context.Context, p radix.Client, key string, rrtype string) (string, uint32, error) {
	var rv string
	mn := radix.Maybe{Rcv: &rv}

	if err := p.Do(ctx, radix.Cmd(&mn, "GET", key+"/"+rrtype)); err != nil {
		log.Debugf("could not get redis value; key='%s', err='%v'", key, err)
		return "", 0, err
	} else if mn.Null {
		log.Debugf("could not get redis value; key='%s', err='%v'", key, err)
		return "", 0, errors.New("redis does not have key")
	}

	var respTTL int

	if err := p.Do(ctx, radix.Cmd(&respTTL, "TTL", key+"/"+rrtype)); err == nil {
		return rv, uint32(respTTL), nil
	} else {
		log.Debugf("Could not get redis TTL; key='%s', err='%v'", key, err)
		return "", 0, err
	}
}

func (r *Redis) createReplyMsg(ctx context.Context, state request.Request) *dns.Msg {
	reply := new(dns.Msg)
	var answer dns.RR

	key := state.QName()

	switch state.QType() {
	case dns.TypeA:
		m, ttl, err := Get(ctx, r.pool, strings.ToLower(key), "A")
		if err != nil {
			log.Debugf("failed to get response from redis; err='%s'", err)
			return nil
		}

		answer = new(dns.A)
		answer.(*dns.A).Hdr = dns.RR_Header{Name: state.QName(), Rrtype: dns.TypeA, Class: state.QClass()}
		answer.(*dns.A).A = net.ParseIP(m).To4()
		answer.(*dns.A).Hdr.Ttl = ttl

		reply.Answer = []dns.RR{answer}

	case dns.TypeAAAA:
		m, ttl, err := Get(ctx, r.pool, strings.ToLower(key), "AAAA")
		if err != nil {
			log.Debugf("failed to get response from redis; err='%s'", err)
			return nil
		}

		answer = new(dns.AAAA)
		answer.(*dns.AAAA).Hdr = dns.RR_Header{Name: state.QName(), Rrtype: dns.TypeAAAA, Class: state.QClass()}
		answer.(*dns.AAAA).AAAA = net.ParseIP(m)
		answer.(*dns.AAAA).Hdr.Ttl = ttl

		reply.Answer = []dns.RR{answer}

	case dns.TypeTXT:
		m, ttl, err := GetRange(ctx, r.pool, strings.ToLower(key), "TXT")
		if err != nil {
			log.Debugf("failed to get response from redis; err='%s'", err)
			return nil
		}

		var answerRRs []dns.RR

		for _, record := range m {
			answer = new(dns.TXT)
			answer.(*dns.TXT).Hdr = dns.RR_Header{Name: state.QName(), Rrtype: dns.TypeTXT, Class: state.QClass()}
			//answer.(*dns.TXT).Txt = strings.Split(record, "")
			answer.(*dns.TXT).Txt = []string{record}
			answer.(*dns.TXT).Hdr.Ttl = ttl
			answerRRs = append(answerRRs, answer)
		}
		reply.Answer = answerRRs

	default:
		return nil
	}

	log.Debugf("Returning response from Redis: %s for %v", reply, state.QName())
	return reply
}

// ServeDNS implements the plugin.Handler interface.
func (re *Redis) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}

	zone := plugin.Zones(re.Zones).Matches(state.Name())
	if zone == "" {
		return plugin.NextOrFailure(re.Name(), re.Next, ctx, w, r)
	}

	m := re.createReplyMsg(ctx, state)
	if m == nil {
		//		crr := &ResponseWriter{ResponseWriter: w, Redis: re, state: state, server: metrics.WithServer(ctx)}
		//		return plugin.NextOrFailure(re.Name(), re.Next, ctx, crr, r)
		return plugin.NextOrFailure(re.Name(), re.Next, ctx, w, r)
	}

	m.SetReply(r)
	m.Authoritative = true
	w.WriteMsg(m)
	log.Debugf("uzenet ami kiment: %v", m)

	return dns.RcodeSuccess, nil
}
