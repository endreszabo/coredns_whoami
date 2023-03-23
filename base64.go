package eeaao

import (
	"encoding/base64"

	"github.com/miekg/dns"
)

// ToString converts the message m to a base64 encoded string.
func ToString(m *dns.Msg) string {
	b, _ := m.Pack()
	return base64.RawStdEncoding.EncodeToString(b)
}

/*
func msgTTL(m *dns.Msg, ttl int) {
	for i := range m.Answer {
		m.Answer[i].Header().Ttl = uint32(ttl)
	}
	for i := range m.Ns {
		m.Ns[i].Header().Ttl = uint32(ttl)
	}
	for i := range m.Extra {
		if m.Extra[i].Header().Rrtype != dns.TypeOPT {
			m.Extra[i].Header().Ttl = uint32(ttl)
		}
	}
}
*/

// FromString converts s back into a DNS message.
//func FromString(s string, ttl int) *dns.Msg {
//return m
//}
