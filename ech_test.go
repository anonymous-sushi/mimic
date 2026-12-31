package mimic

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSelectECH(t *testing.T) {
	config := append([]byte{0xfe, 0x0d, 0, 55, 1, 0, 0x20, 0, 32}, make([]byte, 32)...)
	config = append(config, 0, 4, 0, 1, 0, 1, 0, 8, 'e', 'c', 'h', '.', 't', 'e', 's', 't', 0, 0)
	config[3] = byte(len(config) - 4)
	list := append([]byte{0, byte(len(config))}, config...)
	record := func(priority uint16, target string, ttl uint32, ech []byte) dnsmessage.Resource {
		body := &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: priority, Target: dnsmessage.MustNewName(target)}}
		if ech != nil {
			body.SetParam(dnsmessage.SVCParamECH, ech)
		}
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: ttl}, Body: body}
	}
	for name, test := range map[string]struct {
		answers []dnsmessage.Resource
		want    []byte
		ttl     time.Duration
	}{
		"no record":   {nil, nil, time.Minute},
		"alias":       {[]dnsmessage.Resource{record(0, ".", 9, list)}, nil, time.Minute},
		"elsewhere":   {[]dnsmessage.Resource{record(1, "other.test.", 9, list)}, nil, time.Minute},
		"most wanted": {[]dnsmessage.Resource{record(2, ".", 9, nil), record(1, ".", 300, list)}, list, 5 * time.Minute},
		"broken":      {[]dnsmessage.Resource{record(1, ".", 300, list[:20])}, nil, 5 * time.Minute},
	} {
		got, ttl, err := selectECH(&dnsmessage.Message{Answers: test.answers})
		if err != nil || !bytes.Equal(got.ech, test.want) || ttl != test.ttl {
			t.Errorf("%s: got %x for %v, %v", name, got.ech, ttl, err)
		}
	}
	if _, _, err := selectECH(&dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}); err == nil {
		t.Error("server failure accepted")
	}
}

func TestECHHost(t *testing.T) {
	for addr, want := range map[string]string{
		"example.com:443": "example.com", "example.com:8443": "", "localhost:443": "",
		"192.0.2.1:443": "", "[2001:db8::1]:443": "",
	} {
		if got, ok := echHost(addr); got != want || ok != (want != "") {
			t.Errorf("%s: got %q, %t", addr, got, ok)
		}
	}
}
