// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package stun

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"
)

// request is a Binding request with the number "b7e7a701bc34d686fa87dfae",
// which the test vectors of RFC 5769 use.
var request, _ = hex.DecodeString("000100002112a442b7e7a701bc34d686fa87dfae")

// TestAnswer compares the addresses with the test vectors of RFC 5769.
func TestAnswer(t *testing.T) {
	for from, want := range map[string]string{
		"192.0.2.1:32853": "002000080001a147e112a643",
		"[2001:db8:1234:5678:11:2233:4455:6677]:32853": "002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9",
		"[::ffff:192.0.2.1]:32853":                     "002000080001a147e112a643",
	} {
		answer := Answer(request, netip.MustParseAddrPort(from))
		attribute, _ := hex.DecodeString(want)
		if !bytes.HasSuffix(answer, attribute) || len(answer) != headerSize+len(attribute) || int(answer[3]) != len(attribute) {
			t.Errorf("the answer to %s is %x", from, answer)
		}
	}
}

// TestIncorrect gives no answer to other packets.
func TestIncorrect(t *testing.T) {
	from := netip.MustParseAddrPort("192.0.2.1:1")
	for i := range request[:8] {
		packet := bytes.Clone(request)
		packet[i] ^= 2
		if answer := Answer(packet, from); answer != nil {
			t.Errorf("an answer to %x", packet)
		}
	}
	if Answer(request[:19], from) != nil || Answer(nil, from) != nil {
		t.Error("an answer to a short packet")
	}
}

// TestServe uses real sockets.
func TestServe(t *testing.T) {
	server, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	end := make(chan error)
	go func() { end <- Serve(server) }()
	client, err := net.Dial("udp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server.LocalAddr().(*net.UDPAddr).AddrPort().Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = client.Write(request)
	data := make([]byte, 100)
	size, err := client.Read(data)
	if err != nil || !bytes.Equal(data[:size], Answer(request, client.LocalAddr().(*net.UDPAddr).AddrPort())) {
		t.Errorf("the answer is %x, %v", data[:size], err)
	}
	_ = server.Close()
	if err := <-end; err != nil {
		t.Error(err)
	}
}
