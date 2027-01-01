// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial

// Package stun tells computers their public address (RFC 8489). It has only
// the Binding request without a sign-in, which is all that SolidVNC needs.
package stun

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

const (
	headerSize       = 20
	bindingRequest   = 0x0001
	bindingSuccess   = 0x0101
	cookie           = 0x2112A442
	xorMappedAddress = 0x0020
)

// Serve answers the requests until the socket closes.
//   - socket: a UDP socket.
func Serve(socket *net.UDPConn) error {
	data := make([]byte, 1500)
	for {
		size, from, err := socket.ReadFromUDPAddrPort(data)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			continue // On some systems, the error is for an earlier answer.
		}
		if answer := Answer(data[:size], from); answer != nil {
			// The computer asks again if the answer is lost.
			_, _ = socket.WriteToUDPAddrPort(answer, from)
		}
	}
}

// Answer gives the answer to a packet, or nil if it is not a request.
//   - packet: the data.
//   - from: the sender.
func Answer(packet []byte, from netip.AddrPort) []byte {
	if len(packet) < headerSize || binary.BigEndian.Uint16(packet) != bindingRequest ||
		binary.BigEndian.Uint32(packet[4:]) != cookie ||
		int(binary.BigEndian.Uint16(packet[2:])) != len(packet)-headerSize {
		return nil
	}
	ip := from.Addr().Unmap()
	bytes := ip.AsSlice()
	family := byte(1)
	if ip.Is6() {
		family = 2
	}
	// The address is not in plain form, because some routers change it. The
	// key is the cookie and the number of the request.
	key := packet[4:headerSize]
	for i := range bytes {
		bytes[i] ^= key[i]
	}
	answer := make([]byte, 0, headerSize+8+len(bytes))
	answer = binary.BigEndian.AppendUint16(answer, bindingSuccess)
	answer = binary.BigEndian.AppendUint16(answer, uint16(8+len(bytes)))
	answer = append(answer, key...)
	answer = binary.BigEndian.AppendUint16(answer, xorMappedAddress)
	answer = binary.BigEndian.AppendUint16(answer, uint16(4+len(bytes)))
	answer = append(answer, 0, family)
	answer = binary.BigEndian.AppendUint16(answer, from.Port()^cookie>>16)
	return append(answer, bytes...)
}
