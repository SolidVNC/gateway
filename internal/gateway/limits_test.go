// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package gateway

import (
	"net/netip"
	"testing"
	"time"
)

// TestAddressKey examines which addresses share a limit.
func TestAddressKey(t *testing.T) {
	for address, want := range map[string]string{
		"192.0.2.7": "192.0.2.7/32", "::ffff:192.0.2.7": "192.0.2.7/32",
		"2001:db8:1:2:3::4": "2001:db8:1:2::/64", "fe80::1%eth0": "fe80::/64",
	} {
		if got := addressKey(netip.MustParseAddr(address)).String(); got != want {
			t.Errorf("%s gives %s", address, got)
		}
	}
}

// TestRateLimiter examines the burst, the interval and the old addresses.
func TestRateLimiter(t *testing.T) {
	limiter := newRateLimiter(3, time.Second)
	first, second := addressKey(netip.MustParseAddr("192.0.2.1")), addressKey(netip.MustParseAddr("192.0.2.2"))
	now := time.Unix(1_000_000, 0)
	for i := range 3 {
		if !limiter.allows(first, now) {
			t.Errorf("event %d is not permitted", i)
		}
		limiter.add(first, now)
	}
	if limiter.allows(first, now) || !limiter.allows(second, now) {
		t.Error("the limit is not for one address")
	}
	now = now.Add(time.Second)
	if !limiter.allows(first, now) {
		t.Error("no event after the interval")
	}
	limiter.add(first, now)
	if limiter.allows(first, now) {
		t.Error("two events after one interval")
	}
	limiter.add(second, now.Add(time.Hour))
	if len(limiter.full) != 1 {
		t.Error("an old address uses memory")
	}
}

// TestPermanentCode compares the code with a value that Python calculated.
func TestPermanentCode(t *testing.T) {
	if got, ok := permanentCode(testSecret); !ok || got != testCode {
		t.Errorf("the code is %q", got)
	}
}

// TestAddresses reads the addresses of the servers, and makes their words.
func TestAddresses(t *testing.T) {
	for text, want := range map[string]Address{
		"a.example": {"a.example", 1}, "a.example:20": {"a.example", 20}, ":30": {"-", 30},
		"[2001:db8::1]:40": {"2001:db8::1", 40}, "2001:db8::1": {"2001:db8::1", 1},
	} {
		if got, err := ParseAddress(text, 1); err != nil || got != want {
			t.Errorf("%s gives %v, %v", text, got, err)
		}
	}
	for _, text := range []string{"a:0", "a:b", "a:70000", "a b", "a,b", "[::1"} {
		if got, err := ParseAddress(text, 1); err == nil {
			t.Errorf("%s gives %v", text, got)
		}
	}
	const want = "TURN,-,3478,MTcwMDA4NjQwMDpzb2xpZHZuYw,NXZYdXJBWWFuQ0FrQnFKdjkrQWZyaDhaN2NRPQ"
	if got := TurnWord(TurnUDP, Address{"-", 3478}, "secret", time.Unix(1_700_000_000, 0)); got != want {
		t.Errorf("the word is %s", got)
	}
}
