// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package gateway

import (
	"net/netip"
	"sync"
	"time"
)

// addressKey gives the part of an address that belongs to one customer.
//   - address: the address.
func addressKey(address netip.Addr) netip.Prefix {
	address = address.Unmap().WithZone("")
	bits := 32
	if address.Is6() {
		bits = 64 // A customer usually has all addresses with these bits.
	}
	prefix, _ := address.Prefix(bits)
	return prefix
}

// rateLimiter permits some events for each address, and then one in each
// interval.
type rateLimiter struct {
	burst    int
	interval time.Duration

	mutex sync.Mutex
	full  map[netip.Prefix]time.Time // The time when an address has all its events again.
	sweep time.Time                  // The time to remove the old addresses.
}

// newRateLimiter makes a limiter.
//   - burst: the events that are possible immediately.
//   - interval: the time for one more event.
func newRateLimiter(burst int, interval time.Duration) *rateLimiter {
	return &rateLimiter{burst: burst, interval: interval, full: map[netip.Prefix]time.Time{}}
}

// add counts an event.
//   - key: the address.
//   - now: the time.
func (l *rateLimiter) add(key netip.Prefix, now time.Time) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if now.After(l.sweep) {
		for address, full := range l.full {
			if now.After(full) {
				delete(l.full, address)
			}
		}
		l.sweep = now.Add(time.Minute)
	}
	full := l.full[key]
	if full.Before(now) {
		full = now
	}
	l.full[key] = full.Add(l.interval)
}

// allows tells if an address can do one more event. It does not count it.
//   - key: the address.
//   - now: the time.
func (l *rateLimiter) allows(key netip.Prefix, now time.Time) bool {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.full[key].Sub(now) <= time.Duration(l.burst-1)*l.interval
}

// connectionCounter limits the connections at the same time.
type connectionCounter struct {
	total, each int

	mutex  sync.Mutex
	count  int
	counts map[netip.Prefix]int
}

// newConnectionCounter makes a counter.
//   - total: the maximum for all addresses.
//   - each: the maximum for one address.
func newConnectionCounter(total, each int) *connectionCounter {
	return &connectionCounter{total: total, each: each, counts: map[netip.Prefix]int{}}
}

// enter counts a new connection. It gives false if there are too many.
//   - key: the address.
func (c *connectionCounter) enter(key netip.Prefix) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.count >= c.total || c.counts[key] >= c.each {
		return false
	}
	c.count++
	c.counts[key]++
	return true
}

// leave removes a connection.
//   - key: the address.
func (c *connectionCounter) leave(key netip.Prefix) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.count--
	if c.counts[key]--; c.counts[key] == 0 {
		delete(c.counts, key)
	}
}
