// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SolidVNC/gateway/internal/wire"
)

const (
	codePurpose  = "SolidVNC gateway "
	secretBytes  = 32
	codeBytes    = 10 // They are 16 letters and digits.
	oneTimeCodes = 1_000_000_000
	maxCalls     = 8 // The calls that wait for one computer.
)

// The kinds of a code, for the CALL message.
const (
	kindOnce   = "ONCE"
	kindAlways = "ALWAYS"
)

// permanentCode calculates the code of a computer. It gives false if the
// secret does not have the correct form.
//   - secret: the secret, as base64url text.
func permanentCode(secret string) (string, bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(data) != secretBytes {
		return "", false
	}
	sum := sha256.Sum256([]byte(codePurpose + secret))
	return strings.ToLower(base32.StdEncoding.EncodeToString(sum[:codeBytes])), true
}

// peer is a computer that is connected. The hub protects all of its members
// apart from send and close.
type peer struct {
	// send puts a message in the queue of the connection. It does not wait.
	send func(words ...string)
	// close ends the connection after the messages in the queue.
	close func()

	permanent string
	once      string
	onceTimer *time.Timer
	calls     map[string]*call // The calls to this computer.
	lastCall  uint64
	outgoing  *call // The call from this computer.
}

// call is a client that waits for the answer of a server computer.
type call struct {
	number   string
	from, to *peer
	timer    *time.Timer
}

// hub knows the computers and their codes.
type hub struct {
	codeLife     time.Duration // The life of a one-time code.
	answerTime   time.Duration // The time for the answer to a call.
	serversWords func() []string

	mutex sync.Mutex
	codes map[string]*peer // The computer for each code, of the two kinds.
}

// register gives a computer its permanent code. If a different connection has
// the code, this one is usually dead, thus the function closes it.
//   - p: the computer.
//   - code: the code.
func (h *hub) register(p *peer, code string) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if old := h.codes[code]; old != nil && old != p {
		old.permanent = ""
		old.close()
	}
	if p.permanent != "" {
		delete(h.codes, p.permanent)
	}
	p.permanent = code
	h.codes[code] = p
	p.send("WAITING", code)
}

// newOnce gives a computer a new one-time code.
//   - p: the computer.
func (h *hub) newOnce(p *peer) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	h.removeOnce(p)
	for p.once == "" {
		number, err := rand.Int(rand.Reader, big.NewInt(oneTimeCodes))
		if err != nil {
			return err
		}
		if code := fmt.Sprintf("%09d", number); h.codes[code] == nil {
			p.once = code
		}
	}
	code := p.once
	h.codes[code] = p
	p.onceTimer = time.AfterFunc(h.codeLife, func() {
		h.mutex.Lock()
		defer h.mutex.Unlock()
		if p.once == code {
			h.removeOnce(p)
			p.send("CODE", wire.None)
		}
	})
	p.send("CODE", code)
	return nil
}

// endOnce removes the one-time code of a computer.
//   - p: the computer.
func (h *hub) endOnce(p *peer) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	h.removeOnce(p)
	p.send("CODE", wire.None)
}

// removeOnce removes the one-time code without a message. The caller has the lock.
//   - p: the computer.
func (h *hub) removeOnce(p *peer) {
	if p.once != "" {
		delete(h.codes, p.once)
		p.onceTimer.Stop()
		p.once = ""
	}
}

// startCall sends the offer of a client to the computer with a code. It gives
// the cause if this is not possible, or an empty text.
//   - from: the client.
//   - code: the code.
//   - offer: the offer.
func (h *hub) startCall(from *peer, code, offer string) string {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	to := h.codes[code]
	if to == nil || to == from {
		return causeUnknown
	}
	if from.outgoing != nil || len(to.calls) >= maxCalls {
		return causeBusy
	}
	to.lastCall++
	c := &call{number: strconv.FormatUint(to.lastCall, 10), from: from, to: to}
	from.outgoing = c
	to.calls[c.number] = c
	c.timer = time.AfterFunc(h.answerTime, func() {
		h.mutex.Lock()
		defer h.mutex.Unlock()
		h.refuse(c)
	})
	kind := kindAlways
	if code == to.once {
		kind = kindOnce
	}
	// The passwords of the TURN servers have a time limit.
	to.send(h.serversWords()...)
	to.send("CALL", c.number, kind, offer)
	if kind == kindOnce {
		h.removeOnce(to)
		to.send("CODE", wire.None)
	}
	return ""
}

// answer sends the offer of a server computer to its client. A number that is
// not known belongs to a client that did not wait.
//   - to: the server computer.
//   - number: the number of the call.
//   - offer: the offer, or an empty text to refuse the call.
func (h *hub) answer(to *peer, number, offer string) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	c := to.calls[number]
	if c == nil {
		return
	}
	if offer == "" {
		h.refuse(c)
	} else if h.endCall(c) {
		c.from.send("ANSWER", offer)
	}
}

// refuse ends a call with an error. The caller has the lock.
//   - c: the call.
func (h *hub) refuse(c *call) {
	if h.endCall(c) {
		c.from.send("ERROR", causeRefused)
		c.from.close()
	}
}

// endCall removes a call. It gives false if the call ended before. The caller
// has the lock.
//   - c: the call.
func (h *hub) endCall(c *call) bool {
	if c.to.calls[c.number] != c {
		return false
	}
	c.timer.Stop()
	delete(c.to.calls, c.number)
	c.from.outgoing = nil
	return true
}

// leave removes a computer.
//   - p: the computer.
func (h *hub) leave(p *peer) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if p.permanent != "" {
		delete(h.codes, p.permanent)
	}
	h.removeOnce(p)
	for _, c := range p.calls {
		h.refuse(c)
	}
	if p.outgoing != nil {
		h.endCall(p.outgoing)
	}
}
