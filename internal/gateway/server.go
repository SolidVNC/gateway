// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial

// Package gateway introduces computers to each other, so that they can make a
// direct connection.
package gateway

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/SolidVNC/gateway/internal/wire"
)

// The causes in an ERROR message.
const (
	causeVersion = "VERSION"
	causeAccess  = "ACCESS"
	causeUnknown = "UNKNOWN"
	causeRefused = "REFUSED"
	causeBusy    = "BUSY"
)

// Config has the settings of a server.
type Config struct {
	Certificate tls.Certificate
	AccessKey   string          // The key that each computer must have. Empty for none.
	Servers     func() []string // Gives the words of the SERVERS message.

	MaxConnections int // For all addresses.
	MaxEach        int // For one address.

	HelloTime  time.Duration // The time for the encryption and the first message.
	IdleTime   time.Duration // The time without a message.
	AnswerTime time.Duration // The time for the answer to a call.
	CodeLife   time.Duration // The life of a one-time code.

	CallBurst     int           // The calls that an address can make immediately.
	CallInterval  time.Duration // The time for one more call.
	WrongBurst    int           // The incorrect codes and keys that are possible immediately.
	WrongInterval time.Duration // The time for one more.

	Log *slog.Logger
}

// DefaultConfig gives the usual limits. The caller adds the certificate and
// the servers.
func DefaultConfig() Config {
	return Config{
		MaxConnections: 10_000, MaxEach: 100,
		HelloTime: 10 * time.Second, IdleTime: 150 * time.Second,
		AnswerTime: 10 * time.Second, CodeLife: 15 * time.Minute,
		CallBurst: 30, CallInterval: 2 * time.Second,
		WrongBurst: 10, WrongInterval: time.Minute,
		Log: slog.New(slog.DiscardHandler),
	}
}

const (
	queueSize = 64 // The messages that wait for one computer.
	writeTime = 10 * time.Second
)

// Server accepts the computers.
type Server struct {
	config  Config
	hub     hub
	counter *connectionCounter
	calls   *rateLimiter
	wrong   *rateLimiter

	mutex       sync.Mutex
	stopped     bool
	connections map[net.Conn]struct{}
	active      sync.WaitGroup
}

// New makes a server.
//   - config: the settings.
func New(config Config) *Server {
	return &Server{
		config: config,
		hub: hub{codeLife: config.CodeLife, answerTime: config.AnswerTime, codes: map[string]*peer{},
			serversWords: func() []string { return append([]string{"SERVERS"}, config.Servers()...) }},
		counter:     newConnectionCounter(config.MaxConnections, config.MaxEach),
		calls:       newRateLimiter(config.CallBurst, config.CallInterval),
		wrong:       newRateLimiter(config.WrongBurst, config.WrongInterval),
		connections: map[net.Conn]struct{}{},
	}
}

// Serve accepts connections until the listener closes.
//   - listener: a TCP listener.
func (s *Server) Serve(listener net.Listener) error {
	settings := &tls.Config{Certificates: []tls.Certificate{s.config.Certificate}, MinVersion: tls.VersionTLS12}
	for {
		connection, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			// For example, the system has no more file numbers.
			s.config.Log.Warn("cannot accept a connection", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		key := connectionKey(connection)
		if !s.counter.enter(key) {
			s.config.Log.Debug("too many connections", "address", key)
			_ = connection.Close()
			continue
		}
		if !s.add(connection) {
			s.counter.leave(key)
			_ = connection.Close()
			continue
		}
		go func() {
			defer s.remove(connection, key)
			s.handle(tls.Server(connection, settings), key)
		}()
	}
}

// Stop closes all connections, and waits for their end. Close the listener first.
func (s *Server) Stop() {
	s.mutex.Lock()
	s.stopped = true
	for connection := range s.connections {
		_ = connection.Close()
	}
	s.mutex.Unlock()
	s.active.Wait()
}

// add keeps a connection for Stop. It gives false after Stop.
//   - connection: the connection.
func (s *Server) add(connection net.Conn) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.stopped {
		return false
	}
	s.connections[connection] = struct{}{}
	s.active.Add(1)
	return true
}

// remove closes a connection and forgets it.
//   - connection: the connection.
//   - key: its address.
func (s *Server) remove(connection net.Conn, key netip.Prefix) {
	_ = connection.Close()
	s.counter.leave(key)
	s.mutex.Lock()
	delete(s.connections, connection)
	s.mutex.Unlock()
	s.active.Done()
}

// connectionKey gives the address of the other computer for the limits.
//   - connection: the connection.
func connectionKey(connection net.Conn) netip.Prefix {
	address, ok := connection.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.Prefix{}
	}
	return addressKey(address.AddrPort().Addr())
}

// handle does all work for one computer.
//   - connection: the connection.
//   - key: the address.
func (s *Server) handle(connection *tls.Conn, key netip.Prefix) {
	_ = connection.SetDeadline(time.Now().Add(s.config.HelloTime))
	reader := wire.NewReader(connection)
	words, err := reader.Next() // This also starts the encryption.
	if err != nil {
		return
	}
	out := newSender(connection)
	defer out.wait()
	p := &peer{send: out.send, close: out.close, calls: map[string]*call{}}
	if cause := s.checkHello(words, key); cause != "" {
		p.send("ERROR", cause)
		return
	}
	p.send(s.hub.serversWords()...)
	p.send("WELCOME")
	defer s.hub.leave(p)
	for {
		_ = connection.SetReadDeadline(time.Now().Add(s.config.IdleTime))
		words, err := reader.Next()
		if err != nil {
			return
		}
		if cause, ok := s.do(p, words, key); !ok {
			if cause != "" {
				p.send("ERROR", cause)
			}
			return
		}
	}
}

// checkHello examines the first message. It gives the cause of an error, or an
// empty text.
//   - words: the message.
//   - key: the address.
func (s *Server) checkHello(words []string, key netip.Prefix) string {
	if len(words) != 3 || words[0] != "HELLO" || words[1] != wire.Version {
		return causeVersion
	}
	if s.config.AccessKey == "" {
		return ""
	}
	now := time.Now()
	if !s.wrong.allows(key, now) {
		return causeBusy
	}
	given, err := base64.RawURLEncoding.DecodeString(words[2])
	// With the hashes, the time of the comparison does not tell the length.
	first, second := sha256.Sum256(given), sha256.Sum256([]byte(s.config.AccessKey))
	if err != nil || subtle.ConstantTimeCompare(first[:], second[:]) != 1 {
		s.wrong.add(key, now)
		return causeAccess
	}
	return ""
}

// do does the work for one message. It gives false to end the connection, and
// possibly the cause for the computer.
//   - p: the computer.
//   - words: the message.
//   - key: the address.
func (s *Server) do(p *peer, words []string, key netip.Prefix) (string, bool) {
	switch {
	case words[0] == "PING" && len(words) == 1:
		p.send("PONG")
	case words[0] == "WAIT" && len(words) == 2:
		code, ok := permanentCode(words[1])
		if !ok {
			return "", false
		}
		s.hub.register(p, code)
	case words[0] == "CODE" && len(words) == 2 && words[1] == "NEW":
		if err := s.hub.newOnce(p); err != nil {
			s.config.Log.Error("cannot make a code", "error", err)
			return causeBusy, false
		}
	case words[0] == "CODE" && len(words) == 2 && words[1] == wire.None:
		s.hub.endOnce(p)
	case words[0] == "CALL" && len(words) == 3:
		cause := s.call(p, words[1], words[2], key)
		return cause, cause == ""
	case words[0] == "ANSWER" && len(words) == 3:
		s.hub.answer(p, words[1], words[2])
	case words[0] == "REFUSE" && len(words) == 2:
		s.hub.answer(p, words[1], "")
	default:
		return "", false
	}
	return "", true
}

// call starts a call if the limits permit it. It gives the cause of an error,
// or an empty text.
//   - p: the client.
//   - code, offer: the words of the message.
//   - key: the address.
func (s *Server) call(p *peer, code, offer string, key netip.Prefix) string {
	now := time.Now()
	if !s.calls.allows(key, now) || !s.wrong.allows(key, now) {
		s.config.Log.Debug("too many calls", "address", key)
		return causeBusy
	}
	s.calls.add(key, now)
	cause := s.hub.startCall(p, code, offer)
	if cause == causeUnknown {
		s.wrong.add(key, now)
	}
	return cause
}

// sender writes the messages of one connection, so that a slow computer does
// not stop the others.
type sender struct {
	connection net.Conn
	done       chan struct{}

	mutex  sync.Mutex
	closed bool
	queue  chan []byte
}

// newSender starts a sender.
//   - connection: the connection.
func newSender(connection net.Conn) *sender {
	s := &sender{connection: connection, done: make(chan struct{}), queue: make(chan []byte, queueSize)}
	go s.run()
	return s
}

// send puts a message in the queue. If the queue is full, it ends the connection.
//   - words: the message.
func (s *sender) send(words ...string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		return
	}
	select {
	case s.queue <- wire.Line(words...):
	default:
		s.closed = true
		close(s.queue)
	}
}

// close ends the connection after the messages in the queue.
func (s *sender) close() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
}

// wait does the same as close, and waits for the end.
func (s *sender) wait() {
	s.close()
	<-s.done
}

// run writes the messages. Then it closes the connection, thus the reader also ends.
func (s *sender) run() {
	defer close(s.done)
	defer s.connection.Close()
	for line := range s.queue {
		_ = s.connection.SetWriteDeadline(time.Now().Add(writeTime))
		if _, err := s.connection.Write(line); err != nil {
			s.close()
			return
		}
	}
}
