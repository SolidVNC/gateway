// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package gateway

import (
	"crypto/tls"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SolidVNC/gateway/internal/identity"
	"github.com/SolidVNC/gateway/internal/wire"
)

const (
	testSecret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	testCode   = "kq627jm5osj6v6hi"
	hello      = "HELLO 1 -"
)

// start starts a server for a test, and gives its address.
//   - t: the test.
//   - change: changes the settings. It can be nil.
func start(t testing.TB, change func(*Config)) string {
	t.Helper()
	config := DefaultConfig()
	config.Servers = func() []string { return []string{"STUN,-,5990"} }
	var err error
	config.Certificate, err = identity.LoadOrCreate(filepath.Join(t.TempDir(), "c"), filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&config)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := New(config)
	end := make(chan error)
	go func() { end <- server.Serve(listener) }()
	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-end; err != nil {
			t.Error(err)
		}
		server.Stop()
	})
	return listener.Addr().String()
}

// computer is the other end of a connection.
type computer struct {
	t      testing.TB
	stream net.Conn
	reader *wire.Reader
}

// dial connects without a message.
//   - t: the test.
//   - address: the address of the server.
func dial(t testing.TB, address string) *computer {
	t.Helper()
	stream, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	_ = stream.SetDeadline(time.Now().Add(20 * time.Second))
	return &computer{t, stream, wire.NewReader(stream)}
}

// connect connects and says hello.
//   - t: the test.
//   - address: the address of the server.
func connect(t testing.TB, address string) *computer {
	t.Helper()
	c := dial(t, address)
	c.send(hello)
	c.expect("SERVERS STUN,-,5990")
	c.expect("WELCOME")
	return c
}

// send sends a line.
//   - line: the line.
func (c *computer) send(line string) {
	c.t.Helper()
	if _, err := c.stream.Write([]byte(line + "\n")); err != nil {
		c.t.Fatal(err)
	}
}

// read waits for a line.
func (c *computer) read() string {
	c.t.Helper()
	words, err := c.reader.Next()
	if err != nil {
		c.t.Fatal(err)
	}
	return strings.Join(words, " ")
}

// expect waits for a line, and compares it.
//   - want: the correct line.
func (c *computer) expect(want string) {
	c.t.Helper()
	if got := c.read(); got != want {
		c.t.Fatalf("got %q, want %q", got, want)
	}
}

// expectEnd waits for the end of the connection.
func (c *computer) expectEnd() {
	c.t.Helper()
	if words, err := c.reader.Next(); err == nil {
		c.t.Fatalf("got %q, want the end", words)
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		c.t.Fatal("the connection is open")
	}
}

// wait registers the secret of the test, and gives the code.
func (c *computer) wait() string {
	c.t.Helper()
	c.send("WAIT " + testSecret)
	code, ok := strings.CutPrefix(c.read(), "WAITING ")
	if !ok || code != testCode {
		c.t.Fatalf("the code is %q", code)
	}
	return code
}

// once asks for a one-time code.
func (c *computer) once() string {
	c.t.Helper()
	c.send("CODE NEW")
	code, ok := strings.CutPrefix(c.read(), "CODE ")
	if !ok || len(code) != 9 {
		c.t.Fatalf("the code is %q", code)
	}
	return code
}

// expectCall waits for a call, with the servers before it.
//   - want: the CALL message.
func (c *computer) expectCall(want string) {
	c.t.Helper()
	c.expect("SERVERS STUN,-,5990")
	c.expect(want)
}

func TestPermanentCall(t *testing.T) {
	address := start(t, nil)
	host := connect(t, address)
	code := host.wait()
	for i := 1; i <= 2; i++ {
		client := connect(t, address)
		client.send("CALL " + code + " first")
		host.expectCall(fmt.Sprintf("CALL %d ALWAYS first", i))
		host.send(fmt.Sprintf("ANSWER %d second", i))
		client.expect("ANSWER second")
	}
	client := connect(t, address)
	client.send("CALL " + code + " first")
	host.expectCall("CALL 3 ALWAYS first")
	host.send("REFUSE 3")
	client.expect("ERROR REFUSED")
	client.expectEnd()
	host.send("PING")
	host.expect("PONG")
}

func TestOneTimeCall(t *testing.T) {
	address := start(t, nil)
	host := connect(t, address)
	old := host.once()
	code := host.once()
	for _, wrong := range []string{old, "000000000x", "-"} {
		client := connect(t, address)
		client.send("CALL " + wrong + " first")
		client.expect("ERROR UNKNOWN")
		client.expectEnd()
	}
	client := connect(t, address)
	client.send("CALL " + code + " first")
	host.expectCall("CALL 1 ONCE first")
	host.expect("CODE -")
	second := connect(t, address)
	second.send("CALL " + code + " first")
	second.expect("ERROR UNKNOWN")
	host.send("ANSWER 1 second")
	client.expect("ANSWER second")

	code = host.once()
	host.send("CODE -")
	host.expect("CODE -")
	third := connect(t, address)
	third.send("CALL " + code + " first")
	third.expect("ERROR UNKNOWN")
}

func TestTimeLimits(t *testing.T) {
	address := start(t, func(config *Config) {
		config.CodeLife = 50 * time.Millisecond
		config.AnswerTime = 50 * time.Millisecond
		config.IdleTime = 500 * time.Millisecond
		config.HelloTime = 300 * time.Millisecond
	})
	host := connect(t, address)
	code := host.wait()
	host.once()
	host.expect("CODE -")
	client := connect(t, address)
	client.send("CALL " + code + " first")
	client.expect("ERROR REFUSED")
	client.expectEnd()
	host.expectCall("CALL 1 ALWAYS first")
	host.send("ANSWER 1 late") // This must have no effect.
	host.expectEnd()
	dial(t, address).expectEnd()
}

func TestHostLeaves(t *testing.T) {
	address := start(t, nil)
	host := connect(t, address)
	code := host.wait()
	client := connect(t, address)
	client.send("CALL " + code + " first")
	host.expectCall("CALL 1 ALWAYS first")
	_ = host.stream.Close()
	client.expect("ERROR REFUSED")
}

// TestSecondRegistration examines a computer that connects again before the
// gateway sees the end of the older connection.
func TestSecondRegistration(t *testing.T) {
	address := start(t, nil)
	first := connect(t, address)
	code := first.wait()
	second := connect(t, address)
	second.wait()
	first.expectEnd()
	client := connect(t, address)
	client.send("CALL " + code + " first")
	second.expectCall("CALL 1 ALWAYS first")
}

func TestAccessKey(t *testing.T) {
	address := start(t, func(config *Config) {
		config.AccessKey = "a key"
		config.WrongBurst = 2
	})
	try := func(line, want string) {
		t.Helper()
		c := dial(t, address)
		c.send(line)
		c.expect(want)
	}
	try("HELLO 1 YSBrZXk", "SERVERS STUN,-,5990")
	try(hello, "ERROR ACCESS")
	try("HELLO 1 YiBrZXk", "ERROR ACCESS")
	// After too many errors, the correct key also does not help.
	try("HELLO 1 YSBrZXk", "ERROR BUSY")
}

func TestIncorrectMessages(t *testing.T) {
	address := start(t, nil)
	for _, line := range []string{"HELLO 2 -", "PING", "HELLO 1"} {
		c := dial(t, address)
		c.send(line)
		c.expect("ERROR VERSION")
		c.expectEnd()
	}
	for _, line := range []string{"WAIT short", "WAIT " + testSecret[:42] + "9", "CODE", "CODE OLD", "CALL 1", "UNKNOWN", "PING 1", " "} {
		c := connect(t, address)
		c.send(line)
		c.expectEnd()
	}
	c := connect(t, address)
	c.send("ANSWER 7 nobody")
	c.send("REFUSE 7")
	c.send("PING")
	c.expect("PONG")
}

func TestLimits(t *testing.T) {
	t.Run("connections", func(t *testing.T) {
		address := start(t, func(config *Config) { config.MaxEach = 2 })
		connect(t, address)
		second := connect(t, address)
		if stream, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true}); err == nil {
			_ = stream.Close()
			t.Error("a third connection is possible")
		}
		_ = second.stream.Close()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if stream, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true}); err == nil {
				_ = stream.Close()
				break
			}
			if time.Now().After(end) {
				t.Fatal("the place of a closed connection is not free")
			}
		}
	})
	t.Run("incorrect codes", func(t *testing.T) {
		address := start(t, func(config *Config) { config.WrongBurst = 3 })
		for _, want := range []string{"UNKNOWN", "UNKNOWN", "UNKNOWN", "BUSY"} {
			c := connect(t, address)
			c.send("CALL 123456789 first")
			c.expect("ERROR " + want)
		}
	})
	t.Run("calls to one computer", func(t *testing.T) {
		address := start(t, nil)
		host := connect(t, address)
		code := host.wait()
		for range maxCalls {
			connect(t, address).send("CALL " + code + " first")
		}
		for i := range maxCalls {
			host.expectCall(fmt.Sprintf("CALL %d ALWAYS first", i+1))
		}
		client := connect(t, address)
		client.send("CALL " + code + " first")
		client.expect("ERROR BUSY")
	})
	t.Run("a computer that does not read", func(t *testing.T) {
		address := start(t, nil)
		c := connect(t, address)
		data := []byte(strings.Repeat("PING\n", 1000))
		for range 100_000 {
			if _, err := c.stream.Write(data); err != nil {
				return
			}
		}
		t.Error("the connection is open")
	})
}

// BenchmarkCall measures a complete call with a new client.
func BenchmarkCall(b *testing.B) {
	address := start(b, func(config *Config) { config.CallInterval = 0 })
	host := connect(b, address)
	code := host.wait()
	for i := range b.N {
		client := connect(b, address)
		client.send("CALL " + code + " first")
		host.expectCall(fmt.Sprintf("CALL %d ALWAYS first", i+1))
		host.send(fmt.Sprintf("ANSWER %d second", i+1))
		client.expect("ANSWER second")
		_ = client.stream.Close()
	}
}

// BenchmarkWaiting measures the memory for computers that wait. The value
// includes the other end of each connection.
func BenchmarkWaiting(b *testing.B) {
	address := start(b, func(config *Config) { config.MaxEach = 1 << 30 })
	memory := func() uint64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapInuse + stats.StackInuse
	}
	before := memory()
	for range b.N {
		connect(b, address)
	}
	b.ReportMetric(float64(memory()-before)/float64(b.N), "B/connection")
}
