// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial

// Program solidvnc-gateway introduces SolidVNC computers that are behind
// routers. Refer to docs/installation.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SolidVNC/gateway/internal/gateway"
	"github.com/SolidVNC/gateway/internal/identity"
	"github.com/SolidVNC/gateway/internal/stun"
)

const (
	gatewayPort = 5990
	stunPort    = 3478
	turnTLSPort = 5349
)

// options has the values of the command line.
type options struct {
	listen, data, certificate, key string
	accessKeyFile, turnSecretFile  string
	stun                           list
	turn                           [3]list // For each item of turnKinds.
	ownStun, verbose               bool
	limits                         gateway.Config
}

// turnKinds has the options for the TURN servers.
var turnKinds = [3]struct {
	option, kind, usage string
	port                uint16
}{
	{"turn", gateway.TurnUDP, "a TURN server, `host:port`. An empty host is this computer", stunPort},
	{"turn-tcp", gateway.TurnTCP, "a TURN server for networks that block UDP, `host:port`", stunPort},
	{"turn-tls", gateway.TurnTLS, "the same with TLS, `host:port`", turnTLSPort},
}

// list is an option that can occur more than one time.
type list []string

// String gives the values.
func (l *list) String() string { return strings.Join(*l, ",") }

// Set adds a value.
//   - value: the value.
func (l *list) Set(value string) error {
	*l = append(*l, value)
	return nil
}

// parseOptions reads the command line.
//   - arguments: the arguments without the name of the program.
func parseOptions(arguments []string) (options, error) {
	o := options{limits: gateway.DefaultConfig()}
	flags := flag.NewFlagSet("solidvnc-gateway", flag.ContinueOnError)
	flags.StringVar(&o.listen, "listen", fmt.Sprintf(":%d", gatewayPort), "the `address` and port")
	flags.StringVar(&o.data, "data", ".", "the `directory` for the certificate that the gateway makes")
	flags.StringVar(&o.certificate, "certificate", "", "the PEM `file` of your own certificate")
	flags.StringVar(&o.key, "key", "", "the PEM `file` of its private key")
	flags.StringVar(&o.accessKeyFile, "access-key-file", "", "a `file` with the key that each computer must have")
	flags.BoolVar(&o.ownStun, "own-stun", true, "tell the computers their public address, on the same port with UDP")
	flags.Var(&o.stun, "stun", "one more STUN server, `host:port`")
	for i, kind := range turnKinds {
		flags.Var(&o.turn[i], kind.option, kind.usage)
	}
	flags.StringVar(&o.turnSecretFile, "turn-secret-file", "", "the `file` with the secret of the TURN servers")
	flags.IntVar(&o.limits.MaxConnections, "max-connections", o.limits.MaxConnections, "the connections at the same time")
	flags.IntVar(&o.limits.MaxEach, "max-each", o.limits.MaxEach, "the connections of one address at the same time")
	flags.DurationVar(&o.limits.CodeLife, "code-life", o.limits.CodeLife, "the life of a one-time code")
	flags.BoolVar(&o.verbose, "verbose", false, "also write the refused connections")
	if err := flags.Parse(arguments); err != nil {
		return o, err
	}
	turn := len(o.turn[0]) + len(o.turn[1]) + len(o.turn[2])
	switch {
	case flags.NArg() > 0:
		return o, fmt.Errorf("unknown argument %q", flags.Arg(0))
	case (o.certificate == "") != (o.key == ""):
		return o, errors.New("use -certificate and -key together")
	case (turn == 0) != (o.turnSecretFile == ""):
		return o, errors.New("use the TURN servers and -turn-secret-file together")
	case o.certificate == "":
		o.certificate = filepath.Join(o.data, "certificate.pem")
		o.key = filepath.Join(o.data, "key.pem")
	}
	return o, nil
}

// readSecret reads the first line of a file. It gives an empty text if there
// is no file name.
//   - name: the file, or an empty text.
func readSecret(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	line = strings.TrimRight(line, "\r")
	if line == "" {
		return "", fmt.Errorf("%s is empty", name)
	}
	return line, nil
}

// serverList makes the function that gives the STUN and TURN servers.
//   - o: the options.
//   - port: the port of the gateway.
func serverList(o options, port int) (func() []string, error) {
	var words []string
	if o.ownStun {
		words = append(words, gateway.StunWord(gateway.Address{Host: "-", Port: uint16(port)}))
	}
	for _, text := range o.stun {
		address, err := gateway.ParseAddress(text, stunPort)
		if err != nil {
			return nil, err
		}
		words = append(words, gateway.StunWord(address))
	}
	var turn [3][]gateway.Address
	for i, kind := range turnKinds {
		for _, text := range o.turn[i] {
			address, err := gateway.ParseAddress(text, kind.port)
			if err != nil {
				return nil, err
			}
			turn[i] = append(turn[i], address)
		}
	}
	secret, err := readSecret(o.turnSecretFile)
	return func() []string {
		result := append([]string(nil), words...)
		for i, addresses := range turn {
			for _, address := range addresses {
				result = append(result, gateway.TurnWord(turnKinds[i].kind, address, secret, time.Now()))
			}
		}
		return result
	}, err
}

// run operates the gateway until the context ends.
//   - ctx: the context.
//   - o: the options.
//   - log: the log.
func run(ctx context.Context, o options, log *slog.Logger) error {
	config := o.limits
	config.Log = log
	var err error
	if config.AccessKey, err = readSecret(o.accessKeyFile); err != nil {
		return err
	}
	if config.Certificate, err = identity.LoadOrCreate(o.certificate, o.key); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	address := listener.Addr().(*net.TCPAddr)
	if config.Servers, err = serverList(o, address.Port); err != nil {
		return err
	}
	if o.ownStun {
		socket, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(address.AddrPort()))
		if err != nil {
			return err
		}
		defer socket.Close()
		go func() { _ = stun.Serve(socket) }()
	}
	certificate := config.Certificate.Certificate[0]
	log.Info("the gateway is ready", "address", address.String(), "fingerprint", identity.Fingerprint(certificate),
		"catchphrase", identity.Catchphrase(certificate))
	server := gateway.New(config)
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	err = server.Serve(listener)
	server.Stop()
	return err
}

// main starts the gateway, and stops it after a signal.
func main() {
	o, err := parseOptions(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	level := slog.LevelInfo
	if o.verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if err == nil {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		err = run(ctx, o, log)
	}
	if err != nil {
		log.Error("the gateway cannot continue", "error", err)
		os.Exit(1)
	}
}
