// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package gateway

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// passwordLife is the life of a password for a TURN server. Some TURN servers
// examine the password again during a session, thus this is longer than a day
// of work.
const passwordLife = 24 * time.Hour

// Address is a server for the SERVERS message.
type Address struct {
	Host string // "-" is the host of the gateway.
	Port uint16
}

// ParseAddress reads "host:port" or "host". An empty host is the gateway.
//   - text: the address.
//   - port: the port if the text has none.
func ParseAddress(text string, port uint16) (Address, error) {
	host, number := text, strconv.Itoa(int(port))
	if strings.HasPrefix(text, "[") || strings.Count(text, ":") == 1 {
		var err error
		if host, number, err = net.SplitHostPort(text); err != nil {
			return Address{}, err
		}
	}
	value, err := strconv.ParseUint(number, 10, 16)
	if err != nil || value == 0 || strings.ContainsAny(host, ", \t\r\n") {
		return Address{}, fmt.Errorf("%q is not the address of a server", text)
	}
	if host == "" {
		host = "-"
	}
	return Address{host, uint16(value)}, nil
}

// StunWord gives the word for a STUN server.
//   - address: the server.
func StunWord(address Address) string {
	return fmt.Sprintf("STUN,%s,%d", address.Host, address.Port)
}

// The kinds of TURN servers, for TurnWord.
const (
	TurnUDP = "TURN"
	TurnTCP = "TURNTCP"
	TurnTLS = "TURNTLS"
)

// TurnWord gives the word for a TURN server, with a password that has a time
// limit. coturn has the option use-auth-secret for it.
//   - kind: how the computers reach the server.
//   - address: the server.
//   - secret: the secret that the TURN server also has.
//   - now: the time.
func TurnWord(kind string, address Address, secret string, now time.Time) string {
	user := strconv.FormatInt(now.Add(passwordLife).Unix(), 10) + ":solidvnc"
	// The TURN servers need SHA-1 for this.
	code := hmac.New(sha1.New, []byte(secret))
	code.Write([]byte(user))
	password := base64.StdEncoding.EncodeToString(code.Sum(nil))
	encode := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf("%s,%s,%d,%s,%s", kind, address.Host, address.Port, encode([]byte(user)), encode([]byte(password)))
}
