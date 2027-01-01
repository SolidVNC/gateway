# How the gateway works

The [core](https://github.com/SolidVNC/core/blob/main/docs/gateway.md) has the
messages and the rules for the codes. This page tells how this program
obeys them.

## The parts

| Package | Function |
| --- | --- |
| `cmd/solidvnc-gateway` | The command line, the files and the signals |
| `internal/gateway` | The connections, the codes, the calls and the limits |
| `internal/wire` | Reads and writes the messages |
| `internal/stun` | Answers the STUN requests |
| `internal/identity` | The certificate, its fingerprint and its catchphrase |

The program uses only the standard library.

The type `hub` in `internal/gateway` has all codes and calls, with one lock. It
never waits for the network: each connection has a queue of 64 messages and a
goroutine that sends them. If a computer does not read its messages, the queue
becomes full, and the gateway closes the connection.

The gateway keeps nothing on the disk apart from its certificate. It calculates
a permanent code from the secret of the computer. After a restart, the
computers connect again and get the same codes.

## Limits

| Limit | Value |
| --- | --- |
| Connections, all addresses | 10,000 |
| Connections, one address | 100 |
| Time for the encryption and the first message | 10 seconds |
| Time without a message | 150 seconds |
| Time for the answer to a call | 10 seconds |
| Calls that wait for one computer | 8 |
| Calls from one address | 30, then 1 in 2 seconds |
| Incorrect codes and access keys from one address | 10, then 1 in 1 minute |
| Life of a one-time code | 15 minutes |

All computers behind one router have the same address. For IPv6, the first 64
bits are the address.

After too many incorrect codes, the gateway also refuses correct ones from this
address. Thus an attacker does not learn if a code is correct. With 100
one-time codes in use, one address needs approximately 19 years to find one of
them.

## The log

The log has no codes, no secrets and no offers. With `-verbose`, it has the
addresses of the computers that the gateway refused.

## Passwords for the TURN servers

The gateway makes a user name and a password for each computer. The password is
an HMAC of the user name with the secret of the TURN server. The user name
contains the end of its life, 24 hours later. coturn calls this method
`use-auth-secret`.

## Tests

```sh
go test -race ./...
go test -fuzz FuzzReader -fuzztime 60s ./internal/wire
```

CI also connects two computers behind the routers of Linux, with this gateway,
coturn and the programs of the core. To do this test:

1. Build `p2pprobe` in the core.
2. Enter `sudo tests/interop/p2p.sh build/tools/p2pprobe PATH/solidvnc-gateway`
   in the directory of the core.

## Speed

```sh
go test -run - -bench Call ./internal/gateway
go test -run - -bench Waiting -benchtime 3000x ./internal/gateway
```

We used a virtual machine with 4 cores. The clients and the gateway were in the
same program, thus the values include the two ends.

| Test | Result |
| --- | --- |
| A new client with its encryption, and its call | 1.2 ms |
| Memory for one computer that waits | 46 KB |
