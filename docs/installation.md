# Install the gateway

You need a computer that all your computers can reach, for example a small
server on the internet. It must have a public address.

## 1. Get the program

Get the file for your system from the
[latest build](https://github.com/SolidVNC/gateway/releases/tag/latest). CI
makes it after each change. For a Linux server with an Intel or AMD processor:

```sh
curl -fLO https://github.com/SolidVNC/gateway/releases/download/latest/solidvnc-gateway-linux-amd64.tar.gz
tar -xzf solidvnc-gateway-linux-amd64.tar.gz
cd solidvnc-gateway-linux-amd64
sudo install solidvnc-gateway /usr/local/bin/
```

You can also build the program. You need Go 1.26 or a later version.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/solidvnc-gateway
sudo install solidvnc-gateway /usr/local/bin/
```

## 2. Open the ports

Permit these ports in the firewall:

| Port | Protocol | Function |
| --- | --- | --- |
| 5990 | TCP | The gateway |
| 5990 | UDP | Tells the computers their public address (STUN) |

## 3. Start it

On Linux with systemd, install the service. The file is in the archive, and in
the directory `deploy` of the source:

```sh
sudo cp solidvnc-gateway.service /etc/systemd/system/
sudo systemctl enable --now solidvnc-gateway
journalctl -u solidvnc-gateway
```

The log shows the fingerprint and the catchphrase of the gateway. Keep them.
Compare them with the text that SolidVNC shows when it connects to the gateway
for the first time.

On other systems, start the program in a directory that only you can read:

```sh
solidvnc-gateway -data /path/to/directory
```

The gateway makes its certificate at the first start. Make a backup of
`certificate.pem` and `key.pem`. If you lose them, each computer must accept
the new certificate.

## 4. Add a TURN server

Some networks do not permit a direct connection. Then a TURN server must
forward the data. The data stays encrypted. Without a TURN server, these
computers cannot connect.

You can use [coturn](https://github.com/coturn/coturn) on the same computer:

1. Make a secret, for example with `openssl rand -hex 32`.
2. Write these lines in `/etc/turnserver.conf`:

   ```
   use-auth-secret
   static-auth-secret=YOUR-SECRET
   realm=gateway.example.com
   fingerprint
   no-tcp-relay
   no-multicast-peers
   ```

3. Do not let strangers use the TURN server to reach your own network. Add a
   `denied-peer-ip` line for each private network that the computer can reach,
   for example `denied-peer-ip=10.0.0.0-10.255.255.255`.
4. Permit port 3478 with UDP and TCP, and the UDP ports 49152 to 65535 in the
   firewall.
5. Write the secret in a file that only root can read, for example
   `/etc/solidvnc-turn-secret`.
6. Give the secret to the gateway. Enter `sudo systemctl edit solidvnc-gateway`,
   and add these lines:

   ```
   [Service]
   LoadCredential=turn-secret:/etc/solidvnc-turn-secret
   ```

7. Write this line in `/etc/solidvnc-gateway.conf`:

   ```
   OPTIONS=-turn :3478 -turn-tcp :3478 -turn-secret-file /run/credentials/solidvnc-gateway.service/turn-secret
   ```

8. Restart the two programs.

Some networks permit only encrypted connections to port 443. For them, add
`tls-listening-port=443`, `cert=FILE` and `pkey=FILE` to the settings of
coturn, and `-turn-tls :443` to the options of the gateway. coturn must then
have the permission to use a port below 1024.

## Options

| Option | Function | Default |
| --- | --- | --- |
| `-listen ADDRESS:PORT` | The address | `:5990` |
| `-data DIRECTORY` | The directory for the certificate | The current directory |
| `-certificate FILE`, `-key FILE` | Your own certificate in PEM format | The gateway makes one |
| `-access-key-file FILE` | The first line is a key that each computer must have | No key |
| `-own-stun=false` | Do not tell the computers their public address | On |
| `-stun HOST:PORT` | One more STUN server. You can use the option again. | None |
| `-turn HOST:PORT` | A TURN server. You can use the option again. Without a host, it is the gateway. | None |
| `-turn-tcp HOST:PORT` | The same, and the computers use TCP. This is for networks that block UDP. | None |
| `-turn-tls HOST:PORT` | The same with TLS | None |
| `-turn-secret-file FILE` | The first line is the secret of the TURN servers | None |
| `-max-connections NUMBER` | The connections at the same time | 10000 |
| `-max-each NUMBER` | The connections of one address at the same time | 100 |
| `-code-life TIME` | The life of a one-time code, for example `10m` | `15m` |
| `-verbose` | Also write the refused connections in the log | Off |

Without an access key, all people who know the address can use your gateway and
your TURN server. Use a key, unless you want to offer a public service.

SolidVNC remembers the certificate of the gateway. If you use a certificate
that a company renews, the users must accept each new one.
