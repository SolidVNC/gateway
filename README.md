# SolidVNC gateway

The SolidVNC gateway helps you reach a computer that is behind a router. You
type a short code, and [SolidVNC](https://solidvnc.github.io) makes the
connection.

**You do not change a router.** The two computers find each other through the
gateway, and then connect directly. If a network does not permit this, a second
server of yours can carry the encrypted data.

**Your screen stays private.** The gateway only introduces the computers. It
cannot see the screen or your passwords.

**You host it yourself.** It is one small program without a database. A small
server on the internet is enough.

**It has two kinds of codes.** Your own computers keep a permanent code. For a
single visit, a person can read a 9-digit code aloud by telephone.

## Status

This is early work, and there is no finished release. You can try the
[latest build](https://github.com/SolidVNC/gateway/releases/tag/latest).

The [client](https://github.com/SolidVNC/client) and the
[server](https://github.com/SolidVNC/server) can use the gateway. The
[telephone app](https://github.com/SolidVNC/app) cannot use it yet.

## More information

- [How to install it](docs/installation.md)
- [How it works](docs/design.md)

## License

The gateway is free software under the [AGPL, version 3](LICENSE). A
[commercial license](COMMERCIAL.md) is planned for companies that cannot use
the AGPL. Refer to [COPYRIGHT.md](COPYRIGHT.md).
