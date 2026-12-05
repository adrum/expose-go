# expose-go

A Go implementation of the [expose](https://expose.dev) tunnel system —
single static binary for both the **client** and the **server**, plus an
embeddable Go library (`tunnel/`) so other Go applications can expose local
ports without shelling out.

Wire-compatible with the PHP reference implementation maintained by
[Beyond Code](https://beyondco.de) at
[`exposedev/server`](https://github.com/exposedev/server) and
[`exposedev/expose`](https://github.com/exposedev/expose). This project is
an independent reimplementation, not affiliated with Beyond Code.

## Why

- **One binary, no runtime.** Drop `expose` or `expose-server` on a box
  (or in a Kubernetes pod) and it works. No PHP, no Composer, no event-loop
  blocking quirks.
- **Embeddable.** `import "github.com/adrum/expose-go/tunnel/client"` from
  any Go application that wants to expose its local port — same pattern as
  `ngrok-go`.
- **Compatible.** Talks to existing expose clients and existing
  expose-servers without modification. Your existing PHP `~/.expose/config.php`
  still works; new configs go in `~/.config/expose/`.

## Install

> Releases will appear on the [Releases page](../../releases) once the first
> tagged build lands. Until then, build from source:

```sh
go install github.com/adrum/expose-go/cmd/expose@latest
go install github.com/adrum/expose-go/cmd/expose-server@latest
```

## Usage

```sh
expose share http://localhost:3000
expose-server serve --port 8080 expose.example.com
```

See `expose --help` and `expose-server --help` for the full surface.

## Embedding

```go
import "github.com/adrum/expose-go/tunnel/client"

tunnel, err := client.Dial(ctx, "expose.example.com", client.WithToken("..."))
if err != nil { return err }
defer tunnel.Close()

if err := tunnel.Forward(ctx, "localhost:3000"); err != nil {
    return err
}
```

## Layout

```
.
├── tunnel/              ← protocol library (embeddable)
│   ├── proto/           ← wire format: frames, JSON events
│   ├── client/          ← Dial(), Forward(), close
│   └── server/          ← Listen(), accept, route
├── config/              ← shared config loader (PHP + YAML)
├── cmd/
│   ├── expose/          ← client CLI binary
│   └── expose-server/   ← server binary
└── tests/compat/        ← docker-compose harness running PHP↔Go matrices
```

The `tunnel/` package is the primary deliverable. Everything else builds on it.

## Compatibility target

Functional parity with the PHP reference, not byte-exactness:

- **MUST pass:** byte-exact upstream response bodies and TCP byte
  streams. PHP clients work against
  the Go server and vice versa.
- **SHOULD pass:** identical event-name sequences on the control channel,
  identical header injection.
- **NICE TO HAVE:** same error message strings, same admin-UI counters.
- **NOT REQUIRED:** byte-exact HTTP header serialization, identical chunk
  boundaries, bug-for-bug error reproduction.

## Credits

Inspired by, and designed to interoperate with, Beyond Code's PHP
implementation of [expose](https://expose.dev), reverse-engineered from
`exposedev/server` and `exposedev/expose`.

## License

[MIT](LICENSE).
