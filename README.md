# expose (Go port)

A Go implementation of the [expose](https://expose.dev) tunnel system —
wire-compatible with the PHP reference implementation in
`exposedev/server` and `exposedev/expose`.

Goal: a single static binary for both the **client** and the **server**,
plus an embeddable Go library (`tunnel/`) so other Go applications can
expose local ports without shelling out.

## Status

Spec-only. No code yet. The contract that any code in this repo must
satisfy lives in `docs/`.

## Documents

- **[docs/protocol.md](docs/protocol.md)** — the wire protocol between
  expose clients and an expose-server, reverse-engineered from the PHP
  source. Frame schemas, state machines, error cases, ambiguities.
- **[docs/client-config.md](docs/client-config.md)** — local UX for the
  client config: PHP backwards compatibility, new YAML format, lookup
  order, read/write/mutate strategy, migration command.

## Planned layout

```
.
├── docs/                ← specs (canon)
├── tunnel/              ← protocol library (embeddable)
│   ├── proto/           ← wire format: frames, JSON events
│   ├── client/          ← Dial(), Forward(), close
│   └── server/          ← Listen(), accept, route
├── config/              ← shared config loader (PHP + YAML)
├── cmd/
│   ├── expose/          ← the client CLI binary
│   └── expose-server/   ← the server binary
└── tests/compat/        ← docker-compose harness running PHP↔Go matrices
```

The `tunnel/` package is the primary deliverable. Everything else builds
on it.

## Confidence target

Functional parity, not byte-exactness. The bar:

- **MUST pass:** functional scenarios from `docs/protocol.md` §13, with
  byte-exact upstream response bodies and TCP byte streams. PHP clients
  work against the Go server and vice versa.
- **SHOULD pass:** identical event-name sequences on the control channel,
  identical header injection.
- **NICE TO HAVE:** same error message strings, same admin-UI counters.
- **NOT REQUIRED:** byte-exact HTTP header serialization, identical
  chunk boundaries, bug-for-bug error swallowing.

See `docs/protocol.md` §11 (open ambiguities) for the punchlist of
behaviours that need explicit decisions or live captures against the
PHP reference before they can be ported confidently.

## Reference implementation pin

The specs in `docs/` were derived from `exposedev/server` at commit
`0ae7073` (and the commits ahead of it locally) and `exposedev/expose`
at the bundled `dev-master` Composer pin. Upstream changes after that
point are not reflected; bump the pin, re-derive, diff.
