# expose-go

A Go implementation of the [expose](https://expose.dev) tunnel client and
server. Each is a single static binary with no PHP runtime, and the server
ships as a container image.

It speaks the same protocol as the PHP implementation maintained by
[Beyond Code](https://beyondco.de)
([`exposedev/expose`](https://github.com/exposedev/expose) and
[`exposedev/server`](https://github.com/exposedev/server)), and reads
existing PHP client configs. This is an independent reimplementation, not
affiliated with Beyond Code.

## Install

Download a binary for Linux (amd64, arm64) or macOS (arm64) from the
[releases page](https://github.com/adrum/expose-go/releases). Each archive
contains both `expose` and `expose-server`.

Or build from source with Go 1.25+:

```sh
go install github.com/adrum/expose-go/cmd/expose@latest
go install github.com/adrum/expose-go/cmd/expose-server@latest
```

The server is also published as a container image:

```sh
docker pull ghcr.io/adrum/expose-go:latest
```

## Client

Point the client at a server once, then share local sites:

```sh
expose servers add mine tunnel.example.com 443 --token <your-token>
expose default-server mine

expose share myapp.test              # or: expose myapp.test
expose share -subdomain demo localhost:3000
expose share-port 5432               # raw TCP, if the server allows it
```

Flags go before the site. Useful `share` flags:

- `-subdomain` requests a specific subdomain.
- `-basic-auth user:pass` or `-magic-auth @example.com` puts a login in
  front of the public URL.
- `-rewrite-assets` rewrites absolute local URLs in HTML, CSS and JS to the
  public URL. A Laravel Vite dev server (`public/hot`) is detected and
  tunneled automatically.
- `-dns 127.0.0.1` resolves local `.test` sites through a dev environment's
  resolver (Herd, Valet, Butler).
- `-qr` prints a QR code of the public URL.

A local request inspector runs at `http://127.0.0.1:4040` while a tunnel is
open, with request replay. Disable it with `-no-inspector`.

Run `expose help <command>` for every flag, or `expose help --all` for the
full manual.

### Configuration

The client uses `$EXPOSE_CONFIG_FILE` if set, otherwise the first of
`./.expose.{yaml,yml,php}`, `~/.config/expose/config.{yaml,yml,php}`, then
the PHP client's `~/.expose/config.php`. Existing PHP configs work unchanged.
`expose migrate-config` converts one to YAML and keeps the original.
`expose config path` shows which file is in use.

## Server

```sh
expose-server -hostname tunnel.example.com -validate-tokens \
  -seed-token <your-token> -admin-user admin -admin-pass <password>
```

Tunnels are served on subdomains of `-hostname`, and the admin dashboard
(users, tokens, connected sites, settings) is served on the hostname itself.
The server listens on plain HTTP (`-addr`, default `:8080`). Put a TLS proxy
in front of it that covers both `tunnel.example.com` and
`*.tunnel.example.com`, and pass `-trust-forwarded-for` if that proxy sets
`X-Forwarded-For`.

Other notable flags:

- `-db` takes a SQLite file (the default) or `mysql://user:pass@tcp(host:3306)/expose`.
- `-allow-tcp` with `-tcp-port-min` / `-tcp-port-max` enables TCP tunnels.
- `-oidc-issuer`, `-oidc-client-id`, `-oidc-client-secret`,
  `-oidc-redirect-url` and `-oidc-allowed-emails` protect the admin
  dashboard with single sign-on instead of a password.
- `-public-rps`, `-auth-failure-burst` and `-reserved-subdomains` limit
  abuse.

Run `expose-server -h` for the full list.

### Docker

The image runs `expose-server` as a non-root user and keeps its SQLite
database in `/data`. Passing arguments replaces the defaults, so include
`-addr` and `-db`:

```sh
docker run -d -p 8080:8080 -v expose-data:/data ghcr.io/adrum/expose-go:latest \
  -addr=:8080 -db=/data/expose-server.db -hostname=tunnel.example.com \
  -validate-tokens -seed-token=<your-token>
```

The image also contains the client: `docker run --entrypoint expose ...`.

## Development

```sh
go vet ./...
go test -race ./...
```

Pushing a `v*` tag builds the release binaries and publishes the container
image.

## License

[MIT](LICENSE).
