# telegraph

Part of [marshalyard](https://github.com/marshalyard), a small modular serverless platform.

The Rust library that marshalyard's components share, so that each does the common things the same
way.

| Module | What it does |
|---|---|
| `access` | Decides what a caller may do, with policies like those of AWS IAM, evaluated by Cedar |
| `guard` | Knows who is calling a component and whether they may, from its own copy of what stationmaster knows |
| `deletion` | Tells a component which tenants were deleted, so that it removes what it keeps of them, and hears when it has |
| `config` | Reads a YAML file with `${NAME}` and `${file:/path}`, and reports every mistake together without showing secrets. Reads files of several documents. Checks the sections that components share, and says whom to follow for `signalbox` |
| `store` | With the feature `store`: the SQLite file of a component that keeps what was declared, with its record of changes |
| `server` | Serves HTTP, on a port or on a file that only some programs can open, with limits on connections, headers, bodies and clients that stop reading, answers `/healthz`, `/readyz` and `/metrics`, says who is at the other end, and stops cleanly |
| `client` | Sends over `http` and `https`, trusting the system's certificates, sends one request over a connection that is already open, such as to a file, has the TLS settings on their own, and asks a component's API as whoever runs a command |
| `connection` | Keeps the items that a component holds the same as a server's: `Feed` in the server, `Follower` in the component. Each item is done, refused, or still worked on. A component can also say how it is and what was used |
| `identity` | Names, private keys, and the signed tokens with which a caller proves who it is |
| `issuer` | Checks the tokens of an application's users, which come from any OpenID Connect provider: fetches its keys, keeps them and follows their changes. These are not the tokens of `identity` |
| `log` | Writes what a function prints and what a component says about its things, one line each with the time and the call, and sends them to logbook. `info!`, `warn!` and `error!` print what `eprintln!` would, and send it too. Lines wait, in bounded memory, while logbook cannot take them or does not know the component's key yet |
| `records` | Files of records with checksums that survive a crash |
| `trace` | Reads and writes `traceparent`, and sends spans to an OpenTelemetry collector |
| `metrics` | Writes the Prometheus text format |
| `openapi` | Reads the OpenAPI document of an API, and what it says to marshalyard about each operation, so that the component that checks permissions and the one that serves it see the same |
| `outside` | Where functions may send requests: reads addresses such as `https://api.example.com`, and looks up their hosts, refusing what is not on the public internet. `Fetcher` gets a document from an address that someone else chose |
| `process` | Waits for the signals to reload and to stop |
| `testing` | A stationmaster for the tests of components, a stand-in for any server that they follow, and a provider where users of applications sign in; needs the feature `testing` |
| `live` | Holds a value that a reload can replace while it is being read |
| `tenant` | Names and addresses what belongs to a tenant: `shop/resize`, `/tenants/shop/functions/resize`. Says which names something new can have |

Only what at least two components need is here.

## Use

It is not on crates.io. A component names a version by its tag:

```toml
telegraph = { git = "https://github.com/marshalyard/telegraph", tag = "v0.9.0" }
```

The version is below 1.0, so a new minor version may break its users. What changed is in the
[docs](https://marshalyard.github.io/docs/changes/telegraph.html).

It needs Rust 1.89 and runs on Unix, inside a Tokio runtime.

## Name

Rail yards and signal boxes were joined by the telegraph line. This library's `connection` joins
components to [stationmaster](https://marshalyard.github.io/docs/design/stationmaster.html), and later
to [signalbox](https://marshalyard.github.io/docs/design/signalbox.html).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
