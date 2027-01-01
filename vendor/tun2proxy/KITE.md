# tun2proxy 0.8.7, with a local change

Upstream: https://github.com/tun2proxy/tun2proxy, commit b7cd433a25bcd131e7994163874bbbad4834eb3e,
MIT (see LICENSE). Copied from the crate on crates.io; the binaries, the build script and the app
wrappers are left out.

What Kite changed:

- `run_with` takes an optional `Connector`. With one, every stream to the proxy server (TCP sessions,
  udpgw, DNS over TCP) comes from it, and no socket to the proxy is ever opened.
- A TCP session ends as soon as the application's connection is gone. Before, a reset looked like an
  orderly end of stream and left the proxy's side open while the destination was silent. After the
  server's own end of stream, data still held for it gets 5 s to arrive.
- A DNS lookup ends a second after its answer. Before, it held its session for the whole UDP timeout.
- Data that the server sends in the same read as the proxy's reply is kept (upstream's fix in 0.8.8).
- `run_with` also takes an `OnConnect`, told for every TCP session whether the proxy reached the target. A
  session whose connect failed is then dropped instead of shut down, since its handshake is not finished.
  It is told again when reading from the proxy fails later, so that Kite can end the application's connection
  with a reset.
- The SOCKS5 greeting and the request go out together when there is no password, which saves a trip to the
  proxy for each connection.
- A pooled udpgw stream is only used again if it is still open and has nothing left to read. Before, a UDP
  session that got one the server had closed lost its first datagrams.
- UDP sessions through udpgw share one read buffer per thread. Before, each held 64 KiB for as long as it lasted.
- The version text no longer needs the build script.

To update: replace the sources with the new crate's and apply the same change again
(`git log -p -- vendor/tun2proxy`). Drop this copy once upstream has a connector.
