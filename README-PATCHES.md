# dnsproxy-patched

Fork of [AdguardTeam/dnsproxy](https://github.com/AdguardTeam/dnsproxy)
v0.81.4 (commit f214e79) with two local patches, used via a `replace`
directive in a self-built AdGuardHome v0.107.77 image
(`adguardhome:custom-20s-idle-persist`).

## Patch 1: 20s TCP/DoT idle timeout

Upstream closes idle DNS-over-TCP/TLS connections after the shared
`defaultTimeout` (10s). Android Private DNS reconnects constantly at
10s; 20s halves the churn without touching upstream/write/QUIC
timeouts.

- `proxy/proxy.go`: new `tcpIdleTimeout = 20 * time.Second` constant.
- `proxy/servertcp.go`: serving-loop read deadline uses it.

## Patch 2: cache persistence

The in-memory cache is dumped to disk every 60s (when dirty) and on
shutdown, and reloaded at startup, so a container restart no longer
forces a cold-cache rebuild through rate-limited public upstreams
(measured: ~3,000 entries restored per host, dump file 0.65–1.16 MB).

Enabled only when `AGH_CACHE_PERSIST_PATH` is set; unset means
behavior identical to upstream. Entries keep their packed form
(absolute expiry + DNS message + upstream address), so expiry and
optimistic-cache semantics survive the round trip. A shadow index
mirrors both LRUs because `glcache.Cache` exposes no iteration.
Persistence is gated to caches ≥ 1 MiB so AdGuardHome's internal
4 KiB proxy cannot clobber the main dump.

- `proxy/cachepersist.go`: dump/load, atomic rename, CRC32 check,
  corrupt file means cold start, never a startup failure.
- `proxy/cache.go`: shadow-index sync points, load + persist loop
  start in `initCache`.
- `proxy/proxy.go`: dump on `Shutdown`.
- `proxy/cachepersist_internal_test.go`: unit tests (round-trip,
  expiry filtering, corrupt files, disabled, shadow sync, size gate).

Verified 2026-12-11: unit tests pass, full `proxy` package tests
pass, 13/13 mutation tests killed, 11/11 end-to-end cases pass
(cold start, SIGTERM/SIGKILL survival, dead-upstream cache serving,
corrupt dump, env unset, block rule overriding restored cache,
20s idle intact, dump permissions 600).

## Usage in AdGuardHome

```go
// go.mod
replace github.com/AdguardTeam/dnsproxy => ./dnsproxy-patched
```

```yaml
# docker-compose
environment:
  - AGH_CACHE_PERSIST_PATH=/opt/adguardhome/work/cache-dump.bin
```

## License

GPL-3.0, same as upstream dnsproxy.
