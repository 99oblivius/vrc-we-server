# vrc-we-server

The relay for [vrc-WiredExpressions](https://github.com/99oblivius), a desktop app that controls your VRChat avatar and lets friends you trust control it as well. Your app and your friends' apps talk through the relay, so you never connect to each other directly. Everything is end-to-end encrypted, and the relay can't read any of it.

This is the full source of the `99oblivius/vrc-we-server` Docker image. Feel free to look through it, host your own or fork it.

## What a relay sees

Apps connect with one WebSocket each and register 16-byte routing tags. When one sends a message to a tag, the relay passes it on to whoever else registered that tag.

No relay can read or forge your messages, even a modified one. They're encrypted between the two apps with Noise, and the relay never has a key.

This relay also doesn't keep:

- Messages. They're passed on and never stored. Routing only stays in memory while an app is connected.
- IP addresses in its log, at any level. The log has times, connection numbers, events, and the version of any client it refuses. `debug` and `trace` add every client's version and the tags. The compose file keeps up to 30 MB of logs.

Any relay can see:

- Each connection's IP address, the tags it registers, and the client's version. This relay only holds an address in memory while it counts towards a rate limit, and clears the rest every 10 seconds.
- How much traffic there is, and when.
- Who might be paired with whom. An app registers a long-lived tag for each contact on one connection, so an operator who compares tags between connections could work that out.

An operator can also drop or delay messages, close connections, or withdraw a request that is still waiting for an answer. The [EULA](EULA.md) tells users about all of this.

## Quick start

You need a domain name that points to your host, and port 443 open to the internet. The relay gets its own certificate from Let's Encrypt.

If something else already uses port 443, run the relay [behind your reverse proxy](#behind-your-own-reverse-proxy).

### Compose

Save this as `compose.yml` and run `docker compose up -d`:

```yaml
services:
  relay:
    image: 99oblivius/vrc-we-server:latest     # or pin a release tag
    restart: unless-stopped
    ports:
      - "443:8443"
    environment:
      VRC_WE_ACCEPT_EULA: "2027-01"            # the EULA version you accept
      VRC_WE_TLS_DOMAINS: "relay.example.com"  # a DNS name pointing at this host
      VRC_WE_TLS_EMAIL: "you@example.com"      # the Let's Encrypt account contact
    volumes:
      - acme-cache:/var/lib/vrc-we/acme
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 256m
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

volumes:
  acme-cache:
```

The [`compose.yml`](compose.yml) in this repository also has comments for every setting, and reads its values from your environment.

### docker run

```bash
docker run -d --name vrc-we-server --restart unless-stopped \
  -p 443:8443 \
  -e VRC_WE_ACCEPT_EULA=2027-01 \
  -e VRC_WE_TLS_DOMAINS=relay.example.com \
  -e VRC_WE_TLS_EMAIL=you@example.com \
  -v vrc-we-acme:/var/lib/vrc-we/acme \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 256m --log-opt max-size=10m --log-opt max-file=3 \
  99oblivius/vrc-we-server:latest
```

### First start

The first time, the relay orders a certificate from Let's Encrypt, who checks your domain on port 443. Clients can connect once it's ready. You can follow each step in the logs (`docker compose logs` or `docker logs vrc-we-server`), and the container turns healthy a few seconds after.

Your users then connect to `relay.example.com`.

If the order fails, the log shows Let's Encrypt's reason. A timeout usually means port 443 doesn't reach your host. The relay tries again after 12 minutes, twice, then after an hour, then every 6 hours. If you fixed the problem, restart it to retry right away (Let's Encrypt allows five failures an hour for a name).

Certificates renew on their own after two thirds of their life, which is 30 days before a 90-day one expires. Port 443 needs to stay open for that. If a renewal fails, the relay keeps using the current certificate. After five failures in a row the container turns unhealthy and the log says why, but clients can still connect until the certificate expires.

## Hosting

### Directly

Port 443 goes straight to the relay, which is what the quick start does. Leave `VRC_WE_RELAY_TRUSTED_PROXIES` unset, so rate limits use the real address of each connection.

### Behind your own reverse proxy

Leave the TLS variables empty. The relay then serves plain HTTP on port 8443, and your proxy handles TLS. Clients only connect over TLS, so only let the proxy reach that port, for example with `127.0.0.1:8443:8443` (`-p 127.0.0.1:8443:8443`).

Your proxy must:

- Forward WebSocket upgrades on `/ws`, and keep idle connections open for at least 60 seconds.
- Speak HTTP/1.1 to the relay. It answers one request per connection and doesn't support HTTP/2.
- Add the client's address to `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

Set `VRC_WE_RELAY_TRUSTED_PROXIES` to your proxy's address. If you use a CDN, add [its ranges](https://www.cloudflare.com/ips/) as well.

The relay only trusts the part of `X-Forwarded-For` that these addresses wrote, so clients can't fake theirs. If you forget a range, everyone behind it shares one rate limit. `0.0.0.0/0` and `::/0` are refused.

If you use Nginx Proxy Manager, add `set_real_ip_from 127.0.0.1/32;` to the host's advanced configuration. By default it trusts `X-Real-IP` from CDN and private ranges, and would lose the client's real address.

## Configuration

| Variable | Default | What it does |
|---|---|---|
| `VRC_WE_ACCEPT_EULA` | unset (required) | The [EULA](EULA.md) version you accept, like `2027-01`. The relay only starts with the version its release asks for. |
| `VRC_WE_BIND` | `0.0.0.0:8443` (image) / `127.0.0.1:8443` (plain, outside the image) / `0.0.0.0:443` (TLS, outside the image) | The address to listen on. `0.0.0.0` also accepts IPv6 if your host allows it. |
| `VRC_WE_TLS_DOMAINS` | unset | Domains to get certificates for, comma-separated. Setting it turns on TLS. |
| `VRC_WE_TLS_EMAIL` | unset (required with TLS) | Your contact for Let's Encrypt. |
| `VRC_WE_TLS_CACHE` | `/var/lib/vrc-we/acme` (image) / `./acme-cache` | Where certificates and the account key are stored. Mount a volume here. The relay won't start if it can't write to it (the image runs as uid 65532). |
| `VRC_WE_RELAY_TRUSTED_PROXIES` | unset | Addresses and CIDR ranges of your own reverse proxies, comma-separated ([see above](#behind-your-own-reverse-proxy)). |
| `VRC_WE_RELAY_MAX_BYTES_PER_SEC` | `10000000` | Bytes per second allowed from one address. All limits here count an IPv6 /64 as one address. |
| `VRC_WE_RELAY_MAX_BURST_BYTES` | `20000000` | The largest burst allowed from one address. |
| `VRC_WE_RELAY_CONN_RATE_PER_IP` | `20` | New connections per second from one address before it gets slowed down. |
| `VRC_WE_RELAY_CONN_WINDOW_SECS` | `5` | How many seconds that rate is measured over. |
| `VRC_WE_RELAY_CONN_THROTTLE_SECS` | `60` | How long an address stays slowed down. |
| `VRC_WE_RELAY_CONN_THROTTLE_RATE` | `1` | New connections per second allowed while slowed down. |
| `VRC_WE_RELAY_MAX_IP_ENTRIES` | `100000` | How many addresses to track. Ones that no longer count are cleared every 10 seconds, or right away when this fills up. |
| `RUST_LOG` | `info` | Log filter. |

### Limits and endpoints

- `/ws` is the relay.
- `/health` answers 200 with the version, or 503 with the reason when the certificate is unhealthy.
- `/pair` is a static page that turns an invite link into a `vrc-we://` link. The token stays in the URL fragment, which browsers never send to the server. An operator could still change that page to read it, and this is why both people compare six words before pairing.
- A message can be up to 65,535 bytes. A larger one closes the connection.
- A connection can have up to 1024 tags, and a tag up to 8 connections.
- A client that falls 256 messages behind gets disconnected, so it never misses one silently. It reconnects and syncs again.
- Over the byte limit, the relay sends `RateLimited` and closes the connection. Over the connection limit, it answers HTTP 429 with `Retry-After`.
- The image is distroless, runs as non-root and checks its own health. The compose file adds a read-only filesystem, dropped capabilities, `no-new-privileges`, a 256 MB memory limit and rotated logs.

### Versions

The client and the relay each tell the other which wire version they speak and the oldest one they accept. They connect if each speaks at least the other's minimum. Release numbers like `2026.1` only tell you which build you have.

You can check yours here:

```bash
curl -s https://relay.example.com/health
# {"status":"pass","serviceId":"vrc-we-server","version":"<release>",
#  "wire":2,"minClient":2,"minRelay":2,"eula":"2027-01"}
curl -s https://relay.example.com/.well-known/vrc-we   # the same fields, always answered
```

`/health` follows the health check response format. At `debug`, the log shows the version of every client that connects.

When a new `WIRE_VERSION` comes out, the release notes say so. The relay keeps accepting the previous one for at least two weeks after the matching client is out, unless the old one has a security flaw. Please update your relay before your client.

## Building

```bash
cargo test --workspace
VRC_WE_ACCEPT_EULA=2027-01 cargo run -p server   # plain HTTP on 127.0.0.1:8443
docker build -t vrc-we-server:local .            # needs BuildKit (docker buildx)
```

You need Rust 1.95 or newer. To use your own image, set `image: vrc-we-server:local` in `compose.yml`.

## License

[PolyForm Perimeter 1.0.1](LICENSE) with [Additional Terms](ADDITIONAL_TERMS.md). You can fork the relay, change it and host it for anyone. You can't sell access to a vrc-WiredExpressions relay, or market one as a substitute for this one. If this summary and the license disagree, the license applies.

You also need to accept the [EULA](EULA.md) to run it. Third-party licenses are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). The image has all four files in `/usr/share/doc/vrc-we-server/`.

## Contributing

Contributions are welcome! Have a look at [CONTRIBUTING.md](CONTRIBUTING.md) first. If you find a vulnerability, please report it privately ([SECURITY.md](SECURITY.md)).

## Contact

oblivius (Livi)

- Discord: https://discord.gg/B9DRpBMd6U (feedback and questions are welcome)
- Email: projects@oblivius.dev

## AI transparency

vrc-WiredExpressions was created by a solo developer, who made every design, protocol, security, and graphical decision. Its code and icons were created in collaboration with AI tools, and are reviewed, tested, and maintained by the developer. Its localizations were co-written with AI assistance and peer-reviewed by speakers of each language.

The app does not generate AI content. Its voice triggers use machine-learning models that run locally on your device: audio and speech models analyze your microphone audio, and pronunciation models help work out how the phrases you type sound.
