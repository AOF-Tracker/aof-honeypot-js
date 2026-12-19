# AOF JavaScript honeypot for existing websites

[AOF Tracker](https://aoftracker.org/) · [Report API](https://aoftracker.org/docs#reports) · [Go server](https://github.com/AOF-Tracker/aof-honeypot-go) · [Cloudflare decoy](https://github.com/AOF-Tracker/aof-honeypot-cloudflare)

Add a small same-origin script to **a website you already operate**. Your current application continues serving its pages. The script places an inactive link in a template and records whether a client follows it and a second, linked resource. The collector handles only `/_signals/`. No dashboard, third-party browser requests or API credentials are added to the page.

## Quickstart for your site

Start on a staging site. Confirm that `/_signals/` is unused. Pick **one** collector per origin and use the script tag it generates.

```sh
git clone https://github.com/AOF-Tracker/aof-honeypot-js.git
cd aof-honeypot-js
```

| Your setup | Collector | Quickstart |
| --- | --- | --- |
| Site already proxied by Cloudflare | [Worker and Durable Objects](#cloudflare-deployment) | `./quickstart.sh plan www.example.org` |
| Site with a Linux reverse proxy | [Go service behind Nginx](#linux-deployment) | `./quickstart.sh linux https://www.example.org` |

Both modes serve the same JavaScript and generate `dist/snippet.html`. Set `AOF_API_KEY` **only on the server** before deploying to enable automatic [alert submissions](#report-alerts-to-aof-tracker). Leave it unset while testing.

### Cloudflare deployment

Use Node.js 24, npm and an account with Workers and SQLite-backed Durable Objects. Choose a proxied hostname you control. Only the route `www.example.org/_signals/*` goes to this Worker. Check existing routes for conflicts. The rest of your pages keep their current handlers. Change the Worker name in [wrangler.toml](wrangler.toml) if it is already in use. Use a separate Worker name for each installation.

The script installs the locked tools. The plan command builds a dry run. Replace the example hostname with your own before the live command. Pass just the hostname, without a scheme, path or wildcard.

```sh
# Load AOF_API_KEY from your secret manager to enable reporting.
./quickstart.sh plan www.example.org
./node_modules/.bin/wrangler login
./node_modules/.bin/wrangler whoami
# Live deployment
./quickstart.sh deploy www.example.org
```

The deploy command passes server secrets through a temporary private file to [Wrangler](https://developers.cloudflare.com/workers/configuration/secrets/). Keep credentials out of `wrangler.toml`. Omitting an existing secret on redeploy retains it. To disable uploads, remove `AOF_API_KEY` with `./node_modules/.bin/wrangler secret delete AOF_API_KEY` and remove it from your deployment environment.

Use `./node_modules/.bin/wrangler tail` to check events. The Worker uses [CF-Connecting-IP](https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-connecting-ip) on direct requests and skips reports on marked Worker subrequests. Limit traffic at the edge, monitor Durable Object usage and set appropriate retention for provider logs. The local tests cannot measure your production costs.

The Worker needs no Go toolchain. For a local check, run `./quickstart.sh cloudflare` and request [the script](http://127.0.0.1:8787/_signals/v1.js). There is no homepage on the collector. Production accepts the exact HTTPS origin configured by the deployment script. A Durable Object expires each page after ten minutes.

### Linux deployment

Use Go 1.25+ and Make. The browser bundle is included, so this path needs no Node.js. Replace the example with your exact public origin, including a nonstandard port if present, without a trailing slash.

```sh
umask 077
# For a trusted Nginx instance on this host
export AOF_PROXY_IP=127.0.0.1
# Load AOF_API_KEY from your secret manager to enable reporting.
./quickstart.sh linux https://www.example.org > events.jsonl
```

1. Run the service as an unprivileged user. It listens on `127.0.0.1:8791` by default. Change `AOF_ADDR` only if needed and match the upstream in [nginx.conf](nginx.conf).
2. Include [the Nginx location](nginx.conf) inside the site's existing TLS server block. It routes only `/_signals/`, preserves the Host, replaces `X-Real-IP` with the connection address and drops cookies, credentials and referrers.
3. Check the proxy configuration before reloading. Only trust the exact proxy IP. If there is another CDN in front, first configure Nginx to recover client addresses from trusted upstreams. Without `AOF_PROXY_IP` the collector uses the direct socket peer. A loopback proxy address is ineligible for upload.
4. For a persistent service run `./dist/aof-embed -origin https://www.example.org -listen 127.0.0.1:8791` under your supervisor. Use `make linux` for static AMD64 and ARM64 builds. Use one collector per origin. State is in memory for up to ten minutes or 4,096 pages and resets on restart.

### Insert the tag

Run `cat dist/snippet.html` and paste the complete generated tag once before `</body>` in your shared site template. Keep the integrity digest. This example shows where the generated line belongs.

```html
  <footer>Existing site footer</footer>
  <!-- Paste the line from dist/snippet.html here -->
</body>
```

- The generated tag loads `/_signals/v1.js` with `defer`. Update the collector and tag together. Bypass CDN rewriting and stale caches for this prefix. Use your existing CSP nonce if required, and allow same-origin scripts and fetch requests.
- Remove `data-errors` from the tag for link-only detection. With it present, six distinct same-origin fetch or XHR paths returning 404 within the first minute can trigger one unverified review. Browser support varies. The script compares paths in page memory and sends no paths or response bodies.
- Verify that the script loads with HTTP 200. A visible page produces a `view` event at score 0. The first trusted interaction can add `activity` at 0. Confirm the site still works when the collector is unreachable.
- To roll back, remove the tag first. Then detach the Worker route or remove the Nginx location and stop the service.

## Report alerts to AOF Tracker

[Register](https://aoftracker.org/#access) with the honeypot source type, verify your email and [request API approval](https://aoftracker.org/#keys). After approval, generate a key. Load `AOF_API_KEY` from your server's secret manager before starting or deploying. The account controls the source classification.

**A configured key enables submission by default.** With no key, a fresh installation only logs events. Demo mode always disables uploads. The browser never receives the key. When a page first reaches **alert** (60 points), the server submits the public source IP for [immediate publication](https://aoftracker.org/docs#reports). Both linked requests must come from the same public IP. Visits, reviews, loopback, private and documentation addresses do not qualify.

The server sends `POST https://aoftracker.org/api/v1/reports` with bearer authentication. Each observation includes the IP and its type, UTC observation time, detector score as confidence, generic framework `AOF` and tags `behavioral`, `hunt-only` and `aof-js`. The payload omits the host site, request path, cookies, user agent, product claims and visitor identifiers. The IP itself is shared, so confirm that your deployment allows this before setting the key.

HTTP 202 confirms that AOF Tracker processed the batch. Valid reports publish immediately. Each sensor contributes one sighting per IP in each ten-minute UTC window. Repeat alerts extend the time range. New unique indicators may also appear in the public aoftracker.org VirusTotal collection. Enable uploads only for observations you can share publicly.

On Cloudflare, a private token derived from the Durable Object namespace and the observed IP lets AOF Tracker distinguish deployments. The token varies by IP. Public records show the sensor type and counts. They omit the token and deployment identity.

On Linux, set a separate random `AOF_SENSOR_SECRET` per installation when multiple sensors share a reporter account. Generate it once with `openssl rand -hex 32` and keep it in the server’s secret store across restarts. The collector sends only a per-IP token. Without this setting the service counts one sensor per reporter and implementation for each IP.

A match can come from a crawler or shared address. Check it against your own telemetry before taking action.

Delivery is best effort. The Go sender uses a bounded in-memory queue and batches up to 50 alerts. The Worker uses `waitUntil` for background delivery. Failures are logged without request bodies or keys. The sender pauses after HTTP 429. There is no durable retry queue. For HTTP 401, check the approved key and restart or redeploy after replacing it.

## Interpreting the evidence

| Event | Effect |
| --- | --- |
| Page visible or first trusted interaction | Context only, 0 points. |
| Optional browser error threshold | Review, 30 points. Cannot add to link scores. |
| First retrieval of the inactive link | Review, 35 points. |
| Linked manifest within 60 seconds | Another 35 points. Combined score 70 produces an alert. |
| Repeated retrieval, HEAD or declared prefetch | No additional evidence. |

The script records no form values, key names, pointer coordinates or page contents. It uses same-origin calls without credentials or referrers for event delivery. Static script requests can still carry normal site cookies to your edge. Keep provider logs private. The page identifier is random, and the collector compares temporary address digests when reporting is enabled. An automated preview can cause an alert. Clients that never execute the script may remain invisible.

## Local demo and development

For a standalone test with Go and Make, run `./quickstart.sh demo`. Compare [an ordinary page](http://127.0.0.1:8791/plain), [the script integration](http://127.0.0.1:8791/) and [a server-rendered Go example](http://127.0.0.1:8791/server). Demo mode binds only to loopback. If port 8791 is occupied, use `AOF_ADDR=127.0.0.1:8792 ./quickstart.sh demo` and open the same paths on port 8792. The production collector serves no fixture pages.

The [Go example](cmd/aof-embed/main.go) also shows how to render per-page markup with `Collector.Markup()`. Use that alternative with the same collector instance and private, uncached HTML. Call `Sweep()` periodically. Use `NewReporting` for server-side submissions and call its shutdown function after stopping handlers.

Run `npm ci && make check` with Go, Node.js 24 and Chrome to check both collectors, page layout, the optional error signal, replay handling and intercepted uploads. Set `CHROME` to use another Chromium executable. To rebuild the minified script from [client.js](client.js), run `make client`. For a loopback Nginx smoke test with Docker and a local `nginx:alpine` image, run `make build linux && sh tests/nginx.sh`.

The [Go license](GO-LICENSE) covers the Go runtime. The Worker uses [ipaddr.js](IPADDR-LICENSE). See [security reporting](SECURITY.md).
