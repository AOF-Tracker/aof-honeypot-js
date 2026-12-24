# AOF JavaScript honeypot for existing websites

[AOF Tracker](https://aoftracker.org/) · [Report API](https://aoftracker.org/docs#reports) · [Linux server](https://github.com/AOF-Tracker/aof-honeypot-go) · [Cloudflare decoy](https://github.com/AOF-Tracker/aof-honeypot-cloudflare)

Add a small same-origin script to **a website you already operate**. Your current application continues serving its pages. The script places an inactive link in a template and records whether a client follows it and a second, linked resource. The collector handles only `/_signals/`. No dashboard, third-party browser requests or API credentials are added to the page.

**Try it privately.** Set `AOF_MODE=shadow` before starting or deploying. This runs the complete detector with uploads disabled, even if a key is present. Without a key, events stay with your collector. See [what qualifies](#what-qualifies) before turning on sharing.

## Install on a Cloudflare site

[Register](https://aoftracker.org/#access), verify your email and wait for approval. Then log in and open [Honeypots](https://aoftracker.org/honeypot). Under **JavaScript embed**, select **Set up with Cloudflare** and choose the website.

Cloudflare asks you once to approve access. AOF Tracker uses that access to create the Worker, then revokes it and never stores it. There are two ways to add the sensor:

- **On every page, automatically.** A Worker on the whole site adds the tag to your HTML pages. Every visit counts toward your Workers plan, which is 100,000 requests a day on Free. Past the limit, or if the Worker fails, visitors get your site without the sensor.
- **With a script tag you add yourself.** The Worker handles only `/_signals/`. Choose this if another Worker already runs on the site.

The key, reporting and [framework identification](#framework-identification) are set up for you. To remove the sensor, delete its `aof-honeypot` Worker in Cloudflare, then its key on the Honeypots page.

## Set up by hand

Start on a staging site. Confirm that `/_signals/` is unused. Choose a collector and use the script tag it generates. **One Linux collector can serve [multiple websites](#multiple-websites-on-one-linux-collector)** with the same AOF Tracker API key.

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

The Worker needs no Go toolchain. For a local check, run `./quickstart.sh cloudflare` and request [the script](http://127.0.0.1:8787/_signals/v1.js). There is no homepage on the collector. Production accepts the exact HTTPS origin configured by the deployment script. A Durable Object expires each page after 30 minutes.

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
2. Include [the Nginx location](nginx.conf) inside the site's existing TLS server block. It routes only `/_signals/`, preserves the Host, replaces `X-Real-IP` with the connection address and drops cookies, site credentials and referrers.
3. Check the proxy configuration before reloading. Only trust the exact proxy IP. If there is another CDN in front, first configure Nginx to recover client addresses from trusted upstreams. Without `AOF_PROXY_IP` the collector uses the direct socket peer. A loopback proxy address is ineligible for upload.
4. For a persistent service run `./dist/aof-embed -origin https://www.example.org -listen 127.0.0.1:8791` under your supervisor. Use `make linux` for static AMD64 and ARM64 builds. Each origin keeps up to 4,096 pages in memory for up to 30 minutes. Restarting clears active pages.

### Multiple websites on one Linux collector

Run one process on a host that can receive requests from each site's reverse proxy. Give the quickstart every exact public origin, including the scheme and any nonstandard port. The same script tag works on all of them.

```sh
umask 077
export AOF_PROXY_IP=127.0.0.1
# Load one approved AOF_API_KEY on the server to enable uploads.
./quickstart.sh linux https://www.example.org https://shop.example.net > events.jsonl
```

For a service manager, use the compiled binary with a separate `-origin` flag for each website.

```sh
./dist/aof-embed -listen 127.0.0.1:8791 \
  -origin https://www.example.org \
  -origin https://shop.example.net
```

1. Include [nginx.conf](nginx.conf) in **each** TLS server block. Send only `/_signals/` to the same private address and preserve the original Host. Both examples assume one local Nginx proxy. Keep the collector private and have the proxy overwrite the client address. Configure one trusted upstream IP with `AOF_PROXY_IP`.
2. Insert the generated `dist/snippet.html` on each website. The browser uses that website's own `/_signals/v1.js`. No central browser endpoint or cross-origin access is needed.
3. Restart with the complete list when sites change. Use a distinct host and port combination per entry. Wildcards and duplicate hosts are rejected. List the apex and www separately only if they both serve pages and should count as separate sensors.

Each site has its own page state and links. A link from one site returns 404 on the other. Unknown hosts and mismatched origins receive 403. All sites share one upload queue and API key. If one IP triggers alerts on two sites, AOF Tracker counts two sensors and one reporter. Repeated alerts from one site in a ten-minute UTC window update the same sighting.

For live reporting the service automatically creates a private `sensor.key` under `$XDG_CONFIG_HOME/aof-embed/` (by default `~/.config/aof-embed/` on Linux). Persist that file across restarts. On read-only hosts, supply a stable random `AOF_SENSOR_SECRET` from your secret store instead. The server derives separate per-site, per-IP tokens locally. Only the tokens and public report fields reach AOF Tracker. Reordering origins and rotating the API key preserve sensor identity. Replacing the sensor secret or switching between single-site and multi-site mode changes it.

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

## Count sites on AOF Tracker

The [About page](https://aoftracker.org/about) counts each registered JS embed site once, including sites with no alerts. A live Linux collector with an API key registers the complete origin list on startup. Restarting with the same list keeps the count stable. Restarting with a shorter list removes the omitted sites. Include only the sites this collector serves.

The Cloudflare quickstart registers its configured site after a successful live deploy when you supply `AOF_API_KEY` to the deploy command. Keep the same Worker name and private configuration directory on redeploy. A deploy using only a previously stored Worker key cannot update the list from the local CLI.

The configuration request to `POST /api/v1/js-sites` sends private collector and site tokens. It carries no hostnames, page paths, visitor IPs or alert tokens. It creates no indicators. The server stores the latest list for each collector until replaced. An empty list retires the sites. The count measures configured sites, independent of uptime. Shadow mode, demos, dry runs and collectors without a key skip automatic registration.

Persist the private `aof-embed` configuration directory across upgrades and API key rotation. Linux uses `sensor.key` and the Cloudflare deployment tool uses `worker.key` under `$XDG_CONFIG_HOME/aof-embed/` (normally `~/.config/aof-embed/` on Linux). You can instead supply a stable random `AOF_SENSOR_SECRET`. Use a separate identity for each independent Linux collector sharing an account. Changing this secret creates a new identity.

## Report alerts to AOF Tracker

[Register](https://aoftracker.org/#access) with the honeypot source type, verify your email and [request API approval](https://aoftracker.org/#keys). After approval, generate a key. Load `AOF_API_KEY` from your server's secret manager before starting or deploying. The account controls the source classification.

Set `AOF_MODE=live` and supply `AOF_API_KEY` to publish qualifying alerts. A configured key defaults to live sharing when the mode is unset. Restart or redeploy to change modes. Shadow events stay local and never enter a replay queue. Check the active mode after a redeploy.

The server sends `POST https://aoftracker.org/api/v1/reports` with bearer authentication. Each observation includes the IP and its type, UTC observation time, detector score as confidence, framework `AOF` and tags `behavioral`, `hunt-only` and `aof-js`. It also carries the keyed hash described in [framework identification](#framework-identification). The report omits the host site, request path, cookies, user agent and submitted values. The IP itself is shared, so confirm that your deployment allows this before setting the key.

HTTP 202 confirms that AOF Tracker processed the batch. Valid reports publish immediately. Each sensor contributes one sighting per IP in each ten-minute UTC window. Repeat alerts extend the time range. New unique indicators may also appear in the public aoftracker.org VirusTotal collection and LevelBlue OTX pulse. Enable uploads only for observations you can share publicly.

On Cloudflare, a private token derived from the Durable Object namespace and the observed IP lets AOF Tracker distinguish deployments. The token varies by IP. Public records show the sensor type and counts. They omit the token and deployment identity.

For separate single-site Linux processes sharing an account, set a distinct random `AOF_SENSOR_SECRET` per installation. Generate it once with `openssl rand -hex 32` and keep it in the server’s secret store across restarts. Alert submissions include a per-IP token when this is set. Without this setting the service counts one sensor per reporter and implementation for each IP.

An authorized tester can reproduce this behavior. Verify the context in your own telemetry before taking action.

Delivery is best effort. The Go sender uses a bounded in-memory queue and batches up to 50 alerts. The Worker uses `waitUntil` for background delivery. Failures are logged without request bodies or keys. The sender pauses after HTTP 429. There is no durable retry queue. For HTTP 401, check the approved key and restart or redeploy after replacing it.

## What qualifies

The page response supplies an inactive JavaScript runtime and an unlinked resource. Each contains a different synthetic value. The browser never uses either one during normal use.

An alert needs **two kinds of evidence from one page and one address within ten minutes**. The client has to use a value it could only have learned by reading those resources, and it has to attack something.

| Reading | Attacking |
| --- | --- |
| Sent the token found in the runtime | Rewrote the token's header or claims |
| Sent the record ID found in the unlinked resource | Sent the token to an address it was not issued for |
| | Tried the operator-only export |
| | Sent an injection, traversal or similar payload |

A rewritten token shows both at once and qualifies in a single request.

| Observed behavior | Result |
| --- | --- |
| Page view, script download, HEAD or declared prefetch | No upload |
| Link or manifest traversal, or client error signals | Local context or review, at most 55 points |
| Attack payloads alone | Local review, 70 points |
| Use of an issued value alone | Local review, 75 points |
| Both kinds of evidence | Alert, 90 points. Can report in live mode. |

No value grants access, and the export always fails. A score is a triage weight, not a probability. A person testing the site by hand can also trigger an alert, so verify the context before taking action.

**Only requests to `/_signals/` are examined.** The collector looks for its own values in headers, the query string and the first 4 KB of the body. It never reads cookies or the referring page. Tokens that belong to your site are discarded before anything is stored. The page's own calls still carry no query or body, and any that do are refused.

**This sensor cannot see an agent that never touches it.** A client that attacks the rest of your site without loading the sensor produces no events here. Run a standalone decoy as well for broader coverage.

**Upgrading Nginx.** Reinstall the [location snippet](nginx.conf) on every participating site. It now accepts small request bodies and forwards an `Authorization` header only when it contains the decoy token. Your site's own credentials and cookies stay out of the collector. The site tag and proxy address stay as they are.

The [bundled address list](internal/site/crawlers.json) covers published [OpenAI](https://developers.openai.com/api/docs/bots), [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) and [Bing](https://www.bing.com/toolbox/bingbot.json) crawler ranges. To refresh a pinned installation run `python3 scripts/update-crawlers.py` and rebuild or redeploy. The list has a check date and can go stale. It does not identify every scanner. Requests never trigger an external IP lookup. Set `AOF_EXCLUDE_CIDRS` to a comma-separated list of trusted monitor or test networks to exclude from reporting.

The Worker also holds requests marked as verified bots by Cloudflare when that metadata is available. It skips marked Worker subrequests. Cloudflare secrets persist across deploys. Remove `AOF_EXCLUDE_CIDRS` with Wrangler when you no longer need a previously stored list.

### Reading events

Each JSON event has a `source` that groups one page view for up to 30 minutes. `reasons` lists the evidence and `techniques` names broad payload classes such as `sql_injection`. `outcome` is `token_accepted`, `evidence_incomplete`, `qualified`, `replay` or `suppressed`. Each kind of evidence is logged once per page, so retries cannot fill the log. Events never contain addresses, submitted values, paths or user agents.

## Framework identification

In live mode the Cloudflare sensor also sends a summary of the requests of a visitor who used a decoy, including up to 64 requests from just before it, to AOF Tracker's fingerprint service, which compares it with known frameworks. A report starts with the generic `AOF` label and gets a framework's name only when the match is **confirmed**. Most sources are never named.

| Sent | Never sent |
| --- | --- |
| Time, hostname, method and path | IP address |
| Header names, and the values of `User-Agent`, `Accept`, `Accept-Encoding`, `Accept-Language`, `Content-Type`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` | Query strings, cookies, credentials and every other header value |
| A hash of the TLS cipher list | Request and response bodies |

Each address is replaced by a keyed hash that only your API key can produce. The service deletes the summary within about an hour and keeps the name of a confirmed match. Set `AOF_FINGERPRINT_ENABLED=0` to turn this off. Alerts work the same without it. Shadow mode sends nothing. The Linux collector does not identify frameworks.

## Local demo and development

For a standalone test with Go and Make, run `./quickstart.sh demo`. Compare [an ordinary page](http://127.0.0.1:8791/plain), [the script integration](http://127.0.0.1:8791/) and [a server-rendered Go example](http://127.0.0.1:8791/server). Demo mode binds only to loopback. If port 8791 is occupied, use `AOF_ADDR=127.0.0.1:8792 ./quickstart.sh demo` and open the same paths on port 8792. The production collector serves no fixture pages.

The [Go example](cmd/aof-embed/main.go) also shows how to render per-page markup with `Collector.Markup()`. Use that alternative with the same collector instance and private, uncached HTML. Call `Sweep()` periodically. Use `NewReporting` for server-side submissions and call its shutdown function after stopping handlers.

Run `npm ci && make check` with Go, Node.js 24 and Chrome to check both collectors, page layout, the optional error signal, replay handling and intercepted uploads. Set `CHROME` to use another Chromium executable. To rebuild the minified script from [client.js](client.js), run `make client`. For a two-site loopback Nginx smoke test with Docker and a local `nginx:alpine` image, run `make build linux && sh tests/nginx.sh`.

The [Go license](GO-LICENSE) covers the Go runtime. The Worker uses [ipaddr.js](IPADDR-LICENSE). See [security reporting](SECURITY.md).
