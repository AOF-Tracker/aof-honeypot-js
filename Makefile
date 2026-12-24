FLAGS = -trimpath -ldflags="-s -w"
.PHONY: build linux test check worker client container
test:
	go vet ./...
	go test -race ./...
build:
	mkdir -p dist
	CGO_ENABLED=0 go build $(FLAGS) -o dist/aof-embed ./cmd/aof-embed
	dist/aof-embed -tag > dist/snippet.html
linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(FLAGS) -o dist/aof-embed-linux-amd64 ./cmd/aof-embed
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(FLAGS) -o dist/aof-embed-linux-arm64 ./cmd/aof-embed
client:
	./node_modules/.bin/esbuild client.js --minify --target=es2020 --outfile=client.min.js
worker:
	node scripts/tag.mjs
check: test build
	node tests/browser.mjs
	cp dist/snippet.html dist/linux-snippet.html
	node scripts/tag.mjs
	cmp dist/linux-snippet.html dist/snippet.html
	node --test tests/tracker.test.mjs tests/fingerprint.test.mjs tests/memory.test.mjs tests/evidence.test.mjs
	WRANGLER_SEND_METRICS=false ./node_modules/.bin/wrangler deploy --dry-run --outdir dist/worker
	node tests/decisions.mjs
	node tests/site.mjs
