# Fixtures

Sample `package-lock.json` files for developing and testing your scanner without hunting down real projects.

## Files

### `small-vulnerable.package-lock.json`

A hand-crafted lockfile-v3 with **15 direct dependencies**, several of which were pinned at versions that have known GHSA advisories at the time of shipping. Use this as your primary happy-path fixture — it should surface real findings against `osv.dev` and it's small enough to reason about by hand.

The pinned-old packages include (non-exhaustive):

- `axios@0.21.1`
- `lodash@4.17.11`
- `minimist@1.2.5`
- `node-fetch@2.6.6`
- `follow-redirects@1.14.7`
- `ansi-regex@3.0.0`
- `glob-parent@5.1.1`
- `json-schema@0.2.3`
- `y18n@4.0.0`
- `qs@6.7.0`

The exact number of vulnerabilities OSV returns may drift over time (advisories are added, disputed, or withdrawn). Your job is to render the current state — not to match a target number.

Notes:

- Written in **lockfile v3** shape (`packages` map keyed by install path).
- `integrity` fields are omitted; `resolved` is nominal. You don't need to run `npm install` against this file.
- Includes a mix of vulnerable and clean packages so your UI has to render both categories.

### `empty.package-lock.json`

A minimal but valid lockfile v3 with **no dependencies** — only the root `""` entry. Use this to exercise the empty-state UI: "scanned 0 packages, no findings".

### `malformed.package-lock.json`

A file that **parses as valid JSON** but is **not a lockfile** — it looks more like a `package.json`, and it's missing the `lockfileVersion` and `packages` fields your parser depends on. Use this to exercise the "wrong file shape" error path.

If you want to test **invalid JSON** as well, just upload any non-JSON file (a random image, a README, whatever). Your parser should surface a clear error, not white-screen or 500.

## Suggested usage

```bash
# with a running backend on localhost:3000 (adjust the endpoint to whatever you wire up)
curl -X POST \
  -H "Content-Type: application/json" \
  --data-binary @fixtures/small-vulnerable.package-lock.json \
  http://localhost:3000/api/scan

curl -X POST \
  -H "Content-Type: application/json" \
  --data-binary @fixtures/empty.package-lock.json \
  http://localhost:3000/api/scan

curl -X POST \
  -H "Content-Type: application/json" \
  --data-binary @fixtures/malformed.package-lock.json \
  http://localhost:3000/api/scan
```

You can of course also drag-and-drop these into the frontend once you've built the upload UI.
