# Take-home exercise: supply-chain-scan

## Background — why this matters

Modern applications ship with hundreds of transitive npm dependencies. Attackers know this, and the **npm supply chain has become one of the highest-leverage targets in the industry**. A single compromised package pulled in five levels deep from your `package-lock.json` will happily run inside your CI, your developers' laptops and your production containers.

Recent, concrete examples:

- `axios` **(2024)** — one of the most downloaded HTTP clients on npm (~50M weekly downloads). Multiple CVEs (CSRF, SSRF, ReDoS) shipped inside patch-level bumps; teams that pinned an older minor version silently kept the vulnerability for months.
- `event-stream` **(2018)** — a maintainer handed the package over to an unknown contributor, who published a malicious version that stole Bitcoin wallet credentials from downstream apps. It shipped as a transitive dep of thousands of projects before anyone noticed.
- `ua-parser-js`**,** `coa`**,** `rc` **(2021)** — maintainer accounts hijacked and rigged with a cryptominer + credential stealer, pushed as fresh versions and pulled in via automatic patch upgrades.
- `xz-utils` **(2024)** — not npm, but the same pattern: a long game of social engineering ending in a backdoored release. It's the model for what's coming to npm.

What makes this hard is not that the vulnerability data doesn't exist — [osv.dev](https://osv.dev) aggregates GHSA, npm advisories, PyPA, Go and more — it's that **teams need to turn a lockfile into an actionable, deduped, human-readable report quickly**, without drowning the developer in noise. That is the tool you are going to build.

## The task

Build a small full-stack TypeScript application that:

1. Lets a user upload an npm `package-lock.json` from the browser.
2. Parses the lockfile and extracts every dependency (including transitives).
3. Uses the [osv.dev](https://osv.dev) API to determine which of those installed packages have known vulnerabilities. Read the docs (see the [osv.dev](#osvdev) section below) and choose the appropriate endpoints yourself.
4. Retrieves enough vulnerability detail to display severity, summary, aliases, references and fixed versions.
5. Maps each vulnerability back to the affected installed dependency.
6. Displays results and an overall summary in the UI.

## Functional requirements

- Upload a `package-lock.json` from the frontend.
- Parse package names and exact installed versions (support at minimum lockfile v2/v3 — the `packages` map).
- Query osv.dev for vulnerabilities affecting those installed versions (ecosystem `npm`). **Read the API docs and pick the right endpoints yourself** — see the [osv.dev](#osvdev) section below. Efficiency counts: a real lockfile has hundreds of dependencies, so think about what that means for the shape of your calls.
- Retrieve enough vulnerability detail to display severity, summary and remediation.
- Deduplicate: don't fetch the same vulnerability twice; don't render duplicate rows.
- For each installed dependency, show which vulnerabilities affect it.

## Non-functional requirements

- **TypeScript everywhere**, on both sides. Prefer real types over `any`; export the shared shapes.
- **Edge cases** — real users hand you broken inputs and real APIs fail in messy ways. Enumerate the failure modes yourself and handle them so the UI never white-screens and the backend never crashes.
- **Code hygiene** — sensible file layout, small focused modules, consistent formatting, no dead code.
- **Architecture** — organise the code so each concern lives in its own place and can be tested and changed independently.
  - Decide how to organise your code in proper directory structure to maximise maintainability, collaboration and separation of concerns
  - We don't care what you name the folders or how many layers you split it into. What we care about: a reader opens the repo and can answer _"where does X happen?"_ in about ten seconds, and any one of the concerns above could be swapped out (e.g. drop osv.dev for Snyk, swap Express for Fastify, replace the parser) without a rewrite.
- **Tests** — automated tests for the logic that most matters. You don't need 100% coverage; you do need to demonstrate you know where tests belong.
- **README** — describe the architecture, assumptions, trade-offs and any AI tools used.

We are **not** grading you on your choice of Node framework. Express, Fastify, Next.js API routes, Hono — anything reasonable is fine.

## Visual design guidance

The UI's job is to **surface important insights and telemetry to a human operator**, not to look like a marketing page. Think observability dashboard, not landing page:

- Lead with the counts that matter (total findings, criticals, affected packages).
- Make severity legible at a glance — colour + label, not colour alone.
- Group by affected dependency; let the operator drill in to individual CVEs.
- Show source data (installed version, fixed version, advisory ID with a link out) so the operator can trust the tool.
- Loading and error states should feel like they belong in the same product as the results view.

Use Tailwind. Don't spend time on a design system — spend it on information density and clarity.

## [osv.dev](http://osv.dev)

[osv.dev](https://osv.dev) is a free, open-source vulnerability database that aggregates advisories from GHSA, the npm advisory database, PyPA, Go, RustSec and many other ecosystems. It exposes a public REST API and a web UI. No auth or API key is required.

Key links:

- **Home / UI (useful for spot-checking a package by hand):** [https://osv.dev](https://osv.dev)
- **REST API reference:** [https://google.github.io/osv.dev/api/](https://google.github.io/osv.dev/api/)

Part of this exercise is **reading the API docs and choosing the right endpoints and payloads for the job**. We are deliberately not telling you which ones to use. As you're reading, think about:

- A lockfile has hundreds of dependencies. Which endpoint(s) let you handle that shape of workload well, and which would be a bad choice?
- The API can and will return errors, time out, or return partial results under load. What's your strategy for retries, timeouts, and partial failure?
- Rate limits exist. Behaving well as a client is part of the job.

We care more about **understanding why you picked what you picked** than about picking the same thing we would have.

## What we're evaluating

| Area             | What we look for                                                                                  |
| ---------------- | ------------------------------------------------------------------------------------------------- |
| Correctness      | Does it actually find real vulnerabilities in a real `package-lock.json`?                         |
| API usage        | Right osv.dev endpoints chosen for the job; efficient use; deduped; retries/timeouts sane         |
| Architecture     | Concerns separated on both sides; a reader can find any responsibility fast; layers are swappable |
| Types            | Real TypeScript, no `any` soup, shared shapes where useful                                        |
| Error handling   | Bad file, empty file, upstream down, partial failures — all handled gracefully on both ends       |
| Tests            | The pieces that would silently break in production have tests                                     |
| UX & information | The result view answers "should I be worried, and about what?" in under 5 seconds                 |
| Communication    | The README makes your choices, assumptions and trade-offs clear                                   |

## Getting started

```bash
git clone <this repo>
cd supply-chain-scan
npm install
npm run dev
```

- Frontend: [http://localhost:5008](http://localhost:5008)
- Backend: [http://localhost:3008](http://localhost:3008)
- The frontend dev server proxies `/api/*` to the backend (see `frontend/vite.config.ts`).

You've been given a **very** minimal scaffold — enough to get `npm run dev` working. Everything else (routes, services, parsers, components, tests) is yours to structure.

## AI tools

You are **encouraged** to use AI development tools (Claude, Copilot, Cursor, whatever you like). You remain responsible for **understanding, verifying and explaining** every line of code you submit. Expect to be asked, in the follow-up conversation, why something is written the way it is.

Please mention in the README which tools you used and roughly for what.

## Submission

- Push to a GitHub repo (public or shared with us).
- Include the README described above.
- If you didn't finish something, say so in the README.

## Time expectation

Aim for **~4–8 focused hours**. If you find yourself well past that, stop, tidy up, and tell us in the README what you'd do next.

Good luck — have fun with it.
