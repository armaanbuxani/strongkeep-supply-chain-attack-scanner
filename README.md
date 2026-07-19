# supply-chain-scan

A full-stack TypeScript application that scans an npm `package-lock.json` for known vulnerabilities. It extracts every installed package version, including transitive dependencies, checks those exact versions against [OSV](https://osv.dev), and presents a deduplicated report grouped by affected dependency.

The result view is designed to answer the main questions quickly: how many findings were discovered, how severe they are, which installed packages are affected, and what version should be used to remediate each issue.

## Getting started

### Prerequisites

- Node.js 20.19+ or 22.12+
- npm 10+

### Install and run

From the repository root:

```bash
npm install
npm run dev
```

This starts both workspaces:

- Frontend: http://localhost:5008
- Backend: http://localhost:3008

The Vite development server proxies `/api/*` requests to the backend.

### Try the supplied fixtures

Open the frontend and upload one of the files in `fixtures/`:

- `small-vulnerable.package-lock.json` exercises the normal scan flow with a mix of vulnerable and clean packages.
- `empty.package-lock.json` exercises the valid empty state.
- `malformed.package-lock.json` exercises invalid lockfile handling.

OSV is a live vulnerability database, so the exact findings returned by the vulnerable fixture may change over time.

### Useful commands

| Command | Purpose |
| --- | --- |
| `npm run dev` | Run the frontend and backend development servers |
| `npm test` | Run the automated tests |
| `npm run build` | Type-check and build both applications |

## Architecture

The repository is an npm workspace with separate frontend, backend, and shared packages.

```text
Browser upload
    ↓
Frontend file checks and file reading
    ↓
POST /api/scan
    ↓
Lockfile parser
    ↓
Scan service
    ├── batched OSV discovery
    ├── deduplicated advisory-detail requests
    ├── advisory grouping and normalization
    └── dependency mapping and summary calculation
    ↓
Shared typed response
    ↓
Dependency-grouped results UI
```

### Repository structure

```text
frontend/
  src/api/             Request handling and runtime response validation
  src/components/      Upload, summary, dependency, and finding views
  src/utils/           Presentation and sorting helpers

backend/
  src/routes/          HTTP validation and response handling
  src/parsers/         package-lock.json parsing
  src/clients/         OSV requests, retries, pagination, and validation
  src/services/        Scan orchestration and dependency mapping
  src/vulnerabilities/ Severity, grouping, fixed-version, and remediation logic
  tests/               Tests for the backend logic that drives scan correctness

shared/
  src/                 API and domain types shared across both applications

fixtures/              Sample lockfiles for manual testing
```

The frontend reads the selected file in the browser, performs immediate checks for file type, size, emptiness, and valid JSON, and then sends the contents to the backend as plain text. It also validates the returned JSON at runtime before rendering it. TypeScript types alone cannot make external data trustworthy, so this validation protects the UI from malformed or unexpected responses.

The backend repeats all security-relevant validation because browser checks can be bypassed. The route handles HTTP concerns, the parser handles the lockfile shape, the OSV client owns upstream communication, and the scan service coordinates the full workflow. Shared types keep the frontend and backend contract in one place.

The parser supports npm lockfile versions 2 and 3 through the `packages` map. Package names are derived from their `node_modules` paths, including scoped and nested packages. Identical `name@version` entries are queried once while all installation paths are preserved. Different installed versions of the same package remain separate because they may have different vulnerability results.

## OSV API decisions

The scanner uses two OSV endpoints:

1. `POST /v1/querybatch` discovers vulnerabilities for multiple exact npm package/version pairs in one request.
2. `GET /v1/vulns/{id}` retrieves the full advisory details needed by the UI, including severity data, aliases, references, affected ranges, and remediation information.

A real lockfile can contain hundreds of dependencies, so sending one discovery request per package would create unnecessary latency and load. Dependencies are therefore submitted in batches of 100. The results are mapped back to the original queries by index, and query-specific pagination tokens are followed when OSV returns additional results.

The batch response provides advisory identifiers rather than every detail needed for display. Those identifiers are deduplicated before detail requests are made, and detail requests are limited to five concurrent calls. This avoids repeatedly fetching the same advisory when it affects several installed dependencies.

The default upstream reliability settings are:

- 8-second timeout per OSV request
- Two retry delays: 250 ms and 750 ms, with jitter
- Retries for network failures, timeouts, HTTP 408, HTTP 429, and temporary 5xx responses
- A safety limit of 25 pagination requests for a query

Permanent client errors and malformed OSV responses are not retried blindly.

### Deduplication and remediation

OSV can contain separate records for identifiers that describe the same underlying issue, such as a GHSA and CVE connected through aliases. These records are grouped into one logical finding so the UI does not render duplicate rows.

Alias-linked records may contain different historical fixed boundaries. The scanner does not present every boundary as an equally safe upgrade. It checks comparable npm semantic-version ranges and selects the earliest candidate that is unaffected by every comparable record in the group. That version is shown as the recommended fixed version, while source-specific fixed boundaries remain available under technical details.

When the records cannot be compared safely, the application returns no single recommendation rather than guessing.

Severity is derived from supported CVSS v2, v3, and v4 vectors using a CVSS parsing library. If more than one valid vector is available, the strongest valid score is used. Invalid or unsupported vectors do not fail the scan; the severity falls back to `unknown`.

## Error handling

The application is designed to return a clear error or warning instead of crashing or leaving the UI in a broken state.

Upload and lockfile handling covers:

- No file name or an invalid file name
- Non-JSON files
- Empty files
- Files larger than 10 MB
- Invalid JSON
- JSON that is not a valid supported lockfile
- Unsupported lockfile versions
- A missing `packages` map
- Individual package entries with missing or invalid data
- Valid lockfiles with no external dependencies

Malformed individual package entries are skipped where possible and returned as warnings, allowing the rest of the lockfile to be scanned.

OSV handling covers:

- Network failures and timeouts
- Rate limiting and temporary upstream errors
- Invalid JSON or malformed response shapes
- Incorrect batch result counts
- Pagination
- Failed dependency batches
- Failed advisory-detail requests
- Complete upstream unavailability

A failed batch does not discard successful batches. The unchecked dependencies are counted, a warning is returned, and the scan is marked `partial`. If one advisory detail request fails, its identifier is still shown and the successful details remain available. The request only fails completely when OSV is unable to check any dependency.

## Testing

The automated tests focus on logic that could silently produce an incorrect security report.

The backend currently has 41 tests across six test files covering:

- Lockfile v2 and v3 parsing
- Direct, scoped, and nested transitive dependencies
- Duplicate package versions and multiple installation paths
- Local workspace and linked-package exclusions
- Invalid inputs and partially malformed package entries
- Correct OSV batch payloads and index mapping
- Different installed versions of the same package
- Pagination and advisory-ID deduplication
- Retry, timeout, malformed-response, and partial-failure behavior
- Deduplicated advisory-detail retrieval
- CVSS parsing and severity selection
- Package-specific affected ranges and fixed-version extraction
- Alias-linked advisory grouping
- Conservative remediation, including the regression case where `4.17.21` and `4.18.0` must recommend only `4.18.0`
- Dependency mapping, summary counts, unavailable details, and partial scans

Run the tests with:

```bash
npm test
```

Type-check and build both applications with:

```bash
npm run build
```

The supplied fixtures were also used for manual browser testing of the upload flow, empty state, error state, summaries, grouped findings, technical details, and remediation display.

## Assumptions

- The minimum supported npm lockfile formats are versions 2 and 3.
- The lockfile `packages` map is the source of installed dependency information.
- Vulnerability queries use the npm ecosystem and exact installed versions.
- The root package entry is not treated as an installed dependency.
- Local workspace and link entries outside normal `node_modules` installations are not queried as external npm packages.
- Identical package names and versions are queried once, while their installation paths are retained.
- Different installed versions of the same package are scanned and displayed separately.
- Uploads are limited to 10 MB and are processed in memory.
- OSV is a live external service, so results can change as advisories are added, updated, disputed, or withdrawn.

## Trade-offs and limitations

### Lockfile v1 is not supported

The exercise requires support for at least versions 2 and 3, so the implementation focuses on the `packages` map instead of maintaining a second parser for the older dependency-tree format.

### No persistent cache

Scan results and advisory details are not stored between requests. A production service could cache package/version queries and advisory records to reduce repeated OSV traffic.

### In-memory request processing

The 10 MB upload limit makes in-memory processing reasonable for this exercise. A service accepting much larger lockfiles could stream uploads or move scans to a background queue.

### Remediation is intentionally conservative

A recommended version is returned only when the relevant npm ranges use comparable semantic versions. Complex or non-semantic version schemes may therefore show no single recommended fixed version rather than a potentially unsafe answer.

### Automated UI coverage is limited

The automated suite currently concentrates on the backend and vulnerability logic, where a silent failure could produce an incorrect security result. The frontend has been manually tested with the supplied fixtures. With more time, I would add component-level tests for loading, error, partial-result, sorting, and remediation states, along with HTTP-level integration tests for the scan route.

## AI tools used

I used OpenAI Codex as an engineering assistant throughout the exercise. I used it to discuss implementation options, review the OSV API strategy, identify edge cases, suggest focused tests, inspect code for correctness and maintainability, and help investigate bugs during manual testing.

I treated Codex as a collaborator rather than a source of truth. I decided which suggestions to use, reviewed and edited the resulting code, checked the behavior against the assignment and OSV data model, and ran the test suite, production build, and supplied fixtures myself. I own the implementation and can explain the code, architecture, and trade-offs in detail.