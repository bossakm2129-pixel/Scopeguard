# ScopeGuard

A scope-aware bug bounty assistant. Paste a program's scope and rules, and ScopeGuard turns them into a structured policy, a guided testing workflow and a submission-ready report.

It is a workflow and compliance helper. **It does not scan, exploit or send any traffic to targets.**

![ScopeGuard policy view](docs/screenshot.png)

## Features

- **Policy parsing**: in-scope and out-of-scope assets, rules of engagement, excluded findings, rate limits
- **Scope checker**: default deny, exclusions beat inclusions, handles wildcards, paths and IPv4 CIDR ranges
- **Method classification**: Allowed, Allowed with conditions, Prohibited or Not stated
- **Guided hunt mode**: 13 steps from authorisation to submission
- **Test cards**: objective, asset, steps, evidence, stop conditions, policy clause
- **Tool catalogue**: 16 tools labelled passive or active, with rate-limited commands to copy
- **Report builder**: CVSS 3.1 calculator, duplicate checks, secret detection, Markdown and PDF export
- **Audit log**: scope checks, confirmations and exports, downloadable as CSV

## Requirements

| To do this | You need |
|---|---|
| Use the app | A modern browser (Chrome, Edge, Firefox or Safari) |
| Serve it on localhost (optional) | Python 3 |
| Run the tests (optional) | Node.js 18 or newer |

There is no build step, no `npm install`, no database and no API key.

## How to run

### Option 1: Double-click

1. Download or clone this repository.
2. Double-click `index.html`.

### Option 2: Local server

```bash
git clone https://github.com/bossakm2129-pixel/scopeguard.git
cd scopeguard
python3 -m http.server 8000 --bind 127.0.0.1
```

Open <http://127.0.0.1:8000>. On Windows, use `python` instead of `python3`.

### Option 3: GitHub Pages

1. In your repository, open **Settings > Pages**.
2. Under **Build and deployment**, choose **Deploy from a branch**.
3. Select `main` and `/ (root)`, then click **Save**.
4. After a minute or two, open `https://bossakm2129-pixel.github.io/scopeguard/`.

A Pages site is normally public. Availability for private repositories depends on your GitHub plan.

## How to use

A fictional example program is loaded on first open.

1. **Program**: paste the description, scope, rules and excluded findings (one item per line), or import a scope table. Click **Build policy**.
2. **Policy**: compare the result with the live program page. Answer any apex-domain question and confirm the conditions on conditional methods.
3. **Guided hunt**: complete step 1 to confirm authorisation.
4. **Scope check**: enter a host or URL. Only targets marked **Allowed** unlock active tests.
5. **Workflow** and **Tools**: read the test cards and copy commands. You run them yourself.
6. **Report**: write up the finding, confirm you verified it, then export to Markdown or PDF.

If you see real customer data or unexpected access, click **I saw real data: stop**.

### Try it in one minute

With the example program loaded, enter these on the **Scope check** tab:

| Target | Result | Why |
|---|---|---|
| `shop.northwind.example` | Allowed | Listed in scope |
| `shop.northwind.example/admin` | Blocked | Excluded path |
| `staging.northwind.example` | Needs review | Unclear whether the wildcard includes the apex |
| `evil-northwind.example` | Blocked | Not listed |

## Running the tests

```bash
npm test
```

This runs 65 checks against the scope matcher, policy classifier, rate-limit parser, table importer and CVSS calculator. No dependencies are needed.

## Project structure

```text
scopeguard/
├── index.html              The whole app: UI, policy parser, scope engine
├── tests/scope.test.js     Tests for the core logic
├── vendor/                 pdf-lib 1.17.1 (MIT), used for PDF export
├── docs/screenshot.png
├── package.json
├── CHANGELOG.md
├── CONTRIBUTING.md
└── SECURITY.md
```

## Privacy

There is no backend and no analytics. Program details, notes and reports are stored in your browser's `localStorage`. Clearing site data deletes them. Do not use a shared computer for private program details.

## Known limitations

- Rules are parsed by English keywords and can be misread. Always check against the live policy.
- Out-of-scope rules written as prose may need to be applied by you.
- Only IPv4 ranges are supported.
- One program at a time.
- The audit log is stored locally and is not tamper-proof.
- PDF export replaces non-Latin characters with `?`.
- Generated commands have not been run against live hosts. Check the flags against your installed tool versions.

## Disclaimer

Use ScopeGuard only for testing you are authorised to perform. An "Allowed" result is not legal advice or proof of permission. You are responsible for reading the program's policy and following it and the law.

## License

[MIT](LICENSE). The bundled pdf-lib is also MIT licensed; see `vendor/pdf-lib.LICENSE.md`.
