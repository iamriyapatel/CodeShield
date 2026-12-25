# CodeShield 🛡️

CodeShield finds security risks in JavaScript and TypeScript. The scanner runs
in your browser as WebAssembly, so your code is not uploaded.

## Features

- Parses code with Tree-sitter instead of matching text line by line
- Detects hardcoded secrets, dynamic code execution, command injection, SQL
  injection and unsafe HTML rendering
- Follows imports, aliases and simple constants within a file
- Masks secrets and comments in the evidence it shows
- Says when part of the code could not be checked
- Shows findings with remediation guidance and a 3D threat map
- Offers optional AI guidance, sent only when you press the button

## Privacy

| Question | Answer |
| --- | --- |
| Where is code processed? | In a Web Worker in your browser tab |
| What does a scan send? | Nothing. It also works with the network off once the page has loaded |
| What enforces that? | A Content Security Policy that blocks all requests from the worker |
| What does AI guidance send? | Rule IDs and counts, such as `{"ruleId":"CS003","count":2}`. The page shows the exact request first. The server passes rule titles and counts to CrowLLM |
| Is anything saved? | CodeShield saves nothing. Code stays in the tab's memory until you close or reload it |
| What does the host see? | Normal web request details, such as your IP address, when the page loads |

This does not protect against a compromised browser, extension or deployment of
the site itself.

The policy headers are set in `vercel.json`. On another host, set the same
headers: without them, the worker's network block is not enforced.

## How it works

- `frontend/src/scanner/engine.ts`: parses the source and builds the report, with no I/O
- `frontend/src/scanner/rules.ts`: the detection rules
- `frontend/src/scanner/model.ts`: imports, constants and other facts the rules share
- `frontend/src/scanner/worker.ts`, `client.ts`: the worker and its 10-second limit
- `api/llm.ts`: the optional AI endpoint

`backend/` holds the original Fastify server and its text-matching scanner. The
website does not use it. Do not deploy it: it accepts source code from any origin.

## Run locally

```sh
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The dev server does not run `/api/llm` or apply
the security headers.

## Optional AI guidance

Set both of these in the Vercel project settings, never as `VITE_*` variables,
then redeploy:

```text
CROWLLM_API_KEY=...
CROWLLM_MODEL=first-model-id,backup-model-id
```

`CROWLLM_MODEL` takes one or more model IDs from
[CrowLLM](https://crowllm.com/models), tried in order. No model is set in code.

The endpoint's rate limit is kept in memory per server instance, so also set a
spending limit on the key.

## Testing

```sh
cd frontend
npm test              # rules, masking, hostile input, AI endpoint (Node 22.18+)
npm run build
npm run test:browser  # needs Chrome; checks that scans send nothing
```

## Current limits

- JavaScript and TypeScript only, one pasted file at a time, up to 512 KB
- Values are not followed across functions or files
- Not detected yet: `spawn` with `shell: true`, SQL built up with `+=`, and
  missing CSRF protection or authorization checks

## Security note

CodeShield produces heuristic indicators for human review; it does not prove
that a vulnerability is exploitable. Only analyze code you own or have explicit
permission to inspect, and never commit real credentials or secrets.

## Roadmap

- File and folder upload support
- Finding detail drawer with source highlighting
- JSON and HTML security reports
- Scan comparison using a file the user keeps
- Python analysis support
- Rule configuration and suppression workflow
