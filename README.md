# supply-chain-scan

A monorepo scaffold for a full-stack TypeScript take-home exercise. The task is described in [`BRIEF.md`](./BRIEF.md).

## Structure

```
supply-chain-scan/
├── frontend/   React + Vite + TypeScript + Tailwind
├── backend/    Node.js + TypeScript
└── package.json  npm workspaces root
```

## Prerequisites

- Node.js 20+
- npm 10+

## Getting started

```bash
# from the repo root
npm install
npm run dev
```

`npm run dev` starts both the frontend (Vite) and the backend in parallel. See each workspace's `package.json` for individual scripts.

- Frontend dev server: http://localhost:5008
- Backend dev server: http://localhost:3008

## Scripts (root)

| Script          | What it does                                  |
| --------------- | --------------------------------------------- |
| `npm run dev`   | Runs frontend and backend dev servers         |
| `npm run build` | Builds both workspaces                        |
| `npm run test`  | Runs tests in any workspace that defines them |

## What you need to build

See [`BRIEF.md`](./BRIEF.md).
