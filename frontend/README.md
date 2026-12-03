# CloudLog Lens Frontend

Shared React + TypeScript + Vite web interface for CloudLog Lens (M5 Web MVP).

## Features

- **Overview**: Workspace metrics (`Total log events`, `Security findings`, `Analysis jobs`, `Completed jobs`), severity breakdown chart, recent jobs table, and log import form (`Apache Combined`, `Nginx Combined`, `JSON Lines`).
- **Analysis jobs**: Job history table and selected job detail panel (`Input records`, `Parsed events`, `Findings`, `Skipped / issues`).
- **Findings**: Explainable detection cards with severity badges, rule IDs, thresholds, observed counts, evidence counts, severity filtering, and search.
- **Event explorer**: Per-job normalized event table with search filtering.

## Development & validation

```bash
npm install
npm run dev        # Starts Vite dev server on http://127.0.0.1:5173 (proxies /api -> 127.0.0.1:8001)
npm run typecheck  # TypeScript check (tsc --noEmit)
npm run build      # Production build (tsc -b && vite build)
```

> Note: No standalone frontend unit test script is currently configured in `package.json`. End-to-end UI verification is performed via Playwright against the running backend and frontend.
