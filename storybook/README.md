# SENTINEL Storybook Lab

An isolated frontend design workshop for SENTINEL's steel/cyan theme. All example records and numbers are illustrative. No backend or security scanning is included.

## Run locally

Use Node.js 24 (the tested runtime) and npm.

```sh
npm ci
npm run storybook
```

Open http://localhost:6006 and select **SENTINEL / Components** or **SENTINEL / Foundations**.

## Release check

```sh
npx playwright install chromium
npm run release:check
```

The release check builds Storybook then runs the seven isolated stories at 320, 390, 768 and 1280 px (28 cases). It checks rendered content, document overflow, browser page errors and automated axe WCAG 2.0/2.1 A/AA rules scoped to each story. The foundation stories also verify icon sizing, keyboard dismissal and focus return, reduced-motion preferences, and the sample interaction. It exits nonzero on any failure.

The test serves the static Storybook build on an ephemeral loopback-only port and blocks non-local browser requests. On a supported system, set the optional `CHROMIUM_EXECUTABLE` environment variable to an existing compatible Chromium executable if Playwright's bundled browser is unavailable. It does not require external accounts.

A passing result is a component-level release check, not a complete accessibility certification, screen-reader test or end-to-end test of the hosted app.

## Application integration

`qa/lovable-ui-fixes.patch` targets the separate Lovable Design Lab source at commit `34dd20ed0c6a048582e51b3d2bc89bd2b5e1009d`; it is not a patch for the legacy repository root. The tested local client-only mirror had 44 successful route/viewport layout checks. The hosted project needs the same changes applied and verified there before publication. The Storybook lab does not deploy or modify the existing application.
