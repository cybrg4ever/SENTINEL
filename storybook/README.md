# SENTINEL Storybook Lab

An isolated frontend design workshop for SENTINEL's existing steel/cyan theme. All example records and numbers are illustrative. No network requests, backends or security scanning are included.

## Run locally

```sh
npm ci
npm run storybook
```

Open `http://localhost:6006` and select `SENTINEL / Components`.

```sh
npm run build-storybook
npx playwright install chromium
npx vitest run
```

The Storybook build was verified. Browser binaries could not be downloaded in the setup environment, so browser-based tests have not yet been run.
