# design/

Shared design tokens, logomark, and font fetcher for Ragewarden.

- `colors_and_type.css` — CSS custom properties and `@font-face` rules, copied by `ragemanifest/build.mjs` into `dist/<target>/popup/tokens.css` (shared by `popup/index.html`, `tap.html`, and `onboarding.js`).
- `fetch-fonts.sh` — populates untracked `fonts/` (Source Serif 4 variable woff2) for local builds.
- `assets/logomark.svg` — vector mark source.
