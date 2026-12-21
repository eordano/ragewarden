# Ragewarden — Figma Design Extraction

Pixel-verified standalone HTML boards and JSON token exports for all three Ragewarden surfaces (`ragemanifest`, `ragedroid`, `rageterm`) in **Light & Dark** themes.

## Outputs

| File | Contents | Verification |
|---|---|---|
| `index.html` | Hub linking all boards & token exports | — |
| `tokens.html` | Light/Dark palette, folder colors, type scale, spacing, radii, and 27 extension SVG icons | Base64-inlined `Source Serif 4` WOFF2 |
| `ragemanifest.html` | 58 artboards: live-captured popup (`400×600`), expanded tab (`840×720`), tap consent window, onboarding wizard, and in-page autofill chip/picker | Strict balanced-brace CSS scoping + automated Chromium pixel-diff against standalone live captures (`maxDiff <= 0.25%`) |
| `ragedroid.html` | 54 pixel-exact real Jetpack Compose renders (`411×891 dp @ 2× Retina`, Light & Dark) | Rendered directly by Robolectric + Compose via Roborazzi (`FigmaBoardSnapshots.kt`) into `shots/ragedroid/` |
| `ragedroid-editable.html` | 62 editable Auto Layout HTML/CSS artboards (`411×891 dp`, Light & Dark) | Built from `Color.kt`, `Type.kt`, `strings.xml`, and real QR SVGs |
| `rageterm.html` | 12 artboards (`80×24` terminal, Light & Dark) | Cell-exact `ratatui::backend::TestBackend` buffer exported from `rageterm/src/tui.rs` (`rageterm-frames.json`) |
| `tokens.json` | W3C DTCG Design Tokens JSON | Parsed directly from `design/colors_and_type.css` and `Color.kt` |
| `figma-variables.json` | Figma Variables JSON (Light/Dark + Scale collections) | Direct 1:1 mirror of `tokens.json` |

## Re-extracting (run on a build host)

1. Populate `Source Serif 4` WOFF2 files (e.g. via `design/fetch-fonts.sh` or `RW_FONTS_DIR`).
2. Export cell-exact `rageterm` 80×24 frames:
   ```bash
   RAGETERM_FIGMA_OUT=projects/ragewarden/design/figma/rageterm-frames.json \
     cargo test -p rageterm --bin rageterm export_figma_tui_frames -- --ignored --nocapture
   ```
3. Record real Jetpack Compose Light & Dark snapshots via Roborazzi:
   ```bash
   FIGMA_EXPORT=1 FIGMA_ANDROID_SHOTS=projects/ragewarden/design/figma/shots/ragedroid \
     gradle -p projects/ragewarden/ragedroid :app:recordRoborazziStandardDebug \
     --tests ragewarden.ragedroid.FigmaBoardSnapshots
   ```
4. Extract all boards and run the `ragemanifest` pixel-diff gate:
   ```bash
   RW_FONTS_DIR=/path/to/fonts node projects/ragewarden/design/figma/extract.mjs
   ```

## Importing into Figma

1. Serve the design directory locally:
   ```bash
   cd projects/ragewarden/design && python3 -m http.server 8765
   ```
2. Open `http://localhost:8765/figma/index.html` or import each board (`tokens.html`, `ragemanifest.html`, `ragedroid.html`, `ragedroid-editable.html`, `rageterm.html`) into its own Figma page via the **html.to.design** plugin.
3. Import `tokens.json` (Tokens Studio) or `figma-variables.json` (Variables Import) for Light/Dark variable modes.
