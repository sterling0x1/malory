<p align="center">
  <img src="assets/malory-icon.png" alt="Malory logo" width="96">
</p>

<h1 align="center">Malory</h1>

<p align="center"><strong>A controller-first game diagnostics interface for Steam Deck.</strong></p>
<p align="center">Version 0.9.6 · UI source preview · GPL-3.0-or-later</p>

Malory is an independent project that builds on [Kayon's Decky Reroll](https://github.com/kayon/decky-reroll). Its goal is to make offline game diagnostics and developer tools feel at home on a handheld: consistent controls, readable results, and a shared workflow across native games and emulators.

> **Release status:** this branch is a **source-only UI preview**. It runs in a desktop browser with simulated data, not as an installable Decky plugin. There is no live scanner, debugger, console connection, game modification service or PS5 build included. Do not install this branch through Decky Loader.

## Explore the interface

| Section | What you can explore in this preview |
| --- | --- |
| **Find** | Process-choice presentation, known/unknown value workflow, numeric input and scan-result layout |
| **Inspect** | Memory-browser layout, address controls and empty-state presentation |
| **Debug** | Watch and code browser layouts with a disconnected mock backend |
| **Library** | Saved-value, pointer and patch-library presentation |

These are interface demonstrations, not functioning diagnostic operations. Example addresses, process names and counts come from simulated fixtures. A visible control does not mean that a live backend is available.

### Design principles

- **Handheld first.** A compact Quick Access Menu layout, large focus targets, a shared numeric editor and clear action states.
- **One workflow.** Find, Inspect, Debug and Library remain the same sections across target families.
- **Clear boundaries.** A target must advertise the capabilities it actually supports; disconnected or unavailable controls should say so.
- **Portable development.** Review the UI in a local browser without accessing Steam, a game process or console.

## Run the preview

Requirements: a current Node.js LTS release with npm, Python 3, and a desktop browser. Git is needed to clone the branch. Initial dependency installation requires internet access; the running preview is local.

```sh
git clone --branch draft/malory-v0.9.6-ui-preview --single-branch https://github.com/sterling0x1/decky-reroll.git
cd decky-reroll
npm ci
npm run build
npm run check
npm run preview
```

Open **<http://127.0.0.1:8080/ui/preview/>**. For a mock game already selected, open <http://127.0.0.1:8080/ui/preview/?results=1>. Stop the server with Ctrl+C.

The browser harness requires localhost and does not connect to Decky Loader. Mouse and keyboard can explore the interface; physical Steam Deck controller navigation has not been validated in this build.

## Project direction

| Area | Status |
| --- | --- |
| Shared controller-first frontend | Included in this source preview |
| Steam Deck native / Proton diagnostics | Future separately validated integration; no live backend in this branch |
| Emulator target adapters | UI presentation exists; live integrations are not included |
| Unity and other target-specific workflows | Presentation or design exploration only |
| Native PS5 homebrew diagnostics | Separate, private exploratory prototype; hardware support and firmware compatibility are unverified |

The immediate priority is a tested, reusable interface and clear capability handling before a native release. This is a roadmap, not a compatibility list or a promise of delivery dates.

## Development

```text
ui/src/       Frontend source, shared components and themes
ui/preview/   Local browser harness and mock fixtures
ui/build.mjs  Reproducible frontend build
tests/        Browser smoke test
licenses/     Bundled source-component licenses and attributions
```

`npm run build` builds both the frontend and local harness. `npm run check` compares a fresh frontend build with the generated bundle.

The included optional `tests/ui-smoke.py` uses Python Playwright and Chromium:

```sh
python -m pip install playwright
python -m playwright install chromium
python tests/ui-smoke.py
```

The preview was tested with its pinned npm dependencies, a matching rebuild, both browser entry routes and navigation between all four sections. The smoke test observed no page errors or external network requests during those flows. Physical Steam Deck and PS5 hardware remain untested.

### Contributions

Feedback on readability, input focus, controller-style navigation, consistent target labels, accessibility, and reproducible fixture-based UI issues is particularly welcome. Open an issue or a focused pull request against the preview branch. Include the reproduction steps, affected screen, expected behavior, and any **simulated or redacted** screenshot. Keep generated bundles and local dependencies out of commits. Do not submit game binaries, ROMs, real saves, credentials, device identifiers, or privileged/console-dependent code to this preview branch.

For the precise included and excluded components, read [SOURCE-SCOPE.md](SOURCE-SCOPE.md). The [source manifest](SOURCE-MANIFEST.tsv) records the provenance and hash of each included file.

## Credits and license

- **Malory:** independent frontend extensions maintained by [Sterling / sterling0x1](https://github.com/sterling0x1).
- **Reroll:** original work by [Kayon](https://github.com/kayon), whose project history and licensing are preserved in this fork.
- **Decky:** Steam Deck plugin ecosystem and UI infrastructure from the [SteamDeckHomebrew](https://github.com/SteamDeckHomebrew) community.

Malory frontend changes are provided under the [GNU General Public License v3 or later](LICENSE). Third-party components and artwork retain their individual licenses; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Malory is not affiliated with Valve, Sony, or an official Decky Store release.
