# OpenQuick Field Desk

Open `index.html` directly in a modern browser. No build, server, sign-in, network or dependencies are required. All of the prototype's HTML, CSS, original SVG icons and JavaScript are in that file.

1. Select **What still needs review?** or enter one of the three example questions.
2. Open **[2] Shift handoff**. The source stays beside the desktop conversation; on a compact screen, it opens in a native modal. Close it or press Escape to return to the reference.
3. Open **Activity** for events from this session. Select **New chat** to start another conversation, or reopen one from **Recent conversations**.

## Mock & limitations

[Open the limitations dialog](./index.html#limitations). All documents and responses are synthetic. Only three exact question presets have answers; other text returns an explicit no-match notice. No models, authentication, persistence, uploads, production library or backend integration. Reloading clears this tab’s data. Unimplemented navigation destinations are labeled. This is an independent clean-room workspace concept, not a product screenshot or compatibility claim.

## Optional acceptance check

The UI needs no software installation. For an optional test on a machine with Python Playwright and Chromium already installed:

```sh
CHROMIUM_PATH=/path/to/chromium python verify.py
```

The test exercises desktop and compact viewports, modal dismissal, focus return, source links, activity, literal user input and the offline boundary. It also saves four real browser screenshots. This is not a full accessibility or cross-browser audit.
