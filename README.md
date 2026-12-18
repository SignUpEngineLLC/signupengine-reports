# SignUpEngine Reports

Client reports published with GitHub Pages at https://signupenginellc.github.io/signupengine-reports/

## ⚠ This repo and its site are public

Only publish reports that contain no personal data (names, emails, addresses, individual orders).
Every page asks for a password, but treat that as a basic safeguard, not as security.

## Layout

```
reports.json                          every client and report; pages are locked unless "protected": false
build.py                              builds the site: uv run build.py
<client>/index.html                   the client's report list, locked (generated, don't edit)
<client>/<yyyy-mm>-<slug>/index.html  one report (generated, don't edit)

_private/                             gitignored, stays on this PC only
  sources/<client>/<slug>.html        the original report HTML
  passwords.json                      one password per client, plus "_master": {"<client>": {"password", "salt"}}
```

## Adding a report

1. Save the original HTML as `_private/sources/<client>/<yyyy-mm>-<slug>.html`.
2. Add the report to that client's `reports` list in `reports.json`. For a new client, add the client too,
   with its own password and a random 32-character hex salt in `_private/passwords.json`.
3. Run `uv run build.py`, then commit and push to `main`. Pages redeploys in a minute or two.

### Page prototypes

Prototypes work the same way, with `"kind": "prototype"` on the entry so the client page lists them
under their own heading (`"kind": "eblast"` does the same for e-blast previews). To group one
project's pages under a heading of their own, add `"section": "Proposed website redesign"` (any text).

To replace a version instead of listing both, change the entry's slug to the new version and add the
old one to the client's `"redirects"` (`{"<old slug>": "<new slug>"}`). The old link then forwards to
the new version. Keep the old source file in `_private/sources/` as a record. Each version gets its own folder, so links to earlier versions keep working:
`_private/sources/<client>/<page>/v27.html` → `<client>/<page>/v27/`.

## Password protection

Every page, including each client's report list, opens with either of two passwords:

- the client's own password, which opens all of that client's pages and nobody else's
- the team master password (`_master`), which opens every page

`build.py` encrypts each page with AES-256-GCM under a random key, then stores that key encrypted once
per password (PBKDF2-SHA256, 600,000 iterations). The browser decrypts the page. Passwords ignore
upper and lower case. "Remember on this device" keeps the key, so later visits open without asking;
otherwise it lasts until the tab is closed.

- The build refuses to run if a client or `_master` has no password, or if two of them match.
- To publish one report without a password, set `"protected": false` on its entry.
- To change a password, edit `_private/passwords.json`, rebuild and push. Devices that remembered the
  old one are asked again.
- Keep `_private/` backed up. It holds the passwords and the only readable originals.

## Clients

- `nyjtl/`: NYJTL
- `usta-midwest/`: USTA Midwest Tennis Center
- `usta-national-campus/`: USTA National Campus
- `jtcc/`: JTCC
- `defiant-requiem/`: Defiant Requiem
- `stand-for-the-silent/`: Stand for the Silent
- `eurobronze/`: EuroBronze
- `signupengine/`: SignUpEngine (our own tools)
- `ox-ridge/`: Ox Ridge Riding & Racquet Club
