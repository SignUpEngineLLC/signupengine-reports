# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
# ///
"""Build the published site from _private/sources/ and reports.json.

    uv run build.py

For every report listed in reports.json:
  _private/sources/<client>/<slug>.html  ->  <client>/<slug>/index.html
Every page, including each generated <client>/index.html list, is AES-256-GCM
encrypted and opens with either the client's password or the team master password
(_private/passwords.json, PBKDF2-SHA256), so only the locked page and ciphertext
are published. A report with "protected": false is published unlocked instead.

_private/ is gitignored: it never leaves this PC.
"""

import base64
import html
import json
import os
import re
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).resolve().parent
PRIVATE = ROOT / "_private"
SOURCES = PRIVATE / "sources"
PASSWORDS = PRIVATE / "passwords.json"
ITERATIONS = 600_000
NOINDEX = '<meta name="robots" content="noindex, nofollow">'
LOCK_MARKER = "<!-- signupengine-reports:locked -->"
MASTER = "_master"  # passwords.json entry for the team password that opens every page


def add_noindex(page: str) -> str:
    if 'name="robots"' in page:
        return page
    anchor = r"(<meta charset[^>]*>)" if re.search(r"<meta charset", page, re.I) else r"(<head[^>]*>)"
    return re.sub(anchor, r"\1\n" + NOINDEX, page, count=1, flags=re.I)


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    # Passwords ignore case and surrounding spaces; LOCK_TEMPLATE does the same.
    return kdf.derive(password.strip().upper().encode("utf-8"))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def lock_page(page: str, client_id: str, client_name: str, title: str, keys: dict[str, tuple[bytes, bytes]]) -> str:
    """Encrypt a page with a random key, then wrap that key once per password.

    keys maps a name (the client id, or MASTER) to its (salt, derived key).
    """
    page_key = secrets.token_bytes(32)
    iv = secrets.token_bytes(12)
    ct = AESGCM(page_key).encrypt(iv, page.encode("utf-8"), None)
    wraps = []
    for name, (salt, key) in keys.items():
        wrap_iv = secrets.token_bytes(12)
        wrapped = AESGCM(key).encrypt(wrap_iv, page_key, None)
        wraps.append({"k": name, "s": b64(salt), "i": b64(wrap_iv), "d": b64(wrapped)})
    payload = json.dumps({"n": ITERATIONS, "w": wraps, "i": b64(iv), "d": b64(ct)})
    result = (
        LOCK_TEMPLATE.replace("{{MARKER}}", LOCK_MARKER)
        .replace("{{NOINDEX}}", NOINDEX)
        .replace("{{CLIENT}}", html.escape(client_name))
        .replace("{{TITLE}}", html.escape(title))
        .replace("{{PAYLOAD}}", payload)
    )
    # Belt and braces: the page's own text must never appear in its locked version.
    body = re.sub(r"<[^>]+>", " ", page.split("<body", 1)[-1])
    probe = max(re.findall(r"[A-Za-z][^<>\n]{40,}", body) or [""], key=len)[:40]
    if probe and probe in result:
        raise ValueError("locked output contains page text")
    return result


def load_keys(config: dict, errors: list[str]) -> dict[str, tuple[bytes, bytes]]:
    """Derive one key per client plus the master key, reporting missing or reused passwords."""
    passwords = json.loads(PASSWORDS.read_text(encoding="utf-8")) if PASSWORDS.exists() else {}
    keys, seen = {}, {}
    for name in [MASTER, *config]:
        entry = passwords.get(name) or {}
        if not entry.get("password") or not entry.get("salt"):
            errors.append(f"_private/passwords.json needs a password and salt for {name!r}")
            continue
        normal = entry["password"].strip().upper()
        if normal in seen:
            errors.append(f"{name!r} and {seen[normal]!r} have the same password")
        seen[normal] = name
        salt = bytes.fromhex(entry["salt"])
        keys[name] = (salt, derive_key(entry["password"], salt))
    return keys


# Optional "kind" on a report entry; each kind gets its own heading on the client page.
# An optional "section" overrides that heading, e.g. to group one project's pages together;
# custom sections follow the kind sections, in the order they first appear.
KINDS = {"report": "Reports", "prototype": "Page prototypes", "eblast": "E-blast previews"}


def client_index(name: str, reports: list[dict]) -> str:
    groups: dict[str, list[str]] = {heading: [] for heading in KINDS.values()}
    for r in reports:
        heading = r.get("section") or KINDS.get(r.get("kind", "report"), "Reports")
        note = f'\n      <small>{html.escape(r["note"])}</small>' if r.get("note") else ""
        groups.setdefault(heading, []).append(
            f'    <li><a href="{html.escape(r["slug"])}/">{html.escape(r["title"])}</a>{note}</li>'
        )
    sections = [
        f"  <h2>{html.escape(heading)}</h2>\n  <ul>\n" + "\n".join(items) + "\n  </ul>"
        for heading, items in groups.items()
        if items
    ]
    return CLIENT_INDEX_TEMPLATE.replace("{{NAME}}", html.escape(name)).replace("{{ITEMS}}", "\n".join(sections))


def main() -> int:
    config = json.loads((ROOT / "reports.json").read_text(encoding="utf-8"))
    errors: list[str] = []
    keys = load_keys(config, errors)
    if errors:  # never publish anything when a page could end up without its password
        print("Errors:", *errors, sep="\n  ", file=sys.stderr)
        return 1

    for client_id, client in config.items():
        page_keys = {client_id: keys[client_id], MASTER: keys[MASTER]}
        for r in client["reports"]:
            src = SOURCES / client_id / f'{r["slug"]}.html'
            out = ROOT / client_id / r["slug"] / "index.html"
            if r.get("kind", "report") not in KINDS:
                errors.append(f"{client_id}/{r['slug']}: unknown kind {r['kind']!r} (use one of {', '.join(KINDS)})")
            if not src.exists():
                errors.append(f"missing source: {src.relative_to(ROOT)}")
                continue
            page = add_noindex(src.read_text(encoding="utf-8"))

            if r.get("protected", True):
                result = lock_page(page, client_id, client["name"], r["title"], page_keys)
                state = "locked"
            else:
                result = page
                state = "public"

            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(result, encoding="utf-8", newline="\n")
            print(f"  {state:6}  {client_id}/{r['slug']}/")

        # Superseded versions forward to their replacement, so links already shared keep working.
        slugs = {r["slug"] for r in client["reports"]}
        for old, new in client.get("redirects", {}).items():
            if new not in slugs:
                errors.append(f"{client_id}/{old}: redirect target {new!r} is not a report in this client")
                continue
            out = ROOT / client_id / old / "index.html"
            target = Path(os.path.relpath(ROOT / client_id / new, out.parent)).as_posix() + "/"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(REDIRECT_TEMPLATE.replace("{{TARGET}}", html.escape(target)), encoding="utf-8", newline="\n")
            print(f"  {'moved':6}  {client_id}/{old}/ -> {new}/")

        (ROOT / client_id / "index.html").write_text(
            lock_page(client_index(client["name"], client["reports"]), client_id, client["name"], "Reports and previews", page_keys),
            encoding="utf-8",
            newline="\n",
        )

    # Any protected page on disk without the marker would be a leak.
    for client_id, client in config.items():
        for r in client["reports"]:
            out = ROOT / client_id / r["slug"] / "index.html"
            if r.get("protected", True) and out.exists() and LOCK_MARKER not in out.read_text(encoding="utf-8"):
                errors.append(f"LEAK RISK: {out.relative_to(ROOT)} is protected but not locked. Do not push.")

    if errors:
        print("\nErrors:", *errors, sep="\n  ", file=sys.stderr)
        return 1
    print("Build OK.")
    return 0


CLIENT_INDEX_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{{NAME}}</title>
<style>
  body{margin:0;background:#F5F7F5;color:#0F2A33;font-family:"Helvetica Neue",Helvetica,Arial,sans-serif}
  .wrap{max-width:720px;margin:0 auto;padding:48px 16px}
  h1{margin:0 0 4px} .sub{color:#5C7078;margin:0 0 28px}
  h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#5C7078;margin:28px 0 6px}
  ul{list-style:none;padding:0;margin:0}
  li{border-top:1px solid #B9D3D9;padding:14px 0}
  a{color:#2E7D8F;font-weight:600;text-decoration:none} a:hover{text-decoration:underline}
  small{display:block;color:#5C7078;margin-top:2px}
</style>
</head>
<body>
<div class="wrap">
  <h1>{{NAME}}</h1>
  <p class="sub">Prepared by SignUpEngine</p>
{{ITEMS}}
</div>
</body>
</html>
"""

REDIRECT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex, nofollow">
<meta http-equiv="refresh" content="0; url={{TARGET}}">
<title>Moved</title>
<script>location.replace("{{TARGET}}" + location.hash);</script>
</head>
<body><p>This page has a newer version: <a href="{{TARGET}}">open it</a>.</p></body>
</html>
"""

LOCK_TEMPLATE = """<!DOCTYPE html>
{{MARKER}}
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{{NOINDEX}}
<title>{{TITLE}}</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:#F5F7F5;color:#0F2A33;
       font-family:"Helvetica Neue",Helvetica,Arial,sans-serif}
  form{width:100%;max-width:380px;background:#fff;border:1px solid #B9D3D9;border-top:3px solid #0F2A33;padding:28px 24px}
  .who{margin:0;color:#5C7078;font-size:13px}
  h1{font-size:20px;margin:6px 0 20px;line-height:1.25}
  label{display:block;font-size:13px;font-weight:600;margin-bottom:6px}
  input[type=password]{width:100%;font:inherit;font-size:16px;padding:10px 12px;border:1px solid #9FB2B8;border-radius:0}
  input[type=password]:focus{outline:2px solid #2E7D8F;outline-offset:1px}
  .row{display:flex;align-items:center;gap:6px;margin:12px 0 18px;font-size:13px;color:#5C7078}
  button{width:100%;font:inherit;font-weight:600;font-size:15px;padding:11px;border:0;background:#2E7D8F;color:#fff;cursor:pointer}
  button:disabled{opacity:.6;cursor:progress}
  .err{color:#A8412F;font-size:13px;min-height:1.2em;margin:10px 0 0}
</style>
</head>
<body>
<form id="f" autocomplete="off">
  <p class="who">Prepared for {{CLIENT}}</p>
  <h1>{{TITLE}}</h1>
  <label for="pw">Password</label>
  <input type="password" id="pw" required autofocus>
  <div class="row"><input type="checkbox" id="rm" checked><label for="rm" style="margin:0;font-weight:400">Remember on this device</label></div>
  <button id="go">Open</button>
  <p class="err" id="err" role="alert"></p>
</form>
<script>
(function(){
  var P = {{PAYLOAD}};
  var PREFIX = "ser-key-";
  function unb64(s){ return Uint8Array.from(atob(s), function(c){ return c.charCodeAt(0); }); }
  function stores(){
    return ["sessionStorage", "localStorage"].map(function(n){ try { return window[n]; } catch (e) { return null; } }).filter(Boolean);
  }
  function aes(raw){ return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]); }
  // Each wrap holds the page key encrypted for one password: the client's or the team's.
  async function decryptWith(w, raw){
    var pageKey = await crypto.subtle.decrypt({name:"AES-GCM", iv:unb64(w.i)}, await aes(raw), unb64(w.d));
    var buf = await crypto.subtle.decrypt({name:"AES-GCM", iv:unb64(P.i)}, await aes(pageKey), unb64(P.d));
    return new TextDecoder().decode(buf);
  }
  async function show(page){
    // A remembered key decrypts while this page is still loading; document.open() at that
    // point appends to the lock page instead of replacing it, so wait for load first.
    if (document.readyState !== "complete") {
      await new Promise(function(r){ window.addEventListener("load", r, {once:true}); });
    }
    document.open(); document.write(page); document.close();
  }
  async function derive(pw, w){
    var base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw.trim().toUpperCase()), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2", salt:unb64(w.s), iterations:P.n, hash:"SHA-256"}, base, 256));
  }
  var err = document.getElementById("err"), go = document.getElementById("go");
  if (!window.crypto || !crypto.subtle) { err.textContent = "This browser can't open protected pages. Try an up-to-date Chrome, Edge, Safari or Firefox."; go.disabled = true; return; }
  // One password opens all of a client's pages (the team one opens every page), so a saved key is reused.
  (async function(){
    for (var w of P.w) for (var s of stores()) {
      var saved = s.getItem(PREFIX + w.k), page;
      if (!saved) continue;
      try { page = await decryptWith(w, unb64(saved)); }
      catch (e) { s.removeItem(PREFIX + w.k); continue; }
      return show(page);
    }
  })();
  document.getElementById("f").addEventListener("submit", async function(ev){
    ev.preventDefault();
    err.textContent = ""; go.disabled = true; go.textContent = "Checking\\u2026";
    var pw = document.getElementById("pw").value, keep = document.getElementById("rm").checked;
    var tries = await Promise.all(P.w.map(async function(w){
      try {
        var raw = await derive(pw, w);
        return {w:w, raw:raw, page:await decryptWith(w, raw)};
      } catch (e) { return null; }
    }));
    var hit = tries.filter(Boolean)[0];
    if (hit) {
      // Always kept for this tab, so links between pages don't ask again; kept for good only if ticked.
      var value = btoa(String.fromCharCode.apply(null, hit.raw));
      try { sessionStorage.setItem(PREFIX + hit.w.k, value); } catch (e) {}
      if (keep) { try { localStorage.setItem(PREFIX + hit.w.k, value); } catch (e) {} }
      return show(hit.page);
    }
    err.textContent = "That password didn't work. Please try again.";
    go.disabled = false; go.textContent = "Open";
    document.getElementById("pw").select();
  });
})();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    sys.exit(main())
