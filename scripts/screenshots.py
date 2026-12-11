"""Capture the web UI pages for the docs, in light and dark mode.

Run by scripts/screenshots.sh inside the Playwright Docker image:
    python3 screenshots.py shots.json OUT_DIR
shots.json holds the demo server's base URL, the admin login and the ids of a few objects.
"""

import json
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

WIDTH, HEIGHT, MAX_HEIGHT = 1280, 800, 1600


def pages(v):
    """(name, path, action) for every screenshot; action runs after the page loads."""

    def start_2fa(page):
        page.fill('form[action="/settings/mfa/start"] input[name="password"]', v["password"])
        page.click('form[action="/settings/mfa/start"] button[type="submit"]')

    def confirm_device(page):
        page.click('form[action="/device"] button[type="submit"]')

    return [
        ("dashboard", "/", None),
        ("certs", "/certs", None),
        ("cert-new", "/certs/new", None),
        ("cert", f"/certs/{v['cert']}", None),
        ("endpoints", "/endpoints", None),
        ("external", "/external", None),
        ("external-cert", f"/external/{v['ext']}", None),
        ("audit", "/audit", None),
        ("tokens", "/tokens", None),
        ("acme", "/acme-admin", None),
        ("teams", "/teams", None),
        ("team", f"/teams/{v['team']}", None),
        ("users", "/admin/users", None),
        ("ssh", "/ssh", None),
        ("ssh-cert", f"/ssh/certs/{v['ssh']}", None),
        ("install", "/install", None),
        ("docs", "/docs", None),
        ("device", f"/device?code={v['code']}", confirm_device),
        ("settings", "/settings", None),
        ("settings-2fa", "/settings", start_2fa),
    ]


# Show the paths of a normal install instead of the throwaway work directory.
TIDY = """([from, to]) => {
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode()); ) if (n.nodeValue.includes(from)) n.nodeValue = n.nodeValue.split(from).join(to);
}"""


def shoot(page, path, data_dir):
    page.evaluate(TIDY, [data_dir, "/var/lib/notario"])
    height = min(page.evaluate("document.documentElement.scrollHeight"), MAX_HEIGHT)
    page.screenshot(path=path, full_page=True, clip={"x": 0, "y": 0, "width": WIDTH, "height": height})


def main():
    v = json.load(open(sys.argv[1]))
    out = sys.argv[2]
    base = v["base"]
    host = urlsplit(base).hostname
    failures = []
    with sync_playwright() as p:
        browser = p.chromium.launch(args=[f"--host-resolver-rules=MAP {host} 127.0.0.1"])
        for scheme in ("light", "dark"):
            ctx = browser.new_context(
                viewport={"width": WIDTH, "height": HEIGHT},
                device_scale_factor=1,
                color_scheme=scheme,
                ignore_https_errors=True,
            )
            page = ctx.new_page()
            page.on("response", lambda r: r.status >= 400 and failures.append(f"{r.status} {r.url}"))

            page.goto(f"{base}/login")
            page.wait_for_load_state("networkidle")
            shoot(page, f"{out}/login-{scheme}.png", v["data"])
            page.fill('input[name="username"]', v["user"])
            page.fill('input[name="password"]', v["password"])
            page.click('form[action="/login"] button[type="submit"]')
            page.wait_for_load_state("networkidle")
            if urlsplit(page.url).path == "/login":
                sys.exit(f"login failed: {page.url}")

            for name, path, action in pages(v):
                page.goto(base + path)
                page.wait_for_load_state("networkidle")
                if action:
                    action(page)
                    page.wait_for_load_state("networkidle")
                shoot(page, f"{out}/{name}-{scheme}.png", v["data"])
                print(f"{name}-{scheme}.png", flush=True)
            ctx.close()
        browser.close()
    if failures:
        sys.exit("HTTP errors:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
