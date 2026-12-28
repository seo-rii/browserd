"""Playwright half of services/kitesurf-host/test/live-parity.mjs."""

import json
import os
import struct
import sys

from playwright.sync_api import sync_playwright


def exercise(browser, url, html, marker):
    visits = []

    def route(request):
        req = request.request
        if req.method == "GET" and req.resource_type == "document" and req.url in (url, url + "?step=2"):
            visits.append(req.url)
            request.fulfill(status=200, content_type="text/html; charset=utf-8", body=html)
        else:
            request.abort()

    context = browser.new_context(locale="en-US", service_workers="block")
    context.route("**/*", route)
    page = context.new_page()
    page.set_default_timeout(10_000)
    page.goto(url)
    button = page.get_by_role("button", name="Save", exact=True)
    output = page.locator("#result")
    initial = dict(url=page.url, title=page.title(), button=button.get_attribute("data-value"),
                   absent=button.get_attribute("data-absent"))
    png = page.screenshot(clip={"x": 0, "y": 0, "width": 16, "height": 12})
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("expected a PNG capture")
    clip = struct.unpack_from(">II", png, 16)
    page.get_by_label("Email", exact=True).fill(marker)
    button.click()
    submitted = dict(button=button.get_attribute("data-value"), output=output.text_content())
    page.evaluate('history.pushState({}, "", "/form?step=2")')
    history = dict(url=page.url, button=button.get_attribute("data-value"))
    page.reload()
    reloaded = dict(url=page.url, button=button.get_attribute("data-value"), output=output.text_content())
    return dict(page=initial, clip=clip, submitted=submitted, history=history, reloaded=reloaded, visits=visits)


if __name__ == "__main__":
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ["BROWSERD_TEST_CHROMIUM"], channel="chromium",
            chromium_sandbox=True, headless=True,
        )
        try:
            print(json.dumps(exercise(browser, **json.load(sys.stdin))))
        finally:
            browser.close()
