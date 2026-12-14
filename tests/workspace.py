"""Run with Python, Playwright and Chromium. Set CHROMIUM for a custom binary."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright

url = (Path(__file__).resolve().parents[1] / "index.html").as_uri()
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    p = browser.new_page(viewport={"width": 1366, "height": 768})
    p.set_default_timeout(4000)
    errors, requests, prompts = [], [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("request", lambda r: requests.append(r.url) if not r.url.startswith("file:") else None)
    p.on("dialog", lambda d: (prompts.append(d.message), d.accept()))
    p.goto(url)

    def sanitize(value):
        p.fill("#input", value)
        p.press("#input", "Control+Enter")
        p.wait_for_selector("#sanitizeBtn:enabled")
        return p.text_content("#output")

    results = p.evaluate("SanitizerEngine.runTests()")
    assert results and all(r["pass"] for r in results)
    print(len(results), "engine checks passed")
    raw = "10.1.2.3 jane.doe@example.org"
    masked = sanitize(raw)
    assert "10.1.2.3" not in masked and "jane" not in masked and masked
    p.click("mark.token")
    assert p.input_value("#searchText") in raw
    p.click("#private")
    assert not p.is_visible("#input") and not p.is_visible("#reviewPanel")
    p.click("#private")
    p.fill("#input", masked)
    assert p.is_disabled("#copyBtn") and not p.text_content("#output")
    p.click("#settings")
    assert p.is_disabled("#downloadBtn")
    p.click("#restoreBtn")
    p.wait_for_selector("#drawer", state="hidden")
    assert p.text_content("#output") == raw and p.is_disabled("#copyBtn")
    assert "Restored" in p.inner_text("#mode")
    p.select_option("#preset", label="Strict privacy")
    assert "8.8.8.8" not in sanitize("IP 8.8.8.8")
    p.select_option("#preset", label="Network")
    assert "8.8.8.8" in sanitize("host WS-123 IP 8.8.8.8")
    assert "WS-123" not in p.text_content("#output")
    p.click("#copyBtn")
    assert prompts and "unresolved" in prompts[-1]
    p.click("#selectAllSuggestionsBtn")
    p.click("#maskSuggestionsBtn")
    assert "8.8.8.8" not in p.text_content("#output")
    p.click(".unmask-value")
    assert "unmasked" in p.inner_text("#mode")
    p.click("#newCase")
    assert not p.input_value("#input") and not p.text_content("#output")
    original = '{"id":9007199254740993,"val":"a|b"}'
    p.fill("#input", original)
    p.click("#json")
    assert "9007199254740993" in p.input_value("#input")
    p.click("#undo")
    assert p.input_value("#input") == original
    p.click("#redo")
    assert "\n" in p.input_value("#input")
    p.fill("#input", 'SigninLogs | where Name == "a|b"')
    p.click("#kql")
    assert p.input_value("#input") == 'SigninLogs\n| where Name == "a|b"'
    p.click("#wrap")
    assert p.is_visible(".lines")
    p.click("#focus")
    p.keyboard.press("Escape")
    assert p.is_visible("header")
    sanitize("10.2.3.4 hello")
    p.select_option("#scope", label="Output")
    p.fill("#searchText", "hello")
    p.click("#searchNextBtn")
    assert p.evaluate("getSelection().toString()") == "hello"
    log = "Dec 14, 2026 9:12:03 AM\n\n\ue974\nShow more\nDeviceName\nWS-01\n\nProcessCommandLine\ncmd /c echo A | B\nDec 14, 2026 9:12:04 AM\nEvent 2"
    p.fill("#input", log)
    p.click("#formatLog")
    assert "Show more" in p.text_content("#logPreview")
    p.check("#noise")
    p.click("#cancelLog")
    assert p.input_value("#input") == log
    p.click("#formatLog")
    p.check("#noise")
    p.click("#applyLog")
    assert p.input_value("#input") == "Dec 14, 2026 9:12:03 AM\nDeviceName: WS-01\nProcessCommandLine: cmd /c echo A | B\n\nDec 14, 2026 9:12:04 AM\nEvent 2"
    p.click("#undo")
    assert p.input_value("#input") == log
    for sample, expected in [
        ("TimeGenerated\tIPAddress\n2026-12-14T09:00:00Z\t10.1.2.3", "TimeGenerated: 2026-12-14T09:00:00Z\nIPAddress: 10.1.2.3"),
        ("metadata.event_timestamp\n2026-12-14T09:00:00Z\nprincipal.hostname\nsrv01", "metadata.event_timestamp: 2026-12-14T09:00:00Z\nprincipal.hostname: srv01")
    ]:
        sanitize(sample)
        p.click("#formatLog")
        p.click("#applyLog")
        assert p.input_value("#input") == expected and p.is_disabled("#copyBtn")
    p.click("#formatterTab")
    assert not p.is_visible("#input")
    p.fill("#formatterInput", "DeviceName\nserver.example\nseverity\nMedium")
    p.click("#formatBtn")
    assert "DeviceName: server.example" in p.text_content("#formatterOutput")
    p.select_option("#formatterHeadingColor", "green")
    assert p.is_visible("#formatterOutput .heading-green")
    p.click("#sendFormattedBtn")
    assert "DeviceName: server.example" in p.input_value("#input") and p.is_disabled("#copyBtn")
    p.click("#newCase")
    assert not p.input_value("#formatterInput")
    for width in [1366,1024,768,390]:
        p.set_viewport_size({"width":width,"height":768})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
    assert not errors and not requests, (errors, requests)
    print("Workspace checks passed")
    browser.close()
