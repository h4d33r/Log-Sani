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
    long_line = "x"*63995+" 10.1.2.3"
    assert sanitize(long_line).endswith(" <IP_INTERNAL_1>")
    assert sanitize("<IP_INTERNAL_1> 10.1.2.3") == "<IP_INTERNAL_1> <IP_INTERNAL_2>"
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
    p.click("#fileTools summary")
    assert p.is_disabled("#downloadBtn")
    p.click("#restoreBtn")
    p.wait_for_selector("#drawer", state="hidden")
    assert p.text_content("#output") == raw and p.is_disabled("#copyBtn")
    assert "Restored" in p.inner_text("#mode")
    assert not p.locator("#preset").count()
    source = "10.1.2.3 outside\n10.2.3.4 inside\nother@example.org"
    p.fill("#input", source)
    start = source.index("10.2")
    p.eval_on_selector("#input","(el, n) => {el.focus(); el.setSelectionRange(n,n+15)}",start)
    p.wait_for_selector("#runLabel:text('Sanitize selection')")
    p.click("#sanitizeBtn")
    p.wait_for_selector("#sanitizeBtn:enabled")
    assert p.text_content("#output") == "<IP_INTERNAL_1> inside", p.text_content("#output")
    assert "Selection only" in p.inner_text("#mode")
    assert p.input_value("#input") == source
    p.click("#whole")
    p.press("#input","Control+Enter")
    p.wait_for_selector("#sanitizeBtn:enabled")
    assert "outside" in p.text_content("#output")
    assert "EMAIL" in p.text_content("#output")
    sanitize("10.1.2.3 jane@example.org password=Example123!")
    cards = p.locator(".category")
    y = p.evaluate("window.scrollY")
    for group in [1,2,4]:
        cards.nth(group-1).click()
        assert p.evaluate("window.scrollY") == y
        assert cards.nth(group-1).get_attribute("aria-pressed") == "true"
        assert p.locator('.category[aria-pressed="true"]').count() == 1
        assert p.is_visible("#inspectMatches"), group
        assert p.eval_on_selector('#output mark[data-group="'+str(group)+'"]','el=>getComputedStyle(el).backgroundColor') == p.eval_on_selector('#filter option[data-group="'+str(group)+'"]','el=>getComputedStyle(el).color')
    p.click("#inspectMatches")
    assert p.is_visible("#inspect") and p.locator("#reviewBody tr").count() == 1
    p.click("#dismiss")
    cards.nth(3).click()
    assert p.locator('.category[aria-pressed="true"]').count() == 0
    assert "8.8.8.8" in sanitize("host WS-123 IP 8.8.8.8")
    assert "WS-123" in p.text_content("#output")
    p.click("#copyBtn")
    assert prompts and "unresolved" in prompts[-1]
    cards.nth(4).click()
    assert p.is_visible("#inspect")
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
    p.fill("#formatterInput", "May 10, 2026 1:12:34.120 PM  app.exe started  lab\\user app.exe > child.exe May 10, 2026 1:12:34.120 PM  event two")
    p.click("#formatBtn")
    assert p.text_content("#formatterOutput").count("Time: ") == 2
    assert "Chain: app.exe > child.exe" in p.text_content("#formatterOutput")
    p.fill("#formatterInput", "DeviceName\nserver.example\nseverity\nMedium")
    p.click("#formatBtn")
    assert "DeviceName: server.example" in p.text_content("#formatterOutput")
    p.click("#settings")
    p.select_option("#formatterHeadingColor", "green")
    p.click("#close")
    assert p.is_visible("#formatterOutput .heading-green")
    p.click("#sendFormattedBtn")
    assert "DeviceName: server.example" in p.input_value("#input") and p.is_disabled("#copyBtn")
    p.click("#newCase")
    assert not p.input_value("#formatterInput")
    p.click("#formatterTab")
    p.fill("#formatterInput", "Category\nMobile\nHealth state\nActive\nFirst seen\nJan 2, 2025 9:15:00 AM\nDevice role\nVendor\nModel\nIP addresses\nPrivate: 10.1.2.3")
    p.click("#formatBtn")
    assert "Device details" in p.inner_text("#formatReport")
    assert "Device role:\nVendor:\nModel:" in p.text_content("#formatterOutput")
    p.click("#sendFormattedBtn")
    p.click("#sanitizeBtn")
    p.wait_for_selector("#sanitizeBtn:enabled")
    assert "<IP_INTERNAL_1>" in p.text_content("#output")
    assert "10.1.2.3" not in p.text_content("#output")
    p.click("#formatterTab")
    p.fill("#formatterInput","TimeGenerated\tIPAddress\n2025-01-02\t192.0.2.1")
    p.click("#formatBtn")
    assert "Table with headings" in p.inner_text("#formatReport")
    p.fill("#formatterInput","192.0.2.1,192.0.2.2,192.0.2.1")
    p.click("#formatBtn")
    assert p.text_content("#formatterOutput") == "192.0.2.1\n192.0.2.2\n192.0.2.1"
    p.fill("#formatterInput","2001:db8::1,2001:db8::2")
    p.click("#formatBtn")
    assert p.text_content("#formatterOutput") == "2001:db8::1\n2001:db8::2"
    p.select_option("#formatterMode",label="One per line")
    p.select_option("#delimiter",value="custom")
    p.fill("#literalDelimiter","--")
    p.fill("#formatterInput","abc--def--ghi")
    p.click("#formatBtn")
    assert p.text_content("#formatterOutput") == "abc\ndef\nghi"
    p.select_option("#formatterMode",value="auto")
    p.fill("#formatterInput","Sensor zone\nWest\nSourcePort\n50000")
    p.eval_on_selector("#formatterInput","el=>el.setSelectionRange(0,11)")
    p.click("#addHeading")
    assert p.text_content("#formatterOutput") == "Sensor zone: West\nSourcePort: 50000"
    p.select_option("#formatterMode",value="auto")
    p.fill("#formatterInput","Sensor zone\nEast")
    p.click("#formatBtn")
    assert p.text_content("#formatterOutput") == "Sensor zone: East"
    p.click("#sanitizerTab")
    import json
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as folder:
        p.click("#settings")
        with p.expect_download() as save:
            p.click("#exportConfigBtn")
        path = Path(folder)/"config.json"
        save.value.save_as(path)
        assert json.loads(path.read_text())["formatterHeadings"] == "Sensor zone"
        p.click("#close")
        p.click("#formatterTab")
        p.fill("#extraHeadings","")
        p.click("#sanitizerTab")
        p.click("#settings")
        p.set_input_files("#configInput",path)
        p.wait_for_selector("#feedback:text('Configuration imported')")
        assert p.input_value("#extraHeadings") == "Sensor zone"
        p.click("#close")
    for width in [1366,1024,768,390]:
        p.set_viewport_size({"width":width,"height":768})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
    assert not errors and not requests, (errors, requests)
    print("Workspace checks passed")
    browser.close()
