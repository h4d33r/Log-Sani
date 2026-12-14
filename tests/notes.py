"""Offline investigation and formatting checks using fictional entries only."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
from playwright.sync_api import sync_playwright

url = (Path(__file__).resolve().parents[1] / "index.html").as_uri()
with sync_playwright() as pw, TemporaryDirectory() as folder:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    p = browser.new_page(viewport={"width":1440,"height":900})
    p.set_default_timeout(3500)
    errors, requests = [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("request", lambda r: requests.append(r.url) if not r.url.startswith(("file:", "blob:")) else None)
    p.on("dialog", lambda d: d.accept())
    p.goto(url)
    p.click("#formatterTab")
    assert not p.is_visible("#styleBar")
    assert not p.is_visible("#addHeading")
    p.click("#settings")
    p.fill("#textSize","18")
    p.check("#richTools")
    p.click("#close")
    for selector in ["#input","#output","#formatterInput","#formatterOutput","#entryText"]:
        assert p.eval_on_selector(selector,"e=>getComputedStyle(e).fontSize") == "18px"
    assert p.is_visible("#styleBar")
    stamp = "Feb 10, 2025 1:15:00 PM"
    p.fill("#formatterInput",f"{stamp}\nalert\nTCP\nextra-token\nTimeGenerated\n{stamp}\nAction\nalert\nProtocol\nTCP")
    p.click("#formatBtn")
    assert "extra-token" not in p.text_content("#formatterOutput")
    assert p.text_content("#extraValues") == "extra-token"
    p.eval_on_selector("#formatterOutput", """e=>{
        const r=document.createRange(); r.selectNodeContents(e);
        const s=getSelection(); s.removeAllRanges(); s.addRange(r);
    }""")
    p.click("#boldFormattedBtn")
    assert p.eval_on_selector("#formatterOutput .formatted-bold","e=>getComputedStyle(e).fontWeight") == "900"
    p.click("#sendFormattedBtn")
    assert "extra-token" not in p.input_value("#input")
    p.fill("#input","analyst@example.test on 10.1.1.1")
    p.click("#sanitizeBtn")
    p.wait_for_selector("#toNotes:enabled")
    p.click("#toNotes")
    assert p.is_visible("#notesView")
    assert "analyst@example.test" not in p.text_content("#entries")
    assert "IP_INTERNAL" in p.text_content("#entries")
    p.fill("#caseTitle","Fictional case")
    p.fill("#caseOwner","Shift B")
    p.fill("#nextAction","Confirm scope")
    p.fill("#assessment","Review in progress")
    p.fill("#entryText","Important observation")
    p.check("#entryPin")
    p.press("#entryText","Control+Enter")
    p.select_option("#entryType","Task")
    p.fill("#entryText","Check endpoint")
    p.click("#addEntry")
    assert not p.locator("#entries button").count()
    assert "Finding" not in p.text_content("#entries")
    p.locator("#entries article",has_text="Check endpoint").locator("input").check()
    p.click("#doneRows")
    p.select_option("#entryFilter","Open tasks")
    assert not p.locator("#entries article").count()
    p.select_option("#entryFilter","All entries")
    p.locator("#entries article",has_text="Check endpoint").locator("input").check()
    p.click("#doneRows")
    p.locator("#entries article",has_text="Check endpoint").locator("input").check()
    p.click("#editRows")
    p.fill("#entryOwner","Analyst B")
    p.fill("#entryDue","2020-01-02T03:04")
    p.click("#addEntry")
    p.select_option("#entryFilter","Overdue")
    assert p.locator("#entries article").count()==1
    p.select_option("#entryFilter","All entries")
    for n in range(2):
        p.fill("#entryText",f"temporary note {n}")
        p.click("#addEntry")
    p.fill("#findEntry","temporary note")
    p.check("#checkAll")
    p.click("#editRows")
    p.select_option("#batchType",label="Task")
    p.fill("#batchOwner","Team C")
    p.fill("#batchDue","2030-01-02T03:04")
    p.click("#applyBatch")
    assert p.text_content("#entries").count("Team C")==2
    p.check("#checkAll")
    p.click("#pinRows")
    assert p.locator("#entries article.pinned").count()==2
    p.check("#checkAll")
    p.fill("#findEntry","temporary note 0")
    assert not p.is_visible("#batch")
    p.fill("#findEntry","temporary note")
    p.check("#checkAll")
    p.click("#deleteRows")
    p.fill("#findEntry","")
    assert p.locator("#entries article").count()==3
    p.fill("#findEntry","observation")
    assert p.locator("#entries article").count()==1
    p.fill("#findEntry","")
    if os.getenv("NOTES_SCREEN"): p.screenshot(path=os.environ["NOTES_SCREEN"])
    p.click("#handoff")
    for text in ["Analyst B","2020-01-02 03:04 UTC","Check endpoint","Important observation","Confirm scope","Shift B"]:
        assert text in p.text_content("#previewHandoff")
    assert "IP_INTERNAL" not in p.text_content("#previewHandoff")
    p.check("#includeHistory")
    assert "IP_INTERNAL" in p.text_content("#previewHandoff")
    p.click("#sanitizeHandoff")
    p.wait_for_selector("#sanitizeBtn:enabled")
    assert "Confirm scope" in p.text_content("#output")
    p.click("#notesTab")
    p.select_option("#entryType","Evidence")
    p.fill("#entryText","Second excerpt")
    p.click("#addEntry")
    p.click("#handoff")
    p.check("#includeHistory")
    assert "Identical tokens" in p.text_content("#previewHandoff")
    p.click("#closeHandoff")
    password = "temporary test phrase"
    p.click("#saveCase")
    p.fill("#pass", password)
    p.fill("#repeatPass",password)
    with p.expect_download() as save:
        p.click("#submitLock")
    path = Path(folder)/"notes.json"
    save.value.save_as(path)
    for value in [password,"Check endpoint","Fictional case"]:
        assert value not in path.read_text()
    p.fill("#caseTitle","Keep this until valid")
    p.set_input_files("#caseFile",path)
    p.fill("#pass","incorrect")
    p.click("#submitLock")
    p.wait_for_selector("#lockError:text('Check')")
    assert p.input_value("#caseTitle") == "Keep this until valid"
    p.fill("#pass",password)
    p.click("#submitLock")
    p.wait_for_selector("#lockBox",state="hidden")
    assert p.input_value("#caseTitle")=="Fictional case"
    assert p.locator("#entries article").count()==4
    assert "Analyst B" in p.text_content("#entries") and "2020-01-02 03:04 UTC" in p.text_content("#entries")
    for width in [1366,1024,768,390]:
        p.set_viewport_size({"width":width,"height":768})
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth"),width
    p.click("#sanitizerTab")
    p.click("#settings")
    for width in [390,1024,1440]:
        p.set_viewport_size({"width":width,"height":800})
        assert p.eval_on_selector("#drawer","d=>d.scrollWidth<=d.clientWidth && d.offsetWidth<=440 && d.getBoundingClientRect().right>innerWidth-24"),width
    p.click("#close")
    p.click("#newCase")
    p.click("#notesTab")
    assert not p.input_value("#caseTitle") and not p.locator("#entries article").count()
    assert not errors and not requests,(errors,requests)
    print("Presentation, summary separation, investigation, handoff and encrypted file tests passed")
    browser.close()
