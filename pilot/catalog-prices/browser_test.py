"""Exercise the downloadable HTML with network access disabled."""
from pathlib import Path
import os

from playwright.sync_api import expect, sync_playwright


HERE = Path(__file__).resolve().parent


def upload(field, content):
    field.set_input_files({"name": "catalog.csv", "mimeType": "text/csv", "buffer": content.encode()})


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("OAEN_TEST_BROWSER"))
    page = browser.new_page(offline=True)
    page.goto((HERE / "check.html").as_uri())
    approved, candidate = page.locator("#approved"), page.locator("#candidate")
    run, status = page.locator("#run"), page.get_by_role("status")
    expect(run).to_be_disabled()
    approved.set_input_files(HERE / "approved.csv")
    candidate.set_input_files(HERE / "candidate.csv")
    run.click()
    expect(status).to_contain_text("要確認 4件")
    rows = page.locator("tbody tr")
    expect(rows).to_have_count(4)
    expect(rows.first).to_contain_text("120 JPY（3行目）")

    header = "\ufeffsku,price,currency,note\r\n"
    upload(approved, header + '"001,青",12345678901234567.01,JPY,"two\nlines"\r\n')
    upload(candidate, header + '"001,青",012345678901234567.010,JPY,"a ""quote"""\r\n')
    expect(rows).to_have_count(0)
    run.click()
    expect(status).to_contain_text("要確認 0件")
    upload(candidate, header + '"001,青",12345678901234567.02,JPY,x\n')
    run.click()
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("JPY（3行目）")
    upload(candidate, header + "x,1,USD,x\nx,2,USD,x\n")
    run.click()
    expect(status).to_contain_text("重複")
    expect(rows).to_have_count(0)
    browser.close()
