import plistlib

from playwright.sync_api import expect

CERT_NAME = "e2e_profile_cert"
PKCS12 = "com.apple.security.pkcs12"
ROOT = "com.apple.security.root"


def open_overview(page):
    page.goto("http://127.0.0.1/overview")
    page.wait_for_url("**/overview")


def cert_id_by_name(page, name):
    row = page.locator(".active-certs tbody tr", has_text=name)
    expect(row).to_have_count(1)
    return row.locator("td[id^='CaId-']").get_attribute("id").split("-", 1)[1]


def set_profile_switches(page, minimal, complete):
    page.goto("http://127.0.0.1/settings")
    page.wait_for_url("**/settings")
    page.locator("#common-apple-profile-minimal").set_checked(minimal)
    page.locator("#common-apple-profile-complete").set_checked(complete)
    page.click("button:has-text('Save')")
    expect(page.locator(".alert-success")).to_be_visible()


def read_profile(download):
    assert download.suggested_filename == f"{CERT_NAME}.mobileconfig"
    with open(download.path(), "rb") as file:
        profile = plistlib.load(file)
    assert profile["PayloadType"] == "Configuration"
    return profile["PayloadContent"]


def test_minimal_profile(page):
    open_overview(page)
    page.click("button:has-text('Create New Certificate')")
    page.fill("#certName", CERT_NAME)
    page.select_option("#userId", "1")
    page.fill("#certPassword", "password")
    page.click("button:has-text('Create Certificate')")
    cert_id = cert_id_by_name(page, CERT_NAME)

    page.click(f"#ProfileDropdown-{cert_id}")
    # The complete variant is off by default
    expect(page.locator(f"#ProfileCompleteButton-{cert_id}")).to_have_count(0)
    with page.expect_download() as download:
        page.click(f"#ProfileMinimalButton-{cert_id}")

    payloads = read_profile(download.value)
    assert [payload["PayloadType"] for payload in payloads] == [PKCS12]
    assert "Password" not in payloads[0]
    assert len(payloads[0]["PayloadContent"]) > 0


def test_complete_profile(page):
    set_profile_switches(page, True, True)
    try:
        open_overview(page)
        cert_id = cert_id_by_name(page, CERT_NAME)

        page.click(f"#ProfileDropdown-{cert_id}")
        page.click(f"#ProfileCompleteButton-{cert_id}")
        expect(page.locator(".modal-body .text-warning")).to_contain_text("password in clear text")
        with page.expect_download() as download:
            page.click("#ProfileCompleteConfirm")

        payloads = read_profile(download.value)
        assert [payload["PayloadType"] for payload in payloads] == [PKCS12, ROOT]
        assert payloads[0]["Password"] == "password"
    finally:
        set_profile_switches(page, True, False)


def test_profiles_disabled(page):
    set_profile_switches(page, False, False)
    try:
        open_overview(page)
        cert_id = cert_id_by_name(page, CERT_NAME)
        expect(page.locator(f"#DownloadButton-{cert_id}")).to_be_visible()
        expect(page.locator(f"#ProfileDropdown-{cert_id}")).to_have_count(0)
    finally:
        set_profile_switches(page, True, False)
