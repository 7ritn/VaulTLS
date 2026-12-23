import requests

from test_02_acme import admin_login

API = "http://127.0.0.1/api"


def create_token(page, name: str, user_id: int) -> str:
    page.goto("http://127.0.0.1/settings")
    page.click("#CreateTokenButton")
    page.fill("#tokenName", name)
    page.select_option("#tokenUser", str(user_id))
    page.click("#ConfirmCreateTokenButton")
    token = page.input_value("#CreatedToken")
    assert token.startswith("vtls_")
    return token


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_api_token(page):
    token = create_token(page, "e2e", 1)

    assert requests.get(f"{API}/certificates", headers=bearer(token)).status_code == 200
    assert requests.get(f"{API}/settings", headers=bearer(token)).status_code == 403

    page.reload()
    assert page.locator("td[id^='TokenLastUsed-']").inner_text() != "Never"
    page.click("button[id^='DeleteTokenButton-']")
    page.click("#ConfirmDeleteTokenButton")
    page.wait_for_selector("text=No API tokens")

    assert requests.get(f"{API}/certificates", headers=bearer(token)).status_code == 401


def test_api_token_of_oidc_user(context, page):
    """A user who only signs in through OIDC has no password, a token works all the same"""
    oidc_context = context.browser.new_context()
    oidc_page = oidc_context.new_page()
    oidc_page.goto("http://127.0.0.1/api/auth/oidc/login")
    oidc_page.fill("#username-textfield", "oidc")
    oidc_page.fill("#password-textfield", "password")
    oidc_page.click("#sign-in-button")
    oidc_page.click("#openid-consent-accept")
    oidc_page.wait_for_url("**/overview**")
    oidc_context.close()

    users = admin_login().get(f"{API}/users").json()
    user = next(user for user in users if user["email"] == "oidc@example.com")
    assert not user["has_password"]

    token = create_token(page, "oidc", user["id"])

    me = requests.get(f"{API}/auth/me", headers=bearer(token))
    assert me.status_code == 200
    assert me.json()["email"] == "oidc@example.com"
    assert requests.get(f"{API}/certificates", headers=bearer(token)).status_code == 200
    assert requests.get(f"{API}/users", headers=bearer(token)).status_code == 403
