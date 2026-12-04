import os
import time
from playwright.sync_api import sync_playwright, expect

unique_user = f"user_{int(time.time())}"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=False)
    page = browser.new_page()

    # FR5 & NFR-01 (Performance): Welcome page loads < 3s
    t0 = time.perf_counter()
    page.goto("http://localhost:5000/welcome")
    welcome_time = time.perf_counter() - t0
    assert welcome_time < 3.0, f"Welcome page too slow: {welcome_time:.2f}s"
    print(f"[PASS] FR5 & NFR-01: Welcome page loaded in {welcome_time:.3f}s (< 3.0s)")

    # FR1 & NFR-03 (Usability): Register new user
    page.goto("http://localhost:5000/register")
    page.fill('#username', unique_user)
    page.fill('#email', f"{unique_user}@example.com")
    page.fill('#password', "Password123!")
    page.click('button[type="submit"]')
    expect(page).to_have_url("http://localhost:5000/login")
    print("[PASS] FR1: New user registered successfully")

    # FR1 (Duplicate Check) & NFR-04 (Reliability)
    page.goto("http://localhost:5000/register")
    page.fill('#username', unique_user)
    page.fill('#email', f"other_{unique_user}@example.com")
    page.fill('#password', "Password123!")
    page.click('button[type="submit"]')
    expect(page.locator("body")).to_contain_text("Username already in use.")
    print("[PASS] FR1 & NFR-04: Duplicate username handled gracefully")

    # FR7: Log in
    page.goto("http://localhost:5000/login")
    page.fill('#username', unique_user)
    page.fill('#password', "Password123!")
    page.click('button[type="submit"]')
    expect(page.locator("nav")).to_contain_text(f"Signed in as: {unique_user}")
    print("[PASS] FR7: User logged in successfully")

    # FR2, FR3 & NFR-02 (XSS Check): Post two notes & verify newest-first order
    page.goto("http://localhost:5000/board")
    page.fill('[name="content"]', "First Note")
    page.click('button[type="submit"]')
    expect(page.locator("body")).to_contain_text("First Note")

    xss_note = "<script>alert('xss')</script> Second Note"
    page.fill('[name="content"]', xss_note)
    page.click('button[type="submit"]')
    expect(page.locator("body")).to_contain_text(xss_note)

    board_text = page.inner_text("body")
    assert board_text.index("Second Note") < board_text.index("First Note"), "FR3 Failed: Not newest first"
    print("[PASS] FR2, FR3 & NFR-02: Notes posted, ordered newest-first, and XSS escaped")

    # NFR-04 (Reliability): Over-length note (>500 chars) rejected cleanly
    page.fill('[name="content"]', "A" * 550)
    page.click('button[type="submit"]')
    expect(page.locator("body")).to_contain_text("Notes must be 1-500 characters")
    print("[PASS] NFR-04: Oversized input (>500 chars) rejected without error")

    # FR4, NFR-01 (Search < 2s) & NFR-02 (SQLitw Check)
    t0 = time.perf_counter()
    page.goto("http://localhost:5000/search?q=Second")
    search_time = time.perf_counter() - t0
    assert search_time < 2.0, f"Search too slow: {search_time:.2f}s"
    expect(page.locator("body")).to_contain_text("Second Note")

    page.goto("http://localhost:5000/search?q=' OR '1'='1")
    expect(page.locator("body")).not_to_contain_text("First Note")
    print(f"[PASS] FR4, NFR-01 & NFR-02: Search returned in {search_time:.3f}s (< 2.0s) and SQLi neutralized")

    # FR6: View Profile
    page.goto("http://localhost:5000/profile")
    expect(page.locator("body")).to_contain_text("****")
    print("[PASS] FR6: Logged-in user viewed profile with masked API key")

    # FR8: Non-admin blocked from /admin (403)
    res_admin = page.goto("http://localhost:5000/admin")
    assert res_admin.status == 403
    print("[PASS] FR8: Non-admin blocked from /admin (403 Forbidden)")

    # FR7: Logout
    page.goto("http://localhost:5000/logout")
    expect(page.locator("nav")).to_contain_text("Login")
    print("[PASS] FR7: User logged out cleanly")

    # FR9: Verify security.log recorded events
    log_path = os.path.join("logs", "security.log")
    if os.path.exists(log_path):
        with open(log_path, "r") as f:
            logs = f.read()
        assert "USER_REGISTERED" in logs and "POSTC_CREATED" in logs and "LOGOUT" in logs
        print("[PASS] FR9: Security events verified in logs/security.log")

    browser.close()
