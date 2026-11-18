"""Password visibility controls render accessibly and toggle client-side only."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app.db import get_db
from app.services.auth_service import PASSWORD_HASH_METHOD


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _create_user(app, *, must_change_password=False):
    with app.app_context():
        cursor = get_db().execute(
            "INSERT INTO users (full_name, email, password_hash, role, status, must_change_password) "
            "VALUES (?, ?, ?, 'creator_admin', 'active', ?)",
            (
                "Visibility Test User",
                "visibility@example.edu",
                generate_password_hash("Visibility-Test-Password-482!", method=PASSWORD_HASH_METHOD),
                int(must_change_password),
            ),
        )
        get_db().commit()
        return cursor.lastrowid


def _csrf_token(client):
    response = client.get("/login")
    return re.search(r'<meta name="csrf-token" content="([^"]+)"', response.get_data(as_text=True)).group(1)


def _sign_in(client):
    token = _csrf_token(client)
    return client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "visibility@example.edu",
            "password": "Visibility-Test-Password-482!",
        },
    )


def _toggle_markup(html, input_id):
    pattern = (
        rf'<input class="password-field-input" id="{re.escape(input_id)}"[^>]*type="password"[^>]*>'
        rf'\s*<button class="password-toggle" type="button" data-password-toggle '
        rf'aria-controls="{re.escape(input_id)}" aria-label="Show password" '
        rf'aria-pressed="false" title="Show password">'
    )
    assert re.search(pattern, html)


def test_login_password_is_hidden_and_has_accessible_non_submit_toggle(initialized_app):
    response = initialized_app.test_client().get("/login")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    _toggle_markup(html, "password")
    assert "password_visibility.js" in html
    assert 'class="password-icon-show"' in html
    assert 'class="password-icon-hide"' in html


def test_change_password_fields_have_independent_toggles_and_survive_validation_error(initialized_app):
    _create_user(initialized_app)
    client = initialized_app.test_client()
    assert _sign_in(client).status_code == 302

    response = client.get("/account/change-password")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    for input_id in ("current_password", "new_password", "confirm_password"):
        _toggle_markup(html, input_id)
    assert html.count('class="password-toggle"') == 3
    assert 'id="new_password"' in html and 'minlength="10"' in html and 'maxlength="128"' in html

    token = re.search(r'<meta name="csrf-token" content="([^"]+)"', html).group(1)
    rejected = client.post(
        "/account/change-password",
        data={
            "csrf_token": token,
            "current_password": "Visibility-Test-Password-482!",
            "new_password": "Another-Password-482!",
            "confirm_password": "Does-Not-Match-482!",
        },
    )
    assert rejected.status_code == 200
    rejected_html = rejected.get_data(as_text=True)
    assert "The new passwords do not match." in rejected_html
    for input_id in ("current_password", "new_password", "confirm_password"):
        _toggle_markup(rejected_html, input_id)


def test_forced_password_change_has_toggles_for_both_new_password_fields(initialized_app):
    _create_user(initialized_app, must_change_password=True)
    client = initialized_app.test_client()
    assert _sign_in(client).status_code == 302
    html = client.get("/account/change-password").get_data(as_text=True)

    assert 'id="current_password"' not in html
    _toggle_markup(html, "new_password")
    _toggle_markup(html, "confirm_password")
    assert html.count('class="password-toggle"') == 2


def test_javascript_toggles_each_control_without_submitting_form():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is unavailable; browser script behavior was not runtime-tested")

    harness = r'''
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const inputs = new Map();
const buttons = [];
let submitCount = 0;
function makeButton(id) {
  const attrs = new Map([["aria-controls", id], ["aria-label", "Show password"], ["title", "Show password"], ["aria-pressed", "false"]]);
  const listeners = {};
  const icons = { ".password-icon-show": { hidden: false }, ".password-icon-hide": { hidden: true } };
  const button = {
    type: "button",
    getAttribute: (key) => attrs.get(key),
    setAttribute: (key, value) => attrs.set(key, value),
    querySelector: (selector) => icons[selector],
    addEventListener: (type, callback) => { listeners[type] = callback; },
    click: () => { listeners.click({ preventDefault() { submitCount += 1; } }); },
    attrs,
    icons,
  };
  buttons.push(button);
  return button;
}
inputs.set("first", { type: "password" });
inputs.set("second", { type: "password" });
const first = makeButton("first");
const second = makeButton("second");
global.document = { querySelectorAll: () => buttons, getElementById: (id) => inputs.get(id) };
vm.runInThisContext(fs.readFileSync(process.argv[1], "utf8"));
first.click();
assert.equal(inputs.get("first").type, "text");
assert.equal(first.attrs.get("aria-label"), "Hide password");
assert.equal(first.attrs.get("aria-pressed"), "true");
assert.equal(first.icons[".password-icon-show"].hidden, true);
assert.equal(first.icons[".password-icon-hide"].hidden, false);
assert.equal(inputs.get("second").type, "password");
first.click();
assert.equal(inputs.get("first").type, "password");
assert.equal(first.attrs.get("aria-label"), "Show password");
second.click();
assert.equal(inputs.get("second").type, "text");
assert.equal(first.type, "button");
assert.equal(second.type, "button");
assert.equal(submitCount, 0);
'''
    result = subprocess.run(
        [node, "-e", harness, str(PROJECT_ROOT / "app" / "static" / "js" / "password_visibility.js")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
