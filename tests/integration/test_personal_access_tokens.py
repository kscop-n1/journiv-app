"""Public API acceptance tests for password-independent integration PATs."""
from __future__ import annotations

from tests.lib import ApiUser, JournivApiClient


def test_pat_survives_password_change_and_revoke(
    api_client: JournivApiClient,
    api_user: ApiUser,
    journal_factory,
) -> None:
    journal = journal_factory(title="Voice Diary")
    other_journal = journal_factory(title="Private journal")

    created = api_client.request(
        "POST",
        "/personal-access-tokens",
        token=api_user.access_token,
        expected=(201,),
        json={"name": "Voice Diary", "journal_id": journal["id"]},
    ).json()
    pat = created["token"]
    assert pat.startswith("jv_pat_")
    assert created["journal_id"] == journal["id"]

    identity = api_client.request(
        "GET", "/integration/me", token=pat, expected=(200,)
    ).json()
    assert identity["user_id"] == api_user.user_id
    assert identity["journal_id"] == journal["id"]

    visible_journals = api_client.request(
        "GET", "/integration/journals", token=pat, expected=(200,)
    ).json()
    assert [item["id"] for item in visible_journals] == [journal["id"]]
    assert other_journal["id"] not in {item["id"] for item in visible_journals}

    new_password = f"Changed-{api_user.password}"
    api_client.request(
        "PUT",
        "/users/me",
        token=api_user.access_token,
        expected=(200,),
        json={
            "current_password": api_user.password,
            "new_password": new_password,
        },
    )
    assert api_client.login(api_user.email, new_password)["access_token"]
    assert api_client.request(
        "POST",
        "/auth/login",
        expected=(401,),
        json={"email": api_user.email, "password": api_user.password},
    ).status_code == 401

    assert api_client.request(
        "GET", "/integration/me", token=pat, expected=(200,)
    ).json()["journal_id"] == journal["id"]

    new_access_token = api_client.login(api_user.email, new_password)["access_token"]
    api_client.request(
        "DELETE",
        f"/personal-access-tokens/{created['id']}",
        token=new_access_token,
        expected=(200,),
    )
    assert api_client.request(
        "GET", "/integration/me", token=pat, expected=(401,)
    ).status_code == 401
