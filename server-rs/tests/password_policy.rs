//! The rules for a new password: at least 15 characters, not the published
//! default `look_at_me`, and not the password it replaces. They apply wherever
//! a password is chosen: creating a user, changing a password (your own or,
//! as an admin, someone else's) and the change asked for at sign-in. A
//! password set before these rules still signs in.

mod support;

use serde_json::{Value, json};
use support::INITIAL_ADMIN_PASSWORD;
use support::api::{ApiFixture, Level, login_as};
use thewatcher_server::sodium;

const FOURTEEN: &str = "fourteen-chars";
const FIFTEEN: &str = "fifteen-chars!!";

/// An admin "admin" with a session, and a user "erin" whose current
/// password is `erin_password`, also with a session.
fn admin_and_erin(erin_password: &str) -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    let hash = sodium::hash_password(erin_password).expect("hash");
    fx.add_user_with_hash("erin@x.test", Level::Viewer, &hash);
    fx
}

fn erin_id(fx: &ApiFixture) -> i64 {
    fx.store
        .get_user_by_login("erin@x.test")
        .unwrap()
        .expect("erin")
        .user_id
}

fn erin_hash(fx: &ApiFixture) -> String {
    fx.store
        .get_user_by_login("erin@x.test")
        .unwrap()
        .expect("erin")
        .password_hash
}

fn sign_in(fx: &ApiFixture, body: &Value) -> (u16, Value) {
    let reply = fx
        .client
        .post_json("/api/login", &[], &body.to_string())
        .expect("the server answers");
    (reply.status, reply.json())
}

#[test]
fn given_the_rules_when_their_lengths_are_checked_then_fourteen_and_fifteen_are_the_edge() {
    // GIVEN / WHEN / THEN the constants the tests use sit on either side of the minimum
    assert_eq!(FOURTEEN.chars().count(), 14);
    assert_eq!(FIFTEEN.chars().count(), 15);
}

#[test]
fn given_an_admin_when_a_user_is_created_with_14_characters_then_it_is_400_and_with_15_it_is_made() {
    // GIVEN an admin
    let fx = admin_and_erin("erin-current-password");

    // WHEN users are created with 14 and with 15 characters
    let short = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(&json!({ "login": "short@x.test", "password": FOURTEEN })),
    );
    let long = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(&json!({ "login": "long@x.test", "password": FIFTEEN })),
    );

    // THEN only the second is made
    assert_eq!(short.status, 400);
    assert_eq!(short.body["error"], "password must be at least 15 characters");
    assert!(fx.store.get_user_by_login("short@x.test").unwrap().is_none());
    assert_eq!(long.status, 200, "{}", long.body);
    assert!(fx.store.get_user_by_login("long@x.test").unwrap().is_some());
}

#[test]
fn given_an_admin_when_a_password_of_14_two_byte_characters_is_chosen_then_characters_are_counted_not_bytes() {
    // GIVEN an admin
    let fx = admin_and_erin("erin-current-password");

    // WHEN users are created with 14 and 15 "é" (28 and 30 bytes)
    let fourteen = "é".repeat(14);
    let fifteen = "é".repeat(15);
    let short = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(&json!({ "login": "short@x.test", "password": fourteen })),
    );
    let long = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(&json!({ "login": "long@x.test", "password": fifteen })),
    );

    // THEN 14 characters are too few, however many bytes they take
    assert_eq!(short.status, 400);
    assert_eq!(long.status, 200, "{}", long.body);
}

#[test]
fn given_an_admin_when_a_user_is_created_with_the_published_default_then_it_is_refused_by_name() {
    // GIVEN an admin
    let fx = admin_and_erin("erin-current-password");

    // WHEN a user is created with look_at_me
    let res = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(&json!({ "login": "dflt@x.test", "password": "look_at_me" })),
    );

    // THEN it is refused, saying why
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "password must not be the default password");
}

#[test]
fn given_a_user_when_they_change_their_password_to_14_characters_then_it_is_400_and_unchanged() {
    // GIVEN erin, who knows her current password
    let fx = admin_and_erin("erin-current-password");
    let before = erin_hash(&fx);

    // WHEN she changes it to 14 characters
    let res = fx.request(
        "PUT",
        &format!("/api/users/{}/password", erin_id(&fx)),
        "erin@x.test",
        Some(&json!({ "current_password": "erin-current-password", "password": FOURTEEN })),
    );

    // THEN it is refused and her password is unchanged
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "password must be at least 15 characters");
    assert_eq!(erin_hash(&fx), before);
}

#[test]
fn given_a_user_when_they_change_their_password_to_the_same_one_then_it_is_400() {
    // GIVEN erin, who knows her current password
    let fx = admin_and_erin("erin-current-password");
    let before = erin_hash(&fx);

    // WHEN she "changes" it to the same password
    let res = fx.request(
        "PUT",
        &format!("/api/users/{}/password", erin_id(&fx)),
        "erin@x.test",
        Some(&json!({ "current_password": "erin-current-password", "password": "erin-current-password" })),
    );

    // THEN it is refused: nothing would change, yet her other sessions would end
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "password must differ from the current password");
    assert_eq!(erin_hash(&fx), before);
}

#[test]
fn given_an_admin_when_another_users_password_is_reset_to_their_current_one_then_it_is_400() {
    // GIVEN an admin and erin
    let fx = admin_and_erin("erin-current-password");
    let before = erin_hash(&fx);

    // WHEN the admin resets erin's password to the one she has
    let res = fx.request(
        "PUT",
        &format!("/api/users/{}/password", erin_id(&fx)),
        "admin",
        Some(&json!({ "password": "erin-current-password" })),
    );

    // THEN it is refused and nothing changes
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "password must differ from the current password");
    assert_eq!(erin_hash(&fx), before);
}

#[test]
fn given_an_admin_when_another_users_password_is_reset_to_14_characters_then_it_is_400() {
    // GIVEN an admin and erin
    let fx = admin_and_erin("erin-current-password");

    // WHEN the admin resets erin's password to 14 characters
    let res = fx.request(
        "PUT",
        &format!("/api/users/{}/password", erin_id(&fx)),
        "admin",
        Some(&json!({ "password": FOURTEEN })),
    );

    // THEN it is refused
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "password must be at least 15 characters");
}

#[test]
fn given_the_first_sign_in_when_the_new_password_has_14_characters_then_it_is_400_and_no_session_opens() {
    // GIVEN the built-in admin with its first password
    let fx = ApiFixture::new();

    // WHEN it signs in choosing a new password of 14 characters
    let (status, body) = sign_in(
        &fx,
        &json!({ "login": "thewatcher", "password": INITIAL_ADMIN_PASSWORD, "new_password": FOURTEEN }),
    );

    // THEN it is refused, and the first password still asks for a change
    assert_eq!(status, 400);
    assert_eq!(body["error"], "new_password must be at least 15 characters");
    let (status, body) = sign_in(
        &fx,
        &json!({ "login": "thewatcher", "password": INITIAL_ADMIN_PASSWORD }),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["password_change_required"], true);
}

#[test]
fn given_a_user_signing_in_when_the_new_password_is_the_current_one_then_it_is_400_and_no_session_opens() {
    // GIVEN erin, who knows her password
    let fx = admin_and_erin("erin-current-password");
    let before = erin_hash(&fx);

    // WHEN she signs in giving her password as the new one too
    let (status, body) = sign_in(
        &fx,
        &json!({
            "login": "erin@x.test",
            "password": "erin-current-password",
            "new_password": "erin-current-password",
        }),
    );

    // THEN it is refused, and her password is unchanged
    assert_eq!(status, 400);
    assert_eq!(body["error"], "new_password must differ from the current password");
    assert_eq!(erin_hash(&fx), before);
}

#[test]
fn given_a_user_whose_password_predates_the_rules_when_they_sign_in_then_it_still_works() {
    // GIVEN a user whose stored password has 5 characters
    let fx = ApiFixture::new();
    let hash = sodium::hash_password("short").expect("hash");
    fx.add_user_with_hash("old@x.test", Level::Viewer, &hash);

    // WHEN they sign in with it
    let mut client = fx.client.clone();
    let signed_in = login_as(&mut client, "old@x.test", "short");

    // THEN they are signed in: the rules apply to a new password only
    assert!(signed_in);
}
