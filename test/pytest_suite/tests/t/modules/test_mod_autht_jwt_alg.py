r"""Regression test for the mod_autht_jwt ``alg`` header prefix match.

``verify_cb()`` in modules/aaa/mod_autht_jwt.c compared the JWS ``alg``
header parameter with:

    strncmp(alg->v->value.string.p, "HS256", alg->v->value.string.len)
    strncmp(alg->v->value.string.p, "none",  alg->v->value.string.len)

in both the "is this algorithm configured" pass and the "verify with this
key" pass. Since ``n`` is the length of the *token's* alg string, not the
length of the literal, every proper prefix of "HS256" ("H", "HS", "HS2",
"HS25", even the empty string) and every prefix of "none" ("n", "no",
"non") satisfied the comparison. RFC 8725 s3.1 requires the ``alg`` value
to be validated explicitly (exact match against the expected value), and
RFC 7515 s4.1.1 defines ``alg`` as a StringOrURI compared as a whole.

This is the same defect class as BZ 69946 (claim-name prefix matching,
fixed for the claims only); the ``alg`` comparisons were left with the
reversed length argument.

These tests build real HS256 JWTs with variant ``alg`` header values,
correctly signed with the configured secret. Before the fix the prefix
variants pass the algorithm gate (200); after the fix they must be
rejected (401). The "none" location exercises the unsecured-JWT side:
there a prefix alg value ("n") was accepted with no signature at all.
"""

import base64
import hashlib
import hmac
import json

import pytest

from apache_pytest import need_module

# Kept in sync with apache_pytest.config.TestConfig.AUTHT_JWT_SECRET, which
# writes this value to the file AuthtJwtVerify loads before httpd starts.
SECRET = b"bz69946-test-secret-do-not-use-in-prod"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt_alg(alg: str, claims: dict) -> str:
    header = _b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    signing_input = f"{header}.{payload}".encode()
    sig = hmac.new(SECRET, signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url(sig)}"


def _skip_unless_functional(http, url):
    """As in test_mod_autht_jwt.py: need_module() only checks that the
    module is loaded, not that it was built with apr_jose/JWT support
    (BZ 70276/70277). A stub build serves the location unauthenticated
    (200); a functional build rejects the bare request with 401."""
    r = http.GET(url)
    if r.status_code != 401:
        pytest.skip(
            "mod_autht_jwt built without JOSE/JWT support "
            f"(stub build, BZ 70276/70277; got {r.status_code} with no Authorization header)"
        )


CLAIMS = {"aud": "autht-jwt-test", "sub": "alice"}


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_hs256_exact_match_is_accepted(http):
    """Sanity check: the exact 'HS256' alg with a valid signature works."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    token = _make_jwt_alg("HS256", CLAIMS)
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, (
        f"expected 200 for a valid HS256 token, got {r.status_code}"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_hs256_wrong_sig_is_rejected(http):
    """Sanity check: a bad signature is rejected regardless of alg."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(CLAIMS).encode())
    sig = hmac.new(b"wrong-secret", f"{header}.{payload}".encode(),
                   hashlib.sha256).digest()
    token = f"{header}.{payload}.{_b64url(sig)}"
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        f"expected 401 for a forged signature, got {r.status_code}"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_prefix_hs25_is_rejected(http):
    """'HS25' is a proper prefix of 'HS256' and must not pass the algorithm
    gate, even with a correctly computed HMAC over the token as sent."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    token = _make_jwt_alg("HS25", CLAIMS)
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        "alg validation bypass: a token with alg 'HS25' (prefix of 'HS256') "
        f"was accepted (got {r.status_code})"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_single_char_prefix_is_rejected(http):
    """The shortest prefix, 'H', must not be treated as 'HS256'."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    token = _make_jwt_alg("H", CLAIMS)
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        "alg validation bypass: a token with alg 'H' (prefix of 'HS256') "
        f"was accepted (got {r.status_code})"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_empty_is_rejected(http):
    """The empty alg string must not satisfy either configured algorithm
    (strncmp with n == 0 always returns 0)."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    token = _make_jwt_alg("", CLAIMS)
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        "alg validation bypass: a token with an empty alg value was "
        f"accepted (got {r.status_code})"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_trailing_junk_after_nul_is_rejected(http):
    """'HS256\\u0000junk' starts with the exact literal bytes 'HS256' plus a
    NUL, then attacker-chosen bytes; it must not be treated as 'HS256'."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    token = _make_jwt_alg("HS256\0junk", CLAIMS)
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        "alg validation bypass: a token with alg 'HS256\\u0000junk' was "
        f"accepted (got {r.status_code})"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_alg_unrelated_algorithm_is_rejected(http):
    """An algorithm that is neither 'none' nor 'HS256' is rejected."""
    _skip_unless_functional(http, "/autht-jwt-test/")
    token = _make_jwt_alg("ES256", CLAIMS)
    r = http.GET("/autht-jwt-test/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        f"expected 401 for unsupported alg 'ES256', got {r.status_code}"
    )


# --- the unsecured-JWT (AuthtJwtVerify none) side ---


def _make_jwt_unsigned(alg: str, claims: dict) -> str:
    header = _b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    return f"{header}.{payload}."


NONE_CLAIMS = {"aud": "autht-jwt-none-test", "sub": "alice"}


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_none_alg_exact_is_accepted(http):
    """Sanity check: the exact 'none' alg is accepted on a location that
    explicitly configures AuthtJwtVerify none (opt-in unsecured JWTs)."""
    _skip_unless_functional(http, "/autht-jwt-none-test/")
    token = _make_jwt_unsigned("none", NONE_CLAIMS)
    r = http.GET("/autht-jwt-none-test/",
                 headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, (
        f"expected 200 for an exact 'none' alg token, got {r.status_code}"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_none_alg_prefix_is_rejected(http):
    """'n' is a proper prefix of 'none' and must not be accepted as the
    unsecured-JWT algorithm (before the fix this token was AUTHT_GRANTED
    with no signature at all)."""
    _skip_unless_functional(http, "/autht-jwt-none-test/")
    token = _make_jwt_unsigned("n", NONE_CLAIMS)
    r = http.GET("/autht-jwt-none-test/",
                 headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        "alg validation bypass: a token with alg 'n' (prefix of 'none') "
        f"was accepted without a signature (got {r.status_code})"
    )


@need_module("autht_jwt", "auth_bearer", "autht_core")
def test_jwt_none_alg_empty_is_rejected(http):
    """The empty alg must not be accepted as 'none' either."""
    _skip_unless_functional(http, "/autht-jwt-none-test/")
    token = _make_jwt_unsigned("", NONE_CLAIMS)
    r = http.GET("/autht-jwt-none-test/",
                 headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, (
        "alg validation bypass: a token with an empty alg value was "
        f"accepted without a signature (got {r.status_code})"
    )
