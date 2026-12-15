"""Detection-engine upgrade (spec phases) — regression tests.

Grows phase by phase; every test names the spec section it pins.
"""
from app.modules import enrichment, smart_scan
from app.modules.domain_checker import evaluate_domain, lookalike_permutations
from app.modules.email_analyzer import analyze_email
from app.modules.file_scanner import scan_file
from app.modules.message_analyzer import analyze_message
from app.modules.password_lab import assess_password
from app.modules.secret_scanner import scan_secrets
from app.modules.tls_inspector import grade_certificate
from app.modules.url_analyzer import analyze_url
from app.modules.web_audit import audit_headers


def _codes(result) -> set[str]:
    return {f["code"] for f in result["findings"]}


# ── Phase 1: enrichment source-access layer (spec §2/§6) ───────────

def test_ttl_cache_roundtrip_and_expiry():
    cache = enrichment.TTLCache(ttl_seconds=60)
    assert cache.get("k") is None
    cache.put("k", {"v": 1})
    assert cache.get("k") == {"v": 1}
    stale = enrichment.TTLCache(ttl_seconds=-1)
    stale.put("k", 1)
    assert stale.get("k") is None


def test_circuit_breaker_opens_and_recovers():
    breaker = enrichment.CircuitBreaker(failure_threshold=2, cooldown_seconds=0.0)
    assert breaker.allow()
    breaker.record_failure()
    breaker.record_failure()
    # Cooldown of 0 means the next trial call is allowed immediately,
    # and a success fully closes the breaker again.
    assert breaker.allow()
    breaker.record_success()
    assert breaker.allow()


def test_fetch_json_degrades_to_none_on_error():
    breaker = enrichment.CircuitBreaker(failure_threshold=1, cooldown_seconds=600)
    breaker.record_failure()
    # Open breaker: no network attempt is even made.
    assert enrichment.fetch_json("https://rdap.org/domain/example.com", breaker=breaker) is None


# ── Phase 1: prevention on 100% of findings (spec §7/§14) ──────────

def test_every_finding_carries_a_fix_across_engines():
    samples = [
        analyze_url("http://192.168.10.5/paypal/login/verify").as_dict(),
        analyze_url("https://example.com/").as_dict(),
        analyze_email("From: CEO <ceo@company.com>\nAuthentication-Results: mx; spf=fail\n",
                      "Urgent wire transfer, keep this confidential."),
        analyze_message("Your parcel is held — pay customs fee Rs 49: http://x.xyz"),
        analyze_message("hello there friend"),
        scan_secrets("token = <redacted>"),
        scan_file("invoice.pdf.exe", b"MZ" + b"\x00" * 64),
        evaluate_domain("example.com", {
            "a": [], "aaaa": [], "mx": [], "ns": [], "spf": [], "dmarc": [],
            "caa": [], "cname": [], "cname_resolves": True, "dkim": [], "rdap_created": None,
        }),
    ]
    for result in samples:
        for finding in result["findings"]:
            assert finding.get("fix"), f"finding {finding['code']} has no prevention/fix"
        for signal in result.get("signals", []):
            assert signal["prevention"], f"signal {signal['id']} has no prevention"


# ── Phase 2: URL evasion counters (spec §5.1/§8) ────────────────────

def test_url_tab_in_scheme_is_still_dangerous():
    r = analyze_url("java\tscript:alert(1)")
    assert "dangerous-scheme" in _codes(r.as_dict())


def test_url_pure_foreign_script_homograph_matches_brand_skeleton():
    # р, а, у are Cyrillic; the label renders as "paypal" but is not.
    r = analyze_url("http://раураl.com/login")
    codes = _codes(r.as_dict())
    assert "homograph-host" in codes
    assert r.risk_score >= 40


def test_url_real_brand_domain_not_flagged_as_homograph():
    r = analyze_url("https://www.paypal.com/signin")
    assert "homograph-host" not in _codes(r.as_dict())


# ── Phase 3: domain lookalikes + TLS notes (spec §5.6/§5.7) ────────

_BASE = {
    "a": ["1.2.3.4"], "aaaa": [], "mx": ["10 mail.example.com"], "ns": ["ns1.example.com"],
    "spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"], "caa": [],
    "cname": [], "cname_resolves": True, "dkim": [], "rdap_created": None,
}


def test_lookalike_permutations_are_bounded_and_exclude_original():
    perms = lookalike_permutations("paypal.com")
    assert all(p != "paypal.com" for p in perms)
    assert any(p == "paypa.com" for p in perms)    # deletion
    assert any(p == "paypal.co" for p in perms)    # TLD swap
    assert len(perms) <= 40


def test_resolving_lookalike_is_a_zero_point_note():
    base = evaluate_domain("example.com", dict(_BASE))
    noted = evaluate_domain("example.com", {**_BASE, "lookalikes_resolving": ["examp1e.com"]})
    assert noted["score"] == base["score"]
    assert "lookalike-resolving" in _codes(noted)


def test_tls_wildcard_and_newly_issued_are_zero_point_notes():
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
        "notAfter": "Dec 31 23:59:59 2099 GMT",
        "notBefore": "Jan 1 00:00:00 2099 GMT",
    }
    from datetime import datetime, timezone
    plain = grade_certificate("example.com", {**cert, "subjectAltName": (("DNS", "example.com"),)}, "TLSv1.3", True, now=datetime(2099, 6, 1, tzinfo=timezone.utc))
    noted = grade_certificate("example.com", cert, "TLSv1.3", True, now=datetime(2099, 6, 1, tzinfo=timezone.utc))
    assert noted["score"] == plain["score"]
    assert "tls-wildcard" in _codes(noted)
    fresh = grade_certificate("example.com", cert, "TLSv1.3", True, now=datetime(2099, 1, 3, tzinfo=timezone.utc))
    assert "tls-newly-issued" in _codes(fresh)


# ── Phase 4: email Received-chain forensics (spec §5.4) ─────────────

def test_email_private_originating_hop_flagged():
    headers = (
        "From: Bank <alerts@bank.example.com>\n"
        "Authentication-Results: mx; spf=pass dkim=pass dmarc=pass\n"
        "Received: from mx.bank.example.com (mx.bank.example.com [93.184.216.34]) by mx.google.com\n"
        "Received: from laptop (unknown [192.168.1.45]) by mx.bank.example.com\n"
    )
    r = analyze_email(headers, "Your statement is ready.")
    assert "received-private-hop" in _codes(r)


def test_email_public_origin_not_flagged():
    headers = (
        "From: Bank <alerts@bank.example.com>\n"
        "Authentication-Results: mx; spf=pass dkim=pass dmarc=pass\n"
        "Received: from mx.bank.example.com (mx.bank.example.com [93.184.216.34]) by mx.google.com\n"
    )
    r = analyze_email(headers, "Your statement is ready.")
    assert "received-private-hop" not in _codes(r)


# ── Phase 5: message playbooks (spec §5.5) ──────────────────────────

def test_message_sextortion_and_tax_and_forwarded_playbooks():
    assert "sextortion" in _codes(analyze_message("I have recorded your webcam. Pay or I will share the video with your contacts."))
    assert "tax-refund-scam" in _codes(analyze_message("Your income tax refund is pending. Claim your refund here to receive it."))
    assert "forwarded-chain" in _codes(analyze_message("Forwarded many times: Good morning, share this with 10 friends"))


# ── Phase 6: password zxcvbn-style reporting (spec §5.2) ────────────


def test_password_strength_score_and_crack_times_present():
    weak = assess_password("password")
    assert weak["strength_score"] == 0
    strong = assess_password("Tr7!mango-BICYCLE-92#quartz")
    assert strong["strength_score"] >= 3
    assert strong["guesses_log10"] > weak["guesses_log10"]
    assert set(strong["crack_times"]) == {"online_throttled", "offline_fast_hash"}
    # Legacy contract untouched.
    assert strong["label"] in ("strong", "excellent") and "score" in strong


# ── Phase 7: file IOC values, LNK, HTML smuggling (spec §5.3) ──────

def test_file_ioc_values_extracted():
    payload = b"contact admin@evil.example.com or http://198.51.100.9:8080/drop and pay 0x" + b"a" * 40
    # use a genuinely public-looking IP for realism in the fixture
    payload = payload.replace(b"198.51.100.9", b"45.155.204.9")
    r = scan_file("notes.txt", payload)
    assert any(v == "45.155.204.9:8080" for v in r["iocs"]["ips"])
    assert any(e == "admin@evil.example.com" for e in r["iocs"]["emails"])


def test_file_wallet_ioc_requires_base58_alphabet():
    valid = "1" + "a" * 30
    # 'l' is not in the Base58 alphabet, so this must not be a wallet IOC.
    invalid = "1" + "l" * 30
    r = scan_file("notes.txt", f"pay {valid} not {invalid}".encode())
    assert any(w == valid for w in r["iocs"]["wallets"])
    assert all(w != invalid for w in r["iocs"]["wallets"])
    assert r["external_engines"] == {"yara": "not-configured", "clamav": "not-configured"}


def test_file_lnk_with_shell_target_flagged():
    lnk = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46" + \
          "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc aGVsbG8=".encode("utf-16-le")
    r = scan_file("invoice.lnk", lnk)
    assert "lnk-suspicious-target" in _codes(r)


def test_file_html_smuggling_flagged():
    html = b"<html><script>var b=atob('TVqQ...');var u=URL.createObjectURL(new Blob([b]));</script></html>"
    r = scan_file("report.html", html)
    assert "html-smuggling" in _codes(r)


# ── Phase 8: web-audit CSP strength + HSTS quality (spec §5.8) ─────


def test_audit_weak_csp_flagged_without_score_change():
    strong = audit_headers("https://x.example", {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; script-src 'self'",
        "x-content-type-options": "nosniff", "x-frame-options": "DENY",
        "referrer-policy": "no-referrer", "permissions-policy": "camera=()",
    }, [], https=True)
    weak = audit_headers("https://x.example", {
        "strict-transport-security": "max-age=300",
        "content-security-policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval' *",
        "x-content-type-options": "nosniff", "x-frame-options": "DENY",
        "referrer-policy": "no-referrer", "permissions-policy": "camera=()",
    }, [], https=True)
    codes = _codes(weak)
    assert {"csp-unsafe-inline", "csp-unsafe-eval", "csp-wildcard", "hsts-weak"} <= codes
    assert "csp-unsafe-inline" not in _codes(strong)
    assert weak["score"] == strong["score"]  # notes never move the posture score


# ── Phase 9: secret scanner provider formats (spec §5.9) ────────────

def test_secret_scanner_new_provider_formats():
    blob = (
        "anthropic = sk-ant-" + "x" * 30 + "\n"
        "npm = npm_" + "a" * 36 + "\n"
        "twilio = SK" + "0" * 32 + "\n"
    )
    r = scan_secrets(blob)
    codes = _codes(r)
    assert {"secret-anthropic-key", "secret-npm-token", "secret-twilio-key"} <= codes
    import json as _json
    assert "x" * 30 not in _json.dumps(r)  # masked, never raw


# ── Phase 10: smart-scan aggregation, SSE signals, endpoints ───────

def test_smart_scan_message_with_secret_also_runs_secret_engine():
    out = smart_scan.smart_scan("Please pay the parcel fee with card 4111 1111 1111 1111 today")
    assert out["detected_type"] == "message"
    assert "secret" in out["engines_ran"]
    assert out["sub_results"] and out["sub_results"][0]["detected_type"] == "secret"
    assert out["risk_score"] == max(out["result"]["risk_score"], out["sub_results"][0]["risk_score"])


def test_batch_endpoint_bounded_and_routed(client):
    r = client.post("/api/tools/batch", json={"items": [
        {"kind": "url", "input": "http://192.168.10.5/paypal/login"},
        {"kind": "message", "input": "hello there friend"},
        {"kind": "password", "input": "Tr7!mango-BICYCLE-92#quartz"},
    ]})
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 3
    assert body["results"][0]["risk_score"] >= 70
    assert body["results"][2]["kind"] == "password"
    too_many = client.post("/api/tools/batch", json={"items": [{"kind": "message", "input": "x"}] * 11})
    assert too_many.status_code == 422


def test_attachment_alias_matches_file_endpoint(client):
    data = b"MZ" + b"\x00" * 32
    a = client.post("/api/tools/file", files={"file": ("x.pdf", data)}).json()
    b = client.post("/api/tools/attachment", files={"file": ("x.pdf", data)}).json()
    assert a["risk_score"] == b["risk_score"] and a["sha256"] == b["sha256"]


def test_qr_endpoint_is_honest_when_no_decoder(client):
    r = client.post("/api/tools/qr", files={"file": ("qr.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)})
    assert r.status_code == 200
    body = r.json()
    # No decoder library exists in this environment: the contract is
    # degraded + inconclusive, never a fabricated 'safe'.
    assert body["verdict"] == "inconclusive" and body["risk_score"] is None
    assert body["meta"]["degraded"] is True


# ── Phase 11: calibration corpus gates (spec §10) ───────────────────

def test_otp_delivery_message_is_not_bait():
    r = analyze_message("Your OTP is 482913 for the transaction. Do not share it with anyone. - HDFC Bank")
    assert "credential-bait" not in _codes(r)
    assert r["risk_score"] < 40


def test_legit_parcel_delivery_is_not_digital_arrest():
    r = analyze_message("Your parcel will arrive tomorrow between 10 am and 2 pm.")
    assert "digital-arrest" not in _codes(r)
    assert r["risk_score"] < 20


def test_playbook_floor_lifts_unambiguous_scams_to_caution():
    assert analyze_message("You are under digital arrest for money laundering.")["risk_score"] >= 40
    assert analyze_email("From: HR <hr@company.com>\nAuthentication-Results: mx; spf=pass dkim=pass dmarc=pass\n",
                         "Please update my direct deposit — salary will be paid to a new account.")["risk_score"] >= 40
