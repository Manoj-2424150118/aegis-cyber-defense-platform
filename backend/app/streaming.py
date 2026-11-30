"""Server-Sent Events streaming for the live agent view.

Each analyser engine is genuinely staged (see the modules' ``iter_*_stages``):
a step event is emitted only after that stage has actually executed, with
the findings that stage produced and the running score. A short pacing
delay keeps the trace legible — it delays *display*, never fabricates
results. The final ``result`` event carries exactly the payload the
classic JSON endpoint returns (the engines are deterministic; parity is
covered by tests).
"""
from __future__ import annotations

import asyncio
import functools
import json
import logging

from app.modules import domain_checker, tls_inspector, web_audit
from app.modules.detection import enrich_meta
from app.modules.email_analyzer import analyze_email, iter_email_stages
from app.modules.file_scanner import iter_file_stages, scan_file
from app.modules.message_analyzer import (
    MESSAGE_STAGES,
    analyze_message,
    iter_message_stages,
)
from app.modules.password_lab import assess_password, breach_check
from app.modules.url_analyzer import analyze_url, iter_url_stages

logger = logging.getLogger(__name__)

PACING_SECONDS = 0.35


def _sse(payload: dict) -> str:
    return f"data: {json.dumps(payload)}\n\n"


def _guarded_stream(func):
    """Guard a streaming generator so an unexpected engine failure ends
    the SSE stream with a generic ``error`` event instead of aborting
    the response mid-stream.

    Without this, an exception raised inside a stage (or in the final
    ``result`` computation) propagates out of the ``StreamingResponse``
    body iterator: the connection drops with no error event for the
    client, and the traceback is exposed to the server error path
    (CodeQL py/stack-trace-exposure). The exception detail is logged
    server-side only — the client sees a fixed generic message.
    """
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        try:
            async for chunk in func(*args, **kwargs):
                yield chunk
        except Exception:
            logger.exception("stream %s failed unexpectedly", func.__name__)
            yield _sse({
                "type": "error",
                "message": "The live scan hit an unexpected error. Please try again.",
            })

    return wrapper


async def _emit_stages(gen, total_steps: int, tool: str):
    """Emit one SSE step per engine stage, after that stage has executed.

    Each new finding is additionally emitted as a typed ``signal``
    event (spec §11) carrying the v2 Signal view, so consumers can
    render evidence as it is produced instead of re-deriving it from
    the final payload."""
    from app.modules.detection import signal_from_finding

    yield _sse({"type": "start", "tool": tool, "total_steps": total_steps})
    for index, (label, new_findings, running) in enumerate(gen, 1):
        yield _sse({
            "type": "step", "index": index, "label": label, "status": "done",
            "findings": new_findings, "running_score": running,
        })
        for finding in new_findings:
            yield _sse({"type": "signal", "signal": signal_from_finding(finding, tool)})
        await asyncio.sleep(PACING_SECONDS)


@_guarded_stream
async def stream_url(url: str):
    from app.modules.url_analyzer import URL_STAGES

    async for chunk in _emit_stages(iter_url_stages(url), len(URL_STAGES), "url"):
        yield chunk
    yield _sse({"type": "result", "result": analyze_url(url).as_dict()})


@_guarded_stream
async def stream_email(headers: str, body: str):
    from app.modules.email_analyzer import EMAIL_STAGES

    async for chunk in _emit_stages(iter_email_stages(headers, body), len(EMAIL_STAGES), "email"):
        yield chunk
    yield _sse({"type": "result", "result": analyze_email(headers, body)})


@_guarded_stream
async def stream_message(text: str):
    async for chunk in _emit_stages(iter_message_stages(text), len(MESSAGE_STAGES), "message"):
        yield chunk
    yield _sse({"type": "result", "result": analyze_message(text)})


@_guarded_stream
async def stream_domain(domain: str):
    """DNS lookups happen once (in an executor — they block), then the
    genuine evaluation stages are emitted one by one, like the other
    engines. Stage findings are slices of the same evaluation the
    classic endpoint returns."""
    yield _sse({"type": "start", "tool": "domain", "total_steps": len(domain_checker.DOMAIN_STAGES)})
    loop = asyncio.get_running_loop()
    # F-06: same DNS-oracle gate as the classic endpoint — a name that
    # resolves to a non-public address is refused with a uniform error,
    # never evaluated (its records would leak internal space).
    try:
        await loop.run_in_executor(None, web_audit.assert_public_host, domain)
    except ValueError as exc:
        if "non-public address" in str(exc):
            yield _sse({"type": "error", "message": "Domain resolution refused."})
            return
    records = await loop.run_in_executor(None, domain_checker.fetch_records, domain)
    gen = domain_checker.iter_domain_stages(domain, records)
    index = 0
    ctx = None
    while True:
        try:
            label, new_findings, running = next(gen)
        except StopIteration as stop:
            ctx = stop.value
            break
        index += 1
        yield _sse({"type": "step", "index": index, "label": label, "status": "done",
                    "findings": new_findings, "running_score": running})
        await asyncio.sleep(PACING_SECONDS)
    score = min(ctx.score, 100)
    yield _sse({"type": "result", "result": enrich_meta(
        {"domain": domain, "score": score, "grade": domain_checker.grade_for(score),
         "findings": ctx.findings}, "domain", sources_used=("dns",))})


@_guarded_stream
async def stream_tls(host: str):
    yield _sse({"type": "start", "tool": "tls", "total_steps": 3})
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(None, tls_inspector.assert_public_host, host)
    except ValueError as exc:
        yield _sse({"type": "error", "message": str(exc)})
        return
    yield _sse({"type": "step", "index": 1, "label": "Resolving host & SSRF safety check", "status": "done", "findings": []})
    await asyncio.sleep(PACING_SECONDS)
    report = await loop.run_in_executor(None, tls_inspector.inspect_tls, host)
    if not report.get("reachable", True):
        yield _sse({"type": "result", "result": report})
        return
    yield _sse({"type": "step", "index": 2, "label": "TLS handshake & certificate capture", "status": "done",
                "findings": [], "detail": {"protocol": report["facts"].get("protocol"),
                                           "issuer": report["facts"].get("issuer")}})
    await asyncio.sleep(PACING_SECONDS)
    yield _sse({"type": "step", "index": 3, "label": "Grading chain, hostname & expiry", "status": "done",
                "findings": report["findings"], "running_score": report["score"]})
    yield _sse({"type": "result", "result": enrich_meta(report, "tls", sources_used=("tls-handshake",))})


@_guarded_stream
async def stream_file(filename: str, data: bytes):
    from app.modules.file_scanner import FILE_STAGES

    async for chunk in _emit_stages(iter_file_stages(filename, data), len(FILE_STAGES), "file"):
        yield chunk
    yield _sse({"type": "result", "result": scan_file(filename, data)})


@_guarded_stream
async def stream_password(password: str):
    yield _sse({"type": "start", "tool": "password", "total_steps": 2})
    assessment = assess_password(password)
    yield _sse({
        "type": "step", "index": 1, "label": "Strength analysis — entropy · patterns · dictionary",
        "status": "done", "findings": [],
        "detail": {"entropy_bits": assessment["entropy_bits"],
                   "crack_time": assessment["estimated_crack_time_offline"],
                   "strength": assessment["label"]},
    })
    await asyncio.sleep(PACING_SECONDS)
    breach = await breach_check(password)
    yield _sse({
        "type": "step", "index": 2, "label": "Breach-corpus lookup — Have I Been Pwned (k-anonymity)",
        "status": "done", "findings": [],
        "detail": {"breached": breach["breached"], "occurrences": breach["occurrences"], "source": breach["source"]},
    })
    await asyncio.sleep(PACING_SECONDS)
    yield _sse({"type": "result", "result": {**assessment, "breach": breach}})


@_guarded_stream
async def stream_web_audit(raw_url: str):
    from urllib.parse import urlparse

    yield _sse({"type": "start", "tool": "web-audit", "total_steps": 4})
    url = raw_url.strip()
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        yield _sse({"type": "error", "message": "Only http/https URLs can be audited."})
        return
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(None, web_audit.assert_public_host, parsed.hostname or "")
    except ValueError as exc:
        yield _sse({"type": "error", "message": str(exc)})
        return
    yield _sse({"type": "step", "index": 1, "label": "Resolving host & SSRF safety check", "status": "done", "findings": []})
    await asyncio.sleep(PACING_SECONDS)
    try:
        final_url, headers, cookies = await loop.run_in_executor(None, web_audit._fetch_guarded, url)
    except Exception as exc:  # unreachable sites are a graded result, not a stream failure
        report = {
            "url": raw_url, "score": 0, "grade": "F", "reachable": False,
            "findings": [{"points": 0, "code": "unreachable",
                          "message": f"Could not fetch the site safely: {exc.__class__.__name__}. It may be offline, blocking audits, or using invalid TLS.",
                          "fix": "Check the site is online and its TLS certificate is valid; if you block bots, allow this audit's user agent (Aegis-Security-Audit) so customers can verify you."}],
        }
        yield _sse({"type": "result", "result": report})
        return
    yield _sse({"type": "step", "index": 2, "label": "Fetching the site & inspecting TLS", "status": "done", "findings": []})
    await asyncio.sleep(PACING_SECONDS)
    report = web_audit.audit_headers(final_url, headers, cookies, https=final_url.startswith("https://"))
    report["reachable"] = True
    cookie_findings = [f for f in report["findings"] if "cookie" in f["code"]]
    other_findings = [f for f in report["findings"] if "cookie" not in f["code"]]
    yield _sse({"type": "step", "index": 3, "label": "Grading transport & security headers", "status": "done",
                "findings": other_findings, "running_score": report["score"]})
    await asyncio.sleep(PACING_SECONDS)
    yield _sse({"type": "step", "index": 4, "label": "Grading cookies & information leakage", "status": "done",
                "findings": cookie_findings, "running_score": report["score"]})
    yield _sse({"type": "result", "result": enrich_meta(report, "web-audit", sources_used=("http-fetch",))})
