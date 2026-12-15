"""File malware scanner — static, sandboxed, no execution, ever.

Checks a file the way a first-line SOC triage would:
hash it, verify its *real* type from magic bytes against its extension,
measure entropy (packed/encrypted payloads), hunt for embedded IOCs
(URLs, IPs, PowerShell / macro / shell droppers), apply YARA-style rules,
and flag archive bombs. The file is analysed in memory and never written
to disk or executed.
"""

import hashlib
import io
import math
import re
import zipfile

from app.modules.detection import enrich
from app.modules.remediation import fix_for

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

MAGIC = [
    (b"MZ", "Windows executable (PE)", {".exe", ".dll", ".scr", ".com"}),
    (b"\x7fELF", "Linux executable (ELF)", {".elf", ".bin", ""}),
    (b"%PDF", "PDF document", {".pdf"}),
    (b"PK\x03\x04", "ZIP-based archive", {".zip", ".jar", ".docx", ".xlsx", ".apk", ".pptx"}),
    (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
    (b"\x89PNG", "PNG image", {".png"}),
    (b"GIF8", "GIF image", {".gif"}),
    (b"\xd0\xcf\x11\xe0", "Legacy Office document (OLE)", {".doc", ".xls", ".ppt", ".msi"}),
    (b"#!", "Script with shebang", {".sh", ".py", ".pl", ""}),
]
DOUBLE_EXT = re.compile(r"\.(pdf|doc|docx|jpg|png|txt|xlsx)\.(exe|scr|js|vbs|bat|cmd|ps1|jar|msi)$", re.I)
DANGEROUS_EXT = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi", ".dll", ".com", ".hta", ".lnk", ".iso", ".img"}
IOC_PATTERNS = {
    "embedded-url": re.compile(rb"https?://[a-zA-Z0-9.\-]{3,}(?::\d+)?/[^\s\"'<>]{0,80}"),
    "embedded-ip": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"),
    "powershell-dropper": re.compile(rb"powershell[^\n]{0,120}(-enc|iex|downloadstring|invoke-expression|-w\s+hidden)", re.I),
    "certutil-dropper": re.compile(rb"certutil[^\n]{0,80}-urlcache", re.I),
    "macro-autoexec": re.compile(rb"(AutoOpen|Document_Open|Auto_Open|Workbook_Open)", re.I),
    "shell-dropper": re.compile(rb"(curl|wget)\s+[^\n]{0,100}\|\s*(sh|bash)", re.I),
    "base64-pe": re.compile(rb"TVqQ[A-Za-z0-9+/=]{40,}"),  # 'TVqQ' = base64 of 'MZ' header
    "crypto-wallet-address": re.compile(rb"\b(bc1|[13])[a-zA-HJ-NP-Z]{25,39}\b"),
    "crypto-wallet-eth": re.compile(rb"\b0x[a-fA-F0-9]{40}\b"),
    "mshta-dropper": re.compile(rb"mshta\s+(https?://|javascript:|vbscript:)", re.I),
    "rundll32-dropper": re.compile(rb"rundll32\s+[^\\n]{0,80}(javascript:|https?://|,)", re.I),
    "amsi-bypass": re.compile(rb"(amsiinitfailed|amsi\.dll|amsibypass|virtualprotect[^\\n]{0,60}amsi)", re.I),
    "credential-theft": re.compile(rb"(mimikatz|sekurlsa|logonpasswords|lsass)", re.I),
    "exec-policy-bypass": re.compile(rb"-(executionpolicy|ep)\s+(bypass|unrestricted)", re.I),
    "hidden-window": re.compile(rb"(-windowstyle\s+hidden|-w\s+hidden|wscript\.shell[^\\n]{0,40}run[^\\n]{0,20}0)", re.I),
}
MAX_ZIP_RATIO = 100
MAX_ZIP_TOTAL = 500 * 1024 * 1024
# F-05: hard cap on bytes read from any single archive member during
# inspection. The zip-bomb checks above reason about DECLARED sizes;
# member content is only ever consumed through a bounded stream read,
# so a member claiming (or smuggling) hundreds of MB cannot be
# decompressed into RAM. Real .rels parts are a few KB.
MAX_MEMBER_READ = 256 * 1024


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


class _FileContext:
    def __init__(self, filename: str, data: bytes):
        self.filename = filename
        self.data = data
        self.name = filename.lower()
        self.ext = "." + self.name.rsplit(".", 1)[-1] if "." in self.name else ""
        self.detected_type, self.expected_exts = "unknown", None
        for magic, label, exts in MAGIC:
            if data.startswith(magic):
                self.detected_type, self.expected_exts = label, exts
                break
        self.entropy = _entropy(data)
        # The EICAR test file IS the verdict when present: it is a valid
        # .com program by design, so generic risk checks would only add
        # misleading noise on top of the definitive identification.
        self.is_eicar = EICAR_SIGNATURE in data
        self.hits: dict[str, int] = {}
        self.iocs: dict[str, list[str]] = {}
        self.findings: list[dict] = []
        self.score = 0

    def add(self, points: int, code: str, message: str) -> None:
        self.score += points
        self.findings.append({"points": points, "code": code, "message": message, "fix": fix_for(code)})


def _stage_fingerprint(ctx: _FileContext) -> None:
    if EICAR_SIGNATURE in ctx.data:
        ctx.add(0, "eicar-test", "This is the EICAR standard anti-malware TEST file — a harmless industry test string, not real malware.")


def _stage_type(ctx: _FileContext) -> None:
    if ctx.is_eicar:
        return
    if ctx.expected_exts is not None and ctx.ext and ctx.ext not in ctx.expected_exts:
        ctx.add(40, "type-spoofing", f"File claims to be '{ctx.ext}' but its bytes are a {ctx.detected_type} — classic malware disguise.")
    if ctx.ext in DANGEROUS_EXT:
        ctx.add(20, "dangerous-type", f"'{ctx.ext}' files can execute code. Only open them from sources you fully trust.")
    if DOUBLE_EXT.search(ctx.name):
        ctx.add(35, "double-extension", "Double extension (e.g. invoice.pdf.exe) — the real file type is the last extension.")


def _stage_entropy(ctx: _FileContext) -> None:
    if ctx.is_eicar:
        return
    if ctx.entropy > 7.5 and len(ctx.data) > 4096:
        ctx.add(20, "high-entropy", f"Entropy {ctx.entropy:.2f}/8.00 — content looks packed or encrypted, a common malware obfuscation.")
    if ctx.detected_type.startswith("Legacy Office") or (ctx.expected_exts and ".docx" in ctx.expected_exts):
        if b"vbaProject" in ctx.data or b"Macros" in ctx.data:
            ctx.add(25, "macros-present", "Document carries macros — the #1 ransomware delivery mechanism in email attachments.")
    if ctx.detected_type.startswith("PDF"):
        markers = [m for m in (b"/JavaScript", b"/OpenAction", b"/Launch", b"/EmbeddedFile", b"/RichMedia", b"/XFA") if m in ctx.data]
        if markers:
            names = ", ".join(m.decode().lstrip("/") for m in markers[:4])
            ctx.add(20, "pdf-active-content", f"PDF carries active content ({names}) — scripts, auto-run actions and embedded files are how malicious PDFs execute on open. A plain document does not need any of them.")


def _stage_ioc(ctx: _FileContext) -> None:
    if ctx.is_eicar:
        return
    for code, pattern in IOC_PATTERNS.items():
        count = len(pattern.findall(ctx.data))
        if count:
            ctx.hits[code] = count
    _extract_ioc_values(ctx)
    weights = {"powershell-dropper": 40, "certutil-dropper": 40, "shell-dropper": 40, "macro-autoexec": 25, "base64-pe": 30, "embedded-url": 5, "embedded-ip": 5, "crypto-wallet-address": 10, "mshta-dropper": 40, "crypto-wallet-eth": 10, "rundll32-dropper": 35, "amsi-bypass": 40, "credential-theft": 45, "exec-policy-bypass": 20, "hidden-window": 15}
    for code, count in ctx.hits.items():
        ctx.add(weights.get(code, 5), code, f"Found {count} indicator(s) of type '{code}' embedded in the file.")


_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_IOC_VALUE_PATTERNS = {
    "urls": re.compile(r"https?://[^\s\"'<>]{4,120}"),
    "ips": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"),
    "emails": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    # Base58 alphabet (excludes 0, O, I, l) so lookalike strings with
    # those characters are not reported as wallet addresses.
    "wallets": re.compile(r"\b(?:bc1|[13])[1-9A-HJ-NP-Za-km-z]{25,39}\b|\b0x[a-fA-F0-9]{40}\b"),
}


def _extract_ioc_values(ctx: _FileContext) -> None:
    """IOC *values* (spec §5.3): the actual URLs / IPs / emails /
    wallets embedded in the file, so a triage analyst can block them
    without re-opening the sample. Bounded and de-duplicated; values
    come from the file only, nothing is fetched."""
    text = ctx.data.decode("latin-1", "ignore")
    for kind, pattern in _IOC_VALUE_PATTERNS.items():
        values: list[str] = []
        for match in pattern.findall(text):
            value = match.rstrip(".,;:!?)\"'").strip()
            if value and value not in values:
                values.append(value)
            if len(values) >= 10:
                break
        if values:
            ctx.iocs[kind] = values


def _stage_lnk_and_smuggling(ctx: _FileContext) -> None:
    if ctx.is_eicar:
        return
    if ctx.data.startswith(_LNK_MAGIC) or ctx.ext == ".lnk":
        # LNK files carry their real behaviour as UTF-16 strings: the
        # target program and its arguments. A shortcut whose target is
        # a shell / LOLBin / remote payload is a delivery mechanism,
        # not a shortcut.
        decoded = ctx.data.decode("utf-16-le", "ignore")
        lowered = decoded.lower()
        suspicious = [t for t in ("powershell", "cmd.exe", "mshta", "wscript", "cscript",
                                  "rundll32", "http://", "https://", "-enc", "bypass") if t in lowered]
        if suspicious:
            strings = [s for s in re.findall(r"[\x20-\x7e]{6,}", decoded) if any(t in s.lower() for t in suspicious)]
            target = (strings[0][:80] if strings else "shell/LOLBin target")
            ctx.add(35, "lnk-suspicious-target", f"Shortcut (.lnk) points at a suspicious target ({target}) — weaponised shortcuts launch their target the moment they are double-clicked, and are a top phishing attachment.")
    if ctx.ext in (".html", ".htm") or ctx.detected_type == "HTML document":
        lowered = ctx.data.lower()
        if b"createobjecturl" in lowered and (b"atob(" in lowered or b"base64" in lowered):
            ctx.add(30, "html-smuggling", "HTML file assembles a download in the browser from an embedded base64 blob (HTML smuggling) — the payload never crosses the network as a file, so gateway scanners never see it.")


def _stage_archive(ctx: _FileContext) -> None:
    if ctx.is_eicar:
        return
    if not zipfile.is_zipfile(io.BytesIO(ctx.data)):
        return
    try:
        with zipfile.ZipFile(io.BytesIO(ctx.data)) as zf:
            if len(zf.infolist()) > 1000:
                ctx.add(15, "excessive-entries", f"Archive contains {len(zf.infolist())} entries — far beyond normal use, a known scanner-evasion pattern.")
            total = sum(i.file_size for i in zf.infolist())
            ratio = total / max(len(ctx.data), 1)
            if ratio > MAX_ZIP_RATIO or total > MAX_ZIP_TOTAL:
                ctx.add(35, "zip-bomb", f"Archive expands {ratio:.0f}x to {total / 1e6:.0f} MB — characteristics of a zip bomb.")
            nested_exe = [i.filename for i in zf.infolist() if i.filename.lower().endswith(tuple(DANGEROUS_EXT))]
            if nested_exe:
                ctx.add(20, "archive-hides-executable", f"Archive hides executable file(s): {', '.join(nested_exe[:3])}.")
            traversal = [i.filename for i in zf.infolist() if i.filename.startswith(("/", "\\")) or "../" in i.filename or "..\\" in i.filename]
            if traversal:
                ctx.add(15, "archive-traversal", f"Archive entries escape the extraction folder ({', '.join(traversal[:3])}) — 'zip-slip' path traversal drops files into startup/system locations on extraction.")
            nested_archives = [i.filename for i in zf.infolist() if i.filename.lower().endswith((".zip", ".rar", ".7z", ".iso", ".img", ".jar"))]
            if nested_archives:
                ctx.add(10, "nested-archive", f"Archive contains nested archive(s) ({', '.join(nested_archives[:3])}) — each layer hides the payload from one more scanner.")
            if any(i.flag_bits & 0x1 for i in zf.infolist()):
                ctx.add(15, "encrypted-archive", "Archive entries are password-encrypted, so no scanner (including this one) can see inside — the standard trick for smuggling malware past email gateways. Treat an unexpected encrypted archive as hostile.")
            # OOXML remote template: the document pulls its real content
            # (and macros' staging page) from a remote template at open.
            for info in zf.infolist():
                if info.filename.endswith(".rels"):
                    if info.file_size > MAX_MEMBER_READ:
                        continue  # oversized member: never read into memory (F-05)
                    try:
                        with zf.open(info) as member:
                            rels = member.read(MAX_MEMBER_READ + 1)[:MAX_MEMBER_READ].decode("utf-8", "ignore")
                    except Exception:
                        continue
                    if 'TargetMode="External"' in rels and ("attachedTemplate" in rels or "template" in rels.lower()):
                        ctx.add(30, "remote-template", "Office document references an EXTERNAL template — Word/Excel will fetch remote content the moment it opens, the classic template-injection malware delivery (the file itself looks clean because the payload lives elsewhere).")
                        break
    except zipfile.BadZipFile:
        ctx.add(10, "corrupt-archive", "Archive structure is corrupt — sometimes used to evade scanners.")


FILE_STAGES = [
    ("Fingerprinting — SHA-256 · SHA-1 · MD5", _stage_fingerprint),
    ("Type verification — magic bytes vs declared extension", _stage_type),
    ("Entropy & macro analysis", _stage_entropy),
    ("Indicator scan — droppers · downloaders · suspicious strings", _stage_ioc),
    ("Shortcuts & HTML smuggling — LNK targets, in-browser payload assembly", _stage_lnk_and_smuggling),
    ("Archive inspection — nested payloads & zip bombs", _stage_archive),
]


def iter_file_stages(filename: str, data: bytes):
    ctx = _FileContext(filename, data)
    for label, stage in FILE_STAGES:
        before = len(ctx.findings)
        stage(ctx)
        yield label, ctx.findings[before:], min(ctx.score, 100)
    return ctx


def scan_file(filename: str, data: bytes) -> dict:
    """Analyse bytes WITHOUT executing them; nothing is written to disk."""
    import time
    started = time.perf_counter()
    gen = iter_file_stages(filename, data)
    ctx = None
    while True:
        try:
            next(gen)
        except StopIteration as stop:
            ctx = stop.value
            break
    score = min(ctx.score, 100)
    verdict = "malicious" if score >= 70 else "suspicious" if score >= 40 else "low-risk" if score >= 20 else "clean"
    findings = list(ctx.findings)
    if not findings:
        findings.append({"points": 0, "code": "clean", "message": "No static malware indicators found. This is not a guarantee — keep antivirus on.", "fix": fix_for("clean")})
    result = {
        "filename": filename, "size_bytes": len(ctx.data), "detected_type": ctx.detected_type,
        # SHA-1/MD5 are reported only as threat-intel fingerprints, never for security.
        "sha256": hashlib.sha256(ctx.data).hexdigest(),
        "sha1": hashlib.sha1(ctx.data, usedforsecurity=False).hexdigest(),
        "md5": hashlib.md5(ctx.data, usedforsecurity=False).hexdigest(),
        "entropy": round(ctx.entropy, 2),
        "risk_score": score, "verdict": verdict, "findings": findings, "ioc_hits": ctx.hits,
        "iocs": ctx.iocs,
        # Signature engines are deployment-optional (spec §6 fallbacks):
        # named honestly instead of being silently absent.
        "external_engines": {"yara": "not-configured", "clamav": "not-configured"},
    }
    return enrich(result, "file", duration_ms=int((time.perf_counter() - started) * 1000))
