#!/usr/bin/env python3
"""
netaudit.py — Multi-vendor network configuration security auditor.

Audits BOTH:
  * XML configuration exports  (Palo Alto PAN-OS firewalls, generic XML fallback)
  * CLI text configs (.cfg/.txt/.conf — Cisco IOS/IOS-XE/NX-OS, Aruba CX/OS, ProCurve)

Key differences vs. a naive regex auditor:
  - Real structural parsing. CLI configs are parsed into an indentation-aware block
    tree, so "transport input telnet" is evaluated *inside its line vty block*, and
    per-interface settings are evaluated per interface.
  - Banner bodies, certificate/base64 blocks and comments are excluded from matching,
    which kills a whole class of false positives.
  - Negation-aware: `no ip http server` never counts as "ip http server present".
  - XML is parsed with ElementTree (not regex), with PAN-OS-aware paths and a
    generic flattened-path fallback for unknown schemas.
  - Four outcomes (PASS / FAIL / WARN / MANUAL / N/A) + confidence, so "not found"
    is never silently reported as a clean PASS.
  - Severity-weighted compliance score, remediation text and CIS-style references
    on every finding.

Usage
-----
    python netaudit.py                          # audit ./Config
    python netaudit.py -d /path/to/configs -r   # recurse a directory
    python netaudit.py -f fw.xml "sw01 .cfg"    # explicit files (quotes for spaces)
    python netaudit.py -d Config -o Reports --formats xlsx docx json
    python netaudit.py -d Config --extended     # include platform-specific checks

Report dependencies: openpyxl (XLSX), python-docx (DOCX)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "2.0.0"

# ═══════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════

PASS, FAIL, WARN, MANUAL, NA = "PASS", "FAIL", "WARN", "MANUAL", "N/A"
HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1, "INFO": 0}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

CONFIG_EXTS = {".xml", ".cfg", ".conf", ".txt", ".config", ".cfgx"}

# Colours (shared by Excel + Word)
CLR = {
    PASS:   ("C6EFCE", "1E6B3A"),
    FAIL:   ("FFC7CE", "9C0006"),
    WARN:   ("FFE0B2", "8A4B00"),
    MANUAL: ("FFF2CC", "7F6000"),
    NA:     ("EDEDED", "595959"),
    "CRITICAL": ("D9534F", "FFFFFF"),
    "HIGH":     ("F0AD4E", "3B2600"),
    "MEDIUM":   ("FFE699", "5B4300"),
    "LOW":      ("DDEBF7", "1F4E79"),
    "INFO":     ("F2F2F2", "595959"),
    HIGH + "_C":   ("C6EFCE", "1E6B3A"),
    MEDIUM + "_C": ("FFF2CC", "7F6000"),
    LOW + "_C":    ("FFE6E6", "9C0006"),
}
NAVY, STEEL, ALT = "1F4E79", "2E75B6", "EBF3FB"


# ═══════════════════════════════════════════════════════════════════════════
# Data model
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class Result:
    """What an individual check function returns."""
    status: str
    confidence: str
    evidence: List[str] = field(default_factory=list)
    note: str = ""


def R(status, confidence, evidence=None, note=""):
    if evidence is None:
        evidence = []
    if isinstance(evidence, str):
        evidence = [evidence]
    return Result(status, confidence, [str(e) for e in evidence], note)


@dataclass
class CheckDef:
    cid: str
    title: str
    category: str
    severity: str
    remediation: str
    reference: str
    func: Callable
    platforms: Optional[Tuple[str, ...]] = None   # None = all platforms


@dataclass
class Finding:
    file: str
    device: str
    platform: str
    hostname: str
    cid: str
    title: str
    category: str
    severity: str
    status: str
    confidence: str
    evidence: str
    remediation: str
    reference: str

    def as_dict(self):
        return asdict(self)


# ═══════════════════════════════════════════════════════════════════════════
# Registries
# ═══════════════════════════════════════════════════════════════════════════

CLI_CHECKS: List[CheckDef] = []
PANOS_CHECKS: List[CheckDef] = []
XML_CHECKS: List[CheckDef] = []


def _register(bucket, cid, title, category, severity, remediation, reference="", platforms=None):
    def deco(fn):
        bucket.append(CheckDef(cid, title, category, severity, remediation,
                               reference, fn, platforms))
        return fn
    return deco


def cli_check(cid, title, category, severity, remediation, reference="", platforms=None):
    return _register(CLI_CHECKS, cid, title, category, severity, remediation, reference, platforms)


def panos_check(cid, title, category, severity, remediation, reference=""):
    return _register(PANOS_CHECKS, cid, title, category, severity, remediation, reference)


def xml_check(cid, title, category, severity, remediation, reference=""):
    return _register(XML_CHECKS, cid, title, category, severity, remediation, reference)


# ═══════════════════════════════════════════════════════════════════════════
# CLI configuration parser (indentation-aware block tree)
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class Line:
    no: int
    text: str            # stripped
    indent: int
    raw: str
    children: List["Line"] = field(default_factory=list)
    parent: Optional["Line"] = None

    def __str__(self):
        return f"L{self.no}: {self.text}"


class Block:
    """A header line plus everything indented beneath it."""

    def __init__(self, header: Line):
        self.header = header
        self.lines = header.children

    @property
    def name(self):
        return self.header.text

    def find(self, pattern, include_negated=False, deep=True):
        out = []
        for ln in (self._deep() if deep else self.lines):
            if not include_negated and re.match(r"^no\s+", ln.text, re.I):
                continue
            if re.search(pattern, ln.text, re.I):
                out.append(ln)
        return out

    def negated(self, pattern):
        return [ln for ln in self._deep()
                if re.match(r"^no\s+" + pattern, ln.text, re.I)]

    def has(self, pattern, include_negated=False):
        return bool(self.find(pattern, include_negated))

    def _deep(self):
        out = []

        def walk(ls):
            for l in ls:
                out.append(l)
                walk(l.children)
        walk(self.lines)
        return out

    def __repr__(self):
        return f"<Block {self.header.text!r} ({len(self.lines)} lines)>"


class CliConfig:
    """Parses a CLI-style device configuration into an active-line block tree."""

    kind = "cli"

    def __init__(self, text: str, filename: str):
        self.filename = filename
        self.raw = text
        self.lines: List[Line] = []      # active lines only, flat
        self.roots: List[Line] = []
        self.skipped_regions = 0
        self._parse(text)
        self.platform, self.device = self._detect_platform()
        self.hostname = self._detect_hostname()

    # ---------------------------------------------------------------- parse
    def _parse(self, text: str):
        raw_lines = text.splitlines()
        i, n = 0, len(raw_lines)
        stack: List[Line] = []
        lineno = 0

        while i < n:
            raw = raw_lines[i].rstrip("\r\n")
            lineno = i + 1
            stripped = raw.strip()
            i += 1

            # ---- blank / comment ----------------------------------------
            if not stripped:
                continue
            if stripped.startswith("!") or stripped.startswith("#") or stripped.startswith(";"):
                continue

            # ---- banner blocks: skip the banner body --------------------
            m = re.match(r"^\s*banner\s+\S+\s+(\S)", raw, re.I)
            if m:
                delim = m.group(1)
                rest = raw.split(delim, 1)[1] if delim in raw else ""
                self._append(stack, Line(lineno, stripped, self._indent(raw), raw))
                if delim in rest:            # single-line banner
                    continue
                while i < n and delim not in raw_lines[i]:
                    i += 1
                i += 1                        # consume closing delimiter
                self.skipped_regions += 1
                continue

            # ---- certificate / base64 blobs -----------------------------
            if re.match(r"^\s*(certificate\s+(self-signed|ca|chain)?|-----BEGIN)", raw, re.I):
                self._append(stack, Line(lineno, stripped, self._indent(raw), raw))
                while i < n and not re.match(r"^\s*(quit|-----END)", raw_lines[i], re.I):
                    i += 1
                i += 1
                self.skipped_regions += 1
                continue

            ln = Line(lineno, stripped, self._indent(raw), raw)
            self._append(stack, ln)

    @staticmethod
    def _indent(raw: str) -> int:
        return len(raw) - len(raw.lstrip(" \t"))

    def _append(self, stack: List[Line], ln: Line):
        while stack and stack[-1].indent >= ln.indent:
            stack.pop()
        if stack:
            ln.parent = stack[-1]
            stack[-1].children.append(ln)
        else:
            self.roots.append(ln)
        stack.append(ln)
        self.lines.append(ln)

    # ------------------------------------------------------------- queries
    def find(self, pattern, include_negated=False) -> List[Line]:
        out = []
        for ln in self.lines:
            if not include_negated and re.match(r"^no\s+", ln.text, re.I):
                continue
            if re.search(pattern, ln.text, re.I):
                out.append(ln)
        return out

    def negated(self, pattern) -> List[Line]:
        return [ln for ln in self.lines if re.match(r"^no\s+" + pattern, ln.text, re.I)]

    def has(self, pattern, include_negated=False) -> bool:
        return bool(self.find(pattern, include_negated))

    def blocks(self, pattern) -> List[Block]:
        return [Block(ln) for ln in self.lines if re.match(pattern, ln.text, re.I)]

    def top_blocks(self, pattern) -> List[Block]:
        return [Block(ln) for ln in self.roots if re.match(pattern, ln.text, re.I)]

    def value(self, pattern, group=1, default=None):
        for ln in self.lines:
            m = re.search(pattern, ln.text, re.I)
            if m:
                try:
                    return m.group(group)
                except IndexError:
                    return m.group(0)
        return default

    # ------------------------------------------------------------ metadata
    def _detect_platform(self) -> Tuple[str, str]:
        t = self.raw.lower()
        if "arubaos-cx" in t or re.search(r"^\s*ssh server vrf", t, re.M) or "aoscx" in t:
            return "aruba_cx", "Aruba CX (AOS-CX)"
        if "procurve" in t or "hp j" in t:
            return "procurve", "HP ProCurve"
        if re.search(r"^\s*feature\s+\w+", t, re.M) and "nx-os" in t:
            return "nxos", "Cisco NX-OS"
        if "nx-os" in t or "nexus" in t:
            return "nxos", "Cisco NX-OS"
        if "arista" in t:
            return "eos", "Arista EOS"
        if re.search(r"^\s*version \d+\.\d+", t, re.M) or self.has(r"^line vty") or "cisco ios" in t:
            return "cisco_ios", "Cisco IOS / IOS-XE"
        if "junos" in t or re.search(r"^\s*system \{", t, re.M):
            return "junos", "Juniper JunOS"
        if "arubaos" in t or "aruba" in t:
            return "aruba", "ArubaOS"
        return "generic_cli", "Unknown CLI device"

    def _detect_hostname(self) -> str:
        v = self.value(r"^hostname\s+(\S+)")
        if v:
            return v.strip('"')
        v = self.value(r"^set system host-name\s+(\S+)")
        return v or os.path.splitext(os.path.basename(self.filename))[0]


# ═══════════════════════════════════════════════════════════════════════════
# XML configuration parser
# ═══════════════════════════════════════════════════════════════════════════

class XmlConfig:
    """ElementTree wrapper with PAN-OS awareness and a generic flat-path index."""

    kind = "xml"

    def __init__(self, text: str, filename: str):
        self.filename = filename
        self.raw = text
        self.parse_error = None
        try:
            self.root = ET.fromstring(text)
        except ET.ParseError as exc:
            # Retry after stripping control chars / BOM which break some exports
            cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text.lstrip("\ufeff"))
            try:
                self.root = ET.fromstring(cleaned)
                self.parse_error = f"recovered after cleanup: {exc}"
            except ET.ParseError as exc2:
                self.root = ET.Element("empty")
                self.parse_error = str(exc2)

        # API exports wrap config in <response><result><config>
        cfg = self.root.find(".//config")
        if self.root.tag != "config" and cfg is not None:
            self.root = cfg

        self.paths: Dict[ET.Element, str] = {}
        self.flat: List[str] = []
        self._index()
        self.platform, self.device = self._detect_platform()
        self.hostname = self._detect_hostname()

    # ------------------------------------------------------------- indexing
    def _index(self):
        def walk(el, prefix):
            nm = el.get("name")
            seg = f"{el.tag}[{nm}]" if nm else el.tag
            path = f"{prefix}/{seg}"
            self.paths[el] = path
            txt = (el.text or "").strip()
            if txt:
                self.flat.append(f"{path} = {txt}")
            for k, v in el.attrib.items():
                if k != "name":
                    self.flat.append(f"{path}@{k} = {v}")
            for child in el:
                walk(child, path)
        walk(self.root, "")

    def path_of(self, el) -> str:
        return self.paths.get(el, "?")

    # -------------------------------------------------------------- queries
    def find(self, xpath) -> List[ET.Element]:
        try:
            return self.root.findall(xpath)
        except SyntaxError:
            return []

    def first(self, xpath) -> Optional[ET.Element]:
        f = self.find(xpath)
        return f[0] if f else None

    def val(self, xpath, default=None) -> Optional[str]:
        el = self.first(xpath)
        if el is None or el.text is None:
            return default
        return el.text.strip()

    def yesno(self, xpath) -> Optional[bool]:
        """Returns True/False for yes|no elements, None when absent."""
        v = self.val(xpath)
        if v is None:
            return None
        return v.strip().lower() in ("yes", "true", "1", "enable", "enabled")

    def exists(self, xpath) -> bool:
        return self.first(xpath) is not None

    @staticmethod
    def members(el, sub=None) -> List[str]:
        """PAN-OS <source><member>x</member></source> helper."""
        if el is None:
            return []
        node = el.find(sub) if sub else el
        if node is None:
            return []
        vals = [(m.text or "").strip() for m in node.findall("member")]
        if not vals and (node.text or "").strip():
            vals = [node.text.strip()]
        return [v for v in vals if v]

    def grep(self, pattern, limit=8) -> List[str]:
        rx = re.compile(pattern, re.I)
        return [l for l in self.flat if rx.search(l)][:limit]

    # ------------------------------------------------------------- metadata
    def _detect_platform(self) -> Tuple[str, str]:
        if self.exists(".//deviceconfig/system") or self.exists(".//mgt-config"):
            if self.exists(".//devices/entry/template") or self.exists(".//device-group"):
                return "panorama", "Palo Alto Panorama"
            model = self.val(".//deviceconfig/system/model") or ""
            ver = self.root.get("version") or ""
            label = "Palo Alto PAN-OS"
            if model:
                label += f" ({model})"
            if ver:
                label += f" v{ver}"
            return "panos", label
        low = self.raw[:4000].lower()
        if "fortigate" in low or "fortios" in low:
            return "fortios", "Fortinet FortiOS (XML)"
        if "netconf" in low or "urn:ietf:params:xml:ns" in low:
            return "netconf", "NETCONF/YANG XML"
        return "generic_xml", f"Generic XML (<{self.root.tag}>)"

    def _detect_hostname(self) -> str:
        for xp in (".//deviceconfig/system/hostname", ".//system/hostname", ".//hostname"):
            v = self.val(xp)
            if v:
                return v
        return os.path.splitext(os.path.basename(self.filename))[0]

    # -------------------------------------------- PAN-OS rulebase shortcut
    def security_rules(self) -> List[ET.Element]:
        rules = []
        for xp in (".//rulebase/security/rules/entry",
                   ".//pre-rulebase/security/rules/entry",
                   ".//post-rulebase/security/rules/entry"):
            rules.extend(self.find(xp))
        return rules


# ═══════════════════════════════════════════════════════════════════════════
# CLI CHECKS — Management plane
# ═══════════════════════════════════════════════════════════════════════════

def _ev(lines: Iterable[Line], limit=6) -> List[str]:
    out = [str(l) for l in lines][:limit]
    extra = len(list(lines)) - len(out) if not isinstance(lines, list) else len(lines) - len(out)
    if extra > 0:
        out.append(f"... +{extra} more occurrence(s)")
    return out


@cli_check("CLI-001", "Telnet disabled", "Management Plane", "CRITICAL",
           "Remove telnet: 'no telnet server' / set 'transport input ssh' on every vty line.",
           "CIS L1 / NIST AC-17")
def c_telnet(cfg: CliConfig):
    bad, good = [], []
    vtys = cfg.blocks(r"^line\s+vty")
    for b in vtys:
        ti = b.find(r"^transport\s+input\b")
        if not ti:
            bad.append(Line(b.header.no, f"{b.name} -> no 'transport input' (defaults may allow telnet)", 0, ""))
            continue
        for ln in ti:
            if re.search(r"\b(telnet|all)\b", ln.text, re.I):
                bad.append(ln)
            elif re.search(r"\bnone\b|\bssh\b", ln.text, re.I):
                good.append(ln)
    # Vendor-agnostic global switches
    if cfg.negated(r"telnet"):
        good.extend(cfg.negated(r"telnet"))
    for ln in cfg.find(r"^(ip\s+)?telnet[- ]?server(\s+enable)?$|^telnet\s+server\s+enable"):
        bad.append(ln)
    if bad:
        return R(FAIL, HIGH, _ev(bad), "Telnet (cleartext management) is reachable.")
    if good:
        return R(PASS, HIGH, _ev(good))
    if not vtys and not cfg.has(r"telnet"):
        return R(MANUAL, MEDIUM, ["No vty lines or telnet directives found in config"],
                 "Telnet may be disabled by default — verify on the live device.")
    return R(PASS, MEDIUM, ["No telnet-enabling directive found"])


@cli_check("CLI-002", "HTTP management server disabled", "Management Plane", "HIGH",
           "Apply 'no ip http server' (IOS) or 'no https-server' equivalents for cleartext HTTP.",
           "CIS L1")
def c_http(cfg: CliConfig):
    neg = cfg.negated(r"(ip\s+)?http\s+server") + cfg.negated(r"web-management(\s+plaintext)?") \
        + cfg.negated(r"http-server")
    if neg:
        return R(PASS, HIGH, _ev(neg))
    pos = cfg.find(r"^ip\s+http\s+server\b(?!\s*secure)") + \
        cfg.find(r"^http-server\s+enable") + \
        cfg.find(r"^web-management\s+plaintext")
    if pos:
        return R(FAIL, HIGH, _ev(pos), "Unencrypted web management is enabled.")
    return R(MANUAL, MEDIUM, ["No explicit HTTP server directive found"],
             "Confirm the HTTP server is off — several platforms enable it by default.")


@cli_check("CLI-003", "HTTPS management uses TLS", "Management Plane", "MEDIUM",
           "Enable 'ip http secure-server' and restrict with 'ip http access-class'.")
def c_https(cfg: CliConfig):
    pos = cfg.find(r"ip\s+http\s+secure-server|https-server\s+enable|web-management\s+ssl|https\s+server\s+vrf")
    if pos:
        acl = cfg.find(r"ip\s+http\s+access-class")
        if acl:
            return R(PASS, HIGH, _ev(pos + acl))
        return R(WARN, HIGH, _ev(pos), "HTTPS enabled but not restricted by an access-class.")
    off_secure = cfg.negated(r"(ip\s+)?http\s+secure-server")
    http_on = cfg.find(r"^ip\s+http\s+server\b(?!\s*secure)|^http-server\s+enable")
    if off_secure and http_on:
        return R(FAIL, HIGH, _ev(off_secure + http_on),
                 "HTTPS is explicitly disabled while cleartext HTTP management is enabled.")
    if off_secure:
        return R(NA, HIGH, ["Web management fully disabled — HTTPS not required"])
    return R(MANUAL, MEDIUM, ["No HTTPS server directive found"],
             "Acceptable if the device is managed by CLI/SSH only.")


@cli_check("CLI-004", "SSH version 2 enforced", "Management Plane", "HIGH",
           "Set 'ip ssh version 2' and remove SSHv1 support.", "CIS L1")
def c_sshv2(cfg: CliConfig):
    pos = cfg.find(r"ip\s+ssh\s+version\s+2|ssh\s+version\s+2|protocol-version\s+v?2")
    if pos:
        return R(PASS, HIGH, _ev(pos))
    v1 = cfg.find(r"ip\s+ssh\s+version\s+1|protocol-version\s+v?1")
    if v1:
        return R(FAIL, HIGH, _ev(v1), "SSHv1 is cryptographically broken.")
    if cfg.has(r"\bssh\b"):
        return R(WARN, MEDIUM, _ev(cfg.find(r"\bssh\b"), 4),
                 "SSH present but version not pinned to 2 — modern images default to v2.")
    return R(FAIL, MEDIUM, ["No SSH configuration found"], "No secure management transport configured.")


@cli_check("CLI-005", "SSH key strength / timeouts", "Management Plane", "MEDIUM",
           "Use 'crypto key generate rsa modulus 2048' or higher, plus ip ssh time-out / authentication-retries.")
def c_sshhard(cfg: CliConfig):
    ev, weak = [], []
    for ln in cfg.find(r"modulus\s+(\d+)"):
        m = re.search(r"modulus\s+(\d+)", ln.text, re.I)
        if m and int(m.group(1)) < 2048:
            weak.append(ln)
        else:
            ev.append(ln)
    to = cfg.find(r"ip\s+ssh\s+(time-out|authentication-retries)")
    ev.extend(to)
    if weak:
        return R(FAIL, HIGH, _ev(weak), "RSA modulus below 2048 bits.")
    if ev:
        return R(PASS, MEDIUM, _ev(ev))
    return R(MANUAL, LOW, ["No SSH key size / timeout directives in config"],
             "Key modulus is not always written to the config — verify with 'show crypto key mypubkey rsa'.")


@cli_check("CLI-006", "Management access restricted by ACL", "Management Plane", "HIGH",
           "Apply 'access-class <acl> in' to all vty lines to limit management source addresses.",
           "CIS L1 / NIST AC-4")
def c_vty_acl(cfg: CliConfig):
    vtys = cfg.blocks(r"^line\s+vty")
    if not vtys:
        alt = cfg.find(r"ssh\s+server\s+(listen|access)|management\s+access-list|permitted-ip")
        if alt:
            return R(PASS, MEDIUM, _ev(alt))
        return R(MANUAL, MEDIUM, ["No vty lines found — platform may use a different model"])
    missing = [b for b in vtys if not b.find(r"access-class|ip\s+access-group")]
    if missing:
        return R(FAIL, HIGH,
                 [f"{b.name} (L{b.header.no}) has no access-class" for b in missing][:6],
                 "Management is reachable from any source address.")
    return R(PASS, HIGH, [f"{b.name}: access-class applied" for b in vtys][:6])


@cli_check("CLI-007", "VTY / console idle timeout configured", "Management Plane", "MEDIUM",
           "Set 'exec-timeout 10 0' or lower on con 0, vty and aux lines.", "CIS L1")
def c_timeout(cfg: CliConfig):
    lines = cfg.blocks(r"^line\s+(vty|con|console|aux)")
    if not lines:
        alt = cfg.find(r"(session|idle)-timeout\s+(\d+)")
        return R(PASS, MEDIUM, _ev(alt)) if alt else \
            R(MANUAL, MEDIUM, ["No line blocks found"])
    bad, ok = [], []
    for b in lines:
        to = b.find(r"^exec-timeout|^idle-timeout|^session-timeout")
        if not to:
            bad.append(f"{b.name} (L{b.header.no}): no exec-timeout (defaults to 10 min or never)")
            continue
        for ln in to:
            m = re.search(r"(\d+)", ln.text)
            mins = int(m.group(1)) if m else 0
            if mins == 0 or mins > 15:
                bad.append(f"{b.name} -> {ln.text} (too long / disabled)")
            else:
                ok.append(f"{b.name} -> {ln.text}")
    if bad:
        return R(FAIL, HIGH, bad[:6], "Idle sessions can be hijacked at an unattended terminal.")
    return R(PASS, HIGH, ok[:6])


@cli_check("CLI-008", "Login banner present", "Management Plane", "LOW",
           "Configure 'banner login' / 'banner motd' with an authorised-use notice.", "NIST AC-8")
def c_banner(cfg: CliConfig):
    b = cfg.find(r"^banner\s+(login|motd|exec|incoming)")
    if b:
        return R(PASS, HIGH, _ev(b))
    return R(FAIL, MEDIUM, ["No login/MOTD banner configured"],
             "Legal notice missing — may weaken prosecution of unauthorised access.")


@cli_check("CLI-009", "Login brute-force protection", "Management Plane", "MEDIUM",
           "Configure 'login block-for 120 attempts 3 within 60' or aaa authentication attempts.")
def c_bruteforce(cfg: CliConfig):
    f = cfg.find(r"login\s+block-for|login\s+delay|aaa\s+authentication\s+attempts|"
                 r"aaa\s+local\s+authentication\s+attempts|login-attempts")
    if f:
        return R(PASS, HIGH, _ev(f))
    return R(FAIL, MEDIUM, ["No login rate-limiting / lockout configured"],
             "Unlimited login attempts allow offline-speed password guessing.")


# ═══════════════════════════════════════════════════════════════════════════
# CLI CHECKS — AAA & credentials
# ═══════════════════════════════════════════════════════════════════════════

@cli_check("CLI-010", "AAA model enabled", "AAA & Credentials", "HIGH",
           "Enable 'aaa new-model' and define authentication/authorization/accounting lists.",
           "CIS L1")
def c_aaa(cfg: CliConfig):
    f = cfg.find(r"^aaa\s+new-model|^aaa\s+authentication|^aaa-server|^aaa\s+authorization")
    if f:
        return R(PASS, HIGH, _ev(f))
    return R(FAIL, HIGH, ["No AAA configuration found"],
             "Device is relying on local-only authentication with no centralised control.")


@cli_check("CLI-011", "Centralised authentication (TACACS+/RADIUS)", "AAA & Credentials", "MEDIUM",
           "Define TACACS+/RADIUS servers and reference them in the aaa authentication login list.")
def c_tacacs(cfg: CliConfig):
    srv = cfg.find(r"^tacacs[- ]server\s+(host|\S+)|^radius[- ]server\s+(host|\S+)|"
                   r"^tacacs\s+server|^radius\s+server|^aaa-server")
    if not srv:
        return R(FAIL, MEDIUM, ["No TACACS+/RADIUS servers defined"],
                 "Acceptable only for standalone lab devices.")
    fallback = cfg.find(r"aaa\s+authentication\s+login.*\blocal\b")
    if fallback:
        return R(PASS, HIGH, _ev(srv + fallback))
    return R(WARN, MEDIUM, _ev(srv),
             "Servers defined but no 'local' fallback seen — risk of lockout if servers are unreachable.")


@cli_check("CLI-012", "AAA shared secrets not in cleartext", "AAA & Credentials", "HIGH",
           "Use 'key 7'/'key 6' encrypted secrets or a type-6 keychain; never key 0.")
def c_keys(cfg: CliConfig):
    plain = []
    for ln in cfg.find(r"(tacacs|radius|aaa-server|key)\b.*\bkey\b"):
        if re.search(r"\bkey\s+(0\s+)?\S+", ln.text, re.I) and not re.search(r"\bkey\s+[6789]\s", ln.text, re.I):
            if re.search(r"\bkey\s+0\s+\S+", ln.text, re.I) or \
               re.search(r"\bkey\s+(?![0-9]\s)\S+", ln.text, re.I):
                plain.append(ln)
    if plain:
        return R(FAIL, MEDIUM, _ev(plain) + ["(Redact secrets before sharing this report)"],
                 "Shared secret appears unencrypted in the configuration.")
    enc = cfg.find(r"\bkey\s+[6789]\s")
    if enc:
        return R(PASS, HIGH, [f"L{l.no}: encrypted key present" for l in enc][:5])
    return R(NA, MEDIUM, ["No AAA shared keys present in config"])


@cli_check("CLI-013", "Privileged access uses 'enable secret'", "AAA & Credentials", "HIGH",
           "Replace 'enable password' with 'enable secret' (type 8/9 preferred).",
           "CIS L1", platforms=("cisco_ios", "nxos", "eos", "generic_cli"))
def c_enable(cfg: CliConfig):
    weak = cfg.find(r"^enable\s+password")
    sec = cfg.find(r"^enable\s+secret")
    if weak:
        return R(FAIL, HIGH, _ev(weak), "'enable password' uses reversible type-7 or cleartext storage.")
    if sec:
        t = cfg.value(r"^enable\s+secret\s+(\d+)")
        if t in ("5",):
            return R(WARN, HIGH, _ev(sec), "Type-5 (MD5) is weak; migrate to type 8/9 (PBKDF2/scrypt).")
        return R(PASS, HIGH, _ev(sec))
    return R(WARN, MEDIUM, ["No enable secret configured"],
             "Acceptable only where privilege escalation is fully delegated to AAA.")


@cli_check("CLI-014", "Local credentials strongly hashed", "AAA & Credentials", "HIGH",
           "Use 'username X secret 9 ...' (scrypt). Remove password 0/7 entries.", "CIS L1")
def c_userpw(cfg: CliConfig):
    weak, strong = [], []
    for ln in cfg.find(r"^username\s+\S+"):
        if re.search(r"\b(password\s+0\s|password\s+7\s|password\s+\S+$)", ln.text, re.I) \
                and not re.search(r"secret", ln.text, re.I):
            weak.append(Line(ln.no, re.sub(r"(password|secret)\s+\S+.*", r"\1 <redacted>", ln.text), 0, ""))
        elif re.search(r"secret\s+([89])\s", ln.text, re.I):
            strong.append(Line(ln.no, re.sub(r"(secret)\s+(\d)\s+\S+", r"\1 \2 <redacted>", ln.text), 0, ""))
        elif re.search(r"secret\s+5\s", ln.text, re.I):
            weak.append(Line(ln.no, f"{ln.text.split()[1]} uses type-5 MD5 hash", 0, ""))
    if weak:
        return R(FAIL, HIGH, _ev(weak), "Reversible or weakly-hashed local passwords found.")
    if strong:
        return R(PASS, HIGH, _ev(strong))
    if not cfg.has(r"^username"):
        return R(NA, MEDIUM, ["No local user accounts defined"])
    return R(MANUAL, MEDIUM, ["Local users present, hash type undetermined"])


@cli_check("CLI-015", "Password encryption service enabled", "AAA & Credentials", "MEDIUM",
           "Apply 'service password-encryption' so residual cleartext passwords are obfuscated.",
           "CIS L1", platforms=("cisco_ios", "eos", "generic_cli"))
def c_pwenc(cfg: CliConfig):
    if cfg.find(r"^service\s+password-encryption"):
        return R(PASS, HIGH, _ev(cfg.find(r"^service\s+password-encryption")))
    if cfg.negated(r"service\s+password-encryption"):
        return R(FAIL, HIGH, _ev(cfg.negated(r"service\s+password-encryption")))
    return R(FAIL, MEDIUM, ["'service password-encryption' not present"],
             "Type-7 is weak but still preferable to cleartext in backups.")


# ═══════════════════════════════════════════════════════════════════════════
# CLI CHECKS — SNMP
# ═══════════════════════════════════════════════════════════════════════════

@cli_check("CLI-016", "SNMPv1/v2c communities not in use", "SNMP", "HIGH",
           "Remove all 'snmp-server community' lines and migrate to SNMPv3 authPriv.", "CIS L1")
def c_snmp12(cfg: CliConfig):
    com = cfg.find(r"^snmp-server\s+community|^snmp[- ]server\s+community|^snmp\s+community")
    if com:
        red = [Line(l.no, re.sub(r"(community)\s+\S+", r"\1 <redacted>", l.text), 0, "") for l in com]
        return R(FAIL, HIGH, _ev(red), "SNMPv1/v2c sends the community string in cleartext.")
    if cfg.negated(r"snmp-server\s+community"):
        return R(PASS, HIGH, _ev(cfg.negated(r"snmp-server\s+community")))
    return R(PASS, MEDIUM, ["No SNMP community strings configured"])


@cli_check("CLI-017", "Default SNMP community strings absent", "SNMP", "CRITICAL",
           "Remove 'public'/'private' communities immediately.", "CIS L1")
def c_snmpdefault(cfg: CliConfig):
    d = cfg.find(r"community\s+(public|private|cisco|admin)\b")
    if d:
        return R(FAIL, HIGH, _ev(d), "Well-known community string grants trivial read/write access.")
    return R(PASS, HIGH, ["No default community strings found"])


@cli_check("CLI-018", "SNMP write access not exposed", "SNMP", "HIGH",
           "Remove RW communities; SNMP should be read-only unless a strong business case exists.")
def c_snmprw(cfg: CliConfig):
    rw = cfg.find(r"snmp-server\s+community\s+\S+\s+(rw|read-write)|snmp.*\bwrite\b")
    if rw:
        red = [Line(l.no, re.sub(r"(community)\s+\S+", r"\1 <redacted>", l.text), 0, "") for l in rw]
        return R(FAIL, HIGH, _ev(red), "Read-write SNMP allows configuration change over cleartext.")
    return R(PASS, MEDIUM, ["No SNMP read-write access configured"])


@cli_check("CLI-019", "SNMPv3 with authentication and privacy", "SNMP", "MEDIUM",
           "Configure 'snmp-server group ... v3 priv' with SHA auth and AES privacy.")
def c_snmpv3(cfg: CliConfig):
    v3 = cfg.find(r"snmp-server\s+(group|user).*v3|snmpv3|snmp-server\s+user\s+\S+\s+\S+\s+v3")
    priv = cfg.find(r"v3\s+priv|priv\s+aes|auth\s+sha")
    if v3 and priv:
        return R(PASS, HIGH, _ev(v3 + priv))
    if v3:
        return R(WARN, HIGH, _ev(v3), "SNMPv3 present but authPriv (encryption) not confirmed.")
    if cfg.has(r"snmp-server|snmp\s+"):
        return R(FAIL, MEDIUM, ["SNMP configured without v3"], "Only v1/v2c appears to be in use.")
    return R(NA, MEDIUM, ["SNMP not configured on this device"])


@cli_check("CLI-020", "SNMP restricted by ACL", "SNMP", "MEDIUM",
           "Bind an ACL to each SNMP community/group to restrict polling sources.")
def c_snmpacl(cfg: CliConfig):
    if not cfg.has(r"snmp"):
        return R(NA, MEDIUM, ["SNMP not configured"])
    acl = cfg.find(r"snmp-server\s+community\s+\S+\s+\w+\s+\d+|snmp-server\s+.*access\s|snmp.*\bacl\b")
    if acl:
        return R(PASS, MEDIUM, _ev(acl))
    return R(FAIL, MEDIUM, ["SNMP configured without a source ACL"],
             "Any host that can reach the management IP can poll the device.")


# ═══════════════════════════════════════════════════════════════════════════
# CLI CHECKS — Logging & time
# ═══════════════════════════════════════════════════════════════════════════

@cli_check("CLI-021", "Remote syslog configured", "Logging & Monitoring", "HIGH",
           "Send logs to at least two collectors: 'logging host <ip>'.", "NIST AU-4")
def c_syslog(cfg: CliConfig):
    f = cfg.find(r"^logging\s+(host\s+)?\d{1,3}(\.\d{1,3}){3}|^logging\s+server|"
                 r"^syslog\s+server|^logging\s+host\s+\S+")
    if f:
        conf = HIGH if len(f) >= 2 else MEDIUM
        note = "" if len(f) >= 2 else "Only one collector defined — consider redundancy."
        return R(PASS, conf, _ev(f), note)
    return R(FAIL, HIGH, ["No remote syslog destination configured"],
             "Local buffers are lost on reboot and during an attack.")


@cli_check("CLI-022", "Log severity, buffer and timestamps", "Logging & Monitoring", "MEDIUM",
           "Set 'logging buffered 64000 informational', 'logging trap informational' and "
           "'service timestamps log datetime msec localtime show-timezone'.")
def c_logdetail(cfg: CliConfig):
    ev, missing = [], []
    ts = cfg.find(r"service\s+timestamps\s+log|logging\s+timestamp")
    ev.extend(ts) if ts else missing.append("no log timestamps")
    buf = cfg.find(r"^logging\s+buffered")
    ev.extend(buf) if buf else missing.append("no logging buffer size")
    trap = cfg.find(r"^logging\s+trap|logging\s+level|logging\s+severity")
    ev.extend(trap) if trap else missing.append("no syslog severity level")
    if missing:
        return R(WARN if ev else FAIL, MEDIUM, _ev(ev) + missing)
    return R(PASS, HIGH, _ev(ev))


@cli_check("CLI-023", "NTP time synchronisation", "Logging & Monitoring", "MEDIUM",
           "Define at least two NTP servers so log timestamps are forensically usable.")
def c_ntp(cfg: CliConfig):
    f = cfg.find(r"^ntp\s+server|^sntp\s+server|^ntp\s+peer|^sntp\s+authentication")
    if not f:
        return R(FAIL, HIGH, ["No NTP/SNTP servers configured"],
                 "Unsynchronised clocks undermine log correlation and certificate validation.")
    if len(f) < 2:
        return R(WARN, HIGH, _ev(f), "Single time source — add a second server for resilience.")
    return R(PASS, HIGH, _ev(f))


@cli_check("CLI-024", "NTP authentication enabled", "Logging & Monitoring", "LOW",
           "Configure 'ntp authenticate', 'ntp authentication-key' and 'ntp trusted-key'.")
def c_ntpauth(cfg: CliConfig):
    if not cfg.has(r"^ntp|^sntp"):
        return R(NA, MEDIUM, ["NTP not configured"])
    f = cfg.find(r"ntp\s+authenticate|ntp\s+authentication-key|ntp\s+trusted-key|sntp\s+authentication")
    if f:
        return R(PASS, HIGH, _ev(f))
    return R(FAIL, MEDIUM, ["NTP configured without authentication"],
             "Time source can be spoofed on an untrusted segment.")


@cli_check("CLI-025", "Configuration change auditing", "Logging & Monitoring", "LOW",
           "Enable 'archive / log config / logging enable / notify syslog' or AAA command accounting.")
def c_changelog(cfg: CliConfig):
    f = cfg.find(r"^archive$|log\s+config|notify\s+syslog|aaa\s+accounting\s+commands|"
                 r"logging\s+userinfo|audit")
    if f:
        return R(PASS, MEDIUM, _ev(f))
    return R(FAIL, MEDIUM, ["No command/config-change accounting found"],
             "Configuration changes will not be attributable to an individual.")


# ═══════════════════════════════════════════════════════════════════════════
# CLI CHECKS — Layer 2 / data plane hardening
# ═══════════════════════════════════════════════════════════════════════════

@cli_check("CLI-026", "Unnecessary legacy services disabled", "Hardening", "MEDIUM",
           "Disable small servers, finger, bootp, pad, source-routing and config auto-load.",
           "CIS L1", platforms=("cisco_ios", "eos", "generic_cli"))
def c_services(cfg: CliConfig):
    risky = {
        r"^service\s+tcp-small-servers": "TCP small servers",
        r"^service\s+udp-small-servers": "UDP small servers",
        r"^service\s+finger|^ip\s+finger": "finger",
        r"^ip\s+bootp\s+server": "BOOTP server",
        r"^service\s+pad": "PAD",
        r"^ip\s+source-route": "IP source routing",
        r"^service\s+config": "remote config auto-load",
        r"^ip\s+identd": "identd",
    }
    found = []
    for pat, label in risky.items():
        hits = cfg.find(pat)
        if hits:
            found.append(f"{label}: {hits[0]}")
    if found:
        return R(FAIL, HIGH, found, "Legacy services expand the attack surface with no operational value.")
    explicit = cfg.negated(r"(service|ip)\s+(tcp-small-servers|udp-small-servers|finger|bootp|source-route|pad)")
    if explicit:
        return R(PASS, HIGH, _ev(explicit))
    return R(PASS, MEDIUM, ["No legacy services enabled (most are off by default in modern images)"])


@cli_check("CLI-027", "DHCP snooping enabled", "Layer 2 Security", "MEDIUM",
           "Enable 'ip dhcp snooping' globally, per access VLAN, and trust only uplinks.")
def c_dhcpsnoop(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    glob = cfg.find(r"^ip\s+dhcp\s+snooping$|^dhcp-snooping$|^dhcp\s+snooping$|^ip\s+dhcp\s+snooping\s+vlan")
    vlan = cfg.find(r"dhcp\s+snooping\s+vlan")
    trust = cfg.find(r"dhcp\s+snooping\s+trust")
    if glob and vlan:
        note = "" if trust else "No trusted uplink ports defined — verify the DHCP server path."
        return R(PASS if trust else WARN, HIGH, _ev(glob + vlan + trust), note)
    if glob or vlan:
        return R(WARN, HIGH, _ev(glob + vlan), "DHCP snooping only partially configured.")
    return R(FAIL, MEDIUM, ["DHCP snooping not configured"],
             "Rogue DHCP servers and starvation attacks are unmitigated on access ports.")


@cli_check("CLI-028", "Dynamic ARP Inspection enabled", "Layer 2 Security", "MEDIUM",
           "Enable 'ip arp inspection vlan <list>' on access VLANs; requires DHCP snooping.")
def c_dai(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    f = cfg.find(r"ip\s+arp\s+inspection|arp\s+inspection|arp-protect")
    if f:
        return R(PASS, HIGH, _ev(f))
    return R(FAIL, MEDIUM, ["Dynamic ARP Inspection not configured"],
             "ARP spoofing / man-in-the-middle on the access layer is unmitigated.")


@cli_check("CLI-029", "BPDU Guard on edge ports", "Layer 2 Security", "MEDIUM",
           "Enable 'spanning-tree portfast bpduguard default' and portfast on access ports.")
def c_bpdu(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    glob = cfg.find(r"spanning-tree\s+portfast\s+bpduguard\s+default|bpdu-protection|"
                    r"spanning-tree\s+bpdu-guard\s+default")
    per = cfg.find(r"spanning-tree\s+bpduguard\s+enable|bpdu-guard")
    if glob:
        return R(PASS, HIGH, _ev(glob + per))
    if per:
        return R(WARN, HIGH, _ev(per), "BPDU Guard applied per-port only — verify every edge port is covered.")
    return R(FAIL, MEDIUM, ["BPDU Guard not configured"],
             "A rogue switch on an access port can take over the spanning-tree root.")


@cli_check("CLI-030", "Root Guard / STP protection", "Layer 2 Security", "LOW",
           "Apply 'spanning-tree guard root' on downstream ports and loopguard where applicable.")
def c_rootguard(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    f = cfg.find(r"spanning-tree\s+guard\s+root|loopguard|spanning-tree\s+loopguard|root-guard")
    if f:
        return R(PASS, HIGH, _ev(f))
    return R(FAIL, LOW, ["No root guard / loop guard configured"],
             "Recommended on all ports facing downstream switches.")


@cli_check("CLI-031", "Port security on access ports", "Layer 2 Security", "MEDIUM",
           "Apply 'switchport port-security' with a maximum MAC count and a violation action.")
def c_portsec(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    access = [b for b in cfg.blocks(r"^interface\s+")
              if b.has(r"switchport\s+mode\s+access|^vlan\s+access")]
    secured = [b for b in access if b.has(r"port-security|port-access")]
    dot1x = cfg.find(r"dot1x|aaa\s+authentication\s+dot1x|port-access\s+authenticator")
    if dot1x:
        return R(PASS, MEDIUM, _ev(dot1x, 4) + [f"{len(secured)}/{len(access)} access ports also use port-security"],
                 "802.1X present — port-security is a secondary control.")
    if not access:
        return R(MANUAL, LOW, ["No explicit access-mode interfaces found"])
    if not secured:
        return R(FAIL, HIGH, [f"0 of {len(access)} access interfaces have port-security"],
                 "Any device plugged into an access port gains network access.")
    if len(secured) < len(access):
        return R(WARN, HIGH, [f"{len(secured)} of {len(access)} access interfaces secured"] +
                 [f"unsecured: {b.name}" for b in access if b not in secured][:5])
    return R(PASS, HIGH, [f"All {len(access)} access interfaces have port-security"])


@cli_check("CLI-032", "Trunk native VLAN is not VLAN 1", "Layer 2 Security", "MEDIUM",
           "Set 'switchport trunk native vlan <unused-id>' on every trunk.")
def c_native(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    trunks = [b for b in cfg.blocks(r"^interface\s+") if b.has(r"switchport\s+mode\s+trunk|vlan\s+trunk")]
    if not trunks:
        return R(NA, MEDIUM, ["No trunk interfaces configured"])
    bad = []
    for b in trunks:
        nat = b.find(r"native\s+vlan\s+(\d+)")
        if not nat:
            bad.append(f"{b.name}: native VLAN not set (defaults to VLAN 1)")
        else:
            for ln in nat:
                m = re.search(r"native\s+vlan\s+(\d+)", ln.text, re.I)
                if m and m.group(1) == "1":
                    bad.append(f"{b.name}: native VLAN 1")
    if bad:
        return R(FAIL, HIGH, bad[:6], "VLAN-1 native trunks enable VLAN hopping via double tagging.")
    return R(PASS, HIGH, [f"{len(trunks)} trunk(s) use a non-default native VLAN"])


@cli_check("CLI-033", "Unused interfaces shut down and parked", "Layer 2 Security", "LOW",
           "Administratively shut unused ports and assign them to an unused/black-hole VLAN.")
def c_unused(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    phys = [b for b in cfg.blocks(r"^interface\s+(GigabitEthernet|FastEthernet|TenGigabit|Ethernet|1/1/|2/1/)")]
    if not phys:
        return R(MANUAL, LOW, ["No physical interfaces parsed"])
    shut = [b for b in phys if b.has(r"^shutdown|^disable")]
    bare = [b for b in phys if not b.has(r"^shutdown|^disable") and not b.has(r"description|switchport|vlan|no routing")]
    if bare:
        return R(WARN, MEDIUM,
                 [f"{len(shut)} of {len(phys)} interfaces shut down",
                  f"{len(bare)} interface(s) are enabled with no description/VLAN config"] +
                 [b.name for b in bare][:5],
                 "Confirm these are genuinely in use — otherwise shut them.")
    return R(PASS, MEDIUM, [f"{len(shut)} of {len(phys)} physical interfaces administratively down"])


@cli_check("CLI-034", "VLAN 1 not used for user traffic", "Layer 2 Security", "LOW",
           "Move access ports off VLAN 1 and prune VLAN 1 from trunks.")
def c_vlan1(cfg: CliConfig):
    if not _is_switch(cfg):
        return R(NA, MEDIUM, ["Device does not appear to be a switch"])
    bad = []
    for b in cfg.blocks(r"^interface\s+"):
        for ln in b.find(r"switchport\s+access\s+vlan\s+1$|^vlan\s+access\s+1$"):
            bad.append(f"{b.name}: {ln.text}")
    svi = cfg.blocks(r"^interface\s+[Vv]lan\s*1$")
    if bad:
        return R(FAIL, HIGH, bad[:6], "User traffic in the default VLAN shares a broadcast domain with control traffic.")
    if svi and not any(Block(s.header).has(r"^shutdown") for s in svi):
        return R(WARN, MEDIUM, ["Interface Vlan1 exists and is not shut down"])
    return R(PASS, MEDIUM, ["No access ports assigned to VLAN 1"])


@cli_check("CLI-035", "Discovery protocols controlled", "Hardening", "LOW",
           "Disable CDP/LLDP on ports facing untrusted networks ('no cdp enable').")
def c_cdp(cfg: CliConfig):
    off = cfg.negated(r"cdp\s+run") + cfg.negated(r"lldp\s+run") + cfg.negated(r"cdp\s+enable")
    on = cfg.find(r"^cdp\s+run|^lldp\s+run")
    if off and not on:
        return R(PASS, HIGH, _ev(off))
    if on:
        per_port_off = cfg.negated(r"cdp\s+enable")
        if per_port_off:
            return R(PASS, MEDIUM, _ev(on + per_port_off))
        return R(WARN, MEDIUM, _ev(on),
                 "Discovery protocol enabled globally — leaks platform/version to any connected host.")
    return R(MANUAL, LOW, ["No explicit CDP/LLDP directives"], "Usually on by default — verify per port role.")


@cli_check("CLI-036", "Control-plane / management VRF separation", "Hardening", "LOW",
           "Terminate management in a dedicated VRF or OOB interface and apply CoPP where supported.")
def c_mgmtvrf(cfg: CliConfig):
    f = cfg.find(r"vrf\s+(definition\s+)?(mgmt|management|Mgmt-vrf)|control-plane|"
                 r"ip\s+vrf\s+mgmt|interface\s+mgmt|management-vrf")
    if f:
        return R(PASS, MEDIUM, _ev(f))
    return R(WARN, LOW, ["No management VRF / control-plane policy detected"],
             "In-band management shares the data plane with user traffic.")


def _is_switch(cfg: CliConfig) -> bool:
    return bool(cfg.has(r"^switchport|^spanning-tree|^vlan\s+\d|^interface\s+(Gigabit|FastEthernet|Ethernet|\d+/\d+)"))


# ═══════════════════════════════════════════════════════════════════════════
# PAN-OS XML CHECKS — Management plane
# ═══════════════════════════════════════════════════════════════════════════

SYS = ".//deviceconfig/system"
SET = ".//deviceconfig/setting"
MGT = ".//mgt-config"


def _svc(x: XmlConfig, name: str, human: str, severity_note: str):
    """PAN-OS <service><disable-X>yes</disable-X> semantics: yes == service off."""
    v = x.yesno(f"{SYS}/service/disable-{name}")
    if v is True:
        return R(PASS, HIGH, [f"deviceconfig/system/service/disable-{name} = yes"])
    if v is False:
        return R(FAIL, HIGH, [f"deviceconfig/system/service/disable-{name} = no"], severity_note)
    return R(MANUAL, MEDIUM, [f"disable-{name} not present in the export"],
             f"{human} state falls back to the platform default — verify in the web UI "
             f"(Device > Setup > Management > Management Interface Settings).")


@panos_check("PAN-001", "Telnet disabled on management interface", "Management Plane", "CRITICAL",
             "Device > Setup > Management > Management Interface Settings: untick Telnet.",
             "CIS PAN-OS 1.1")
def p_telnet(x: XmlConfig):
    return _svc(x, "telnet", "Telnet", "Telnet exposes administrator credentials in cleartext.")


@panos_check("PAN-002", "HTTP disabled on management interface", "Management Plane", "HIGH",
             "Device > Setup > Management: untick HTTP, leave HTTPS only.", "CIS PAN-OS 1.2")
def p_http(x: XmlConfig):
    return _svc(x, "http", "HTTP", "Cleartext web management exposes session cookies and credentials.")


@panos_check("PAN-003", "SNMP service on management interface", "SNMP", "MEDIUM",
             "Disable SNMP on the management interface unless required; if required use SNMPv3 only.")
def p_snmpsvc(x: XmlConfig):
    v = x.yesno(f"{SYS}/service/disable-snmp")
    v3 = x.exists(f"{SYS}/snmp-setting/access-setting/version/v3")
    v2 = x.exists(f"{SYS}/snmp-setting/access-setting/version/v2c")
    if v is True:
        return R(PASS, HIGH, ["disable-snmp = yes (SNMP not served on mgmt)"])
    if v2 and not v3:
        return R(FAIL, HIGH, x.grep(r"snmp-setting.*v2c", 5),
                 "SNMPv2c community strings traverse the network in cleartext.")
    if v3:
        return R(PASS, HIGH, x.grep(r"snmp-setting.*v3", 5))
    return R(MANUAL, MEDIUM, ["SNMP service state not explicit in export"])


@panos_check("PAN-004", "Management access restricted by permitted-IP list", "Management Plane", "CRITICAL",
             "Device > Setup > Management > Permitted IP Addresses: add administrator subnets only.",
             "CIS PAN-OS 1.4")
def p_permitip(x: XmlConfig):
    entries = x.find(f"{SYS}/permitted-ip/entry")
    if not entries:
        return R(FAIL, HIGH, ["No permitted-ip entries defined"],
                 "The management interface accepts connections from any reachable source.")
    ips = [e.get("name", "?") for e in entries]
    wide = [i for i in ips if i in ("0.0.0.0/0", "::/0", "any") or i.endswith("/0")
            or re.match(r"^0\.0\.0\.0", i)]
    if wide:
        return R(FAIL, HIGH, [f"Overly broad entry: {w}" for w in wide] + [f"({len(ips)} entries total)"],
                 "A permitted-IP entry of 0.0.0.0/0 provides no restriction.")
    return R(PASS, HIGH, [f"{len(ips)} permitted source(s): " + ", ".join(ips[:8])])


@panos_check("PAN-005", "Administrative idle timeout", "Management Plane", "MEDIUM",
             "Device > Setup > Management > Authentication Settings: set Idle Timeout to 10 minutes.",
             "CIS PAN-OS 1.5")
def p_idle(x: XmlConfig):
    for xp in (f"{SET}/management/idle-timeout", f"{SYS}/idle-timeout", ".//idle-timeout"):
        v = x.val(xp)
        if v is not None:
            try:
                mins = int(v)
            except ValueError:
                return R(MANUAL, MEDIUM, [f"idle-timeout = {v}"])
            if mins == 0:
                return R(FAIL, HIGH, [f"idle-timeout = 0 (sessions never expire)"])
            if mins > 10:
                return R(WARN, HIGH, [f"idle-timeout = {mins} minutes"], "Recommended maximum is 10 minutes.")
            return R(PASS, HIGH, [f"idle-timeout = {mins} minutes"])
    return R(FAIL, MEDIUM, ["No idle-timeout configured"], "Default is 60 minutes on most PAN-OS versions.")


@panos_check("PAN-006", "Failed-login lockout configured", "Management Plane", "HIGH",
             "Set Failed Attempts to 5 or fewer and Lockout Time to at least 15 minutes.",
             "CIS PAN-OS 1.6")
def p_lockout(x: XmlConfig):
    fa = x.val(f"{SET}/management/admin-lockout/failed-attempts")
    if fa is None:
        fa = x.val(".//admin-lockout/failed-attempts")
    lt = x.val(f"{SET}/management/admin-lockout/lockout-time")
    if lt is None:
        lt = x.val(".//admin-lockout/lockout-time")
    if fa is None and lt is None:
        return R(FAIL, HIGH, ["No admin-lockout settings"],
                 "Default is unlimited attempts — brute force is unconstrained.")
    ev = [f"failed-attempts = {fa}", f"lockout-time = {lt}"]
    try:
        if fa is not None and (int(fa) == 0 or int(fa) > 5):
            return R(FAIL, HIGH, ev, "Failed attempts should be 5 or fewer (0 = unlimited).")
        if lt is not None and int(lt) < 15:
            return R(WARN, HIGH, ev, "Lockout time below 15 minutes.")
    except ValueError:
        return R(MANUAL, MEDIUM, ev)
    return R(PASS, HIGH, ev)


@panos_check("PAN-007", "Password complexity policy enforced", "AAA & Credentials", "HIGH",
             "Device > Setup > Management > Minimum Password Complexity: enable and set "
             "minimum length 12 with mixed character classes and expiry.", "CIS PAN-OS 1.3")
def p_pwcomplex(x: XmlConfig):
    base = f"{MGT}/password-complexity"
    enabled = x.yesno(f"{base}/enabled")
    if enabled is not True:
        return R(FAIL, HIGH, ["password-complexity/enabled is not 'yes'"],
                 "Administrators may set trivially guessable passwords.")
    minlen = x.val(f"{base}/minimum-length")
    ev = [f"enabled = yes", f"minimum-length = {minlen}"]
    weak = []
    if minlen and minlen.isdigit() and int(minlen) < 12:
        weak.append(f"minimum-length {minlen} is below the recommended 12")
    for opt, label in (("minimum-uppercase-letters", "uppercase"),
                       ("minimum-lowercase-letters", "lowercase"),
                       ("minimum-numeric-letters", "numeric"),
                       ("minimum-special-characters", "special")):
        v = x.val(f"{base}/{opt}")
        ev.append(f"{label} = {v if v is not None else 'not set'}")
        if not v or v == "0":
            weak.append(f"no {label} character requirement")
    exp = x.val(f"{base}/password-change/expiration-period")
    if exp:
        ev.append(f"expiration-period = {exp}")
    if weak:
        return R(WARN, HIGH, weak + ev)
    return R(PASS, HIGH, ev)


@panos_check("PAN-008", "Administrator accounts and privilege model", "AAA & Credentials", "HIGH",
             "Avoid shared 'admin' accounts; assign least-privilege admin roles per operator.")
def p_admins(x: XmlConfig):
    users = x.find(f"{MGT}/users/entry")
    if not users:
        return R(MANUAL, MEDIUM, ["No local administrators in this export"],
                 "May indicate external (RADIUS/TACACS+/SAML) authentication only — verify.")
    ev, issues = [], []
    for u in users:
        name = u.get("name", "?")
        superuser = u.find(".//permissions/role-based/superuser") is not None
        role = "superuser" if superuser else "role-based/custom"
        pwd_profile = u.find("password-profile")
        ev.append(f"{name} -> {role}" + (f", profile={pwd_profile.text}" if pwd_profile is not None and pwd_profile.text else ""))
        if name.lower() in ("admin", "administrator", "root", "panadmin"):
            issues.append(f"Default/shared account name in use: '{name}'")
        if superuser and pwd_profile is None:
            issues.append(f"'{name}' is superuser with no password profile (no expiry)")
    supers = sum(1 for u in users if u.find(".//permissions/role-based/superuser") is not None)
    if supers > 3:
        issues.append(f"{supers} superuser accounts — review least privilege")
    if issues:
        return R(FAIL if any("Default/shared" in i for i in issues) else WARN, HIGH, issues + ev[:8])
    return R(PASS, HIGH, ev[:8])


@panos_check("PAN-009", "Centralised admin authentication", "AAA & Credentials", "MEDIUM",
             "Bind administrators to a RADIUS/TACACS+/SAML authentication profile with MFA.")
def p_authprofile(x: XmlConfig):
    profiles = x.find(".//authentication-profile/entry")
    external = [p.get("name") for p in profiles
                if p.find(".//method/radius") is not None
                or p.find(".//method/tacplus") is not None
                or p.find(".//method/saml-idp") is not None
                or p.find(".//method/ldap") is not None
                or p.find(".//method/kerberos") is not None]
    mfa = x.exists(".//multi-factor-auth") or x.exists(".//mfa-settings")
    bound = x.val(f"{SET}/management/authentication-profile")
    if external:
        ev = [f"External auth profiles: {', '.join([e for e in external if e][:6])}"]
        if bound:
            ev.append(f"Bound profile: {bound}")
        if mfa:
            ev.append("Multi-factor authentication settings present")
            return R(PASS, HIGH, ev)
        return R(WARN, MEDIUM, ev, "No MFA configuration detected for administrative access.")
    return R(FAIL, MEDIUM, ["Only local authentication profiles found"],
             "Administrator accounts are not centrally managed or revocable.")


@panos_check("PAN-010", "Login banner configured", "Management Plane", "LOW",
             "Device > Setup > Management > General Settings: set a Login Banner.", "CIS PAN-OS 1.7")
def p_banner(x: XmlConfig):
    b = x.val(f"{SYS}/login-banner")
    if b is None:
        b = x.val(".//login-banner")
    if b:
        return R(PASS, HIGH, [f"login-banner set ({len(b)} chars)"])
    return R(FAIL, MEDIUM, ["No login banner configured"])


# ═══════════════════════════════════════════════════════════════════════════
# PAN-OS XML CHECKS — Infrastructure services
# ═══════════════════════════════════════════════════════════════════════════

@panos_check("PAN-011", "NTP servers configured and authenticated", "Logging & Monitoring", "MEDIUM",
             "Device > Setup > Services > NTP: define primary and secondary servers with "
             "symmetric-key or autokey authentication.", "CIS PAN-OS 2.x")
def p_ntp(x: XmlConfig):
    prim = x.val(f"{SYS}/ntp-servers/primary-ntp-server/ntp-server-address")
    sec = x.val(f"{SYS}/ntp-servers/secondary-ntp-server/ntp-server-address")
    if not prim and not sec:
        return R(FAIL, HIGH, ["No NTP servers configured"],
                 "Log timestamps and certificate validation depend on accurate time.")
    ev = [f"primary = {prim or 'not set'}", f"secondary = {sec or 'not set'}"]
    auth = x.exists(f"{SYS}/ntp-servers//authentication-type/symmetric-key") or \
        x.exists(f"{SYS}/ntp-servers//authentication-type/autokey")
    if not sec:
        return R(WARN, HIGH, ["Only one NTP source configured"] + ev)
    if not auth:
        return R(WARN, HIGH, ev + ["authentication-type = none"], "NTP authentication is not configured.")
    return R(PASS, HIGH, ev + ["NTP authentication enabled"])


@panos_check("PAN-012", "DNS servers configured", "Logging & Monitoring", "LOW",
             "Device > Setup > Services: configure primary and secondary DNS.")
def p_dns(x: XmlConfig):
    prim = x.val(f"{SYS}/dns-setting/servers/primary")
    sec = x.val(f"{SYS}/dns-setting/servers/secondary")
    if prim:
        ev = [f"primary = {prim}", f"secondary = {sec or 'not set'}"]
        return R(PASS if sec else WARN, HIGH, ev)
    return R(FAIL, MEDIUM, ["No DNS servers configured"],
             "URL filtering, EDLs and update downloads depend on name resolution.")


@panos_check("PAN-013", "Syslog / log forwarding destination defined", "Logging & Monitoring", "HIGH",
             "Device > Server Profiles > Syslog: define a collector and reference it in a "
             "Log Forwarding profile.", "CIS PAN-OS 3.x")
def p_syslog(x: XmlConfig):
    syslog = x.find(".//log-settings/syslog/entry") + x.find(".//shared/log-settings/syslog/entry")
    snmptrap = x.find(".//log-settings/snmptrap/entry")
    lf = x.find(".//log-settings/profiles/entry") + x.find(".//shared/log-settings/profiles/entry")
    if syslog:
        names = [s.get("name", "?") for s in syslog]
        ev = [f"Syslog server profiles: {', '.join(names[:6])}"]
        if lf:
            ev.append(f"Log-forwarding profiles: {', '.join([p.get('name','?') for p in lf][:6])}")
            return R(PASS, HIGH, ev)
        return R(WARN, HIGH, ev, "Syslog profile exists but no log-forwarding profile references it.")
    if snmptrap:
        return R(WARN, MEDIUM, ["Only SNMP trap forwarding configured"], "No syslog collector defined.")
    return R(FAIL, HIGH, ["No syslog/log-forwarding server profiles found"],
             "Firewall logs are retained only on-box and are lost on failure or wipe.")


@panos_check("PAN-014", "System / config log forwarding enabled", "Logging & Monitoring", "MEDIUM",
             "Device > Log Settings: forward System, Configuration, User-ID and HIP match logs.")
def p_syslogsystem(x: XmlConfig):
    hits = []
    for kind in ("system", "config", "userid", "globalprotect", "hipmatch", "iptag"):
        if x.exists(f".//log-settings/{kind}/match-list/entry") or x.exists(f".//log-settings/{kind}//send-syslog"):
            hits.append(kind)
    if hits:
        missing = [k for k in ("system", "config") if k not in hits]
        if missing:
            return R(WARN, HIGH, [f"Forwarded: {', '.join(hits)}"],
                     f"Not forwarded: {', '.join(missing)} — administrative changes may go unlogged.")
        return R(PASS, HIGH, [f"Forwarded log types: {', '.join(hits)}"])
    return R(FAIL, MEDIUM, ["No system/config log forwarding match lists found"])


@panos_check("PAN-015", "Dynamic content update schedule", "Threat Prevention", "HIGH",
             "Device > Dynamic Updates: schedule Antivirus hourly and Applications/Threats daily "
             "with download-and-install.")
def p_updates(x: XmlConfig):
    sched = x.first(f"{SYS}/update-schedule")
    if sched is None:
        sched = x.first(".//update-schedule")
    if sched is None:
        return R(FAIL, HIGH, ["No dynamic update schedule configured"],
                 "Threat and antivirus signatures will fall out of date.")
    ev, missing = [], []
    for kind in ("threats", "anti-virus", "wildfire", "global-protect-datafile"):
        node = sched.find(kind)
        if node is None:
            missing.append(kind)
            continue
        recur = [c.tag for c in node.findall("recurring/*")] or ["?"]
        action = "install" if node.find(".//action") is not None else "download-only"
        act_val = x.val(f".//update-schedule/{kind}//action") or action
        ev.append(f"{kind}: {', '.join(recur)} ({act_val})")
    if missing:
        return R(WARN if ev else FAIL, HIGH, [f"Not scheduled: {', '.join(missing)}"] + ev)
    return R(PASS, HIGH, ev)


@panos_check("PAN-016", "High-availability configuration", "Resilience", "MEDIUM",
             "Enable HA with encrypted HA1 links and heartbeat backup on the management interface.")
def p_ha(x: XmlConfig):
    ha = x.first(".//deviceconfig/high-availability")
    if ha is None:
        return R(NA, MEDIUM, ["No HA configuration present"],
                 "Expected on a standalone firewall; unexpected on a device named 'ha1'/'ha2'.")
    enabled = x.yesno(".//high-availability/enabled")
    if enabled is False:
        return R(FAIL, HIGH, ["high-availability/enabled = no"], "HA is configured but switched off.")
    ev = ["HA enabled"]
    grp = x.first(".//high-availability/group")
    if grp is not None:
        gid = grp.get("name") or x.val(".//high-availability/group/group-id") or "?"
        ev.append(f"group = {gid}")
        mode = [c.tag for c in grp.findall("mode/*")]
        if mode:
            ev.append(f"mode = {', '.join(mode)}")
    enc = x.yesno(".//high-availability//ha1/encryption-enabled")
    hb = x.yesno(".//high-availability//heartbeat-backup")
    issues = []
    if enc is not True:
        issues.append("HA1 link encryption not enabled")
    if hb is not True:
        issues.append("heartbeat backup not enabled (split-brain risk)")
    if issues:
        return R(WARN, HIGH, issues + ev)
    return R(PASS, HIGH, ev + ["HA1 encrypted", "heartbeat backup enabled"])


# ═══════════════════════════════════════════════════════════════════════════
# PAN-OS XML CHECKS — Security policy
# ═══════════════════════════════════════════════════════════════════════════

def _rule_field(rule, tag):
    return XmlConfig.members(rule, tag)


def _is_allow(rule) -> bool:
    a = rule.find("action")
    return a is not None and (a.text or "").strip().lower() == "allow"


def _enabled(rule) -> bool:
    d = rule.find("disabled")
    return not (d is not None and (d.text or "").strip().lower() == "yes")


@panos_check("PAN-017", "No overly permissive any-any-any allow rules", "Security Policy", "CRITICAL",
             "Rewrite permissive rules with specific source/destination zones, addresses, "
             "applications and services.", "CIS PAN-OS 5.x")
def p_anyany(x: XmlConfig):
    rules = [r for r in x.security_rules() if _enabled(r)]
    if not rules:
        return R(MANUAL, MEDIUM, ["No security rules found in this export"])
    offenders = []
    for r in rules:
        if not _is_allow(r):
            continue
        src = _rule_field(r, "source")
        dst = _rule_field(r, "destination")
        app = _rule_field(r, "application")
        svc = _rule_field(r, "service")
        anys = []
        if src == ["any"]:
            anys.append("src")
        if dst == ["any"]:
            anys.append("dst")
        if app == ["any"]:
            anys.append("app")
        if svc in (["any"], ["application-default"]) and svc == ["any"]:
            anys.append("svc")
        if len(anys) >= 3:
            offenders.append(f"{r.get('name','?')}: any in {'/'.join(anys)}")
    if offenders:
        return R(FAIL, HIGH, offenders[:10] + ([f"... {len(offenders)-10} more"] if len(offenders) > 10 else []),
                 "These rules permit broad traffic and defeat least-privilege segmentation.")
    return R(PASS, HIGH, [f"{len(rules)} enabled rules reviewed — none are any/any/any allow"])


@panos_check("PAN-018", "All security rules log at session end", "Security Policy", "HIGH",
             "Enable 'Log at Session End' on every rule and attach a log-forwarding profile.",
             "CIS PAN-OS 5.x")
def p_rulelog(x: XmlConfig):
    rules = [r for r in x.security_rules() if _enabled(r)]
    if not rules:
        return R(MANUAL, MEDIUM, ["No security rules found"])
    nolog, nofwd = [], []
    for r in rules:
        end = r.find("log-end")
        start = r.find("log-start")
        if end is not None and (end.text or "").strip().lower() == "no":
            if not (start is not None and (start.text or "").strip().lower() == "yes"):
                nolog.append(r.get("name", "?"))
        if r.find("log-setting") is None:
            nofwd.append(r.get("name", "?"))
    ev = [f"{len(rules)} enabled rules evaluated"]
    if nolog:
        return R(FAIL, HIGH, [f"{len(nolog)} rule(s) do not log: {', '.join(nolog[:8])}"] +
                 ([f"... +{len(nolog)-8} more"] if len(nolog) > 8 else []) + ev,
                 "Traffic matching these rules leaves no audit trail.")
    if nofwd:
        return R(WARN, HIGH, [f"No log-forwarding profile on {len(nofwd)} rule(s): "
                              f"{', '.join(nofwd[:8])}"] + ev,
                 "Logs are written locally but not exported to the SIEM.")
    return R(PASS, HIGH, ev + ["All rules log and forward"])


@panos_check("PAN-019", "Threat prevention profiles attached to allow rules", "Threat Prevention", "HIGH",
             "Attach a Security Profile Group (AV, Anti-Spyware, Vulnerability, URL, File Blocking, "
             "WildFire) to every allow rule.", "CIS PAN-OS 6.x")
def p_profiles(x: XmlConfig):
    rules = [r for r in x.security_rules() if _enabled(r) and _is_allow(r)]
    if not rules:
        return R(MANUAL, MEDIUM, ["No enabled allow rules found"])
    bare, partial = [], []
    for r in rules:
        ps = r.find("profile-setting")
        if ps is None:
            bare.append(r.get("name", "?"))
            continue
        if ps.find("group") is not None and XmlConfig.members(ps, "group"):
            continue
        prof = ps.find("profiles")
        if prof is None:
            bare.append(r.get("name", "?"))
            continue
        have = {c.tag for c in prof}
        want = {"virus", "spyware", "vulnerability", "url-filtering", "file-blocking", "wildfire-analysis"}
        miss = want - have
        if miss:
            partial.append(f"{r.get('name','?')} missing: {', '.join(sorted(miss))}")
    if bare:
        return R(FAIL, HIGH, [f"{len(bare)} of {len(rules)} allow rules have no security profiles"] +
                 bare[:8], "Traffic is permitted without inspection for malware or exploits.")
    if partial:
        return R(WARN, HIGH, [f"{len(partial)} of {len(rules)} allow rules have partial profiles"] + partial[:8])
    return R(PASS, HIGH, [f"All {len(rules)} allow rules have security profiles attached"])


@panos_check("PAN-020", "Application-default services / no generic any service", "Security Policy", "MEDIUM",
             "Set Service to 'application-default' on allow rules rather than 'any'.")
def p_appdefault(x: XmlConfig):
    rules = [r for r in x.security_rules() if _enabled(r) and _is_allow(r)]
    if not rules:
        return R(NA, MEDIUM, ["No enabled allow rules"])
    bad = [r.get("name", "?") for r in rules if _rule_field(r, "service") == ["any"]]
    if bad:
        return R(WARN, HIGH, [f"{len(bad)} of {len(rules)} allow rules use service 'any'"] + bad[:8],
                 "Applications can then run on non-standard ports without restriction.")
    return R(PASS, HIGH, [f"All {len(rules)} allow rules pin services or use application-default"])


@panos_check("PAN-021", "Default interzone/intrazone rules logged", "Security Policy", "MEDIUM",
             "Override the default rules to enable logging (Policies > Security > default rules).")
def p_defaultrules(x: XmlConfig):
    dr = x.find(".//rulebase/default-security-rules/rules/entry")
    if not dr:
        return R(FAIL, MEDIUM, ["Default interzone/intrazone rules not overridden"],
                 "Traffic denied by the implicit rules is not logged, hiding reconnaissance.")
    ev, bad = [], []
    for r in dr:
        name = r.get("name", "?")
        end = r.find("log-end")
        logged = end is not None and (end.text or "").strip().lower() == "yes"
        ev.append(f"{name}: log-end = {'yes' if logged else 'no'}")
        if not logged:
            bad.append(name)
    if bad:
        return R(FAIL, HIGH, ev, "Implicit deny traffic is not being logged.")
    return R(PASS, HIGH, ev)


@panos_check("PAN-022", "Rule hygiene: descriptions, tags and disabled rules", "Security Policy", "LOW",
             "Document every rule and remove disabled/expired rules during change review.")
def p_hygiene(x: XmlConfig):
    rules = x.security_rules()
    if not rules:
        return R(NA, MEDIUM, ["No security rules found"])
    nodesc = [r.get("name", "?") for r in rules if r.find("description") is None
              or not (r.find("description").text or "").strip()]
    disabled = [r.get("name", "?") for r in rules if not _enabled(r)]
    ev = [f"Total rules: {len(rules)}", f"Disabled rules: {len(disabled)}",
          f"Rules without description: {len(nodesc)}"]
    if disabled:
        ev.append("Disabled: " + ", ".join(disabled[:6]))
    if nodesc:
        ev.append("Undocumented: " + ", ".join(nodesc[:6]))
    if len(nodesc) > len(rules) * 0.25 or len(disabled) > 5:
        return R(WARN, HIGH, ev, "Policy documentation debt makes reviews unreliable.")
    return R(PASS, HIGH, ev)


@panos_check("PAN-023", "Anti-spyware / vulnerability profiles block critical severities",
             "Threat Prevention", "HIGH",
             "Set critical/high/medium severity actions to reset-both or block in each profile.")
def p_threatactions(x: XmlConfig):
    profs = x.find(".//profiles/vulnerability/entry") + x.find(".//profiles/spyware/entry")
    if not profs:
        return R(FAIL, MEDIUM, ["No custom vulnerability/anti-spyware profiles defined"],
                 "Only the default profiles (alert-only for many severities) may be in use.")
    weak, ev = [], []
    for p in profs:
        pname = p.get("name", "?")
        for rule in p.findall(".//rules/entry"):
            sev = XmlConfig.members(rule, "severity")
            act = [c.tag for c in rule.findall("action/*")] or ["default"]
            if any(s in ("critical", "high") for s in sev) and \
               any(a in ("allow", "alert", "default") for a in act):
                weak.append(f"{pname}/{rule.get('name','?')}: severity {','.join(sev)} -> {','.join(act)}")
            else:
                ev.append(f"{pname}/{rule.get('name','?')}: {','.join(sev) or 'any'} -> {','.join(act)}")
    if weak:
        return R(FAIL, HIGH, weak[:8], "Critical/high severity threats are only alerted on, not blocked.")
    return R(PASS, MEDIUM, ev[:8] or [f"{len(profs)} threat profiles defined"])


@panos_check("PAN-024", "URL filtering blocks high-risk categories", "Threat Prevention", "MEDIUM",
             "Block malware, phishing, command-and-control, dynamic-dns and unknown categories.")
def p_url(x: XmlConfig):
    profs = x.find(".//profiles/url-filtering/entry")
    if not profs:
        return R(FAIL, MEDIUM, ["No URL filtering profiles defined"])
    must_block = {"malware", "phishing", "command-and-control", "dynamic-dns", "grayware"}
    ev, gaps = [], []
    for p in profs:
        name = p.get("name", "?")
        blocked = set(XmlConfig.members(p, "block")) | set(XmlConfig.members(p, "action/block"))
        alerted = set(XmlConfig.members(p, "alert"))
        allowed = set(XmlConfig.members(p, "allow"))
        risky_allowed = must_block & (allowed | alerted)
        ev.append(f"{name}: {len(blocked)} blocked categories")
        if risky_allowed:
            gaps.append(f"{name} does not block: {', '.join(sorted(risky_allowed))}")
        elif not blocked:
            gaps.append(f"{name} has no explicit block list")
    if gaps:
        return R(WARN, MEDIUM, gaps + ev)
    return R(PASS, MEDIUM, ev)


@panos_check("PAN-025", "Zone protection applied to untrusted zones", "Hardening", "MEDIUM",
             "Attach a zone protection profile (flood, recon and packet-based protection) "
             "to internet-facing zones.")
def p_zoneprotect(x: XmlConfig):
    zones = x.find(".//zone/entry")
    if not zones:
        return R(NA, MEDIUM, ["No security zones found in this export"])
    profiles = x.find(".//profiles/zone-protection-profile/entry")
    unprotected = [z.get("name", "?") for z in zones if z.find("network/zone-protection-profile") is None]
    ev = [f"{len(zones)} zones, {len(profiles)} zone-protection profile(s) defined"]
    if not profiles:
        return R(FAIL, HIGH, ev, "No zone protection profiles exist — floods and recon are unmitigated.")
    if unprotected:
        return R(WARN, HIGH, [f"Zones without protection profile: {', '.join(unprotected[:8])}"] + ev)
    return R(PASS, HIGH, ev + ["All zones have a protection profile"])


@panos_check("PAN-026", "Management interface not exposed on data interfaces", "Hardening", "HIGH",
             "Remove HTTP/Telnet/SNMP from interface management profiles; permit only "
             "HTTPS/SSH/ping from trusted subnets.")
def p_mgmtprofile(x: XmlConfig):
    profs = x.find(".//interface-management-profile/entry")
    if not profs:
        return R(NA, MEDIUM, ["No interface management profiles defined"],
                 "Data-plane management access appears to be off by default.")
    bad, ev = [], []
    for p in profs:
        name = p.get("name", "?")
        risky = [svc for svc in ("http", "telnet", "snmp") if x.yesno(f".//interface-management-profile/entry[@name='{name}']/{svc}") is True
                 or (p.find(svc) is not None and (p.find(svc).text or "").strip().lower() == "yes")]
        allowed = [e.get("name") for e in p.findall("permitted-ip/entry")]
        ev.append(f"{name}: services={'none' if not risky else ','.join(risky)}, "
                  f"permitted-ip={len(allowed) or 'ANY'}")
        if risky:
            bad.append(f"{name} permits {', '.join(risky)}")
        if not allowed:
            bad.append(f"{name} has no permitted-ip restriction")
    if bad:
        return R(FAIL, HIGH, bad + ev, "Data-plane interfaces expose management services broadly.")
    return R(PASS, HIGH, ev)


@panos_check("PAN-027", "Decryption policy present", "Threat Prevention", "LOW",
             "Implement SSL Forward Proxy decryption for outbound traffic, with a documented "
             "no-decrypt list for privacy-sensitive categories.")
def p_decrypt(x: XmlConfig):
    rules = x.find(".//rulebase/decryption/rules/entry") + x.find(".//pre-rulebase/decryption/rules/entry")
    if rules:
        enabled = [r.get("name", "?") for r in rules if _enabled(r)]
        return R(PASS, MEDIUM, [f"{len(enabled)} decryption rule(s): {', '.join(enabled[:6])}"])
    return R(FAIL, LOW, ["No decryption policy configured"],
             "Encrypted traffic bypasses threat inspection. Often a deliberate design choice — "
             "confirm with the security owner.")


@panos_check("PAN-028", "Certificate and update-server verification", "Hardening", "LOW",
             "Enable 'Verify Update Server Identity' and replace the default self-signed "
             "management certificate.")
def p_certs(x: XmlConfig):
    ev = []
    verify = x.yesno(f"{SYS}/server-verification")
    if verify is None:
        verify = x.yesno(".//verify-update-server")
    if verify is True:
        ev.append("Update server identity verification enabled")
    elif verify is False:
        return R(FAIL, HIGH, ["server-verification = no"],
                 "Content updates could be intercepted by a man-in-the-middle.")
    certs = x.find(".//certificate/entry")
    ssl_prof = x.find(".//ssl-tls-service-profile/entry")
    ev.append(f"{len(certs)} certificate(s), {len(ssl_prof)} SSL/TLS service profile(s)")

    # Expiry evaluation — PAN-OS stores OpenSSL-style "Mar  4 12:00:00 2024 GMT"
    now = _dt.datetime.now(_dt.timezone.utc)
    expired, expiring = [], []
    for c in certs:
        raw = (c.findtext("not-valid-after") or "").strip()
        if not raw:
            continue
        when = _parse_cert_date(raw)
        if when is None:
            continue
        name = c.get("name") or "unnamed"
        days = (when - now).days
        if days < 0:
            expired.append(f"{name}: EXPIRED {abs(days)} day(s) ago ({raw})")
        elif days <= 30:
            expiring.append(f"{name}: expires in {days} day(s) ({raw})")

    if expired:
        return R(FAIL, HIGH, expired + ev,
                 "Expired certificate(s) in use — TLS sessions will fail or fall back to "
                 "browser-trust warnings that train administrators to click through.")
    if expiring:
        ev = expiring + ev
    if not ssl_prof:
        return R(WARN, MEDIUM, ev, "No SSL/TLS service profile — management may use the default "
                                   "self-signed certificate with legacy protocol versions.")
    if expiring:
        return R(WARN, HIGH, ev, "Certificate renewal due within 30 days.")
    return R(PASS, MEDIUM, ev)


def _parse_cert_date(raw: str) -> Optional[_dt.datetime]:
    """Parse PAN-OS / OpenSSL certificate timestamps into an aware UTC datetime."""
    txt = re.sub(r"\s+", " ", raw.strip()).replace(" GMT", "").replace(" UTC", "")
    for fmt in ("%b %d %H:%M:%S %Y", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return _dt.datetime.strptime(txt, fmt).replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            continue
    return None


# ═══════════════════════════════════════════════════════════════════════════
# GENERIC XML CHECKS (non-PAN-OS schemas)
# ═══════════════════════════════════════════════════════════════════════════

@xml_check("XML-001", "Cleartext management protocols referenced", "Management Plane", "HIGH",
           "Disable telnet/HTTP/FTP/TFTP management in the source platform.")
def g_clear(x: XmlConfig):
    hits = x.grep(r"(telnet|ftp|tftp)\S* = (yes|true|enable|on|1)\b", 8)
    if hits:
        return R(FAIL, MEDIUM, hits, "Cleartext protocol appears enabled.")
    any_ref = x.grep(r"telnet|http[^s]", 5)
    if any_ref:
        return R(MANUAL, LOW, any_ref, "References found but state could not be determined automatically.")
    return R(PASS, LOW, ["No cleartext management references found"])


@xml_check("XML-002", "Possible cleartext credentials in export", "AAA & Credentials", "CRITICAL",
           "Store secrets hashed/encrypted and treat this export as sensitive material.")
def g_creds(x: XmlConfig):
    hits = []
    for line in x.flat:
        if re.search(r"(password|passwd|secret|psk|pre-shared|community|apikey|api-key)\s*=\s*(.+)$", line, re.I):
            val = line.split("=", 1)[1].strip()
            if val and not re.match(r"^(\*+|-AQ=|\$\d\$|\{.*\}|<encrypted>)", val) and len(val) < 80 \
                    and not val.lower() in ("yes", "no", "none"):
                hits.append(re.sub(r"=\s*.*$", "= <redacted, appears cleartext>", line))
    if hits:
        return R(FAIL, MEDIUM, hits[:8], "Values that look like unencrypted secrets were found.")
    return R(PASS, MEDIUM, ["No obvious cleartext secrets detected"])


@xml_check("XML-003", "Default SNMP community strings", "SNMP", "CRITICAL",
           "Remove public/private communities; migrate to SNMPv3 authPriv.")
def g_snmp(x: XmlConfig):
    hits = x.grep(r"community.*=\s*(public|private)\b", 6)
    if hits:
        return R(FAIL, HIGH, hits)
    return R(PASS, MEDIUM, ["No default community strings found"])


@xml_check("XML-004", "Remote logging destination present", "Logging & Monitoring", "HIGH",
           "Configure a syslog collector in the source platform.")
def g_log(x: XmlConfig):
    hits = x.grep(r"(syslog|log-server|logging|log-setting)", 6)
    if hits:
        return R(PASS, LOW, hits, "Logging references found — verify a reachable collector is set.")
    return R(FAIL, MEDIUM, ["No logging/syslog references found in the XML"])


@xml_check("XML-005", "Time synchronisation configured", "Logging & Monitoring", "MEDIUM",
           "Configure NTP servers in the source platform.")
def g_ntp(x: XmlConfig):
    hits = x.grep(r"(ntp|time-server|sntp)", 6)
    if hits:
        return R(PASS, LOW, hits)
    return R(FAIL, MEDIUM, ["No NTP references found in the XML"])


@xml_check("XML-006", "Export integrity", "Hardening", "INFO",
           "Re-export the configuration if the file is truncated or malformed.")
def g_integrity(x: XmlConfig):
    if x.parse_error:
        return R(WARN, HIGH, [f"XML parse issue: {x.parse_error}"],
                 "Findings for this file may be incomplete.")
    return R(PASS, HIGH, [f"Parsed cleanly: root <{x.root.tag}>, {len(x.flat)} value nodes"])


# ═══════════════════════════════════════════════════════════════════════════
# Device role / type labelling  →  "Firewall (Palo Alto PAN-OS)"
# ═══════════════════════════════════════════════════════════════════════════

VENDOR_LABEL = {
    "panos": "Palo Alto PAN-OS", "panorama": "Palo Alto Panorama",
    "fortios": "Fortinet FortiOS", "netconf": "NETCONF/YANG",
    "cisco_ios": "Cisco IOS", "nxos": "Cisco NX-OS", "eos": "Arista EOS",
    "aruba_cx": "Aruba AOS-CX", "aruba": "ArubaOS", "procurve": "HP ProCurve",
    "junos": "Juniper JunOS", "pf": "pfSense/OPNsense", "synology": "Synology DSM",
    "generic_cli": "Unknown Vendor", "generic_xml": "Unknown Vendor",
}


def detect_role(cfg) -> str:
    """Firewall / Switch / Router / NAS / Network Device."""
    raw = cfg.raw.lower()
    if getattr(cfg, "platform", "") in ("panos", "panorama", "fortios", "pf"):
        return "Firewall"
    if "synoinfo" in raw or "synology" in raw or "dsm " in raw[:2000]:
        return "NAS"
    if re.search(r"^\s*(pass|block)\s+(in|out)\s+.*quick", raw, re.M) or "pfsense" in raw \
            or "opnsense" in raw or re.search(r"^\s*set\s+security\s+policies", raw, re.M):
        return "Firewall"
    if re.search(r"^\s*(switchport|spanning-tree|vlan\s+\d)", raw, re.M):
        return "Switch"
    if re.search(r"^\s*(router\s+(bgp|ospf|eigrp)|ip\s+route\s)", raw, re.M):
        return "Router"
    if re.search(r"^\s*interface\s", raw, re.M):
        return "Switch"
    return "Network Device"


def refine_platform(cfg) -> str:
    """Second pass so pf/Synology text configs are not mislabelled as Cisco."""
    raw = cfg.raw.lower()
    if getattr(cfg, "kind", "") == "cli":
        if "pfsense" in raw or "opnsense" in raw or re.search(r"^\s*(pass|block)\s+(in|out)\s+.*quick", raw, re.M):
            return "pf"
        if "synoinfo" in raw or "synology" in raw:
            return "synology"
    return cfg.platform


def device_label(cfg) -> str:
    plat = refine_platform(cfg)
    vendor = VENDOR_LABEL.get(plat, "Unknown Vendor")
    if plat in ("panos", "panorama"):
        model = None
        try:
            model = cfg.val(".//deviceconfig/system/model")
        except Exception:
            pass
        if model:
            vendor += f" {model}"
    if plat == "synology":
        return "Synology NAS"
    return f"{detect_role(cfg)} ({vendor})"


# ═══════════════════════════════════════════════════════════════════════════
# Benchmark layer — the 16 controls, three-state (PASS / FAIL / N/A)
# ═══════════════════════════════════════════════════════════════════════════

SWITCH_ROLES = ("Switch",)          # L2 benchmarks apply to switches only

BENCHMARKS: List[Tuple[str, Callable, Optional[Tuple[str, ...]]]] = []


def benchmark(name: str, roles: Optional[Tuple[str, ...]] = None):
    def deco(fn):
        BENCHMARKS.append((name, fn, roles))
        return fn
    return deco


def _cx(res: Result, warn=PASS, manual=FAIL) -> Result:
    """Collapse the rich five-state result into the three-state benchmark model."""
    status = {WARN: warn, MANUAL: manual}.get(res.status, res.status)
    conf = res.confidence
    if res.status in (WARN, MANUAL) and conf == HIGH:
        conf = MEDIUM                      # a collapsed verdict is inherently less certain
    return R(status, conf, res.evidence, res.note)


def _details(res: Result, limit=900) -> str:
    parts = list(res.evidence)
    if res.note:
        parts.append(res.note)
    txt = "\n".join(p for p in parts if p) or "-"
    return _clean(txt[:limit] + ("…" if len(txt) > limit else ""))


def _hashed(value: str) -> bool:
    return bool(re.match(r"^(\$\d[a-z]?\$|\{(SSHA|SHA|MD5)\}|-AQ|[A-Za-z0-9+/=]{40,}$)", value.strip()))


def _panos_snmp_v2(x: XmlConfig) -> bool:
    return x.exists(f"{SYS}/snmp-setting/access-setting/version/v2c")


def _panos_snmp_v3(x: XmlConfig) -> bool:
    return x.exists(f"{SYS}/snmp-setting/access-setting/version/v3")


def _panos_any_snmp(x: XmlConfig) -> bool:
    return x.exists(f"{SYS}/snmp-setting") or bool(x.grep(r"snmp", 1))


# ── 1. Telnet ─────────────────────────────────────────────────────────────
@benchmark("Telnet Disabled")
def bm_telnet(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            return _cx(p_telnet(cfg), manual=PASS)
        hits = cfg.grep(r"telnet.*=\s*(yes|true|enable|on|1)\b", 6)
        if hits:
            return R(FAIL, MEDIUM, hits)
        return R(PASS, MEDIUM, ["Telnet not referenced as enabled in the export"])
    return _cx(c_telnet(cfg), manual=PASS)


# ── 2. HTTP ───────────────────────────────────────────────────────────────
@benchmark("HTTP Disabled")
def bm_http(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            return _cx(p_http(cfg), manual=PASS)
        hits = cfg.grep(r"\bhttp\b(?!s).*=\s*(yes|true|enable|on|1)\b", 6)
        return R(FAIL, MEDIUM, hits) if hits else \
            R(PASS, MEDIUM, ["Cleartext HTTP management not referenced as enabled"])
    return _cx(c_http(cfg), manual=PASS)


# ── 3. HTTPS ──────────────────────────────────────────────────────────────
@benchmark("HTTPS Enabled")
def bm_https(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            http_off = cfg.yesno(f"{SYS}/service/disable-http")
            prof = cfg.find(".//ssl-tls-service-profile/entry")
            ev = [f"{len(prof)} SSL/TLS service profile(s) defined"] if prof else \
                 ["No SSL/TLS service profile — default self-signed certificate in use"]
            if http_off is True:
                return R(PASS, HIGH, ["Web management is HTTPS-only (disable-http = yes)"] + ev)
            if http_off is False:
                return R(FAIL, HIGH, ["HTTP is enabled alongside HTTPS on the management interface"] + ev)
            return R(PASS, MEDIUM, ["PAN-OS serves the web UI over HTTPS by default"] + ev)
        hits = cfg.grep(r"https", 6)
        return R(PASS, LOW, hits) if hits else \
            R(FAIL, MEDIUM, ["HTTPS configuration not found — manual verification recommended"])
    res = c_https(cfg)
    if res.status == NA:                       # web management disabled entirely
        return R(PASS, HIGH, ["Web management disabled entirely — HTTPS not required"])
    return _cx(res, warn=PASS, manual=FAIL)


# ── 4. SSH v2 ─────────────────────────────────────────────────────────────
@benchmark("SSH v2 Enabled")
def bm_ssh(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            if cfg.yesno(f"{SYS}/service/disable-ssh") is True:
                return R(FAIL, HIGH, ["SSH management access is disabled (disable-ssh = yes)"])
            ev = ["PAN-OS management SSH is protocol version 2 only"]
            ciphers = cfg.grep(r"ssh.*(ciphers|kex|mac)", 4)
            if ciphers:
                ev += ciphers
            return R(PASS, HIGH, ev)
        hits = cfg.grep(r"ssh.*(version|protocol).*2|sshv2", 4)
        return R(PASS, MEDIUM, hits) if hits else \
            R(FAIL, MEDIUM, ["SSH version 2 not explicitly configured — verify manually"])
    return _cx(c_sshv2(cfg), warn=FAIL, manual=FAIL)


# ── 5. AAA ────────────────────────────────────────────────────────────────
@benchmark("AAA Authentication Configured")
def bm_aaa(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            profiles = cfg.find(".//authentication-profile/entry")
            seq = cfg.find(".//authentication-sequence/entry")
            bound = cfg.val(f"{SET}/management/authentication-profile")
            if profiles or seq:
                ev = [f"{len(profiles)} authentication profile(s), {len(seq)} sequence(s)"]
                if bound:
                    ev.append(f"Bound to management: {bound}")
                    return R(PASS, HIGH, ev)
                return R(PASS, MEDIUM, ev + ["Not explicitly bound to management access — verify"])
            return R(FAIL, MEDIUM, ["No authentication profiles — local administrators only"])
        hits = cfg.grep(r"(aaa|authentication-profile|radius|tacacs)", 5)
        return R(PASS, LOW, hits) if hits else R(FAIL, MEDIUM, ["No AAA configuration found in export"])
    return _cx(c_aaa(cfg), manual=FAIL)


# ── 6. TACACS / RADIUS ────────────────────────────────────────────────────
@benchmark("TACACS/RADIUS Configured")
def bm_tacacs(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            rad = cfg.find(".//radius/entry") + cfg.find(".//radius-server-profile/entry")
            tac = cfg.find(".//tacplus/entry") + cfg.find(".//tacacs-plus/entry")
            saml = cfg.find(".//saml-idp/entry")
            ldap = cfg.find(".//ldap/entry")
            names = [e.get("name", "?") for e in rad + tac + saml + ldap]
            if names:
                kinds = []
                if rad:
                    kinds.append("RADIUS")
                if tac:
                    kinds.append("TACACS+")
                if saml:
                    kinds.append("SAML")
                if ldap:
                    kinds.append("LDAP")
                return R(PASS, HIGH, [f"{'/'.join(kinds)} server profile(s): " + ", ".join(names[:6])])
            return R(FAIL, MEDIUM, ["No RADIUS/TACACS+/SAML/LDAP server profiles — local auth only"])
        hits = cfg.grep(r"(radius|tacacs)", 5)
        return R(PASS, LOW, hits) if hits else \
            R(FAIL, MEDIUM, ["No TACACS/RADIUS servers configured — may be using local auth only"])
    return _cx(c_tacacs(cfg), warn=PASS, manual=FAIL)


# ── 7. SNMP v1/v2 ─────────────────────────────────────────────────────────
@benchmark("SNMP v1/v2 Disabled")
def bm_snmp12(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            if _panos_snmp_v2(cfg):
                return R(FAIL, HIGH, ["SNMP v2c access-setting configured — community sent in cleartext"]
                         + cfg.grep(r"snmp-setting.*v2c", 4))
            if cfg.yesno(f"{SYS}/service/disable-snmp") is True:
                return R(PASS, HIGH, ["SNMP service disabled on the management interface"])
            return R(PASS, MEDIUM, ["No SNMP v1/v2c community configuration found"])
        hits = cfg.grep(r"community", 6)
        return R(FAIL, MEDIUM, hits) if hits else R(PASS, MEDIUM, ["SNMP community strings not found"])
    return _cx(c_snmp12(cfg), manual=PASS)


# ── 8. Default SNMP community ─────────────────────────────────────────────
@benchmark("Default SNMP Community Not Used")
def bm_snmpdefault(cfg):
    if cfg.kind == "xml":
        hits = cfg.grep(r"community.*=\s*(public|private)\b", 6)
        return R(FAIL, HIGH, hits) if hits else R(PASS, HIGH, ["Default SNMP communities not found"])
    return _cx(c_snmpdefault(cfg))


# ── 9. SNMP v3 ────────────────────────────────────────────────────────────
@benchmark("SNMP v3 Enabled")
def bm_snmpv3(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            if _panos_snmp_v3(cfg):
                return R(PASS, HIGH, ["SNMP v3 access-setting configured"] + cfg.grep(r"snmp.*v3", 4))
            if _panos_snmp_v2(cfg):
                return R(FAIL, HIGH, ["SNMP configured with v2c only — migrate to v3 authPriv"])
            return R(PASS, LOW, ["No SNMP configuration found — SNMP appears unused on this device"])
        if cfg.grep(r"snmpv3|snmp.*v3", 3):
            return R(PASS, MEDIUM, cfg.grep(r"snmpv3|snmp.*v3", 4))
        if cfg.grep(r"snmp", 1):
            return R(FAIL, MEDIUM, ["SNMP configured but v3 not found — may be using v1/v2"])
        return R(PASS, LOW, ["No SNMP configuration found — SNMP appears unused on this device"])
    res = c_snmpv3(cfg)
    if res.status == NA:                        # SNMP not in use at all
        return R(PASS, LOW, ["No SNMP configuration found — SNMP appears unused on this device"])
    return _cx(res, warn=PASS, manual=FAIL)


# ── 10. Syslog ────────────────────────────────────────────────────────────
@benchmark("Syslog Configured")
def bm_syslog(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            return _cx(p_syslog(cfg), warn=PASS, manual=FAIL)
        hits = cfg.grep(r"(syslog|log-?server|logging)", 6)
        return R(PASS, LOW, hits) if hits else \
            R(FAIL, MEDIUM, ["Syslog server not configured — centralised logging recommended"])
    return _cx(c_syslog(cfg), warn=PASS, manual=FAIL)


# ── 11. NTP ───────────────────────────────────────────────────────────────
@benchmark("NTP Configured")
def bm_ntp(cfg):
    if cfg.kind == "xml":
        if cfg.platform in ("panos", "panorama"):
            return _cx(p_ntp(cfg), warn=PASS, manual=FAIL)
        hits = cfg.grep(r"(ntp|time-server|sntp)", 6)
        return R(PASS, LOW, hits) if hits else \
            R(FAIL, MEDIUM, ["NTP not configured — time synchronisation recommended"])
    return _cx(c_ntp(cfg), warn=PASS, manual=FAIL)


# ── 12. Plaintext passwords ───────────────────────────────────────────────
@benchmark("Plaintext Passwords Not Used")
def bm_plaintext(cfg):
    if cfg.kind == "xml":
        hits = []
        for line in cfg.flat:
            m = re.search(r"/(password|passwd|secret|psk|pre-shared-key|community)\s*=\s*(.+)$", line, re.I)
            if m and not _hashed(m.group(2)) and m.group(2).strip().lower() not in ("yes", "no", "none"):
                hits.append(re.sub(r"=\s*.*$", "= <redacted, appears cleartext>", line))
        if hits:
            return R(FAIL, MEDIUM, hits[:6] + ["Manual review recommended before remediation"])
        hashed = cfg.grep(r"phash|password-hash", 3)
        return R(PASS, HIGH if hashed else MEDIUM,
                 (hashed or []) + ["No cleartext credential values detected in the export"])
    weak = []
    for res in (c_userpw(cfg), c_enable(cfg)):
        if res.status in (FAIL, WARN):
            weak.extend(res.evidence)
    plain = cfg.find(r"^(username|password|secret)\s+\S+\s+\S+$")
    for ln in plain:
        if not re.search(r"(secret|password)\s+(\d|encrypted)", ln.text, re.I):
            weak.append(re.sub(r"(password|secret)\s+\S+", r"\1 <redacted>", str(ln)))
    if weak:
        return R(FAIL, MEDIUM, weak[:6] + ["Reversible (type 0/5/7) or unencrypted credentials present"])
    return R(PASS, MEDIUM, ["No obvious plaintext passwords found"])


# ── 13-16. Layer 2 controls (switches only) ───────────────────────────────
@benchmark("DHCP Snooping Enabled", roles=SWITCH_ROLES)
def bm_dhcp(cfg):
    return _cx(c_dhcpsnoop(cfg), warn=PASS, manual=FAIL) if cfg.kind == "cli" else \
        R(FAIL, LOW, ["DHCP snooping not found in this configuration"])


@benchmark("ARP Inspection Enabled", roles=SWITCH_ROLES)
def bm_arp(cfg):
    return _cx(c_dai(cfg), warn=PASS, manual=FAIL) if cfg.kind == "cli" else \
        R(FAIL, LOW, ["ARP inspection not found in this configuration"])


@benchmark("BPDU Guard Enabled", roles=SWITCH_ROLES)
def bm_bpdu(cfg):
    return _cx(c_bpdu(cfg), warn=PASS, manual=FAIL) if cfg.kind == "cli" else \
        R(FAIL, LOW, ["BPDU Guard not found in this configuration"])


@benchmark("Port Security Enabled", roles=SWITCH_ROLES)
def bm_portsec(cfg):
    return _cx(c_portsec(cfg), warn=PASS, manual=FAIL) if cfg.kind == "cli" else \
        R(FAIL, LOW, ["Port security not found in this configuration"])


# ═══════════════════════════════════════════════════════════════════════════
# Audit engine
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class BenchRow:
    benchmark: str
    status: str
    confidence: str
    details: str


@dataclass
class DeviceReport:
    file: str
    path: str
    label: str
    role: str
    platform: str
    hostname: str
    rows: List[BenchRow] = field(default_factory=list)
    extended: List[Finding] = field(default_factory=list)
    note: str = ""


def _read(path: str) -> str:
    with open(path, "rb") as fh:
        data = fh.read()
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="ignore")


def _looks_xml(path: str, text: str) -> bool:
    if path.lower().endswith(".xml"):
        return True
    head = text.lstrip()[:200].lower()
    return head.startswith("<?xml") or head.startswith("<config") or head.startswith("<response")


def _clean(text):
    if not isinstance(text, str):
        return text
    bad = "".join(chr(c) for c in list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)))
    return text.translate(str.maketrans("", "", bad))


def audit_file(path: str, extended: bool = False) -> DeviceReport:
    text = _read(path)
    if _looks_xml(path, text):
        cfg = XmlConfig(text, path)
        unreadable = "" if (cfg.root.tag != "empty" and cfg.flat) else \
            f"XML could not be parsed ({cfg.parse_error or 'no content'}) — re-export and re-run"
    else:
        cfg = CliConfig(text, path)
        unreadable = "" if len(cfg.lines) >= 3 else \
            f"Only {len(cfg.lines)} active configuration line(s) parsed — file appears empty or truncated"
    role = detect_role(cfg)
    rep = DeviceReport(file=os.path.basename(path), path=path, label=device_label(cfg),
                       role=role, platform=refine_platform(cfg), hostname=cfg.hostname,
                       note=unreadable)

    for name, fn, roles in BENCHMARKS:
        if roles and role not in roles:
            rep.rows.append(BenchRow(name, NA, LOW,
                                     f"Not applicable to a {role.lower()} — Layer 2 control"))
            continue
        if unreadable:
            rep.rows.append(BenchRow(name, NA, LOW, unreadable))
            continue
        try:
            res = fn(cfg)
        except Exception as exc:
            res = R(FAIL, LOW, [f"Automated check failed ({type(exc).__name__}: {exc}) — review manually"])
        rep.rows.append(BenchRow(name, res.status, res.confidence, _details(res)))

    if extended and not unreadable:
        checks = (PANOS_CHECKS if cfg.platform in ("panos", "panorama")
                  else XML_CHECKS if cfg.kind == "xml" else CLI_CHECKS)
        for chk in checks:
            if chk.platforms and cfg.platform not in chk.platforms:
                continue
            try:
                res = chk.func(cfg)
            except Exception as exc:
                res = R(MANUAL, LOW, [f"Check raised {type(exc).__name__}: {exc}"])
            rep.extended.append(Finding(rep.file, rep.label, rep.platform, rep.hostname,
                                        chk.cid, chk.title, chk.category, chk.severity,
                                        res.status, res.confidence, _details(res),
                                        chk.remediation, chk.reference))
    return rep


# ── analyst overrides ─────────────────────────────────────────────────────
def apply_overrides(reports: List[DeviceReport], path: str) -> int:
    """CSV columns: file,benchmark,status[,confidence][,details]

    Lets a reviewer's manual verdicts survive a re-run of the script."""
    import csv
    applied = 0
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for rec in csv.DictReader(fh):
            f = (rec.get("file") or "").strip()
            b = (rec.get("benchmark") or "").strip().lower()
            st = (rec.get("status") or "").strip().upper()
            if not f or not b:
                continue
            for rep in reports:
                if rep.file != f and os.path.basename(f) != rep.file:
                    continue
                for row in rep.rows:
                    if row.benchmark.lower() != b:
                        continue
                    if st in (PASS, FAIL, NA):
                        row.status = st
                    if (rec.get("confidence") or "").strip():
                        row.confidence = rec["confidence"].strip().upper()
                    note = (rec.get("details") or "").strip()
                    row.details = f"[analyst override] {note}" if note else \
                        f"[analyst override] {row.details}"
                    applied += 1
    return applied


def counts(rep: DeviceReport) -> Dict[str, int]:
    out = {PASS: 0, FAIL: 0, NA: 0}
    for r in rep.rows:
        out[r.status] = out.get(r.status, 0) + 1
    return out


# ═══════════════════════════════════════════════════════════════════════════
# Excel report — matches the Config_Review_Status layout exactly
# ═══════════════════════════════════════════════════════════════════════════

NAVY_HDR = "FF1F4E79"
GREEN_PASS = "FF00B050"
RED_FAIL = "FFFF0000"
GOLD_NA = "FFFFE699"          # Gold, Accent 4, Lighter 80%
ALT_ROW = "FFEBF3FB"
CONF_FILL = {HIGH: "FFC6EFCE", MEDIUM: "FFFFF2CC", LOW: "FFFFE6E6"}
STATUS_FILL = {PASS: GREEN_PASS, FAIL: RED_FAIL, NA: GOLD_NA}


def _safe_sheet(name: str, used: set) -> str:
    base = re.sub(r"[\\/*?\[\]:]+", "_", name)[:31] or "Sheet"
    out, n = base, 1
    while out.lower() in used:
        n += 1
        suffix = f"~{n}"
        out = base[:31 - len(suffix)] + suffix
    used.add(out.lower())
    return out


def export_status_workbook(reports: List[DeviceReport], path: str, start_row: int = 7,
                           extended: bool = False) -> str:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    thin = Side(style="thin", color="000000")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def hdr(ws, row, col, value, size=10, wrap=True):
        c = ws.cell(row=row, column=col, value=_clean(value))
        c.font = Font(name="Calibri", size=size, bold=True, color="FFFFFFFF")
        c.fill = PatternFill("solid", fgColor=NAVY_HDR)
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=wrap)
        c.border = border
        return c

    def cell(ws, row, col, value, size=10, fill=None, halign=None, valign="top",
             wrap=True, bold=False):
        c = ws.cell(row=row, column=col, value=_clean(value))
        c.font = Font(name="Calibri", size=size, bold=bold)
        if fill:
            c.fill = PatternFill("solid", fgColor=fill)
        c.alignment = Alignment(horizontal=halign, vertical=valign, wrap_text=wrap)
        c.border = border
        return c

    wb = Workbook()
    R0 = start_row
    used_names = set()

    # ── Sheet 1: Status matrix ───────────────────────────────────────────
    ws = wb.active
    ws.title = _safe_sheet("Status", used_names)
    ncols = 1 + len(reports)

    ws.merge_cells(start_row=R0, start_column=1, end_row=R0, end_column=max(ncols, 2))
    t = ws.cell(row=R0, column=1, value="Network Device Security Audit — Summary")
    t.font = Font(name="Calibri", size=14, bold=True, color="FFFFFFFF")
    t.fill = PatternFill("solid", fgColor=NAVY_HDR)
    t.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[R0].height = 18.75

    hdr(ws, R0 + 1, 1, "Device", wrap=False)
    hdr(ws, R0 + 2, 1, "Device Type", wrap=False)
    hdr(ws, R0 + 3, 1, "Benchmark", wrap=False)
    for i, rep in enumerate(reports, start=2):
        hdr(ws, R0 + 1, i, rep.file, wrap=False)
        hdr(ws, R0 + 2, i, rep.label, wrap=False)
        hdr(ws, R0 + 3, i, None, wrap=False)

    ws.column_dimensions["A"].width = 27.75
    for i, rep in enumerate(reports, start=2):
        ws.column_dimensions[get_column_letter(i)].width = min(26, max(18, len(rep.file) + 2))

    names = [b[0] for b in BENCHMARKS]
    for j, name in enumerate(names):
        r = R0 + 4 + j
        cell(ws, r, 1, name, fill=ALT_ROW if j % 2 == 0 else None, wrap=False, valign="center")
        for i, rep in enumerate(reports, start=2):
            row = next((x for x in rep.rows if x.benchmark == name), None)
            st = row.status if row else NA
            cell(ws, r, i, st, size=11, fill=STATUS_FILL.get(st, GOLD_NA),
                 halign="center", valign=None, wrap=False)

    # ── Sheet per device ─────────────────────────────────────────────────
    for rep in reports:
        wsd = wb.create_sheet(_safe_sheet(rep.file, used_names))
        wsd.merge_cells(start_row=R0, start_column=1, end_row=R0, end_column=4)
        t = wsd.cell(row=R0, column=1, value=f"{rep.file}  |  {rep.label}")
        t.font = Font(name="Calibri", size=12, bold=True, color="FFFFFFFF")
        t.fill = PatternFill("solid", fgColor=NAVY_HDR)
        t.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        t.border = border
        wsd.row_dimensions[R0].height = 15.75

        for i, h in enumerate(["Benchmark", "Status", "Confidence", "Details"], start=1):
            hdr(wsd, R0 + 1, i, h)
        for col, w in zip("ABCD", [27.5, 21.375, 23.75, 53.875]):
            wsd.column_dimensions[col].width = w

        for j, row in enumerate(rep.rows):
            r = R0 + 2 + j
            alt = ALT_ROW if j % 2 == 0 else None
            cell(wsd, r, 1, row.benchmark, fill=alt)
            cell(wsd, r, 2, row.status, size=11, fill=STATUS_FILL.get(row.status, GOLD_NA),
                 valign=None)
            cell(wsd, r, 3, row.confidence, fill=CONF_FILL.get(row.confidence), halign="center")
            cell(wsd, r, 4, row.details, fill=alt)

    # ── Optional: extended control detail, same visual language ──────────
    if extended and any(r.extended for r in reports):
        wse = wb.create_sheet(_safe_sheet("Extended Controls", used_names))
        wse.merge_cells(start_row=R0, start_column=1, end_row=R0, end_column=7)
        t = wse.cell(row=R0, column=1,
                     value="Extended Control Set — deeper hardening checks beyond the 16 benchmarks")
        t.font = Font(name="Calibri", size=12, bold=True, color="FFFFFFFF")
        t.fill = PatternFill("solid", fgColor=NAVY_HDR)
        t.alignment = Alignment(horizontal="center", vertical="center")
        t.border = border
        heads = ["Device", "ID", "Category", "Control", "Severity", "Status", "Evidence"]
        for i, h in enumerate(heads, start=1):
            hdr(wse, R0 + 1, i, h)
        for col, w in zip("ABCDEFG", [30, 9, 22, 40, 11, 10, 70]):
            wse.column_dimensions[col].width = w
        sev_fill = {"CRITICAL": "FFD9534F", "HIGH": "FFF0AD4E", "MEDIUM": "FFFFE699",
                    "LOW": "FFDDEBF7", "INFO": "FFF2F2F2"}
        ext_fill = {PASS: GREEN_PASS, FAIL: RED_FAIL, WARN: "FFFFC000",
                    MANUAL: "FFFFF2CC", NA: GOLD_NA}
        r = R0 + 2
        rank = {FAIL: 0, WARN: 1, MANUAL: 2, PASS: 3, NA: 4}
        for rep in reports:
            for f in sorted(rep.extended, key=lambda f: (rank.get(f.status, 9), f.cid)):
                alt = ALT_ROW if (r % 2 == 0) else None
                cell(wse, r, 1, f.file, fill=alt)
                cell(wse, r, 2, f.cid, fill=alt, halign="center")
                cell(wse, r, 3, f.category, fill=alt)
                cell(wse, r, 4, f.title, fill=alt)
                cell(wse, r, 5, f.severity, fill=sev_fill.get(f.severity), halign="center")
                cell(wse, r, 6, f.status, size=11, fill=ext_fill.get(f.status), halign="center")
                cell(wse, r, 7, f.evidence, fill=alt)
                r += 1

    wb.save(path)
    return path


# ═══════════════════════════════════════════════════════════════════════════
# Secondary exports
# ═══════════════════════════════════════════════════════════════════════════

def export_csv(reports: List[DeviceReport], path: str) -> str:
    import csv
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["File", "Device Type", "Hostname", "Benchmark", "Status", "Confidence", "Details"])
        for rep in reports:
            for row in rep.rows:
                w.writerow([rep.file, rep.label, rep.hostname, row.benchmark,
                            row.status, row.confidence, row.details])
    return path


def export_json(reports: List[DeviceReport], path: str) -> str:
    payload = {
        "tool": "netaudit", "version": __version__,
        "generated": _dt.datetime.now().isoformat(timespec="seconds"),
        "benchmarks": [b[0] for b in BENCHMARKS],
        "devices": [{
            "file": r.file, "device_type": r.label, "role": r.role,
            "platform": r.platform, "hostname": r.hostname,
            "counts": counts(r),
            "results": [asdict(x) for x in r.rows],
            "extended": [f.as_dict() for f in r.extended],
        } for r in reports],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return path


def export_word(reports: List[DeviceReport], path: str) -> str:
    from docx import Document
    from docx.shared import Pt, RGBColor, Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    def rgb(h):
        return RGBColor(int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))

    def shade(c, color):
        tcPr = c._element.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:fill"), color)
        tcPr.append(shd)

    def ctext(c, text, size=9, bold=False, color="000000", center=False):
        p = c.paragraphs[0]
        if center:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(_clean(str(text)))
        run.font.name, run.font.size, run.bold = "Calibri", Pt(size), bold
        run.font.color.rgb = rgb(color)

    doc = Document()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("Network Device Security Audit — Summary")
    run.bold, run.font.size, run.font.name = True, Pt(18), "Calibri"
    run.font.color.rgb = rgb(NAVY_HDR)
    p2 = doc.add_paragraph()
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r2 = p2.add_run(_dt.datetime.now().strftime("Generated %d %B %Y at %H:%M"))
    r2.italic, r2.font.size, r2.font.name = True, Pt(10), "Calibri"

    names = [b[0] for b in BENCHMARKS]
    t = doc.add_table(rows=1, cols=1 + len(reports))
    t.style, t.alignment = "Table Grid", WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = t.rows[0].cells
    shade(hdr_cells[0], NAVY_HDR)
    ctext(hdr_cells[0], "Benchmark", bold=True, color="FFFFFF", center=True)
    for i, rep in enumerate(reports, start=1):
        shade(hdr_cells[i], NAVY_HDR)
        ctext(hdr_cells[i], rep.file, size=8, bold=True, color="FFFFFF", center=True)
    for j, name in enumerate(names):
        cells = t.add_row().cells
        shade(cells[0], ALT_ROW if j % 2 == 0 else "FFFFFF")
        ctext(cells[0], name)
        for i, rep in enumerate(reports, start=1):
            row = next((x for x in rep.rows if x.benchmark == name), None)
            st = row.status if row else NA
            shade(cells[i], STATUS_FILL.get(st, GOLD_NA))
            ctext(cells[i], st, size=10, center=True)

    for rep in reports:
        doc.add_page_break()
        ph = doc.add_paragraph()
        rh = ph.add_run(f"{rep.file}  |  {rep.label}")
        rh.bold, rh.font.size, rh.font.name = True, Pt(13), "Calibri"
        rh.font.color.rgb = rgb(NAVY_HDR)
        tb = doc.add_table(rows=1, cols=4)
        tb.style, tb.alignment = "Table Grid", WD_TABLE_ALIGNMENT.CENTER
        for c, label, w in zip(tb.rows[0].cells,
                               ["Benchmark", "Status", "Confidence", "Details"],
                               [4.5, 2.2, 2.2, 8.5]):
            shade(c, NAVY_HDR)
            ctext(c, label, bold=True, color="FFFFFF", center=True)
            c.width = Cm(w)
        for j, row in enumerate(rep.rows):
            cells = tb.add_row().cells
            bg = ALT_ROW if j % 2 == 0 else "FFFFFF"
            shade(cells[0], bg)
            ctext(cells[0], row.benchmark)
            shade(cells[1], STATUS_FILL.get(row.status, GOLD_NA))
            ctext(cells[1], row.status, size=10, center=True)
            shade(cells[2], CONF_FILL.get(row.confidence, "FFFFFF"))
            ctext(cells[2], row.confidence, center=True)
            shade(cells[3], bg)
            ctext(cells[3], row.details[:700], size=8)
            for c, w in zip(cells, [4.5, 2.2, 2.2, 8.5]):
                c.width = Cm(w)
    doc.save(path)
    return path


# ═══════════════════════════════════════════════════════════════════════════
# Console output — the same matrix, in the terminal
# ═══════════════════════════════════════════════════════════════════════════

def print_matrix(reports: List[DeviceReport]):
    names = [b[0] for b in BENCHMARKS]
    wide = max(len(n) for n in names) + 2
    colw = [max(12, min(24, len(r.file) + 2)) for r in reports]
    print("\n" + "═" * (wide + sum(colw)))
    print(" Network Device Security Audit — Summary")
    print("═" * (wide + sum(colw)))
    print(" " + "Benchmark".ljust(wide - 1) + "".join(
        r.file[:w - 2].center(w) for r, w in zip(reports, colw)))
    print(" " + "".ljust(wide - 1) + "".join(
        r.label[:w - 2].center(w) for r, w in zip(reports, colw)))
    print(" " + "─" * (wide + sum(colw) - 2))
    for name in names:
        line = " " + name.ljust(wide - 1)
        for rep, w in zip(reports, colw):
            row = next((x for x in rep.rows if x.benchmark == name), None)
            line += (row.status if row else NA).center(w)
        print(line)
    print(" " + "─" * (wide + sum(colw) - 2))
    line = " " + "PASS / FAIL / N/A".ljust(wide - 1)
    for rep, w in zip(reports, colw):
        c = counts(rep)
        line += f"{c[PASS]}/{c[FAIL]}/{c[NA]}".center(w)
    print(line)
    print("═" * (wide + sum(colw)) + "\n")


def print_device_detail(rep: DeviceReport):
    print(f"\n {rep.file}  |  {rep.label}")
    print(" " + "─" * 112)
    print(f" {'Benchmark':<32}{'Status':<8}{'Conf':<9}Details")
    for row in rep.rows:
        first = row.details.splitlines()[0] if row.details else "-"
        print(f" {row.benchmark:<32}{row.status:<8}{row.confidence:<9}{first[:62]}")
    print(" " + "─" * 112)


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

CONFIG_EXTS_ALL = CONFIG_EXTS | {".log", ".bak", ".backup"}


def collect_files(directory: Optional[str], explicit: Sequence[str], recurse: bool) -> List[str]:
    out: List[str] = []
    for p in explicit or []:
        if os.path.isfile(p):
            out.append(p)
        else:
            print(f"[!] Not found: {p}")
    if directory:
        if not os.path.isdir(directory):
            print(f"[!] Directory not found: {directory}")
        else:
            walker = os.walk(directory) if recurse else [(directory, [], os.listdir(directory))]
            for root, _d, names in walker:
                for nm in sorted(names):
                    fp = os.path.join(root, nm)
                    if os.path.isfile(fp) and os.path.splitext(nm)[1].lower() in CONFIG_EXTS_ALL:
                        out.append(fp)
    seen, uniq = set(), []
    for p in out:
        rp = os.path.realpath(p)
        if rp not in seen:
            seen.add(rp)
            uniq.append(p)
    return uniq


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Network device configuration security audit — XML and CLI configs, "
                    "reported in the Config Review Status format.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python netaudit.py\n"
               "  python netaudit.py -d Config -o Reports --extended\n"
               "  python netaudit.py -f firewall-a.xml firewall-b.xml \"access switch.cfg\"\n"
               "  python netaudit.py -d Config --overrides analyst_overrides.csv\n")
    ap.add_argument("-d", "--config-dir", default=None,
                    help="directory of configs (default: ./Config when no -f given)")
    ap.add_argument("-f", "--files", nargs="*", default=[], help="explicit config file paths")
    ap.add_argument("-o", "--out-dir", default=".", help="output directory for reports")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse sub-directories")
    ap.add_argument("-n", "--name", default="Config_Review_Status",
                    help="base filename for reports (default: Config_Review_Status)")
    ap.add_argument("--formats", nargs="+", default=["xlsx"],
                    choices=["xlsx", "docx", "json", "csv"],
                    help="report formats (default: xlsx)")
    ap.add_argument("--start-row", type=int, default=7,
                    help="first worksheet row used, matching the existing review file (default: 7)")
    ap.add_argument("--extended", action="store_true",
                    help="also run the deeper control set and add an Extended Controls sheet")
    ap.add_argument("--overrides", default=None,
                    help="CSV of analyst overrides: file,benchmark,status[,confidence][,details]")
    ap.add_argument("--no-timestamp", action="store_true",
                    help="write Config_Review_Status.xlsx without a timestamp suffix")
    ap.add_argument("--detail", action="store_true", help="print per-device detail tables")
    ap.add_argument("--quiet", action="store_true", help="suppress console output")
    args = ap.parse_args(argv)
    if not args.quiet:
        print("n!rjh@rgotdatdope")
    return run(args)


def run(args):

    directory = args.config_dir
    if directory is None and not args.files:
        directory = "Config"
    targets = collect_files(directory, args.files, args.recursive)
    if not targets:
        print("[!] No configuration files found. Use -d <dir> or -f <file ...>.")
        return 2

    reports: List[DeviceReport] = []
    for index, path in enumerate(targets, 1):
        if not args.quiet:
            print(f"[{index}/{len(targets)}] Auditing {path}", flush=True)
        try:
            reports.append(audit_file(path, extended=args.extended))
        except Exception as exc:
            print(f"[!] Failed to audit {path}: {type(exc).__name__}: {exc}")

    if not reports:
        return 2

    if args.overrides:
        try:
            n = apply_overrides(reports, args.overrides)
            print(f"[i] Applied {n} analyst override(s) from {args.overrides}")
        except Exception as exc:
            print(f"[!] Could not read overrides: {type(exc).__name__}: {exc}")

    if not args.quiet:
        print_matrix(reports)
        if args.detail:
            for rep in reports:
                print_device_detail(rep)

    os.makedirs(args.out_dir, exist_ok=True)
    stamp = "" if args.no_timestamp else "_" + _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    written = []
    for fmt in args.formats:
        target = os.path.join(args.out_dir, f"{args.name}{stamp}.{fmt}")
        if not args.quiet:
            print(f"Writing {fmt.upper()} report to {target}", flush=True)
        try:
            if fmt == "xlsx":
                written.append(export_status_workbook(reports, target, args.start_row, args.extended))
            elif fmt == "docx":
                written.append(export_word(reports, target))
            elif fmt == "json":
                written.append(export_json(reports, target))
            elif fmt == "csv":
                written.append(export_csv(reports, target))
        except Exception as exc:
            print(f"[!] Could not write {fmt}: {type(exc).__name__}: {exc}")

    if not args.quiet:
        tot = {PASS: 0, FAIL: 0, NA: 0}
        for rep in reports:
            for k, v in counts(rep).items():
                tot[k] = tot.get(k, 0) + v
        print(f" Devices: {len(reports)}   Benchmarks per device: {len(BENCHMARKS)}   "
              f"PASS {tot[PASS]}  FAIL {tot[FAIL]}  N/A {tot[NA]}")
        low = sum(1 for r in reports for x in r.rows if x.confidence in (LOW, MEDIUM) and x.status != NA)
        print(f" Results needing manual verification (LOW/MEDIUM confidence): {low}")
        for w in written:
            print(f" Report written: {w}")
        print()
    return int(len(written) != len(args.formats) or len(reports) != len(targets))


if __name__ == "__main__":
    sys.exit(main())
