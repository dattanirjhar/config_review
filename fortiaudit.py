#!/usr/bin/env python3
"""
fortiaudit.py — FortiGate / FortiOS configuration security auditor.

Parses a FortiOS CLI configuration backup (`config ... end` / `edit ... next`)
into a real structural tree and evaluates it against a firewall configuration
review benchmark set.

Design notes (inherited from netaudit.py / cofg_enhanced.py, adapted to FortiOS)
------------------------------------------------------------------------------
  * Structural parsing, not flat regex. `set allowaccess ping https ssh` is
    evaluated inside the interface entry that owns it, and `set status disable`
    is evaluated inside the policy that owns it. A grep-based auditor reading
    this config reports SNMP "enabled" 60+ times because every interface carries
    `set snmp-index N` — this parser does not make that mistake.
  * Default-aware. FortiOS omits any setting left at its factory default, so
    "absent" and "insecure" are not the same thing. Verdicts that rest on an
    assumed default are returned at MEDIUM confidence and say so.
  * Five outcomes — PASS / FAIL / WARN / MANUAL / N/A — plus a confidence level,
    so "not found" is never silently reported as a clean PASS.
  * Severity-weighted compliance score, remediation text and a control reference
    on every finding.
  * Benchmark roll-up layer reproduces the canonical benchmark names used by the
    existing Config Review Status reports, so FortiGate results drop into the
    same matrix as the switch/PAN-OS results. Layer-2 switch benchmarks resolve
    to N/A on a firewall rather than to a misleading FAIL.

Usage
-----
    python fortiaudit.py -f Firewall_Conf.txt
    python fortiaudit.py -d Configs -r --formats xlsx docx json
    python fortiaudit.py -f fw.txt --detail --category "Firewall Policy"
    python fortiaudit.py -d Configs --fail-on HIGH        # CI gate

Requires: openpyxl (xlsx), python-docx (docx). Neither is needed for console/JSON/CSV.
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

# ═══════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════

PASS, FAIL, WARN, MANUAL, NA = "PASS", "FAIL", "WARN", "MANUAL", "N/A"
HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1, "INFO": 0}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
STATUS_ORDER = [FAIL, WARN, MANUAL, PASS, NA]

CONFIG_EXTS = {".conf", ".cfg", ".txt", ".config", ".bak", ".backup"}

# FortiOS factory defaults for settings the config omits when unchanged.
# value, and whether the default is the secure outcome.
FORTIOS_DEFAULTS = {
    "admin-telnet": ("enable", False),
    "admin-ssh-v1": ("disable", True),
    "admin-https-redirect": ("enable", True),
    "strong-crypto": ("disable", False),
    "admintimeout": ("5", True),
    "admin-lockout-threshold": ("3", True),
    "admin-lockout-duration": ("60", True),
    "admin-maintainer": ("enable", False),
}

WEAK_CIPHERS = r"\b(des|3des|null)\b"
WEAK_HASHES = r"\b(md5|sha1)\b"
WEAK_DH = {"1", "2", "5"}
DEFAULT_COMMUNITIES = {"public", "private", "community", "cisco", "fortinet", "admin", "manager"}

CLR = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    PASS: "\033[92m", FAIL: "\033[91m", WARN: "\033[93m",
    MANUAL: "\033[96m", NA: "\033[90m",
}


def _color(text: str, key: str, enabled: bool = True) -> str:
    if not enabled or key not in CLR:
        return text
    return f"{CLR[key]}{text}{CLR['reset']}"


def _clean(text):
    """Strip characters Excel refuses to store."""
    if not isinstance(text, str):
        return text
    bad = "".join(chr(c) for c in list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)))
    return text.translate(str.maketrans("", "", bad))


# ═══════════════════════════════════════════════════════════════════════════
# Result / check registry
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class Result:
    status: str
    confidence: str
    evidence: List[str] = field(default_factory=list)
    note: str = ""


def R(status, confidence, evidence=None, note="") -> Result:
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


@dataclass
class Finding:
    file: str
    hostname: str
    model: str
    firmware: str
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


CHECKS: List[CheckDef] = []


def check(cid, title, category, severity, remediation, reference=""):
    """Register an audit check. Mirrors the decorator registry in netaudit.py."""
    def deco(fn):
        CHECKS.append(CheckDef(cid, title, category, severity, remediation, reference, fn))
        return fn
    return deco


# ═══════════════════════════════════════════════════════════════════════════
# FortiOS configuration parser
# ═══════════════════════════════════════════════════════════════════════════

def _tokenize(value: str) -> List[str]:
    """Split a `set` value into tokens, honouring double quotes."""
    return [t[0] or t[1] for t in re.findall(r'"([^"]*)"|(\S+)', value)]


@dataclass
class Setting:
    key: str
    value: str
    tokens: List[str]
    line: int
    unset: bool = False


class Node:
    """One `config <path>` section or one `edit <key>` entry."""

    __slots__ = ("kind", "name", "line", "parent", "children", "settings", "path")

    def __init__(self, kind: str, name: str, line: int, parent: Optional["Node"]):
        self.kind = kind                      # "root" | "config" | "edit"
        self.name = name
        self.line = line
        self.parent = parent
        self.children: List[Node] = []
        self.settings: Dict[str, Setting] = {}
        self.path = self._build_path()

    def _build_path(self) -> str:
        if self.parent is None or self.parent.kind == "root":
            return self.name
        if self.kind == "edit":
            return f"{self.parent.path}[{self.name}]"
        return f"{self.parent.path}/{self.name}"

    # ---------------------------------------------------------------- access
    def get(self, key: str, default=None) -> Optional[str]:
        """Setting value with surrounding quotes removed (raw form kept for evidence)."""
        s = self.settings.get(key)
        if s is None or s.unset:
            return default
        v = s.value.strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1]
        return v

    def tokens(self, key: str) -> List[str]:
        s = self.settings.get(key)
        return [] if (s is None or s.unset) else s.tokens

    def has(self, key: str) -> bool:
        s = self.settings.get(key)
        return s is not None and not s.unset

    def is_on(self, key: str, default: Optional[bool] = None) -> Optional[bool]:
        v = self.get(key)
        if v is None:
            return default
        return v.strip().lower() == "enable"

    def line_of(self, key: str) -> int:
        s = self.settings.get(key)
        return s.line if s else self.line

    def evidence(self, key: str, prefix: str = "") -> str:
        s = self.settings.get(key)
        head = prefix or self.label()
        if s is None:
            return f"L{self.line}: {head} -> '{key}' not set"
        verb = "unset" if s.unset else "set"
        return f"L{s.line}: {head} -> {verb} {s.key} {s.value}".rstrip()

    def label(self) -> str:
        return f"{self.name}" if self.kind == "edit" else self.name

    def entries(self, sub: Optional[str] = None) -> List["Node"]:
        """Child `edit` entries, or those of a named nested `config` block."""
        if sub is None:
            return [c for c in self.children if c.kind == "edit"]
        for c in self.children:
            if c.kind == "config" and c.name == sub:
                return [e for e in c.children if e.kind == "edit"]
        return []

    def section(self, sub: str) -> Optional["Node"]:
        for c in self.children:
            if c.kind == "config" and c.name == sub:
                return c
        return None

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    def __repr__(self):
        return f"<Node {self.kind} {self.path!r} settings={len(self.settings)} children={len(self.children)}>"


class FortiConfig:
    """Parses a FortiOS configuration backup into a section/entry tree."""

    def __init__(self, text: str, filename: str):
        self.filename = filename
        self.raw = text
        self.root = Node("root", "", 0, None)
        self.index: Dict[str, List[Node]] = {}
        self.header: Dict[str, str] = {}
        self.parse_errors: List[str] = []
        self.active_lines = 0
        self._parse(text)
        self._read_header(text)

    # ---------------------------------------------------------------- parse
    def _parse(self, text: str):
        stack: List[Node] = [self.root]
        lines = text.splitlines()
        i, n = 0, len(lines)

        while i < n:
            raw = lines[i]
            lineno = i + 1
            i += 1
            s = raw.strip()

            if not s or s.startswith("#"):
                continue
            self.active_lines += 1

            low = s.lower()

            if low.startswith("config "):
                node = Node("config", s[7:].strip().strip('"'), lineno, stack[-1])
                stack[-1].children.append(node)
                stack.append(node)
                self.index.setdefault(node.path, []).append(node)
                continue

            if low.startswith("edit "):
                node = Node("edit", s[5:].strip().strip('"'), lineno, stack[-1])
                stack[-1].children.append(node)
                stack.append(node)
                continue

            if low in ("next", "end"):
                want = "edit" if low == "next" else "config"
                if len(stack) > 1 and stack[-1].kind == want:
                    stack.pop()
                elif len(stack) > 1:
                    # Tolerate a malformed block rather than derailing the tree.
                    self.parse_errors.append(
                        f"L{lineno}: '{low}' closed a '{stack[-1].kind}' block")
                    stack.pop()
                else:
                    self.parse_errors.append(f"L{lineno}: stray '{low}'")
                continue

            m = re.match(r"^(set|unset)\s+(\S+)\s*(.*)$", s, re.I)
            if m:
                verb, key, value = m.group(1).lower(), m.group(2), m.group(3).strip()
                # A value whose quoting is left open continues on the next lines
                # (certificates, replacement messages, long banners).
                if value.count('"') % 2 == 1:
                    buf = [value]
                    # Track the running quote count across the whole buffer, not
                    # just the last line: a continuation line with no quotes at
                    # all must not be mistaken for the end of the value.
                    while i < n and sum(x.count('"') for x in buf) % 2 == 1:
                        buf.append(lines[i])
                        i += 1
                    value = " ".join(x.strip() for x in buf)
                stack[-1].settings[key] = Setting(
                    key=key, value=value, tokens=_tokenize(value),
                    line=lineno, unset=(verb == "unset"))
                continue

            # Anything else (rare bare directives) is retained as a flag-style setting.
            stack[-1].settings.setdefault(
                s.split()[0], Setting(s.split()[0], "", [], lineno))

        if len(stack) > 1:
            self.parse_errors.append(
                f"{len(stack) - 1} unterminated block(s): "
                + ", ".join(x.path for x in stack[1:]))

    def _read_header(self, text: str):
        m = re.search(r"^#config-version=([^:\s]+)", text, re.M)
        if m:
            self.header["config-version"] = m.group(1)
            parts = m.group(1).split("-")
            if parts:
                self.header["model"] = parts[0]
            fw = re.search(r"(\d+\.\d+\.\d+)", m.group(1))
            if fw:
                self.header["firmware"] = fw.group(1)
        b = re.search(r"^#buildno=(\d+)", text, re.M)
        if b:
            self.header["build"] = b.group(1)
        v = re.search(r"^#global_vdom=(\d+)", text, re.M)
        if v:
            self.header["vdom"] = v.group(1)

    # -------------------------------------------------------------- queries
    def section(self, path: str) -> Optional[Node]:
        nodes = self.index.get(path)
        return nodes[0] if nodes else None

    def sections(self, pattern: str) -> List[Node]:
        rx = re.compile(pattern, re.I)
        return [n for p, group in self.index.items() if rx.search(p) for n in group]

    def entries(self, path: str) -> List[Node]:
        sec = self.section(path)
        return sec.entries() if sec else []

    def get(self, path: str, key: str, default=None):
        sec = self.section(path)
        return sec.get(key, default) if sec else default

    def is_on(self, path: str, key: str, default: Optional[bool] = None):
        sec = self.section(path)
        return sec.is_on(key, default) if sec else default

    def exists(self, path: str) -> bool:
        return path in self.index

    def default_of(self, key: str) -> Tuple[Optional[str], Optional[bool]]:
        return FORTIOS_DEFAULTS.get(key, (None, None))

    def grep(self, pattern: str, limit: int = 6) -> List[str]:
        """Regex over active lines — evidence of last resort, not a check basis."""
        rx = re.compile(pattern, re.I)
        out = []
        for no, line in enumerate(self.raw.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if rx.search(s):
                out.append(f"L{no}: {s}")
                if len(out) >= limit:
                    break
        return out

    # ------------------------------------------------------------- metadata
    @property
    def hostname(self) -> str:
        h = self.get("system global", "hostname")
        if h:
            return h.strip('"')
        return os.path.splitext(os.path.basename(self.filename))[0]

    @property
    def model(self) -> str:
        alias = self.get("system global", "alias")
        return (alias or self.header.get("model") or "FortiGate").strip('"')

    @property
    def firmware(self) -> str:
        fw = self.header.get("firmware", "")
        build = self.header.get("build", "")
        return f"FortiOS {fw}" + (f" build {build}" if build else "") if fw else "FortiOS (unknown)"

    @property
    def is_fortigate(self) -> bool:
        return bool(self.header.get("config-version")) or self.exists("system global")


def _ev(items, limit: int = 6) -> List[str]:
    """Cap an evidence list and say how much was withheld."""
    items = list(items)
    out = [str(x) for x in items[:limit]]
    if len(items) > limit:
        out.append(f"... +{len(items) - limit} more occurrence(s)")
    return out


# ═══════════════════════════════════════════════════════════════════════════
# Shared helpers for the check library
# ═══════════════════════════════════════════════════════════════════════════

MGMT = "Management Plane"
ADMIN = "Administration & AAA"
SNMP_C = "SNMP"
LOGGING = "Logging & Monitoring"
POLICY = "Firewall Policy"
VPNC = "VPN & Cryptography"
SYSTEM = "System & Resilience"


def _glob(cfg: FortiConfig) -> Optional[Node]:
    return cfg.section("system global")


def _admins(cfg: FortiConfig) -> List[Node]:
    return cfg.entries("system admin")


def _policies(cfg: FortiConfig) -> List[Node]:
    return cfg.entries("firewall policy")


def _interfaces(cfg: FortiConfig) -> List[Node]:
    """Top-level interfaces plus any secondary-IP sub-entries that carry allowaccess."""
    out = list(cfg.entries("system interface"))
    for i in list(out):
        out.extend(i.entries("secondaryip"))
    return out


def _disp(node: Node, key: str, default: str = "-") -> str:
    """Render a possibly multi-valued field for evidence.

    FortiOS writes list fields as several quoted tokens on one line
    (`set srcaddr "LAN A" "LAN B"`), so the raw value cannot simply be
    unquoted — join the parsed tokens instead.
    """
    toks = node.tokens(key)
    if not toks:
        return default
    if len(toks) == 1:
        return toks[0]
    return ", ".join(toks)


def _pol_label(p: Node) -> str:
    name = p.get("name") or "unnamed"
    return f"policy {p.name} \"{name}\""


def _pol_accept(p: Node) -> bool:
    """FortiOS omits `set action` on deny policies — absence means deny."""
    return (p.get("action") or "deny").lower() == "accept"


def _pol_enabled(p: Node) -> bool:
    return (p.get("status") or "enable").lower() != "disable"


def _is_any(tokens: List[str]) -> bool:
    return any(t.lower() in ("all", "any") for t in tokens)


def _wan_interfaces(cfg: FortiConfig) -> List[Node]:
    out = []
    for i in cfg.entries("system interface"):
        role = (i.get("role") or "").lower()
        if role == "wan":
            out.append(i)
    return out


def _default_note(key: str) -> str:
    val, secure = FORTIOS_DEFAULTS.get(key, (None, None))
    if val is None:
        return ""
    verdict = "secure" if secure else "INSECURE"
    return f"'{key}' is absent, so the FortiOS default ({val}, {verdict}) applies."


# ═══════════════════════════════════════════════════════════════════════════
# Checks — Management Plane
# ═══════════════════════════════════════════════════════════════════════════

@check("FG-MGT-001", "Telnet administrative access disabled", MGMT, "CRITICAL",
       "Remove 'telnet' from every interface allowaccess list and set "
       "'config system global / set admin-telnet disable'.",
       "CIS FortiGate — Secure Management Access; NIST SP 800-53 AC-17(2)")
def c_telnet(cfg: FortiConfig):
    exposed = [f"L{i.line_of('allowaccess')}: interface \"{i.name}\" -> allowaccess {' '.join(i.tokens('allowaccess'))}"
               for i in _interfaces(cfg) if "telnet" in [t.lower() for t in i.tokens("allowaccess")]]
    g = _glob(cfg)
    admin_telnet = g.get("admin-telnet") if g else None

    if exposed:
        return R(FAIL, HIGH, _ev(exposed),
                 "Cleartext telnet management is reachable on the listed interfaces.")
    if admin_telnet and admin_telnet.lower() == "disable":
        return R(PASS, HIGH, [g.evidence("admin-telnet", "system global")],
                 "Telnet is globally disabled and not present in any allowaccess list.")
    return R(PASS, MEDIUM, ["No interface allowaccess list includes 'telnet'"],
             "No interface accepts telnet, so the service is unreachable. "
             + _default_note("admin-telnet")
             + " Setting it explicitly to 'disable' removes reliance on that default.")


@check("FG-MGT-002", "Cleartext HTTP administrative access disabled", MGMT, "HIGH",
       "Remove 'http' from every interface allowaccess list and confirm "
       "'set admin-https-redirect enable'.",
       "CIS FortiGate — Secure Management Access; NIST SP 800-53 SC-8")
def c_http(cfg: FortiConfig):
    exposed = [f"L{i.line_of('allowaccess')}: interface \"{i.name}\" -> allowaccess {' '.join(i.tokens('allowaccess'))}"
               for i in _interfaces(cfg) if "http" in [t.lower() for t in i.tokens("allowaccess")]]
    if exposed:
        return R(FAIL, HIGH, _ev(exposed), "Unencrypted HTTP management is reachable.")
    g = _glob(cfg)
    ev = ["No interface allowaccess list includes 'http'"]
    if g and g.has("admin-port"):
        ev.append(g.evidence("admin-port", "system global") + "  (HTTP port defined but not exposed)")
    redirect = g.get("admin-https-redirect") if g else None
    if redirect and redirect.lower() == "disable":
        return R(WARN, HIGH, ev + [g.evidence("admin-https-redirect", "system global")],
                 "HTTP is not exposed, but HTTPS redirect is disabled.")
    return R(PASS, HIGH, ev)


@check("FG-MGT-003", "HTTPS management uses a non-factory certificate", MGMT, "MEDIUM",
       "Install a CA-signed certificate and apply it with "
       "'config system global / set admin-server-cert <cert>'.",
       "CIS FortiGate — Administrative Certificates; NIST SP 800-53 SC-17")
def c_admincert(cfg: FortiConfig):
    g = _glob(cfg)
    if not g:
        return R(MANUAL, LOW, ["'config system global' not present"])
    cert = g.get("admin-server-cert")
    if not cert:
        return R(WARN, MEDIUM, [g.evidence("admin-server-cert", "system global")],
                 "No explicit certificate; the factory self-signed certificate applies by default.")
    if re.search(r"factory|self-?sign", cert, re.I):
        return R(FAIL, HIGH, [g.evidence("admin-server-cert", "system global")],
                 f"The GUI presents the built-in '{cert}' certificate, which no client can validate "
                 "and which trains administrators to click through certificate warnings.")
    return R(PASS, HIGH, [g.evidence("admin-server-cert", "system global")])


@check("FG-MGT-004", "SSH management hardened (SSHv1 off, strong algorithms)", MGMT, "MEDIUM",
       "Set 'admin-ssh-v1 disable' explicitly and constrain ssh-enc-algo / ssh-kex-algo / "
       "ssh-mac-algo to modern algorithms.",
       "CIS FortiGate — Secure Management Access; NIST SP 800-53 SC-13")
def c_ssh(cfg: FortiConfig):
    g = _glob(cfg)
    if not g:
        return R(MANUAL, LOW, ["'config system global' not present"])
    ssh_ifaces = [i.name for i in _interfaces(cfg)
                  if "ssh" in [t.lower() for t in i.tokens("allowaccess")]]
    if not ssh_ifaces:
        return R(NA, HIGH, ["No interface allowaccess list includes 'ssh'"],
                 "SSH management is not reachable on any interface.")
    v1 = g.get("admin-ssh-v1")
    ev = [f"SSH management reachable on: {', '.join(ssh_ifaces)}"]
    weak = []
    for key in ("ssh-enc-algo", "ssh-kex-algo", "ssh-mac-algo"):
        val = g.get(key)
        if val and re.search(r"\b(3des|des-cbc|arcfour|hmac-md5|hmac-sha1|diffie-hellman-group1|"
                             r"diffie-hellman-group14-sha1)\b", val, re.I):
            weak.append(g.evidence(key, "system global"))
    if v1 and v1.lower() == "enable":
        return R(FAIL, HIGH, ev + [g.evidence("admin-ssh-v1", "system global")],
                 "SSH protocol version 1 is enabled and is cryptographically broken.")
    if weak:
        return R(FAIL, HIGH, ev + weak, "Deprecated SSH algorithms are permitted.")
    if v1 and v1.lower() == "disable":
        return R(PASS, HIGH, ev + [g.evidence("admin-ssh-v1", "system global")])
    return R(PASS, MEDIUM, ev,
             _default_note("admin-ssh-v1") + " Algorithm lists are left at defaults; "
             "confirm them on the live device with 'get system global'.")


@check("FG-MGT-005", "Administrative idle timeout is 5 minutes or less", MGMT, "MEDIUM",
       "Set 'config system global / set admintimeout 5'.",
       "CIS FortiGate — Idle Timeout; NIST SP 800-53 AC-11")
def c_timeout(cfg: FortiConfig):
    g = _glob(cfg)
    if not g:
        return R(MANUAL, LOW, ["'config system global' not present"])
    raw = g.get("admintimeout")
    if raw is None:
        return R(PASS, MEDIUM, [g.evidence("admintimeout", "system global")],
                 _default_note("admintimeout"))
    try:
        mins = int(raw)
    except ValueError:
        return R(MANUAL, LOW, [g.evidence("admintimeout", "system global")],
                 "Timeout value could not be interpreted.")
    ev = [g.evidence("admintimeout", "system global") + f"  ({mins} minutes)"]
    if mins <= 5:
        return R(PASS, HIGH, ev)
    if mins <= 15:
        return R(WARN, HIGH, ev, f"{mins} minutes exceeds the 5-minute benchmark but stays within "
                                 "a defensible operational range.")
    hrs = mins / 60
    return R(FAIL, HIGH, ev,
             f"An idle GUI or CLI session stays authenticated for {mins} minutes ({hrs:.1f} hours), "
             "leaving an unattended administrative session usable for most of a working day.")


@check("FG-MGT-006", "Strong cryptography enforced for management services", MGMT, "HIGH",
       "Set 'config system global / set strong-crypto enable' to force TLS 1.2+ and drop "
       "weak ciphers on HTTPS, SSH and outbound FortiGuard connections.",
       "CIS FortiGate — Strong Cryptography; NIST SP 800-53 SC-13")
def c_strongcrypto(cfg: FortiConfig):
    g = _glob(cfg)
    if not g:
        return R(MANUAL, LOW, ["'config system global' not present"])
    val = g.get("strong-crypto")
    if val and val.lower() == "enable":
        return R(PASS, HIGH, [g.evidence("strong-crypto", "system global")])
    if val:
        return R(FAIL, HIGH, [g.evidence("strong-crypto", "system global")],
                 "Strong cryptography is explicitly disabled.")
    ssl_ver = g.get("admin-https-ssl-versions")
    ev = [g.evidence("strong-crypto", "system global")]
    if ssl_ver:
        ev.append(g.evidence("admin-https-ssl-versions", "system global"))
    return R(FAIL, HIGH, ev,
             _default_note("strong-crypto") +
             " Weak ciphers and older TLS versions remain acceptable to the management "
             "listeners until this is set explicitly.")


@check("FG-MGT-007", "Login banners configured", MGMT, "LOW",
       "Enable 'set pre-login-banner enable' and 'set post-login-banner enable', and populate "
       "the corresponding replacement messages with the approved legal notice.",
       "CIS FortiGate — Login Banner; NIST SP 800-53 AC-8")
def c_banner(cfg: FortiConfig):
    g = _glob(cfg)
    if not g:
        return R(MANUAL, LOW, ["'config system global' not present"])
    pre = (g.get("pre-login-banner") or "disable").lower() == "enable"
    post = (g.get("post-login-banner") or "disable").lower() == "enable"
    ev = [g.evidence("pre-login-banner", "system global"),
          g.evidence("post-login-banner", "system global")]
    if pre and post:
        return R(PASS, HIGH, ev)
    if pre or post:
        which = "pre-login" if pre else "post-login"
        return R(WARN, HIGH, ev, f"Only the {which} banner is enabled.")
    return R(FAIL, HIGH, ev, "No login banner is presented to administrators.")


@check("FG-MGT-008", "Management services not exposed on untrusted interfaces", MGMT, "CRITICAL",
       "Remove https/ssh/snmp/telnet/http from allowaccess on WAN-role interfaces; reach the "
       "device over a dedicated management interface or VPN instead.",
       "CIS FortiGate — Management Interface Exposure; NIST SP 800-53 SC-7")
def c_mgmt_exposure(cfg: FortiConfig):
    risky = {"https", "ssh", "snmp", "telnet", "http"}
    wan = {i.name for i in _wan_interfaces(cfg)}
    findings, checked = [], 0
    for i in _interfaces(cfg):
        svcs = {t.lower() for t in i.tokens("allowaccess")}
        if not svcs:
            continue
        checked += 1
        bad = svcs & risky
        if not bad:
            continue
        role = (i.get("role") or "undefined").lower()
        if i.name in wan or role == "wan":
            findings.append(
                f"L{i.line_of('allowaccess')}: interface \"{i.name}\" (role {role}) -> "
                f"allowaccess {' '.join(sorted(bad))}")
    if findings:
        return R(FAIL, HIGH, _ev(findings),
                 "Administrative services are reachable from an untrusted, WAN-role interface.")
    listeners = [f"L{i.line_of('allowaccess')}: interface \"{i.name}\" (role {i.get('role') or 'undefined'}) "
                 f"-> allowaccess {' '.join(i.tokens('allowaccess'))}"
                 for i in _interfaces(cfg)
                 if {t.lower() for t in i.tokens("allowaccess")} & risky]
    if not listeners:
        return R(PASS, HIGH, ["No interface exposes management services"])
    return R(PASS, HIGH, _ev(listeners),
             f"{len(listeners)} interface(s) expose management services, none of them WAN-role. "
             "Confirm the listed segments are trusted.")


@check("FG-MGT-009", "Administrative lockout threshold configured", MGMT, "MEDIUM",
       "Set 'admin-lockout-threshold' (<=3) and 'admin-lockout-duration' explicitly rather than "
       "relying on defaults.",
       "CIS FortiGate — Account Lockout; NIST SP 800-53 AC-7")
def c_lockout(cfg: FortiConfig):
    g = _glob(cfg)
    if not g:
        return R(MANUAL, LOW, ["'config system global' not present"])
    thr, dur = g.get("admin-lockout-threshold"), g.get("admin-lockout-duration")
    ev = [g.evidence("admin-lockout-threshold", "system global"),
          g.evidence("admin-lockout-duration", "system global")]
    if thr is None and dur is None:
        return R(WARN, MEDIUM, ev,
                 _default_note("admin-lockout-threshold") + " The default is acceptable, but the "
                 "value is not evidenced in the backup and could drift without being noticed.")
    try:
        if thr is not None and int(thr) > 3:
            return R(FAIL, HIGH, ev, f"Lockout threshold of {thr} exceeds the benchmark of 3.")
    except ValueError:
        pass
    return R(PASS, HIGH, ev)


@check("FG-MGT-010", "Administrator accounts restricted by trusted hosts", MGMT, "HIGH",
       "Set trusthost1..trusthost10 on every administrator to the management subnets that "
       "legitimately need access.",
       "CIS FortiGate — Trusted Hosts; NIST SP 800-53 AC-17(3)")
def c_trusthost(cfg: FortiConfig):
    admins = _admins(cfg)
    if not admins:
        return R(MANUAL, LOW, ["No local administrators defined"])
    open_admins, restricted = [], []
    for a in admins:
        hosts = [k for k in a.settings if k.startswith("trusthost")]
        live = [k for k in hosts if a.get(k) and not a.get(k, "").startswith("0.0.0.0 0.0.0.0")]
        if live:
            restricted.append(f"L{a.line}: admin \"{a.name}\" -> {len(live)} trusted host entr(ies)")
        else:
            open_admins.append(f"L{a.line}: admin \"{a.name}\" (profile {a.get('accprofile') or '?'}) "
                               "-> no trusthost restriction")
    if not open_admins:
        return R(PASS, HIGH, _ev(restricted))
    return R(FAIL, HIGH, _ev(open_admins),
             f"{len(open_admins)} of {len(admins)} administrator account(s) may authenticate from "
             "any source address permitted by the interface allowaccess list.")


# ═══════════════════════════════════════════════════════════════════════════
# Checks — Administration & AAA
# ═══════════════════════════════════════════════════════════════════════════

@check("FG-ADM-001", "Default 'admin' account removed or renamed", ADMIN, "HIGH",
       "Create a named super-admin, verify access, then delete or rename the built-in 'admin' "
       "account and restrict it with trusted hosts if it must remain.",
       "CIS FortiGate — Default Accounts; NIST SP 800-53 IA-5")
def c_defaultadmin(cfg: FortiConfig):
    admins = _admins(cfg)
    default = [a for a in admins if a.name.lower() == "admin"]
    if not default:
        return R(PASS, HIGH, [f"{len(admins)} named administrator account(s); no account named 'admin'"])
    a = default[0]
    ev = [f"L{a.line}: admin \"{a.name}\" -> accprofile {a.get('accprofile') or '?'}, "
          f"two-factor {a.get('two-factor') or 'none'}"]
    hosts = [k for k in a.settings if k.startswith("trusthost")]
    if hosts:
        return R(WARN, HIGH, ev, "The default account is present but restricted by trusted hosts.")
    return R(FAIL, HIGH, ev,
             "The well-known default administrator name is still in use and unrestricted, so "
             "credential-stuffing and brute-force attempts have a valid username to target.")


@check("FG-ADM-002", "Multi-factor authentication on administrator accounts", ADMIN, "HIGH",
       "Assign FortiToken or another second factor to every administrator: "
       "'config system admin / edit <name> / set two-factor fortitoken'.",
       "CIS FortiGate — Administrator MFA; NIST SP 800-53 IA-2(1)")
def c_mfa(cfg: FortiConfig):
    admins = _admins(cfg)
    if not admins:
        return R(MANUAL, LOW, ["No local administrators defined"])
    with_mfa, without = [], []
    for a in admins:
        tf = a.get("two-factor")
        if tf and tf.lower() not in ("disable", "none"):
            with_mfa.append(f"L{a.line}: admin \"{a.name}\" -> two-factor {tf}")
        else:
            without.append(f"L{a.line}: admin \"{a.name}\" (profile {a.get('accprofile') or '?'}) "
                           "-> no second factor")
    if not without:
        return R(PASS, HIGH, _ev(with_mfa))
    if with_mfa:
        return R(FAIL, HIGH, _ev(without),
                 f"{len(with_mfa)} of {len(admins)} administrator(s) use a second factor; "
                 f"{len(without)} authenticate with a password alone.")
    return R(FAIL, HIGH, _ev(without),
             "No administrator account uses a second authentication factor.")


@check("FG-ADM-003", "Administrative privilege follows least privilege", ADMIN, "MEDIUM",
       "Limit super_admin to break-glass accounts and assign scoped access profiles to "
       "day-to-day operators.",
       "CIS FortiGate — Access Profiles; NIST SP 800-53 AC-6")
def c_leastpriv(cfg: FortiConfig):
    admins = _admins(cfg)
    if not admins:
        return R(MANUAL, LOW, ["No local administrators defined"])
    supers = [a for a in admins if (a.get("accprofile") or "").lower() == "super_admin"]
    profiles = cfg.entries("system accprofile")
    full_rw = []
    for p in profiles:
        rw = [k for k, s in p.settings.items() if s.value.strip().lower() == "read-write"]
        if len(rw) >= 8:
            full_rw.append(f"L{p.line}: accprofile \"{p.name}\" -> {len(rw)} scopes at read-write")
    ev = [f"L{a.line}: admin \"{a.name}\" -> {a.get('accprofile')}" for a in admins]
    if len(supers) > 1:
        return R(WARN, HIGH, _ev(ev),
                 f"{len(supers)} accounts hold super_admin. Break-glass access should be rare and "
                 "individually accountable.")
    if full_rw:
        return R(WARN, MEDIUM, _ev(ev + full_rw),
                 "Custom profiles grant read-write across nearly every scope, which is "
                 "super_admin in all but name.")
    return R(PASS, MEDIUM, _ev(ev),
             "Profile assignment looks scoped; confirm each profile's rights match the role.")


@check("FG-ADM-004", "Password policy enforces complexity and rotation", ADMIN, "HIGH",
       "Under 'config system password-policy' set minimum-length (>=14), the character-class "
       "requirements, expire-day and reuse restrictions.",
       "CIS FortiGate — Password Policy; NIST SP 800-53 IA-5(1)")
def c_pwpolicy(cfg: FortiConfig):
    sec = cfg.section("system password-policy")
    if not sec:
        return R(FAIL, HIGH, ["'config system password-policy' not present"],
                 "No password policy is defined, so FortiOS accepts any administrator password.")
    if (sec.get("status") or "disable").lower() != "enable":
        return R(FAIL, HIGH, [sec.evidence("status", "system password-policy")],
                 "The password policy exists but is disabled.")
    detail_keys = ["minimum-length", "min-lower-case-letter", "min-upper-case-letter",
                   "min-non-alphanumeric", "min-number", "expire-day", "reuse-password"]
    present = [sec.evidence(k, "system password-policy") for k in detail_keys if sec.has(k)]
    missing = [k for k in detail_keys if not sec.has(k)]
    ev = [sec.evidence("status", "system password-policy")] + present
    if not present:
        return R(WARN, HIGH, ev,
                 "The policy is enabled but every complexity, length and expiry parameter is left "
                 "at its default, so the backup carries no evidence of an enforced standard. "
                 f"Unset: {', '.join(missing)}.")
    try:
        ml = int(sec.get("minimum-length") or 0)
        if ml and ml < 14:
            return R(WARN, HIGH, ev, f"Minimum length of {ml} is below the 14-character benchmark.")
    except ValueError:
        pass
    if missing:
        return R(WARN, MEDIUM, ev, f"Parameters left at default: {', '.join(missing)}.")
    return R(PASS, HIGH, ev)


@check("FG-ADM-005", "Centralised authentication configured for administration", ADMIN, "MEDIUM",
       "Bind administrators to a RADIUS/LDAP/TACACS+ group via 'set remote-auth enable' and "
       "'set accprofile', so joiners and leavers are handled centrally.",
       "CIS FortiGate — Remote Authentication; NIST SP 800-53 IA-2 / AC-2")
def c_remoteauth(cfg: FortiConfig):
    radius, ldap, tacacs = cfg.entries("user radius"), cfg.entries("user ldap"), cfg.entries("user tacacs+")
    servers = []
    for label, group in (("radius", radius), ("ldap", ldap), ("tacacs+", tacacs)):
        for e in group:
            servers.append(f"L{e.line}: user {label} \"{e.name}\" -> server {e.get('server') or '?'}")
    if not servers:
        return R(FAIL, HIGH, ["No RADIUS, LDAP or TACACS+ server defined"],
                 "All authentication is local to the device.")
    remote_admins = [a for a in _admins(cfg)
                     if (a.get("remote-auth") or "disable").lower() == "enable"
                     or a.get("remote-group")]
    if remote_admins:
        ev = [f"L{a.line}: admin \"{a.name}\" -> remote-group {a.get('remote-group') or 'set'}"
              for a in remote_admins]
        return R(PASS, HIGH, _ev(ev + servers))
    return R(WARN, HIGH, _ev(servers),
             f"{len(servers)} authentication server(s) are defined, but they serve VPN and user "
             "authentication only — every administrator account is local, so administrative "
             "access is not governed by the central identity store.")


@check("FG-ADM-006", "RADIUS authentication avoids PAP", ADMIN, "MEDIUM",
       "Set 'auth-type' to mschap2 (or chap) on each RADIUS server, and carry RADIUS over an "
       "encrypted transport where the platform supports it.",
       "CIS FortiGate — Authentication Transport; NIST SP 800-53 IA-5(1) / SC-8")
def c_radius_pap(cfg: FortiConfig):
    servers = cfg.entries("user radius")
    if not servers:
        return R(NA, HIGH, ["No RADIUS servers defined"])
    pap, ok = [], []
    for e in servers:
        at = (e.get("auth-type") or "auto").lower()
        line = f"L{e.line}: user radius \"{e.name}\" -> auth-type {at}, server {e.get('server') or '?'}"
        (pap if at == "pap" else ok).append(line)
    if pap:
        return R(FAIL, HIGH, _ev(pap),
                 f"{len(pap)} of {len(servers)} RADIUS server(s) use PAP, which transports the "
                 "user password reversibly encrypted under the shared secret.")
    return R(PASS, MEDIUM, _ev(ok),
             "No server is pinned to PAP; 'auto' negotiates the strongest method the server offers.")


@check("FG-ADM-007", "LDAP authentication protected with TLS", ADMIN, "HIGH",
       "Set 'set secure ldaps' (or starttls) and 'set port 636' on each LDAP server, and "
       "pin the CA certificate.",
       "CIS FortiGate — Directory Integration; NIST SP 800-53 SC-8")
def c_ldap_tls(cfg: FortiConfig):
    servers = cfg.entries("user ldap")
    if not servers:
        return R(NA, HIGH, ["No LDAP servers defined"])
    clear, secure = [], []
    for e in servers:
        mode = (e.get("secure") or "disable").lower()
        port = e.get("port") or "389"
        line = (f"L{e.line}: user ldap \"{e.name}\" -> secure {mode}, port {port}, "
                f"server {e.get('server') or '?'}")
        (secure if mode in ("ldaps", "starttls") else clear).append(line)
    if clear:
        binds = sum(1 for e in servers if e.get("username"))
        return R(FAIL, HIGH, _ev(clear),
                 f"{len(clear)} of {len(servers)} LDAP server(s) bind without TLS. "
                 f"{binds} of them use a service-account bind, so a directory credential crosses "
                 "the network in the clear on every authentication.")
    return R(PASS, HIGH, _ev(secure))


@check("FG-ADM-008", "No recoverable or cleartext secrets in the configuration", ADMIN, "MEDIUM",
       "Export backups with password masking or full encryption, and store them in a secrets-"
       "managed location.",
       "CIS FortiGate — Configuration Handling; NIST SP 800-53 IA-5(7)")
def c_secrets(cfg: FortiConfig):
    masked = len(cfg.grep(r"FortinetPasswordMask", 200))
    enc = len(cfg.grep(r'ENC\s+[A-Za-z0-9+/=]{20,}', 200))
    cleartext = []
    for node in cfg.root.walk():
        for k, s in node.settings.items():
            if k in ("password", "passwd", "secret", "psksecret", "auth-pwd", "priv-pwd", "key"):
                v = (s.value or "").strip().strip('"')
                if not v or v == "FortinetPasswordMask" or v.startswith("ENC "):
                    continue
                cleartext.append(f"L{s.line}: {node.path} -> {k} (value present in backup)")
    if cleartext:
        return R(FAIL, HIGH, _ev(cleartext),
                 "Secrets appear in a recoverable form in this backup.")
    if masked:
        return R(PASS, HIGH,
                 [f"{masked} secret field(s) exported as 'FortinetPasswordMask'",
                  f"{enc} field(s) exported in ENC form"] if enc else
                 [f"{masked} secret field(s) exported as 'FortinetPasswordMask'"],
                 "This backup was taken with password masking, so secret strength cannot be "
                 "assessed from the file — review it on the device.")
    return R(MANUAL, MEDIUM, ["No masked or encrypted secret fields detected"],
             "Confirm how this backup handles secrets before circulating it.")


# ═══════════════════════════════════════════════════════════════════════════
# Checks — SNMP
# ═══════════════════════════════════════════════════════════════════════════

def _snmp_enabled(cfg: FortiConfig) -> bool:
    sysinfo = cfg.section("system snmp sysinfo")
    return bool(sysinfo and (sysinfo.get("status") or "disable").lower() == "enable")


@check("FG-SNM-001", "SNMP v1/v2c disabled", SNMP_C, "HIGH",
       "Disable query-v1-status, trap-v1-status, query-v2c-status and trap-v2c-status on every "
       "community, and monitor over SNMPv3 instead.",
       "CIS FortiGate — SNMP; NIST SP 800-53 SC-8 / AC-17")
def c_snmp12(cfg: FortiConfig):
    if not _snmp_enabled(cfg):
        return R(NA, HIGH, ["SNMP agent is not enabled ('system snmp sysinfo' status)"])
    communities = cfg.entries("system snmp community")
    if not communities:
        return R(PASS, MEDIUM, ["SNMP agent enabled but no v1/v2c community defined"])
    live = []
    for e in communities:
        for key, label in (("query-v1-status", "v1 query"), ("trap-v1-status", "v1 trap"),
                           ("query-v2c-status", "v2c query"), ("trap-v2c-status", "v2c trap")):
            val = e.get(key)
            if val is None:
                # FortiOS omits these when enabled — the default is 'enable'.
                live.append(f"L{e.line}: community \"{e.name}\" -> {label} enabled by default "
                            f"('{key}' not set)")
            elif val.lower() == "enable":
                live.append(f"L{e.line}: community \"{e.name}\" -> {label} explicitly enabled")
    v2c = [x for x in live if "v2c" in x]
    if v2c:
        return R(FAIL, HIGH, _ev(live),
                 "SNMP v2c authenticates with a community string sent in cleartext, so anyone who "
                 "can observe or reach the agent can read the device inventory.")
    if live:
        return R(FAIL, HIGH, _ev(live), "Legacy SNMP versions remain active.")
    return R(PASS, HIGH, [f"All {len(communities)} community entr(ies) have v1 and v2c disabled"])


@check("FG-SNM-002", "No default or guessable SNMP community strings", SNMP_C, "HIGH",
       "Replace default community strings with a unique high-entropy value, or retire v2c "
       "entirely in favour of SNMPv3.",
       "CIS FortiGate — SNMP; NIST SP 800-53 IA-5")
def c_snmp_default(cfg: FortiConfig):
    if not _snmp_enabled(cfg):
        return R(NA, HIGH, ["SNMP agent is not enabled"])
    communities = cfg.entries("system snmp community")
    if not communities:
        return R(NA, HIGH, ["No SNMP community defined"])
    bad, ok = [], []
    for e in communities:
        name = (e.get("name") or "").strip()
        line = f"L{e.line}: community entry {e.name} -> name \"{name}\""
        if name.lower() in DEFAULT_COMMUNITIES:
            bad.append(line + "  (well-known default)")
        elif len(name) < 8:
            bad.append(line + f"  (only {len(name)} characters)")
        else:
            ok.append(line)
    if bad:
        return R(FAIL, HIGH, _ev(bad), "Default or short community strings are trivially guessed.")
    return R(PASS, HIGH, _ev(ok),
             "Community strings are non-default. They still traverse the network in cleartext "
             "under v1/v2c — see FG-SNM-001.")


@check("FG-SNM-003", "SNMPv3 configured with authentication and privacy", SNMP_C, "MEDIUM",
       "Define 'config system snmp user' entries with security-level auth-priv, SHA "
       "authentication and AES privacy.",
       "CIS FortiGate — SNMP; NIST SP 800-53 SC-8 / SC-13")
def c_snmpv3(cfg: FortiConfig):
    if not _snmp_enabled(cfg):
        return R(NA, HIGH, ["SNMP agent is not enabled"])
    users = cfg.entries("system snmp user")
    if not users:
        return R(FAIL, HIGH, ["No 'config system snmp user' entries defined"],
                 "The agent is enabled but offers no SNMPv3 user, so all monitoring necessarily "
                 "falls back to the cleartext v1/v2c community.")
    weak, strong = [], []
    for u in users:
        lvl = (u.get("security-level") or "no-auth-no-priv").lower()
        auth, priv = (u.get("auth-proto") or "").lower(), (u.get("priv-proto") or "").lower()
        line = f"L{u.line}: snmp user \"{u.name}\" -> {lvl}, auth {auth or 'none'}, priv {priv or 'none'}"
        if lvl != "auth-priv" or auth in ("md5", "") or priv in ("des", ""):
            weak.append(line)
        else:
            strong.append(line)
    if weak:
        return R(FAIL, HIGH, _ev(weak),
                 "SNMPv3 users are present but not using authenticated and encrypted (authPriv) "
                 "mode with modern algorithms.")
    return R(PASS, HIGH, _ev(strong))


@check("FG-SNM-004", "SNMP access restricted to authorised managers", SNMP_C, "MEDIUM",
       "Constrain each community's hosts list to the NMS addresses, and expose SNMP only on the "
       "management segment.",
       "CIS FortiGate — SNMP; NIST SP 800-53 SC-7")
def c_snmp_hosts(cfg: FortiConfig):
    if not _snmp_enabled(cfg):
        return R(NA, HIGH, ["SNMP agent is not enabled"])
    communities = cfg.entries("system snmp community")
    if not communities:
        return R(NA, HIGH, ["No SNMP community defined"])
    unrestricted, restricted = [], []
    for e in communities:
        hosts = e.entries("hosts")
        if not hosts:
            unrestricted.append(f"L{e.line}: community \"{e.get('name')}\" -> no hosts list "
                                "(any source may query)")
            continue
        for h in hosts:
            ip = h.get("ip") or ""
            if ip.startswith("0.0.0.0"):
                unrestricted.append(f"L{h.line}: community \"{e.get('name')}\" -> host {ip} (any source)")
            else:
                restricted.append(f"L{h.line}: community \"{e.get('name')}\" -> host {ip}")
    snmp_ifaces = [i.name for i in _interfaces(cfg)
                   if "snmp" in [t.lower() for t in i.tokens("allowaccess")]]
    tail = [f"SNMP permitted on interface(s): {', '.join(snmp_ifaces)}"] if snmp_ifaces else []
    if unrestricted:
        return R(FAIL, HIGH, _ev(unrestricted + tail))
    return R(PASS, HIGH, _ev(restricted + tail))


# ═══════════════════════════════════════════════════════════════════════════
# Checks — Logging & Monitoring
# ═══════════════════════════════════════════════════════════════════════════

def _syslog_sections(cfg: FortiConfig) -> List[Node]:
    return [n for p, group in cfg.index.items() if re.match(r"^log syslogd\d? setting$", p)
            for n in group]


def _faz_sections(cfg: FortiConfig) -> List[Node]:
    return [n for p, group in cfg.index.items()
            if re.match(r"^log fortianalyzer\d? setting$", p) for n in group]


@check("FG-LOG-001", "Logs forwarded to a remote collector", LOGGING, "HIGH",
       "Enable 'config log syslogd setting' or a FortiAnalyzer target so log data survives "
       "device compromise, failure or replacement.",
       "CIS FortiGate — Logging; NIST SP 800-53 AU-4 / AU-9")
def c_syslog(cfg: FortiConfig):
    targets = []
    for sec in _syslog_sections(cfg) + _faz_sections(cfg):
        if (sec.get("status") or "disable").lower() != "enable":
            continue
        server = sec.get("server") or sec.get("server-ip") or "?"
        targets.append(f"L{sec.line}: {sec.path} -> server {server}, "
                       f"port {sec.get('port') or 'default'}, mode {sec.get('mode') or 'default'}")
    mem = cfg.section("log memory setting")
    if targets:
        return R(PASS, HIGH, _ev(targets))
    if mem and (mem.get("status") or "").lower() == "enable":
        return R(FAIL, HIGH, [mem.evidence("status", "log memory setting")],
                 "Logging is retained in local memory only, which is volatile and lost on reboot "
                 "or compromise.")
    return R(FAIL, HIGH, ["No enabled remote logging target found"])


@check("FG-LOG-002", "Log transport to the collector is encrypted", LOGGING, "MEDIUM",
       "Set 'set enc-algorithm high' with 'set mode reliable' on syslog targets, or use "
       "FortiAnalyzer with 'set enc-algorithm high'.",
       "CIS FortiGate — Logging; NIST SP 800-53 AU-9 / SC-8")
def c_log_encryption(cfg: FortiConfig):
    sections = [s for s in _syslog_sections(cfg) + _faz_sections(cfg)
                if (s.get("status") or "disable").lower() == "enable"]
    if not sections:
        return R(NA, HIGH, ["No enabled remote logging target"])
    clear, secure = [], []
    for s in sections:
        mode = (s.get("mode") or "udp").lower()
        enc = (s.get("enc-algorithm") or "").lower()
        line = (f"L{s.line}: {s.path} -> server {s.get('server') or '?'}, mode {mode}, "
                f"enc-algorithm {enc or 'not set'}")
        if enc in ("high", "high-medium", "low"):
            secure.append(line)
        else:
            clear.append(line)
    if clear:
        return R(FAIL, HIGH, _ev(clear),
                 "'reliable' selects TCP transport, not TLS. Without enc-algorithm the log stream "
                 "— including usernames, source addresses and URLs — crosses the network in "
                 "cleartext and can be modified in transit.")
    return R(PASS, HIGH, _ev(secure))


@check("FG-LOG-003", "Firewall policies log the traffic they handle", LOGGING, "MEDIUM",
       "Set 'set logtraffic all' on policies that must be auditable; at minimum ensure every "
       "deny policy logs.",
       "CIS FortiGate — Policy Logging; NIST SP 800-53 AU-2 / AU-12")
def c_policy_logging(cfg: FortiConfig):
    pols = [p for p in _policies(cfg) if _pol_enabled(p)]
    if not pols:
        return R(NA, HIGH, ["No enabled firewall policies"])
    silent_deny, silent_accept = [], []
    for p in pols:
        lt = (p.get("logtraffic") or "").lower()
        if lt == "disable" or (not lt and not _pol_accept(p)):
            reason = "logtraffic disable" if lt == "disable" else "logtraffic not set"
            (silent_deny if not _pol_accept(p) else silent_accept).append(
                f"L{p.line}: {_pol_label(p)} -> action {'accept' if _pol_accept(p) else 'deny'}, {reason}")
    total_silent = len(silent_deny) + len(silent_accept)
    if not total_silent:
        return R(PASS, HIGH, [f"All {len(pols)} enabled policies log traffic"])
    ev = _ev(silent_deny + silent_accept)
    pct = 100.0 * total_silent / len(pols)
    if silent_deny:
        return R(FAIL, HIGH, ev,
                 f"{total_silent} of {len(pols)} enabled policies ({pct:.0f}%) produce no traffic "
                 f"log, including {len(silent_deny)} deny policies. Denied traffic that is never "
                 "logged cannot be investigated after the fact.")
    return R(WARN, HIGH, ev,
             f"{total_silent} of {len(pols)} enabled policies ({pct:.0f}%) do not log.")


@check("FG-LOG-004", "Implicit-deny and local-in traffic logged", LOGGING, "LOW",
       "Enable fwpolicy-implicit-log and the local-in logging options under 'config log setting'.",
       "CIS FortiGate — Logging; NIST SP 800-53 AU-2")
def c_implicit_log(cfg: FortiConfig):
    sec = cfg.section("log setting")
    if not sec:
        return R(WARN, MEDIUM, ["'config log setting' not present"],
                 "Implicit-deny logging is off by default.")
    keys = ["fwpolicy-implicit-log", "local-in-allow", "local-in-deny-unicast", "local-in-deny-broadcast"]
    on = [sec.evidence(k, "log setting") for k in keys if (sec.get(k) or "").lower() == "enable"]
    off = [k for k in keys if (sec.get(k) or "disable").lower() != "enable"]
    if not off:
        return R(PASS, HIGH, on)
    if on:
        return R(WARN, HIGH, on, f"Not enabled: {', '.join(off)}.")
    return R(FAIL, HIGH, [f"None of {', '.join(keys)} are enabled"])


@check("FG-LOG-005", "Time synchronisation configured", LOGGING, "MEDIUM",
       "Enable ntpsync against known-good servers, and disable server-mode unless the firewall "
       "is intentionally a time source.",
       "CIS FortiGate — NTP; NIST SP 800-53 AU-8")
def c_ntp(cfg: FortiConfig):
    sec = cfg.section("system ntp")
    if not sec:
        return R(FAIL, HIGH, ["'config system ntp' not present"],
                 "Without synchronised time, log correlation and certificate validation are unreliable.")
    if (sec.get("ntpsync") or "disable").lower() != "enable":
        return R(FAIL, HIGH, [sec.evidence("ntpsync", "system ntp")], "NTP synchronisation is off.")
    ev = [sec.evidence("ntpsync", "system ntp")]
    custom = sec.entries("ntpserver")
    ntp_type = (sec.get("type") or "fortiguard").lower()
    if custom:
        ev += [f"L{e.line}: ntpserver {e.name} -> {e.get('server') or '?'}"
               f"{' (authenticated)' if e.get('authentication') == 'enable' else ''}"
               for e in custom]
    else:
        ev.append(f"No custom ntpserver entries; type '{ntp_type}' (FortiGuard pool) in use")
    server_mode = (sec.get("server-mode") or "disable").lower() == "enable"
    if server_mode:
        ev.append(sec.evidence("server-mode", "system ntp"))
        iface = sec.get("interface")
        return R(WARN, HIGH, ev,
                 f"The firewall synchronises correctly but also serves NTP"
                 f"{f' on interface {iface}' if iface else ''}. Confirm that is intentional and "
                 "not reachable from untrusted segments.")
    if not custom:
        return R(WARN, MEDIUM, ev,
                 "Time comes from the public FortiGuard pool rather than a controlled internal "
                 "source, and no NTP authentication is configured.")
    return R(PASS, HIGH, ev)


@check("FG-LOG-006", "Administrative alerting configured", LOGGING, "LOW",
       "Configure 'config alertemail setting' or automation stitches so security events reach "
       "an operator rather than sitting in the log.",
       "CIS FortiGate — Alerting; NIST SP 800-53 AU-6 / IR-6")
def c_alerting(cfg: FortiConfig):
    ae = cfg.section("alertemail setting")
    stitches = cfg.entries("system automation-stitch")
    active = [s for s in stitches if (s.get("status") or "enable").lower() != "disable"]
    ev = []
    if ae and ae.get("username"):
        ev.append(f"L{ae.line}: alertemail configured -> {ae.get('username')}")
    if active:
        ev.append(f"{len(active)} automation stitch(es) enabled of {len(stitches)} defined")
        ev += [f"L{s.line}: stitch \"{s.name}\" -> trigger {s.get('trigger') or '?'}"
               for s in active[:3]]
    if ev:
        return R(PASS, MEDIUM, _ev(ev), "Confirm the destinations are monitored inboxes or a SIEM.")
    return R(WARN, MEDIUM, ["No alertemail settings and no enabled automation stitches"],
             "Events are recorded but nothing proactively notifies an operator.")


# ═══════════════════════════════════════════════════════════════════════════
# Checks — Firewall Policy
# ═══════════════════════════════════════════════════════════════════════════

@check("FG-POL-001", "No unrestricted any-to-any accept policies", POLICY, "CRITICAL",
       "Replace 'all' source/destination and 'ALL' service on accept policies with named address "
       "objects and service objects that reflect the traffic actually required.",
       "CIS FortiGate — Policy Hygiene; NIST SP 800-53 SC-7 / CM-7")
def c_anyany(cfg: FortiConfig):
    pols = [p for p in _policies(cfg) if _pol_enabled(p) and _pol_accept(p)]
    if not pols:
        return R(NA, HIGH, ["No enabled accept policies"])
    worst, partial = [], []
    for p in pols:
        src_any = _is_any(p.tokens("srcaddr"))
        dst_any = _is_any(p.tokens("dstaddr"))
        svc_any = _is_any(p.tokens("service"))
        if src_any and dst_any and svc_any:
            worst.append(f"L{p.line}: {_pol_label(p)} -> {_disp(p, 'srcintf')} to {_disp(p, 'dstintf')}, "
                         f"all/all, service ALL")
        elif sum((src_any, dst_any, svc_any)) == 2:
            partial.append(f"L{p.line}: {_pol_label(p)} -> src {_disp(p, 'srcaddr')}, "
                           f"dst {_disp(p, 'dstaddr')}, service {_disp(p, 'service')}")
    if worst:
        return R(FAIL, HIGH, _ev(worst),
                 f"{len(worst)} of {len(pols)} enabled accept policies ({100.0*len(worst)/len(pols):.0f}%) "
                 "permit any source to any destination on any service. Each one is a hole the size "
                 "of the interface pair it spans, and it makes the rest of the rulebase advisory.")
    if partial:
        return R(WARN, HIGH, _ev(partial),
                 f"{len(partial)} policies are unrestricted in two of three dimensions.")
    return R(PASS, HIGH, [f"None of {len(pols)} enabled accept policies are any/any/any"])


@check("FG-POL-002", "Accept policies apply security inspection profiles", POLICY, "HIGH",
       "Set 'utm-status enable' with an AV, IPS, web-filter and application-control profile on "
       "policies carrying user or internet traffic.",
       "CIS FortiGate — Security Profiles; NIST SP 800-53 SI-3 / SI-4")
def c_utm(cfg: FortiConfig):
    pols = [p for p in _policies(cfg) if _pol_enabled(p) and _pol_accept(p)]
    if not pols:
        return R(NA, HIGH, ["No enabled accept policies"])
    bare = []
    for p in pols:
        if (p.get("utm-status") or "disable").lower() == "enable":
            continue
        has_profile = any(p.has(k) for k in
                          ("av-profile", "ips-sensor", "webfilter-profile", "application-list",
                           "dnsfilter-profile", "ssl-ssh-profile", "file-filter-profile"))
        if not has_profile:
            bare.append(f"L{p.line}: {_pol_label(p)} -> {_disp(p, 'srcintf')} to {_disp(p, 'dstintf')}, "
                        "no utm-status and no security profile")
    if not bare:
        return R(PASS, HIGH, [f"All {len(pols)} enabled accept policies apply inspection"])
    pct = 100.0 * len(bare) / len(pols)
    status = FAIL if pct >= 25 else WARN
    return R(status, HIGH, _ev(bare),
             f"{len(bare)} of {len(pols)} enabled accept policies ({pct:.0f}%) forward traffic with "
             "no inspection. Internal and VPN-to-VPN paths are the usual reason; confirm each is a "
             "deliberate trust decision rather than an omission.")


@check("FG-POL-003", "Policies use named services rather than ALL", POLICY, "MEDIUM",
       "Replace 'set service \"ALL\"' with the specific service objects each rule needs.",
       "CIS FortiGate — Least Functionality; NIST SP 800-53 CM-7")
def c_service_all(cfg: FortiConfig):
    pols = [p for p in _policies(cfg) if _pol_enabled(p) and _pol_accept(p)]
    if not pols:
        return R(NA, HIGH, ["No enabled accept policies"])
    wide = [f"L{p.line}: {_pol_label(p)} -> service {_disp(p, 'service')}"
            for p in pols if _is_any(p.tokens("service"))]
    if not wide:
        return R(PASS, HIGH, [f"All {len(pols)} enabled accept policies name specific services"])
    pct = 100.0 * len(wide) / len(pols)
    return R(FAIL if pct >= 50 else WARN, HIGH, _ev(wide),
             f"{len(wide)} of {len(pols)} enabled accept policies ({pct:.0f}%) permit every "
             "protocol and port.")


@check("FG-POL-004", "Disabled and stale policies removed", POLICY, "LOW",
       "Delete disabled policies once their change window closes; keeping them invites accidental "
       "re-enablement and obscures the effective rulebase.",
       "CIS FortiGate — Policy Hygiene; NIST SP 800-53 CM-7")
def c_stale(cfg: FortiConfig):
    pols = _policies(cfg)
    if not pols:
        return R(NA, HIGH, ["No firewall policies defined"])
    disabled = [f"L{p.line}: {_pol_label(p)} -> status disable" for p in pols if not _pol_enabled(p)]
    if not disabled:
        return R(PASS, HIGH, [f"All {len(pols)} policies are enabled"])
    return R(WARN, HIGH, _ev(disabled),
             f"{len(disabled)} of {len(pols)} policies are disabled and retained in the rulebase.")


@check("FG-POL-005", "Policies are named and documented", POLICY, "LOW",
       "Give every policy a descriptive name and a comment recording the change ticket and "
       "business owner.",
       "CIS FortiGate — Change Management; NIST SP 800-53 CM-3")
def c_pol_docs(cfg: FortiConfig):
    pols = _policies(cfg)
    if not pols:
        return R(NA, HIGH, ["No firewall policies defined"])
    unnamed = [f"L{p.line}: policy {p.name} -> no name set" for p in pols if not p.get("name")]
    uncommented = [p for p in pols if not p.get("comments")]
    if unnamed:
        return R(FAIL, HIGH, _ev(unnamed), f"{len(unnamed)} policies have no name.")
    pct = 100.0 * len(uncommented) / len(pols)
    if pct >= 80:
        return R(WARN, HIGH, _ev([f"L{p.line}: {_pol_label(p)} -> no comment" for p in uncommented]),
                 f"All {len(pols)} policies are named, but {len(uncommented)} ({pct:.0f}%) carry no "
                 "comment, so the rulebase holds no record of why each rule exists.")
    return R(PASS, MEDIUM, [f"{len(pols)} policies named; {len(pols)-len(uncommented)} commented"])


@check("FG-POL-006", "TLS inspection depth appropriate for the traffic", POLICY, "MEDIUM",
       "Apply a deep-inspection ssl-ssh-profile on outbound user traffic where policy and privacy "
       "rules allow; certificate-inspection alone cannot see inside the session.",
       "CIS FortiGate — SSL/SSH Inspection; NIST SP 800-53 SI-4")
def c_ssl_inspection(cfg: FortiConfig):
    pols = [p for p in _policies(cfg) if _pol_enabled(p) and _pol_accept(p) and p.has("ssl-ssh-profile")]
    if not pols:
        return R(MANUAL, MEDIUM, ["No enabled accept policy references an ssl-ssh-profile"],
                 "Confirm whether TLS inspection is expected on this device.")
    profiles = {}
    for p in pols:
        profiles.setdefault(p.get("ssl-ssh-profile"), []).append(p)
    cert_only = {k: v for k, v in profiles.items() if re.search(r"certificate-inspection", k or "", re.I)}
    ev = [f"ssl-ssh-profile \"{k}\" applied to {len(v)} polic(ies)" for k, v in profiles.items()]
    if cert_only and len(cert_only) == len(profiles):
        n = sum(len(v) for v in cert_only.values())
        return R(WARN, HIGH, _ev(ev),
                 f"All {n} inspecting policies use certificate-inspection only. Antivirus, IPS and "
                 "file filtering see the TLS handshake but not the payload, so encrypted malware "
                 "delivery passes uninspected.")
    return R(PASS, MEDIUM, _ev(ev), "Deep-inspection profiles are in use; confirm coverage matches policy.")


@check("FG-POL-007", "Inbound published services are tightly scoped", POLICY, "HIGH",
       "Restrict VIP-based inbound policies to named source ranges and specific services, and "
       "apply inspection profiles to every published service.",
       "CIS FortiGate — Published Services; NIST SP 800-53 SC-7(5)")
def c_inbound(cfg: FortiConfig):
    vips = cfg.entries("firewall vip")
    if not vips:
        return R(NA, HIGH, ["No VIP objects defined"])
    vip_names = {v.name for v in vips}
    exposed = []
    for p in _policies(cfg):
        if not (_pol_enabled(p) and _pol_accept(p)):
            continue
        dst = p.tokens("dstaddr")
        if not (set(dst) & vip_names):
            continue
        if _is_any(p.tokens("srcaddr")) and _is_any(p.tokens("service")):
            exposed.append(f"L{p.line}: {_pol_label(p)} -> src all, dst {_disp(p, 'dstaddr')}, service ALL")
        elif _is_any(p.tokens("srcaddr")) and (p.get("utm-status") or "disable").lower() != "enable":
            exposed.append(f"L{p.line}: {_pol_label(p)} -> src all, dst {_disp(p, 'dstaddr')}, "
                           "no inspection profile")
    published = [p for p in _policies(cfg)
                 if _pol_enabled(p) and _pol_accept(p) and set(p.tokens("dstaddr")) & vip_names]
    if exposed:
        return R(FAIL, HIGH, _ev(exposed),
                 f"{len(exposed)} of {len(published)} published-service policies accept traffic from "
                 "any source without scoping the service or inspecting it.")
    return R(PASS, MEDIUM,
             [f"{len(vips)} VIP object(s); {len(published)} publishing polic(ies), all scoped"],
             "Source and service scoping look reasonable; confirm the exposed applications are patched.")


# ═══════════════════════════════════════════════════════════════════════════
# Checks — VPN & Cryptography
# ═══════════════════════════════════════════════════════════════════════════

@check("FG-VPN-001", "SSL-VPN disabled or hardened", VPNC, "HIGH",
       "If SSL-VPN is not required, keep 'set status disable'. If required: restrict "
       "source-interface and source-address, use a non-default port, install a CA-signed "
       "server certificate and enforce MFA on the portal groups.",
       "CIS FortiGate — SSL-VPN; NIST SP 800-53 AC-17")
def c_sslvpn(cfg: FortiConfig):
    sec = cfg.section("vpn ssl settings")
    if not sec:
        return R(NA, HIGH, ["'config vpn ssl settings' not present"])
    status = (sec.get("status") or "disable").lower()
    if status != "enable":
        return R(PASS, HIGH, [sec.evidence("status", "vpn ssl settings")],
                 "SSL-VPN is disabled. The residual portal, certificate and authentication-rule "
                 "configuration below it stays inert until someone re-enables the service.")
    issues, good = [], []
    cert = sec.get("servercert") or ""
    if re.search(r"factory|self-?sign", cert, re.I) or not cert:
        issues.append(sec.evidence("servercert", "vpn ssl settings") + "  (factory certificate)")
    else:
        good.append(sec.evidence("servercert", "vpn ssl settings"))
    if _is_any(sec.tokens("source-address")):
        issues.append(sec.evidence("source-address", "vpn ssl settings") + "  (any source)")
    port = sec.get("port") or "443"
    good.append(f"L{sec.line_of('port')}: listener port {port}")
    ciphers = (sec.get("banned-cipher") or "")
    if "SHA1" in ciphers.upper():
        good.append(sec.evidence("banned-cipher", "vpn ssl settings"))
    if issues:
        return R(FAIL, HIGH, _ev(issues + good), "SSL-VPN is enabled with weak exposure controls.")
    return R(PASS, HIGH, _ev(good))


@check("FG-VPN-002", "IPsec phase 1 uses strong encryption and hashing", VPNC, "HIGH",
       "Replace DES/3DES and MD5/SHA1 proposals with aes256-sha256 or better on every "
       "phase1-interface.",
       "CIS FortiGate — IPsec Cryptography; NIST SP 800-53 SC-13 / SC-8")
def c_p1_proposal(cfg: FortiConfig):
    tunnels = cfg.entries("vpn ipsec phase1-interface")
    if not tunnels:
        return R(NA, HIGH, ["No IPsec phase1-interface tunnels defined"])
    weak, ok = [], []
    for t in tunnels:
        prop = t.get("proposal") or ""
        bad = set(re.findall(WEAK_CIPHERS, prop, re.I)) | set(re.findall(WEAK_HASHES, prop, re.I))
        line = f"L{t.line_of('proposal')}: tunnel \"{t.name}\" -> proposal {prop or 'default'}"
        if bad:
            weak.append(line + f"  (weak: {', '.join(sorted(bad))})")
        else:
            ok.append(line)
    if weak:
        return R(FAIL, HIGH, _ev(weak),
                 f"{len(weak)} of {len(tunnels)} tunnels negotiate deprecated algorithms. DES and "
                 "3DES offer far less effective strength than their key length suggests, and MD5 "
                 "and SHA-1 are not collision resistant.")
    return R(PASS, HIGH, _ev(ok))


@check("FG-VPN-003", "IPsec phase 1 uses strong Diffie-Hellman groups", VPNC, "HIGH",
       "Set 'set dhgrp 14' or higher (19/20/21 for ECDH) on every phase1-interface; retire "
       "groups 1, 2 and 5.",
       "CIS FortiGate — IPsec Cryptography; NIST SP 800-53 SC-13")
def c_p1_dh(cfg: FortiConfig):
    tunnels = cfg.entries("vpn ipsec phase1-interface")
    if not tunnels:
        return R(NA, HIGH, ["No IPsec phase1-interface tunnels defined"])
    weak, ok, default = [], [], []
    for t in tunnels:
        groups = t.tokens("dhgrp")
        line = f"L{t.line_of('dhgrp')}: tunnel \"{t.name}\" -> dhgrp {' '.join(groups) or 'not set'}"
        if not groups:
            default.append(line + "  (FortiOS default applies)")
        elif set(groups) & WEAK_DH:
            weak.append(line + f"  (weak group(s): {', '.join(sorted(set(groups) & WEAK_DH))})")
        else:
            ok.append(line)
    if weak:
        return R(FAIL, HIGH, _ev(weak + default),
                 f"{len(weak)} of {len(tunnels)} tunnels permit DH group 1, 2 or 5. Group 2 "
                 "(1024-bit MODP) is within reach of precomputation attacks against reused primes.")
    if default:
        return R(WARN, MEDIUM, _ev(default + ok),
                 f"{len(default)} tunnels leave dhgrp at the FortiOS default — set it explicitly.")
    return R(PASS, HIGH, _ev(ok))


@check("FG-VPN-004", "IPsec phase 2 enforces PFS with strong proposals", VPNC, "MEDIUM",
       "Keep 'set pfs enable' with a strong dhgrp on every phase2-interface, and remove "
       "DES/3DES/SHA1 proposals.",
       "CIS FortiGate — IPsec Cryptography; NIST SP 800-53 SC-13")
def c_p2(cfg: FortiConfig):
    p2 = cfg.entries("vpn ipsec phase2-interface")
    if not p2:
        return R(NA, HIGH, ["No IPsec phase2-interface entries defined"])
    nopfs, weak, ok = [], [], []
    for t in p2:
        prop = t.get("proposal") or ""
        bad = set(re.findall(WEAK_CIPHERS, prop, re.I)) | set(re.findall(WEAK_HASHES, prop, re.I))
        line = f"L{t.line}: phase2 \"{t.name}\" -> proposal {prop or 'default'}"
        if (t.get("pfs") or "enable").lower() == "disable":
            nopfs.append(f"L{t.line_of('pfs')}: phase2 \"{t.name}\" -> pfs disable")
        if bad:
            weak.append(line + f"  (weak: {', '.join(sorted(bad))})")
        else:
            ok.append(line)
    if nopfs or weak:
        return R(FAIL, HIGH, _ev(nopfs + weak),
                 f"{len(nopfs)} phase 2 selector(s) disable perfect forward secrecy and "
                 f"{len(weak)} negotiate deprecated algorithms. Without PFS, one compromised "
                 "phase 1 key exposes every session it protected.")
    return R(PASS, HIGH, _ev(ok))


@check("FG-VPN-005", "Services do not rely on factory certificates", VPNC, "MEDIUM",
       "Replace Fortinet_Factory / Fortinet_GUI_Server bindings with certificates issued by a CA "
       "the relying clients trust.",
       "CIS FortiGate — Certificate Management; NIST SP 800-53 SC-17")
def c_factory_certs(cfg: FortiConfig):
    bindings = [
        ("system global", "admin-server-cert", "GUI administration"),
        ("vpn ssl settings", "servercert", "SSL-VPN portal"),
        ("system ftm-push", "server-cert", "FortiToken push"),
        ("user setting", "auth-cert", "captive portal"),
    ]
    factory, clean = [], []
    for path, key, label in bindings:
        sec = cfg.section(path)
        if not sec or not sec.has(key):
            continue
        val = sec.get(key) or ""
        line = f"L{sec.line_of(key)}: {label} -> {key} \"{val}\""
        (factory if re.search(r"factory|gui_server|self-?sign", val, re.I) else clean).append(line)
    if not factory and not clean:
        return R(MANUAL, LOW, ["No explicit certificate bindings found"])
    if factory:
        return R(WARN, HIGH, _ev(factory + clean),
                 f"{len(factory)} service(s) present a built-in Fortinet certificate that no client "
                 "can validate against a trusted root.")
    return R(PASS, HIGH, _ev(clean))


# ═══════════════════════════════════════════════════════════════════════════
# Checks — System & Resilience
# ═══════════════════════════════════════════════════════════════════════════

@check("FG-SYS-001", "High availability configured and hardened", SYSTEM, "MEDIUM",
       "Run HA with a strong group password, dedicated heartbeat interfaces and monitored ports; "
       "review 'override' against your failback policy.",
       "CIS FortiGate — High Availability; NIST SP 800-53 CP-10")
def c_ha(cfg: FortiConfig):
    sec = cfg.section("system ha")
    if not sec:
        return R(WARN, MEDIUM, ["'config system ha' not present"], "The device appears standalone.")
    mode = (sec.get("mode") or "standalone").lower()
    if mode == "standalone":
        return R(WARN, HIGH, [sec.evidence("mode", "system ha")],
                 "HA is not active; a hardware failure is a full outage.")
    ev = [sec.evidence("mode", "system ha"),
          sec.evidence("hbdev", "system ha"),
          sec.evidence("monitor", "system ha")]
    issues = []
    if not sec.has("password"):
        issues.append("No HA group password set — cluster join is unauthenticated")
    if (sec.get("session-pickup") or "disable").lower() != "enable":
        issues.append("session-pickup disabled — sessions drop on failover")
    if not sec.get("monitor"):
        issues.append("No monitored interfaces — a link failure will not trigger failover")
    if issues:
        return R(WARN, HIGH, _ev(ev + issues), "; ".join(issues))
    return R(PASS, HIGH, _ev(ev + [sec.evidence("session-pickup", "system ha")]))


@check("FG-SYS-002", "Firmware version recorded for vulnerability review", SYSTEM, "HIGH",
       "Track the running build against Fortinet PSIRT advisories and the supported-release "
       "matrix, and schedule upgrades for any advisory affecting this branch.",
       "CIS FortiGate — Patch Management; NIST SP 800-53 SI-2 / RA-5")
def c_firmware(cfg: FortiConfig):
    ver = cfg.header.get("config-version")
    if not ver:
        return R(MANUAL, LOW, ["No #config-version header in the backup"])
    fw = cfg.header.get("firmware", "?")
    build = cfg.header.get("build", "?")
    ev = [f"config-version: {ver}", f"FortiOS {fw}, build {build}"]
    auto = cfg.get("system fortiguard", "auto-firmware-upgrade")
    if auto:
        ev.append(f"system fortiguard -> auto-firmware-upgrade {auto}")
    return R(MANUAL, HIGH, ev,
             f"This check records the running version; it cannot tell you whether FortiOS {fw} "
             "build {build} is affected by an open advisory. Compare it against the Fortinet PSIRT "
             "feed as part of the review.".replace("{build}", build))


@check("FG-SYS-003", "DNS resolution protected in transit", SYSTEM, "LOW",
       "Set 'config system dns / set protocol dot' (DNS over TLS) alone, and verify the "
       "server-hostname matches the resolver certificate.",
       "CIS FortiGate — DNS; NIST SP 800-53 SC-8 / SC-20")
def c_dns(cfg: FortiConfig):
    sec = cfg.section("system dns")
    if not sec:
        return R(MANUAL, LOW, ["'config system dns' not present"])
    proto = (sec.get("protocol") or "cleartext").lower()
    ev = [sec.evidence("protocol", "system dns"), sec.evidence("primary", "system dns")]
    if "cleartext" in proto and "dot" in proto:
        return R(WARN, HIGH, _ev(ev),
                 "Both cleartext and DoT are permitted, so the device may fall back to unencrypted "
                 "DNS without signalling it.")
    if "cleartext" in proto:
        return R(WARN, HIGH, _ev(ev), "DNS queries leave the device unencrypted and unauthenticated.")
    return R(PASS, HIGH, _ev(ev))


@check("FG-SYS-004", "Unused interfaces are not left administratively up", SYSTEM, "LOW",
       "Set 'set status down' on physical ports with no address and no policy reference.",
       "CIS FortiGate — Least Functionality; NIST SP 800-53 CM-7 / SC-7")
def c_unused_ifaces(cfg: FortiConfig):
    ifaces = cfg.entries("system interface")
    if not ifaces:
        return R(NA, HIGH, ["No interfaces defined"])
    referenced = set()
    for p in _policies(cfg):
        referenced.update(p.tokens("srcintf"))
        referenced.update(p.tokens("dstintf"))
    idle = []
    for i in ifaces:
        if (i.get("type") or "").lower() != "physical":
            continue
        if (i.get("status") or "up").lower() == "down":
            continue
        ip = (i.get("ip") or "").strip()
        if ip and not ip.startswith("0.0.0.0"):
            continue
        if i.name in referenced or i.get("dedicated-to") or i.get("alias"):
            continue
        if any(i.name in x.tokens("member") for x in ifaces):
            continue
        idle.append(f"L{i.line}: interface \"{i.name}\" -> physical, no address, "
                    "not referenced by any policy, still administratively up")
    if not idle:
        return R(PASS, MEDIUM, [f"{len(ifaces)} interfaces reviewed; no idle physical ports found"])
    return R(WARN, MEDIUM, _ev(idle),
             f"{len(idle)} physical port(s) are enabled but carry no address and no policy "
             "reference. Confirm each is a spare rather than an unmanaged path into the network.")


@check("FG-SYS-005", "FortiGuard services reachable and update policy defined", SYSTEM, "MEDIUM",
       "Confirm FortiGuard licensing and connectivity, and decide deliberately whether "
       "auto-firmware-upgrade belongs in your change process.",
       "CIS FortiGate — Threat Intelligence Updates; NIST SP 800-53 SI-3(2)")
def c_fortiguard(cfg: FortiConfig):
    sec = cfg.section("system fortiguard")
    if not sec:
        return R(MANUAL, LOW, ["'config system fortiguard' not present"])
    ev = [sec.evidence("protocol", "system fortiguard"),
          sec.evidence("port", "system fortiguard"),
          sec.evidence("auto-firmware-upgrade", "system fortiguard")]
    anycast = (sec.get("fortiguard-anycast") or "enable").lower()
    if anycast == "disable":
        ev.append(sec.evidence("fortiguard-anycast", "system fortiguard"))
        return R(WARN, MEDIUM, _ev(ev),
                 "Anycast is disabled, which pins updates to a fixed set of servers and is the "
                 "legacy path. Confirm this is required by an outbound filtering constraint.")
    return R(PASS, MEDIUM, _ev(ev))


# ═══════════════════════════════════════════════════════════════════════════
# Benchmark roll-up
# ═══════════════════════════════════════════════════════════════════════════
# The canonical benchmark names used by the existing Config Review Status
# reports. Each maps to the check IDs that decide it; the worst outcome wins,
# so one matrix can carry firewalls, switches and PAN-OS side by side.
# Layer-2 benchmarks resolve to N/A on a firewall rather than a false FAIL.

L2_ONLY = "__L2__"

BENCHMARK_MAP: List[Tuple[str, List[str]]] = [
    ("Telnet Disabled",                  ["FG-MGT-001"]),
    ("HTTP Disabled",                    ["FG-MGT-002"]),
    ("HTTPS Enabled",                    ["FG-MGT-003", "FG-MGT-006"]),
    ("SSH v2 Enabled",                   ["FG-MGT-004"]),
    ("AAA Authentication Configured",    ["FG-ADM-005"]),
    ("TACACS/RADIUS Configured",         ["FG-ADM-005", "FG-ADM-006"]),
    ("SNMP v1/v2 Disabled",              ["FG-SNM-001"]),
    ("Default SNMP Community Not Used",  ["FG-SNM-002"]),
    ("SNMP v3 Enabled",                  ["FG-SNM-003"]),
    ("Syslog Configured",                ["FG-LOG-001", "FG-LOG-002"]),
    ("NTP Configured",                   ["FG-LOG-005"]),
    ("Plaintext Passwords Not Used",     ["FG-ADM-008"]),
    ("DHCP Snooping Enabled",            [L2_ONLY]),
    ("ARP Inspection Enabled",           [L2_ONLY]),
    ("BPDU Guard Enabled",               [L2_ONLY]),
    ("Port Security Enabled",            [L2_ONLY]),
    # Firewall-specific benchmarks beyond the switch baseline
    ("Admin Trusted Hosts Enforced",     ["FG-MGT-010"]),
    ("Admin MFA Enforced",               ["FG-ADM-002"]),
    ("Password Policy Enforced",         ["FG-ADM-004"]),
    ("Idle Session Timeout Enforced",    ["FG-MGT-005"]),
    ("Mgmt Not Exposed to Untrusted",    ["FG-MGT-008"]),
    ("No Any/Any Accept Rules",          ["FG-POL-001"]),
    ("Security Profiles Applied",        ["FG-POL-002", "FG-POL-006"]),
    ("Policy Logging Enabled",           ["FG-LOG-003"]),
    ("Strong VPN Cryptography",          ["FG-VPN-002", "FG-VPN-003", "FG-VPN-004"]),
    ("SSL-VPN Hardened",                 ["FG-VPN-001"]),
    ("High Availability Configured",     ["FG-SYS-001"]),
]


def _worst(statuses: List[str]) -> str:
    for s in STATUS_ORDER:
        if s in statuses:
            return s
    return NA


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
    hostname: str
    model: str
    firmware: str
    findings: List[Finding] = field(default_factory=list)
    rows: List[BenchRow] = field(default_factory=list)
    note: str = ""
    stats: Dict[str, int] = field(default_factory=dict)

    def by_cid(self, cid: str) -> Optional[Finding]:
        return next((f for f in self.findings if f.cid == cid), None)

    def counts(self) -> Dict[str, int]:
        out = {PASS: 0, FAIL: 0, WARN: 0, MANUAL: 0, NA: 0}
        for f in self.findings:
            out[f.status] = out.get(f.status, 0) + 1
        return out

    def score(self) -> Optional[float]:
        """Severity-weighted compliance score. WARN counts as a half miss;
        MANUAL and N/A are excluded from both sides of the ratio.

        Returns None when no control could be assessed at all (unreadable or
        non-FortiOS file). Reporting 100% there would turn an unparsed file into
        a clean bill of health, which is the exact failure this tool exists to
        avoid."""
        earned = possible = 0.0
        for f in self.findings:
            if f.status in (NA, MANUAL):
                continue
            w = SEVERITY_WEIGHT.get(f.severity, 1)
            possible += w
            if f.status == PASS:
                earned += w
            elif f.status == WARN:
                earned += w * 0.5
        return 100.0 * earned / possible if possible else None

    def score_str(self) -> str:
        s = self.score()
        return "n/a" if s is None else f"{s:.1f}%"

    def worst_open(self) -> List[Finding]:
        return sorted(
            [f for f in self.findings if f.status in (FAIL, WARN)],
            key=lambda f: (SEVERITY_ORDER.index(f.severity), STATUS_ORDER.index(f.status)))


def _read(path: str) -> str:
    with open(path, "rb") as fh:
        data = fh.read()
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="ignore")


def _details(res: Result, limit: int = 1200) -> str:
    parts = list(res.evidence)
    if res.note:
        parts.append(res.note)
    txt = "\n".join(p for p in parts if p) or "-"
    if len(txt) > limit:
        txt = txt[:limit] + "…"
    return _clean(txt)


def audit_file(path: str) -> DeviceReport:
    cfg = FortiConfig(_read(path), path)

    unreadable = ""
    if not cfg.is_fortigate:
        unreadable = ("This file does not look like a FortiOS backup (no #config-version header "
                      "and no 'config system global' section).")
    elif cfg.active_lines < 10:
        unreadable = f"Only {cfg.active_lines} active configuration line(s) parsed — file appears truncated."

    rep = DeviceReport(file=os.path.basename(path), path=path, hostname=cfg.hostname,
                       model=cfg.model, firmware=cfg.firmware, note=unreadable)
    rep.stats = {
        "active_lines": cfg.active_lines,
        "sections": len(cfg.index),
        "policies": len(cfg.entries("firewall policy")),
        "interfaces": len(cfg.entries("system interface")),
        "admins": len(cfg.entries("system admin")),
        "ipsec_tunnels": len(cfg.entries("vpn ipsec phase1-interface")),
        "parse_warnings": len(cfg.parse_errors),
    }

    for chk in CHECKS:
        if unreadable:
            res = R(NA, LOW, [unreadable])
        else:
            try:
                res = chk.func(cfg)
            except Exception as exc:                      # a broken check must not sink the run
                res = R(MANUAL, LOW,
                        [f"Check raised {type(exc).__name__}: {exc} — review this control manually"])
        rep.findings.append(Finding(
            file=rep.file, hostname=rep.hostname, model=rep.model, firmware=rep.firmware,
            cid=chk.cid, title=chk.title, category=chk.category, severity=chk.severity,
            status=res.status, confidence=res.confidence, evidence=_details(res),
            remediation=chk.remediation, reference=chk.reference))

    # Benchmark roll-up
    for name, cids in BENCHMARK_MAP:
        if cids == [L2_ONLY]:
            rep.rows.append(BenchRow(name, NA, HIGH,
                                     "Layer 2 switch control — not applicable to a firewall"))
            continue
        found = [rep.by_cid(c) for c in cids]
        found = [f for f in found if f]
        if not found:
            rep.rows.append(BenchRow(name, NA, LOW, "No mapped check produced a result"))
            continue
        status = _worst([f.status for f in found])
        driver = next((f for f in found if f.status == status), found[0])
        conf = LOW if unreadable else driver.confidence
        detail = f"[{driver.cid}] {driver.title}\n{driver.evidence}"
        rep.rows.append(BenchRow(name, status, conf, _clean(detail)))
    return rep


# ═══════════════════════════════════════════════════════════════════════════
# Console output
# ═══════════════════════════════════════════════════════════════════════════

def print_summary(reports: List[DeviceReport], color: bool = True):
    for rep in reports:
        c = rep.counts()
        print()
        print("═" * 100)
        print(f" {rep.hostname}   ({rep.model}, {rep.firmware})")
        print(f" {rep.file}")
        print("═" * 100)
        if rep.note:
            print(f" [!] {rep.note}\n")
        s = rep.stats
        print(f" Parsed: {s['active_lines']:,} active lines · {s['sections']} sections · "
              f"{s['policies']} policies · {s['interfaces']} interfaces · "
              f"{s['admins']} admins · {s['ipsec_tunnels']} IPsec tunnels")
        print(f" Score:  {rep.score_str()}   "
              f"{_color('PASS ' + str(c[PASS]), PASS, color)}  "
              f"{_color('FAIL ' + str(c[FAIL]), FAIL, color)}  "
              f"{_color('WARN ' + str(c[WARN]), WARN, color)}  "
              f"{_color('MANUAL ' + str(c[MANUAL]), MANUAL, color)}  "
              f"{_color('N/A ' + str(c[NA]), NA, color)}")
        print("─" * 100)
        print(f" {'ID':<12}{'Sev':<10}{'Status':<9}{'Conf':<7}Control")
        print("─" * 100)
        last_cat = None
        for f in rep.findings:
            if f.category != last_cat:
                print(f"\n {f.category}")
                last_cat = f.category
            print(f" {f.cid:<12}{f.severity:<10}"
                  f"{_color(f.status.ljust(9), f.status, color)}{f.confidence:<7}{f.title}")
        print("─" * 100)


def print_detail(rep: DeviceReport, category: Optional[str] = None,
                 only_issues: bool = True, color: bool = True):
    print()
    print("═" * 100)
    print(f" Findings detail — {rep.hostname}")
    print("═" * 100)
    shown = 0
    for f in rep.findings:
        if category and category.lower() not in f.category.lower():
            continue
        if only_issues and f.status not in (FAIL, WARN, MANUAL):
            continue
        shown += 1
        print(f"\n [{f.cid}] {f.title}")
        print(f"   Category   : {f.category}")
        print(f"   Severity   : {f.severity}    Status: {_color(f.status, f.status, color)}"
              f"    Confidence: {f.confidence}")
        print(f"   Reference  : {f.reference}")
        print("   Evidence   :")
        for line in f.evidence.splitlines():
            print(f"       {line}")
        print(f"   Remediation: {f.remediation}")
    if not shown:
        print("\n No findings match that filter.")
    print()


def print_matrix(reports: List[DeviceReport], color: bool = True):
    names = [n for n, _ in BENCHMARK_MAP]
    wide = max(len(n) for n in names) + 2
    colw = [max(14, min(26, len(r.hostname) + 2)) for r in reports]
    total = wide + sum(colw)
    print("\n" + "═" * total)
    print(" Firewall Configuration Review — Benchmark Status")
    print("═" * total)
    print(" " + "Benchmark".ljust(wide - 1) +
          "".join(r.hostname[:w - 2].center(w) for r, w in zip(reports, colw)))
    print(" " + "".ljust(wide - 1) +
          "".join(r.model[:w - 2].center(w) for r, w in zip(reports, colw)))
    print(" " + "─" * (total - 2))
    for name in names:
        line = " " + name.ljust(wide - 1)
        for rep, w in zip(reports, colw):
            row = next((x for x in rep.rows if x.benchmark == name), None)
            st = row.status if row else NA
            line += _color(st.center(w), st, color)
        print(line)
    print(" " + "─" * (total - 2))
    line = " " + "Compliance score".ljust(wide - 1)
    for rep, w in zip(reports, colw):
        line += rep.score_str().center(w)
    print(line)
    print("═" * total)


# ═══════════════════════════════════════════════════════════════════════════
# Excel export
# ═══════════════════════════════════════════════════════════════════════════

NAVY = "FF1F4E79"
BLUE_SUB = "FF2E75B6"
GREEN_PASS = "FFC6EFCE"
RED_FAIL = "FFFFC7CE"
AMBER_WARN = "FFFFF2CC"
CYAN_MANUAL = "FFDDEBF7"
GREY_NA = "FFEDEDED"
ALT_ROW = "FFF7FAFD"

STATUS_FILL = {PASS: GREEN_PASS, FAIL: RED_FAIL, WARN: AMBER_WARN,
               MANUAL: CYAN_MANUAL, NA: GREY_NA}
STATUS_FONT = {PASS: "FF276221", FAIL: "FF9C0006", WARN: "FF7F6000",
               MANUAL: "FF1F4E79", NA: "FF808080"}
SEV_FILL = {"CRITICAL": "FFFFC7CE", "HIGH": "FFFCE4D6", "MEDIUM": "FFFFF2CC",
            "LOW": "FFE2EFDA", "INFO": "FFEDEDED"}


def _safe_sheet(name: str, used: set) -> str:
    base = re.sub(r"[\\/*?\[\]:]+", "_", name)[:31] or "Sheet"
    out, n = base, 1
    while out.lower() in used:
        n += 1
        suffix = f"~{n}"
        out = base[:31 - len(suffix)] + suffix
    used.add(out.lower())
    return out


def export_excel(reports: List[DeviceReport], path: str) -> str:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    thin = Side(style="thin", color="FFBFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    hdr_font = Font(bold=True, color="FFFFFFFF", name="Arial", size=10)
    hdr_fill = PatternFill("solid", fgColor=NAVY)
    sub_fill = PatternFill("solid", fgColor=BLUE_SUB)
    body = Font(name="Arial", size=10)
    bold = Font(name="Arial", size=10, bold=True)
    title_font = Font(name="Arial", size=14, bold=True, color=NAVY)
    wrap = Alignment(wrap_text=True, vertical="top")
    centre = Alignment(horizontal="center", vertical="center")

    def cell(ws, r, c, v, font=None, fill=None, align=None, bd=True):
        x = ws.cell(row=r, column=c, value=_clean(v) if isinstance(v, str) else v)
        x.font = font or body
        if fill:
            x.fill = fill
        if align:
            x.alignment = align
        if bd:
            x.border = border
        return x

    wb = Workbook()
    used = set()

    # ── Sheet 1: Benchmark status matrix ───────────────────────────────────
    ws = wb.active
    ws.title = _safe_sheet("Config Review Status", used)
    ws["A1"] = "Firewall Configuration Review — Benchmark Status"
    ws["A1"].font = title_font
    ws["A2"] = f"Generated {_dt.datetime.now():%Y-%m-%d %H:%M} · fortiaudit.py v{__version__}"
    ws["A2"].font = Font(name="Arial", size=9, italic=True, color="FF808080")

    r = 4
    headers = ["Benchmark"] + [f"{x.hostname}" for x in reports]
    for c, h in enumerate(headers, 1):
        cell(ws, r, c, h, hdr_font, hdr_fill, centre)
    r += 1
    for c, rep in enumerate(reports, 2):
        cell(ws, r, c, f"{rep.model}\n{rep.firmware}",
             Font(name="Arial", size=9, color="FFFFFFFF"), sub_fill, centre)
    cell(ws, r, 1, "Device", Font(name="Arial", size=9, bold=True, color="FFFFFFFF"), sub_fill, centre)

    r += 1
    for name, _ in BENCHMARK_MAP:
        cell(ws, r, 1, name, body, None, wrap)
        for c, rep in enumerate(reports, 2):
            row = next((x for x in rep.rows if x.benchmark == name), None)
            st = row.status if row else NA
            x = cell(ws, r, c, st, Font(name="Arial", size=10, bold=True, color=STATUS_FONT[st]),
                     PatternFill("solid", fgColor=STATUS_FILL[st]), centre)
            if row and row.details:
                x.comment = None
        r += 1

    cell(ws, r, 1, "Compliance score", bold, PatternFill("solid", fgColor=ALT_ROW), wrap)
    for c, rep in enumerate(reports, 2):
        cell(ws, r, c, rep.score_str(), bold, PatternFill("solid", fgColor=ALT_ROW), centre)
    ws.column_dimensions["A"].width = 36
    for c in range(2, len(reports) + 2):
        ws.column_dimensions[get_column_letter(c)].width = 22
    ws.freeze_panes = "B6"

    # ── Sheet 2: All findings ──────────────────────────────────────────────
    ws2 = wb.create_sheet(_safe_sheet("Findings", used))
    cols = ["Device", "ID", "Category", "Control", "Severity", "Status", "Confidence",
            "Evidence", "Remediation", "Reference"]
    widths = [20, 12, 22, 40, 11, 10, 11, 70, 55, 38]
    for c, (h, w) in enumerate(zip(cols, widths), 1):
        cell(ws2, 1, c, h, hdr_font, hdr_fill, centre)
        ws2.column_dimensions[get_column_letter(c)].width = w
    r = 2
    for rep in reports:
        for f in rep.findings:
            alt = PatternFill("solid", fgColor=ALT_ROW) if r % 2 == 0 else None
            cell(ws2, r, 1, rep.hostname, body, alt, wrap)
            cell(ws2, r, 2, f.cid, body, alt, wrap)
            cell(ws2, r, 3, f.category, body, alt, wrap)
            cell(ws2, r, 4, f.title, body, alt, wrap)
            cell(ws2, r, 5, f.severity, bold,
                 PatternFill("solid", fgColor=SEV_FILL.get(f.severity, GREY_NA)), centre)
            cell(ws2, r, 6, f.status, Font(name="Arial", size=10, bold=True,
                                           color=STATUS_FONT[f.status]),
                 PatternFill("solid", fgColor=STATUS_FILL[f.status]), centre)
            cell(ws2, r, 7, f.confidence, body, alt, centre)
            cell(ws2, r, 8, f.evidence, body, alt, wrap)
            cell(ws2, r, 9, f.remediation, body, alt, wrap)
            cell(ws2, r, 10, f.reference, body, alt, wrap)
            ws2.row_dimensions[r].height = 58
            r += 1
    ws2.freeze_panes = "A2"
    ws2.auto_filter.ref = f"A1:J{max(r - 1, 1)}"

    # ── Sheet 3: Remediation plan (open items, worst first) ────────────────
    ws3 = wb.create_sheet(_safe_sheet("Remediation Plan", used))
    cols3 = ["Priority", "Device", "ID", "Severity", "Status", "Finding", "Remediation", "Owner", "Target date"]
    widths3 = [10, 20, 12, 11, 10, 44, 62, 18, 14]
    for c, (h, w) in enumerate(zip(cols3, widths3), 1):
        cell(ws3, 1, c, h, hdr_font, hdr_fill, centre)
        ws3.column_dimensions[get_column_letter(c)].width = w
    r, pri = 2, 1
    for rep in reports:
        for f in rep.worst_open():
            cell(ws3, r, 1, pri, body, None, centre)
            cell(ws3, r, 2, rep.hostname, body, None, wrap)
            cell(ws3, r, 3, f.cid, body, None, wrap)
            cell(ws3, r, 4, f.severity, bold,
                 PatternFill("solid", fgColor=SEV_FILL.get(f.severity, GREY_NA)), centre)
            cell(ws3, r, 5, f.status, Font(name="Arial", size=10, bold=True,
                                           color=STATUS_FONT[f.status]),
                 PatternFill("solid", fgColor=STATUS_FILL[f.status]), centre)
            cell(ws3, r, 6, f.title, body, None, wrap)
            cell(ws3, r, 7, f.remediation, body, None, wrap)
            cell(ws3, r, 8, "", body, PatternFill("solid", fgColor="FFFFFFCC"), wrap)
            cell(ws3, r, 9, "", body, PatternFill("solid", fgColor="FFFFFFCC"), wrap)
            ws3.row_dimensions[r].height = 44
            r += 1
            pri += 1
    cell(ws3, r + 1, 1, "Owner and target date are left blank for the reviewing team to complete.",
         Font(name="Arial", size=9, italic=True, color="FF808080"), None, None, bd=False)
    ws3.freeze_panes = "A2"

    # ── Sheet 4: Device inventory ──────────────────────────────────────────
    ws4 = wb.create_sheet(_safe_sheet("Device Inventory", used))
    inv = ["Hostname", "Model", "Firmware", "Source file", "Active lines", "Sections",
           "Policies", "Interfaces", "Admins", "IPsec tunnels", "Score", "PASS", "FAIL",
           "WARN", "MANUAL", "N/A", "Parse warnings"]
    for c, h in enumerate(inv, 1):
        cell(ws4, 1, c, h, hdr_font, hdr_fill, centre)
        ws4.column_dimensions[get_column_letter(c)].width = max(12, min(30, len(h) + 6))
    for i, rep in enumerate(reports, 2):
        cnt = rep.counts()
        s = rep.stats
        vals = [rep.hostname, rep.model, rep.firmware, rep.file, s["active_lines"], s["sections"],
                s["policies"], s["interfaces"], s["admins"], s["ipsec_tunnels"],
                rep.score_str(), cnt[PASS], cnt[FAIL], cnt[WARN], cnt[MANUAL], cnt[NA],
                s["parse_warnings"]]
        for c, v in enumerate(vals, 1):
            cell(ws4, i, c, v, body, None, centre if c > 4 else wrap)
    ws4.freeze_panes = "A2"

    wb.save(path)
    return path


# ═══════════════════════════════════════════════════════════════════════════
# Word export
# ═══════════════════════════════════════════════════════════════════════════

def export_word(reports: List[DeviceReport], path: str) -> str:
    from docx import Document
    from docx.shared import Pt, RGBColor, Inches
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    def shade(cell_, hexcolor):
        tcPr = cell_._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:fill"), hexcolor)
        tcPr.append(shd)

    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Arial"
    style.font.size = Pt(10)

    doc.add_heading("Firewall Configuration Review", level=0)
    p = doc.add_paragraph()
    run = p.add_run(f"Generated {_dt.datetime.now():%d %B %Y %H:%M} · fortiaudit.py v{__version__}")
    run.italic = True
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x80, 0x80, 0x80)

    for rep in reports:
        cnt = rep.counts()
        doc.add_heading(f"{rep.hostname}", level=1)
        doc.add_paragraph(f"{rep.model} · {rep.firmware} · source file {rep.file}")
        doc.add_paragraph(
            f"Compliance score {rep.score_str()}. "
            f"{cnt[PASS]} controls passed, {cnt[FAIL]} failed, {cnt[WARN]} raised a warning, "
            f"{cnt[MANUAL]} require manual verification and {cnt[NA]} are not applicable.")
        if rep.note:
            doc.add_paragraph(rep.note)

        doc.add_heading("Benchmark status", level=2)
        t = doc.add_table(rows=1, cols=3)
        t.style = "Table Grid"
        for i, h in enumerate(("Benchmark", "Status", "Confidence")):
            c = t.rows[0].cells[i]
            c.text = h
            c.paragraphs[0].runs[0].bold = True
            shade(c, "1F4E79")
            c.paragraphs[0].runs[0].font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        for row in rep.rows:
            cells = t.add_row().cells
            cells[0].text = row.benchmark
            cells[1].text = row.status
            cells[2].text = row.confidence
            shade(cells[1], STATUS_FILL[row.status][2:])

        doc.add_heading("Findings requiring action", level=2)
        open_items = rep.worst_open()
        if not open_items:
            doc.add_paragraph("No failed or warning controls.")
        for f in open_items:
            doc.add_heading(f"[{f.cid}] {f.title}", level=3)
            meta = doc.add_paragraph()
            meta.add_run(f"{f.category} · Severity {f.severity} · {f.status} · "
                         f"Confidence {f.confidence}").italic = True
            doc.add_paragraph(f.evidence)
            rp = doc.add_paragraph()
            rp.add_run("Remediation: ").bold = True
            rp.add_run(f.remediation)
            ref = doc.add_paragraph()
            ref.add_run("Reference: ").bold = True
            ref.add_run(f.reference)
        doc.add_page_break()

    doc.save(path)
    return path


# ═══════════════════════════════════════════════════════════════════════════
# JSON / CSV export
# ═══════════════════════════════════════════════════════════════════════════

def export_json(reports: List[DeviceReport], path: str) -> str:
    payload = {
        "tool": "fortiaudit.py",
        "version": __version__,
        "generated": _dt.datetime.now().isoformat(timespec="seconds"),
        "devices": [{
            "hostname": r.hostname, "model": r.model, "firmware": r.firmware,
            "file": r.file, "note": r.note, "stats": r.stats,
            "score": None if r.score() is None else round(r.score(), 2), "counts": r.counts(),
            "benchmarks": [asdict(b) for b in r.rows],
            "findings": [f.as_dict() for f in r.findings],
        } for r in reports],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return path


def export_csv(reports: List[DeviceReport], path: str) -> str:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["device", "model", "firmware", "file", "cid", "category", "control",
                    "severity", "status", "confidence", "evidence", "remediation", "reference"])
        for rep in reports:
            for f in rep.findings:
                w.writerow([rep.hostname, rep.model, rep.firmware, rep.file, f.cid, f.category,
                            f.title, f.severity, f.status, f.confidence,
                            f.evidence.replace("\n", " | "), f.remediation, f.reference])
    return path


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

def collect_files(directory: Optional[str], explicit: Sequence[str], recurse: bool) -> List[str]:
    out: List[str] = []
    for f in explicit:
        if os.path.isfile(f):
            out.append(f)
        else:
            print(f"[!] Not found: {f}")
    if directory:
        if not os.path.isdir(directory):
            print(f"[!] Not a directory: {directory}")
        elif recurse:
            for root, _, files in os.walk(directory):
                out += [os.path.join(root, f) for f in files
                        if os.path.splitext(f)[1].lower() in CONFIG_EXTS]
        else:
            out += [os.path.join(directory, f) for f in sorted(os.listdir(directory))
                    if os.path.splitext(f)[1].lower() in CONFIG_EXTS
                    and os.path.isfile(os.path.join(directory, f))]
    seen, uniq = set(), []
    for p in out:
        rp = os.path.realpath(p)
        if rp not in seen:
            seen.add(rp)
            uniq.append(p)
    return uniq


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="FortiGate/FortiOS configuration security audit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python fortiaudit.py -f Firewall_Conf.txt\n"
               "  python fortiaudit.py -d Configs -r --formats xlsx docx json\n"
               "  python fortiaudit.py -f fw.txt --detail --category \"Firewall Policy\"\n"
               "  python fortiaudit.py -d Configs --fail-on HIGH\n")
    ap.add_argument("-f", "--files", nargs="*", default=[], help="explicit config file paths")
    ap.add_argument("-d", "--config-dir", default=None,
                    help="directory of configs (default: ./Configs when no -f given)")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse sub-directories")
    ap.add_argument("-o", "--out-dir", default=".", help="output directory for reports")
    ap.add_argument("-n", "--name", default="Firewall_Config_Review",
                    help="base filename for reports")
    ap.add_argument("--formats", nargs="*", default=[],
                    choices=["xlsx", "docx", "json", "csv"],
                    help="report formats to write (default: none, console only)")
    ap.add_argument("--no-timestamp", action="store_true",
                    help="omit the timestamp suffix from report filenames")
    ap.add_argument("--detail", action="store_true",
                    help="print full evidence and remediation for open findings")
    ap.add_argument("--all", action="store_true",
                    help="with --detail, include passing controls too")
    ap.add_argument("--category", default=None,
                    help="restrict --detail output to one category (substring match)")
    ap.add_argument("--matrix", action="store_true",
                    help="print the cross-device benchmark matrix")
    ap.add_argument("--fail-on", default=None,
                    choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                    help="exit non-zero if any FAIL at or above this severity (CI gate)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    ap.add_argument("--quiet", action="store_true", help="suppress console output")
    args = ap.parse_args(argv)
    if not args.quiet:
        print("n!rjh@rgotdatdope")
    return run(args)


def run(args):

    directory = args.config_dir
    if directory is None and not args.files:
        directory = "Configs"
    targets = collect_files(directory, args.files, args.recursive)
    if not targets:
        print("[!] No configuration files found. Use -d <dir> or -f <file ...>.")
        return 2

    color = not args.no_color and sys.stdout.isatty()
    reports: List[DeviceReport] = []
    for index, p in enumerate(targets, 1):
        if not args.quiet:
            print(f"[{index}/{len(targets)}] Auditing {p}", flush=True)
        try:
            reports.append(audit_file(p))
        except Exception as exc:
            print(f"[!] Failed to audit {p}: {type(exc).__name__}: {exc}")
    if not reports:
        return 2

    if not args.quiet:
        print_summary(reports, color)
        if args.matrix or len(reports) > 1:
            print_matrix(reports, color)
        if args.detail:
            for rep in reports:
                print_detail(rep, args.category, only_issues=not args.all, color=color)

    written = []
    if args.formats:
        os.makedirs(args.out_dir, exist_ok=True)
        stamp = "" if args.no_timestamp else "_" + _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        for fmt in args.formats:
            target = os.path.join(args.out_dir, f"{args.name}{stamp}.{fmt}")
            if not args.quiet:
                print(f"Writing {fmt.upper()} report to {target}", flush=True)
            try:
                if fmt == "xlsx":
                    written.append(export_excel(reports, target))
                elif fmt == "docx":
                    written.append(export_word(reports, target))
                elif fmt == "json":
                    written.append(export_json(reports, target))
                elif fmt == "csv":
                    written.append(export_csv(reports, target))
            except ImportError as exc:
                print(f"[!] {fmt} export needs an extra package: {exc}")
            except Exception as exc:
                print(f"[!] Could not write {fmt}: {type(exc).__name__}: {exc}")

    if not args.quiet:
        tot = {PASS: 0, FAIL: 0, WARN: 0, MANUAL: 0, NA: 0}
        for rep in reports:
            for k, v in rep.counts().items():
                tot[k] = tot.get(k, 0) + v
        print(f"\n Devices audited: {len(reports)}   Controls per device: {len(CHECKS)}")
        print(f" PASS {tot[PASS]}  FAIL {tot[FAIL]}  WARN {tot[WARN]}  "
              f"MANUAL {tot[MANUAL]}  N/A {tot[NA]}")
        soft = sum(1 for r in reports for f in r.findings
                   if f.confidence in (LOW, MEDIUM) and f.status not in (NA,))
        print(f" Results resting on a default or needing live verification: {soft}")
        for w in written:
            print(f" Report written: {w}")
        print()

    if len(written) != len(args.formats) or len(reports) != len(targets):
        return 2
    if args.fail_on:
        cut = SEVERITY_ORDER.index(args.fail_on)
        breaches = [f for r in reports for f in r.findings
                    if f.status == FAIL and SEVERITY_ORDER.index(f.severity) <= cut]
        if breaches:
            if not args.quiet:
                print(f" [gate] {len(breaches)} FAIL finding(s) at or above {args.fail_on}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
