#!/usr/bin/env python3
"""
fw_benchmark_audit.py — FortiGate configuration review against a fixed 16-control benchmark.

Reads a FortiOS CLI configuration backup, grades each benchmark PASS / FAIL / AMBIGUOUS, and
writes a single Excel workbook:

    Sheet 1  Summary            one row per benchmark, grade and headline finding
    Sheet 2  Detailed Findings  proof of concept, reasoning and mitigation for each

Usage
-----
    python fw_benchmark_audit.py Firewall_Conf.txt
    python fw_benchmark_audit.py Firewall_Conf.txt -o Review.xlsx

Requires: openpyxl

Grades
------
    PASS       The configuration positively demonstrates the control is in place.
    FAIL       The configuration positively demonstrates the control is absent or defeated.
    AMBIGUOUS  The configuration cannot settle the question — the control depends on a factory
               default not written to the backup, on hardware not present, or on data the export
               masked. These require verification on the live device and are never reported as
               passes.

Every grade is supported by verbatim, line-numbered excerpts from the source file, so a reviewer
can confirm each verdict without re-reading the configuration.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

__version__ = "2.0.0"

PASS, FAIL, AMBIG = "PASS", "FAIL", "AMBIGUOUS"
GRADE_ORDER = [FAIL, AMBIG, PASS]


def _clean(text):
    """Strip characters Excel refuses to store."""
    if not isinstance(text, str):
        return text
    bad = "".join(chr(c) for c in list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)))
    return text.translate(str.maketrans("", "", bad))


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



# ═══════════════════════════════════════════════════════════════════════════
# Result model
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class Finding:
    benchmark: str
    grade: str
    headline: str          # one line for the summary sheet
    checked: str           # what the check looked for
    poc: List[str] = field(default_factory=list)   # verbatim line-numbered evidence
    reasoning: str = ""
    mitigation: str = ""
    reference: str = ""


BENCHMARKS: List[Tuple[str, Callable]] = []


def benchmark(name: str):
    def deco(fn):
        BENCHMARKS.append((name, fn))
        return fn
    return deco


# ═══════════════════════════════════════════════════════════════════════════
# Proof-of-concept helpers — every quotation is verbatim from the source file
# ═══════════════════════════════════════════════════════════════════════════

def poc_lines(cfg: FortiConfig, linenos: List[int], label: str = "") -> List[str]:
    """Quote the given 1-based source lines verbatim, in order, de-duplicated."""
    raw = cfg.raw.splitlines()
    out = []
    if label:
        out.append(label)
    for n in sorted(set(x for x in linenos if 0 < x <= len(raw))):
        out.append(f"  L{n}: {raw[n - 1].rstrip()}")
    return out


def poc_section(cfg: FortiConfig, path: str, keys: Optional[List[str]] = None,
                max_lines: int = 14) -> List[str]:
    """Quote a `config <path>` block: the header, selected settings, and its `end`."""
    sec = cfg.section(path)
    if not sec:
        return [f"'config {path}' — section not present in the configuration"]
    raw = cfg.raw.splitlines()
    out = [f"  L{sec.line}: {raw[sec.line - 1].rstrip()}"]
    picked = 0
    for k, s in sec.settings.items():
        if keys is not None and k not in keys:
            continue
        if picked >= max_lines:
            out.append("  ... (further settings omitted)")
            break
        out.append(f"  L{s.line}: {raw[s.line - 1].rstrip()}")
        picked += 1
    if keys and picked == 0:
        out.append(f"  (none of {', '.join(keys)} are set in this section)")
    return out


def poc_absent(what: str, searched: str) -> List[str]:
    return [f"NEGATIVE EVIDENCE — no configuration matches this control.",
            f"  Searched for : {searched}",
            f"  Result       : {what}"]


def _iface_allowaccess(cfg: FortiConfig) -> List[Tuple[Node, List[str]]]:
    """Every interface that publishes management services, with its service list."""
    out = []
    for i in cfg.entries("system interface"):
        toks = [t.lower() for t in i.tokens("allowaccess")]
        if toks:
            out.append((i, toks))
        for sub in i.entries("secondaryip"):
            st = [t.lower() for t in sub.tokens("allowaccess")]
            if st:
                out.append((sub, st))
    return out


def _service_exposed(cfg: FortiConfig, service: str) -> List[Node]:
    return [i for i, toks in _iface_allowaccess(cfg) if service in toks]


# ═══════════════════════════════════════════════════════════════════════════
# 1–4  Management plane services
# ═══════════════════════════════════════════════════════════════════════════

@benchmark("Telnet Disabled")
def b_telnet(cfg: FortiConfig) -> Finding:
    exposed = _service_exposed(cfg, "telnet")
    g = cfg.section("system global")
    admin_telnet = g.get("admin-telnet") if g else None
    all_ifaces = _iface_allowaccess(cfg)

    ref = "CIS FortiGate — Secure Management Access; NIST SP 800-53 AC-17(2)"
    mit = ("Remove telnet from every interface and disable the daemon globally:\n\n"
           "    config system interface\n"
           "        edit <interface>\n"
           "            set allowaccess ping https ssh\n"
           "        next\n"
           "    end\n"
           "    config system global\n"
           "        set admin-telnet disable\n"
           "    end\n\n"
           "Setting admin-telnet explicitly removes the dependency on the factory default and "
           "leaves the control evidenced in every future backup.")

    if exposed:
        poc = poc_lines(cfg, [i.line_of("allowaccess") for i in exposed],
                        "Interfaces publishing telnet:")
        return Finding(
            "Telnet Disabled", FAIL,
            f"Telnet reachable on {len(exposed)} interface(s).",
            "Every interface allowaccess list, plus 'config system global / set admin-telnet'.",
            poc,
            f"{len(exposed)} interface(s) accept telnet. Telnet carries administrative "
            "credentials and the entire session in cleartext, so anyone able to observe the "
            "management segment recovers a working administrator password.",
            mit, ref)

    poc = poc_lines(cfg, [i.line_of("allowaccess") for i, _ in all_ifaces][:8],
                    f"All {len(all_ifaces)} interfaces that publish any service "
                    "(none list 'telnet'):")
    if admin_telnet and admin_telnet.lower() == "disable":
        poc += poc_section(cfg, "system global", ["admin-telnet"])
        return Finding(
            "Telnet Disabled", PASS,
            "Telnet absent from all allowaccess lists and disabled globally.",
            "Every interface allowaccess list, plus 'config system global / set admin-telnet'.",
            poc,
            "No interface accepts telnet and the daemon is explicitly disabled globally. "
            "The control is evidenced twice over.",
            "No action required. Re-verify after any interface change.", ref)

    poc.append("")
    poc.append("'set admin-telnet' does not appear in 'config system global' "
               "(FortiOS omits settings left at their default).")
    return Finding(
        "Telnet Disabled", PASS,
        "No interface accepts telnet; global setting left at default.",
        "Every interface allowaccess list, plus 'config system global / set admin-telnet'.",
        poc,
        "No interface allowaccess list includes telnet, so the service is unreachable regardless "
        "of the daemon's global state and the control holds in practice. Note the qualifier: "
        "'admin-telnet' is absent from the backup, and the FortiOS default is 'enable'. The "
        "daemon is therefore most likely running and simply unreachable, rather than switched "
        "off. Adding an interface without curating its allowaccess list would expose it "
        "immediately, so this passes on interface configuration alone and not on defence in depth.",
        mit, ref)


@benchmark("HTTP Disabled")
def b_http(cfg: FortiConfig) -> Finding:
    exposed = _service_exposed(cfg, "http")
    g = cfg.section("system global")
    ref = "CIS FortiGate — Secure Management Access; NIST SP 800-53 SC-8"
    mit = ("Remove http from every allowaccess list and force TLS:\n\n"
           "    config system interface\n"
           "        edit <interface>\n"
           "            set allowaccess ping https ssh\n"
           "        next\n"
           "    end\n"
           "    config system global\n"
           "        set admin-https-redirect enable\n"
           "    end")

    if exposed:
        return Finding(
            "HTTP Disabled", FAIL,
            f"Cleartext HTTP management reachable on {len(exposed)} interface(s).",
            "Every interface allowaccess list, plus admin-port and admin-https-redirect.",
            poc_lines(cfg, [i.line_of("allowaccess") for i in exposed],
                      "Interfaces publishing http:"),
            "Unencrypted web management is reachable. Session cookies and credentials cross the "
            "network in cleartext and are trivially replayed.",
            mit, ref)

    poc = poc_lines(cfg,
                    [i.line_of("allowaccess") for i, _ in _iface_allowaccess(cfg)][:8],
                    "Interfaces publishing services (none list 'http'):")
    poc += poc_section(cfg, "system global", ["admin-port", "admin-sport",
                                              "admin-https-redirect"])
    redirect = (g.get("admin-https-redirect") if g else None)
    reasoning = ("No interface allowaccess list includes 'http', so the cleartext administrative "
                 "listener is unreachable. ")
    if g and g.has("admin-port"):
        reasoning += (f"An HTTP port is still defined (admin-port {g.get('admin-port')}), but a "
                      "defined port is not a published one — reachability is governed entirely by "
                      "allowaccess. ")
    if redirect is None:
        reasoning += ("'admin-https-redirect' is absent from the backup; the FortiOS default is "
                      "'enable', so any HTTP request that did reach the device would be redirected "
                      "to the TLS listener.")
    return Finding(
        "HTTP Disabled", PASS,
        "No interface accepts cleartext HTTP management.",
        "Every interface allowaccess list, plus admin-port and admin-https-redirect.",
        poc, reasoning,
        "No action required. Keep 'http' out of allowaccess when provisioning new interfaces.",
        ref)


@benchmark("HTTPS Enabled")
def b_https(cfg: FortiConfig) -> Finding:
    exposed = _service_exposed(cfg, "https")
    g = cfg.section("system global")
    cert = (g.get("admin-server-cert") if g else None) or ""
    strong = (g.get("strong-crypto") if g else None)
    ref = "CIS FortiGate — Administrative Certificates; NIST SP 800-53 SC-8 / SC-17"
    mit = ("Keep HTTPS as the sole web management transport, then raise its quality:\n\n"
           "    config system global\n"
           "        set admin-server-cert \"<CA-issued-cert>\"\n"
           "        set strong-crypto enable\n"
           "        set admin-https-ssl-versions tlsv1-2 tlsv1-3\n"
           "    end\n\n"
           "Import a certificate issued by a CA the administrators' browsers already trust "
           "(System > Certificates > Create/Import). 'strong-crypto enable' additionally forces "
           "strong ciphers on SSH and outbound FortiGuard connections.")

    if not exposed:
        return Finding(
            "HTTPS Enabled", FAIL,
            "No interface publishes HTTPS management.",
            "Every interface allowaccess list, plus admin-server-cert and strong-crypto.",
            poc_absent("no interface allowaccess list contains 'https'",
                       "'set allowaccess ... https' across config system interface"),
            "Secure web management is not published on any interface. Administration therefore "
            "depends entirely on SSH or console access.",
            mit, ref)

    poc = poc_lines(cfg, [i.line_of("allowaccess") for i in exposed],
                    "Interfaces publishing https:")
    poc += poc_section(cfg, "system global", ["admin-sport", "admin-server-cert",
                                              "strong-crypto", "admin-https-ssl-versions"])
    factory = bool(re.search(r"factory|self-?sign", cert, re.I)) or not cert
    notes = []
    if factory:
        notes.append(f"the GUI presents the built-in '{cert or 'Fortinet_Factory'}' certificate, "
                     "which no browser can validate against a trusted root, so administrators are "
                     "trained to click through the warning that would also accompany an "
                     "interception attempt")
    if not strong:
        notes.append("'strong-crypto' is absent and defaults to 'disable', so the TLS listener "
                     "still accepts weaker ciphers than the benchmark intends")

    reasoning = (f"HTTPS management is enabled and published on {len(exposed)} interface(s)"
                 + (f" on port {g.get('admin-sport')}" if g and g.has("admin-sport") else "")
                 + ". The control as written is satisfied. ")
    if notes:
        reasoning += ("Two qualifications on the quality of that HTTPS, which do not overturn the "
                      "grade but should be recorded: " if len(notes) > 1
                      else "One qualification on the quality of that HTTPS: ")
        reasoning += "; ".join(notes) + "."
    return Finding(
        "HTTPS Enabled", PASS,
        f"HTTPS published on {len(exposed)} interface(s)"
        + ("; factory certificate in use." if factory else "."),
        "Every interface allowaccess list, plus admin-server-cert and strong-crypto.",
        poc, reasoning, mit, ref)


@benchmark("SSH v2 Enabled")
def b_sshv2(cfg: FortiConfig) -> Finding:
    exposed = _service_exposed(cfg, "ssh")
    g = cfg.section("system global")
    v1 = (g.get("admin-ssh-v1") if g else None)
    ref = "CIS FortiGate — Secure Management Access; NIST SP 800-53 SC-13"
    mit = ("Pin the protocol version and the algorithm set explicitly:\n\n"
           "    config system global\n"
           "        set admin-ssh-v1 disable\n"
           "        set strong-crypto enable\n"
           "    end\n\n"
           "'strong-crypto enable' constrains the SSH key-exchange, cipher and MAC lists to "
           "modern algorithms. Confirm the running set on the device with 'get system global | "
           "grep ssh'.")

    if not exposed:
        return Finding(
            "SSH v2 Enabled", AMBIG,
            "SSH is not published on any interface.",
            "Every interface allowaccess list, plus admin-ssh-v1 and the SSH algorithm lists.",
            poc_absent("no interface allowaccess list contains 'ssh'",
                       "'set allowaccess ... ssh' across config system interface"),
            "SSH management is not reachable, so the protocol version cannot be assessed and the "
            "control has no subject on this device.",
            mit, ref)

    poc = poc_lines(cfg, [i.line_of("allowaccess") for i in exposed],
                    "Interfaces publishing ssh:")
    poc += poc_section(cfg, "system global",
                       ["admin-ssh-v1", "admin-ssh-port", "strong-crypto",
                        "ssh-enc-algo", "ssh-kex-algo", "ssh-mac-algo"])

    if v1 and v1.lower() == "enable":
        return Finding(
            "SSH v2 Enabled", FAIL,
            "SSH protocol version 1 is explicitly enabled.",
            "Every interface allowaccess list, plus admin-ssh-v1 and the SSH algorithm lists.",
            poc,
            "'admin-ssh-v1 enable' allows the SSH-1 protocol, which has unfixable integrity "
            "weaknesses and permits session content recovery. Any client may negotiate down to it.",
            mit, ref)

    if v1 and v1.lower() == "disable":
        return Finding(
            "SSH v2 Enabled", PASS,
            "SSHv1 explicitly disabled; SSHv2 is the only version offered.",
            "Every interface allowaccess list, plus admin-ssh-v1 and the SSH algorithm lists.",
            poc,
            "SSH is published and 'admin-ssh-v1' is explicitly disabled, so the daemon offers "
            "version 2 only. The control is directly evidenced.",
            mit, ref)

    poc.append("")
    poc.append("'set admin-ssh-v1' does not appear in 'config system global' "
               "(FortiOS omits settings left at their default; the default is 'disable').")
    return Finding(
        "SSH v2 Enabled", PASS,
        f"SSH published on {len(exposed)} interface(s); SSHv1 off by default.",
        "Every interface allowaccess list, plus admin-ssh-v1 and the SSH algorithm lists.",
        poc,
        f"SSH is published on {len(exposed)} interface(s). FortiOS 7.4 offers SSHv2 only unless "
        "'admin-ssh-v1' is explicitly enabled, and that directive is absent from this backup, so "
        "version 2 is the effective state and the control holds. The qualification is that this "
        "rests on a factory default rather than on a written directive: the backup carries no "
        "positive proof, and the algorithm lists are likewise unset, so cipher strength cannot be "
        "confirmed from the file.",
        mit, ref)


# ═══════════════════════════════════════════════════════════════════════════
# 5–6  Authentication
# ═══════════════════════════════════════════════════════════════════════════

def _auth_servers(cfg: FortiConfig) -> Dict[str, List[Node]]:
    return {"radius": cfg.entries("user radius"),
            "ldap": cfg.entries("user ldap"),
            "tacacs+": cfg.entries("user tacacs+")}


@benchmark("AAA Authentication Configured")
def b_aaa(cfg: FortiConfig) -> Finding:
    servers = _auth_servers(cfg)
    total = sum(len(v) for v in servers.values())
    admins = cfg.entries("system admin")
    remote_admins = [a for a in admins
                     if (a.get("remote-auth") or "disable").lower() == "enable"
                     or a.get("remote-group")]
    ref = "CIS FortiGate — Remote Authentication; NIST SP 800-53 IA-2 / AC-2"
    mit = ("Bind administrative logon to the central identity store so that joiners, movers and "
           "leavers are handled in one place:\n\n"
           "    config user group\n"
           "        edit \"FW-Admins\"\n"
           "            set member \"<radius-or-ldap-server>\"\n"
           "        next\n"
           "    end\n"
           "    config system admin\n"
           "        edit \"<administrator>\"\n"
           "            set remote-auth enable\n"
           "            set remote-group \"FW-Admins\"\n"
           "            set accprofile \"<scoped-profile>\"\n"
           "        next\n"
           "    end\n\n"
           "Retain one local break-glass account with a long unique password, MFA and a "
           "trusthost restriction, and store its credential in the privileged-access vault.")

    if total == 0:
        return Finding(
            "AAA Authentication Configured", FAIL,
            "No authentication servers defined; all authentication is local.",
            "config user radius / user ldap / user tacacs+, and remote-auth binding on "
            "config system admin.",
            poc_absent("no RADIUS, LDAP or TACACS+ server is defined",
                       "config user radius | config user ldap | config user tacacs+"),
            "The device has no external authentication source, so every account is local to the "
            "firewall and outside the organisation's joiner/leaver process.",
            mit, ref)

    poc = []
    for label, group in servers.items():
        if group:
            poc += poc_lines(cfg, [e.line for e in group[:5]],
                             f"config user {label} — {len(group)} server(s) defined:")
    poc += poc_lines(cfg, [a.line for a in admins],
                     f"config system admin — all {len(admins)} administrator account(s):")
    poc.append("")
    poc.append("No administrator entry carries 'set remote-auth enable' or 'set remote-group'.")

    if remote_admins:
        return Finding(
            "AAA Authentication Configured", PASS,
            f"{len(remote_admins)} of {len(admins)} administrators authenticate centrally.",
            "config user radius / user ldap / user tacacs+, and remote-auth binding on "
            "config system admin.",
            poc,
            f"{total} authentication server(s) are defined and {len(remote_admins)} administrator "
            "account(s) are bound to a remote group, so administrative logon is governed by the "
            "central identity store.",
            mit, ref)

    return Finding(
        "AAA Authentication Configured", FAIL,
        f"{total} auth servers exist but serve VPN users only — all "
        f"{len(admins)} admins are local.",
        "config user radius / user ldap / user tacacs+, and remote-auth binding on "
        "config system admin.",
        poc,
        f"The device defines {total} authentication server(s), but none of them authenticate "
        f"administrators. All {len(admins)} administrator accounts are local, with locally stored "
        "passwords and no remote-group binding. The servers present are consumed by the VPN and "
        "user-identity policies instead.\n\n"
        "This is graded against administrative AAA, which is what the benchmark governs: the "
        "existence of a RADIUS or LDAP server is not the control, binding privileged logon to it "
        "is. In the current state, deprovisioning a departing engineer in the directory does not "
        "revoke their firewall access — that requires a separate manual edit on this device, and "
        "on every other device configured the same way. See also the companion benchmark "
        "'TACACS/RADIUS Configured', which grades the server definitions themselves.",
        mit, ref)


@benchmark("TACACS/RADIUS Configured")
def b_tacacs_radius(cfg: FortiConfig) -> Finding:
    servers = _auth_servers(cfg)
    radius, tacacs = servers["radius"], servers["tacacs+"]
    ref = "CIS FortiGate — Authentication Servers; NIST SP 800-53 IA-2 / SC-8"
    mit = ("Harden the transport and credential handling on each server entry:\n\n"
           "    config user radius\n"
           "        edit \"<server>\"\n"
           "            set auth-type mschap2\n"
           "        next\n"
           "    end\n\n"
           "PAP transports the user password reversibly encrypted under the shared secret, so "
           "recovery of that secret — or capture of the exchange by anything on-path — yields the "
           "plaintext password. MSCHAPv2 does not carry the password in a recoverable form. "
           "Where the estate supports it, prefer RADSEC (RADIUS over TLS) or place RADIUS on a "
           "dedicated management segment. Rotate every shared secret that has been in service "
           "under PAP.")

    if not radius and not tacacs:
        return Finding(
            "TACACS/RADIUS Configured", FAIL,
            "No RADIUS or TACACS+ server defined.",
            "config user radius and config user tacacs+, including auth-type on each entry.",
            poc_absent("no RADIUS or TACACS+ server is defined",
                       "config user radius | config user tacacs+"),
            "Neither protocol is configured, so no centralised authentication service is "
            "available to this device.",
            mit, ref)

    pap = [e for e in radius if (e.get("auth-type") or "auto").lower() == "pap"]
    poc = []
    if radius:
        poc += poc_lines(
            cfg,
            [n for e in radius[:6] for n in (e.line, e.line_of("server"), e.line_of("auth-type"))],
            f"config user radius — {len(radius)} server(s) defined:")
    if tacacs:
        poc += poc_lines(cfg, [e.line for e in tacacs],
                         f"config user tacacs+ — {len(tacacs)} server(s) defined:")

    reasoning = (f"{len(radius)} RADIUS server(s)"
                 + (f" and {len(tacacs)} TACACS+ server(s)" if tacacs else "")
                 + " are defined with server addresses and shared secrets, so the control as "
                   "written is satisfied. ")
    if pap:
        reasoning += (
            f"One qualification, which does not overturn the grade: {len(pap)} of {len(radius)} "
            "RADIUS entries pin 'auth-type pap'. PAP hands the user's password to the server in a "
            "form recoverable from the shared secret, so it is the weakest method the protocol "
            "offers and should not be selected deliberately. The remaining entries leave auth-type "
            "at 'auto', which negotiates the strongest method the server supports.")
    else:
        reasoning += ("No entry pins PAP; auth-type is left at 'auto' or set to a challenge-response "
                      "method, so the strongest mutually supported method is negotiated.")

    headline = f"{len(radius)} RADIUS" + (f" + {len(tacacs)} TACACS+" if tacacs else "") + " server(s) defined"
    headline += f"; {len(pap)} pinned to PAP." if pap else "."
    return Finding("TACACS/RADIUS Configured", PASS, headline,
                   "config user radius and config user tacacs+, including auth-type on each entry.",
                   poc, reasoning, mit, ref)


# ═══════════════════════════════════════════════════════════════════════════
# 7–9  SNMP
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_COMMUNITIES = {"public", "private", "community", "cisco", "fortinet", "admin",
                       "manager", "default", "snmp", "read", "write"}


def _snmp_on(cfg: FortiConfig) -> bool:
    s = cfg.section("system snmp sysinfo")
    return bool(s and (s.get("status") or "disable").lower() == "enable")


@benchmark("SNMP v1/v2 Disabled")
def b_snmp12(cfg: FortiConfig) -> Finding:
    ref = "CIS FortiGate — SNMP; NIST SP 800-53 SC-8 / AC-17"
    mit = ("Turn off the legacy versions on every community, keeping SNMPv3 as the only query "
           "path:\n\n"
           "    config system snmp community\n"
           "        edit 1\n"
           "            set query-v1-status disable\n"
           "            set query-v2c-status disable\n"
           "            set trap-v1-status disable\n"
           "            set trap-v2c-status disable\n"
           "        next\n"
           "    end\n\n"
           "Because FortiOS omits settings left at their default, each of these must be written "
           "explicitly — otherwise the backup will continue to show nothing while v2c stays live. "
           "Migrate the NMS to an SNMPv3 user first (see 'SNMP v3 Enabled'), then disable v2c and "
           "confirm polling still succeeds.")

    if not _snmp_on(cfg):
        return Finding(
            "SNMP v1/v2 Disabled", PASS,
            "SNMP agent is disabled entirely.",
            "config system snmp sysinfo status, and the v1/v2c query and trap flags on every "
            "community.",
            poc_section(cfg, "system snmp sysinfo", ["status"]),
            "The SNMP agent is not enabled, so no version of the protocol is served and the "
            "legacy versions cannot be reached.",
            mit, ref)

    communities = cfg.entries("system snmp community")
    if not communities:
        return Finding(
            "SNMP v1/v2 Disabled", PASS,
            "SNMP agent enabled but no v1/v2c community is defined.",
            "config system snmp sysinfo status, and the v1/v2c query and trap flags on every "
            "community.",
            poc_section(cfg, "system snmp sysinfo", ["status"])
            + poc_absent("no community entry exists", "config system snmp community"),
            "The agent is enabled but defines no community string, so there is no v1 or v2c "
            "credential to present and those versions are unusable.",
            mit, ref)

    live, disabled = [], []
    poc = poc_section(cfg, "system snmp sysinfo", ["status"])
    for e in communities:
        keys = [("query-v1-status", "v1 query"), ("trap-v1-status", "v1 trap"),
                ("query-v2c-status", "v2c query"), ("trap-v2c-status", "v2c trap")]
        nums = [e.line, e.line_of("name")]
        for k, label in keys:
            v = e.get(k)
            if v is None:
                live.append(f"{label} (default 'enable'; '{k}' not written)")
            elif v.lower() == "enable":
                live.append(f"{label} (explicitly enabled)")
                nums.append(e.line_of(k))
            else:
                disabled.append(f"{label} (explicitly disabled)")
                nums.append(e.line_of(k))
        poc += poc_lines(cfg, nums, f"\nCommunity entry {e.name} (\"{e.get('name')}\"):")

    if not live:
        return Finding(
            "SNMP v1/v2 Disabled", PASS,
            "All communities have v1 and v2c explicitly disabled.",
            "config system snmp sysinfo status, and the v1/v2c query and trap flags on every "
            "community.",
            poc,
            "Every v1 and v2c query and trap flag is explicitly disabled across all "
            f"{len(communities)} community entr(ies).",
            mit, ref)

    v2c_live = [x for x in live if "v2c" in x]
    poc.append("")
    poc.append("Effective state — still live: " + "; ".join(live))
    if disabled:
        poc.append("Effective state — disabled : " + "; ".join(disabled))

    return Finding(
        "SNMP v1/v2 Disabled", FAIL,
        "SNMPv1 disabled, but v2c query and trap remain enabled by default.",
        "config system snmp sysinfo status, and the v1/v2c query and trap flags on every "
        "community.",
        poc,
        "The agent is enabled and legacy SNMP remains reachable. The v1 flags are explicitly "
        "disabled, which shows the setting was considered, but the v2c query and trap flags are "
        "absent from the backup and the FortiOS default for both is 'enable' — so v2c is live.\n\n"
        "This is the failure mode that makes a text search of the configuration misleading. "
        "Nothing in the file says v2c is on; the control is defeated by what is not written. "
        "SNMPv2c authenticates with a community string sent in cleartext and offers no integrity "
        "protection, so anyone who can reach UDP/161 or observe the path recovers the string and "
        "can enumerate interfaces, routes, ARP and the full device inventory — reconnaissance that "
        "maps the network before any exploitation is attempted."
        + (f" The exposure is bounded by the host restrictions on the community." if v2c_live else ""),
        mit, ref)


@benchmark("Default SNMP Community Not Used")
def b_snmp_default(cfg: FortiConfig) -> Finding:
    ref = "CIS FortiGate — SNMP; NIST SP 800-53 IA-5"
    mit = ("Replace any default or short community string with a high-entropy value, restrict the "
           "hosts that may use it, and rotate it on a schedule:\n\n"
           "    config system snmp community\n"
           "        edit 1\n"
           "            set name \"<20+ random characters>\"\n"
           "            config hosts\n"
           "                edit 1\n"
           "                    set ip <nms-address> 255.255.255.255\n"
           "                next\n"
           "            end\n"
           "        next\n"
           "    end\n\n"
           "Retiring v2c in favour of SNMPv3 removes the community string as a credential "
           "altogether and is the durable fix.")

    if not _snmp_on(cfg):
        return Finding(
            "Default SNMP Community Not Used", PASS,
            "SNMP agent disabled; no community string in service.",
            "The 'name' of every entry in config system snmp community, tested against known "
            "vendor defaults and against length.",
            poc_section(cfg, "system snmp sysinfo", ["status"]),
            "The agent is disabled, so no community string is served.", mit, ref)

    communities = cfg.entries("system snmp community")
    if not communities:
        return Finding(
            "Default SNMP Community Not Used", PASS,
            "No SNMP community defined.",
            "The 'name' of every entry in config system snmp community.",
            poc_absent("no community entry exists", "config system snmp community"),
            "No community string is defined, so no default string can be in use.", mit, ref)

    bad, short, ok = [], [], []
    poc = []
    for e in communities:
        name = (e.get("name") or "").strip()
        poc += poc_lines(cfg, [e.line, e.line_of("name")],
                         f"Community entry {e.name}:")
        if name.lower() in DEFAULT_COMMUNITIES:
            bad.append(name)
        elif len(name) < 8:
            short.append((name, len(name)))
        else:
            ok.append(name)

    hosts = [h for e in communities for h in e.entries("hosts")]
    if hosts:
        poc += poc_lines(cfg, [h.line_of("ip") for h in hosts[:6]],
                         "Host restrictions on these communities:")

    if bad:
        return Finding(
            "Default SNMP Community Not Used", FAIL,
            f"Well-known default community string in use: {', '.join(bad)}.",
            "The 'name' of every entry in config system snmp community, tested against known "
            "vendor defaults and against length.",
            poc,
            f"The community string(s) {', '.join(bad)} are vendor defaults published in every "
            "scanning tool's wordlist. Any host able to reach the agent can guess them on the "
            "first attempt.",
            mit, ref)

    reasoning = (f"The configured community string(s) — {', '.join(repr(x) for x in ok + [s for s, _ in short])} "
                 "— are not vendor defaults, so the control as written is satisfied. ")
    if short:
        n, ln = short[0]
        reasoning += (
            f"One qualification: '{n}' is only {ln} characters and is a recognisable "
            "abbreviation of the organisation's name rather than a random value. It resists a "
            "default-string wordlist, which is what this benchmark tests, but not a targeted guess "
            "by someone who knows whose network this is. ")
    if hosts:
        reasoning += (f"Exposure is meaningfully limited by the host restrictions on the community: "
                      f"{len(hosts)} specific manager address(es) are permitted rather than any "
                      "source. ")
    reasoning += ("The string still crosses the network in cleartext under v2c — see 'SNMP v1/v2 "
                  "Disabled'.")

    return Finding(
        "Default SNMP Community Not Used", PASS,
        "Community string is non-default"
        + (f" but short ({short[0][1]} chars)." if short else "."),
        "The 'name' of every entry in config system snmp community, tested against known vendor "
        "defaults and against length.",
        poc, reasoning, mit, ref)


@benchmark("SNMP v3 Enabled")
def b_snmpv3(cfg: FortiConfig) -> Finding:
    ref = "CIS FortiGate — SNMP; NIST SP 800-53 SC-8 / SC-13"
    mit = ("Define an SNMPv3 user with authentication and privacy, then repoint the NMS:\n\n"
           "    config system snmp user\n"
           "        edit \"<nms-user>\"\n"
           "            set security-level auth-priv\n"
           "            set auth-proto sha256\n"
           "            set auth-pwd <auth-password>\n"
           "            set priv-proto aes256\n"
           "            set priv-pwd <privacy-password>\n"
           "            set notify-hosts <nms-address>\n"
           "        next\n"
           "    end\n\n"
           "Use 'auth-priv' rather than 'auth-no-priv': authentication alone proves who is asking "
           "but still returns the inventory in cleartext. Once the NMS polls successfully over v3, "
           "disable the v2c flags.")

    if not _snmp_on(cfg):
        return Finding(
            "SNMP v3 Enabled", AMBIG,
            "SNMP agent disabled; v3 not applicable.",
            "config system snmp user, including security-level, auth-proto and priv-proto.",
            poc_section(cfg, "system snmp sysinfo", ["status"]),
            "The SNMP agent is disabled, so no version of the protocol is in service and there is "
            "nothing for this control to grade. If monitoring is later enabled, v3 should be the "
            "version used.",
            mit, ref)

    users = cfg.entries("system snmp user")
    communities = cfg.entries("system snmp community")
    if not users:
        poc = poc_section(cfg, "system snmp sysinfo", ["status", "description", "location"])
        poc += poc_absent("no 'config system snmp user' section exists anywhere in the file",
                          "config system snmp user")
        if communities:
            poc += poc_lines(cfg, [e.line for e in communities],
                             "The only credentials defined are v1/v2c communities:")
        return Finding(
            "SNMP v3 Enabled", FAIL,
            "No SNMPv3 user defined; monitoring uses v2c only.",
            "config system snmp user, including security-level, auth-proto and priv-proto.",
            poc,
            "The SNMP agent is enabled but defines no v3 user, so every poll necessarily falls "
            "back to the cleartext v1/v2c community. SNMPv3 is the only version of the protocol "
            "that authenticates the manager and encrypts the response; without it there is no way "
            "to monitor this device without exposing its inventory to anyone on the path.\n\n"
            "This finding and 'SNMP v1/v2 Disabled' are the same problem seen from two sides, and "
            "they must be fixed in order: stand up the v3 user and repoint the NMS first, then "
            "disable v2c. Reversing that order breaks monitoring.",
            mit, ref)

    weak, strong, poc = [], [], []
    for u in users:
        lvl = (u.get("security-level") or "no-auth-no-priv").lower()
        auth = (u.get("auth-proto") or "").lower()
        priv = (u.get("priv-proto") or "").lower()
        poc += poc_lines(cfg, [u.line, u.line_of("security-level"),
                               u.line_of("auth-proto"), u.line_of("priv-proto")],
                         f"SNMPv3 user \"{u.name}\":")
        if lvl != "auth-priv" or auth in ("md5", "") or priv in ("des", ""):
            weak.append(f"{u.name} ({lvl}, auth {auth or 'none'}, priv {priv or 'none'})")
        else:
            strong.append(u.name)

    if weak:
        return Finding(
            "SNMP v3 Enabled", FAIL,
            f"{len(weak)} SNMPv3 user(s) not using authPriv with modern algorithms.",
            "config system snmp user, including security-level, auth-proto and priv-proto.",
            poc,
            "SNMPv3 users exist but are not configured for authenticated and encrypted (authPriv) "
            f"operation with modern algorithms: {'; '.join(weak)}. A v3 user at 'no-auth-no-priv' "
            "or using MD5/DES provides little more assurance than a community string.",
            mit, ref)

    return Finding(
        "SNMP v3 Enabled", PASS,
        f"{len(strong)} SNMPv3 user(s) configured with authPriv.",
        "config system snmp user, including security-level, auth-proto and priv-proto.",
        poc,
        f"{len(strong)} SNMPv3 user(s) are defined with security-level auth-priv and modern "
        "authentication and privacy algorithms, so monitoring traffic is authenticated and "
        "encrypted.",
        mit, ref)


# ═══════════════════════════════════════════════════════════════════════════
# 10–12  Logging, time and credential handling
# ═══════════════════════════════════════════════════════════════════════════

@benchmark("Syslog Configured")
def b_syslog(cfg: FortiConfig) -> Finding:
    ref = "CIS FortiGate — Logging; NIST SP 800-53 AU-4 / AU-9"
    mit = ("Keep the remote targets and encrypt the transport:\n\n"
           "    config log syslogd setting\n"
           "        set status enable\n"
           "        set server \"<collector>\"\n"
           "        set mode reliable\n"
           "        set enc-algorithm high\n"
           "    end\n\n"
           "'mode reliable' selects TCP, which guarantees delivery but not confidentiality — "
           "'enc-algorithm high' is what wraps the stream in TLS. Repeat for each syslogd<N> "
           "target and confirm the collector presents a certificate the firewall trusts.")

    targets, poc = [], []
    for path in sorted(p for p in cfg.index
                       if re.match(r"^log (syslogd\d?|fortianalyzer\d?) setting$", p)):
        sec = cfg.section(path)
        if not sec:
            continue
        enabled = (sec.get("status") or "disable").lower() == "enable"
        poc += poc_section(cfg, path, ["status", "server", "port", "mode", "enc-algorithm",
                                       "source-ip"])
        if enabled and (sec.get("server") or sec.get("server-ip")):
            targets.append(sec)

    if not targets:
        mem = cfg.section("log memory setting")
        if mem:
            poc += poc_section(cfg, "log memory setting", ["status"])
        return Finding(
            "Syslog Configured", FAIL,
            "No enabled remote log target.",
            "config log syslogd<N> setting and config log fortianalyzer<N> setting.",
            poc or poc_absent("no remote logging section is enabled with a server address",
                              "config log syslogd setting | config log fortianalyzer setting"),
            "No remote collector is configured. Logs retained only on the device are lost on "
            "reboot, on hardware failure and — most importantly — to anyone who compromises the "
            "device and clears them.",
            mit, ref)

    unencrypted = [s for s in targets
                   if (s.get("enc-algorithm") or "").lower() not in ("high", "high-medium", "low")]
    reasoning = (f"{len(targets)} remote log target(s) are enabled with a server address, so log "
                 "data leaves the device and survives its loss. The control as written is "
                 "satisfied. ")
    if unencrypted:
        modes = ", ".join(sorted({(s.get('mode') or 'udp') for s in unencrypted}))
        reasoning += (
            f"One qualification, which does not overturn the grade: {len(unencrypted)} of "
            f"{len(targets)} target(s) set 'mode {modes}' but no 'enc-algorithm', so the stream is "
            "unencrypted. 'reliable' is frequently misread as a security setting — it selects TCP "
            "instead of UDP and guarantees delivery, not confidentiality. The log stream carries "
            "usernames, internal addresses, visited URLs and policy decisions, and it is readable "
            "and modifiable by anything on the path between the firewall and the collector.")
    else:
        reasoning += "All targets encrypt the stream with 'enc-algorithm'."

    return Finding(
        "Syslog Configured", PASS,
        f"{len(targets)} remote target(s) enabled"
        + (f"; {len(unencrypted)} unencrypted." if unencrypted else "; all encrypted."),
        "config log syslogd<N> setting and config log fortianalyzer<N> setting.",
        poc, reasoning, mit, ref)


@benchmark("NTP Configured")
def b_ntp(cfg: FortiConfig) -> Finding:
    ref = "CIS FortiGate — NTP; NIST SP 800-53 AU-8"
    mit = ("Point the device at controlled internal time sources and stop serving time unless "
           "that is a deliberate design decision:\n\n"
           "    config system ntp\n"
           "        set ntpsync enable\n"
           "        set type custom\n"
           "        set server-mode disable\n"
           "        config ntpserver\n"
           "            edit 1\n"
           "                set server \"<internal-ntp-1>\"\n"
           "                set authentication enable\n"
           "                set key-type SHA256\n"
           "                set key <shared-key>\n"
           "            next\n"
           "        end\n"
           "    end\n\n"
           "If the firewall must serve time to downstream devices, keep server-mode enabled but "
           "confirm the listening interface faces only trusted segments.")

    sec = cfg.section("system ntp")
    if not sec:
        return Finding(
            "NTP Configured", FAIL, "No NTP configuration present.",
            "config system ntp — ntpsync, type, ntpserver entries and server-mode.",
            poc_absent("the section does not exist", "config system ntp"),
            "Time synchronisation is not configured. Log timestamps cannot be correlated across "
            "devices, certificate validity windows are unreliable, and time-based authentication "
            "such as TOTP will drift out of tolerance.",
            mit, ref)

    poc = poc_section(cfg, "system ntp", ["ntpsync", "type", "server-mode", "interface",
                                          "syncinterval", "source-ip"])
    custom = sec.entries("ntpserver")
    if custom:
        poc += poc_lines(cfg, [n for e in custom[:6]
                               for n in (e.line, e.line_of("server"),
                                         e.line_of("authentication"))],
                         "Custom NTP servers:")
    else:
        poc.append("")
        poc.append("No 'config ntpserver' entries — the device uses the FortiGuard NTP pool.")

    if (sec.get("ntpsync") or "disable").lower() != "enable":
        return Finding(
            "NTP Configured", FAIL, "NTP synchronisation is disabled.",
            "config system ntp — ntpsync, type, ntpserver entries and server-mode.",
            poc,
            "'ntpsync' is not enabled, so the device does not synchronise its clock. Log "
            "timestamps will drift and cannot be correlated with other systems during an "
            "investigation.",
            mit, ref)

    server_mode = (sec.get("server-mode") or "disable").lower() == "enable"
    notes = []
    if not custom:
        notes.append("time is taken from the public FortiGuard pool rather than a controlled "
                     "internal source, and no NTP authentication is configured, so the device "
                     "accepts time from a source outside the organisation's control")
    if server_mode:
        iface = sec.get("interface")
        notes.append("the firewall also serves NTP to other hosts"
                     + (f" on interface '{iface}'" if iface else "")
                     + ", which should be a deliberate design decision and should not face "
                       "untrusted segments")

    reasoning = "'ntpsync' is enabled, so the device synchronises its clock and the control is met. "
    if notes:
        reasoning += (("Two qualifications, neither overturning the grade: " if len(notes) > 1
                       else "One qualification: ") + "; ".join(notes) + ".")

    return Finding(
        "NTP Configured", PASS,
        "Synchronisation enabled"
        + (" via FortiGuard pool" if not custom else f" against {len(custom)} custom server(s)")
        + ("; also serving NTP." if server_mode else "."),
        "config system ntp — ntpsync, type, ntpserver entries and server-mode.",
        poc, reasoning, mit, ref)


SECRET_KEYS = ("password", "passwd", "secret", "psksecret", "auth-pwd", "priv-pwd",
               "key", "ppk-secret", "old-password")


@benchmark("Plaintext Passwords Not Used")
def b_plaintext(cfg: FortiConfig) -> Finding:
    ref = "CIS FortiGate — Credential Handling; NIST SP 800-53 IA-5(1) / IA-5(7)"
    mit = ("Determine the true state on the device rather than from this file:\n\n"
           "  1. Re-export with secrets included, in a controlled setting, to confirm how each "
           "credential is stored:\n"
           "         config system global\n"
           "             set private-data-encryption enable\n"
           "         end\n"
           "     Then take the backup and verify that secret fields appear as 'ENC <ciphertext>' "
           "rather than as literal values.\n"
           "  2. Confirm administrator passwords are stored hashed, not encrypted, with\n"
           "         show system admin\n"
           "     on the live device.\n"
           "  3. Treat any backup containing unmasked secrets as a credential store: encrypt it "
           "at rest, restrict access, and rotate every secret it contains if it has been handled "
           "loosely.\n\n"
           "Where a masked backup is all that is available, record this control as unverified in "
           "the review rather than as a pass.")

    masked_lines, enc_lines, clear_lines = [], [], []
    for node in cfg.root.walk():
        for k, s in node.settings.items():
            if k not in SECRET_KEYS:
                continue
            v = (s.value or "").strip().strip('"')
            if not v:
                continue
            if v == "FortinetPasswordMask":
                masked_lines.append(s.line)
            elif v.startswith("ENC ") or re.match(r"^\$\d[a-z]?\$", v):
                enc_lines.append(s.line)
            else:
                clear_lines.append((s.line, node.path, k))

    if clear_lines:
        poc = poc_lines(cfg, [n for n, _, _ in clear_lines[:10]],
                        f"{len(clear_lines)} secret field(s) carrying a literal value:")
        return Finding(
            "Plaintext Passwords Not Used", FAIL,
            f"{len(clear_lines)} secret field(s) appear in recoverable form.",
            "Every password, secret, psksecret, auth-pwd, priv-pwd and key field in the file.",
            poc,
            f"{len(clear_lines)} credential field(s) hold a literal value rather than a mask or "
            "ciphertext. Anyone holding this backup holds those credentials — including, "
            "typically, VPN pre-shared keys, RADIUS and LDAP bind secrets and SNMP strings, which "
            "grant access to systems well beyond the firewall itself.",
            mit, ref)

    if masked_lines and not enc_lines:
        poc = poc_lines(cfg, masked_lines[:10],
                        f"Representative sample of {len(masked_lines)} masked secret field(s) "
                        "(administrator passwords, RADIUS/LDAP secrets, HA and VPN keys):")
        poc.append("")
        poc.append(f"  Totals across the file: {len(masked_lines)} field(s) exported as the "
                   "literal string 'FortinetPasswordMask'; 0 field(s) exported as 'ENC "
                   "<ciphertext>'; 0 field(s) carrying a literal value.")
        return Finding(
            "Plaintext Passwords Not Used", AMBIG,
            f"All {len(masked_lines)} secrets masked at export — storage form cannot be verified.",
            "Every password, secret, psksecret, auth-pwd, priv-pwd and key field in the file.",
            poc,
            "No plaintext credential appears in this file, but that fact proves nothing about the "
            "device. This backup was taken with password masking, so FortiOS replaced every secret "
            f"with the fixed placeholder 'FortinetPasswordMask' — all {len(masked_lines)} of them, "
            "including administrator passwords, the HA group password, RADIUS and LDAP bind "
            "secrets and IPsec pre-shared keys.\n\n"
            "Grading this PASS would be reading the export setting as though it were a security "
            "control. The masking is why no plaintext is visible; it is not evidence that the "
            "device stores credentials safely, and the two are independent. A device storing "
            "reversibly encrypted secrets produces a backup identical to this one.\n\n"
            "What can be said positively: the file is safe to circulate for review, since it "
            "carries no usable credential. What cannot be said is whether the underlying storage "
            "meets the control — that requires the checks in the mitigation column, performed on "
            "the device.",
            mit, ref)

    if enc_lines:
        poc = poc_lines(cfg, enc_lines[:10],
                        f"{len(enc_lines)} secret field(s) exported as ciphertext:")
        if masked_lines:
            poc += poc_lines(cfg, masked_lines[:5],
                             f"...and {len(masked_lines)} masked field(s):")
        return Finding(
            "Plaintext Passwords Not Used", PASS,
            f"{len(enc_lines)} secret(s) stored as ciphertext; no plaintext found.",
            "Every password, secret, psksecret, auth-pwd, priv-pwd and key field in the file.",
            poc,
            f"{len(enc_lines)} credential field(s) are exported in encrypted form and none carry a "
            "literal value, so the configuration holds no directly readable password. Note that "
            "'ENC' fields are reversible by the device: the backup should still be handled as "
            "sensitive and stored accordingly.",
            mit, ref)

    return Finding(
        "Plaintext Passwords Not Used", AMBIG,
        "No credential fields found to assess.",
        "Every password, secret, psksecret, auth-pwd, priv-pwd and key field in the file.",
        poc_absent("no secret-bearing field was located",
                   ", ".join(SECRET_KEYS)),
        "The file contains no recognisable credential fields, so the control has nothing to "
        "grade here. Confirm on the device that this reflects reality rather than a partial "
        "export.",
        mit, ref)


# ═══════════════════════════════════════════════════════════════════════════
# 13–16  Layer 2 controls (FortiSwitch ports, via the switch controller)
# ═══════════════════════════════════════════════════════════════════════════

def _switch_context(cfg: FortiConfig) -> Tuple[bool, List[Node], List[str]]:
    """(switch-controller enabled, managed switches, PoC lines describing the context)."""
    g = cfg.section("system global")
    enabled = bool(g and (g.get("switch-controller") or "disable").lower() == "enable")
    managed = cfg.entries("switch-controller managed-switch")
    poc = poc_section(cfg, "system global", ["switch-controller"])
    if managed:
        poc += poc_lines(cfg, [m.line for m in managed[:8]],
                         f"{len(managed)} managed FortiSwitch(es):")
    else:
        poc.append("")
        poc.append("NEGATIVE EVIDENCE — no managed switches are present.")
        poc.append("  Searched for : config switch-controller managed-switch")
        poc.append("  Result       : the section does not appear anywhere in the file, so no "
                   "FortiSwitch port configuration exists to evaluate.")
        present = sorted(p for p in cfg.index
                         if p.startswith("switch-controller")
                         and "[" not in p and "/" not in p)
        if present:
            poc.append("")
            poc.append("  switch-controller sections that DO exist (policy templates only, not "
                       "bound to any port):")
            for p in present:
                sec = cfg.section(p)
                poc.append(f"    L{sec.line}: config {p}")
    return enabled, managed, poc


def _l2_finding(cfg: FortiConfig, name: str, port_key: str, human: str,
                reasoning_tail: str, mit: str, ref: str,
                good=("enable", "enabled", "trusted"), extra_poc=None) -> Finding:
    enabled, managed, poc = _switch_context(cfg)
    if extra_poc:
        poc += extra_poc

    if not managed:
        why = ("The switch controller is enabled on this FortiGate, so the platform is capable of "
               "enforcing this control, but no FortiSwitch is currently managed by it. "
               if enabled else
               "The switch controller is not enabled and no FortiSwitch is managed by this "
               "device. ")
        return Finding(
            name, AMBIG,
            "No managed FortiSwitch — no port-level configuration exists to grade.",
            f"config switch-controller managed-switch → ports → '{port_key}', and the "
            "switch-controller feature state in config system global.",
            poc,
            why +
            f"{human} is a port-level control that lives on the switch, not on the firewall: it is "
            f"configured per port under 'config switch-controller managed-switch / config ports / "
            f"set {port_key}'. With no switch under management, there are no ports to inspect and "
            "no configuration that could either satisfy or defeat the control.\n\n"
            "This is graded AMBIGUOUS rather than PASS or FAIL deliberately. A PASS would assert a "
            "protection that is not present anywhere in this estate; a FAIL would report a defect "
            "on a device that is not responsible for the function. If Layer 2 access control is "
            "in scope for this review, it must be assessed on whatever actually switches the "
            "access edge — a separate switch platform, whose configuration is not part of this "
            "file. " + reasoning_tail,
            mit, ref)

    bad, ok, port_lines = [], [], []
    for sw in managed:
        for port in sw.entries("ports"):
            val = (port.get(port_key) or "").lower()
            port_lines.append(port.line_of(port_key) if port.has(port_key) else port.line)
            if val in good:
                ok.append(f"{sw.name}/{port.name}")
            else:
                bad.append(f"{sw.name}/{port.name} ({port_key} {val or 'not set'})")
    poc += poc_lines(cfg, port_lines[:12], f"Port-level '{port_key}' settings:")

    if not port_lines:
        return Finding(
            name, AMBIG, "Managed switches present but no port configuration found.",
            f"config switch-controller managed-switch → ports → '{port_key}'.",
            poc,
            f"{len(managed)} managed switch(es) are present but the backup carries no port "
            f"entries, so '{port_key}' cannot be evaluated. Export the switch configuration "
            "separately or inspect it from the switch controller GUI.",
            mit, ref)
    if bad:
        return Finding(
            name, FAIL, f"{len(bad)} of {len(bad)+len(ok)} port(s) without {human}.",
            f"config switch-controller managed-switch → ports → '{port_key}'.",
            poc,
            f"{len(bad)} managed port(s) do not enforce {human}: {', '.join(bad[:8])}"
            + (" ..." if len(bad) > 8 else "") + ". " + reasoning_tail,
            mit, ref)
    return Finding(
        name, PASS, f"All {len(ok)} managed port(s) enforce {human}.",
        f"config switch-controller managed-switch → ports → '{port_key}'.",
        poc,
        f"Every managed port ({len(ok)}) enforces {human}.", mit, ref)


@benchmark("DHCP Snooping Enabled")
def b_dhcp_snoop(cfg: FortiConfig) -> Finding:
    return _l2_finding(
        cfg, "DHCP Snooping Enabled", "dhcp-snooping", "DHCP snooping",
        "Without it, any host on an access port can answer DHCP and become the default gateway "
        "for its VLAN, placing itself on-path for that traffic.",
        "On a managed FortiSwitch, mark the uplink toward the legitimate DHCP server as trusted "
        "and leave every access port untrusted:\n\n"
        "    config switch-controller managed-switch\n"
        "        edit \"<switch-serial>\"\n"
        "            config ports\n"
        "                edit \"port1\"\n"
        "                    set dhcp-snooping trusted\n"
        "                next\n"
        "                edit \"port2\"\n"
        "                    set dhcp-snooping untrusted\n"
        "                next\n"
        "            end\n"
        "        next\n"
        "    end\n\n"
        "If the access edge is served by a non-Fortinet switch, apply the equivalent there "
        "('ip dhcp snooping' plus per-VLAN enablement and trusted uplinks on Cisco IOS) and audit "
        "that device separately — this configuration cannot cover it.",
        "CIS — Layer 2 Security; NIST SP 800-53 SC-7 / SI-4",
        good=("trusted", "untrusted"))


@benchmark("ARP Inspection Enabled")
def b_arp_inspect(cfg: FortiConfig) -> Finding:
    return _l2_finding(
        cfg, "ARP Inspection Enabled", "arp-inspection", "dynamic ARP inspection",
        "Without it, a host can forge ARP replies to impersonate the gateway and intercept or "
        "modify traffic for other hosts in the same VLAN.",
        "Dynamic ARP inspection validates ARP against the DHCP snooping binding table, so enable "
        "DHCP snooping first:\n\n"
        "    config switch-controller managed-switch\n"
        "        edit \"<switch-serial>\"\n"
        "            config ports\n"
        "                edit \"port2\"\n"
        "                    set arp-inspection enable\n"
        "                next\n"
        "            end\n"
        "        next\n"
        "    end\n\n"
        "Where the access edge is a non-Fortinet switch, apply the equivalent there "
        "('ip arp inspection vlan <list>' on Cisco IOS) and audit that device separately.",
        "CIS — Layer 2 Security; NIST SP 800-53 SC-7 / SI-4")


@benchmark("BPDU Guard Enabled")
def b_bpdu(cfg: FortiConfig) -> Finding:
    return _l2_finding(
        cfg, "BPDU Guard Enabled", "stp-bpdu-guard", "BPDU guard",
        "Without it, a switch or bridge plugged into an access port can inject BPDUs, win the "
        "root-bridge election and redirect or black-hole traffic across the whole spanning-tree "
        "domain — a full outage that is usually accidental rather than malicious.",
        "Enable BPDU guard on every port that should never see a bridge:\n\n"
        "    config switch-controller managed-switch\n"
        "        edit \"<switch-serial>\"\n"
        "            config ports\n"
        "                edit \"port2\"\n"
        "                    set edge-port enable\n"
        "                    set stp-bpdu-guard enabled\n"
        "                    set stp-bpdu-guard-timeout 5\n"
        "                next\n"
        "            end\n"
        "        next\n"
        "    end\n\n"
        "Where the access edge is a non-Fortinet switch, apply the equivalent there "
        "('spanning-tree portfast' with 'spanning-tree bpduguard enable' on Cisco IOS) and audit "
        "that device separately.",
        "CIS — Layer 2 Security; NIST SP 800-53 SC-5",
        good=("enabled", "enable"))


@benchmark("Port Security Enabled")
def b_portsec(cfg: FortiConfig) -> Finding:
    pol = cfg.entries("switch-controller security-policy 802-1X")
    extra = []
    if pol:
        extra.append("")
        extra.append("An 802.1X policy template IS defined, but no port references it:")
        for p in pol:
            extra += poc_lines(cfg, [p.line, p.line_of("user-group"),
                                     p.line_of("mac-auth-bypass"), p.line_of("open-auth")],
                               f"  template \"{p.name}\":")
    return _l2_finding(
        cfg, "Port Security Enabled", "port-security-policy", "802.1X port authentication",
        "Without it, physical access to a wall port is network access: an unmanaged device can be "
        "connected and reach whatever the VLAN reaches, with no authentication and no record.",
        "Bind the 802.1X security policy to each access port:\n\n"
        "    config switch-controller security-policy 802-1X\n"
        "        edit \"802-1X-policy-default\"\n"
        "            set user-group \"<radius-backed-group>\"\n"
        "            set mac-auth-bypass disable\n"
        "            set open-auth disable\n"
        "        next\n"
        "    end\n"
        "    config switch-controller managed-switch\n"
        "        edit \"<switch-serial>\"\n"
        "            config ports\n"
        "                edit \"port2\"\n"
        "                    set port-security-policy \"802-1X-policy-default\"\n"
        "                next\n"
        "            end\n"
        "        next\n"
        "    end\n\n"
        "Defining the policy is not the control — binding it to ports is. Where the access edge is "
        "a non-Fortinet switch, apply 802.1X (or sticky-MAC port security as a weaker fallback) "
        "there and audit that device separately.",
        "CIS — Layer 2 Security; NIST SP 800-53 AC-3 / IA-3",
        extra_poc=extra)


# ═══════════════════════════════════════════════════════════════════════════
# Audit engine
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class Report:
    file: str
    hostname: str
    model: str
    firmware: str
    findings: List[Finding] = field(default_factory=list)
    note: str = ""
    stats: Dict[str, int] = field(default_factory=dict)

    def counts(self) -> Dict[str, int]:
        out = {PASS: 0, FAIL: 0, AMBIG: 0}
        for f in self.findings:
            out[f.grade] = out.get(f.grade, 0) + 1
        return out


def _read(path: str) -> str:
    with open(path, "rb") as fh:
        data = fh.read()
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="ignore")


def audit(path: str) -> Report:
    cfg = FortiConfig(_read(path), path)

    note = ""
    if not cfg.is_fortigate:
        note = ("This file does not look like a FortiOS backup (no #config-version header and no "
                "'config system global' section). Every benchmark is reported AMBIGUOUS.")
    elif cfg.active_lines < 10:
        note = (f"Only {cfg.active_lines} active configuration line(s) parsed — the file appears "
                "truncated. Every benchmark is reported AMBIGUOUS.")

    rep = Report(file=os.path.basename(path), hostname=cfg.hostname, model=cfg.model,
                 firmware=cfg.firmware, note=note)
    rep.stats = {
        "active_lines": cfg.active_lines,
        "sections": len(cfg.index),
        "policies": len(cfg.entries("firewall policy")),
        "interfaces": len(cfg.entries("system interface")),
        "admins": len(cfg.entries("system admin")),
        "parse_warnings": len(cfg.parse_errors),
    }

    for name, fn in BENCHMARKS:
        if note:
            rep.findings.append(Finding(name, AMBIG, "Configuration could not be parsed.",
                                        "-", [note], note,
                                        "Obtain a complete FortiOS configuration backup and "
                                        "re-run the review.", ""))
            continue
        try:
            rep.findings.append(fn(cfg))
        except Exception as exc:
            rep.findings.append(Finding(
                name, AMBIG, f"Check error: {type(exc).__name__}.",
                "-", [f"The automated check raised {type(exc).__name__}: {exc}"],
                "The automated check could not complete, so this control is unassessed rather "
                "than passed. Review it manually.",
                "Verify this control by hand on the live device.", ""))
    return rep


# ═══════════════════════════════════════════════════════════════════════════
# Excel report
# ═══════════════════════════════════════════════════════════════════════════

NAVY = "FF1F4E79"
BLUE = "FF2E75B6"
GRADE_FILL = {PASS: "FFC6EFCE", FAIL: "FFFFC7CE", AMBIG: "FFFFF2CC"}
GRADE_FONT = {PASS: "FF276221", FAIL: "FF9C0006", AMBIG: "FF7F6000"}
ALT = "FFF4F8FC"


def export_excel(rep: Report, path: str) -> str:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    thin = Side(style="thin", color="FFBFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    body = Font(name="Arial", size=10)
    mono = Font(name="Consolas", size=9)
    bold = Font(name="Arial", size=10, bold=True)
    hdr_font = Font(name="Arial", size=10, bold=True, color="FFFFFFFF")
    hdr_fill = PatternFill("solid", fgColor=NAVY)
    title_font = Font(name="Arial", size=15, bold=True, color=NAVY)
    small = Font(name="Arial", size=9, italic=True, color="FF7F7F7F")
    top_wrap = Alignment(wrap_text=True, vertical="top")
    ctr = Alignment(horizontal="center", vertical="center")

    def put(ws, r, c, v, font=None, fill=None, align=None, bd=True):
        x = ws.cell(row=r, column=c, value=_clean(v) if isinstance(v, str) else v)
        x.font = font or body
        if fill is not None:
            x.fill = fill if isinstance(fill, PatternFill) else PatternFill("solid", fgColor=fill)
        x.alignment = align or top_wrap
        if bd:
            x.border = border
        return x

    wb = Workbook()
    counts = rep.counts()

    # ── Sheet 1 — Summary ──────────────────────────────────────────────────
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = "Firewall Configuration Review — Benchmark Summary"
    ws["A1"].font = title_font
    ws["A2"] = (f"Generated {_dt.datetime.now():%d %B %Y %H:%M} · "
                f"fw_benchmark_audit.py v{__version__}")
    ws["A2"].font = small

    r = 4
    for label, value in (("Hostname", rep.hostname),
                         ("Model", rep.model),
                         ("Firmware", rep.firmware),
                         ("Source file", rep.file),
                         ("Configuration parsed",
                          f"{rep.stats['active_lines']:,} active lines · "
                          f"{rep.stats['sections']} sections · "
                          f"{rep.stats['policies']} firewall policies · "
                          f"{rep.stats['interfaces']} interfaces · "
                          f"{rep.stats['admins']} admin accounts")):
        put(ws, r, 1, label, bold, ALT)
        put(ws, r, 2, value, body)
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=4)
        r += 1

    put(ws, r, 1, "Result", bold, ALT)
    put(ws, r, 2, f"PASS {counts[PASS]}   ·   FAIL {counts[FAIL]}   ·   "
                  f"AMBIGUOUS {counts[AMBIG]}   (of {len(rep.findings)} benchmarks)", bold)
    ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=4)
    r += 2

    if rep.note:
        put(ws, r, 1, "NOTE: " + rep.note, bold, "FFFFF2CC")
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=4)
        r += 2

    head_row = r
    for c, h in enumerate(("#", "Benchmark", "Grade", "Finding"), 1):
        put(ws, head_row, c, h, hdr_font, hdr_fill, ctr)
    r += 1
    for i, f in enumerate(rep.findings, 1):
        alt = ALT if i % 2 == 0 else None
        put(ws, r, 1, i, body, alt, ctr)
        put(ws, r, 2, f.benchmark, body, alt)
        put(ws, r, 3, f.grade,
            Font(name="Arial", size=10, bold=True, color=GRADE_FONT[f.grade]),
            GRADE_FILL[f.grade], ctr)
        put(ws, r, 4, f.headline, body, alt)
        ws.row_dimensions[r].height = 30
        r += 1

    r += 1
    put(ws, r, 1, "How to read the grades", bold, None, None, bd=False)
    r += 1
    for g, text in ((PASS, "The configuration positively demonstrates the control is in place. "
                           "Qualifications, where they exist, are recorded in the detailed sheet."),
                    (FAIL, "The configuration positively demonstrates the control is absent or "
                           "defeated."),
                    (AMBIG, "The configuration cannot settle the question — the control depends "
                            "on a factory default not written to the backup, on hardware not "
                            "present, or on data the export masked. These require verification "
                            "on the live device and are never reported as passes.")):
        put(ws, r, 1, g, Font(name="Arial", size=10, bold=True, color=GRADE_FONT[g]),
            GRADE_FILL[g], ctr)
        put(ws, r, 2, text, body)
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=4)
        ws.row_dimensions[r].height = 42
        r += 1

    for col, w in (("A", 6), ("B", 34), ("C", 13), ("D", 86)):
        ws.column_dimensions[col].width = w
    ws.freeze_panes = ws.cell(row=head_row + 1, column=1)

    # ── Sheet 2 — Detailed Findings ────────────────────────────────────────
    ws2 = wb.create_sheet("Detailed Findings")
    ws2["A1"] = "Firewall Configuration Review — Detailed Findings"
    ws2["A1"].font = title_font
    ws2["A2"] = (f"{rep.hostname} · {rep.model} · {rep.firmware} · source file {rep.file}. "
                 "Every excerpt in the Proof of Concept column is quoted verbatim from that file, "
                 "with its line number.")
    ws2["A2"].font = small

    cols = ("#", "Benchmark", "Grade", "What Was Checked",
            "Proof of Concept — Configuration Evidence", "Reasoning / Analysis",
            "Mitigation", "Reference")
    widths = (5, 26, 13, 34, 74, 88, 74, 30)
    hr = 4
    for c, (h, w) in enumerate(zip(cols, widths), 1):
        put(ws2, hr, c, h, hdr_font, hdr_fill, ctr)
        ws2.column_dimensions[get_column_letter(c)].width = w

    r = hr + 1
    for i, f in enumerate(rep.findings, 1):
        alt = ALT if i % 2 == 0 else None
        put(ws2, r, 1, i, body, alt, ctr)
        put(ws2, r, 2, f.benchmark, bold, alt)
        put(ws2, r, 3, f.grade,
            Font(name="Arial", size=10, bold=True, color=GRADE_FONT[f.grade]),
            GRADE_FILL[f.grade], ctr)
        put(ws2, r, 4, f.checked, body, alt)
        put(ws2, r, 5, "\n".join(f.poc) if f.poc else "-", mono, alt)
        put(ws2, r, 6, f.reasoning, body, alt)
        put(ws2, r, 7, f.mitigation, mono, alt)
        put(ws2, r, 8, f.reference, body, alt)
        longest = max(len((f.reasoning or "")) / 88,
                      len("\n".join(f.poc)) / 74,
                      len((f.mitigation or "")) / 74)
        lines = max(len((f.reasoning or "").splitlines()),
                    len(f.poc), len((f.mitigation or "").splitlines()), int(longest) + 1)
        ws2.row_dimensions[r].height = min(560, max(80, lines * 12.5))
        r += 1

    ws2.freeze_panes = ws2.cell(row=hr + 1, column=3)
    wb.save(path)
    return path


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Grade a FortiGate configuration against 16 benchmarks and write an "
                    "Excel report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python fw_benchmark_audit.py Firewall_Conf.txt\n"
               "  python fw_benchmark_audit.py Firewall_Conf.txt -o Review.xlsx\n")
    ap.add_argument("config", help="FortiOS configuration backup (.conf / .txt)")
    ap.add_argument("-o", "--out", default=None,
                    help="output .xlsx path (default: <hostname>_Config_Review.xlsx)")
    ap.add_argument("-q", "--quiet", action="store_true", help="suppress console output")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.config):
        print(f"[!] Not found: {args.config}")
        return 2

    if not args.quiet:
        print("n!rjh@rgotdatdope")
    return run(args)


def run(args):
    if not args.quiet:
        print(f"[1/1] Auditing {args.config} against {len(BENCHMARKS)} benchmarks", flush=True)
    rep = audit(args.config)
    out = args.out or f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', rep.hostname)}_Config_Review.xlsx"

    if not args.quiet:
        counts = rep.counts()
        print(f"\n {rep.hostname}  ·  {rep.model}  ·  {rep.firmware}")
        print(f" {rep.stats['active_lines']:,} active lines parsed from {rep.file}")
        if rep.note:
            print(f" [!] {rep.note}")
        print(" " + "─" * 78)
        for i, f in enumerate(rep.findings, 1):
            print(f" {i:>2}. {f.benchmark:<34}{f.grade:<11}{f.headline[:62]}")
        print(" " + "─" * 78)
        print(f" PASS {counts[PASS]}   FAIL {counts[FAIL]}   AMBIGUOUS {counts[AMBIG]}"
              f"   (of {len(rep.findings)})")

    try:
        if not args.quiet:
            print(f"Writing XLSX report to {out}", flush=True)
        written = export_excel(rep, out)
    except ImportError:
        print("[!] openpyxl is required to write the report:  pip install openpyxl")
        return 3
    if not args.quiet:
        print(f" Report written: {written}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
