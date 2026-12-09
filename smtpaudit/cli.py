"""SMTPAudit — mail servers on the internal network: open relay (tested at the RCPT stage only — DATA is never sent, so
no message is ever delivered), user enumeration through VRFY / EXPN / RCPT TO (compared with a random-name baseline),
unauthenticated internal sender spoofing, STARTTLS, the NTLM information an AUTH NTLM challenge leaks (Exchange:
internal host / domain names and Windows build), and the server software against known CVEs."""
from __future__ import annotations

import base64
import functools
import os
import re
import socket
import ssl
import threading

from . import __version__
from . import _core as core
from . import _dns as dns
from . import _eol as eol
from . import _ntlm as ntlm
from . import _services as services

PROBE_USERS = ["administrator", "admin", "root", "postmaster", "test", "info", "helpdesk", "backup"]
CONNECT_TIMEOUT = [2.0]


class SMTP:
    def __init__(self, host, port, timeout, helo, implicit_tls=False):
        s = socket.create_connection((host, port), timeout=min(timeout, CONNECT_TIMEOUT[0]))
        s.settimeout(timeout)
        if implicit_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host if not core_is_ip(host) else None)
        self.s, self.buf, self.helo = s, b"", helo
        self.log = []

    def close(self):
        try:
            self.s.sendall(b"QUIT\r\n")
        except OSError:
            pass
        try:
            self.s.close()
        except OSError:
            pass

    def _line(self):
        while b"\n" not in self.buf:
            c = self.s.recv(4096)
            if not c:
                raise OSError("connection closed")
            self.buf += c
            if len(self.buf) > 65536:
                break
        line, _, self.buf = self.buf.partition(b"\n")
        return line.rstrip(b"\r").decode("latin-1")

    def reply(self):
        lines = []
        while True:
            ln = self._line()
            lines.append(ln)
            if len(ln) < 4 or not ln[:3].isdigit() or ln[3] != "-":
                break
        code = int(lines[-1][:3]) if lines[-1][:3].isdigit() else 0
        return code, "\n".join(lines)

    def cmd(self, line):
        self.s.sendall(line.encode("latin-1") + b"\r\n")
        code, text = self.reply()
        self.log.append((line, code, text.splitlines()[-1][:160] if text else ""))
        return code, text

    def ehlo(self):
        code, text = self.cmd("EHLO " + self.helo)
        if code != 250:
            code, text = self.cmd("HELO " + self.helo)
            return code, []
        return code, [ln[4:].strip() for ln in text.splitlines()[1:]]

    def starttls(self, host):
        code, _ = self.cmd("STARTTLS")
        if code != 220:
            return False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.s = ctx.wrap_socket(self.s, server_hostname=host if not core_is_ip(host) else None)
        self.buf = b""
        return True


def core_is_ip(h):
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def banner_domain(banner: str) -> str:
    m = re.match(r"\d{3}[ -]([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", banner)
    if not m:
        return ""
    parts = m.group(1).lower().split(".")
    return ".".join(parts[1:]) if len(parts) > 2 else ".".join(parts)


def accepted(code) -> bool:
    return 200 <= code < 300


def relay_tests(domain: str, to: str):
    ext_from = "relaytest@relay-test.invalid"
    user, _, ext_dom = to.partition("@")
    tests = [("external -> external", ext_from, to), ("null sender -> external", "", to)]
    if domain:
        tests += [("internal sender -> external", "postmaster@" + domain, to),
                  ("percent hack", ext_from, "%s%%%s@%s" % (user, ext_dom, domain)),
                  ("source route", ext_from, "@%s:%s" % (domain, to)),
                  ("quoted local part", ext_from, '"%s@%s"@%s' % (user, ext_dom, domain))]
    return tests


def audit(target, args):
    host, port = target.host, target.port
    CONNECT_TIMEOUT[0] = args.connect_timeout
    hp = core.hostport(host, port)
    implicit = port == 465 or args.tls
    try:
        c = SMTP(host, port, args.timeout, args.helo, implicit)
    except (OSError, ssl.SSLError) as e:
        core.debug("%s: %s" % (hp, e))
        return None
    F = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    row = {"host": host, "port": port, "banner": "", "software": "", "starttls": "", "auth": "", "relay": "", "user_enum": "",
           "spoofing": "", "ntlm_name": "", "auth_tls": "", "spf": "", "dmarc": ""}
    domain = (args.domain or "").lower()
    try:
        code, banner = c.reply()
        if code != 220:
            core.debug("%s: no SMTP greeting (%s)" % (hp, banner[:60]))
            return None if code == 0 else ([dict(row, banner=banner[:120])], [])
        row["banner"] = banner.splitlines()[0][:150]
        _, caps = c.ehlo()
        up = [x.upper() for x in caps]
        row["starttls"] = "yes" if "STARTTLS" in up else ("implicit TLS" if implicit else "no")
        auth = sorted({m for x in up if x.startswith(("AUTH ", "AUTH=")) for m in re.split(r"[ =]", x, maxsplit=1)[1].split()})
        row["auth"] = " ".join(auth)
        domain = (args.domain or banner_domain(row["banner"]) or "").lower()

        if "STARTTLS" not in up and not implicit and not args.no_tls_finding:
            add("smtp-no-starttls", "low", "SMTP without STARTTLS", "%s does not offer STARTTLS: mail (and any SMTP AUTH) between "
                "this server and its peers crosses the network unencrypted." % hp, {"capabilities": caps},
                "Enable STARTTLS with a certificate from the internal CA.")

        # NTLM challenge (Exchange / IIS SMTP)
        if "NTLM" in auth and not args.no_ntlm:
            code, text = c.cmd("AUTH NTLM " + base64.b64encode(ntlm.negotiate()).decode())
            if code == 334:
                try:
                    ch = ntlm.parse_challenge(base64.b64decode(text.split()[-1]))
                    info = ch.as_dict()
                    row["ntlm_name"] = "%s\\%s" % (info["netbios_domain"], info["netbios_name"])
                    add("smtp-ntlm-info", "info", "SMTP AUTH NTLM discloses internal names", "%s's NTLM challenge names %s (%s) in "
                        "domain %s, OS %s." % (hp, info["dns_name"] or info["netbios_name"], info["netbios_name"], info["dns_domain"] or
                                                info["netbios_domain"], info["os_version"] or "?"), info,
                        "Expected on Exchange; restrict AUTH NTLM to authenticated / internal connectors if the leak matters.")
                except (ValueError, IndexError, base64.binascii.Error):
                    pass
            c.cmd("*")  # cancel the exchange
            c.cmd("RSET")

        # open relay: MAIL / RCPT only, RSET after each attempt
        if not args.no_relay:
            relayed = []
            for name, frm, to in relay_tests(domain, args.relay_to):
                code, _ = c.cmd("MAIL FROM:<%s>" % frm)
                if accepted(code):
                    code2, text2 = c.cmd("RCPT TO:<%s>" % to)
                    if accepted(code2):
                        relayed.append({"test": name, "from": frm, "to": to, "reply": text2.splitlines()[-1][:120]})
                c.cmd("RSET")
            row["relay"] = "OPEN (%d)" % len(relayed) if relayed else "closed"
            if relayed:
                add("smtp-open-relay", "high", "Open mail relay", "%s accepts unauthenticated mail for external domains at the RCPT "
                    "stage (%s). Anyone on the network can send spam / phishing through it with the organisation's reputation. "
                    "DATA was not sent, so nothing was delivered." % (hp, ", ".join(r["test"] for r in relayed)), {"accepted": relayed},
                    "Only relay for authenticated users and listed internal IP ranges (Postfix smtpd_relay_restrictions, Exchange "
                    "receive connector permissions, IIS SMTP relay restrictions).")

        # internal sender spoofing: unauthenticated mail from an internal address to an internal mailbox
        if domain and not args.no_spoof:
            code, _ = c.cmd("MAIL FROM:<%s@%s>" % (args.spoof_from, domain))
            ok = False
            if accepted(code):
                code2, _ = c.cmd("RCPT TO:<postmaster@%s>" % domain)
                ok = accepted(code2)
            c.cmd("RSET")
            row["spoofing"] = "accepted" if ok else "refused"
            if ok:
                add("smtp-internal-spoofing", "medium", "Unauthenticated mail from internal senders accepted", "%s accepts MAIL FROM "
                    "%s@%s to postmaster@%s without authentication: anyone on the network can send internal mail that appears to "
                    "come from any colleague (phishing, CEO fraud) unless SPF / DMARC is enforced for internal traffic." % (
                        hp, args.spoof_from, domain, domain), {"from": "%s@%s" % (args.spoof_from, domain)},
                    "Require authentication for internal senders on client-facing connectors, or enforce sender / IP binding "
                    "(Exchange: anonymous users cannot use accepted-domain senders; Postfix reject_sender_login_mismatch).")

        # user enumeration
        if not args.no_enum:
            found = enumerate_users(c, domain, args.users or PROBE_USERS)
            row["user_enum"] = " ".join(sorted(found["methods"])) or "no"
            if found["methods"]:
                add("smtp-user-enum", "medium", "SMTP user enumeration (%s)" % ", ".join(sorted(found["methods"])), "%s answers "
                    "differently for existing and non-existing users through %s: valid accounts (for password spraying) can be "
                    "listed without credentials. Confirmed: %s." % (hp, ", ".join(sorted(found["methods"])),
                                                                   ", ".join(found["users"][:10]) or "-"), found,
                    "Disable VRFY / EXPN (Postfix disable_vrfy_command=yes, Exim acl, Sendmail PrivacyOptions=goaway) and use "
                    "recipient verification that answers the same for unknown users, or tarpit / rate-limit RCPT.")
    except (OSError, ssl.SSLError, ValueError) as e:
        core.debug("%s: %s" % (hp, e))
    finally:
        c.close()
    if not row["banner"]:
        return None

    # the same AUTH / relay questions inside STARTTLS: some servers loosen their rules once the session is encrypted
    if row["starttls"] == "yes" and not args.no_tls_rerun:
        tls_checks(host, port, args, domain, row, add, hp)

    # SPF / DMARC for the mail domain, once per domain
    if domain and args.dns and not args.no_dmarc:
        policy_findings(domain, args, row, add)

    p, v = services._match(services._SMTP, row["banner"])
    row["software"] = ("%s %s" % (p, v)).strip()
    if p and v:
        a = eol.assess(p, v, banner=row["banner"])
        if a:
            for vuln in a.vulns:
                sev, extra = vuln.severity, ""
                needs = re.search(r"needs the (\w+) authenticator", vuln.note or "")
                if needs and needs.group(1).upper() not in row["auth"].split():
                    sev, extra = "low", " AUTH %s is not advertised on this port, so the vulnerable code is probably not reachable here." % needs.group(1).upper()
                add("smtp-" + vuln.cve.lower(), sev, "%s %s: %s (%s)" % (a.product, v, vuln.title, vuln.cve),
                    "%s announces %s %s.%s%s" % (hp, a.product, v, " Condition: " + vuln.note + "." if vuln.note else "", extra),
                    {"cve": vuln.cve, "banner": row["banner"]}, "Update %s to a fixed release." % a.product)
            if a.status == "end-of-life":
                add("smtp-eol", "medium", "End-of-life mail server: %s %s" % (a.product, v), a.reason + ".", {"banner": row["banner"]},
                    "Upgrade to a supported release.")
    return [row], F


def tls_checks(host, port, args, domain, row, add, hp):
    try:
        c = SMTP(host, port, args.timeout, args.helo)
    except (OSError, ssl.SSLError) as e:
        core.debug("%s tls: %s" % (hp, e))
        return
    try:
        if c.reply()[0] != 220:
            return
        c.ehlo()
        if not c.starttls(host):
            row["auth_tls"] = "(STARTTLS refused)"
            return
        _, caps = c.ehlo()
        up = [x.upper() for x in caps]
        auth = sorted({m for x in up if x.startswith(("AUTH ", "AUTH=")) for m in re.split(r"[ =]", x, maxsplit=1)[1].split()})
        row["auth_tls"] = " ".join(auth)
        if not args.no_relay and not row["relay"].startswith("OPEN"):
            relayed = []
            for name, frm, to in relay_tests(domain, args.relay_to):
                code, _ = c.cmd("MAIL FROM:<%s>" % frm)
                if accepted(code):
                    code2, text2 = c.cmd("RCPT TO:<%s>" % to)
                    if accepted(code2):
                        relayed.append({"test": name, "from": frm, "to": to, "reply": text2.splitlines()[-1][:120]})
                c.cmd("RSET")
            if relayed:
                row["relay"] = "OPEN in TLS (%d)" % len(relayed)
                add("smtp-open-relay", "high", "Open mail relay (inside STARTTLS)", "%s refuses to relay on the plain session but accepts "
                    "unauthenticated mail for external domains once STARTTLS is up (%s). DATA was not sent." % (
                        hp, ", ".join(r["test"] for r in relayed)), {"accepted": relayed, "tls": True},
                    "Relay only for authenticated users; TLS is not authentication (Postfix: smtpd_relay_restrictions without "
                    "permit_tls_clientcerts for unknown clients; Exchange receive connector permissions).")
    except (OSError, ssl.SSLError, ValueError) as e:
        core.debug("%s tls: %s" % (hp, e))
    finally:
        c.close()


_POLICY_DONE: set = set()
_POLICY_LOCK = threading.Lock()


def txt_records(server: str, name: str, timeout: float):
    m = dns.resolve(server, name, dns.TXT, timeout)
    if m is None:
        return None
    return ["".join(rr.data) for rr in m.answers if rr.type == dns.TXT and isinstance(rr.data, list)]


def policy_findings(domain, args, row, add):
    with _POLICY_LOCK:
        first = domain not in _POLICY_DONE
        _POLICY_DONE.add(domain)
    spf = txt_records(args.dns, domain, args.timeout)
    dmarc = txt_records(args.dns, "_dmarc." + domain, args.timeout)
    if spf is None or dmarc is None:
        core.debug("%s: no answer from %s for SPF / DMARC" % (domain, args.dns))
        return
    spf_rec = next((t for t in spf if t.lower().startswith("v=spf1")), "")
    dmarc_rec = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), "")
    m = re.search(r"(?:^|;)[ ]*p[ ]*=[ ]*(\w+)", dmarc_rec, re.I)
    policy = m.group(1).lower() if m else ""
    row["spf"] = spf_rec[:80] or "none"
    row["dmarc"] = ("p=" + policy) if dmarc_rec else "none"
    if not first:
        return
    if not spf_rec:
        add("smtp-no-spf", "low", "No SPF record for %s" % domain, "%s publishes no SPF record (asked %s): receivers cannot tell which "
            "servers may send its mail, which helps spoofed internal mail look genuine." % (domain, args.dns),
            {"domain": domain, "dns": args.dns}, "Publish an SPF record listing the organisation's mail servers, ending in -all.")
    if not dmarc_rec or policy in ("none", ""):
        add("smtp-weak-dmarc", "low", "DMARC %s for %s" % ("missing" if not dmarc_rec else "policy p=none", domain),
            "%s %s: spoofed mail from the domain is not rejected or quarantined by receivers that check DMARC." % (
                domain, "publishes no DMARC record" if not dmarc_rec else "publishes DMARC with p=none (monitoring only)"),
            {"domain": domain, "dmarc": dmarc_rec}, "Publish _dmarc.%s with p=quarantine or p=reject once SPF / DKIM are aligned." % domain)


def enumerate_users(c: SMTP, domain: str, users: list) -> dict:
    """Compares answers for probe users with a random, certainly unknown name; a method counts only if it tells the two
    apart."""
    rnd = "zz" + os.urandom(5).hex()
    out = {"methods": [], "users": [], "answers": {}}
    found = set()
    for method in ("VRFY", "EXPN", "RCPT"):
        def ask(u):
            if method == "RCPT":
                code, _ = c.cmd("MAIL FROM:<>")
                if not accepted(code):
                    return None
                code, _ = c.cmd("RCPT TO:<%s>" % (u + ("@" + domain if domain else "")))
                c.cmd("RSET")
                return code
            code, _ = c.cmd("%s %s" % (method, u))
            return code
        base = ask(rnd)
        if base is None or base in (500, 502, 504, 252) or base == 0:
            continue  # command unavailable, or a 252 'cannot verify' that answers everyone alike
        hits = []
        for u in users:
            code = ask(u)
            if code is not None and accepted(code) and not accepted(base):
                hits.append(u)
        out["answers"][method] = {"baseline": base}
        if hits:
            out["methods"].append(method)
            found.update(hits)
        if method == "RCPT" and not domain:
            break
    out["users"] = sorted(found)
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("smtp", "submission", "smtps"), ports=(25, 587, 465, 2525))
    targets = core.with_ports(targets, args.ports)
    report = core.Report("smtpaudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "servers")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("software", "SOFTWARE"), ("starttls", "STARTTLS"), ("relay", "RELAY"),
           ("user_enum", "USER ENUM"), ("spoofing", "SPOOFING"), ("ntlm_name", "NTLM NAME")]


def parser():
    p = core.base_parser("smtpaudit", "Mail server audit: open relay (RCPT stage only, no DATA), user enumeration (VRFY / EXPN / RCPT), "
                         "internal sender spoofing, STARTTLS, NTLM information leak, versions. No message is sent.", __version__,
                         epilog="examples:\n  smtpaudit 10.0.0.0/24\n  smtpaudit mail.corp.local --domain corp.local\n"
                                "  smtpaudit --from portprobe.json -o smtp.json --no-enum")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, default=[25, 587], help="ports for targets without one (default 25,587; 465 = implicit TLS)")
    g.add_argument("--domain", help="the organisation's mail domain (default: from the banner host name)")
    g.add_argument("--relay-to", default="relaytest@example.com", help="external recipient for the relay test (default relaytest@example.com)")
    g.add_argument("--spoof-from", default="ceo", help="local part used for the internal-spoofing test (default ceo)")
    g.add_argument("--users", type=lambda s: [u.strip() for u in s.split(",") if u.strip()], help="comma-separated user names for enumeration")
    g.add_argument("--helo", default="smtpaudit.local", help="EHLO name (default smtpaudit.local)")
    g.add_argument("--tls", action="store_true", help="implicit TLS on every port (465 always is)")
    g.add_argument("--no-relay", action="store_true", help="skip the open-relay test")
    g.add_argument("--no-enum", action="store_true", help="skip user enumeration")
    g.add_argument("--no-spoof", action="store_true", help="skip the internal-sender test")
    g.add_argument("--no-ntlm", action="store_true", help="do not request an NTLM challenge")
    g.add_argument("--no-tls-finding", action="store_true", help="do not report missing STARTTLS")
    g.add_argument("--no-tls-rerun", action="store_true", help="do not repeat the AUTH / relay checks inside STARTTLS")
    g.add_argument("--dns", metavar="SERVER", help="DNS server (a DC) for the SPF / DMARC lookups of the mail domain")
    g.add_argument("--no-dmarc", action="store_true", help="skip the SPF / DMARC lookups")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=8.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
