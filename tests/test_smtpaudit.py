import argparse
import base64
import socket
import struct
import threading

from smtpaudit import _core as core
from smtpaudit import cli


def ntlm_challenge():
    def av(i, s):
        v = s.encode("utf-16-le")
        return struct.pack("<HH", i, len(v)) + v
    target = "CORP".encode("utf-16-le")
    info = av(2, "CORP") + av(1, "EXCH01") + av(4, "corp.local") + av(3, "exch01.corp.local") + struct.pack("<HH", 0, 0)
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), 56) + struct.pack("<I", 0xE2898215)
            + b"\x11" * 8 + b"\x00" * 8 + struct.pack("<HHI", len(info), len(info), 56 + len(target)) + bytes([10, 0])
            + struct.pack("<H", 17763) + b"\x00\x00\x00\x0f" + target + info)


class FakeSMTP:
    """banner, EHLO capabilities and policies: relay (external RCPT accepted), users (known names), vrfy / expn modes,
    rcpt_check (unknown local users rejected at RCPT), internal_spoof."""

    def __init__(self, banner="220 mail.corp.local ESMTP Postfix", caps=("PIPELINING", "SIZE 1000", "STARTTLS", "AUTH PLAIN LOGIN"),
                 relay=False, users=("administrator", "postmaster"), vrfy="exact", expn="off", rcpt_check=True, internal_spoof=True,
                 domain="corp.local"):
        self.banner, self.caps, self.relay, self.users = banner, caps, relay, set(users)
        self.vrfy, self.expn, self.rcpt_check, self.internal_spoof, self.domain = vrfy, expn, rcpt_check, internal_spoof, domain
        self.cmds = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.session, args=(c,), daemon=True).start()

    def close(self):
        self.sock.close()

    def session(self, c):
        c.settimeout(5)
        f = c.makefile("rb")
        send = lambda s: c.sendall((s + "\r\n").encode())  # noqa: E731
        send(self.banner)
        mail_from = None
        try:
            for raw in f:
                line = raw.decode().strip()
                self.cmds.append(line)
                up = line.upper()
                if up.startswith("EHLO"):
                    send("\r\n".join(["250-mail"] + ["250-" + x for x in self.caps[:-1]] + ["250 " + self.caps[-1]]) if self.caps else "250 mail")
                elif up.startswith("AUTH NTLM"):
                    send("334 " + base64.b64encode(ntlm_challenge()).decode())
                elif line == "*":
                    send("501 5.7.0 Authentication cancelled")
                elif up.startswith(("VRFY", "EXPN")):
                    mode = self.vrfy if up.startswith("VRFY") else self.expn
                    user = line.split(" ", 1)[1].split("@")[0].lower()
                    if mode == "off":
                        send("502 5.5.1 Command not implemented")
                    elif mode == "252":
                        send("252 2.0.0 Cannot VRFY user")
                    else:
                        send("250 <%s@%s>" % (user, self.domain) if user in self.users else "550 5.1.1 unknown")
                elif up.startswith("MAIL FROM"):
                    mail_from = line[10:].strip("<> ")
                    send("250 2.1.0 Ok")
                elif up.startswith("RCPT TO"):
                    rcpt = line[8:].strip("<> ")
                    local, _, dom = rcpt.rpartition("@")
                    internal = dom == self.domain and "%" not in local and "@" not in local and ":" not in rcpt
                    if not internal:
                        send("250 2.1.5 Ok" if self.relay else "554 5.7.1 Relay access denied")
                    elif mail_from and mail_from.endswith("@" + self.domain) and not self.internal_spoof:
                        send("550 5.7.1 Client does not have permissions to send as this sender")
                    elif self.rcpt_check and local.lower() not in self.users:
                        send("550 5.1.1 User unknown")
                    else:
                        send("250 2.1.5 Ok")
                elif up.startswith("RSET"):
                    mail_from = None
                    send("250 2.0.0 Ok")
                elif up.startswith("DATA"):
                    send("554 no")
                elif up.startswith("QUIT"):
                    send("221 bye")
                    return
                else:
                    send("502 5.5.2 Error: command not recognized")
        except OSError:
            pass
        finally:
            c.close()


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, helo="smtpaudit.local", tls=False, domain=None, relay_to="relaytest@example.com",
                           spoof_from="ceo", users=None, no_relay=False, no_enum=False, no_spoof=False, no_ntlm=False, no_tls_finding=False,
                           no_tls_rerun=False, dns=None, no_dmarc=False)
    a.__dict__.update(kw)
    return a


def run(srv, **kw):
    return cli.audit(core.Target("127.0.0.1", srv.port), args(**kw))


def checks(res):
    return {f.check: f for f in res[1]}


def test_banner_domain():
    assert cli.banner_domain("220 mail.corp.local ESMTP Postfix") == "corp.local"
    assert cli.banner_domain("220 corp.local ESMTP") == "corp.local"
    assert cli.banner_domain("220 ESMTP ready") == ""


def test_relay_tests_list():
    names = [t[0] for t in cli.relay_tests("corp.local", "a@example.com")]
    assert names[0] == "external -> external" and "percent hack" in names and len(names) == 6
    assert len(cli.relay_tests("", "a@example.com")) == 2


def test_hardened_postfix():
    srv = FakeSMTP(vrfy="off", internal_spoof=False)
    try:
        res = run(srv)
        row = res[0][0]
        assert row["relay"] == "closed" and row["starttls"] == "yes" and row["spoofing"] == "refused" and row["software"] == "Postfix"
        # RCPT tells known from unknown users here: that is still enumeration
        assert set(checks(res)) == {"smtp-user-enum"} and checks(res)["smtp-user-enum"].evidence["methods"] == ["RCPT"]
        assert not any(x.upper().startswith("DATA") for x in srv.cmds)
    finally:
        srv.close()


def test_fully_hardened():
    srv = FakeSMTP(vrfy="252", rcpt_check=False, internal_spoof=False)
    try:
        assert run(srv)[1] == []
    finally:
        srv.close()


def test_open_relay_and_enum():
    srv = FakeSMTP(relay=True, vrfy="exact", expn="exact", caps=("SIZE 1",), banner="220 mx.corp.local ESMTP Exim 4.89")
    try:
        res = run(srv)
        c = checks(res)
        assert c["smtp-open-relay"].severity == "high" and len(c["smtp-open-relay"].evidence["accepted"]) == 6
        assert c["smtp-user-enum"].evidence["users"] == ["administrator", "postmaster"]
        assert set(c["smtp-user-enum"].evidence["methods"]) == {"VRFY", "EXPN", "RCPT"}
        assert c["smtp-no-starttls"].severity == "low" and c["smtp-internal-spoofing"].severity == "medium"
        assert c["smtp-cve-2019-10149"].severity == "critical"
        assert c["smtp-cve-2023-42115"].severity == "low" and "not advertised" in c["smtp-cve-2023-42115"].detail
        assert not any(x.upper().startswith("DATA") for x in srv.cmds)
        assert srv.cmds.count("RSET") >= 6
    finally:
        srv.close()


def test_ntlm_info():
    srv = FakeSMTP(caps=("STARTTLS", "AUTH NTLM GSSAPI"), banner="220 exch01.corp.local Microsoft ESMTP MAIL Service ready")
    try:
        res = run(srv)
        c = checks(res)
        assert c["smtp-ntlm-info"].evidence["dns_name"] == "exch01.corp.local" and c["smtp-ntlm-info"].evidence["os_version"] == "10.0.17763"
        assert res[0][0]["ntlm_name"] == "CORP\\EXCH01"
        assert "*" in srv.cmds
    finally:
        srv.close()


def test_explicit_domain_and_custom_users():
    srv = FakeSMTP(banner="220 ESMTP", users=("svc_backup",), rcpt_check=False)
    try:
        c = checks(run(srv, domain="corp.local", users=["svc_backup", "nobody1"]))
        assert c["smtp-user-enum"].evidence["users"] == ["svc_backup"]
    finally:
        srv.close()


def test_skip_options():
    srv = FakeSMTP(relay=True)
    try:
        res = run(srv, no_relay=True, no_enum=True, no_spoof=True, no_ntlm=True)
        assert res[1] == [] and res[0][0]["relay"] == "" and not any(x.startswith(("MAIL", "VRFY")) for x in srv.cmds)
    finally:
        srv.close()


def test_not_smtp_and_closed():
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)

    def h():
        c, _ = lst.accept()
        c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        c.close()
    threading.Thread(target=h, daemon=True).start()
    try:
        assert cli.audit(core.Target("127.0.0.1", lst.getsockname()[1]), args()) is None
    finally:
        lst.close()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args()) is None


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "--users", "a, b", "--domain", "corp.local"])
    assert a.users == ["a", "b"] and a.domain == "corp.local" and a.ports == [25, 587]


# --- final pass: checks inside STARTTLS, SPF / DMARC ---------------------------------------------------------------------
import os as _os
import shutil as _shutil
import ssl as _ssl
import subprocess as _sp
import tempfile as _tf

import pytest as _pytest


def _server_ctx():
    exe = _shutil.which("openssl")
    if not exe:
        _pytest.skip("openssl not available to make a throwaway test certificate")
    d = _tf.mkdtemp()
    key, crt = _os.path.join(d, "k.pem"), _os.path.join(d, "c.pem")
    if _sp.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=t"],
               capture_output=True).returncode:
        _pytest.skip("openssl could not make a certificate")
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    return ctx


class TLSRelaySMTP:
    """Refuses relay on plain sessions, relays once STARTTLS is up; AUTH only inside TLS."""

    def __init__(self):
        self.ctx = _server_ctx()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.session, args=(c,), daemon=True).start()

    def session(self, c):
        c.settimeout(5)
        tls = False
        crlf = bytes([13, 10])
        send = lambda s: c.sendall(s.encode() + crlf)  # noqa: E731
        send("220 mail.corp.local ESMTP Postfix")
        f = c.makefile("rb")
        try:
            while True:
                raw = f.readline()
                if not raw:
                    return
                up = raw.decode().strip().upper()
                if up.startswith("EHLO"):
                    caps = ["250-mail", "250-PIPELINING"] + (["250 AUTH PLAIN LOGIN"] if tls else ["250 STARTTLS"])
                    c.sendall(crlf.join(x.encode() for x in caps) + crlf)
                elif up == "STARTTLS":
                    send("220 2.0.0 Ready to start TLS")
                    c = self.ctx.wrap_socket(c, server_side=True)
                    f = c.makefile("rb")
                    tls = True
                elif up.startswith("MAIL FROM"):
                    send("250 2.1.0 Ok")
                elif up.startswith("RCPT TO"):
                    send("250 2.1.5 Ok" if tls else "554 5.7.1 Relay access denied")
                elif up.startswith("RSET"):
                    send("250 2.0.0 Ok")
                elif up.startswith("QUIT"):
                    send("221 bye")
                    return
                else:
                    send("502 5.5.2 Error")
        except (OSError, _ssl.SSLError):
            pass
        finally:
            c.close()

    def close(self):
        self.sock.close()


def test_relay_only_inside_starttls():
    srv = TLSRelaySMTP()
    try:
        res = cli.audit(core.Target("127.0.0.1", srv.port), args(no_enum=True, no_spoof=True))
        row = res[0][0]
        c = {f.check: f for f in res[1]}
        assert row["relay"].startswith("OPEN in TLS") and c["smtp-open-relay"].evidence["tls"] is True
        assert row["auth_tls"] == "LOGIN PLAIN" and row["auth"] == ""
    finally:
        srv.close()


def test_spf_dmarc(monkeypatch):
    answers = {"corp.local": ["v=spf1 mx -all"], "_dmarc.corp.local": ["v=DMARC1; p=none; rua=mailto:d@corp.local"]}
    monkeypatch.setattr(cli, "txt_records", lambda server, name, t: answers.get(name, []))
    cli._POLICY_DONE.clear()
    srv = FakeSMTP()
    try:
        res = cli.audit(core.Target("127.0.0.1", srv.port), args(domain="corp.local", dns="10.0.0.1", no_enum=True, no_tls_rerun=True))
        c = {f.check: f for f in res[1]}
        assert "smtp-weak-dmarc" in c and "smtp-no-spf" not in c and res[0][0]["dmarc"] == "p=none"
        res = cli.audit(core.Target("127.0.0.1", srv.port), args(domain="corp.local", dns="10.0.0.1", no_enum=True, no_tls_rerun=True))
        assert "smtp-weak-dmarc" not in {f.check for f in res[1]}       # once per domain
    finally:
        srv.close()
    cli._POLICY_DONE.clear()
    answers["_dmarc.corp.local"] = ["v=DMARC1; p=reject"]
    answers["corp.local"] = []
    srv = FakeSMTP()
    try:
        c = {f.check for f in cli.audit(core.Target("127.0.0.1", srv.port), args(domain="corp.local", dns="10.0.0.1", no_enum=True,
                                                                                    no_tls_rerun=True))[1]}
        assert "smtp-no-spf" in c and "smtp-weak-dmarc" not in c
    finally:
        srv.close()
