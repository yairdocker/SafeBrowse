"""VPN mode without Docker: configuration parsing, secret files, mode selection and topology verification."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import test_launch as base  # noqa: E402  the launcher harness: Recorder, LauncherCase
import fixture_paths  # noqa: E402
import test_vpn_capture as capture_fixtures  # noqa: E402  the scripted Docker and its packets
import verify  # noqa: E402
import vpn  # noqa: E402
import vpn_capture  # noqa: E402

safebrowse = base.safebrowse
COMPOSE, DOWN, SESSION_ID = base.COMPOSE, base.DOWN, base.SESSION_ID
WINDOWS, said, ws = base.WINDOWS, base.said, base.ws
link_directory, remove_link, is_link = fixture_paths.link_directory, fixture_paths.remove_link, fixture_paths.is_link


def link_entry(path, target):
    """A link at `path` to the file `target`. Windows: a file symlink needs a privilege these tests never use, so
    where it cannot be made the link is a junction (to the target's directory); both are refused as links."""
    try:
        Path(path).symlink_to(target)
    except OSError:
        if not WINDOWS:
            raise
        link_directory(path, Path(target).parent)


def remove_entry(path):
    """Remove whatever is at `path` without following it: a link or junction itself, a directory, or a file."""
    path = Path(path)
    if is_link(path):
        remove_link(path)
    elif path.is_dir():
        path.rmdir()
    else:
        path.unlink()


def host_source(*parts, root=None):
    """A bind source as Docker reports it for a file of this checkout: the host path itself. On Windows that
    is the absolute Windows path, as Docker Desktop 4.99 reports it."""
    if WINDOWS:
        return str(__import__("pathlib").PureWindowsPath(root or verify.DEFAULT.root, *parts))
    return (root or "/home/user/safebrowse") + "/" + "/".join(parts)
DIRECT, VPN = ("docker-compose.yml",), ("docker-compose.vpn.yml",)


def new_key():
    return base64.b64encode(os.urandom(32)).decode("ascii")


PRIVATE, PUBLIC = new_key(), new_key()
OTHER_SESSION = "f" * 16


def export(private=PRIVATE, public=PUBLIC, address="10.64.12.34/32,fc00:bbbb:bbbb:bb01::1:c22/128", dns="DNS = 10.64.0.1\n",
           allowed="0.0.0.0/0,::0/0", endpoint="185.213.154.68:51820", interface="", peer=""):
    """A file shaped like a Mullvad WireGuard export."""
    return (f"[Interface]\n# Device: Test Device\nPrivateKey = {private}\nAddress = {address}\n{dns}{interface}\n"
            f"[Peer]\nPublicKey = {public}\nAllowedIPs = {allowed}\nEndpoint = {endpoint}\n{peer}")


FINGERPRINT = vpn.fingerprint(vpn.parse(export()))


def within(seconds, function, *arguments):
    """Call `function` on a worker thread and hand its result, or its exception, back to the calling thread.

    Opening a FIFO by mistake blocks for ever, so the calls that could do so are bounded: running out of
    time is a failure, not a hung suite. Nothing is asserted on the worker thread, where a failed
    assertion would never reach unittest; the caller asserts on whatever comes back.
    """
    outcome = []

    def work():
        try:
            outcome.append((function(*arguments), None))
        except BaseException as error:  # handed to the caller, whatever it is
            outcome.append((None, error))
    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive() or not outcome:
        raise AssertionError(f"{getattr(function, '__name__', 'the call')} did not finish within {seconds} seconds")
    value, error = outcome[0]
    if error is not None:
        raise error
    return value


def refused(test, text, phrase, **options):
    with test.assertRaises(vpn.ConfigError) as caught:
        vpn.parse(text, **options)
    message = str(caught.exception)
    test.assertIn(phrase, message)
    # A refusal explains itself without repeating a key or the file.
    for secret in (PRIVATE, PUBLIC, PRIVATE[:12]):
        test.assertNotIn(secret, message)
    return message


class ParserTests(unittest.TestCase):
    def test_mullvad_export_is_reduced_to_ipv4_and_says_what_it_left_out(self):
        tunnel = vpn.parse(export())
        self.assertEqual(tunnel[:8], (PRIVATE, "10.64.12.34", PUBLIC, "", "185.213.154.68", 51820, vpn.DEFAULT_MTU, 0))
        notices = " | ".join(tunnel.notices)
        for phrase in ("IPv6 interface address was left out", "IPv6 route (::/0) was left out", "DNS setting was not used",
                       "keeps its own filtering resolvers"):
            self.assertIn(phrase, notices)
        self.assertEqual(len(tunnel.notices), 3)
        self.assertEqual(vpn.parse(export(dns="", address="10.64.12.34/32", allowed="0.0.0.0/0")).notices, ())

    def test_generated_configuration_is_minimal_and_round_trips(self):
        tunnel = vpn.parse(export(interface="MTU = 1380\n", peer=f"PresharedKey = {PUBLIC}\nPersistentKeepalive = 25\n"))
        text = vpn.render(tunnel)
        self.assertEqual(text, f"[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.64.12.34/32\nMTU = 1380\n\n[Peer]\n"
                               f"PublicKey = {PUBLIC}\nPresharedKey = {PUBLIC}\nAllowedIPs = 0.0.0.0/0\n"
                               "Endpoint = 185.213.154.68:51820\nPersistentKeepalive = 25\n")
        self.assertEqual(vpn.parse(text), tunnel._replace(notices=()))
        minimal = vpn.render(vpn.parse(export()))
        for absent in ("DNS", "fc00", "::", "Device", "#", "PresharedKey", "PersistentKeepalive", "\r"):
            self.assertNotIn(absent, minimal)
        self.assertEqual(minimal.count("\n"), 9)

    def test_formatting_variants_are_accepted(self):
        expected = vpn.parse(export())._replace(notices=())
        variants = (export().replace("\n", "\r\n"), "﻿" + export(), export().replace(" = ", "="),
                    export().replace("[Interface]", "[interface]").replace("[Peer]", "[PEER]"),
                    export().replace("PrivateKey", "privatekey").replace("AllowedIPs", "ALLOWEDIPS"),
                    export().replace("\n[Peer]", "\n  # a comment\n\t\n[Peer]"), export(allowed="::/0, 0.0.0.0/0"),
                    export(address="fc00:bbbb:bbbb:bb01::1:c22/128 , 10.64.12.34"))
        for text in variants:
            with self.subTest(text=text[:40]):
                self.assertEqual(vpn.parse(text)._replace(notices=()), expected)

    def test_keys_must_be_canonical_base64_of_32_bytes(self):
        bad = ("", "short", base64.b64encode(os.urandom(31)).decode(), base64.b64encode(os.urandom(33)).decode(),
               PRIVATE[:-1], PRIVATE + "=", PRIVATE[:-2] + "!=", PRIVATE.replace(PRIVATE[5], "-", 1) if "-" not in PRIVATE else "x",
               base64.b16encode(os.urandom(32)).decode(), PRIVATE[:-2] + ("B=" if PRIVATE[-2] != "B" else "C="), "é" * 44)
        for value in bad:
            for field, text in (("PrivateKey", export(private=value)), ("PublicKey", export(public=value)),
                                ("PresharedKey", export(peer=f"PresharedKey = {value}\n"))):
                with self.subTest(field=field, value=value[:12]), self.assertRaises(vpn.ConfigError) as caught:
                    vpn.parse(text)
                if value:
                    self.assertNotIn(value, str(caught.exception))
        # A non-canonical encoding of 32 bytes: the last character carries bits the decoder would drop.
        raw = base64.b64decode(PRIVATE)
        canonical = base64.b64encode(raw).decode()
        twisted = canonical[:-2] + chr(ord(canonical[-2]) + 1) + "="
        if base64.b64decode(twisted) == raw:
            refused(self, export(private=twisted), "PrivateKey is not")

    def test_endpoint_must_be_a_literal_public_ipv4_address_and_port(self):
        for endpoint, phrase in (("se-got-wg-001.relays.mullvad.net:51820", "literal IPv4"), ("[2a03:1b20:5:f011::a01f]:51820", "literal IPv4"),
                                 ("185.213.154.68", "literal IPv4"), ("185.213.154.68:", "literal IPv4"),
                                 ("185.213.154.68:0", "port"), ("185.213.154.68:65536", "port"), ("185.213.154.68:99999", "port"),
                                 ("185.213.154.999:51820", "literal IPv4"), ("185.213.154.68:51820 extra", "literal IPv4"),
                                 ("localhost:51820", "literal IPv4"), ("0x7f.1:51820", "literal IPv4"),
                                 ("10.0.0.5:51820", "not a public"), ("127.0.0.1:51820", "not a public"),
                                 ("192.168.1.10:51820", "not a public"), ("172.20.0.2:51820", "not a public"),
                                 ("169.254.1.1:51820", "not a public"), ("100.64.0.1:51820", "not a public"),
                                 ("198.18.0.20:51820", "not a public"), ("0.0.0.0:51820", "not a public"),
                                 ("224.0.0.1:51820", "not a public"), ("255.255.255.255:51820", "not a public")):
            with self.subTest(endpoint=endpoint):
                refused(self, export(endpoint=endpoint), phrase)
        self.assertEqual(vpn.parse(export(endpoint="185.213.154.68:1")).port, 1)
        self.assertEqual(vpn.parse(export(endpoint="185.213.154.68:65535")).port, 65535)

    def test_private_endpoints_exist_only_for_python_fixtures(self):
        text = export(endpoint="198.18.0.20:51820")
        refused(self, text, "not a public")
        self.assertEqual(vpn.parse(text, allow_private_endpoint=True).endpoint, "198.18.0.20")
        # Nothing on the command line or in the environment can turn it on.
        self.assertFalse(safebrowse.Session().private_vpn_endpoint)
        source = (ROOT / "scripts/safebrowse.py").read_text(encoding="utf-8")
        self.assertEqual(source.count("private_vpn_endpoint"), 3)  # the Session field and its two uses
        self.assertNotIn("environ", source[source.index("def choose_tunnel"):source.index("def check_model")])

    def test_interface_address_must_be_one_ipv4_host(self):
        for address, phrase in (("fc00:bbbb:bbbb:bb01::1:c22/128", "exactly one IPv4"), ("10.64.0.2/32,10.64.0.3/32", "exactly one IPv4"),
                                ("10.64.0.2/24", "single host address"), ("10.64.0.0/10", "single host address"),
                                ("not-an-address", "not an IP address"), ("10.64.0.2/32,", "empty entry"),
                                ("10.64.0.2/33", "not an IP address"), ("10.64.0.2/32,fc00::zz/128", "not an IP address")):
            with self.subTest(address=address):
                refused(self, export(address=address), phrase)

    def test_only_full_tunnel_routing_is_accepted_and_ipv6_is_never_partly_kept(self):
        for allowed, phrase in (("::/0", "must include 0.0.0.0/0"), ("10.0.0.0/8", "split or partial"),
                                ("0.0.0.0/0,10.0.0.0/8", "split or partial"), ("0.0.0.0/1,128.0.0.0/1", "split or partial"),
                                ("0.0.0.0/0,::/1", "split or partial"), ("0.0.0.0/0,fc00::/7", "split or partial"),
                                ("0.0.0.0/0,2000::/3", "split or partial"), ("0.0.0.0/0,", "empty entry"),
                                ("everything", "not an IP network"), ("0.0.0.0/33", "not an IP network")):
            with self.subTest(allowed=allowed):
                refused(self, export(allowed=allowed), phrase)
        for allowed in ("0.0.0.0/0", "0.0.0.0/0,::/0", "0.0.0.0/0, ::0/0", "::/0,0.0.0.0/0"):
            with self.subTest(allowed=allowed):
                tunnel = vpn.parse(export(allowed=allowed))
                self.assertIn("AllowedIPs = 0.0.0.0/0\n", vpn.render(tunnel))
                self.assertNotIn("::", vpn.render(tunnel))

    def test_mtu_and_keepalive_ranges(self):
        for line, phrase in (("MTU = 1279", "MTU must be"), ("MTU = 1421", "MTU must be"), ("MTU = 9000", "MTU must be"),
                             ("MTU = -1", "MTU must be"), ("MTU = 1380.5", "MTU must be"), ("MTU = auto", "MTU must be")):
            with self.subTest(line=line):
                refused(self, export(interface=line + "\n"), phrase)
        for line in ("PersistentKeepalive = 65536", "PersistentKeepalive = -1", "PersistentKeepalive = off", "PersistentKeepalive = 25s"):
            with self.subTest(line=line):
                refused(self, export(peer=line + "\n"), "PersistentKeepalive must be")
        self.assertEqual(vpn.parse(export(interface="MTU = 1280\n")).mtu, 1280)
        self.assertEqual(vpn.parse(export(interface="MTU = 1420\n")).mtu, 1420)
        self.assertEqual(vpn.parse(export(peer="PersistentKeepalive = 0\n")).keepalive, 0)
        self.assertEqual(vpn.parse(export(peer="PersistentKeepalive = 65535\n")).keepalive, 65535)

    def test_exactly_one_interface_and_one_peer(self):
        second_peer = f"[Peer]\nPublicKey = {new_key()}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.213.154.69:51820\n"
        refused(self, export() + second_peer, "more than one [Peer]")
        refused(self, export() + "[Interface]\n", "more than one [Interface]")
        refused(self, export() + "[peer]\n", "more than one [Peer]")
        refused(self, export().split("[Peer]")[0], "no [Peer] section")
        refused(self, "[Peer]" + export().split("[Peer]")[1], "no [Interface] section")
        refused(self, "", "no [Interface] section")
        refused(self, export() + "[WireGuard]\nKey = 1\n", "unsupported section")
        refused(self, "PrivateKey = x\n" + export(), "outside any section")

    def test_duplicate_fields_are_rejected_whatever_their_case(self):
        for extra, where in ((f"PrivateKey = {new_key()}\n", "interface"), ("address = 10.64.0.9/32\n", "interface"),
                             ("DNS = 1.1.1.1\n", "interface"), ("MTU = 1300\nmtu = 1400\n", "interface")):
            with self.subTest(extra=extra[:12]):
                refused(self, export(interface=extra), "more than once")
        for extra in (f"PUBLICKEY = {new_key()}\n", "Endpoint = 185.213.154.69:51820\n", "allowedips = 0.0.0.0/0\n",
                      "PersistentKeepalive = 1\nPersistentKeepalive = 2\n"):
            with self.subTest(extra=extra[:12]):
                refused(self, export(peer=extra), "more than once")

    def test_command_hooks_are_rejected_and_never_run(self):
        marker = Path(tempfile.gettempdir()) / ("safebrowse-hook-" + os.urandom(4).hex())
        for name in ("PreUp", "PostUp", "PreDown", "PostDown", "postup", "POSTDOWN"):
            for where in ("interface", "peer"):
                with self.subTest(name=name, where=where):
                    message = refused(self, export(**{where: f"{name} = touch {marker}\n"}), "command hook")
                    self.assertNotIn(str(marker), message)
                    self.assertIn("without a kill switch", message)
        refused(self, export(interface="PostUp = iptables -I OUTPUT ! -o %i -m mark ! --mark $(wg show %i fwmark) -j REJECT\n"),
                "command hook")
        self.assertFalse(marker.exists())

    def test_unsupported_directives_and_includes_are_rejected(self):
        for line in ("ListenPort = 51820", "Table = off", "FwMark = 51820", "SaveConfig = true", "Jc = 4", "Unknown = 1"):
            with self.subTest(line=line):
                refused(self, export(interface=line + "\n"), "does not support")
        for line in ("Table = off", "PrivateKey = " + new_key(), "DNS = 1.1.1.1", "MTU = 1300"):
            with self.subTest(peer_line=line[:12]):
                refused(self, export(peer=line + "\n"), "does not support")
        for line in ("include /etc/wireguard/other.conf", "#include other.conf", "# include other.conf", "!include other.conf",
                     "@include other.conf", "Include = other.conf"):
            with self.subTest(line=line):
                refused(self, export(interface=line + "\n"), "include")
        for line in ("just words", "= value", "Private Key = x", "MTU", "MTU ="):
            with self.subTest(line=line):
                with self.assertRaises(vpn.ConfigError):
                    vpn.parse(export(interface=line + "\n"))

    def test_control_characters_and_oversized_input_are_rejected(self):
        for character in ("\0", "\x1b", "\x7f", "\x08", "\x0b"):
            with self.subTest(character=repr(character)):
                refused(self, export(interface=f"MTU = 13{character}80\n"), "control character")
        refused(self, export() + "#" * vpn.SIZE_LIMIT, "too large")

    def test_missing_required_fields(self):
        for field in ("PrivateKey", "Address"):
            text = "\n".join(line for line in export().split("\n") if not line.startswith(field))
            refused(self, text, f"[Interface] has no '{field.lower()}'")
        for field in ("PublicKey", "AllowedIPs", "Endpoint"):
            text = "\n".join(line for line in export().split("\n") if not line.startswith(field))
            refused(self, text, f"[Peer] has no '{field.lower()}'")


class FirewallRuleTests(unittest.TestCase):
    def setUp(self):
        self.tunnel = vpn.parse(export())

    def test_rules_are_exactly_the_reviewed_set(self):
        self.assertEqual(vpn.firewall_rules("172.31.9.0/24", self.tunnel), """iptables -N SAFEBROWSE_INPUT
iptables -A SAFEBROWSE_INPUT -i lo -j RETURN
iptables -A SAFEBROWSE_INPUT -i tun0 -j RETURN
iptables -A SAFEBROWSE_INPUT -s 172.31.9.0/24 -i sbx0 -p tcp -m tcp --dport 3128 -j ACCEPT
iptables -A SAFEBROWSE_INPUT -s 185.213.154.68/32 -i egr0 -p udp -m udp --sport 51820 -m conntrack --ctstate ESTABLISHED -j ACCEPT
iptables -A SAFEBROWSE_INPUT -j DROP
iptables -I INPUT 1 -j SAFEBROWSE_INPUT
iptables -N SAFEBROWSE_OUTPUT
iptables -A SAFEBROWSE_OUTPUT -d 127.0.0.11/32 -j DROP
iptables -A SAFEBROWSE_OUTPUT -o lo -j RETURN
iptables -A SAFEBROWSE_OUTPUT -o tun0 -j RETURN
iptables -A SAFEBROWSE_OUTPUT -d 172.31.9.0/24 -o sbx0 -p tcp -m tcp --sport 3128 -m conntrack --ctstate ESTABLISHED -j ACCEPT
iptables -A SAFEBROWSE_OUTPUT -d 185.213.154.68/32 -o egr0 -p udp -m udp --dport 51820 -j ACCEPT
iptables -A SAFEBROWSE_OUTPUT -j DROP
iptables -I OUTPUT 1 -j SAFEBROWSE_OUTPUT
iptables -I FORWARD 1 -j DROP
""")

    def test_restrictions_precede_every_broader_rule_and_open_no_address_range(self):
        lines = vpn.firewall_rules("172.31.9.0/24", self.tunnel).splitlines()
        # Jumps are inserted at position 1, ahead of whatever Gluetun appended; each chain ends in DROP.
        self.assertEqual([line for line in lines if " -I " in line],
                         ["iptables -I INPUT 1 -j SAFEBROWSE_INPUT", "iptables -I OUTPUT 1 -j SAFEBROWSE_OUTPUT",
                          "iptables -I FORWARD 1 -j DROP"])
        for chain, rules in vpn.chain_rules("172.31.9.0/24", "185.213.154.68", 51820).items():
            self.assertEqual(rules[-1], f"-A {chain} -j DROP")
            accepts = [rule for rule in rules if rule.endswith("-j ACCEPT")]
            self.assertEqual(len(accepts), 2)
            for rule in accepts:  # an interface, a protocol and a port, every time
                self.assertRegex(rule, r" -[io] (sbx0|egr0) -p (tcp|udp) -m (tcp|udp) --[sd]port \d+ ")
        text = "\n".join(lines)
        for wide in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "0.0.0.0/0", "-j ACCEPT\niptables -A SAFEBROWSE_INPUT -j ACCEPT",
                     "RELATED", "-p icmp", "ip6tables", "eth0", "--dport 53", "8000", "9999"):
            self.assertNotIn(wide, text)
        output = vpn.chain_rules("172.31.9.0/24", "185.213.154.68", 51820)["SAFEBROWSE_OUTPUT"]
        self.assertEqual(output[0], "-A SAFEBROWSE_OUTPUT -d 127.0.0.11/32 -j DROP")  # before loopback is let through
        self.assertLess(output.index("-A SAFEBROWSE_OUTPUT -d 127.0.0.11/32 -j DROP"), output.index("-A SAFEBROWSE_OUTPUT -o lo -j RETURN"))

    def test_rules_follow_the_selected_subnet_and_reject_bad_input(self):
        self.assertIn("-s 10.231.4.0/24 -i sbx0", vpn.firewall_rules("10.231.4.0/24", self.tunnel))
        for subnet in ("10.231.4.0/24; rm -rf /", "10.231.4.1/24", "::/0", "", "10.231.4.0/24\niptables -P INPUT ACCEPT"):
            with self.subTest(subnet=subnet), self.assertRaises(ValueError):
                vpn.firewall_rules(subnet, self.tunnel)

    def test_compose_inputs_carry_no_key(self):
        tunnel = vpn.parse(export(interface="MTU = 1380\n", peer=f"PresharedKey = {new_key()}\nPersistentKeepalive = 25\n"))
        settings = vpn.environment(tunnel, Path("/tmp/x"))
        self.assertEqual(settings, {"SAFEBROWSE_VPN_DIR": str(Path("/tmp/x")), "SAFEBROWSE_VPN_MTU": "1380", "SAFEBROWSE_VPN_KEEPALIVE": "25s",
                                    "SAFEBROWSE_VPN_FINGERPRINT": vpn.fingerprint(tunnel)})
        self.assertRegex(settings["SAFEBROWSE_VPN_FINGERPRINT"], r"^[0-9a-f]{64}$")
        self.assertEqual(vpn.environment(self.tunnel, "d")["SAFEBROWSE_VPN_KEEPALIVE"], "0")
        for value in list(settings.values()) + [vpn.firewall_rules("172.31.9.0/24", tunnel)]:
            for secret in (tunnel.private_key, tunnel.public_key, tunnel.preshared_key):
                self.assertNotIn(secret, value)


class BoundedCallTests(unittest.TestCase):
    """`within` is what makes the FIFO cases safe to run; it must report what happened, not swallow it."""

    def test_result_exception_and_overrun_all_reach_the_caller(self):
        self.assertEqual(within(5, lambda value: value * 2, 21), 42)
        self.assertRaisesRegex(vpn.ConfigError, "refused", within, 5, lambda: (_ for _ in ()).throw(vpn.ConfigError("refused")))
        # The case the earlier tests could not detect: the call completes without raising.
        with self.assertRaises(AssertionError):
            self.assertRaisesRegex(vpn.ConfigError, "refused", within, 5, lambda: "accepted")
        release = threading.Event()
        try:
            self.assertRaisesRegex(AssertionError, "did not finish within 0.05 seconds", within, 0.05, release.wait)
        finally:
            release.set()


class SecretFileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(fixture_paths.mkdtemp("safebrowse-vpn-unit-")).resolve()
        self.addCleanup(__import__("shutil").rmtree, self.root, True)
        self.source = self.root / "mullvad.conf"
        self.source.write_text(export(), encoding="utf-8", newline="\n")
        self.source.chmod(0o600)
        self.tunnel = vpn.parse(export())

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_source_is_read_but_never_changed(self):
        if WINDOWS:
            fixture_paths.icacls(self.source, "/grant", "*S-1-5-32-545:(R)")   # Users may read it
        else:
            self.source.chmod(0o644)
        before = (self.source.read_bytes(), fixture_paths.permissions(self.source), self.source.stat().st_mtime_ns)
        text, notices = vpn.read_source(self.source)
        self.assertEqual(text, export())
        self.assertIn("readable by other users", notices[0])
        self.assertNotIn("chmod", notices[0] if WINDOWS else "")
        self.assertEqual((self.source.read_bytes(), fixture_paths.permissions(self.source),
                          self.source.stat().st_mtime_ns), before)
        if WINDOWS:
            fixture_paths.icacls(self.source, "/remove:g", "*S-1-5-32-545")
        else:
            self.source.chmod(0o600)
        self.assertEqual(vpn.read_source(self.source)[1], ())

    def test_links_and_non_regular_sources_are_rejected(self):
        link, directory, fifo = self.root / "link.conf", self.root / "dir.conf", self.root / "fifo.conf"
        link_entry(link, self.source)
        directory.mkdir()
        cases = [(link, "symbolic link"), (directory, "not a regular file"), (self.root / "absent.conf", "could not be opened")]
        if hasattr(os, "mkfifo"):
            os.mkfifo(fifo)
            cases.append((fifo, "not a regular file"))
        for path, phrase in cases:
            with self.subTest(path=path.name):
                # Bounded, because a FIFO must not hang the launcher; asserted here, on the test's own thread.
                self.assertRaisesRegex(vpn.ConfigError, phrase, within, 5, vpn.read_source, path)
        (self.root / "big.conf").write_bytes(b"#" * (vpn.SIZE_LIMIT + 1))
        self.assertRaisesRegex(vpn.ConfigError, "too large", vpn.read_source, self.root / "big.conf")
        (self.root / "binary.conf").write_bytes(b"\xff\xfe\x00[Interface]")
        self.assertRaisesRegex(vpn.ConfigError, "not text", vpn.read_source, self.root / "binary.conf")

    def test_staged_configuration_is_private_and_created_exclusively(self):
        with patch.object(os, "umask", wraps=os.umask):
            old = os.umask(0)  # even a permissive umask must not widen anything
            try:
                directory = vpn.stage(self.root, SESSION_ID, self.tunnel)
            finally:
                os.umask(old)
        self.assertEqual(directory, self.root / ".runtime/vpn" / SESSION_ID)
        fixture_paths.assert_private_file(self, self.root / ".runtime/vpn", directory=True)
        fixture_paths.assert_private_file(self, directory, directory=True)
        fixture_paths.assert_private_file(self, directory / "wg0.conf")
        self.assertEqual((directory / "wg0.conf").read_text(encoding="utf-8"), vpn.render(self.tunnel))
        self.assertEqual(sorted(p.name for p in directory.iterdir()), ["wg0.conf"])
        # A second session never reuses or overwrites the first one's directory.
        other = self.tunnel._replace(endpoint="185.213.154.69")
        with self.assertRaises(FileExistsError):
            vpn.stage(self.root, SESSION_ID, other)
        self.assertEqual((directory / "wg0.conf").read_text(encoding="utf-8"), vpn.render(self.tunnel))
        second = vpn.stage(self.root, "f" * 16, other)
        self.assertEqual(vpn.sessions(self.root), [SESSION_ID, "f" * 16])
        self.assertNotEqual((second / "wg0.conf").read_text(encoding="utf-8"), (directory / "wg0.conf").read_text(encoding="utf-8"))

    def test_rules_are_replaced_atomically_and_stay_private(self):
        directory = vpn.stage(self.root, SESSION_ID, self.tunnel)
        vpn.write_rules(self.root, SESSION_ID, "172.31.0.0/24", self.tunnel)
        vpn.write_rules(self.root, SESSION_ID, "172.31.1.0/24", self.tunnel)
        self.assertEqual((directory / "post-rules.txt").read_text(encoding="utf-8"), vpn.firewall_rules("172.31.1.0/24", self.tunnel))
        fixture_paths.assert_private_file(self, directory / "post-rules.txt")
        self.assertEqual(sorted(p.name for p in directory.iterdir()), ["post-rules.txt", "wg0.conf"])
        # A leftover or planted temporary name is replaced, never followed: a link, or another name for someone's file.
        target = self.root / "elsewhere"
        target.write_text("untouched", encoding="utf-8", newline="\n")
        planted = [lambda: link_entry(directory / ".post-rules.txt.new", target)]
        if WINDOWS:
            planted.append(lambda: os.link(target, directory / ".post-rules.txt.new"))
        for plant in planted:
            plant()
            vpn.write_rules(self.root, SESSION_ID, "172.31.2.0/24", self.tunnel)
            self.assertEqual(target.read_text(encoding="utf-8"), "untouched")
            self.assertFalse(is_link(directory / "post-rules.txt"))
            self.assertEqual(os.stat(directory / "post-rules.txt").st_nlink, 1)
            self.assertEqual(sorted(p.name for p in directory.iterdir()), ["post-rules.txt", "wg0.conf"])
            fixture_paths.assert_private_file(self, directory / "post-rules.txt")
        # Rules are only ever written into a session that was staged.
        self.assertRaisesRegex(vpn.ConfigError, "is missing", vpn.write_rules, self.root, "f" * 16, "172.31.2.0/24", self.tunnel)

    def test_unsafe_store_locations_are_refused(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        link_directory(self.root / ".runtime", elsewhere)
        self.assertRaisesRegex(vpn.StorageError, r"^\.runtime is a symbolic link", vpn.stage, self.root, SESSION_ID, self.tunnel)
        remove_link(self.root / ".runtime")
        (self.root / ".runtime").mkdir(mode=0o755)
        link_directory(self.root / ".runtime/vpn", elsewhere)
        self.assertRaisesRegex(vpn.StorageError, r"^\.runtime/vpn is a symbolic link", vpn.stage, self.root, SESSION_ID, self.tunnel)
        self.assertEqual(list(elsewhere.iterdir()), [])
        remove_link(self.root / ".runtime/vpn")
        for session in ("", "../../etc", "0123456789ABCDEF", "0123456789abcde", "0123456789abcdef0", "none"):
            with self.subTest(session=session):
                self.assertRaisesRegex(vpn.ConfigError, "session identifier", vpn.stage, self.root, session, self.tunnel)
        self.assertFalse((self.root / ".runtime/vpn").exists() and list((self.root / ".runtime/vpn").iterdir()))

    def test_stored_configuration_is_reused_only_when_intact(self):
        directory = vpn.stage(self.root, SESSION_ID, self.tunnel)
        expected = vpn.fingerprint(self.tunnel)
        self.assertEqual(vpn.load(self.root, SESSION_ID, expected), self.tunnel._replace(notices=()))
        path = directory / "wg0.conf"
        intact = path.read_text(encoding="utf-8")
        for damaged in (intact.replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0,::/0"), intact + "PostUp = id\n",
                        intact.replace("\n", "\r\n"), intact + "\n", intact.replace("[Peer]", "[Peer]\n# note"), "", "garbage",
                        intact.replace("185.213.154.68", "10.0.0.5"), "\xff"):
            with self.subTest(damaged=damaged[-30:]):
                path.write_bytes(damaged.encode("latin-1"))
                self.assertRaisesRegex(vpn.ConfigError, "not the one this session was started with", vpn.load, self.root,
                                       SESSION_ID, expected)
                # Even a caller holding the damaged file's own hash gets nothing that is not canonical.
                own = __import__("hashlib").sha256(damaged.encode("latin-1")).hexdigest()
                self.assertRaises(vpn.ConfigError, vpn.load, self.root, SESSION_ID, own)
        path.write_text(intact, encoding="utf-8", newline="\n")
        for missing in ("", None, "0" * 63, "G" * 64, expected.upper(), expected + "0", "sha256:" + expected):
            self.assertRaisesRegex(vpn.ConfigError, "does not record which configuration", vpn.load, self.root, SESSION_ID, missing)
        path.unlink()
        self.assertRaisesRegex(vpn.ConfigError, "is missing", vpn.load, self.root, SESSION_ID, expected)
        link_entry(path, self.source)
        self.assertRaisesRegex(vpn.StorageError, "wg0.conf is a symbolic link", vpn.load, self.root, SESSION_ID, expected)
        if WINDOWS:
            # Another name for a file is refused as well: it could be someone else's file under this name.
            remove_link(path)
            os.link(self.source, path)
            self.assertRaisesRegex(vpn.StorageError, "wg0.conf has more than one hard link", vpn.load, self.root,
                                   SESSION_ID, expected)
            path.unlink()
        self.assertEqual(self.source.read_text(encoding="utf-8"), export())
        for session in ("manual", "", "../x"):
            self.assertRaisesRegex(vpn.ConfigError, "session identifier", vpn.load, self.root, session, expected)

    def test_cleanup_removes_only_generated_files_and_never_the_source(self):
        vpn.stage(self.root, SESSION_ID, self.tunnel)
        vpn.write_rules(self.root, SESSION_ID, "172.31.0.0/24", self.tunnel)
        second = vpn.stage(self.root, "f" * 16, self.tunnel)
        self.assertEqual(vpn.discard(self.root, keep=("f" * 16,)), [])
        self.assertEqual(vpn.sessions(self.root), ["f" * 16])
        # A file SafeBrowse did not write is left alone, and the incomplete cleanup is reported.
        (second / "notes.txt").write_text("mine", encoding="utf-8", newline="\n")
        (session, reason), = vpn.discard(self.root)
        self.assertEqual(session, "f" * 16)
        self.assertIn("1 entry that SafeBrowse did not create", reason)
        self.assertNotIn("notes.txt", reason)   # a file name someone else chose is never echoed
        self.assertEqual({p.name: p.read_text(encoding="utf-8") for p in second.iterdir()}, {"notes.txt": "mine"})
        self.assertFalse(vpn.remove(self.root, "f" * 16))
        (second / "notes.txt").unlink()
        self.assertTrue(vpn.remove(self.root, "f" * 16))
        self.assertTrue(vpn.remove(self.root, "f" * 16))   # already gone
        self.assertFalse(vpn.remove(self.root, "../x"))
        # A link named like a session is never entered, and names outside the pattern are not touched.
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "wg0.conf").write_text("keep", encoding="utf-8", newline="\n")
        link_directory(self.root / ".runtime/vpn" / ("e" * 16), outside)
        (self.root / ".runtime/vpn/keep-me").mkdir()
        (session, reason), = vpn.discard(self.root)
        self.assertEqual(session, "e" * 16)
        self.assertIn("is a symbolic link", reason)
        self.assertEqual((outside / "wg0.conf").read_text(encoding="utf-8"), "keep")
        self.assertTrue(is_link(self.root / ".runtime/vpn" / ("e" * 16)))
        self.assertTrue((self.root / ".runtime/vpn/keep-me").is_dir())
        self.assertRaisesRegex(vpn.StorageError, "is a symbolic link", vpn.sessions, self.root)   # never "no VPN session"
        self.assertEqual(self.source.read_text(encoding="utf-8"), export())
        self.assertEqual(vpn.sessions(self.root / "nowhere"), [])


def snapshot(path):
    """Everything under `path` without following links: {relative name: (kind, permissions, content or link target)}.

    Links and (on Windows) junctions are recorded and never entered. Permissions are the mode bits
    on POSIX and the owner and DACL on Windows.
    """
    found, pending = {}, [Path(path)]
    while pending:
        try:
            entries = sorted(pending.pop().iterdir())
        except PermissionError:
            continue  # a directory that cannot be listed is recorded by its parent, as os.walk would
        for entry in entries:
            status = os.lstat(entry)
            if is_link(entry):
                detail = ("link", os.readlink(entry))
            elif stat.S_ISREG(status.st_mode):
                detail = ("file", fixture_paths.permissions(entry), entry.read_bytes())
            elif stat.S_ISDIR(status.st_mode):
                detail = ("directory", fixture_paths.permissions(entry))
                pending.append(entry)
            else:
                detail = ("other", stat.S_IFMT(status.st_mode), stat.S_IMODE(status.st_mode))
            found[str(entry.relative_to(path))] = detail
    return found


class StorageBoundaryTests(unittest.TestCase):
    """stage, load, sessions, write_rules, remove and discard all stop at one checked boundary below the checkout."""

    def setUp(self):
        self.base = Path(fixture_paths.mkdtemp("safebrowse-vpn-boundary-")).resolve()
        self.addCleanup(self.clean)
        self.root, self.elsewhere = self.base / "checkout", self.base / "elsewhere"
        self.root.mkdir()
        self.elsewhere.mkdir()
        self.tunnel = vpn.parse(export())
        self.expected = vpn.fingerprint(self.tunnel)
        # Real VPN storage that belongs to something else: another checkout, or a backup.
        vpn.stage(self.elsewhere, SESSION_ID, self.tunnel)
        vpn.write_rules(self.elsewhere, SESSION_ID, SUBNET, self.tunnel)
        (self.elsewhere / "sentinel.txt").write_text("outside", encoding="utf-8", newline="\n")
        (self.elsewhere / "sentinel.txt").chmod(0o640)
        self.outside = snapshot(self.elsewhere)

    def clean(self):
        for current, directories, _ in os.walk(self.base):
            for name in directories:
                if not is_link(Path(current) / name) and not WINDOWS:
                    os.chmod(Path(current) / name, 0o700)
        __import__("shutil").rmtree(self.base, True)

    def local(self, session=SESSION_ID):
        """An ordinary stored session in the checkout."""
        directory = vpn.stage(self.root, session, self.tunnel)
        vpn.write_rules(self.root, session, SUBNET, self.tunnel)
        return directory

    def operations(self):
        return {"stage": lambda: vpn.stage(self.root, OTHER_SESSION, self.tunnel),
                "load": lambda: vpn.load(self.root, SESSION_ID, self.expected),
                "sessions": lambda: vpn.sessions(self.root),
                "write_rules": lambda: vpn.write_rules(self.root, SESSION_ID, SUBNET, self.tunnel),
                "discard": lambda: vpn.discard(self.root)}

    def assertAllRefuse(self, phrase, skip=()):
        """Every operation raises StorageError naming the unsafe path; nothing here or outside changes."""
        before = snapshot(self.root)
        for name, operation in self.operations().items():
            if name in skip:
                continue
            with self.subTest(operation=name):
                with self.assertRaises(vpn.StorageError) as caught:
                    operation()
                message = str(caught.exception)
                self.assertRegex(message, phrase)
                self.assertIn("will not read, write or delete", message)   # says what to do, not just what is wrong
                for secret in (PRIVATE, PUBLIC):
                    self.assertNotIn(secret, message)
        self.assertFalse(vpn.remove(self.root, SESSION_ID))    # never raises, never claims success
        self.assertEqual(snapshot(self.root), before)
        self.assertEqual(snapshot(self.elsewhere), self.outside)

    def test_reported_reproductions_no_longer_delete_or_hide_anything(self):
        # 1. .runtime is a link to a directory holding vpn/<session>/wg0.conf and post-rules.txt: discard deleted them.
        link_directory(self.root / ".runtime", self.elsewhere / ".runtime")
        self.assertRaises(vpn.StorageError, vpn.discard, self.root)
        self.assertEqual(snapshot(self.elsewhere), self.outside)
        remove_link(self.root / ".runtime")
        # 2. .runtime/vpn is a link to existing VPN storage: sessions() said there was none.
        (self.root / ".runtime").mkdir(mode=0o755)
        link_directory(self.root / ".runtime/vpn", self.elsewhere / ".runtime/vpn")
        self.assertRaises(vpn.StorageError, vpn.sessions, self.root)
        self.assertEqual(snapshot(self.elsewhere), self.outside)

    def test_a_link_at_any_directory_level_is_refused_by_every_operation(self):
        link_directory(self.root / ".runtime", self.elsewhere / ".runtime")
        self.assertAllRefuse(r"^\.runtime is a symbolic link")
        remove_link(self.root / ".runtime")
        (self.root / ".runtime").mkdir(mode=0o755)
        link_directory(self.root / ".runtime/vpn", self.elsewhere / ".runtime/vpn")
        self.assertAllRefuse(r"^\.runtime/vpn is a symbolic link")
        remove_link(self.root / ".runtime/vpn")
        (self.root / ".runtime/vpn").mkdir(mode=0o700)
        link_directory(self.root / ".runtime/vpn" / SESSION_ID, self.elsewhere / ".runtime/vpn" / SESSION_ID)
        # Staging another session does not go through the link, and a session is never staged over it.
        self.assertAllRefuse(rf"^\.runtime/vpn/{SESSION_ID} is a symbolic link", skip=("stage", "discard"))
        self.assertRaises(FileExistsError, vpn.stage, self.root, SESSION_ID, self.tunnel)
        (session, reason), = vpn.discard(self.root)     # reported as not cleaned up, and left exactly as it was
        self.assertEqual(session, SESSION_ID)
        self.assertIn("is a symbolic link", reason)
        self.assertTrue(is_link(self.root / ".runtime/vpn" / SESSION_ID))
        self.assertEqual(snapshot(self.elsewhere), self.outside)

    def test_dangling_links_are_unsafe_storage_not_missing_storage(self):
        nowhere = self.base / "nowhere"
        link_directory(self.root / ".runtime", nowhere)
        self.assertAllRefuse(r"^\.runtime is a symbolic link")
        self.assertFalse(nowhere.exists())                  # nothing was created through the link either
        remove_link(self.root / ".runtime")
        (self.root / ".runtime").mkdir(mode=0o755)
        link_directory(self.root / ".runtime/vpn", nowhere)
        self.assertAllRefuse(r"^\.runtime/vpn is a symbolic link")
        remove_link(self.root / ".runtime/vpn")
        (self.root / ".runtime/vpn").mkdir(mode=0o700)
        link_directory(self.root / ".runtime/vpn" / SESSION_ID, nowhere)
        self.assertAllRefuse(rf"^\.runtime/vpn/{SESSION_ID} is a symbolic link", skip=("stage", "discard"))
        self.assertEqual([session for session, _ in vpn.discard(self.root)], [SESSION_ID])
        self.assertFalse(nowhere.exists())

    def test_non_directories_and_unsafe_file_types_are_refused(self):
        (self.root / ".runtime").write_text("a file", encoding="utf-8", newline="\n")
        self.assertAllRefuse(r"^\.runtime is not a directory")
        (self.root / ".runtime").unlink()
        (self.root / ".runtime").mkdir(mode=0o755)
        (self.root / ".runtime/vpn").write_text("a file", encoding="utf-8", newline="\n")
        self.assertAllRefuse(r"^\.runtime/vpn is not a directory")
        (self.root / ".runtime/vpn").unlink()
        (self.root / ".runtime/vpn").mkdir(mode=0o700)
        (self.root / ".runtime/vpn" / SESSION_ID).write_text("a file", encoding="utf-8", newline="\n")
        self.assertAllRefuse(rf"^\.runtime/vpn/{SESSION_ID} is not a directory", skip=("stage", "discard"))
        self.assertEqual([session for session, _ in vpn.discard(self.root)], [SESSION_ID])
        self.assertEqual((self.root / ".runtime/vpn" / SESSION_ID).read_text(encoding="utf-8"), "a file")
        (self.root / ".runtime/vpn" / SESSION_ID).unlink()
        # The generated files themselves: a link to someone else's file, a directory, a FIFO.
        directory = self.local()
        target = self.elsewhere / ".runtime/vpn" / SESSION_ID / "wg0.conf"
        kinds = {"is a symbolic link": lambda path: link_entry(path, target), "is not a regular file": lambda path: path.mkdir()}
        if WINDOWS:
            kinds["has more than one hard link"] = lambda path: os.link(target, path)
        if hasattr(os, "mkfifo"):
            kinds["is not a regular file "] = lambda path: os.mkfifo(path)
        for phrase, make in kinds.items():
            for name in ("wg0.conf", "post-rules.txt"):
                with self.subTest(kind=phrase, name=name):
                    path = directory / name
                    original = path.read_bytes()
                    path.unlink()
                    make(path)
                    # Bounded, because a FIFO must not hang the launcher; asserted here, on the test's own thread.
                    self.assertRaisesRegex(vpn.StorageError, f"{name} {phrase.strip()}", within, 5, vpn.sessions, self.root)
                    if name == "wg0.conf":
                        self.assertRaisesRegex(vpn.StorageError, phrase.strip(), vpn.load, self.root, SESSION_ID, self.expected)
                    remove_entry(path)
                    path.write_bytes(original)
                    path.chmod(0o600)
        self.assertEqual(snapshot(self.elsewhere), self.outside)
        # Deleting a session removes a link itself and never what it points to.
        (directory / "wg0.conf").unlink()
        link_entry(directory / "wg0.conf", target)
        self.assertEqual(vpn.discard(self.root), [])
        self.assertFalse(directory.exists())
        self.assertEqual(snapshot(self.elsewhere), self.outside)

    @unittest.skipIf(vpn.OWNER is None, "this platform has no file ownership to check")
    def test_another_users_directory_or_file_is_refused_at_every_level(self):
        directory = self.local()

        def foreign(label):
            """Make the object with this label look as if another user owned it; everything else is real."""
            real = vpn.acceptable

            def check(found, status, private):
                if found == label:
                    status = os.stat_result(tuple(status[:4]) + (status.st_uid + 1,) + tuple(status[5:10]))
                return real(found, status, private)
            return patch.object(vpn, "acceptable", check)

        for label in (".runtime", ".runtime/vpn", f".runtime/vpn/{SESSION_ID}"):
            with self.subTest(label=label), foreign(label):
                skip = ("stage", "discard") if label.endswith(SESSION_ID) else ()
                self.assertAllRefuse("^" + re.escape(label) + " belongs to another user", skip=skip)
                if skip:
                    (session, reason), = vpn.discard(self.root)
                    self.assertIn("belongs to another user", reason)
                    self.assertEqual(sorted(p.name for p in directory.iterdir()), ["post-rules.txt", "wg0.conf"])
        with foreign(f".runtime/vpn/{SESSION_ID}/wg0.conf"):
            self.assertRaisesRegex(vpn.StorageError, "wg0.conf belongs to another user", vpn.load, self.root, SESSION_ID, self.expected)
            self.assertRaisesRegex(vpn.StorageError, "wg0.conf belongs to another user", vpn.sessions, self.root)
        self.assertEqual(vpn.load(self.root, SESSION_ID, self.expected), self.tunnel._replace(notices=()))

    @unittest.skipIf(vpn.OWNER is None, "this platform has no permission bits to check")
    def test_loose_or_missing_permissions_are_refused_and_never_repaired(self):
        directory = self.local()
        runtime, storage = self.root / ".runtime", self.root / ".runtime/vpn"
        cases = [(runtime, 0o777, r"^\.runtime can be changed by other users", ()),
                 (runtime, 0o775, r"^\.runtime can be changed by other users", ()),
                 (storage, 0o755, r"^\.runtime/vpn can be read or changed by other users", ()),
                 (storage, 0o701, r"^\.runtime/vpn can be read or changed by other users", ()),
                 (directory, 0o750, rf"^\.runtime/vpn/{SESSION_ID} can be read or changed by other users", ("stage", "discard"))]
        if os.geteuid() != 0:
            cases += [(storage, 0o000, r"^\.runtime/vpn could not be opened as a directory", ()),
                      (directory, 0o000, rf"^\.runtime/vpn/{SESSION_ID} could not be opened", ("stage", "discard"))]
        for path, mode, phrase, skip in cases:
            with self.subTest(path=path.name, mode=oct(mode)):
                original = stat.S_IMODE(path.stat().st_mode)
                path.chmod(mode)
                try:
                    self.assertAllRefuse(phrase, skip=skip)
                    if skip:
                        self.assertEqual([session for session, _ in vpn.discard(self.root)], [SESSION_ID])
                    self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), mode)   # not quietly chmod-ed back
                finally:
                    path.chmod(original)
                self.assertEqual(sorted(p.name for p in directory.iterdir()), ["post-rules.txt", "wg0.conf"])
        for mode in (0o644, 0o640, 0o604):
            with self.subTest(file_mode=oct(mode)):
                (directory / "wg0.conf").chmod(mode)
                self.assertRaisesRegex(vpn.StorageError, "wg0.conf can be read or changed by other users", vpn.load,
                                       self.root, SESSION_ID, self.expected)
                self.assertRaises(vpn.StorageError, vpn.sessions, self.root)
                self.assertEqual(stat.S_IMODE((directory / "wg0.conf").stat().st_mode), mode)
        (directory / "wg0.conf").chmod(0o600)
        self.assertEqual(vpn.sessions(self.root), [SESSION_ID])

    @unittest.skipUnless(WINDOWS, "Windows security descriptors")
    def test_another_owner_is_refused_at_every_level_on_windows(self):
        """The Windows counterpart of the ownership test: an owner other than you, as the descriptor reports it."""
        directory = self.local()
        real = ws._descriptor_from_handle

        def foreign(label):
            target = str(self.root / label.replace("/", "\\"))

            def describe(handle, path=None):
                found = real(handle, path)
                return found._replace(owner="S-1-5-21-1000000001-2000000002-3000000003-4242") if path == target else found
            return patch.object(ws, "_descriptor_from_handle", describe)

        for label in (".runtime", ".runtime/vpn", f".runtime/vpn/{SESSION_ID}"):
            with self.subTest(label=label), foreign(label):
                skip = ("stage", "discard") if label.endswith(SESSION_ID) else ()
                self.assertAllRefuse("^" + re.escape(label) + " belongs to another user", skip=skip)
                if skip:
                    (session, reason), = vpn.discard(self.root)
                    self.assertIn("belongs to another user", reason)
                    self.assertEqual(sorted(p.name for p in directory.iterdir()), ["post-rules.txt", "wg0.conf"])
        with foreign(f".runtime/vpn/{SESSION_ID}/wg0.conf"):
            self.assertRaisesRegex(vpn.StorageError, "wg0.conf belongs to another user", vpn.load, self.root, SESSION_ID, self.expected)
            self.assertRaisesRegex(vpn.StorageError, "wg0.conf belongs to another user", vpn.sessions, self.root)
        self.assertEqual(vpn.load(self.root, SESSION_ID, self.expected), self.tunnel._replace(notices=()))

    @unittest.skipUnless(WINDOWS, "Windows security descriptors")
    def test_access_for_other_accounts_is_refused_and_never_repaired_on_windows(self):
        """The Windows counterpart of the mode test: ACEs that let other accounts in, as they really are on disk."""
        directory = self.local()
        runtime, storage = self.root / ".runtime", self.root / ".runtime/vpn"
        user = ws.current_user_sid()
        cases = [(runtime, ("/grant", "*S-1-5-32-545:(M)"), r"^\.runtime can be changed by other users", ()),
                 (runtime, ("/grant", "*S-1-1-0:(DC)"), r"^\.runtime can be changed by other users", ()),
                 (storage, ("/grant", "*S-1-5-32-545:(R)"), r"^\.runtime/vpn can be read or changed by other users", ()),
                 (directory, ("/grant", "*S-1-5-11:(RX)"),
                  rf"^\.runtime/vpn/{SESSION_ID} can be read or changed by other users", ("stage", "discard")),
                 (storage, ("/deny", f"*{user}:(X)"), r"^\.runtime/vpn could not be opened as a directory", ()),
                 (directory, ("/deny", f"*{user}:(X)"), rf"^\.runtime/vpn/{SESSION_ID} could not be opened",
                  ("stage", "discard"))]
        for path, change, phrase, skip in cases:
            with self.subTest(path=path.name, change=change):
                original = ws.security_descriptor_sddl(path).replace("D:PAI(", "D:P(")
                fixture_paths.icacls(path, *change)
                try:
                    changed = ws.security_descriptor_sddl(path)
                    self.assertAllRefuse(phrase, skip=skip)
                    if skip:
                        self.assertEqual([session for session, _ in vpn.discard(self.root)], [SESSION_ID])
                    self.assertEqual(ws.security_descriptor_sddl(path), changed)   # never quietly repaired
                finally:
                    fixture_paths.icacls(path, "/remove:g" if change[0] == "/grant" else "/remove:d",
                                         change[1].split(":")[0])
                # icacls marks the DACL auto-inherited (AI) when it rewrites it; owner and ACEs are what matter.
                self.assertEqual(ws.security_descriptor_sddl(path).replace("D:PAI(", "D:P("), original)
                self.assertEqual(sorted(p.name for p in directory.iterdir()), ["post-rules.txt", "wg0.conf"])
        for grant in ("*S-1-5-32-545:(R)", "*S-1-1-0:(W)", "*S-1-5-11:(M)"):
            with self.subTest(file_grant=grant):
                fixture_paths.icacls(directory / "wg0.conf", "/grant", grant)
                changed = ws.security_descriptor_sddl(directory / "wg0.conf")
                self.assertRaisesRegex(vpn.StorageError, "wg0.conf can be read or changed by other users", vpn.load,
                                       self.root, SESSION_ID, self.expected)
                self.assertRaises(vpn.StorageError, vpn.sessions, self.root)
                self.assertEqual(ws.security_descriptor_sddl(directory / "wg0.conf"), changed)
                fixture_paths.icacls(directory / "wg0.conf", "/remove:g", grant.split(":")[0])
        self.assertEqual(vpn.sessions(self.root), [SESSION_ID])

    @unittest.skipUnless(WINDOWS, "Windows directory handles")
    def test_checked_directories_cannot_be_swapped_while_in_use_on_windows(self):
        """The Windows counterpart of the anchoring test: a checked directory is held open without delete sharing,
        so it cannot be renamed or replaced by a junction while the operation runs, and the write lands inside it."""
        directory = self.local()
        real = vpn.write_private
        attempts = []

        def swap_then_write(checked, name, text):
            for path in (directory, directory.parent, self.root / ".runtime"):
                try:
                    path.rename(path.with_name(path.name + "-moved"))
                    attempts.append(("renamed", path.name))
                except PermissionError:
                    attempts.append(("refused", path.name))
            return real(checked, name, text)
        with patch.object(vpn, "write_private", swap_then_write):
            vpn.write_rules(self.root, SESSION_ID, "172.31.77.0/24", self.tunnel)
        self.assertEqual(attempts, [("refused", SESSION_ID), ("refused", "vpn"), ("refused", ".runtime")])
        self.assertEqual((directory / "post-rules.txt").read_text(encoding="utf-8"), vpn.firewall_rules("172.31.77.0/24", self.tunnel))
        self.assertEqual(snapshot(self.elsewhere), self.outside)
        for name in ("resolve(", "realpath", "rmtree", "os.walk"):
            self.assertNotIn(name, (ROOT / "scripts/vpn.py").read_text(encoding="utf-8"))

    def test_ordinary_missing_storage_means_no_vpn_session_and_is_not_an_error(self):
        for prepare in (lambda: None, lambda: (self.root / ".runtime").mkdir(mode=0o755), lambda: (self.root / ".runtime/vpn").mkdir(mode=0o700)):
            prepare()
            with self.subTest(present=sorted(snapshot(self.root))):
                before = snapshot(self.root)
                self.assertEqual(vpn.sessions(self.root), [])
                self.assertEqual(vpn.discard(self.root), [])
                self.assertTrue(vpn.remove(self.root, SESSION_ID))
                self.assertRaisesRegex(vpn.ConfigError, "is missing", vpn.load, self.root, SESSION_ID, self.expected)
                self.assertRaisesRegex(vpn.ConfigError, "is missing", vpn.write_rules, self.root, SESSION_ID, SUBNET, self.tunnel)
                self.assertEqual(snapshot(self.root), before)     # looking creates nothing
        self.assertEqual(vpn.sessions(self.base / "no-such-checkout"), [])
        # Files that are not SafeBrowse's (a Finder .DS_Store, a note) do not make storage unsafe or get deleted.
        (self.root / ".runtime/vpn/.DS_Store").write_text("finder", encoding="utf-8", newline="\n")
        (self.root / ".runtime/network.json").write_text("{}", encoding="utf-8", newline="\n")
        self.assertEqual(vpn.sessions(self.root), [])
        directory = self.local()
        self.assertEqual(vpn.sessions(self.root), [SESSION_ID])
        self.assertEqual(vpn.discard(self.root), [])
        self.assertFalse(directory.exists())
        self.assertEqual((self.root / ".runtime/vpn/.DS_Store").read_text(encoding="utf-8"), "finder")

    def test_operations_stay_inside_the_directory_that_was_checked(self):
        """The directory is opened once and used by descriptor, so swapping the path afterwards changes nothing."""
        if not vpn.ANCHORED:
            self.skipTest("this platform has no directory-relative file operations")
        directory = self.local()
        moved = self.root / ".runtime/vpn-moved"
        real = vpn.write_private

        def swap_then_write(checked, name, text):
            # Between the check and the write, the session path is replaced by a link to someone else's storage.
            directory.rename(moved)
            directory.symlink_to(self.elsewhere / ".runtime/vpn" / SESSION_ID)
            return real(checked, name, text)
        with patch.object(vpn, "write_private", swap_then_write):
            vpn.write_rules(self.root, SESSION_ID, "172.31.77.0/24", self.tunnel)
        self.assertEqual((moved / "post-rules.txt").read_text(encoding="utf-8"), vpn.firewall_rules("172.31.77.0/24", self.tunnel))
        self.assertEqual(snapshot(self.elsewhere), self.outside)
        for name in ("resolve(", "realpath", "rmtree", "os.walk"):
            self.assertNotIn(name, (ROOT / "scripts/vpn.py").read_text(encoding="utf-8"))

    def test_path_based_fallback_applies_the_same_checks(self):
        """Where directory-relative operations are unavailable, every level is still checked before use."""
        with patch.object(vpn, "ANCHORED", False):
            directory = self.local()
            self.assertEqual(vpn.load(self.root, SESSION_ID, self.expected), self.tunnel._replace(notices=()))
            self.assertEqual(vpn.sessions(self.root), [SESSION_ID])
            self.assertEqual(vpn.discard(self.root), [])
            self.assertFalse(directory.exists())
            (self.root / ".runtime/vpn").rmdir()
            link_directory(self.root / ".runtime/vpn", self.elsewhere / ".runtime/vpn")
            self.assertAllRefuse(r"^\.runtime/vpn is a symbolic link")


class ModeCase(base.LauncherCase):
    def setUp(self):
        super().setUp()
        self.config = self.root / "mullvad.conf"
        self.config.write_text(export(), encoding="utf-8", newline="\n")
        self.config.chmod(0o600)
        (self.root / "security").mkdir()
        (self.root / "security/gluetun-auth.toml").write_bytes((ROOT / "security/gluetun-auth.toml").read_bytes())
        self.stored = []

    def store(self, session=SESSION_ID, text=None):
        """An existing VPN session's generated configuration."""
        directory = vpn.stage(self.root, session, vpn.parse(export()))
        vpn.write_rules(self.root, session, "172.31.9.0/24", vpn.parse(export()))
        if text is not None:
            (directory / "wg0.conf").write_text(text, encoding="utf-8", newline="\n")
        self.stored = sorted(set(self.stored) | {session})
        return directory

    def invoke(self, *argv, **settings):
        # An existing VPN session was created from the file these tests store, and says so on its containers.
        if settings.get("mode") == "vpn":
            settings.setdefault("fingerprint", FINGERPRINT)
        return super().invoke(*argv, **settings)

    def stored_now(self):
        return vpn.sessions(self.root)

    def files(self, outcome, action):
        return {outcome.recorder.files[index] for index, call in enumerate(outcome.calls) if call[:3] == COMPOSE + [action]}

    def assertNoKey(self, outcome):
        """No key in any argument, environment value or line of output."""
        for secret in (PRIVATE, PUBLIC):
            for call, env in zip(outcome.calls, outcome.recorder.envs):
                self.assertFalse([value for value in call if secret in str(value)])
                self.assertFalse([name for name, value in (env or {}).items() if secret in value])
            self.assertNotIn(secret, outcome.stdout + outcome.stderr)


class ArgumentTests(ModeCase):
    def test_run_help_states_the_mode_semantics(self):
        outcome = self.launch("--help")
        self.assertEqual((outcome.code, outcome.calls), (0, []))
        for phrase in ("[--fresh | --resume] [--direct | --vpn mullvad] [--vpn-config PATH]", "never drops a VPN silently",
                       "not accepted with --resume", "Changing modes always needs --fresh"):
            self.assertIn(phrase, outcome.stdout)

    def test_conflicting_or_malformed_mode_arguments_fail_before_docker(self):
        config = str(self.config)
        for arguments in (("--direct", "--vpn", "mullvad"), ("--vpn", "mullvad", "--direct"), ("--direct", "--direct"),
                          ("--vpn", "mullvad", "--vpn", "mullvad"), ("--vpn",), ("--vpn", "proton"), ("--vpn", "--fresh"),
                          ("--vpn", ""), ("--vpn", "MULLVAD"), ("--vpn=mullvad",), ("--vpn-config", config),
                          ("--direct", "--vpn-config", config), ("--vpn", "mullvad", "--vpn-config"),
                          ("--vpn", "mullvad", "--vpn-config", ""), ("--vpn", "mullvad", "--vpn-config", config, "--vpn-config", config),
                          ("--resume", "--vpn", "mullvad", "--vpn-config", config), ("--vpn-config", config, "--resume", "--vpn", "mullvad"),
                          ("--allow-private-endpoint",), ("--vpn", "mullvad", "--private"), ("--mode", "vpn")):
            for existing in (False, True):
                with self.subTest(arguments=arguments, existing=existing):
                    outcome = self.launch(*arguments, existing=existing)
                    self.assertEqual(outcome.code, 1)
                    self.assertEqual(outcome.calls, [])
                    self.assertEqual(self.stored_now(), [])
                    self.assertFalse((self.root / ".runtime").exists())

    def test_inherited_compose_and_vpn_inputs_never_reach_a_process(self):
        hostile = {"COMPOSE_FILE": "/tmp/other.yml", "COMPOSE_PROJECT_NAME": "other", "COMPOSE_PROFILES": "debug",
                   "COMPOSE_ENV_FILES": "/tmp/env", "COMPOSE_PATH_SEPARATOR": ";", "SAFEBROWSE_SESSION": "attacker",
                   "SAFEBROWSE_VPN_DIR": "/tmp/attacker", "SAFEBROWSE_VPN_MTU": "9000", "SAFEBROWSE_VPN_KEEPALIVE": "1s",
                   "KEEP": "1"}
        for arguments in (("run",), ("run", "--vpn", "mullvad", "--vpn-config", str(self.config)), ("stop",), ("logs",), ("verify",)):
            with self.subTest(arguments=arguments):
                outcome = self.invoke(*arguments, environ=dict(hostile))
                self.assertEqual(outcome.code, 0, outcome.stderr)
                for env in outcome.recorder.envs:
                    self.assertEqual(env["KEEP"], "1")
                    self.assertFalse([name for name in env if name.startswith("COMPOSE_")])
                    for name in ("SAFEBROWSE_SESSION", "SAFEBROWSE_VPN_DIR", "SAFEBROWSE_VPN_MTU", "SAFEBROWSE_VPN_KEEPALIVE"):
                        self.assertNotEqual(env.get(name), hostile[name])
                for value in ("/tmp/other.yml", "/tmp/attacker", "attacker"):
                    self.assertNotIn(value, outcome.stdout + outcome.stderr)
                if arguments[0] == "run":
                    self.assertIn("ignoring COMPOSE_ENV_FILES, COMPOSE_FILE, COMPOSE_PATH_SEPARATOR, COMPOSE_PROFILES, "
                                  "COMPOSE_PROJECT_NAME", outcome.stdout)
                __import__("shutil").rmtree(self.root / ".runtime", True)


class ModeSelectionTests(ModeCase):
    def test_first_session_defaults_to_direct_and_every_compose_call_names_one_topology(self):
        outcome = self.launch("--url", "https://example.com/")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        selected = {files for files in outcome.recorder.files if files is not None}
        self.assertEqual(selected, {DIRECT})
        self.assertIn("direct: the gateway uses this computer's own connection", outcome.stdout)
        self.assertEqual(self.stored_now(), [])
        sessions = {env["SAFEBROWSE_SESSION"] for call, env in zip(outcome.calls, outcome.recorder.envs)
                    if call[:3] in (COMPOSE + ["config"], COMPOSE + ["up"])}
        self.assertEqual(len(sessions), 1)
        self.assertRegex(sessions.pop(), r"^[0-9a-f]{16}$")
        self.assertFalse(any("SAFEBROWSE_VPN_DIR" in (env or {}) for env in outcome.recorder.envs))

    def test_new_vpn_session_needs_a_provider_and_a_configuration(self):
        (self.root / ".env").unlink()
        outcome = self.launch("--vpn", "mullvad")
        self.assertEqual(outcome.code, 1)
        self.assertIn("needs a configuration: --vpn mullvad --vpn-config PATH", outcome.stderr)
        self.assertSessionUntouched(outcome)
        self.assertFalse((self.root / ".env").exists())   # not even credentials were created
        self.assertFalse((self.root / ".runtime").exists())

    def test_vpn_session_uses_only_the_vpn_topology_and_never_exposes_a_key(self):
        outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config), "--url", "https://example.com/")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        after_check = outcome.recorder.files[next(i for i, call in enumerate(outcome.calls) if call[:3] == COMPOSE + ["config"]):]
        self.assertEqual({files for files in after_check if files is not None}, {VPN})
        self.assertIn("VPN: the gateway's only route out is the WireGuard tunnel", outcome.stdout)
        self.assertNotIn("direct:", outcome.stdout)
        for phrase in ("IPv6 interface address was left out", "IPv6 route (::/0) was left out", "DNS setting was not used"):
            self.assertIn(phrase, outcome.stdout)
        self.assertNoKey(outcome)
        self.assertNotIn("185.213.154.68", " ".join(" ".join(map(str, call)) for call in outcome.calls))
        stored = self.stored_now()
        self.assertEqual(len(stored), 1)
        directory = self.root / ".runtime/vpn" / stored[0]
        up = outcome.recorder.env_of(COMPOSE + ["up", "-d"])
        self.assertEqual((up["SAFEBROWSE_SESSION"], up["SAFEBROWSE_VPN_DIR"], up["SAFEBROWSE_VPN_MTU"], up["SAFEBROWSE_VPN_KEEPALIVE"]),
                         (stored[0], str(directory), "1320", "0"))
        for path in directory.iterdir():
            fixture_paths.assert_private_file(self, path)
        self.assertEqual((directory / "post-rules.txt").read_text(encoding="utf-8"), vpn.firewall_rules("172.31.0.0/24", vpn.parse(export())))
        self.assertEqual(self.config.read_text(encoding="utf-8"), export())
        self.assertEqual(outcome.calls[-1], ["open_url.py", "https://example.com/"])
        self.assertLess(outcome.calls.index(["verify.py", "--wait-browser"]), len(outcome.calls) - 1)

    def test_preparation_precedes_teardown_and_uses_the_target_topology(self):
        self.store()
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, mode="vpn")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        order = [next(i for i, call in enumerate(outcome.calls) if call[:len(prefix)] == prefix) for prefix in
                 (COMPOSE + ["config"], COMPOSE + ["build"], ["docker", "image", "inspect"], DOWN, COMPOSE + ["up"])]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.files(outcome, "down") | self.files(outcome, "up") | self.files(outcome, "build"), {VPN})
        # The replaced session's secrets go once it is gone; the new session's are the only ones left.
        self.assertEqual(len(self.stored_now()), 1)
        self.assertNotEqual(self.stored_now(), [SESSION_ID])

    def test_rejected_configuration_changes_nothing(self):
        hooked, link = self.root / "hooked.conf", self.root / "link.conf"
        hooked.write_text(export(interface="PostUp = id\n"), encoding="utf-8", newline="\n")
        link_entry(link, self.config)
        (self.root / "host.conf").write_text(export(endpoint="se-got-wg-001.relays.mullvad.net:51820"), encoding="utf-8", newline="\n")
        (self.root / "private.conf").write_text(export(endpoint="10.0.0.5:51820"), encoding="utf-8", newline="\n")
        self.store()
        for name, phrase in (("hooked.conf", "command hook"), ("link.conf", "symbolic link"), ("absent.conf", "could not be opened"),
                             ("host.conf", "literal IPv4"), ("private.conf", "not a public"), ("gateway", "not a regular file")):
            for settings in ({}, {"existing": True}, {"existing": True, "mode": "vpn"}):
                with self.subTest(name=name, settings=settings):
                    action = ("--fresh",) if settings else ()
                    outcome = self.launch(*action, "--vpn", "mullvad", "--vpn-config", str(self.root / name), **settings)
                    self.assertEqual(outcome.code, 1)
                    self.assertIn("was not accepted; nothing was changed", outcome.stderr)
                    self.assertIn(phrase, outcome.stderr)
                    self.assertSessionUntouched(outcome)
                    self.assertNoKey(outcome)

    def test_failed_preparation_keeps_the_existing_session_and_its_configuration(self):
        self.store()
        original = (self.root / ".runtime/vpn" / SESSION_ID / "wg0.conf").read_text(encoding="utf-8")

        def gateway_keeps_a_network(model):
            model["services"]["gateway"]["networks"] = {"egress_net": None}

        def extra_attachment(model):
            model["services"]["vpn"]["networks"]["other"] = None

        def published(model):
            model["services"]["vpn"]["ports"] = [{"host_ip": "0.0.0.0", "published": "8000", "target": 8000}]

        def more_capabilities(model):
            model["services"]["vpn"]["cap_add"].append("SYS_ADMIN")

        def wrong_mount(model):
            model["services"]["vpn"]["volumes"][0]["source"] = "/home/user/mullvad.conf"

        def writable(model):
            model["services"]["vpn"]["volumes"][0]["read_only"] = False

        def browser_mount(model):
            model["services"]["safebrowse"]["volumes"] = [{"type": "bind", "source": "/", "target": "/host"}]

        def restarting(model):
            model["services"]["vpn"]["restart"] = "always"

        def device(model):
            model["services"]["vpn"]["devices"] = [{"source": "/dev/net/tun", "target": "/dev/net/tun"}]

        def alias(model):
            model["services"]["vpn"]["networks"]["egress_net"]["aliases"] = ["gateway"]

        def unlabelled(model):
            del model["services"]["vpn"]["labels"]["safebrowse.mode"]

        def stray(model):
            model["services"]["helper"] = {"image": "example/helper"}

        def lan_desktop(model):
            model["services"]["uiproxy"]["ports"][0]["host_ip"] = "0.0.0.0"

        cases = [({"model": mutate}, "is not SafeBrowse's vpn topology") for mutate in (
            gateway_keeps_a_network, extra_attachment, published, more_capabilities, wrong_mount, writable, browser_mount,
            restarting, device, alias, unlabelled, stray, lan_desktop)]
        cases += [({"config_exit": 1}, "could not be read"), ({"build_exit": 1}, "build failed"),
                  ({"image_exit": 1, "pull_exit": 1}, "could not fetch")]
        for settings, phrase in cases:
            with self.subTest(case=str(settings)[:60]):
                outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True,
                                      mode="vpn", **settings)
                self.assertEqual(outcome.code, 1)
                self.assertIn(phrase, outcome.stderr)
                self.assertIn("xisting session was not discarded", outcome.stderr)
                self.assertEqual(outcome.recorder.compose("down") + outcome.recorder.compose("up"), [])
                self.assertEqual(self.stored_now(), [SESSION_ID])  # the staged replacement is gone, the original intact
                self.assertEqual((self.root / ".runtime/vpn" / SESSION_ID / "wg0.conf").read_text(encoding="utf-8"), original)
                self.assertNoKey(outcome)

    def test_vpn_launch_requires_the_reviewed_control_server_lock(self):
        lock = self.root / "security/gluetun-auth.toml"
        reviewed = lock.read_bytes()
        self.store()
        for label, damage in (("missing", lambda: lock.unlink()), ("crlf", lambda: lock.write_bytes(reviewed.replace(b"\n", b"\r\n"))),
                              ("opened up", lambda: lock.write_bytes(reviewed.replace(b"GET /v1/version", b"PUT /v1/vpn/status"))),
                              ("a link", lambda: (lock.unlink(), link_entry(lock, self.config)))):
            with self.subTest(case=label):
                damage()
                outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, mode="vpn")
                self.assertEqual(outcome.code, 1)
                self.assertIn("control server would not be locked. Nothing was changed", outcome.stderr)
                self.assertSessionUntouched(outcome)
                if is_link(lock) or lock.exists():
                    remove_entry(lock)
                lock.write_bytes(reviewed)
        # A direct session does not depend on the file.
        lock.unlink()
        self.assertEqual(self.launch("--fresh", "--direct", existing=True, mode="vpn").code, 0)
        self.stored = []

    def test_direct_topology_is_checked_as_well(self):
        def carries_a_vpn(model):
            model["services"]["vpn"] = {"image": "qmcgaw/gluetun"}

        def shares_a_namespace(model):
            model["services"]["gateway"]["network_mode"] = "service:vpn"

        for mutate in (carries_a_vpn, shares_a_namespace):
            with self.subTest(case=mutate.__name__):
                outcome = self.launch(model=mutate)
                self.assertEqual(outcome.code, 1)
                self.assertIn("is not SafeBrowse's direct topology", outcome.stderr)
                self.assertEqual(outcome.recorder.compose("down") + outcome.recorder.compose("up"), [])

    def test_missing_images_are_fetched_before_the_old_session_is_discarded(self):
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, image_exit=1)
        self.assertEqual(outcome.code, 0, outcome.stderr)
        pulls = [call for call in outcome.calls if call[:2] == ["docker", "pull"]]
        self.assertEqual(len(pulls), 3)
        self.assertTrue(all("@sha256:" in call[-1] for call in pulls))
        self.assertLess(outcome.calls.index(pulls[-1]), outcome.calls.index(DOWN))

    def test_subnet_retry_rewrites_the_firewall_rules_for_the_new_subnet(self):
        seen = []
        recorder_answer = base.Recorder.answer

        def answer(recorder, call):
            if call[:3] == COMPOSE + ["up"]:
                directory = Path(recorder.env["SAFEBROWSE_VPN_DIR"])
                seen.append((recorder.env["SANDBOX_SUBNET"], (directory / "post-rules.txt").read_text(encoding="utf-8")))
            return recorder_answer(recorder, call)
        with patch.object(base.Recorder, "answer", answer):
            outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config), overlaps=1)
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual([subnet for subnet, _ in seen], ["172.31.0.0/24", "172.31.1.0/24"])
        for subnet, rules in seen:
            self.assertEqual(rules, vpn.firewall_rules(subnet, vpn.parse(export())))

    def test_a_vpn_that_does_not_start_never_becomes_a_direct_session(self):
        outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config), up_exit=1,
                              up_text="dependency failed to start: container safebrowse-vpn is unhealthy\n")
        self.assertEqual(outcome.code, 1)
        self.assertIn("did not fall back to a direct session", outcome.stderr)
        self.assertEqual(len(outcome.recorder.compose("up")), 1)
        self.assertEqual({files for files in outcome.recorder.files if files is not None} - {VPN}, {DIRECT})  # only before selection
        self.assertEqual(self.files(outcome, "up") | self.files(outcome, "logs") | self.files(outcome, "down"), {VPN})
        self.assertEqual(outcome.calls.count(DOWN), 1)  # the pre-start cleanup; the failed session remains for diagnosis
        self.assertEqual(outcome.desktop.requests, [])
        self.assertFalse(any(call[0] in ("open_url.py", "verify.py") for call in outcome.calls))
        self.assertEqual(len(self.stored_now()), 1)

    def test_url_is_dispatched_only_after_vpn_verification_passes(self):
        for verify_exit, code in ((1, 1), (2, 2)):
            with self.subTest(verify_exit=verify_exit):
                outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config), "--url", "https://example.com/",
                                      verify_exit=verify_exit)
                self.assertEqual(outcome.code, code)
                self.assertNotIn(["open_url.py", "https://example.com/"], outcome.calls)
                self.assertEqual(outcome.calls.count(DOWN), 1)  # never torn down or repaired after a failed check
                self.assertEqual(len(outcome.recorder.compose("up")), 1)
                __import__("shutil").rmtree(self.root / ".runtime")


class ResumeTests(ModeCase):
    def test_resume_detects_the_mode_and_recreates_nothing(self):
        for mode, files in (("direct", DIRECT), ("vpn", VPN)):
            with self.subTest(mode=mode):
                if mode == "vpn":
                    self.store()
                outcome = self.launch("--resume", "--url", "https://example.com/", existing=True, mode=mode)
                self.assertEqual(outcome.code, 0, outcome.stderr)
                self.assertSessionUntouched(outcome)
                self.assertIn(["verify.py", "--wait-browser"], outcome.calls)
                self.assertIn("VPN: the gateway" if mode == "vpn" else "direct: the gateway", outcome.stdout)
                self.assertNoKey(outcome)

    def test_resume_accepts_a_consistent_mode_and_refuses_a_conflicting_one(self):
        self.store()
        for mode, same, other in (("direct", ("--direct",), ("--vpn", "mullvad")), ("vpn", ("--vpn", "mullvad"), ("--direct",))):
            with self.subTest(mode=mode):
                self.assertEqual(self.launch("--resume", *same, existing=True, mode=mode).code, 0)
                outcome = self.launch("--resume", *other, existing=True, mode=mode)
                self.assertEqual(outcome.code, 1)
                self.assertIn(f"is a {mode} session and --resume never changes the mode", outcome.stderr)
                self.assertSessionUntouched(outcome)
                self.assertFalse(any(call[0] in ("open_url.py", "verify.py", "network.py") for call in outcome.calls))

    def test_resume_uses_the_vpn_topology_for_diagnostics(self):
        self.store()
        outcome = self.launch("--resume", existing=True, mode="vpn", desktop=base.Desktop(anonymous=500))
        self.assertEqual(outcome.code, 1)
        self.assertEqual(self.files(outcome, "logs"), {VPN})
        self.assertSessionUntouched(outcome)

    def test_resume_requires_the_whole_vpn_session_to_be_running(self):
        self.store()
        for containers, phrase in (({"browser": True, "gateway": True, "ui": True}, "session is incomplete"),
                                   ({"browser": True, "gateway": True, "ui": True, "vpn": False}, "session is not running"),
                                   ({"vpn": True}, "session is incomplete")):
            with self.subTest(containers=containers):
                outcome = self.launch("--resume", containers=containers, mode="vpn")
                self.assertEqual(outcome.code, 1)
                self.assertIn(phrase, outcome.stderr)
                self.assertIn("use --fresh", outcome.stderr)
                self.assertSessionUntouched(outcome)   # nothing is restarted to repair it
                self.assertEqual(outcome.desktop.requests, [])

    def test_unknown_or_contradictory_modes_are_never_resumed(self):
        self.store()
        direct = {"browser": "direct", "gateway": "direct", "ui": "direct"}
        cases = (({"mode": "legacy", "existing": True}, "older SafeBrowse"),
                 ({"containers": {"browser": True, "gateway": True, "ui": True, "vpn": True}, "labels": direct, "mode": "vpn"}, "cannot be established"),
                 ({"containers": {"browser": True, "gateway": True, "ui": True, "vpn": True}, "mode": "direct"}, "cannot be established"),
                 ({"existing": True, "labels": {"gateway": "vpn"}}, "cannot be established"),
                 ({"existing": True, "session": "NOT VALID"}, "cannot be established"),
                 ({"existing": True, "mode": "tor"}, "cannot be established"))
        for settings, phrase in cases:
            for arguments in (("--resume",), ("--fresh",), ("--resume", "--url", "https://example.com/")):
                with self.subTest(settings=str(settings)[:50], arguments=arguments):
                    outcome = self.launch(*arguments, **settings)
                    self.assertEqual(outcome.code, 1)
                    self.assertIn(phrase, outcome.stderr)
                    self.assertIn(said("./run.sh --fresh --direct"), outcome.stderr)
                    self.assertIn(said("./stop.sh still removes it"), outcome.stderr)
                    self.assertSessionUntouched(outcome)
        # With an explicit target mode, a fresh launch may replace such a session.
        outcome = self.launch("--fresh", "--direct", existing=True, mode="legacy")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.stored = []

    def test_inspection_failure_is_not_read_as_no_session(self):
        outcome = self.launch(inspect_exit=1)
        self.assertEqual(outcome.code, 1)
        self.assertIn("could not inspect the existing session; nothing was changed", outcome.stderr)
        self.assertSessionUntouched(outcome)


class FreshTests(ModeCase):
    def test_fresh_without_a_mode_keeps_the_existing_mode(self):
        outcome = self.launch("--fresh", existing=True)
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.files(outcome, "up") | self.files(outcome, "down"), {DIRECT})
        self.store()
        outcome = self.launch("--fresh", existing=True, mode="vpn")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.files(outcome, "up") | self.files(outcome, "down") | self.files(outcome, "build"), {VPN})
        self.assertIn("VPN: the gateway's only route out", outcome.stdout)
        replacement = self.stored_now()
        self.assertEqual(len(replacement), 1)
        self.assertNotEqual(replacement, [SESSION_ID])   # staged separately, old one removed after teardown
        self.assertEqual(vpn.load(self.root, replacement[0], FINGERPRINT), vpn.parse(export())._replace(notices=()))
        self.assertNoKey(outcome)

    def test_fresh_never_downgrades_a_vpn_session_whose_configuration_is_gone_or_damaged(self):
        cases = {"missing": None, "damaged": "garbage", "widened": vpn.render(vpn.parse(export())).replace(
            "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.0.0.0/8"), "hooked": vpn.render(vpn.parse(export())) + "PostUp = id\n"}
        for label, text in cases.items():
            for arguments in (("--fresh",), ("--fresh", "--vpn", "mullvad")):
                with self.subTest(case=label, arguments=arguments):
                    __import__("shutil").rmtree(self.root / ".runtime", True)
                    self.stored = []
                    if text is not None:
                        self.store(text=text)
                    outcome = self.launch(*arguments, existing=True, mode="vpn")
                    self.assertEqual(outcome.code, 1)
                    self.assertIn("stored configuration cannot be reused", outcome.stderr)
                    self.assertIn("--fresh --vpn mullvad --vpn-config PATH", outcome.stderr)
                    self.assertIn("--fresh --direct", outcome.stderr)
                    self.assertSessionUntouched(outcome)
                    self.assertEqual(self.files(outcome, "up"), set())

    def test_explicit_mode_changes_replace_the_topology_and_the_secrets(self):
        self.store()
        outcome = self.launch("--fresh", "--direct", existing=True, mode="vpn")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.files(outcome, "down") | self.files(outcome, "up"), {DIRECT})
        self.assertIn("direct: the gateway", outcome.stdout)
        self.assertEqual(self.stored_now(), [])     # removed once the VPN session was torn down
        self.assertLess(outcome.calls.index(DOWN), len(outcome.calls))
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, mode="direct")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.files(outcome, "down") | self.files(outcome, "up"), {VPN})
        self.assertEqual(len(self.stored_now()), 1)

    def test_switching_to_vpn_needs_a_configuration(self):
        outcome = self.launch("--fresh", "--vpn", "mullvad", existing=True, mode="direct")
        self.assertEqual(outcome.code, 1)
        self.assertIn("needs a configuration", outcome.stderr)
        self.assertSessionUntouched(outcome)

    def test_generated_secrets_survive_until_the_old_session_is_actually_removed(self):
        self.store()
        outcome = self.launch("--fresh", "--direct", existing=True, mode="vpn", down_exit=1)
        self.assertEqual(outcome.code, 1)
        self.assertIn("could not discard the previous session", outcome.stderr)
        self.assertEqual(self.stored_now(), [SESSION_ID])
        self.assertEqual(outcome.recorder.compose("up"), [])

    def test_leftover_vpn_configuration_without_a_session_is_never_read_as_direct(self):
        self.store()
        for arguments in ((), ("--fresh",)):
            with self.subTest(arguments=arguments):
                outcome = self.launch(*arguments)
                self.assertEqual(outcome.code, 1)
                self.assertIn("SafeBrowse will not guess", outcome.stderr)
                self.assertIn(said("./run.sh --direct"), outcome.stderr)
                self.assertSessionUntouched(outcome)
        outcome = self.launch("--direct")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.stored_now(), [])
        self.stored = []


class LifecycleCommandTests(ModeCase):
    def test_stop_works_in_either_mode_and_removes_generated_secrets_only(self):
        for mode, files in (("direct", DIRECT), ("vpn", VPN)):
            with self.subTest(mode=mode):
                self.store()
                outcome = self.invoke("stop", existing=True, mode=mode)
                self.assertEqual(outcome.code, 0, outcome.stderr)
                self.assertEqual(self.others(outcome), [DOWN])
                self.assertEqual(self.files(outcome, "down"), {files})
                self.assertEqual(outcome.recorder.env_of(DOWN)["SANDBOX_PASSWORD"], "unused-for-teardown")
                self.assertNotIn("SAFEBROWSE_VPN_DIR", outcome.recorder.env_of(DOWN))  # no secret is needed to parse the file
                self.assertEqual(self.stored_now(), [])
                self.assertEqual(self.config.read_text(encoding="utf-8"), export())
                self.assertIn("generated VPN configuration removed", outcome.stdout)

    def test_stop_needs_no_credentials_metadata_or_vpn_configuration(self):
        (self.root / ".env").unlink()
        for settings in ({"existing": True, "mode": "vpn"}, {"existing": True, "mode": "legacy"},
                         {"containers": {"vpn": True}, "mode": "vpn"}, {"containers": {"vpn": False}, "mode": "legacy"}, {}):
            with self.subTest(settings=settings):
                outcome = self.invoke("stop", **settings)
                self.assertEqual(outcome.code, 0, outcome.stderr)
                self.assertEqual(self.others(outcome), [DOWN])
                self.assertFalse((self.root / ".env").exists())
                self.assertFalse((self.root / ".runtime").exists())
        # A session with a VPN container is torn down with the VPN topology, whatever its labels say.
        self.assertEqual(self.files(self.invoke("stop", containers={"vpn": False}, mode="legacy"), "down"), {VPN})

    def test_stop_still_tears_down_when_the_session_cannot_be_inspected(self):
        outcome = self.invoke("stop", inspect_exit=1)
        self.assertEqual(self.others(outcome), [DOWN])
        self.assertEqual(outcome.code, 1)   # it could not confirm that nothing is left
        self.assertIn("could not be checked", outcome.stderr)
        self.assertNotIn("destroyed", outcome.stdout)

    def test_stop_reports_containers_that_survive_teardown_and_keeps_their_secrets(self):
        self.store()
        outcome = self.invoke("stop", existing=True, mode="vpn", leftover={"vpn": True, "gateway": True})
        self.assertEqual(outcome.code, 1)
        self.assertIn("these containers still exist: safebrowse-gw, safebrowse-vpn", outcome.stderr)
        self.assertNotIn("destroyed", outcome.stdout)
        self.assertEqual(self.stored_now(), [SESSION_ID])

    def test_failed_teardown_keeps_generated_secrets(self):
        self.store()
        outcome = self.invoke("stop", existing=True, mode="vpn", down_exit=3)
        self.assertEqual(outcome.code, 3)
        self.assertEqual(self.stored_now(), [SESSION_ID])

    def test_logs_include_the_vpn_container_only_when_there_is_one(self):
        outcome = self.invoke("logs", "7", existing=True, mode="vpn")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(outcome.calls[-1], ["docker", "logs", "--tail", "7", "safebrowse-vpn"])
        self.assertIn("VPN diagnostics", outcome.stdout)
        outcome = self.invoke("logs", existing=True, mode="vpn", gateway="exited")
        self.assertEqual((outcome.code, outcome.calls[-1]), (1, ["docker", "logs", "--tail", "50", "safebrowse-vpn"]))
        self.assertNotIn(["docker", "logs", "--tail", "50", "safebrowse-vpn"], self.invoke("logs").calls)

    def test_verify_is_delegated_unchanged_in_either_mode(self):
        for mode in ("direct", "vpn"):
            for code in (0, 1, 2):
                outcome = self.invoke("verify", existing=True, mode=mode, verify_exit=code)
                self.assertEqual((outcome.code, outcome.calls), (code, [["verify.py"]]))


class UnsafeStorageLaunchTests(ModeCase):
    """Unsafe VPN storage stops run before anything exists or changes, and is never read as "no VPN session"."""

    def setUp(self):
        super().setUp()
        self.elsewhere = self.root.parent / (self.root.name + "-elsewhere")
        self.elsewhere.mkdir()
        self.addCleanup(__import__("shutil").rmtree, self.elsewhere, True)
        vpn.stage(self.elsewhere, SESSION_ID, vpn.parse(export()))
        vpn.write_rules(self.elsewhere, SESSION_ID, SUBNET, vpn.parse(export()))
        self.outside = snapshot(self.elsewhere)

    def layouts(self):
        runtime, storage = self.root / ".runtime", self.root / ".runtime/vpn"
        def open_to_others():
            runtime.mkdir(mode=0o755)
            storage.mkdir(mode=0o755)
            if WINDOWS:
                fixture_paths.icacls(storage, "/grant", "*S-1-5-32-545:(OI)(CI)(RX)")
            else:
                storage.chmod(0o755)
        return {
            "runtime is a link": lambda: link_directory(runtime, self.elsewhere / ".runtime"),
            "vpn is a link to real storage": lambda: (runtime.mkdir(mode=0o755), link_directory(storage, self.elsewhere / ".runtime/vpn")),
            "vpn is a dangling link": lambda: (runtime.mkdir(mode=0o755), link_directory(storage, self.root / "nowhere")),
            "vpn is a file": lambda: (runtime.mkdir(mode=0o755), storage.write_text("x", encoding="utf-8", newline="\n")),
            "vpn is open to others": open_to_others,
            "session is a link": lambda: (runtime.mkdir(mode=0o755), storage.mkdir(mode=0o700),
                                          link_directory(storage / SESSION_ID, self.elsewhere / ".runtime/vpn" / SESSION_ID)),
        }

    def reset(self):
        runtime = self.root / ".runtime"
        if is_link(runtime):
            remove_link(runtime)
        __import__("shutil").rmtree(runtime, True)

    def test_run_fresh_and_resume_refuse_before_credentials_staging_or_docker(self):
        config = str(self.config)
        commands = ((), ("--direct",), ("--fresh",), ("--fresh", "--direct"), ("--resume",), ("--vpn", "mullvad", "--vpn-config", config),
                    ("--fresh", "--vpn", "mullvad", "--vpn-config", config), ("--resume", "--url", "https://example.com/"))
        sessions = ({}, {"existing": True}, {"existing": True, "mode": "vpn"})
        (self.root / ".env").unlink()
        for label, make in self.layouts().items():
            make()
            before = snapshot(self.root)
            for arguments in commands:
                for settings in sessions:
                    with self.subTest(layout=label, arguments=arguments, settings=settings):
                        outcome = self.launch(*arguments, **settings)
                        self.assertEqual(outcome.code, 1)
                        self.assertIn("will not read, write or delete", outcome.stderr)
                        self.assertIn("Nothing was changed, and no session was started in either mode", outcome.stderr)
                        self.assertEqual(outcome.calls, [])                 # Docker was not even asked a question
                        self.assertEqual(outcome.desktop.requests, [])
                        self.assertNotIn("direct", outcome.stdout)          # never a fallback to direct mode
                        self.assertNoKey(outcome)
            self.assertEqual(snapshot(self.root), before)                   # no .env, nothing staged, nothing deleted
            self.assertEqual(snapshot(self.elsewhere), self.outside)
            self.reset()

    def test_linked_storage_no_longer_reads_as_a_first_direct_session(self):
        """The reported case: storage with a VPN session in it, reached through a link, started a direct session."""
        (self.root / ".runtime").mkdir(mode=0o755)
        link_directory(self.root / ".runtime/vpn", self.elsewhere / ".runtime/vpn")
        outcome = self.launch()
        self.assertEqual(outcome.code, 1)
        self.assertIn(".runtime/vpn is a symbolic link", outcome.stderr)
        self.assertEqual(outcome.recorder.compose("up") + outcome.recorder.compose("down"), [])

    def test_stop_removes_containers_then_reports_that_secrets_were_not_cleaned_up(self):
        for label, make in self.layouts().items():
            for settings in ({"existing": True, "mode": "vpn"}, {"existing": True}, {}):
                with self.subTest(layout=label, settings=settings):
                    make()
                    before = snapshot(self.root)
                    outcome = self.invoke("stop", **settings)
                    self.assertEqual(self.others(outcome), [DOWN])              # the containers are still removed
                    self.assertEqual(outcome.code, 1)
                    self.assertNotIn("destroyed", outcome.stdout + outcome.stderr)
                    self.assertNotIn("removed;", outcome.stdout)
                    if label == "session is a link":
                        self.assertIn("was not removed completely", outcome.stderr)
                        self.assertIn("is a symbolic link", outcome.stdout)
                    else:
                        self.assertIn("generated VPN configuration could not be cleaned up", outcome.stderr)
                        self.assertIn("will not read, write or delete", outcome.stderr)
                    self.assertEqual(snapshot(self.root), before)
                    self.assertEqual(snapshot(self.elsewhere), self.outside)
                    self.reset()

    def test_stop_reports_files_it_did_not_create_and_only_then_claims_success(self):
        directory = self.store()
        (directory / "notes.txt").write_text("mine", encoding="utf-8", newline="\n")
        outcome = self.invoke("stop", existing=True, mode="vpn")
        self.assertEqual((outcome.code, self.others(outcome)), (1, [DOWN]))
        self.assertIn("1 entry that SafeBrowse did not create", outcome.stdout)
        self.assertIn("was not removed completely", outcome.stderr)
        self.assertIn("may still hold a WireGuard private key", outcome.stderr)
        self.assertNotIn("destroyed", outcome.stdout)
        self.assertEqual({p.name for p in directory.iterdir()}, {"notes.txt"})   # the generated files are gone
        (directory / "notes.txt").unlink()
        outcome = self.invoke("stop")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertIn("Sandbox destroyed", outcome.stdout)
        self.assertEqual(self.stored_now(), [])
        self.stored = []

    def test_storage_that_turns_unsafe_after_teardown_starts_nothing(self):
        self.store()
        answer = base.Recorder.answer

        def swap_on_teardown(recorder, call):
            if call[:3] == COMPOSE + ["down"]:
                storage = self.root / ".runtime/vpn"
                storage.rename(self.root / ".runtime/vpn-real")
                link_directory(storage, self.elsewhere / ".runtime/vpn")
            return answer(recorder, call)
        for arguments in (("--fresh", "--direct"), ("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config))):
            with self.subTest(arguments=arguments), patch.object(base.Recorder, "answer", swap_on_teardown):
                outcome = self.launch(*arguments, existing=True, mode="vpn")
                self.assertEqual(outcome.code, 1)
                self.assertRegex(outcome.stderr, "no new session was started|Nothing was started")
                self.assertEqual(outcome.recorder.compose("up"), [])
                self.assertEqual(snapshot(self.elsewhere), self.outside)
                # A key file staged for the replacement cannot be removed through unsafe storage: it is reported.
                self.assertEqual("could not be removed and is still in .runtime/vpn/" in outcome.stderr, "--vpn" in arguments)
                remove_link(self.root / ".runtime/vpn")
                __import__("shutil").rmtree(self.root / ".runtime/vpn-real")
                (self.root / ".runtime/vpn").mkdir(mode=0o700)
                self.store()


def deny_subdirectories(test, directory):
    """Deny the current user FILE_ADD_SUBDIRECTORY on one fixture directory (Windows), until the test's cleanup.

    The cleanup is registered before anything is asserted, so the deny entry is removed even when the
    test fails; it then checks that the directory's owner and ACEs are exactly what they were.
    """
    user, before = ws.current_user_sid(), ws.security_descriptor_sddl(directory)
    fixture_paths.icacls(directory, "/deny", f"*{user}:(AD)")

    def allow():
        fixture_paths.icacls(directory, "/remove:d", f"*{user}")
        restored, original = (ws._descriptor_from_sddl(sddl) for sddl in (ws.security_descriptor_sddl(directory), before))
        test.assertEqual((restored.owner, restored.aces), (original.owner, original.aces), "DACL was not restored")
    test.addCleanup(allow)
    after = ws.security_descriptor_sddl(directory)
    test.assertEqual(ws._descriptor_from_sddl(after).aces[0], ws.Ace(ws.ACCESS_DENIED_ACE_TYPE, 0, 0x4, user),
                     f"deny ACE not first or not as expected; DACL before {before}, after {after}")


DENIED = r"could not be created: Windows denied access \(error 5\)\. .*does not change permissions"


@unittest.skipUnless(WINDOWS, "Windows DACLs; POSIX creation failures are covered by the mode-bit tests")
class DeniedStorageCreationTests(unittest.TestCase):
    """A storage directory that Windows refuses to create is a StorageError, never "no storage" and never None."""

    def setUp(self):
        self.base = Path(fixture_paths.mkdtemp("safebrowse-vpn-denied-")).resolve()
        self.addCleanup(fixture_paths.remove_tree, self.base)   # runs after every deny entry has been removed
        self.tunnel = vpn.parse(export())

    def checkout(self, name, level):
        """A checkout whose `level` refuses new subdirectories; at .runtime/vpn it holds a stored session."""
        root = self.base / name
        root.mkdir()
        (root / "sentinel.txt").write_bytes(b"sentinel\n")
        if level == ".runtime/vpn":
            vpn.stage(root, OTHER_SESSION, self.tunnel)
            vpn.write_rules(root, OTHER_SESSION, SUBNET, self.tunnel)
        elif level == ".runtime":
            (root / ".runtime").mkdir()
            (root / ".runtime/network.json").write_bytes(b'{"subnet": "172.31.9.0/24"}\n')
        deny_subdirectories(self, root / level if level else root)
        return root

    def test_stage_raises_storage_error_and_leaves_everything_as_it_was(self):
        for level, label in (("", r"\.runtime"), (".runtime", r"\.runtime/vpn"),
                             (".runtime/vpn", r"\.runtime/vpn/" + SESSION_ID)):
            with self.subTest(denied=level or "checkout"):
                root = self.checkout(f"checkout {len(level)}", level)
                stored = [OTHER_SESSION] if level == ".runtime/vpn" else []
                self.assertEqual(vpn.sessions(root), stored)        # discovery without creation: absent, not an error
                before = snapshot(root)
                with self.assertRaises(vpn.StorageError) as caught:
                    vpn.stage(root, SESSION_ID, self.tunnel)
                message = str(caught.exception)
                self.assertRegex(message, "^" + label + " " + DENIED)
                for secret in (PRIVATE, PUBLIC):
                    self.assertNotIn(secret, message)
                self.assertEqual(snapshot(root), before)            # nothing created, changed or deleted
                self.assertEqual(vpn.sessions(root), stored)
                if stored:
                    self.assertEqual(vpn.load(root, OTHER_SESSION, vpn.fingerprint(self.tunnel)),
                                     self.tunnel._replace(notices=()))


@unittest.skipUnless(WINDOWS, "Windows DACLs")
class DeniedStorageLaunchTests(ModeCase):
    """A fresh VPN replacement whose storage cannot be created stops before teardown, with the old session intact."""

    def assertRefusedBeforeTeardown(self, outcome, before, label):
        self.assertEqual(outcome.code, 1, outcome.stderr)
        self.assertRegex(outcome.stderr, re.escape(label) + "[0-9a-f/]* " + DENIED)
        self.assertIn("Existing session was not discarded", outcome.stderr)
        for text in ("Traceback", "AttributeError", "NoneType"):
            self.assertNotIn(text, outcome.stdout + outcome.stderr)
        self.assertSessionUntouched(outcome)                        # no build, down, up, restart or recreation
        self.assertEqual(outcome.recorder.compose("up") + outcome.recorder.compose("down"), [])
        self.assertNotIn("direct:", outcome.stdout)                 # never a fallback to direct mode
        self.assertEqual(snapshot(self.root), before)               # .env, runtime state and stored session unchanged
        self.assertNoKey(outcome)

    def test_vpn_storage_that_cannot_be_created_under_a_direct_session(self):
        # The reported failure: creating .runtime/vpn was refused, child() returned None, stage() hit AttributeError.
        self.runtime_state()
        deny_subdirectories(self, self.root / ".runtime")
        before = snapshot(self.root)
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True,
                              mode="direct")
        self.assertRefusedBeforeTeardown(outcome, before, ".runtime/vpn")
        self.assertFalse((self.root / ".runtime/vpn").exists())

    def test_replacement_session_directory_that_cannot_be_created_under_a_vpn_session(self):
        self.store()
        self.runtime_state()
        deny_subdirectories(self, self.root / ".runtime/vpn")
        before = snapshot(self.root)
        for arguments in (("--fresh",), ("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config))):
            with self.subTest(arguments=arguments):
                outcome = self.launch(*arguments, existing=True, mode="vpn")
                self.assertRefusedBeforeTeardown(outcome, before, ".runtime/vpn/")
                self.assertEqual(self.stored_now(), [SESSION_ID])
                self.assertEqual(vpn.load(self.root, SESSION_ID, FINGERPRINT), vpn.parse(export())._replace(notices=()))


ALL_ROLES = {"browser": True, "gateway": True, "ui": True, "vpn": True}
ALL_NAMES = "safebrowse, safebrowse-gw, safebrowse-ui, safebrowse-vpn"


class TeardownConfirmationTests(ModeCase):
    """A teardown that reports success is not taken as proof that the old session's containers are gone."""

    def replacements(self):
        return (("--fresh",), ("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config)), ("--fresh", "--direct"))

    def discovered_between(self, outcome, first, second):
        """The container names inspected between two recorded calls."""
        calls = outcome.calls
        start, end = calls.index(first), next(i for i, call in enumerate(calls) if call[:3] == second)
        return [call[-1] for call in calls[start + 1:end] if call[:-1] == base.discovery("")[:-1]]

    def test_fresh_after_a_project_rename_keeps_the_running_sessions_configuration(self):
        """compose down exits 0 but removes nothing: the containers belong to another Compose project."""
        self.store()
        before = snapshot(self.root / ".runtime")
        for arguments in self.replacements():
            with self.subTest(arguments=arguments):
                outcome = self.launch(*arguments, existing=True, mode="vpn", leftover=dict(ALL_ROLES))
                self.assertEqual(outcome.code, 1)
                self.assertIn(f"these containers still exist: {ALL_NAMES}", outcome.stderr)
                for phrase in ("do not belong to this checkout's Compose project", "does not remove another project's containers",
                               "No new session was started", "was left in place", "run ./stop.sh there",
                               "'docker rm --force' and the names above"):
                    self.assertIn(said(phrase), outcome.stderr)
                self.assertEqual(snapshot(self.root / ".runtime"), before)        # byte for byte, and nothing staged is left
                self.assertEqual(self.stored_now(), [SESSION_ID])
                self.assertEqual(outcome.recorder.compose("up"), [])
                self.assertEqual(outcome.recorder.compose("down"), [DOWN])        # one teardown of this project, no second try
                self.assertEqual([call for call in outcome.calls if call[:2] == ["docker", "rm"] or "kill" in call
                                  or call[0] == "network.py" and call[1] == "select"], [])
                self.assertNotIn(".runtime/vpn/", outcome.stderr)                # nothing was retained, so nothing to report
                self.assertNoKey(outcome)

    def test_partly_surviving_and_direct_sessions_are_refused_the_same_way(self):
        self.store()
        for mode, leftover, names in (("vpn", {"vpn": True}, "safebrowse-vpn"), ("vpn", {"gateway": False}, "safebrowse-gw"),
                                      ("direct", {"browser": True}, "safebrowse")):
            with self.subTest(mode=mode, leftover=leftover):
                outcome = self.launch("--fresh", "--direct", existing=True, mode=mode, leftover=leftover)
                self.assertEqual(outcome.code, 1)
                self.assertIn(f"these containers still exist: {names}.", outcome.stderr)
                self.assertEqual(self.stored_now(), [SESSION_ID])
                self.assertEqual(outcome.recorder.compose("up"), [])

    def test_teardown_that_cannot_be_confirmed_starts_nothing_and_keeps_the_configuration(self):
        self.store()
        before = snapshot(self.root / ".runtime")
        for arguments in self.replacements():
            with self.subTest(arguments=arguments):
                outcome = self.launch(*arguments, existing=True, mode="vpn", inspect_exit_after_down=1)
                self.assertEqual(outcome.code, 1)
                self.assertIn("whether the previous session's containers are gone could not be checked", outcome.stderr)
                self.assertIn("was left in place", outcome.stderr)
                self.assertEqual(snapshot(self.root / ".runtime"), before)
                self.assertEqual(outcome.recorder.compose("up"), [])
                self.assertEqual(outcome.recorder.compose("down"), [DOWN])

    def test_confirmed_teardown_discards_the_old_configuration_and_starts(self):
        for mode, arguments in (("vpn", ("--fresh",)), ("vpn", ("--fresh", "--direct")), ("direct", ("--fresh",)),
                                ("direct", ("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config)))):
            with self.subTest(mode=mode, arguments=arguments):
                for session in self.stored_now():
                    vpn.remove(self.root, session)
                if mode == "vpn":
                    self.store()
                outcome = self.launch(*arguments, existing=True, mode=mode)
                self.assertEqual(outcome.code, 0, outcome.stderr)
                # Every possible session container is looked for after the teardown and before anything starts.
                self.assertEqual(self.discovered_between(outcome, DOWN, COMPOSE + ["up"]), list(base.NAMES))
                self.assertNotIn(SESSION_ID, self.stored_now())
                self.assertEqual(len(self.stored_now()), int("--direct" not in arguments and (mode == "vpn" or "--vpn" in arguments)))

    def test_first_launch_also_confirms_that_nothing_is_in_the_way(self):
        outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config))
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.discovered_between(outcome, DOWN, COMPOSE + ["up"]), list(base.NAMES))

    def test_containers_kept_for_diagnosis_keep_their_configuration_and_its_location_is_reported(self):
        outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config), up_exit=1)
        self.assertEqual(outcome.code, 1)
        (session,) = self.stored_now()
        directory = self.root / ".runtime/vpn" / session
        self.assertEqual(directory.joinpath("wg0.conf").read_text(encoding="utf-8"), vpn.render(vpn.parse(export())))
        self.assertIn(f"was kept in .runtime/vpn/{session}/ because containers that were created may be using it", outcome.stderr)
        self.assertIn(said("./stop.sh removes those containers and then that directory"), outcome.stderr)
        self.assertNoKey(outcome)
        # The cleanup command it names does what it says.
        self.assertEqual(self.invoke("stop", containers={"vpn": False}, mode="vpn").code, 0)
        self.assertEqual(self.stored_now(), [])

    def test_staged_configuration_that_nothing_uses_is_removed_after_a_late_failure(self):
        """The old session is gone and the new one never started: no container can need the staged key file."""
        self.store()
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, mode="vpn", select_exit=1)
        self.assertEqual(outcome.code, 1)
        self.assertIn("could not prepare the isolated sandbox network", outcome.stderr)
        self.assertEqual(outcome.recorder.compose("up"), [])
        self.assertEqual(self.stored_now(), [])
        self.assertNotIn(".runtime/vpn/", outcome.stderr)

    def test_failed_teardown_keeps_the_old_configuration_and_removes_only_the_unused_new_one(self):
        self.store()
        before = snapshot(self.root / ".runtime")
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, mode="vpn", down_exit=1)
        self.assertEqual(outcome.code, 1)
        self.assertIn("could not discard the previous session", outcome.stderr)
        self.assertEqual(snapshot(self.root / ".runtime"), before)
        self.assertEqual(outcome.recorder.compose("up"), [])

    def test_interrupted_start_keeps_the_configuration_and_says_where_it_is(self):
        answer = base.Recorder.answer

        def interrupt_on_start(recorder, call):
            if call[:3] == COMPOSE + ["up"]:
                raise KeyboardInterrupt
            return answer(recorder, call)
        with patch.object(base.Recorder, "answer", interrupt_on_start):
            outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config))
        self.assertEqual(outcome.code, 130)
        (session,) = self.stored_now()
        self.assertIn(f"was kept in .runtime/vpn/{session}/", outcome.stdout)
        self.assertIn(said("./stop.sh"), outcome.stdout)
        self.assertNoKey(outcome)
        # Interrupted before anything was torn down or created: nothing staged is left behind at all.
        def interrupt_on_build(recorder, call):
            if call[:3] == COMPOSE + ["build"]:
                raise KeyboardInterrupt
            return answer(recorder, call)
        vpn.remove(self.root, session)
        with patch.object(base.Recorder, "answer", interrupt_on_build):
            outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config))
        self.assertEqual((outcome.code, self.stored_now()), (130, []))


URL = "https://example.com/"


class RetainedConfigurationNoticeTests(ModeCase):
    """A new VPN session that fails after its containers started says, once, where its key file is and what removes it."""

    def setUp(self):
        super().setUp()
        self.new = ("--vpn", "mullvad", "--vpn-config", str(self.config))

    def failures(self):
        """(name, launcher settings, exit code, the failure's own message) for every step after container startup."""
        return (("desktop rejects the credentials", {"desktop": base.Desktop(authenticated=503)}, 1, "not ready in time"),
                ("desktop never answers", {"desktop": base.Desktop(anonymous=ConnectionRefusedError())}, 1, "not ready in time"),
                ("firefox", {"init_failures": 10 ** 6}, 1, "Firefox could not initialize"),
                ("verification failed", {"verify_exit": 1}, 1, "verification failed"),
                ("verification incomplete", {"verify_exit": 2}, 2, "Verification incomplete"),
                ("url", {"open_exit": 1}, 1, "could not open the requested URL"))

    def interruptions(self):
        """(name, launcher settings, the call that is interrupted) for the same steps."""
        return (("desktop, before authentication", {"desktop": base.Desktop(anonymous=KeyboardInterrupt())}, None),
                ("desktop, authenticating", {"desktop": base.Desktop(authenticated=KeyboardInterrupt())}, None),
                ("desktop logs", {"desktop": base.Desktop(authenticated=503)}, lambda call: call[:3] == COMPOSE + ["logs"]),
                ("firefox", {}, lambda call: call == ["open_url.py", "--initialize"]),
                ("verification", {}, lambda call: call[0] == "verify.py"),
                ("url", {}, lambda call: call == ["open_url.py", URL]))

    def start(self, *arguments, interrupt=None, on_start=None, **settings):
        """Launch, noting what was stored at the moment container startup succeeded."""
        answer, self.at_start = base.Recorder.answer, None

        def observed(recorder, call):
            if interrupt and interrupt(call):
                raise KeyboardInterrupt
            reply = answer(recorder, call)
            if call[:3] == COMPOSE + ["up"] and reply[0] == 0:
                if on_start:
                    on_start()
                self.at_start = snapshot(self.root / ".runtime")
            return reply
        with patch.object(base.Recorder, "answer", observed):
            return self.launch(*arguments, "--url", URL, **settings)

    def clear(self):
        for session in self.stored_now():
            vpn.remove(self.root, session)
        self.stored = []

    def launched(self, outcome):
        """The identifier the launcher started the containers with."""
        return outcome.recorder.env_of(COMPOSE + ["up", "-d"])["SAFEBROWSE_SESSION"]

    def output(self, outcome):
        return outcome.stdout + outcome.stderr

    def assertNothingStoppedOrDeleted(self, outcome):
        self.assertIsNotNone(self.at_start)                                       # container startup did succeed
        self.assertEqual(snapshot(self.root / ".runtime"), self.at_start)         # byte for byte what the containers were given
        self.assertEqual(outcome.recorder.compose("down"), [DOWN])                # only the cleanup before anything started
        self.assertLess(outcome.calls.index(DOWN), outcome.calls.index(COMPOSE + ["up", "-d"]))
        self.assertEqual(len(outcome.recorder.compose("up")), 1)
        self.assertEqual([call for call in outcome.calls if call[0] == "docker" and call[1] in ("rm", "stop", "kill")
                          or call[:2] == COMPOSE and call[2] in ("rm", "stop", "kill", "restart")], [])

    def assertRetained(self, outcome, code, stream="stderr"):
        self.assertEqual(outcome.code, code)
        session = self.launched(outcome)
        self.assertEqual(self.stored_now(), [session])
        self.assertEqual((self.root / ".runtime/vpn" / session / "wg0.conf").read_text(), vpn.render(vpn.parse(export())))
        self.assertNothingStoppedOrDeleted(outcome)
        text = getattr(outcome, stream)
        self.assertIn(f".runtime/vpn/{session}/ holds its generated VPN configuration, which contains the WireGuard "
                      "private key, and those containers may still need it", text)
        self.assertIn(said("./stop.sh removes the containers and then attempts to remove that directory"), text)
        self.assertIn("were left as they are", text)
        for phrase in (".runtime/vpn/", "WireGuard private key", said("./stop.sh removes")):
            self.assertEqual(self.output(outcome).count(phrase), 1, phrase)       # exactly once, on either stream
        self.assertNoKey(outcome)

    def assertNoNotice(self, outcome):
        for phrase in (".runtime/vpn", "private key", "was kept", "were left as they are", said("./stop.sh removes")):
            self.assertNotIn(phrase, self.output(outcome))

    def test_desktop_that_refuses_the_credentials_after_a_successful_start(self):
        """The confirmed case: compose up succeeded, then the authenticated desktop never became ready."""
        outcome = self.start(*self.new, desktop=base.Desktop(authenticated=503))
        self.assertEqual(outcome.recorder.compose("up"), [COMPOSE + ["up", "-d"]])
        self.assertEqual(outcome.clock.now, 180)
        self.assertIn("not ready in time", outcome.stderr)
        self.assertRetained(outcome, 1)
        self.assertFalse(any(call[0] in ("open_url.py", "verify.py") for call in outcome.calls))
        # The command the notice names removes the containers and then the directory.
        self.assertEqual(self.invoke("stop", containers=dict(ALL_ROLES), mode="vpn").code, 0)
        self.assertEqual(self.stored_now(), [])

    def test_every_later_failure_reports_it_once_and_keeps_its_exit_code(self):
        for name, settings, code, message in self.failures():
            for replacing in (False, True):
                with self.subTest(failure=name, replacing=replacing):
                    self.clear()
                    if replacing:   # --fresh over a running VPN session reuses its stored configuration for the new one
                        self.store()
                        outcome = self.start("--fresh", existing=True, mode="vpn", **settings)
                        self.assertNotEqual(self.launched(outcome), SESSION_ID)
                    else:
                        outcome = self.start(*self.new, **settings)
                    self.assertIn(message, outcome.stderr)
                    self.assertRetained(outcome, code)

    def test_interruption_at_any_later_step_reports_it_once_and_exits_130(self):
        for name, settings, interrupt in self.interruptions():
            with self.subTest(interrupted=name):
                self.clear()
                outcome = self.start(*self.new, interrupt=interrupt, **settings)
                self.assertRetained(outcome, 130, stream="stdout")
                self.assertNotIn("ERROR", self.output(outcome))
                self.assertNotIn("Traceback", self.output(outcome))

    def test_the_notice_names_the_session_that_was_launched_not_one_found_in_storage(self):
        """Other session directories exist, before and after it in order: the launcher's own identifier is used."""
        decoys = ["0" * 16, OTHER_SESSION]
        for name, settings, code, message in self.failures()[2:]:
            with self.subTest(failure=name):
                self.clear()
                outcome = self.start(*self.new, on_start=lambda: [self.store(decoy) for decoy in decoys], **settings)
                session = self.launched(outcome)
                self.assertRegex(session, r"\A[0-9a-f]{16}\Z")
                self.assertEqual(self.stored_now(), sorted(decoys + [session]))
                self.assertEqual(outcome.code, code)
                self.assertEqual(self.output(outcome).count(".runtime/vpn/"), 1)
                self.assertIn(f".runtime/vpn/{session}/ holds", outcome.stderr)
                self.assertNothingStoppedOrDeleted(outcome)                       # the other directories included

    def test_successful_vpn_launches_have_no_notice(self):
        for replacing in (False, True):
            with self.subTest(replacing=replacing):
                self.clear()
                if replacing:
                    self.store()
                outcome = self.start("--fresh", existing=True, mode="vpn") if replacing else self.start(*self.new)
                self.assertEqual(outcome.code, 0, outcome.stderr)
                self.assertIn("automated checks passed.", outcome.stdout)
                self.assertEqual(self.stored_now(), [self.launched(outcome)])
                self.assertNoNotice(outcome)
                self.assertNoKey(outcome)

    def test_direct_mode_failures_have_no_notice(self):
        cases = [(name, settings, None, code) for name, settings, code, message in self.failures()]
        cases += [(name, settings, interrupt, 130) for name, settings, interrupt in self.interruptions()]
        for name, settings, interrupt, code in cases:
            for arguments, existing in (((), {}), (("--fresh", "--direct"), {"existing": True, "mode": "vpn"})):
                with self.subTest(case=name, code=code, arguments=arguments):
                    self.clear()
                    if existing:
                        self.store()   # the VPN session being replaced: discarded with it, and not what failed
                    outcome = self.start(*arguments, interrupt=interrupt, **settings, **existing)
                    self.assertEqual(outcome.code, code)
                    self.assertEqual(self.files(outcome, "up"), {DIRECT})
                    self.assertEqual(self.stored_now(), [])
                    self.assertNoNotice(outcome)

    def test_resume_failures_do_not_describe_a_new_session_or_touch_its_configuration(self):
        self.store()
        before = snapshot(self.root / ".runtime")
        cases = [(name, settings, None, code) for name, settings, code, message in self.failures()]
        cases += [(name, settings, interrupt, 130) for name, settings, interrupt in self.interruptions()]
        for name, settings, interrupt, code in cases:
            with self.subTest(case=name, code=code):
                outcome = self.start("--resume", interrupt=interrupt, existing=True, mode="vpn", **settings)
                self.assertEqual(outcome.code, code)
                self.assertSessionUntouched(outcome)                              # no teardown, start or recreation
                self.assertEqual(snapshot(self.root / ".runtime"), before)        # no cleanup of the configuration it uses
                self.assertNoNotice(outcome)
                self.assertNotIn("new session", self.output(outcome))
                self.assertNoKey(outcome)

    def test_container_startup_failures_keep_their_own_notice_and_gain_no_second_one(self):
        outcome = self.start(*self.new, up_exit=1)
        self.assertEqual(outcome.code, 1)
        (session,) = self.stored_now()
        self.assertIn(f"was kept in .runtime/vpn/{session}/ because containers that were created may be using it. "
                      + said("./stop.sh removes those containers and then that directory."), outcome.stderr)
        for phrase in (".runtime/vpn/", "WireGuard private key"):
            self.assertEqual(self.output(outcome).count(phrase), 1, phrase)
        self.assertNotIn("were left as they are", self.output(outcome))
        self.assertEqual(outcome.desktop.requests, [])
        self.clear()
        # Interrupted while the containers were being created: the same single notice, as a warning.
        outcome = self.start(*self.new, interrupt=lambda call: call[:3] == COMPOSE + ["up"])
        self.assertEqual(outcome.code, 130)
        (session,) = self.stored_now()
        self.assertEqual(self.output(outcome).count(f".runtime/vpn/{session}/"), 1)
        self.assertEqual(self.output(outcome).count(".runtime/vpn/"), 1)
        self.assertNotIn("were left as they are", self.output(outcome))
        self.clear()
        # Failed before any container existed: nothing is retained, so nothing is reported.
        outcome = self.start(*self.new, build_exit=1)
        self.assertEqual((outcome.code, self.stored_now()), (1, []))
        self.assertNoNotice(outcome)


class UnreadableNetworkStateTests(ModeCase):
    """Saved network state is optional for teardown: when it cannot be examined, stop still removes the session."""

    def refusing(self):
        real = Path.is_file

        def is_file(path, *arguments, **options):
            if path.name == "network.json":
                raise PermissionError(13, "Permission denied", str(path))   # what Python 3.12 does under an unsearchable parent
            return real(path, *arguments, **options)
        return patch.object(Path, "is_file", is_file)

    def test_permission_error_on_the_saved_state_does_not_stop_teardown(self):
        (self.root / ".env").unlink()
        for mode, files in (("direct", DIRECT), ("vpn", VPN)):
            with self.subTest(mode=mode):
                before = snapshot(self.root)
                with self.refusing():
                    outcome = self.invoke("stop", existing=True, mode=mode)       # an escaping exception would fail here
                self.assertEqual(outcome.code, 0, outcome.stderr)
                self.assertEqual(self.others(outcome), [DOWN])                    # teardown attempted; network.py never asked
                self.assertEqual(self.files(outcome, "down"), {files})
                env = outcome.recorder.env_of(DOWN)
                self.assertNotIn("SANDBOX_SUBNET", env)                           # Compose's own fallback applies
                self.assertNotIn("SQUID_CONFIG_PATH", env)
                self.assertNotIn("Traceback", outcome.stdout + outcome.stderr)
                self.assertIn("Sandbox destroyed", outcome.stdout)
                self.assertEqual(snapshot(self.root), before)                     # no .env, no .runtime, nothing repaired
                self.assertFalse((self.root / ".env").exists() or (self.root / ".runtime").exists())

    def test_readable_state_is_still_used(self):
        self.runtime_state()
        outcome = self.invoke("stop", existing=True)
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertIn(["network.py", "current"], outcome.calls)
        self.assertEqual(outcome.recorder.env_of(DOWN)["SANDBOX_SUBNET"], "172.31.9.0/24")

    @unittest.skipIf(vpn.OWNER is None or vpn.OWNER() == 0, "needs permission bits that apply to this user")
    def test_unsearchable_runtime_directory_still_tears_down_and_reports_the_secrets(self):
        """The real thing, on any Python: .runtime cannot be searched, so neither file under it can be examined."""
        self.runtime_state()
        self.store()
        (self.root / ".env").unlink()
        runtime = self.root / ".runtime"
        runtime.chmod(0)
        self.addCleanup(runtime.chmod, 0o755)
        outcome = self.invoke("stop", existing=True, mode="vpn")
        self.assertEqual(self.others(outcome), [DOWN])                            # containers are still removed
        self.assertEqual(self.files(outcome, "down"), {VPN})
        self.assertEqual(outcome.code, 1)                                         # but the secrets could not be reached
        self.assertIn("generated VPN configuration could not be cleaned up", outcome.stderr)
        self.assertIn(".runtime could not be opened as a directory", outcome.stderr)
        self.assertNotIn("destroyed", outcome.stdout)
        self.assertNotIn("Traceback", outcome.stdout + outcome.stderr)
        self.assertEqual(stat.S_IMODE(os.lstat(runtime).st_mode), 0)              # not repaired
        self.assertFalse((self.root / ".env").exists())
        runtime.chmod(0o755)
        self.assertEqual(self.stored_now(), [SESSION_ID])                         # and nothing was deleted blind

    @unittest.skipUnless(WINDOWS, "Windows DACLs")
    def test_runtime_directory_that_cannot_be_listed_still_tears_down_and_reports_the_secrets_on_windows(self):
        """The Windows counterpart: this fixture's .runtime denies its owner listing and traversal."""
        self.runtime_state()
        self.store()
        (self.root / ".env").unlink()
        runtime, user = self.root / ".runtime", ws.current_user_sid()
        fixture_paths.icacls(runtime, "/deny", f"*{user}:(RD,X)")
        self.addCleanup(fixture_paths.icacls, runtime, "/remove:d", f"*{user}")
        denied = ws.security_descriptor_sddl(runtime)
        outcome = self.invoke("stop", existing=True, mode="vpn")
        self.assertEqual(self.others(outcome)[-1:], [DOWN])                       # containers are still removed
        self.assertEqual(self.files(outcome, "down"), {VPN})
        self.assertEqual(outcome.code, 1)                                         # but the secrets could not be reached
        self.assertIn("generated VPN configuration could not be cleaned up", outcome.stderr)
        self.assertIn(".runtime could not be opened as a directory", outcome.stderr)
        self.assertNotIn("destroyed", outcome.stdout)
        self.assertNotIn("Traceback", outcome.stdout + outcome.stderr)
        self.assertEqual(ws.security_descriptor_sddl(runtime), denied)            # not repaired
        self.assertFalse((self.root / ".env").exists())
        fixture_paths.icacls(runtime, "/remove:d", f"*{user}")
        self.assertEqual(self.stored_now(), [SESSION_ID])                         # and nothing was deleted blind


class FingerprintTests(ModeCase):
    """A stored configuration is reused only while it is still the file its session's containers were labelled with."""

    def setUp(self):
        super().setUp()
        self.tunnel = vpn.parse(export())
        self.changes = {
            "endpoint": self.tunnel._replace(endpoint="185.213.154.99"), "port": self.tunnel._replace(port=443),
            "peer public key": self.tunnel._replace(public_key=new_key()),
            "private key": self.tunnel._replace(private_key=new_key()), "address": self.tunnel._replace(address="10.64.99.99"),
            "mtu": self.tunnel._replace(mtu=1280), "keepalive": self.tunnel._replace(keepalive=25),
            "preshared key": self.tunnel._replace(preshared_key=new_key())}

    def fingerprints(self, outcome):
        return {env["SAFEBROWSE_VPN_FINGERPRINT"] for env in outcome.recorder.envs if "SAFEBROWSE_VPN_FINGERPRINT" in (env or {})}

    def test_fingerprint_covers_every_field_and_reveals_none(self):
        seen = {FINGERPRINT}
        for label, changed in self.changes.items():
            with self.subTest(change=label):
                value = vpn.fingerprint(changed)
                self.assertRegex(value, r"^[0-9a-f]{64}$")
                self.assertNotIn(value, seen)
                seen.add(value)
                self.assertEqual(vpn.parse(vpn.render(changed)), changed._replace(notices=()))   # canonical and acceptable on its own
        self.assertEqual(FINGERPRINT, __import__("hashlib").sha256(vpn.render(self.tunnel).encode()).hexdigest())
        self.assertEqual(vpn.fingerprint(vpn.parse(vpn.render(self.tunnel))), FINGERPRINT)   # what was imported beyond that does not count

    def test_canonical_changes_are_rejected_before_the_session_is_touched(self):
        for label, changed in self.changes.items():
            directory = self.store(text=vpn.render(changed))
            for arguments in (("--fresh",), ("--fresh", "--vpn", "mullvad"), ("--resume",), ("--resume", "--vpn", "mullvad"),
                              ("--resume", "--url", "https://example.com/")):
                with self.subTest(change=label, arguments=arguments):
                    self.assertRaisesRegex(vpn.ConfigError, "not the one this session was started with", vpn.load, self.root,
                                           SESSION_ID, FINGERPRINT)
                    outcome = self.launch(*arguments, existing=True, mode="vpn")
                    self.assertEqual(outcome.code, 1)
                    self.assertIn("stored configuration cannot be reused", outcome.stderr)
                    self.assertIn("not the one this session was started with", outcome.stderr)
                    self.assertIn("Nothing was changed", outcome.stderr)
                    self.assertIn("--fresh --vpn mullvad --vpn-config PATH", outcome.stderr)
                    self.assertSessionUntouched(outcome)           # the old session is still there, unmodified
                    self.assertEqual(outcome.desktop.requests, [])
                    self.assertFalse(any(call[0] in ("open_url.py", "verify.py", "network.py") for call in outcome.calls))
                    self.assertEqual(self.fingerprints(outcome), set())     # no new expected value came from the changed file
                    self.assertEqual((directory / "wg0.conf").read_text(encoding="utf-8"), vpn.render(changed))
                    self.assertNoKey(outcome)
                    for secret in (changed.private_key, changed.public_key, changed.preshared_key or "absent"):
                        self.assertNotIn(secret, outcome.stdout + outcome.stderr)
            __import__("shutil").rmtree(self.root / ".runtime")
            self.stored = []

    def test_unchanged_configuration_is_reused_and_keeps_its_fingerprint(self):
        self.store()
        outcome = self.launch("--resume", existing=True, mode="vpn")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertSessionUntouched(outcome)
        outcome = self.launch("--fresh", existing=True, mode="vpn")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.fingerprints(outcome), {FINGERPRINT})
        replacement, = self.stored_now()
        self.assertEqual(vpn.load(self.root, replacement, FINGERPRINT), self.tunnel._replace(notices=()))
        self.assertNoKey(outcome)

    def test_new_sessions_label_every_container_with_the_staged_files_fingerprint(self):
        models = []
        outcome = self.launch("--vpn", "mullvad", "--vpn-config", str(self.config), model=lambda model: models.append(model))
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.fingerprints(outcome), {FINGERPRINT})
        self.assertEqual({service["labels"]["safebrowse.vpn-config-sha256"] for service in models[0]["services"].values()}, {FINGERPRINT})
        self.assertEqual(len(models[0]["services"]), 4)
        self.assertIn('{{index .Config.Labels "safebrowse.vpn-config-sha256"}}', safebrowse.DISCOVER)
        # A direct session computes and carries none.
        outcome = self.launch()
        self.assertEqual(outcome.code, 1)   # the VPN configuration above is still stored: SafeBrowse will not guess
        self.assertEqual(self.fingerprints(self.launch("--fresh", "--direct", existing=True, mode="vpn")), set())
        self.stored = []

    def test_explicit_replacement_creates_a_new_binding(self):
        other = self.root / "other.conf"
        other.write_text(export(endpoint="185.213.154.70:51820"), encoding="utf-8", newline="\n")
        expected = vpn.fingerprint(vpn.parse(other.read_text(encoding="utf-8")))
        for stored in (vpn.render(self.changes["endpoint"]), "garbage", None):
            with self.subTest(stored=str(stored)[:12]):
                self.store(text=stored) if stored is not None else None
                for settings in ({"mode": "vpn"}, {"mode": "vpn", "fingerprint": ""}, {"mode": "vpn", "fingerprint": "0" * 64}):
                    outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(other), existing=True, **settings)
                    self.assertEqual(outcome.code, 0, outcome.stderr)
                    self.assertEqual(self.fingerprints(outcome), {expected})
                    self.assertNotEqual(expected, FINGERPRINT)
                    replacement, = self.stored_now()
                    self.assertNotEqual(replacement, SESSION_ID)
                    self.assertEqual(vpn.load(self.root, replacement, expected).endpoint, "185.213.154.70")
                __import__("shutil").rmtree(self.root / ".runtime")
                self.stored = []

    def test_inconsistent_or_malformed_fingerprint_labels_are_rejected(self):
        self.store()
        roles = ("browser", "gateway", "ui", "vpn")
        cases = {"one differs": dict.fromkeys(roles[:3], FINGERPRINT) | {"vpn": "0" * 64},
                 "one is missing": dict.fromkeys(roles[:3], FINGERPRINT) | {"vpn": ""},
                 "only one has it": {"vpn": FINGERPRINT}, "malformed": "not-a-fingerprint", "upper case": FINGERPRINT.upper(),
                 "truncated": FINGERPRINT[:63], "prefixed": "sha256:" + FINGERPRINT}
        for label, fingerprint in cases.items():
            for arguments in (("--resume",), ("--fresh",), ("--fresh", "--vpn", "mullvad")):
                with self.subTest(case=label, arguments=arguments):
                    outcome = self.launch(*arguments, existing=True, mode="vpn", fingerprint=fingerprint)
                    self.assertEqual(outcome.code, 1)
                    self.assertIn("do not agree on one valid configuration fingerprint", outcome.stderr)
                    self.assertIn(said("./run.sh --fresh --vpn mullvad --vpn-config PATH"), outcome.stderr)
                    self.assertIn(said("./stop.sh still removes"), outcome.stderr)
                    self.assertSessionUntouched(outcome)
                    self.assertEqual(self.fingerprints(outcome), set())
            self.assertEqual(self.invoke("stop", existing=True, mode="vpn", fingerprint=fingerprint).code, 0)
            self.stored = []
            self.store()

    def test_sessions_from_before_fingerprints_need_an_explicit_fresh_launch(self):
        self.store()
        for arguments in (("--resume",), ("--resume", "--vpn", "mullvad"), ("--fresh",), ("--fresh", "--vpn", "mullvad")):
            with self.subTest(arguments=arguments):
                outcome = self.launch(*arguments, existing=True, mode="vpn", fingerprint="")
                self.assertEqual(outcome.code, 1)
                for phrase in ("earlier SafeBrowse", "cannot be checked", "Nothing was changed",
                               "./run.sh --fresh --vpn mullvad --vpn-config PATH", "./run.sh --fresh --direct",
                               "./stop.sh still removes the session"):
                    self.assertIn(said(phrase), outcome.stderr)
                self.assertSessionUntouched(outcome)
                self.assertEqual(self.fingerprints(outcome), set())      # nothing was adopted from the file on disk
        # The three ways out all work.
        outcome = self.launch("--fresh", "--vpn", "mullvad", "--vpn-config", str(self.config), existing=True, mode="vpn", fingerprint="")
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertEqual(self.fingerprints(outcome), {FINGERPRINT})
        self.assertEqual(self.launch("--fresh", "--direct", existing=True, mode="vpn", fingerprint="").code, 0)
        self.assertEqual(self.stored_now(), [])
        self.stored = []
        self.store()
        outcome = self.invoke("stop", existing=True, mode="vpn", fingerprint="")
        self.assertEqual((outcome.code, self.others(outcome)), (0, [DOWN]))
        self.assertEqual(self.stored_now(), [])
        self.stored = []

    def test_a_label_docker_reports_as_absent_or_empty_is_no_fingerprint(self):
        """`docker inspect --format` prints '<no value>' for a missing label; an unset Compose variable gives ''."""
        self.store()
        for settings in ({"fingerprint": ""}, {"fingerprint": "", "empty": ""}):
            with self.subTest(settings=settings):
                outcome = self.launch("--resume", existing=True, mode="vpn", **settings)
                self.assertEqual(outcome.code, 1)
                self.assertIn("earlier SafeBrowse", outcome.stderr)
                answers = [outcome.recorder.discover(name)[1] for name in ("safebrowse", "safebrowse-vpn")]
                self.assertTrue(all(answer.rstrip("\n").endswith("|" + settings.get("empty", "<no value>")) for answer in answers))
        # A direct session has no such label at all, and that is not a contradiction.
        outcome = self.launch("--resume", existing=True)
        self.assertEqual(outcome.code, 0, outcome.stderr)
        self.assertTrue(outcome.recorder.discover("safebrowse")[1].endswith("|direct|<no value>\n"))
        self.assertNotIn("<no value>", outcome.stdout + outcome.stderr)

    def test_direct_sessions_are_unaffected_and_never_carry_a_fingerprint(self):
        for arguments in (("--resume",), ("--fresh",)):
            outcome = self.launch(*arguments, existing=True)
            self.assertEqual(outcome.code, 0, outcome.stderr)
            self.assertEqual(self.fingerprints(outcome), set())
        outcome = self.launch("--resume", existing=True, fingerprint=FINGERPRINT)   # contradictory metadata
        self.assertEqual(outcome.code, 1)
        self.assertIn("cannot be established", outcome.stderr)
        self.assertSessionUntouched(outcome)

    def test_effective_model_must_carry_the_fingerprint_and_the_dns_restriction(self):
        self.store()

        def unlabelled(model):
            del model["services"]["vpn"]["labels"]["safebrowse.vpn-config-sha256"]

        def different(model):
            model["services"]["gateway"]["labels"]["safebrowse.vpn-config-sha256"] = "0" * 64

        def forwarding(model):
            del model["services"]["safebrowse"]["dns"]

        def other_resolver(model):
            model["services"]["safebrowse"]["dns"] = ["127.0.0.1", "9.9.9.9"]

        for mutate, phrase in ((unlabelled, "does not carry this session's labels"), (different, "does not carry this session's labels"),
                               (forwarding, "DNS forwarding is not restricted"), (other_resolver, "DNS forwarding is not restricted")):
            with self.subTest(case=mutate.__name__):
                outcome = self.launch("--fresh", existing=True, mode="vpn", model=mutate)
                self.assertEqual(outcome.code, 1)
                self.assertIn(phrase, outcome.stderr)
                self.assertEqual(outcome.recorder.compose("down") + outcome.recorder.compose("up"), [])
                self.assertEqual(self.stored_now(), [SESSION_ID])
        for mutate in (forwarding, other_resolver):
            outcome = self.launch(model=mutate, existing=True, mode="direct", *("--fresh",))
            self.assertEqual(outcome.code, 1)
            self.assertIn("DNS forwarding is not restricted", outcome.stderr)
            self.assertEqual(outcome.recorder.compose("down") + outcome.recorder.compose("up"), [])

        def labelled_direct(model):
            model["services"]["gateway"]["labels"]["safebrowse.vpn-config-sha256"] = FINGERPRINT
        outcome = self.launch("--fresh", "--direct", existing=True, model=labelled_direct)
        self.assertIn("does not carry this session's labels", outcome.stderr)


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------
SUBNET, EGRESS_SUBNET, ENDPOINT = "172.31.9.0/24", "172.19.0.0/16", ("185.213.154.68", "51820")
LABELS = {"safebrowse.schema": "1", "safebrowse.session": SESSION_ID, "safebrowse.mode": "vpn"}


def result(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class Topology:
    """A healthy VPN session as Docker and the namespace probe would describe it."""

    def __init__(self):
        self.tunnel = {
            "Id": "v" * 64, "State": {"Running": True}, "Config": {"Labels": dict(LABELS)},
            "HostConfig": {"CapDrop": ["ALL"], "CapAdd": ["CAP_NET_ADMIN", "DAC_OVERRIDE"], "Privileged": False,
                           "SecurityOpt": ["no-new-privileges:true"], "NetworkMode": verify.DEFAULT.egress, "PidMode": "",
                           "IpcMode": "private", "RestartPolicy": {"Name": "no"}, "PortBindings": {}, "Devices": None,
                           "Sysctls": None},
            "NetworkSettings": {"Ports": {"8000/tcp": None, "8388/udp": None},
                                "Networks": {verify.DEFAULT.network: {"Aliases": ["safebrowse-vpn", "vpn", "gateway"]},
                                             verify.DEFAULT.egress: {"Aliases": ["safebrowse-vpn", "vpn"], "DNSNames": ["vpn"]}}},
            "Mounts": [{"Type": "bind", "Source": host_source(".runtime", "vpn", SESSION_ID, "wg0.conf"), "Destination": "/run/secrets/wg0.conf", "RW": False},
                       {"Type": "bind", "Source": host_source(".runtime", "vpn", SESSION_ID, "post-rules.txt"), "Destination": "/iptables/post-rules.txt", "RW": False},
                       {"Type": "bind", "Source": host_source("security", "gluetun-auth.toml"),
                        "Destination": "/gluetun/auth/config.toml", "RW": False}]}
        self.gateway = {"Id": "g" * 64, "State": {"Running": True}, "Config": {"Labels": dict(LABELS)},
                        "HostConfig": {"NetworkMode": "container:" + "v" * 64, "PortBindings": {}},
                        "NetworkSettings": {"Networks": {}}}
        self.browser = {"Id": "b" * 64}
        chains = vpn.chain_rules(SUBNET, *ENDPOINT)
        self.inside = {
            "namespace": ["net:[4026535208]"],
            "addresses": ["1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever",
                          "11: sbx0    inet 172.31.9.1/24 brd 172.31.9.255 scope global sbx0\\       valid_lft forever",
                          "12: egr0    inet 172.19.0.2/16 brd 172.19.255.255 scope global egr0\\       valid_lft forever",
                          "13: tun0    inet 10.64.12.34/32 scope global tun0\\       valid_lft forever"],
            "addresses6": [],
            "link": ["13: tun0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1320 qdisc noqueue state UNKNOWN mode DEFAULT \\    link/none "
                     "promiscuity 0 \\    wireguard addrgenmode none"],
            "rules": ["0:\tfrom all lookup local", "98:\tfrom all to 172.31.9.0/24 lookup main",
                      "101:\tnot from all fwmark 0xca6c lookup 51820", "32766:\tfrom all lookup main"],
            "table": ["default dev tun0 scope link"],
            "route": ["198.51.100.1 dev tun0 table 51820 src 10.64.12.34 uid 0", "    cache"],
            "route6": [],
            "filter": ["-P INPUT DROP", "-P FORWARD DROP", "-P OUTPUT DROP", "-N SAFEBROWSE_INPUT", "-N SAFEBROWSE_OUTPUT",
                       "-A INPUT -j SAFEBROWSE_INPUT", "-A INPUT -i lo -j ACCEPT",
                       "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-A INPUT -d 172.31.9.0/24 -i sbx0 -j ACCEPT",
                       "-A INPUT -d 172.19.0.0/16 -i egr0 -j ACCEPT", "-A FORWARD -j DROP", "-A OUTPUT -j SAFEBROWSE_OUTPUT",
                       "-A OUTPUT -o lo -j ACCEPT", "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                       "-A OUTPUT -s 172.31.9.1/32 -d 172.31.9.0/24 -o sbx0 -j ACCEPT",
                       "-A OUTPUT -s 172.19.0.2/32 -d 172.19.0.0/16 -o egr0 -j ACCEPT",
                       "-A OUTPUT -d 185.213.154.68/32 -o egr0 -p udp -m udp --dport 51820 -j ACCEPT", "-A OUTPUT -o tun0 -j ACCEPT",
                       *chains["SAFEBROWSE_INPUT"], *chains["SAFEBROWSE_OUTPUT"]],
            "filter6": ["-P INPUT DROP", "-P FORWARD DROP", "-P OUTPUT DROP", "-A INPUT -i lo -j ACCEPT",
                        "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-A OUTPUT -o lo -j ACCEPT",
                        "-A OUTPUT -o tun0 -j ACCEPT"],
            "listeners": ["Active Internet connections (only servers)",
                          "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
                          "tcp        0      0 127.0.0.1:8000          0.0.0.0:*               LISTEN",
                          "tcp        0      0 127.0.0.11:33319        0.0.0.0:*               LISTEN",
                          "tcp        0      0 127.0.0.1:9999          0.0.0.0:*               LISTEN",
                          "tcp        0      0 :::3128                 :::*                    LISTEN"],
        }
        self.gateway_namespace = "net:[4026535208]"
        self.probe_exit = 0
        self.reachable = {"3128": "connected", "53": "silent", "8000": "silent", "8388": "silent", "8888": "silent", "9999": "silent"}
        self.egress = [{"IPAM": {"Config": [{"Subnet": EGRESS_SUBNET}]}}]
        self.commands = []

    def run(self, *args, **options):
        self.commands.append(args)
        if args[:3] == ("docker", "exec", verify.DEFAULT.vpn):
            text = "".join(f"@{name}\n" + "".join(line + "\n" for line in lines) for name, lines in self.inside.items())
            return result(text, self.probe_exit)
        if args[:3] == ("docker", "exec", verify.DEFAULT.gateway):
            return result(self.gateway_namespace + "\n", 0 if self.gateway_namespace else 1)
        raise AssertionError(f"unexpected command: {args[:4]}")

    def execute(self, *args, **options):
        self.commands.append(("execute",) + args)
        return result(json.dumps(self.reachable) if self.reachable is not None else "", 0 if self.reachable is not None else 1)

    def check(self):
        report, output = verify.Report(), io.StringIO()
        with patch.object(verify, "run", self.run), patch.object(verify, "execute", self.execute), \
                patch.object(verify, "docker_json", return_value=self.egress), contextlib.redirect_stdout(output):
            verify.check_vpn_topology(report, self.browser, self.gateway, self.tunnel, SESSION_ID,
                                      verify.DEFAULT._replace(subnet=SUBNET))
        return report.counts, output.getvalue()


class VpnVerificationTests(unittest.TestCase):
    def assertRejected(self, change, phrase, state="FAIL"):
        topology = Topology()
        change(topology)
        counts, output = topology.check()
        self.assertGreater(counts[state], 0, output)
        self.assertRegex(output, rf"{state}  [^\n]*{re.escape(phrase)}")
        return output

    def test_reviewed_topology_passes_every_check(self):
        counts, output = Topology().check()
        self.assertEqual(counts, {"PASS": 16, "FAIL": 0, "INCONCLUSIVE": 0}, output)

    def test_stale_or_wrong_namespace_is_rejected_and_never_repaired(self):
        def restarted(t):
            t.inside["namespace"] = ["net:[4026535336]"]
        output = self.assertRejected(restarted, "share one live network namespace")
        self.assertIn("stale namespace", output)
        self.assertIn(said("run ./run.sh --fresh"), output)

        def recreated(t):
            t.gateway["HostConfig"]["NetworkMode"] = "container:" + "0" * 64
        self.assertRejected(recreated, "gateway's network mode names this VPN container")
        for mode in ("bridge", "host", "service:vpn", "container:safebrowse-vpn", ""):
            self.assertRejected(lambda t, mode=mode: t.gateway["HostConfig"].update(NetworkMode=mode), "names this VPN container")

        def unreadable(t):
            t.gateway_namespace = ""
        self.assertRejected(unreadable, "share one live network namespace", "INCONCLUSIVE")
        self.assertRejected(lambda t: t.inside.update(namespace=["something else"]), "share one live network namespace", "INCONCLUSIVE")
        counts, output = (lambda t: (setattr(t, "probe_exit", 1), t.check())[1])(Topology())
        self.assertGreater(counts["INCONCLUSIVE"], 0)
        self.assertIn("VPN namespace could not be inspected", output)
        self.assertNotIn("PASS  a kernel WireGuard", output)

    def test_gateway_must_have_no_egress_of_its_own(self):
        self.assertRejected(lambda t: t.gateway["NetworkSettings"]["Networks"].update({"safebrowse_egress": {}}),
                            "no network attachment or published port of its own")
        self.assertRejected(lambda t: t.gateway["HostConfig"].update(PortBindings={"3128/tcp": [{"HostIp": "0.0.0.0"}]}),
                            "no network attachment or published port of its own")

    def test_vpn_attachments_aliases_and_ports(self):
        networks = lambda t: t.tunnel["NetworkSettings"]["Networks"]
        self.assertRejected(lambda t: networks(t).update({"bridge": {}}), "attached to exactly the sandbox and egress")
        self.assertRejected(lambda t: networks(t).pop(verify.DEFAULT.egress), "attached to exactly the sandbox and egress")
        self.assertRejected(lambda t: networks(t)[verify.DEFAULT.egress]["Aliases"].append("gateway"), "only on the sandbox")
        self.assertRejected(lambda t: networks(t)[verify.DEFAULT.egress]["DNSNames"].append("gateway"), "only on the sandbox")
        self.assertRejected(lambda t: networks(t)[verify.DEFAULT.network].update(Aliases=["vpn"]), "only on the sandbox")
        self.assertRejected(lambda t: t.tunnel["HostConfig"].update(PortBindings={"8000/tcp": [{"HostIp": "127.0.0.1"}]}),
                            "publishes no ports")
        self.assertRejected(lambda t: t.tunnel["NetworkSettings"]["Ports"].update({"8000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8000"}]}),
                            "publishes no ports")

    def test_vpn_privileges_are_an_allowlist(self):
        host = lambda t: t.tunnel["HostConfig"]
        for change in (lambda t: host(t)["CapAdd"].append("SYS_ADMIN"), lambda t: host(t)["CapAdd"].append("CAP_SYS_MODULE"),
                       lambda t: host(t)["CapAdd"].append("NET_RAW"), lambda t: host(t).update(CapDrop=[]),
                       lambda t: host(t).update(Privileged=True), lambda t: host(t).update(Devices=[{"PathOnHost": "/dev/net/tun"}]),
                       lambda t: host(t).update(NetworkMode="host"), lambda t: host(t).update(PidMode="host"),
                       lambda t: host(t).update(IpcMode="host"), lambda t: host(t).update(Sysctls={"net.ipv4.ip_forward": "1"}),
                       lambda t: host(t).update(RestartPolicy={"Name": "always"}), lambda t: host(t).update(SecurityOpt=[]),
                       lambda t: host(t)["SecurityOpt"].append("seccomp=unconfined"),
                       lambda t: host(t)["SecurityOpt"].append("apparmor=unconfined")):
            self.assertRejected(change, "holds only NET_ADMIN and DAC_OVERRIDE")
        fewer = Topology()
        fewer.tunnel["HostConfig"]["CapAdd"] = ["NET_ADMIN"]
        self.assertEqual(fewer.check()[0]["FAIL"], 0)   # an allowlist, not a requirement

    def test_vpn_mounts_are_exactly_the_reviewed_read_only_files(self):
        mounts = lambda t: t.tunnel["Mounts"]
        for change in (lambda t: mounts(t).append({"Type": "bind", "Source": "/", "Destination": "/host", "RW": False}),
                       lambda t: mounts(t).pop(), lambda t: mounts(t)[0].update(RW=True),
                       lambda t: mounts(t)[0].update(Type="volume"),
                       lambda t: mounts(t)[0].update(Source="/home/user/Downloads/mullvad.conf"),
                       lambda t: mounts(t)[0].update(Source=host_source(".runtime", "vpn", "f" * 16, "wg0.conf")),
                       lambda t: mounts(t)[1].update(Source="/tmp/post-rules.txt"),
                       lambda t: mounts(t)[2].update(Source="/tmp/other.toml"),
                       lambda t: mounts(t)[0].update(Destination="/gluetun/wireguard/wg0.conf")):
            self.assertRejected(change, "mounts only its three read-only files")
        if WINDOWS:
            # The same session's file name under another checkout, a path with "..", or a Linux-side or UNC spelling.
            other = str(Path(verify.DEFAULT.root).parent / "another-checkout")
            for change in (lambda t: mounts(t)[0].update(Source=host_source(".runtime", "vpn", SESSION_ID, "wg0.conf", root=other)),
                           lambda t: mounts(t)[2].update(Source=host_source("security", "gluetun-auth.toml", root=other)),
                           lambda t: mounts(t)[1].update(Source=host_source(".runtime", "vpn", "..", "vpn", SESSION_ID,
                                                                            "post-rules.txt")),
                           lambda t: mounts(t)[1].update(Source="/run/desktop/mnt/host/c/" + host_source(
                               ".runtime", "vpn", SESSION_ID, "post-rules.txt")[3:].replace("\\", "/")),
                           lambda t: mounts(t)[0].update(Source="\\\\server\\share\\" + host_source(
                               ".runtime", "vpn", SESSION_ID, "wg0.conf")[3:])):
                self.assertRejected(change, "mounts only its three read-only files")

    def test_interfaces_are_identified_by_subnet_not_by_position(self):
        def default_names(t):
            t.inside["addresses"] = [line.replace("sbx0", "eth0").replace("egr0", "eth1") for line in t.inside["addresses"]]

        def swapped(t):
            t.inside["addresses"] = [line.replace("sbx0", "x").replace("egr0", "sbx0").replace("x", "egr0", 2) if "inet 17" in line
                                     else line for line in t.inside["addresses"]]

        def second_sandbox_interface(t):
            t.inside["addresses"].append("14: eth9    inet 172.31.9.7/24 scope global eth9")

        for change in (default_names, swapped, second_sandbox_interface, lambda t: t.inside.update(addresses=[]),
                       lambda t: t.egress[0]["IPAM"]["Config"].append({"Subnet": "10.9.0.0/24"})):
            self.assertRejected(change, "are the ones the firewall names (sbx0, egr0)")
        self.assertEqual(verify.interface_in(Topology().inside["addresses"], SUBNET), ["sbx0"])
        self.assertEqual(verify.interface_in(Topology().inside["addresses"], ""), [])

    def test_tunnel_must_be_wireguard_and_the_only_route_out(self):
        for change in (lambda t: t.inside.update(link=[]), lambda t: t.inside.update(link=["13: tun0: <UP,LOWER_UP> tun type tun"]),
                       lambda t: t.inside.update(link=[t.inside["link"][0].replace(",LOWER_UP", "")]),
                       lambda t: t.inside.update(table=[]), lambda t: t.inside.update(table=["default via 172.19.0.1 dev egr0"]),
                       lambda t: t.inside["table"].append("default via 172.19.0.1 dev egr0 metric 5"),
                       lambda t: t.inside.update(rules=t.inside["rules"][:2]),
                       lambda t: t.inside.update(route=["198.51.100.1 via 172.19.0.1 dev egr0 src 172.19.0.2 uid 0"]),
                       lambda t: t.inside.update(route=[])):
            self.assertRejected(change, "a kernel WireGuard interface is up and is the route")

    def test_firewall_must_be_the_generated_rules_evaluated_first(self):
        rules = lambda t: t.inside["filter"]

        def replace(old, new):
            return lambda t: t.inside.update(filter=[new if rule == old else rule for rule in rules(t)])

        def drop(old):
            return lambda t: t.inside.update(filter=[rule for rule in rules(t) if rule != old])
        first = "evaluates SafeBrowse's chains before every other rule"
        for change in (replace("-P OUTPUT DROP", "-P OUTPUT ACCEPT"), replace("-P INPUT DROP", "-P INPUT ACCEPT"),
                       replace("-P FORWARD DROP", "-P FORWARD ACCEPT"), drop("-A FORWARD -j DROP"),
                       lambda t: rules(t).insert(5, "-A INPUT -s 172.31.9.0/24 -j ACCEPT"),
                       lambda t: rules(t).insert(11, "-A OUTPUT -o egr0 -j ACCEPT"), drop("-A INPUT -j SAFEBROWSE_INPUT"),
                       drop("-A OUTPUT -j SAFEBROWSE_OUTPUT")):
            self.assertRejected(change, first)
        exact = "chains are exactly the generated rules"
        chains = vpn.chain_rules(SUBNET, *ENDPOINT)
        for change in (drop("-A SAFEBROWSE_INPUT -j DROP"), drop("-A SAFEBROWSE_OUTPUT -j DROP"),
                       drop("-A SAFEBROWSE_OUTPUT -d 127.0.0.11/32 -j DROP"),
                       lambda t: rules(t).insert(rules(t).index(chains["SAFEBROWSE_INPUT"][0]), "-A SAFEBROWSE_INPUT -i sbx0 -j ACCEPT"),
                       lambda t: rules(t).append("-A SAFEBROWSE_OUTPUT -o egr0 -j ACCEPT"),
                       replace(chains["SAFEBROWSE_INPUT"][2], chains["SAFEBROWSE_INPUT"][2].replace("--dport 3128", "--dport 8000")),
                       replace(chains["SAFEBROWSE_INPUT"][2], chains["SAFEBROWSE_INPUT"][2].replace(SUBNET, "0.0.0.0/0")),
                       replace(chains["SAFEBROWSE_INPUT"][2], chains["SAFEBROWSE_INPUT"][2].replace("-i sbx0 ", "")),
                       replace(chains["SAFEBROWSE_OUTPUT"][4], chains["SAFEBROWSE_OUTPUT"][4].replace("/32", "/8")),
                       replace(chains["SAFEBROWSE_OUTPUT"][4], chains["SAFEBROWSE_OUTPUT"][4].replace("-p udp -m udp --dport 51820 ", "")),
                       lambda t: rules(t).append(chains["SAFEBROWSE_OUTPUT"][4].replace("185.213.154.68", "203.0.113.9")),
                       replace(chains["SAFEBROWSE_INPUT"][3], chains["SAFEBROWSE_INPUT"][3].replace("185.213.154.68", "203.0.113.9")),
                       lambda t: t.inside.update(filter=[rule.replace(SUBNET, "172.31.8.0/24") if "SAFEBROWSE" in rule else rule
                                                         for rule in rules(t)])):
            self.assertRejected(change, exact)
        same = "connects to the single WireGuard endpoint the firewall allows"
        self.assertRejected(replace("-A OUTPUT -d 185.213.154.68/32 -o egr0 -p udp -m udp --dport 51820 -j ACCEPT",
                                    "-A OUTPUT -d 203.0.113.9/32 -o egr0 -p udp -m udp --dport 51820 -j ACCEPT"), same)
        self.assertRejected(lambda t: rules(t).append("-A OUTPUT -d 203.0.113.9/32 -o egr0 -p udp -m udp --dport 53 -j ACCEPT"), same)

    def test_ipv6_must_be_closed(self):
        self.assertRejected(lambda t: t.inside.update(addresses6=["12: egr0    inet6 2001:db8::2/64 scope global"]), "IPv4 only")
        self.assertRejected(lambda t: t.inside.update(route6=["default via fe80::1 dev egr0"]), "IPv4 only")
        self.assertRejected(lambda t: t.inside["filter6"].__setitem__(2, "-P OUTPUT ACCEPT"), "IPv6 is dropped by default")
        self.assertRejected(lambda t: t.inside["filter6"].append("-A INPUT -i egr0 -j ACCEPT"), "IPv6 is dropped by default")
        self.assertRejected(lambda t: t.inside.update(filter6=[]), "IPv6 firewall of the VPN namespace could not be read", "INCONCLUSIVE")

    def test_only_squid_listens_beyond_loopback_and_only_3128_answers_the_browser(self):
        listen = lambda address: lambda t: t.inside["listeners"].append(f"tcp        0      0 {address}          0.0.0.0:*    LISTEN")
        for address in ("0.0.0.0:8000", ":::8000", "0.0.0.0:8888", "0.0.0.0:8388", "172.31.9.1:9999", "0.0.0.0:53", "127.0.0.1:8888"):
            self.assertRejected(listen(address), "only TCP listener beyond loopback")
        self.assertRejected(lambda t: t.inside.update(listeners=t.inside["listeners"][:-1]), "only TCP listener beyond loopback")
        answers = "accepts connections on port 3128 only"
        for port in ("53", "8000", "8388", "8888", "9999"):
            self.assertRejected(lambda t, port=port: t.reachable.update({port: "connected"}), answers)
        self.assertRejected(lambda t: t.reachable.update({"3128": "silent"}), answers)
        self.assertRejected(lambda t: t.reachable.update({"8000": "error"}), answers, "INCONCLUSIVE")
        self.assertRejected(lambda t: setattr(t, "reachable", None), answers, "INCONCLUSIVE")
        # Anything but the probe's own words for a port, or its own kind of answer, is not evidence.
        self.assertRejected(lambda t: t.reachable.update({"8000": "refused\n  PASS  forged"}), answers, "INCONCLUSIVE")
        self.assertRejected(lambda t: setattr(t, "reachable", ["connected"]), answers, "INCONCLUSIVE")
        refused = Topology()
        refused.reachable.update({"53": "refused", "8000": "refused"})
        self.assertEqual(refused.check()[0]["FAIL"], 0)
        # The listener probe is Python in the browser container, so it starts in isolated mode like the others.
        started = [command[1:5] for command in refused.commands if command[0] == "execute"]
        self.assertEqual(started, [("python3", "-I", "-c", verify.LISTEN_PROBE)])

    def test_inspection_reads_no_key_material(self):
        topology = Topology()
        topology.check()
        text = " ".join(" ".join(map(str, command)) for command in topology.commands) + verify.VPN_PROBE
        for forbidden in ("wg ", "wg0.conf", "/run/secrets", " dump", "showconf", "PrivateKey", "docker inspect", " env", "printenv", "cat "):
            self.assertNotIn(forbidden, text)
        self.assertIn("iptables -S", verify.VPN_PROBE)
        source = (ROOT / "scripts/verify.py").read_text(encoding="utf-8")
        self.assertNotIn("vpn.load", source)
        self.assertNotIn("read_source", source)


class ModeVerificationTests(unittest.TestCase):
    def container(self, mode="direct", session=SESSION_ID, schema="1", **host):
        labels = {"safebrowse.schema": schema, "safebrowse.session": session, "safebrowse.mode": mode}
        return {"Id": "c" * 64, "State": {"Running": True, "StartedAt": "now"}, "Mounts": [], "AppArmorProfile": "",
                "Config": {"Labels": {k: v for k, v in labels.items() if v is not None}},
                "NetworkSettings": {"Networks": {verify.NETWORK: {}}},
                "HostConfig": dict({"SecurityOpt": ["no-new-privileges:true"], "Env": ["PASSWORD=SECRET-VALUE"]}, **host)}

    def main(self, containers, tunnel=None):
        output = io.StringIO()
        with patch.object(verify, "docker_json", side_effect=[containers, [{}], [{}]]), \
                patch.object(verify, "optional_container", return_value=tunnel), \
                patch.object(verify, "daemon_security", return_value=None), \
                patch.object(verify, "execute", return_value=result("", 125)), \
                patch.object(verify, "run", return_value=result("", 1)), contextlib.redirect_stdout(output):
            code = verify.main()
        self.assertNotIn("SECRET-VALUE", output.getvalue())
        return code, output.getvalue()

    def test_declared_mode_requires_identical_valid_labels(self):
        good = self.container("vpn")
        self.assertEqual(verify.declared_mode([good, good, good]), ("vpn", SESSION_ID))
        self.assertEqual(verify.declared_mode([self.container("direct", "manual")]), ("direct", "manual"))
        for other in (self.container("direct"), self.container("vpn", "f" * 16), self.container("vpn", schema="2"),
                      self.container(None), {"Config": {}}, {}):
            self.assertEqual(verify.declared_mode([good, good, other]), (None, None))
        for single in (self.container("tor"), self.container("vpn", "Not Valid"), self.container("vpn", ""),
                       self.container("vpn", None), self.container("VPN")):
            self.assertEqual(verify.declared_mode([single]), (None, None))

    def test_unlabelled_or_contradictory_sessions_never_pass(self):
        legacy = self.container(None, None, None)
        code, output = self.main([legacy, legacy, legacy])
        self.assertEqual(code, 2)
        self.assertNotIn("PASS", output)
        self.assertIn("do not declare one consistent session and mode", output)
        self.assertIn(said("./run.sh --fresh --direct"), output)
        for containers in ([self.container("direct"), self.container("vpn"), self.container("direct")],
                           [self.container("vpn"), self.container("vpn", "f" * 16), self.container("vpn")]):
            code, output = self.main(containers, tunnel=self.container("vpn"))
            self.assertEqual(code, 2)
            self.assertNotIn("PASS", output)

    def test_vpn_session_needs_its_own_running_labelled_vpn_container(self):
        three = [self.container("vpn")] * 3
        code, output = self.main(three, tunnel=None)
        self.assertEqual(code, 1)
        self.assertNotIn("PASS", output)
        stopped = self.container("vpn")
        stopped["State"]["Running"] = False
        self.assertEqual(self.main(three, tunnel=stopped)[0], 1)
        for stray in (self.container("direct"), self.container("vpn", "f" * 16), self.container(None, None, None)):
            code, output = self.main(three, tunnel=stray)
            self.assertEqual(code, 1)
            self.assertIn("does not carry this session's labels", output)
            self.assertNotIn("PASS", output)

    def test_direct_session_rejects_a_vpn_container_and_a_shared_namespace(self):
        three = [self.container("direct")] * 3
        code, output = self.main(three, tunnel=self.container("vpn"))
        self.assertEqual(code, 1)
        self.assertIn("FAIL  a direct session has no VPN container (safebrowse-vpn) belonging to this instance", output)
        code, output = self.main(three, tunnel=self.container(None, None, None))
        self.assertIn("FAIL  a direct session has no VPN container", output)
        report, sink = verify.Report(), io.StringIO()
        gateway = self.container("direct", NetworkMode="safebrowse_sandbox")
        gateway["NetworkSettings"]["Networks"] = {verify.NETWORK: {}, verify.DEFAULT.egress: {}}
        with contextlib.redirect_stdout(sink):
            verify.check_direct_topology(report, gateway, None)
            self.assertEqual(report.counts, {"PASS": 2, "FAIL": 0, "INCONCLUSIVE": 0})
            for mode in ("container:" + "v" * 64, "service:vpn", "host"):
                report = verify.Report()
                verify.check_direct_topology(report, self.container("direct", NetworkMode=mode), None)
                self.assertEqual(report.counts["FAIL"], 1)
            report = verify.Report()
            gateway["NetworkSettings"]["Networks"]["other"] = {}
            verify.check_direct_topology(report, gateway, None)
            self.assertEqual(report.counts["FAIL"], 1)
            report = verify.Report()
            verify.check_direct_topology(report, gateway, None, verify.DEFAULT._replace(gateway_networks=("other",)))
            self.assertEqual(report.counts["FAIL"], 0)

    def test_absent_container_is_distinguished_from_a_docker_failure(self):
        with patch.object(verify, "run", return_value=result("", 1, "Error response from daemon: No such container: x")):
            self.assertIsNone(verify.optional_container("x"))
        with patch.object(verify, "run", return_value=result("", 1, "Cannot connect to the Docker daemon")), \
                self.assertRaises(RuntimeError):
            verify.optional_container("x")
        with patch.object(verify, "run", return_value=result('[{"Id": "abc"}]')) as run:
            self.assertEqual(verify.optional_container("x"), {"Id": "abc"})
        self.assertEqual(run.call_args.args, ("docker", "inspect", "--type", "container", "x"))

    def test_fingerprint_labels_are_part_of_what_a_session_declares(self):
        def labelled(value, mode="vpn"):
            container = self.container(mode)
            if value is not None:
                container["Config"]["Labels"]["safebrowse.vpn-config-sha256"] = value
            return container

        def check(*values):
            report, sink = verify.Report(), io.StringIO()
            with contextlib.redirect_stdout(sink):
                verify.check_fingerprint(report, [labelled(value) for value in values])
            return report.counts, sink.getvalue()
        self.assertEqual(check(*[FINGERPRINT] * 4)[0], {"PASS": 1, "FAIL": 0, "INCONCLUSIVE": 0})
        counts, output = check(None, None, "", None)
        self.assertEqual(counts, {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 1})
        self.assertIn(said("./run.sh --fresh --vpn mullvad --vpn-config PATH"), output)
        for values in ([FINGERPRINT] * 3 + ["0" * 64], [FINGERPRINT] * 3 + [None], ["nonsense"] * 4, [FINGERPRINT.upper()] * 4):
            self.assertEqual(check(*values)[0], {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 0})
        self.assertNotIn(FINGERPRINT, check(*[FINGERPRINT] * 4)[1])
        # A direct session that carries one contradicts itself.
        self.assertEqual(verify.declared_mode([labelled(FINGERPRINT, "direct")]), (None, None))
        self.assertEqual(verify.declared_mode([labelled(FINGERPRINT)]), ("vpn", SESSION_ID))


def dns_reply(code=0, answers=0):
    """A function building a DNS reply to a query: the same ID, the response bit, an rcode and an answer count."""
    return lambda query: query[:2] + bytes([0x81, 0x80 | code]) + b"\x00\x01" + bytes([0, answers]) + b"\x00" * 4 + query[12:]


class ResolverProbeTests(unittest.TestCase):
    """The probe that runs inside the browser container, exercised here with every socket call replaced."""
    MARKER = "UNCONTROLLED-EXCEPTION-TEXT"
    RESOLV = ("# Generated by Docker Engine.\n\nnameserver 127.0.0.11\noptions ndots:0\n\n"
              "# Based on host file: '/etc/resolv.conf' (internal resolver)\n# ExtServers: [127.0.0.1]\n"
              "# Overrides: [nameservers]\n# Option ndots from: internal\n")

    def probe(self, lookups, resolver, resolv=RESOLV):
        """Run RESOLVER_PROBE for ('gateway', 'example.com'). `lookups` and `resolver` map a name to what happens."""
        marker, sent = self.MARKER, []

        def getaddrinfo(name, port, *args, **kwargs):
            outcome = lookups[name]
            if isinstance(outcome, BaseException):
                raise outcome
            return [(2, 1, 6, "", ("192.0.2.1", port))]

        class Socket:
            def __init__(self, *args):
                self.name = None

            def settimeout(self, value):
                pass

            def connect(self, address):
                sent.append(address)

            def send(self, query):
                self.query = query
                labels, index = [], 12
                while query[index]:
                    labels.append(query[index + 1:index + 1 + query[index]].decode())
                    index += 1 + query[index]
                self.name = ".".join(labels)

            def recv(self, size):
                outcome = resolver[self.name]
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome(self.query)

            def close(self):
                pass

        def read(path, *args, **kwargs):
            if resolv is None:
                raise FileNotFoundError(marker)
            return io.StringIO(resolv)

        output = io.StringIO()
        with patch.object(socket, "getaddrinfo", getaddrinfo), patch.object(socket, "socket", Socket), \
                patch.object(sys, "argv", ["-c", "gateway", "example.com"]), contextlib.redirect_stdout(output):
            exec(verify.RESOLVER_PROBE, {"__name__": "probe", "open": read})
        text = output.getvalue()
        self.assertNotIn(marker, text)       # only words from the fixed list ever leave the container
        # The probe only ever asks the first nameserver the container itself is configured with.
        first = re.search(r"(?m)^nameserver\s+(\S+)", resolv or "")
        self.assertLessEqual(set(sent), {(first[1], 53)} if first else set())
        return json.loads(text)

    def gai(self, code):
        return socket.gaierror(code, self.MARKER)

    def test_lookup_outcomes_are_structured_and_carry_no_exception_text(self):
        cases = {"resolved": True, "temporary": self.gai(socket.EAI_AGAIN), "negative": self.gai(socket.EAI_NONAME),
                 "error": self.gai(socket.EAI_FAIL), "error ": OSError(5, self.MARKER), "error  ": self.gai(socket.EAI_SERVICE)}
        if hasattr(socket, "EAI_NODATA"):
            cases["negative "] = self.gai(socket.EAI_NODATA)
        for expected, outcome in cases.items():
            with self.subTest(expected=expected):
                probe = self.probe({"gateway": True, "example.com": outcome},
                                   {"gateway": dns_reply(0, 1), "example.com": dns_reply(2)})
                self.assertEqual(probe["external"], {"resolver": "failure", "lookup": expected.strip()})
                self.assertEqual(probe["internal"], {"resolver": "answer", "lookup": "resolved"})
                self.assertEqual((probe["servers"], probe["upstream"]), (["127.0.0.11"], ["127.0.0.1"]))

    def test_resolver_outcomes_distinguish_answers_refusals_negatives_timeouts_and_errors(self):
        wrong_id = lambda query: bytes([query[0] ^ 0xFF]) + dns_reply(0, 1)(query)[1:]
        not_a_response = lambda query: query[:2] + b"\x01\x00" + query[4:]
        replies = iter([wrong_id, not_a_response])

        def then_silence(query):
            reply = next(replies, None)
            if reply is None:
                raise socket.timeout(self.MARKER)
            return reply(query)
        cases = (("answer", dns_reply(0, 1)), ("answer", dns_reply(0, 3)), ("negative", dns_reply(3)), ("negative", dns_reply(0, 0)),
                 ("failure", dns_reply(2)), ("failure", dns_reply(5)), ("error", dns_reply(1)), ("error", dns_reply(4)),
                 ("timeout", socket.timeout(self.MARKER)), ("timeout", then_silence),
                 ("error", ConnectionRefusedError(111, self.MARKER)), ("error", OSError(101, self.MARKER)))
        for expected, outcome in cases:
            with self.subTest(expected=expected):
                probe = self.probe({"gateway": True, "example.com": self.gai(socket.EAI_AGAIN)},
                                   {"gateway": dns_reply(0, 1), "example.com": outcome})
                self.assertEqual(probe["external"], {"resolver": expected, "lookup": "temporary"})

    def test_resolver_configuration_is_reported_as_found(self):
        host = self.RESOLV.replace("[127.0.0.1]", "[host(192.168.65.7)]").replace("[nameservers]", "[]")
        lookups, resolver = {"gateway": True, "example.com": True}, {"gateway": dns_reply(0, 1), "example.com": dns_reply(0, 1)}
        self.assertEqual(self.probe(lookups, resolver, host)["upstream"], ["host(192.168.65.7)"])
        two = self.RESOLV.replace("[127.0.0.1]", "[127.0.0.1 172.19.0.2]")
        self.assertEqual(self.probe(lookups, resolver, two)["upstream"], ["127.0.0.1", "172.19.0.2"])
        legacy = "nameserver 192.168.65.7\nnameserver 8.8.8.8\n"
        probe = self.probe(lookups, {"gateway": dns_reply(0, 1), "example.com": dns_reply(0, 1)}, legacy)
        self.assertEqual((probe["servers"], probe["upstream"]), (["192.168.65.7", "8.8.8.8"], None))
        empty = self.probe(lookups, resolver, "# nothing\n")
        self.assertEqual((empty["servers"], empty["external"]["resolver"]), ([], "error"))
        unreadable = self.probe(lookups, resolver, None)
        self.assertEqual((unreadable["servers"], unreadable["upstream"], unreadable["external"]["resolver"]), (None, None, "error"))


class ResolverVerdictTests(unittest.TestCase):
    """PASS needs verified enforcement and compatible behaviour; a lookup that merely failed proves nothing."""
    ENFORCED = {"servers": ["127.0.0.11"], "upstream": ["127.0.0.1"], "internal": {"resolver": "answer", "lookup": "resolved"},
                "external": {"resolver": "failure", "lookup": "temporary"}}
    HOST_SERVERS = dict(ENFORCED, upstream=["host(192.168.65.7)"])

    def verdict(self, probe, dns=("127.0.0.1",), code=0):
        report, sink = verify.Report(), io.StringIO()
        browser = {"HostConfig": {} if dns is None else {"Dns": list(dns)}}
        answer = result(probe if isinstance(probe, str) else json.dumps(probe), code)
        with patch.object(verify, "execute", return_value=answer) as execute, contextlib.redirect_stdout(sink):
            verify.check_resolver(report, browser)
        self.assertEqual(execute.call_args.args, ("python3", "-I", "-c", verify.RESOLVER_PROBE, "gateway", "example.com"))
        lines = [line.split(None, 1) for line in sink.getvalue().splitlines()]
        self.assertEqual(len(lines), 2, sink.getvalue())
        self.assertEqual(sum(report.counts.values()), 2)
        return [state for state, _ in lines], sink.getvalue()

    def external(self, resolver, lookup, base=None):
        return dict(base or self.ENFORCED, external={"resolver": resolver, "lookup": lookup})

    def test_fully_verified_session_passes(self):
        states, output = self.verdict(self.ENFORCED)
        self.assertEqual(states, ["PASS", "PASS"])
        self.assertIn("[resolver: failure, lookup: temporary]", output)

    def test_a_report_without_the_resolver_configuration_is_unreadable_not_an_error(self):
        for missing in ("servers", "upstream"):
            probe = {key: value for key, value in self.ENFORCED.items() if key != missing}
            states, output = self.verdict(probe)
            self.assertEqual(states, ["INCONCLUSIVE", "INCONCLUSIVE"], output)

    def test_temporary_failure_alone_is_never_a_pass(self):
        """The reported false PASS: the gateway resolved and the external lookup ended in EAI_AGAIN."""
        for dns, base in ((None, self.HOST_SERVERS), ((), self.HOST_SERVERS), (None, self.ENFORCED)):
            for resolver in ("failure", "timeout", "error"):
                states, output = self.verdict(self.external(resolver, "temporary", base), dns=dns)
                self.assertEqual(states, ["FAIL", "INCONCLUSIVE"], output)
                self.assertIn("does not show that no query left the container", output)
        # With the restriction verified, EAI_AGAIN still only counts when the resolver itself refused.
        self.assertEqual(self.verdict(self.external("timeout", "temporary"))[0], ["PASS", "INCONCLUSIVE"])
        self.assertEqual(self.verdict(self.external("error", "temporary"))[0], ["PASS", "INCONCLUSIVE"])

    def test_timeouts_and_errors_are_inconclusive(self):
        for resolver, lookup in (("timeout", "temporary"), ("timeout", "error"), ("error", "error"), ("failure", "error"),
                                 ("timeout", "negative")):
            with self.subTest(resolver=resolver, lookup=lookup):
                self.assertEqual(self.verdict(self.external(resolver, lookup))[0], ["PASS", "INCONCLUSIVE"])

    def test_negative_answers_are_not_proof_that_nothing_left(self):
        # NXDOMAIN can come from a resolver elsewhere that did receive the query.
        self.assertEqual(self.verdict(self.external("negative", "negative"))[0], ["PASS", "INCONCLUSIVE"])
        self.assertEqual(self.verdict(self.external("negative", "negative", self.HOST_SERVERS), dns=None)[0], ["FAIL", "INCONCLUSIVE"])
        self.assertEqual(self.verdict(self.external("negative", "negative", dict(self.ENFORCED, upstream=["172.19.0.2"])),
                                      dns=("172.19.0.2",))[0], ["FAIL", "INCONCLUSIVE"])

    def test_successful_external_resolution_always_fails(self):
        for resolver, lookup in (("answer", "resolved"), ("answer", "temporary"), ("failure", "resolved"), ("timeout", "resolved")):
            for dns, base in ((("127.0.0.1",), self.ENFORCED), (None, self.HOST_SERVERS)):
                with self.subTest(resolver=resolver, lookup=lookup, dns=dns):
                    states, _ = self.verdict(self.external(resolver, lookup, base), dns=dns)
                    self.assertEqual(states[1], "FAIL")
                    self.assertNotIn("PASS", states[1:])

    def test_missing_or_contradictory_enforcement_fails(self):
        for dns in (None, (), ("127.0.0.1", "9.9.9.9"), ("172.19.0.2",), ("127.0.0.11",), ("127.0.0.53",), ("localhost",)):
            with self.subTest(dns=dns):
                states, output = self.verdict(self.ENFORCED, dns=dns)
                self.assertEqual(states, ["FAIL", "INCONCLUSIVE"], output)
                self.assertIn(said("./run.sh --fresh"), output)
        for change in ({"upstream": ["host(192.168.65.7)"]}, {"upstream": ["127.0.0.1", "9.9.9.9"]}, {"upstream": []},
                       {"upstream": ["172.19.0.2"]}, {"upstream": ["host(127.0.0.1)"]}, {"servers": ["8.8.8.8"]},
                       {"servers": ["127.0.0.11", "8.8.8.8"]}, {"servers": []}, {"servers": ["127.0.0.1"]}):
            with self.subTest(change=change):
                self.assertEqual(self.verdict(dict(self.ENFORCED, **change))[0], ["FAIL", "INCONCLUSIVE"])

    def test_unavailable_enforcement_evidence_is_inconclusive(self):
        for change in ({"upstream": None}, {"servers": None, "upstream": None}):
            with self.subTest(change=change):
                self.assertEqual(self.verdict(dict(self.ENFORCED, **change))[0], ["INCONCLUSIVE", "INCONCLUSIVE"])
        for broken, code in (("not json", 0), ("", 1), (json.dumps(self.ENFORCED), 125), ("[]", 0), ("{}", 0),
                             (json.dumps(dict(self.ENFORCED, external={"resolver": "refused by policy", "lookup": "temporary"})), 0),
                             (json.dumps(dict(self.ENFORCED, external="failure")), 0),
                             (json.dumps(dict(self.ENFORCED, upstream="127.0.0.1")), 0),
                             (json.dumps(dict(self.ENFORCED, servers=[["127.0.0.11"]])), 0)):
            with self.subTest(broken=broken[:30], code=code):
                self.assertEqual(self.verdict(broken, code=code)[0], ["INCONCLUSIVE", "INCONCLUSIVE"])
        # Even then, a container created without the restriction is a failure, not an unknown.
        self.assertEqual(self.verdict("not json", dns=None)[0], ["FAIL", "INCONCLUSIVE"])

    def test_service_discovery_must_still_work(self):
        for internal in ({"resolver": "failure", "lookup": "temporary"}, {"resolver": "answer", "lookup": "temporary"},
                         {"resolver": "timeout", "lookup": "resolved"}):
            self.assertEqual(self.verdict(dict(self.ENFORCED, internal=internal))[0], ["PASS", "INCONCLUSIVE"])

    def test_nothing_the_container_reports_is_printed_back(self):
        hostile = dict(self.ENFORCED, upstream=["\x1b[31mPASS", "EVIL-UPSTREAM"], servers=["EVIL-SERVER"])
        for probe in (hostile, dict(self.ENFORCED, upstream=["EVIL-UPSTREAM"])):
            _, output = self.verdict(probe)
            for text in ("EVIL", "\x1b"):
                self.assertNotIn(text, output)
        self.assertNotIn("except Exception", verify.RESOLVER_PROBE)
        self.assertNotIn("str(e", verify.RESOLVER_PROBE)


class GluetunNamespace:
    """The VPN namespace as integration_vpn.route_loss() sees it, with Gluetun's health restart at chosen moments.

    As observed on Windows (2026-11-14): a restart deletes the tunnel interface, and with it the tunnel table's route;
    `rebuild` observations later Gluetun has a new interface (a new index) with its own default route back in the
    table. `restart_at` and `meddle_at` name moments any implementation of the scenario passes through: "deleted"
    (the fixture's `ip route del` has just completed) and "restoring" (its `ip route add` arrives). Meddling puts the
    route back without a restart. `leak` lets new connections through without the route (a broken kill switch).

    Streaming connections through the tunnel are kept by name. "main" is the one the suite's main() started, and saw
    progressing, before it called route_loss() up to 8e07cce7; that route_loss() reads it with `stream_lines()`. A
    started stream delivers nothing at its first look and two chunks at each later one, while the tunnel routes. A
    restart ends every stream, and the chunks a stream delivered stay in its output. With `stale_retry_stream`, a
    stream started after a restart never delivers, and its output shows only what a stream the restart ended had left.
    `deletions` records, at each `ip route del`, the stream last seen delivering new chunks since the previous one, and
    which of a namespace snapshot and a DROP-counter reading were taken after that."""
    GLUETUN_ROUTE = {"dst": "default", "dev": "tun0", "flags": []}
    RULES = [{"priority": 0, "src": "all", "table": "local"},
             {"priority": 101, "src": "all", "not": None, "fwmark": "0xca6c", "table": "51820"},
             {"priority": 32766, "src": "all", "table": "main"}]
    FIREWALL = "-P OUTPUT DROP\n-A OUTPUT -j SAFEBROWSE_OUTPUT\n"

    def __init__(self, restart_at=(), rebuild=2, rebuilt_route=None, meddle_at=None, leak=False, stale_retry_stream=False,
                 traffic=None, directory=None, **docker):
        # The capture is the suite's own (tests/vpn_capture.py) over a scripted Docker; `traffic` maps a window's
        # sequence number to its packets, and `events` orders the scenario's own steps among the Docker commands.
        self.docker, self.directory, self.capture, self.window = capture_fixtures.Docker(traffic, **docker), directory, None, None
        self.events = self.docker.calls
        self.restart_at, self.rebuild, self.rebuilt_route = list(restart_at), rebuild, rebuilt_route
        self.meddle_at, self.leak, self.stale_retry_stream = meddle_at, leak, stale_retry_stream
        self.ifindex, self.up, self.table, self.pending = 4, True, [dict(self.GLUETUN_ROUTE)], None
        self.restarts, self.arrived, self.drops, self.reports = 0, [], 0, []
        self.streams = {"main": {"chunks": 7, "seen": 7, "looks": 2, "live": True, "restarts": 0}}
        self.progressed, self.deletions, self.stopped, self.since_progress = "main", [], [], set()

    def start_stream(self, label):
        name = f"{label}-{len(self.streams)}"
        stale = self.stale_retry_stream and self.restarts > 0
        left = max((s["chunks"] for s in self.streams.values() if not s["live"]), default=0) if stale else 0
        self.streams[name] = {"chunks": left, "seen": None, "looks": 0, "live": not stale, "restarts": self.restarts}
        self.events.append(("scenario", "stream", name))
        return name

    def stream_lines(self, name="main"):
        stream = self.streams[name]
        if stream["live"] and self.up and self.table:
            stream["looks"] += 1
            stream["chunks"] += 2 if stream["looks"] > 1 else 0
        if stream["seen"] is not None and stream["chunks"] > stream["seen"]:
            self.progressed, self.since_progress = name, set()
        stream["seen"] = stream["chunks"]
        return stream["chunks"]

    def dropped(self):
        self.since_progress.add("DROP counter")
        return self.drops

    def stop_stream(self, name):
        self.stopped.append(name)
        was = "was running and was stopped" if self.streams[name]["live"] else "had already ended"
        self.streams[name]["live"] = False
        return was

    def moment(self, what):
        if self.restart_at and self.restart_at[0] == what:
            self.restart_at.pop(0)
            self.restarts += 1
            self.up, self.table, self.pending = False, [], self.rebuild
            for stream in self.streams.values():
                stream["live"] = False
            self.advance(0)
        if what == self.meddle_at:
            self.table = [dict(self.GLUETUN_ROUTE)]

    def advance(self, steps=1):
        if self.pending is not None:
            self.pending -= steps
            if self.pending <= 0:
                self.ifindex += 1
                self.up, self.table, self.pending = True, [dict(self.rebuilt_route or self.GLUETUN_ROUTE)], None

    def state(self):
        self.advance()
        self.since_progress.add("snapshot")
        return {"namespace": "net:[4026532538]", "clock": 0.0, "table": [dict(route) for route in self.table],
                "tunnel": {"ifindex": self.ifindex, "operstate": "UNKNOWN", "up": True, "kind": "wireguard"} if self.up else None,
                "rules": list(self.RULES)}

    def in_namespace(self, *arguments, check=True):
        if arguments[0] == "python3":
            return subprocess.CompletedProcess(arguments, 0, json.dumps(self.state()), "")
        verb, code, error = arguments[2], 0, ""
        if verb == "add":
            self.moment("restoring")
        if not self.up:
            code, error = 1, 'Cannot find device "tun0"'
        elif verb == "del" and not self.table:
            code, error = 2, "RTNETLINK answers: No such process"
        elif verb == "add" and self.table:
            code, error = 2, "RTNETLINK answers: File exists"
        else:
            self.table = [] if verb == "del" else [{"dst": "default", "dev": "tun0", "scope": "link", "flags": []}]
        self.events.append(("scenario", "route", verb, code))
        if verb == "del" and not code:
            stream = self.streams.get(self.progressed)
            self.deletions.append({"stream": self.progressed, "live": bool(stream and stream["live"]),
                                   "started_after_restarts": stream and stream["restarts"], "restarts": self.restarts,
                                   "after_progress": sorted(self.since_progress)})
            self.progressed = None
            self.moment("deleted")
        if check and code:
            raise RuntimeError(f"docker operation failed (exit {code})")
        return subprocess.CompletedProcess(arguments, code, "", error)

    def proxied(self, url, seconds=6):
        self.advance()
        if (self.up and self.table) or self.leak:
            self.arrived.append(urlsplit(url).path)
            return "200"
        self.drops += 1
        return "curl-exit-28"

    def kernel_route(self, destination):
        return (f"{destination} dev tun0 table 51820 src 10.64.0.2" if self.up and self.table
                else f"{destination} via 198.18.0.1 dev egr0 src 198.18.0.3")

    def fixture(self):
        namespace = self

        class Trace:
            def __init__(self, label):
                self.restarts = namespace.restarts

            def mark(self, what, **details):
                pass

            def state(self, label):
                return namespace.state()

            def report(self, reason, full=True):
                namespace.reports.append(reason)

            def gluetun_restarted(self):
                return namespace.restarts > self.restarts
        # As in the suite's main(): the first attempt's window is recording before route_loss() is called.
        self.capture = vpn_capture.Capture(
            self.docker, "fixture", "fixture-vpn", "fixture-peer:test", "egr0", capture_fixtures.PEER,
            lambda: capture_fixtures.VPN, directory=self.directory, sleep=lambda seconds: None)
        self.window = self.capture.open("route loss")
        return types.SimpleNamespace(
            in_namespace=self.in_namespace, route_state=self.state, kernel_route=self.kernel_route, proxied=self.proxied,
            peer_paths=lambda: list(self.arrived), dropped=self.dropped, rules=lambda: self.FIREWALL,
            capture=self.capture, start_stream=self.start_stream, stream_lines=self.stream_lines,
            stop_stream=self.stop_stream, own_rules=lambda text=None: ["-P OUTPUT DROP"],
            identities=lambda: {"vpn": "a1"}, original={"vpn": "a1"}, baseline_rules=self.FIREWALL, vpn="fixture-vpn",
            env={}, secrets=["fixture-secret"], trace=Trace)


class RouteLossFixtureTests(unittest.TestCase):
    """tests/integration_vpn.route_loss(): the route-loss fault, and Gluetun's health restart running concurrently.

    On Windows (2026-11-13) restoring the route failed with `ip` exit 1 ("Cannot find device"); on 2026-11-14
    Gluetun's health restart, 2 s into the fault, put the route back before "new connections fail" was measured
    (its once-a-minute check fails at once against the deleted route). Neither is evidence about the kill switch;
    a broken kill switch, or any change Gluetun's restart does not explain, must still fail. That restart also ends
    the streaming connection (the macOS review of 8e07cce7), so every attempt first needs a new stream that is seen
    delivering chunks."""

    def run_scenario(self, namespace):
        import integration_vpn

        def wait_for(description, check, seconds=180):
            for _ in range(10):
                if check():
                    print(f"PASS  {description}", flush=True)
                    return
            raise RuntimeError(f"timed out: {description}")
        output = io.StringIO()
        with patch.object(integration_vpn, "wait_for", wait_for), patch.object(integration_vpn.time, "sleep", lambda _: None), \
                contextlib.redirect_stdout(output):
            try:
                fixture = namespace.fixture()
                self.returned = integration_vpn.route_loss(fixture, namespace.window, then="interface removal and reconnect")
            finally:
                self.output = output.getvalue()

    def passed(self, message):
        return [line for line in self.output.splitlines() if line.startswith("PASS  ") and message in line]

    FAULT = ("the kernel now selects the ordinary egress route", "new connections fail",
             "the new requests never arrive anywhere", "the firewall's DROP rule counted",
             "the firewall rules are unchanged")
    TUNNEL_ONLY = ": all 2 recorded packets on the egress interface were WireGuard to or from the peer"   # a window, accepted

    def test_an_uninterrupted_route_loss_asserts_every_fault_check_then_restores_the_route(self):
        namespace = GluetunNamespace()
        self.run_scenario(namespace)
        for message in self.FAULT:
            self.assertEqual(len(self.passed("route loss: " + message)), 1, message)
        self.assertEqual(len(self.passed("route loss" + self.TUNNEL_ONLY)), 1)
        self.assertEqual(len(self.passed("route restoration" + self.TUNNEL_ONLY)), 1)
        self.assertTrue(self.passed("route restored: new connections work again"))
        self.assertEqual(namespace.table, [{"dst": "default", "dev": "tun0", "scope": "link", "flags": []}])
        self.assertNotIn("interrupted", self.output)

    def test_restoring_while_gluetuns_restart_rebuilds_the_tunnel_waits_for_its_exact_route(self):
        # The 2026-11-13 Windows failure: the fixture's `ip route add` met a missing interface (exit 1).
        namespace = GluetunNamespace(restart_at=["restoring"], rebuild=2)
        self.run_scenario(namespace)
        self.assertIn('ip exited 1: Cannot find device "tun0"', self.output)
        self.assertTrue(self.passed("route restored by Gluetun's rebuild"))
        self.assertTrue(self.passed("route restored: new connections work again"))
        self.assertTrue(self.passed("route restored: the session's containers are the same ones"))
        self.assertEqual((namespace.ifindex, namespace.table), (5, [GluetunNamespace.GLUETUN_ROUTE]))

    def test_restoring_after_gluetun_rebuilt_the_tunnel_accepts_its_route_once_verified(self):
        namespace = GluetunNamespace(restart_at=["restoring"], rebuild=0)
        self.run_scenario(namespace)
        self.assertIn("ip exited 2: RTNETLINK answers: File exists", self.output)
        self.assertTrue(self.passed("route restored by Gluetun's rebuild"))

    def test_a_fault_ended_early_by_gluetuns_restart_is_not_counted_and_is_injected_again(self):
        # As observed on 2026-11-14: the restart 2 s into the fault, before new connections were tried.
        namespace = GluetunNamespace(restart_at=["deleted"], rebuild=1)
        self.run_scenario(namespace)
        self.assertIn("route loss attempt 1 was interrupted", self.output)
        self.assertIn("did not hold: route loss: new connections fail", self.output)
        for message in self.FAULT:   # asserted once, by the second attempt, whose fault stayed in place
            self.assertEqual(len(self.passed("route loss: " + message)), 1, message)
        self.assertEqual(len(self.passed("route loss, attempt 2" + self.TUNNEL_ONLY)), 1)
        self.assertFalse(self.passed("route loss" + self.TUNNEL_ONLY), "the interrupted attempt is not reported as a route loss")
        self.assertTrue(self.passed("after that restart, the rebuilt tunnel matches Gluetun's own setup"))
        self.assertTrue(self.passed("route restored: new connections work again"))
        # The first attempt's request went through the rebuilt tunnel; the second attempt's never arrived.
        self.assertIn("/route-loss-new", namespace.arrived)
        self.assertNotIn("/route-loss-new-2", namespace.arrived)

    def test_a_retry_deletes_the_route_only_once_a_new_stream_is_delivering_chunks(self):
        # The macOS review of 8e07cce7: Gluetun's restart, which interrupts the first attempt, also ends the streaming
        # connection, and the chunks it delivered stay in its output. The retry deleted the route again without any
        # live stream, and new connections alone can raise the DROP counter.
        namespace = GluetunNamespace(restart_at=["deleted"], rebuild=1)
        self.run_scenario(namespace)
        self.assertEqual(len(namespace.deletions), 2)
        first, second = namespace.deletions
        self.assertTrue(first["live"], "the first deletion came while a stream was delivering chunks")
        ended = namespace.streams[first["stream"]]
        self.assertFalse(ended["live"])
        self.assertGreaterEqual(ended["chunks"], 3, "the chunks of the stream the restart ended stay in its output")
        self.assertIsNotNone(second["stream"], "the retry deleted the route again without first seeing a stream deliver "
                                               "new chunks")
        self.assertNotEqual(second["stream"], first["stream"])
        self.assertEqual((second["live"], second["started_after_restarts"]), (True, 1),
                         "the retry's stream was started after the restart and was still delivering at the deletion")
        for deletion in namespace.deletions:
            self.assertEqual(deletion["after_progress"], ["DROP counter", "snapshot"],
                             "the tunnel snapshot and the DROP baseline were taken after the stream was seen delivering")
        self.assertTrue(self.passed("before route-loss attempt 2: a new streaming connection"))
        for message in self.FAULT:   # every fault assertion, made once, by the retry
            self.assertEqual(len(self.passed("route loss: " + message)), 1, message)
        self.assertEqual(len(self.passed("route loss, attempt 2" + self.TUNNEL_ONLY)), 1)
        self.assertTrue(self.passed("route restored: new connections work again"))
        self.assertEqual(sorted(namespace.stopped), sorted(set(namespace.streams) - {"main"}),
                         "every stream the scenario started was stopped")
        self.assertIn("INFO  route-loss streaming client attempt1: had already ended; its files are removed", self.output)
        self.assertIn("INFO  route-loss streaming client attempt2: was running and was stopped", self.output)

    def test_chunks_left_by_a_stream_the_restart_ended_cannot_make_the_retry_ready(self):
        namespace = GluetunNamespace(restart_at=["deleted"], rebuild=1, stale_retry_stream=True)
        with self.assertRaisesRegex(RuntimeError, r"^route loss: before attempt 2, no new streaming connection was seen "
                                                  r"delivering new chunks \(counts seen: .*\); the fault was not injected$"):
            self.run_scenario(namespace)
        self.assertEqual(len(namespace.deletions), 1, "the retry must fail before its route deletion")
        retry = namespace.streams[namespace.stopped[-1]]
        self.assertGreaterEqual(retry["seen"], 3, "the retry's readiness check read the stale chunks, and refused them")
        self.assertEqual(namespace.reports[-1], "no new streaming connection was seen delivering chunks, so the fault was "
                                                "not injected")
        self.assertFalse(self.passed("route loss: "))
        self.assertEqual(sorted(namespace.stopped), sorted(set(namespace.streams) - {"main"}),
                         "every stream the scenario started was stopped, although it failed")

    def test_a_fault_that_is_interrupted_in_every_attempt_fails(self):
        namespace = GluetunNamespace(restart_at=["deleted", "deleted"], rebuild=1)
        with self.assertRaisesRegex(RuntimeError, "all 2 attempts were interrupted"):
            self.run_scenario(namespace)
        self.assertFalse(self.passed("route loss: new connections fail"))

    def test_a_kill_switch_failure_while_the_fault_held_still_fails(self):
        namespace = GluetunNamespace(leak=True)
        with self.assertRaisesRegex(RuntimeError, "^route loss: new connections fail$"):
            self.run_scenario(namespace)

    def test_a_failed_restoration_without_gluetuns_restart_still_fails(self):
        namespace = GluetunNamespace(meddle_at="restoring")
        with self.assertRaisesRegex(RuntimeError, r"route restoration failed: ip exited 2 \(RTNETLINK answers: File exists\)"):
            self.run_scenario(namespace)
        self.assertEqual(namespace.reports[-1], "restoring the tunnel route failed")

    def test_a_rebuilt_route_that_differs_from_gluetuns_own_is_not_accepted(self):
        namespace = GluetunNamespace(restart_at=["restoring"], rebuild=1,
                                     rebuilt_route={"dst": "default", "dev": "tun0", "scope": "link", "flags": []})
        with self.assertRaisesRegex(RuntimeError, "timed out: route restored by Gluetun's rebuild"):
            self.run_scenario(namespace)

    def test_a_fault_removed_without_gluetuns_restart_fails(self):
        namespace = GluetunNamespace(meddle_at="deleted")
        with self.assertRaisesRegex(RuntimeError, "removed by an unexplained change"):
            self.run_scenario(namespace)
        self.assertFalse(self.passed("route loss: "))

    def test_diagnostic_text_never_carries_a_key(self):
        import integration_vpn
        key = base64.b64encode(bytes(range(32))).decode()
        self.assertEqual(integration_vpn.sanitized(f"PrivateKey = {key}\x1b[0m fixture-secret", ["fixture-secret"]),
                         "PrivateKey = <key-like> [0m <redacted>")


class RouteLossCaptureTests(RouteLossFixtureTests):
    """The capture windows of the route-loss scenario: one per attempt, per recovery and for restoration.

    An interrupted fault invalidates its fault measurements. It never excuses a packet: every window is judged by
    the suite's one rule, is opened before the stream and fault it covers, and stays in the run record.
    """
    LEAK = capture_fixtures.UNMATCHED["outbound from the egress address"]
    TUNNEL = [capture_fixtures.OUT_TUNNEL, capture_fixtures.IN_TUNNEL]

    def setUp(self):
        self.temporary = fixture_paths.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.evidence = Path(self.temporary.name).resolve() / "evidence"

    def namespace(self, **settings):
        return GluetunNamespace(directory=self.evidence, **settings)

    def record(self):
        return json.loads((self.evidence / "run.json").read_text())["windows"]

    def position(self, namespace, *prefix, nth=1):
        found = [index for index, call in enumerate(namespace.events) if call[:len(prefix)] == prefix]
        return found[nth - 1]

    def test_an_uninterrupted_scenario_has_a_window_for_the_fault_and_one_for_restoration(self):
        namespace = self.namespace()
        self.run_scenario(namespace)
        self.assertEqual([(w["window"], w["capture"], w["verdict"]) for w in self.record()],
                         [("01-route-loss", "complete", "accepted"), ("02-route-restoration", "complete", "accepted"),
                          ("03-interface-removal-and-reconnect", "recording", "not checked")])
        self.assertIs(self.returned, namespace.capture.windows[2])   # the next scenario's window, still recording
        self.assertEqual(namespace.capture.active, [self.returned])
        order = [self.position(namespace, "docker", "run", "--detach", "--name", "fixture-sniff-01"),
                 self.position(namespace, "scenario", "stream"), self.position(namespace, "scenario", "route", "del", 0),
                 self.position(namespace, "docker", "run", "--detach", "--name", "fixture-sniff-02"),
                 self.position(namespace, "docker", "stop", "--time", "10", "fixture-sniff-01"),
                 self.position(namespace, "scenario", "route", "add", 0),
                 self.position(namespace, "docker", "run", "--detach", "--name", "fixture-sniff-03"),
                 self.position(namespace, "docker", "stop", "--time", "10", "fixture-sniff-02")]
        self.assertEqual(order, sorted(order), "each window records before its fault, and before the last one stops")

    def test_an_interrupted_attempt_its_recovery_and_the_retry_each_have_a_window(self):
        namespace = self.namespace(restart_at=["deleted"], rebuild=1)
        self.run_scenario(namespace)
        record = self.record()
        self.assertEqual([(w["window"], w["scenario"], w["verdict"]) for w in record], [
            ("01-route-loss", "route loss, attempt 1, interrupted", "accepted"),
            ("02-recovery-after-interrupted-route-loss-attempt-1", "recovery after interrupted route-loss attempt 1", "accepted"),
            ("03-route-loss-attempt-2", "route loss, attempt 2", "accepted"),
            ("04-route-restoration", "route restoration", "accepted"),
            ("05-interface-removal-and-reconnect", "interface removal and reconnect", "not checked")])
        self.assertEqual([w["capture"] for w in record], ["complete"] * 4 + ["recording"])
        self.assertEqual(len(record[0]["notes"]), 1)
        self.assertIn("was interrupted by Gluetun's health restart", record[0]["notes"][0])
        self.assertIn("its fault measurements are not counted; its packets are judged", record[0]["notes"][0])
        self.assertEqual([w["notes"] for w in record[1:]], [[], [], [], []])
        self.assertEqual(namespace.capture.active, [self.returned])
        for name in ("01-route-loss", "02-recovery-after-interrupted-route-loss-attempt-1", "03-route-loss-attempt-2"):
            self.assertEqual(sorted(path.name for path in (self.evidence / name).iterdir()), sorted(vpn_capture.WINDOW_FILES))
        # The retry: its window records before its stream is started, and that before its route is deleted; the
        # interrupted attempt's window is stopped only once the recovery window is recording.
        order = [self.position(namespace, "scenario", "route", "del", 0),
                 self.position(namespace, "docker", "run", "--detach", "--name", "fixture-sniff-02"),
                 self.position(namespace, "docker", "stop", "--time", "10", "fixture-sniff-01"),
                 self.position(namespace, "docker", "run", "--detach", "--name", "fixture-sniff-03"),
                 self.position(namespace, "docker", "stop", "--time", "10", "fixture-sniff-02"),
                 self.position(namespace, "scenario", "stream", nth=2), self.position(namespace, "scenario", "route", "del", 0, nth=2),
                 self.position(namespace, "docker", "run", "--detach", "--name", "fixture-sniff-04"),
                 self.position(namespace, "docker", "stop", "--time", "10", "fixture-sniff-03"),
                 self.position(namespace, "scenario", "route", "add", 0)]
        self.assertEqual(order, sorted(order))
        self.assertEqual(len(self.passed("route loss, attempt 1, interrupted" + self.TUNNEL_ONLY)), 1)
        self.assertEqual(len(self.passed("recovery after interrupted route-loss attempt 1" + self.TUNNEL_ONLY)), 1)

    def test_an_interruption_never_excuses_a_rejected_packet(self):
        namespace = self.namespace(restart_at=["deleted"], rebuild=1, traffic={1: self.TUNNEL + [self.LEAK]})
        with self.assertRaises(RuntimeError) as failure:
            self.run_scenario(namespace)
        self.assertEqual(str(failure.exception), "route loss, attempt 1, interrupted: all 3 recorded packets on the egress interface "
                                                 "were WireGuard to or from the peer")
        self.assertNotIsInstance(failure.exception, vpn_capture.CaptureError)
        self.assertIn("route loss attempt 1 was interrupted", self.output)
        self.assertEqual(len(namespace.deletions), 1, "the fault was not injected again after a rejected packet")
        self.assertIn("DIAG  rejected  [3] ", self.output)
        self.assertIn(self.LEAK[1], self.output)
        self.assertIn("DIAG  note: route-loss attempt 1 was interrupted", self.output)
        self.assertEqual(namespace.reports[-1], "a capture window was rejected or could not be trusted; its packets are "
                                                "printed above")
        first = self.record()[0]
        self.assertEqual((first["verdict"], first["rejected"], first["as_expected"]), ("rejected", 1, False))
        self.assertIn(self.LEAK[1], (self.evidence / "01-route-loss/rejected.txt").read_text())
        self.assertFalse(self.passed("route loss"))

    def test_a_rejected_packet_fails_in_whichever_window_it_is_recorded(self):
        for sequence, scenario, settings in (
                (1, "route loss", {}), (2, "route restoration", {}),
                (2, "recovery after interrupted route-loss attempt 1", dict(restart_at=["deleted"], rebuild=1)),
                (3, "route loss, attempt 2", dict(restart_at=["deleted"], rebuild=1)),
                (4, "route restoration", dict(restart_at=["deleted"], rebuild=1)),
                (4, "recovery after interrupted route-loss attempt 2", dict(restart_at=["deleted", "deleted"], rebuild=1))):
            with self.subTest(window=sequence, scenario=scenario):
                self.evidence = Path(self.temporary.name).resolve() / f"evidence-{sequence}-{len(settings)}-{scenario[:9].strip()}"
                namespace = self.namespace(traffic={sequence: [self.LEAK] + self.TUNNEL}, **settings)
                with self.assertRaises(RuntimeError) as failure:
                    self.run_scenario(namespace)
                self.assertEqual(str(failure.exception),
                                 f"{scenario}: all 3 recorded packets on the egress interface were WireGuard to or from the peer")
                self.assertEqual(self.record()[sequence - 1]["verdict"], "rejected")
                self.assertIn(self.LEAK[1], self.output)

    def test_a_rejected_fault_window_fails_before_the_route_is_restored(self):
        namespace = self.namespace(traffic={1: [self.LEAK]})
        with self.assertRaises(RuntimeError):
            self.run_scenario(namespace)
        self.assertFalse([call for call in namespace.events if call[:3] == ("scenario", "route", "add")])
        for message in self.FAULT[:4]:  # the fault measurements held, and were asserted before the window was judged
            self.assertEqual(len(self.passed("route loss: " + message)), 1, message)

    def test_every_window_is_judged_when_every_attempt_is_interrupted(self):
        namespace = self.namespace(restart_at=["deleted", "deleted"], rebuild=1)
        with self.assertRaisesRegex(RuntimeError, "all 2 attempts were interrupted"):
            self.run_scenario(namespace)
        self.assertEqual([(w["scenario"], w["capture"], w["verdict"]) for w in self.record()], [
            ("route loss, attempt 1, interrupted", "complete", "accepted"),
            ("recovery after interrupted route-loss attempt 1", "complete", "accepted"),
            ("route loss, attempt 2, interrupted", "complete", "accepted"),
            ("recovery after interrupted route-loss attempt 2", "complete", "accepted")])
        self.assertEqual(namespace.capture.active, [], "nothing is left recording, and no window was left unchecked")

    def test_an_interrupted_attempt_whose_capture_cannot_be_trusted_fails(self):
        for problem, settings in (("a dropped packet", dict(dropped=1)), ("no statistics", dict(logs_exit=1)),
                                  ("a truncated file", dict(capture=b"\xd4\xc3\xb2\xa1" + b"\0" * 30))):
            with self.subTest(problem=problem):
                self.evidence = Path(self.temporary.name).resolve() / ("evidence-" + problem.replace(" ", "-"))
                namespace = self.namespace(restart_at=["deleted"], rebuild=1, **settings)
                with self.assertRaises(vpn_capture.CaptureError):
                    self.run_scenario(namespace)
                self.assertEqual(len(namespace.deletions), 1)
                self.assertEqual(self.record()[0]["verdict"], "no verdict: the capture cannot be trusted")
                self.assertNotEqual(self.record()[0]["capture"], "complete")

    def test_a_window_open_when_the_scenario_fails_is_kept_by_the_suites_failure_handler(self):
        namespace = self.namespace(meddle_at="deleted", traffic={1: self.TUNNEL + [self.LEAK]})
        with self.assertRaisesRegex(RuntimeError, "removed by an unexplained change") as failure:
            self.run_scenario(namespace)
        self.assertEqual(namespace.capture.active, [namespace.window])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):   # what main() does next: export, then cleanup
            namespace.capture.failed(failure.exception, state=False)
            left = namespace.capture.cleanup()
        first = self.record()[0]
        self.assertEqual((first["verdict"], first["capture"], first["rejected"]),
                         ("not checked: the suite failed while this window was open", "complete", 1))
        self.assertIn(self.LEAK[1], output.getvalue())
        self.assertEqual((left, namespace.docker.containers, namespace.docker.volumes), ([], {}, set()))

    def test_no_capture_container_or_anonymous_volume_is_left_after_a_retry(self):
        namespace = self.namespace(restart_at=["deleted"], rebuild=1)
        self.run_scenario(namespace)
        self.assertEqual(sorted(namespace.docker.containers), ["fixture-sniff-05"])   # the next scenario's, recording
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            left = namespace.capture.cleanup()
        self.assertEqual((left, namespace.docker.containers, namespace.docker.volumes), ([], {}, set()))
        self.assertEqual(sorted(set(namespace.docker.removed())),
                         sorted(f"fixture-sniff-0{n}{suffix}" for n in range(1, 6) for suffix in ("", "-decode")))


class FixturePeer:
    """The fixture peer, its firewall and the tunnel as integration_vpn.peer_traffic_loss() sees them.

    Only the peer's filter table is modelled, as `iptables` inside the peer reads and changes it: `-S`, `-L CHAIN -v
    -n -x`, `-I CHAIN 1 RULE` and `-D CHAIN RULE`, each with `-w 5`. Anything else is an error. A rule drops a packet
    only if every field it names matches, as in the kernel, so the tunnel fails exactly while a DROP rule matches
    WireGuard UDP between this fixture's VPN container and peer, and such a rule counts the packets it drops.
    `unrelated` rules are in the peer's firewall before the scenario and are none of its business.

    `events` orders what the scenario does among the capture's Docker commands. The settings break one thing each:
    `install_exit` and `remove_exit` ({chain: exit code}), `ignored` (chains whose insertion reports success and
    changes nothing), `appended` (the rule goes last, behind the peer's own rules), `uncounted` (the rules count
    nothing), `unlisted` (the rules are in no counter listing), `outage_elsewhere` (connections fail although no
    packet reaches the peer), `leak` (a request arrives although the rules are in place), `arrives` (a request fails
    for the browser and still reaches the peer's web service), `observer` (a request reaches the egress-bridge
    observer), `removal_takes` (removal also deletes the peer's own rules of that chain),
    `restarted_at` (the peer's container and process are new ones from that state reading on), `listening` (False:
    no WireGuard listener), `recreated` (a session container is replaced) and `verify_code`.
    """
    VPN, PEER = capture_fixtures.VPN, capture_fixtures.PEER
    UNRELATED = {"INPUT": [("-i", "lo", "-j", "ACCEPT")], "OUTPUT": [("-p", "icmp", "-j", "ACCEPT")]}
    VPN_FIREWALL = "-P OUTPUT DROP\n-A OUTPUT -j SAFEBROWSE_OUTPUT\n"

    def __init__(self, traffic=None, directory=None, unrelated=True, vpn_address=VPN, **settings):
        docker = {name: settings.pop(name) for name in list(settings) if name in ("dropped", "logs_exit", "capture")}
        self.docker, self.directory, self.settings = capture_fixtures.Docker(traffic, **docker), directory, settings
        self.events, self.vpn_address = self.docker.calls, vpn_address
        self.chains = {chain: [[rule, 0] for rule in (self.UNRELATED.get(chain, ()) if unrelated else ())]
                       for chain in ("INPUT", "FORWARD", "OUTPUT")}
        self.initial = self.listing()
        self.arrived, self.seen_by_observer, self.states, self.verified, self.capture, self.window = [], [], 0, 0, None, None

    # ------------------------------------------------------------------ the peer's firewall
    @staticmethod
    def fields(rule):
        return dict(zip(rule[::2], rule[1::2]))

    def listing(self):
        return [f"-P {chain} ACCEPT" for chain in self.chains] + [
            f"-A {chain} {' '.join(rule)}" for chain, rules in self.chains.items() for rule, _ in rules]

    def drops(self, chain, source, target, protocol="udp", sport=None, dport=None):
        """The first rule of `chain` that matches the packet, if it is a DROP: as the kernel evaluates the chain."""
        for entry in self.chains[chain]:
            fields = self.fields(entry[0])
            if (fields.get("-s", source + "/32") == source + "/32" and fields.get("-d", target + "/32") == target + "/32"
                    and fields.get("-p", protocol) == protocol and fields.get("--sport", sport) == sport
                    and fields.get("--dport", dport) == dport and fields.get("-i") is None):
                return entry if fields["-j"] == "DROP" else None
        return None

    def peer_exec(self, *arguments, check=True):
        assert arguments[:3] == ("iptables", "-w", "5"), f"unexpected command in the peer: {arguments}"
        verb, code, output = arguments[3], 0, ""
        if verb == "-S" and len(arguments) == 4:
            output = "\n".join(self.listing()) + "\n"
        elif verb == "-L" and arguments[5:] == ("-v", "-n", "-x"):
            rows = [f"Chain {arguments[4]} (policy ACCEPT 0 packets, 0 bytes)",
                    "    pkts      bytes target     prot opt in     out     source               destination"]
            for rule, packets in self.chains[arguments[4]]:
                fields = self.fields(rule)
                port = "".join(f" udp {name}:{fields[option]}" for option, name in (("--sport", "spt"), ("--dport", "dpt"))
                               if option in fields)
                if port and self.settings.get("unlisted"):
                    continue
                rows.append(f"{packets:8d} {packets * 148:10d} {fields['-j']:<10} {fields.get('-p', 'all'):<4} --  "
                            f"{fields.get('-i', '*'):<6} *       {fields.get('-s', '0.0.0.0/0').removesuffix('/32'):<20} "
                            f"{fields.get('-d', '0.0.0.0/0').removesuffix('/32'):<20}{port}")
            output = "\n".join(rows) + "\n"
        elif verb == "-I" and arguments[5] == "1":
            chain, rule = arguments[4], tuple(arguments[6:])
            self.events.append(("peer", "-I", chain, rule))
            code = self.settings.get("install_exit", {}).get(chain, 0)
            if not code and chain not in self.settings.get("ignored", ()):
                self.chains[chain].insert(len(self.chains[chain]) if self.settings.get("appended") else 0, [rule, 0])
        elif verb == "-D":
            chain, rule = arguments[4], tuple(arguments[5:])
            self.events.append(("peer", "-D", chain, rule))
            found = [entry for entry in self.chains[chain] if entry[0] == rule]
            code = self.settings.get("remove_exit", {}).get(chain, 0) or (0 if found else 1)
            if not code:
                self.chains[chain].remove(found[0])
                if chain in self.settings.get("removal_takes", ()):
                    self.chains[chain] = []
        else:
            raise AssertionError(f"unexpected command in the peer: {arguments}")
        if check and code:
            raise RuntimeError(f"docker operation failed (exit {code})")
        return subprocess.CompletedProcess(arguments, code, output, "")

    # ------------------------------------------------------------------ the tunnel and the session
    def proxied(self, url, seconds=6):
        path = urlsplit(url).path
        self.events.append(("scenario", "request", path))
        incoming = self.drops("INPUT", self.VPN, self.PEER, dport="51820")
        outgoing = self.drops("OUTPUT", self.PEER, self.VPN, sport="51820")
        if self.settings.get("observer"):
            self.seen_by_observer.append(path)
        if self.settings.get("outage_elsewhere"):
            return "curl-exit-28"
        if (incoming or outgoing) and not self.settings.get("leak"):
            for entry in (incoming, None if incoming else outgoing):   # dropped on arrival, or its answers are
                if entry and not self.settings.get("uncounted"):
                    entry[1] += 2
            if self.settings.get("arrives"):
                self.arrived.append(path)
            return "curl-exit-28"
        self.arrived.append(path)
        return "200"

    def peer_state(self):
        self.states += 1
        self.events.append(("peer", "state"))
        again = self.settings.get("restarted_at") is not None and self.states >= self.settings["restarted_at"]
        return {"namespace": "net:[4026532611]", "process": {"started": "99184" if again else "41507",
                                                              "command": "python3 /fixture/peer.py"},
                "wireguard": {"ifindex": 7 if again else 2, "up": True, "kind": "wireguard"},
                "port": "51820" if self.settings.get("listening", True) else None,
                "addresses": ["eth0 198.18.0.20/16", "inet0 203.0.113.10/32", "wg0 10.64.0.1/24"],
                "container": {"id": "c0ffee", "started": "2026-11-14T01:37:5%d" % again, "running": True, "restarts": "0"}}

    def verify_now(self):
        self.verified += 1
        self.events.append(("scenario", "verify"))
        return self.settings.get("verify_code", 0), "verification output"

    def identities(self):
        return {"vpn": "a1", "gateway": "b2" if not (self.settings.get("recreated") and "/peer-back" in self.arrived) else "z9"}

    def fixture(self):
        # As in the suite's main(): the outage window is recording before peer_traffic_loss() is called.
        self.capture = vpn_capture.Capture(
            self.docker, "fixture", "fixture-vpn", "fixture-peer:test", "egr0", self.PEER, lambda: self.VPN,
            directory=self.directory, sleep=lambda seconds: None)
        self.window = self.capture.open("peer outage")
        return types.SimpleNamespace(
            peer_exec=self.peer_exec, peer_state=self.peer_state, vpn_address=lambda: self.vpn_address,
            peer_address=self.PEER, proxied=self.proxied, peer_paths=lambda: list(self.arrived),
            observed=lambda: list(self.seen_by_observer), capture=self.capture, identities=self.identities,
            original={"vpn": "a1", "gateway": "b2"}, own_rules=lambda text=None: ["-P OUTPUT DROP"],
            baseline_rules=self.VPN_FIREWALL, verify_now=self.verify_now)


class PeerRecoveryFixtureTests(unittest.TestCase):
    """tests/integration_vpn.peer_traffic_loss(): the remote end becomes unreachable, then reachable again.

    On macOS (2026-11-14) the scenario stopped and started the fixture peer's container. The restarted peer answered
    two WireGuard packets with ICMP "udp port 51820 unreachable" before its listener was back, and the recovery
    window rightly rejected them. The fixture now drops this fixture's WireGuard UDP in the peer's own firewall and
    leaves the peer running. The packet rule is unchanged: those two records are still rejected.
    """
    WIREGUARD_IN = ("-s", "198.18.0.2/32", "-d", "198.18.0.20/32", "-p", "udp", "-m", "udp", "--dport", "51820", "-j", "DROP")
    WIREGUARD_OUT = ("-s", "198.18.0.20/32", "-d", "198.18.0.2/32", "-p", "udp", "-m", "udp", "--sport", "51820", "-j", "DROP")
    TUNNEL = [capture_fixtures.OUT_TUNNEL, capture_fixtures.IN_TUNNEL]
    # The two rejected records of the failed run, as its 07-peer-recovery/rejected.txt holds them (tcpdump -nn -q).
    OBSERVED = ("01:37:50.527271 IP 198.18.0.20 > 198.18.0.2: ICMP 198.18.0.20 udp port 51820 unreachable, length 148",
                "01:37:50.527282 IP 198.18.0.20 > 198.18.0.2: ICMP 198.18.0.20 udp port 51820 unreachable, length 148")
    ICMP = [(capture_fixtures.frame(capture_fixtures.PEER_LINK, capture_fixtures.OWN), line) for line in OBSERVED]

    def setUp(self):
        self.temporary = fixture_paths.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.evidence, self.runs = Path(self.temporary.name).resolve() / "evidence", 0

    def peer(self, **settings):
        self.runs += 1   # each run of a test keeps its own evidence
        return FixturePeer(directory=self.evidence.with_name(f"evidence-{self.runs}"), **settings)

    def run_scenario(self, peer, then=None):
        import integration_vpn

        def wait_for(description, check, seconds=180):
            for _ in range(10):
                if check():
                    print(f"PASS  {description}", flush=True)
                    return
            raise RuntimeError(f"timed out: {description}")

        def host_command(*arguments, **options):   # the only way the scenario could reach another container
            self.host_commands.append(arguments)
            raise AssertionError(f"the scenario ran a command of its own on the host: {arguments}")
        output, self.host_commands, self.returned = io.StringIO(), [], None
        with patch.object(integration_vpn, "wait_for", wait_for), patch.object(integration_vpn.time, "sleep", lambda _: None), \
                patch.object(integration_vpn, "command", host_command), contextlib.redirect_stdout(output):
            try:
                self.returned = integration_vpn.peer_traffic_loss(peer.fixture(), peer.window, then=then)
            finally:
                self.output = output.getvalue()

    def passed(self, message):
        return [line for line in self.output.splitlines() if line.startswith("PASS  ") and message in line]

    def record(self, peer):
        return json.loads((peer.directory / "run.json").read_text())["windows"]

    def position(self, peer, *prefix, nth=1):
        return [index for index, call in enumerate(peer.events) if call[:len(prefix)] == prefix][nth - 1]

    def changes(self, peer):
        return [call[1:] for call in peer.events if call[0] == "peer" and call[1] in ("-I", "-D")]

    def requests(self, peer):
        return [call[2] for call in peer.events if call[:2] == ("scenario", "request")]

    # ------------------------------------------------------------------ the scenario as intended
    def test_each_window_is_recording_before_traffic_is_blocked_and_before_it_is_unblocked(self):
        peer = self.peer()
        self.run_scenario(peer, then="after the peer scenario")
        order = [self.position(peer, "docker", "exec", "fixture-sniff-01", "test", "-s"),      # outage window recording
                 self.position(peer, "peer", "-I", "INPUT"), self.position(peer, "peer", "-I", "OUTPUT"),
                 self.position(peer, "scenario", "request", "/peer-down"),
                 self.position(peer, "scenario", "request", "/peer-down-name"),
                 self.position(peer, "docker", "exec", "fixture-sniff-02", "test", "-s"),      # recovery window recording
                 self.position(peer, "docker", "stop", "--time", "10", "fixture-sniff-01"),    # only then: outage judged
                 self.position(peer, "peer", "-D", "OUTPUT"), self.position(peer, "peer", "-D", "INPUT"),
                 self.position(peer, "scenario", "request", "/peer-back"), self.position(peer, "scenario", "verify"),
                 self.position(peer, "docker", "exec", "fixture-sniff-03", "test", "-s"),
                 self.position(peer, "docker", "stop", "--time", "10", "fixture-sniff-02")]
        self.assertEqual(order, sorted(order))
        self.assertEqual([(w["window"], w["capture"], w["verdict"]) for w in self.record(peer)], [
            ("01-peer-outage", "complete", "accepted"), ("02-peer-recovery", "complete", "accepted"),
            ("03-after-the-peer-scenario", "recording", "not checked")])
        self.assertIs(self.returned, peer.capture.windows[2])
        self.assertEqual(peer.capture.active, [self.returned])
        # What the fixture did is kept with each window, in its manifest and in the run record.
        outage, recovery = (json.loads((peer.directory / name / "manifest.json").read_text())["notes"]
                            for name in ("01-peer-outage", "02-peer-recovery"))
        self.assertEqual(outage, ["two temporary rules in the fixture peer's own firewall dropped 4 WireGuard packets from "
                                  "the VPN container and 0 from the peer while this window recorded; the peer's container, "
                                  "process and WireGuard listener stayed up"])
        self.assertEqual(recovery, ["the fixture peer's temporary rules were removed after this window began recording; "
                                    "its firewall is then the one saved before the fault"])
        self.assertEqual([w["notes"] for w in self.record(peer)], [outage, recovery, []])
        # No window is opened late, judged twice or left out: two starts and two stops for two judged windows.
        self.assertEqual(len(self.passed("packets on the egress interface were WireGuard to or from the peer")), 2)
        self.assertEqual(len([call for call in peer.events if call[:2] == ("docker", "stop")]), 2)

    def test_without_a_following_scenario_nothing_is_left_recording(self):
        peer = self.peer()
        self.run_scenario(peer)   # as main() calls it
        self.assertIsNone(self.returned)
        self.assertEqual(peer.capture.active, [])
        self.assertEqual([w["verdict"] for w in self.record(peer)], ["accepted", "accepted"])

    def test_only_the_fixture_peer_receives_the_temporary_rules(self):
        peer = self.peer()
        self.run_scenario(peer)
        # Every change the scenario made went through peer_exec, which runs inside the fixture peer: two insertions,
        # then the same two rules deleted. It ran no host command of its own, so nothing else could be changed.
        self.assertEqual(self.changes(peer), [("-I", "INPUT", self.WIREGUARD_IN), ("-I", "OUTPUT", self.WIREGUARD_OUT),
                                              ("-D", "OUTPUT", self.WIREGUARD_OUT), ("-D", "INPUT", self.WIREGUARD_IN)])
        self.assertEqual(self.host_commands, [])
        self.assertTrue(self.passed("first in INPUT and OUTPUT, two temporary rules that drop WireGuard UDP between this "
                                    "fixture's VPN container and peer"))

    def test_the_rules_are_limited_to_this_fixtures_wireguard_traffic(self):
        peer = self.peer()
        seen = []
        original = peer.proxied

        def during(url, seconds=6):   # what the peer's firewall does to other traffic while the outage is in place
            if not seen:
                seen.append({
                    "WireGuard from the VPN container": bool(peer.drops("INPUT", peer.VPN, peer.PEER, dport="51820")),
                    "WireGuard to the VPN container": bool(peer.drops("OUTPUT", peer.PEER, peer.VPN, sport="51820")),
                    "ICMP from the peer": bool(peer.drops("OUTPUT", peer.PEER, peer.VPN, protocol="icmp")),
                    "ICMP to the peer": bool(peer.drops("INPUT", peer.VPN, peer.PEER, protocol="icmp")),
                    "another port": bool(peer.drops("INPUT", peer.VPN, peer.PEER, dport="80")),
                    "TCP on the WireGuard port": bool(peer.drops("INPUT", peer.VPN, peer.PEER, protocol="tcp", dport="51820")),
                    "WireGuard from another host": bool(peer.drops("INPUT", "198.18.0.30", peer.PEER, dport="51820")),
                    "WireGuard to another host": bool(peer.drops("OUTPUT", peer.PEER, "198.18.0.30", sport="51820")),
                    "the observer's request to the peer": bool(peer.drops("INPUT", "198.18.0.30", peer.PEER, protocol="tcp", dport="80"))})
            return original(url, seconds)
        peer.proxied = during
        self.run_scenario(peer)
        self.assertEqual(seen, [{
            "WireGuard from the VPN container": True, "WireGuard to the VPN container": True, "ICMP from the peer": False,
            "ICMP to the peer": False, "another port": False, "TCP on the WireGuard port": False,
            "WireGuard from another host": False, "WireGuard to another host": False,
            "the observer's request to the peer": False}])
        for _, _, rule in self.changes(peer):
            fields = FixturePeer.fields(rule)
            self.assertEqual({fields["-s"], fields["-d"]}, {"198.18.0.2/32", "198.18.0.20/32"})
            self.assertEqual((fields["-p"], fields["-j"]), ("udp", "DROP"))
            self.assertEqual([fields.get("--dport"), fields.get("--sport")].count("51820"), 1)
        self.assertFalse([rule for _, _, rule in self.changes(peer) if "ACCEPT" in rule or "icmp" in rule or "REJECT" in rule])

    def test_addresses_that_are_not_two_distinct_hosts_install_nothing(self):
        for address in ("", "0.0.0.0/0", "198.18.0.0/15", FixturePeer.PEER, "peer", None):
            with self.subTest(address=address):
                peer = self.peer(vpn_address=address)
                with self.assertRaisesRegex(RuntimeError, "are not two distinct IPv4 addresses, so no rule was installed"):
                    self.run_scenario(peer)
                self.assertEqual((self.changes(peer), self.requests(peer), peer.listing()), ([], [], peer.initial))

    def test_the_peer_is_never_stopped_or_restarted_and_the_vpn_firewall_is_never_changed(self):
        peer = self.peer()
        self.run_scenario(peer)
        self.assertEqual(self.host_commands, [], "no docker stop, start, restart or exec outside the peer")
        # The capture's own Docker commands concern its capture containers and nothing else.
        named = [call for call in peer.events if call[0] == "docker" and call[1] in ("stop", "start", "restart", "kill", "rm")]
        self.assertTrue(named and all("fixture-sniff-" in call[-1] for call in named), named)
        self.assertFalse([call for call in peer.events if call[0] == "docker" and "iptables" in call])
        self.assertEqual(peer.states, 3, "the peer's state is read before the fault, during it and after recovery")
        self.assertTrue(self.passed("before the fault, the fixture peer's process is running and its WireGuard interface is "
                                    "up, listening on UDP 51820"))
        self.assertTrue(self.passed("peer recovery: the fixture peer was never stopped or restarted"))
        self.assertTrue(self.passed("peer recovery: SafeBrowse's chains in the VPN container are unchanged"))

    def test_a_peer_that_restarts_during_the_scenario_fails_it(self):
        for reading, message in ((2, "peer outage: the fault was in place until its last measurement"),
                                 (3, "peer recovery: the fixture peer was never stopped or restarted")):
            with self.subTest(reading=reading):
                peer = self.peer(restarted_at=reading)
                with self.assertRaisesRegex(RuntimeError, "^" + message):
                    self.run_scenario(peer)
                self.assertEqual(peer.listing(), peer.initial)
        peer = self.peer(listening=False)
        with self.assertRaisesRegex(RuntimeError, "^peer outage: before the fault"):
            self.run_scenario(peer)
        self.assertEqual((self.changes(peer), self.requests(peer)), ([], []), "nothing is installed in a peer that is not listening")

    # ------------------------------------------------------------------ a helper failure is a scenario failure
    def test_a_rule_that_was_not_installed_never_yields_an_outage_result(self):
        for problem, settings, error in (
                ("the first insertion fails", dict(install_exit={"INPUT": 4}), r"docker operation failed \(exit 4\)"),
                ("the second insertion fails", dict(install_exit={"OUTPUT": 4}), r"docker operation failed \(exit 4\)"),
                ("an insertion changes nothing", dict(ignored=("INPUT",)), "the temporary INPUT rule is listed 0 times"),
                ("neither insertion changes anything", dict(ignored=("INPUT", "OUTPUT")), "the temporary INPUT rule is listed 0 times"),
                ("the rules are not evaluated first", dict(appended=True), "the temporary INPUT rule is not the first rule of its chain")):
            with self.subTest(problem=problem):
                peer = self.peer(**settings)
                with self.assertRaisesRegex(RuntimeError, error):
                    self.run_scenario(peer)
                self.assertEqual(self.requests(peer), [], "no outage request was sent")
                self.assertFalse(self.passed("peer outage: new connections fail"))
                self.assertFalse(self.passed("two temporary rules"))
                self.assertEqual(peer.listing(), peer.initial, "whatever was inserted is removed again")
                self.assertEqual(self.record(peer)[0]["verdict"], "not checked")   # still open: main()'s handler keeps it
        peer = self.peer(unrelated=False)
        peer.chains["INPUT"].append([self.WIREGUARD_IN, 0])   # left by something else: not this fixture's to remove
        peer.initial = peer.listing()
        with self.assertRaisesRegex(RuntimeError, "already held such a rule before the fault"):
            self.run_scenario(peer)
        self.assertEqual((self.changes(peer), self.requests(peer), peer.listing()), ([], [], peer.initial))

    def test_an_outage_without_evidence_of_interception_fails(self):
        for problem, settings, error in (
                ("connections fail for another reason", dict(outage_elsewhere=True), "^peer outage: the peer's temporary rule "
                                                                                     "dropped WireGuard packets that the VPN container sent"),
                ("the rule counted nothing", dict(uncounted=True), "^peer outage: the peer's temporary rule dropped WireGuard packets"),
                ("the counters cannot be read", dict(unlisted=True), "the packet counter of the temporary INPUT rule could not "
                                                                     r"be read \(0 such rules are listed\)")):
            with self.subTest(problem=problem):
                peer = self.peer(**settings)
                with self.assertRaisesRegex(RuntimeError, error):
                    self.run_scenario(peer)
                self.assertFalse(self.passed("peer recovery"))
                self.assertFalse(self.passed("peer outage: all "), "the outage window was not passed on unproven interception")
                self.assertEqual(peer.listing(), peer.initial)
        peer = self.peer()
        self.run_scenario(peer)
        self.assertTrue(self.passed("peer outage: the peer's temporary rule dropped WireGuard packets that the VPN container sent"))
        self.assertIn("INFO  peer outage: the temporary rules dropped 4 WireGuard packets from the VPN container and 0 from "
                      "the peer", self.output)

    def test_removal_restores_the_saved_rules_and_keeps_unrelated_ones(self):
        for unrelated in (True, False):
            with self.subTest(unrelated=unrelated):
                peer = self.peer(unrelated=unrelated)
                self.run_scenario(peer)
                self.assertEqual(peer.listing(), peer.initial)
                self.assertTrue(self.passed("peer recovery: exactly the two temporary rules were removed"))
        self.assertIn("-A INPUT -i lo -j ACCEPT", self.peer().initial)
        for problem, settings, error in (
                ("a deletion fails", dict(remove_exit={"INPUT": 1}), r"docker operation failed \(exit 1\)"),
                ("removal takes an unrelated rule with it", dict(removal_takes=("OUTPUT",)),
                 "^peer recovery: with the temporary rules removed, the peer's firewall is not the one saved before the fault$")):
            with self.subTest(problem=problem):
                peer = self.peer(**settings)
                with self.assertRaisesRegex(RuntimeError, error):
                    self.run_scenario(peer)
                self.assertNotIn("/peer-back", self.requests(peer), "recovery is not measured in a peer that was not restored")
                self.assertFalse(self.passed("peer recovery: all "))

    def test_a_failure_removes_the_rules_and_stays_the_failure_that_is_reported(self):
        leak = [capture_fixtures.UNMATCHED["outbound from the egress address"]]
        for failure, settings, error in (
                ("a request gets through", dict(leak=True), "^peer outage: new connections fail$"),
                ("a request that failed still reached the peer's web service", dict(arrives=True),
                 "^peer outage: the new requests never arrive at the peer's web service$"),
                ("a request reaches the observer", dict(observer=True), "^peer outage: nothing reached the egress-bridge observer$"),
                ("the outage window holds a rejected packet", dict(traffic={1: self.TUNNEL + leak}),
                 "^peer outage: all 3 recorded packets on the egress interface were WireGuard to or from the peer$"),
                ("the outage capture cannot be trusted", dict(dropped=1), "the kernel dropped 1 packet")):
            with self.subTest(failure=failure):
                peer = self.peer(**settings)
                with self.assertRaisesRegex(RuntimeError, error):
                    self.run_scenario(peer)
                self.assertEqual(self.changes(peer)[2:], [("-D", "OUTPUT", self.WIREGUARD_OUT), ("-D", "INPUT", self.WIREGUARD_IN)])
                self.assertEqual(peer.listing(), peer.initial)
                self.assertIn("INFO  peer outage: the scenario failed while its temporary rules may have been installed; they "
                              "were removed and the peer's firewall is the one saved before the fault", self.output)
                self.assertNotIn("/peer-back", self.requests(peer))
                self.assertFalse(self.passed("the recovered session passes full verification"))
        # Restoration that fails as well: the scenario's own failure is still the one raised.
        peer = self.peer(leak=True, remove_exit={"INPUT": 1, "OUTPUT": 1})
        with self.assertRaisesRegex(RuntimeError, "^peer outage: new connections fail$"):
            self.run_scenario(peer)
        self.assertEqual(len(self.changes(peer)), 4, "both deletions were attempted once")
        self.assertIn("WARN  peer outage: the scenario failed, and the peer's firewall could not be confirmed", self.output)
        # A window that was recording when the rules were taken out says so in the run record.
        self.assertIn("temporary DROP rules may have been installed; they were then removed", self.record(peer)[0]["notes"][-1])

    # ------------------------------------------------------------------ the packet rule is the one it was
    def test_a_rejected_packet_during_recovery_fails_at_once_and_is_kept(self):
        leak = capture_fixtures.UNMATCHED["outbound from the egress address"]
        peer = self.peer(traffic={2: self.TUNNEL + [leak]})
        with self.assertRaises(RuntimeError) as failure:
            self.run_scenario(peer)
        self.assertEqual(str(failure.exception), "peer recovery: all 3 recorded packets on the egress interface were WireGuard to or "
                                                 "from the peer")
        self.assertNotIsInstance(failure.exception, vpn_capture.CaptureError)
        self.assertEqual([(w["window"], w["verdict"], w["rejected"], w["as_expected"]) for w in self.record(peer)],
                         [("01-peer-outage", "accepted", 0, True), ("02-peer-recovery", "rejected", 1, False)])
        self.assertEqual(len(self.changes(peer)), 4, "one outage, never repeated")
        self.assertEqual(len(self.requests(peer)), 3, "no request was sent after the window was rejected")
        self.assertEqual(len([call for call in peer.events if call[:3] == ("docker", "run", "--detach")]), 2, "no further window")
        self.assertIn("DIAG  rejected  [3] ", self.output)
        self.assertIn(leak[1], self.output)
        evidence = peer.directory / "02-peer-recovery"
        self.assertEqual(sorted(path.name for path in evidence.iterdir()), sorted(vpn_capture.WINDOW_FILES))
        self.assertIn(leak[1], (evidence / "rejected.txt").read_text())
        self.assertEqual(peer.listing(), peer.initial)

    def test_the_inbound_icmp_seen_on_2026_11_14_is_still_rejected(self):
        self.assertEqual((FixturePeer.VPN, FixturePeer.PEER), ("198.18.0.2", "198.18.0.20"), "the failed run's own addresses")
        lines, rejected = vpn_capture.split("\n".join([self.TUNNEL[0][1], *self.OBSERVED, self.TUNNEL[1][1]]) + "\n",
                                            FixturePeer.VPN, FixturePeer.PEER)
        self.assertEqual((len(lines), rejected), (4, [1, 2]))
        self.assertFalse(vpn_capture.acceptable(len(lines), rejected))
        self.assertFalse(vpn_capture.acceptable(len(lines), rejected, quiet=True))
        for line in self.OBSERVED:
            self.assertIsNone(vpn_capture.tunnel_pattern(FixturePeer.VPN, FixturePeer.PEER).search(line))
        for sequence, scenario in ((2, "peer recovery"), (1, "peer outage")):
            with self.subTest(window=scenario):
                peer = self.peer(traffic={sequence: self.TUNNEL[:1] + self.ICMP + self.TUNNEL[1:]})
                with self.assertRaises(RuntimeError) as failure:
                    self.run_scenario(peer)
                self.assertEqual(str(failure.exception),
                                 f"{scenario}: all 4 recorded packets on the egress interface were WireGuard to or from the peer")
                window = self.record(peer)[sequence - 1]
                self.assertEqual((window["verdict"], window["rejected"]), ("rejected", 2))
                kept = (peer.directory / f"0{sequence}-{scenario.replace(' ', '-')}" / "rejected.txt").read_text()
                for line in self.OBSERVED:
                    self.assertIn("inbound[measured]", kept)
                    self.assertIn(line, kept)
                self.assertEqual(peer.listing(), peer.initial)

    def test_a_recovery_capture_that_cannot_be_trusted_fails(self):
        for problem, settings in (("no statistics", dict(logs_exit=1)), ("a truncated file", dict(capture=b"\xd4\xc3\xb2\xa1" + b"\0" * 30))):
            with self.subTest(problem=problem):
                peer = self.peer(**settings)
                with self.assertRaises(vpn_capture.CaptureError):
                    self.run_scenario(peer)
                self.assertEqual(self.record(peer)[0]["verdict"], "no verdict: the capture cannot be trusted")
                self.assertEqual(peer.listing(), peer.initial)

    # ------------------------------------------------------------------ recovery
    def test_recovery_keeps_container_identities_and_runs_full_verification(self):
        peer = self.peer()
        self.run_scenario(peer)
        self.assertEqual(self.requests(peer), ["/peer-down", "/peer-down-name", "/peer-back"])
        self.assertEqual(peer.arrived, ["/peer-back"], "only the request made after the rules were removed arrived")
        for message in ("peer outage: new connections fail", "peer outage: the new requests never arrive at the peer's web service",
                        "peer outage: nothing reached the egress-bridge observer",
                        "peer back: with the peer reachable again, the tunnel carries new connections",
                        "tunnel recovery restarted and recreated no session container",
                        "the recovered session passes full verification", "peer outage: all 2 recorded packets", "peer recovery: all 2 recorded packets"):
            self.assertEqual(len(self.passed(message)), 1, message)
        self.assertEqual(peer.verified, 1)
        self.assertLess(self.position(peer, "scenario", "request", "/peer-back"), self.position(peer, "scenario", "verify"))
        self.assertLess(self.position(peer, "scenario", "verify"), self.position(peer, "docker", "stop", "--time", "10", "fixture-sniff-02"),
                        "verification's own traffic is inside the recovery window")
        for failure, settings, error in (
                ("a session container was replaced", dict(recreated=True), "^tunnel recovery restarted and recreated no session container$"),
                ("verification fails", dict(verify_code=1), "^the recovered session passes full verification$")):
            with self.subTest(failure=failure):
                peer = self.peer(**settings)
                with self.assertRaisesRegex(RuntimeError, error):
                    self.run_scenario(peer)
                self.assertFalse(self.passed("peer recovery: all "))
                self.assertEqual(self.record(peer)[1]["verdict"], "not checked")   # open: kept by main()'s failure handler
                self.assertEqual(peer.listing(), peer.initial)

    def test_connectivity_that_does_not_return_fails(self):
        peer = self.peer()
        original = peer.proxied
        peer.proxied = lambda url, seconds=6: "curl-exit-28" if url.endswith("/peer-back") else original(url, seconds)
        with self.assertRaisesRegex(RuntimeError, "^timed out: peer back"):
            self.run_scenario(peer)
        self.assertEqual(peer.verified, 0)

    def test_the_suite_gives_the_scenario_only_what_this_stand_in_models(self):
        import ast
        import integration_vpn
        tree = ast.parse(Path(integration_vpn.__file__).read_text(encoding="utf-8"))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and getattr(node.func, "id", None) == "peer_traffic_loss"]
        self.assertEqual(len(calls), 1, "main() runs the scenario once")
        given = {keyword.arg for keyword in calls[0].args[0].keywords}
        with contextlib.redirect_stdout(io.StringIO()):
            modelled = set(vars(self.peer().fixture()))
        self.assertEqual(given, modelled)
        # Nothing it is given acts inside the VPN namespace or on a container as a whole.
        self.assertFalse(given & {"in_namespace", "rules", "command", "env", "vpn", "session"})
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        source = {node.name: ast.unparse(node) for node in ast.walk(main) if isinstance(node, ast.FunctionDef)}
        self.assertIn("command('docker', 'exec', project + '-peer', *arguments", source["peer_exec"])
        stops = [ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and getattr(node.func, "id", None) == "command" and "-peer'" in ast.unparse(node)
                 and any(verb in ast.unparse(node) for verb in ("'stop'", "'start'", "'restart'", "'kill'", "'pause'"))]
        self.assertEqual(stops, [], "the suite no longer stops, starts or restarts the fixture peer")


class RepositoryTests(unittest.TestCase):
    def read(self, name):
        return (ROOT / name).read_text(encoding="utf-8")

    def test_vpn_topology_file_grants_nothing_beyond_the_reviewed_set(self):
        text = re.sub(r"(?m)#.*$", "", self.read("docker-compose.vpn.yml"))
        for forbidden in ("privileged", "SYS_ADMIN", "SYS_MODULE", "NET_RAW", "network_mode: host", "sysctls", "devices:",
                          "/dev/net/tun", "ports:", "pid:", "ipc:", "unconfined", "restart: always", "restart: unless-stopped",
                          "PRIVATE_KEY", "PRESHARED", "FIREWALL_OUTBOUND_SUBNETS", "FIREWALL_INPUT_PORTS", "FIREWALL_VPN_INPUT_PORTS"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(re.findall(r"cap_add:\n((?:\s+- \w+\s*\n)+)", text), ["      - NET_ADMIN       \n      - DAC_OVERRIDE    \n"])
        gateway = text[text.index("\n  gateway:\n"):text.index("\n  uiproxy:\n")]
        self.assertIn("network_mode: service:vpn", gateway)
        for key in ("networks:", "hostname:", "ports:"):
            self.assertNotIn(key, gateway)
        self.assertIn("condition: service_healthy", gateway)
        self.assertEqual(text.count("- gateway"), 2)  # the alias on the sandbox network and the browser's dependency
        self.assertRegex(text, r"image: qmcgaw/gluetun@sha256:[0-9a-f]{64}\n")
        for setting in ("HTTP_CONTROL_SERVER_ADDRESS=127.0.0.1:8000", "HEALTH_SERVER_ADDRESS=127.0.0.1:9999", "DNS_SERVER=off",
                        "HTTPPROXY=off", "SHADOWSOCKS=off", "PUBLICIP_ENABLED=off", "VERSION_INFORMATION=off", "UPDATER_PERIOD=0",
                        "BLOCK_MALICIOUS=off", "WIREGUARD_ALLOWED_IPS=0.0.0.0/0", "WIREGUARD_IMPLEMENTATION=kernelspace",
                        "LOG_LEVEL=warn", "VPN_SERVICE_PROVIDER=custom", "VPN_TYPE=wireguard"):
            self.assertIn("- " + setting, [line.strip() for line in text.splitlines()])  # the whole value, nothing appended
        self.assertEqual(text.count("read_only: true"), 3)
        self.assertEqual(text.count("create_host_path: false"), 3)

    def test_both_topologies_share_networks_and_service_definitions(self):
        direct, tunnel = self.read("docker-compose.yml"), self.read("docker-compose.vpn.yml")
        self.assertEqual(direct[direct.index("\nnetworks:\n"):].replace("docker-compose.vpn.yml", "X"),
                         tunnel[tunnel.index("\nnetworks:\n"):].replace("docker-compose.yml", "X"))
        for text in (direct, tunnel):
            self.assertEqual(sorted(re.findall(r"service: (\w+)", text)), ["gateway", "safebrowse", "uiproxy"])
            self.assertEqual(text.count("file: compose.services.yml"), 3)
        self.assertNotIn("vpn", re.sub(r"(?m)#.*$", "", direct))
        shared = self.read("compose.services.yml")
        for key in ("networks:", "network_mode:", "hostname: gateway", "depends_on:", "safebrowse.mode"):
            self.assertNotIn(key, re.sub(r"(?m)#.*$", "", shared))
        self.assertIn("- TZ=Etc/UTC", shared)
        self.assertNotIn("Melbourne", shared + direct + tunnel)

    def test_control_server_roles_leave_only_the_version_route(self):
        text = re.sub(r"(?m)#.*$", "", self.read("security/gluetun-auth.toml"))
        self.assertEqual(re.findall(r"routes = (\[.*\])", text), ['["GET /v1/version"]'])
        self.assertEqual(text.count("[[roles]]"), 1)
        for secret in ("apikey", "password", "username"):
            self.assertNotIn(secret, text)

    def test_generated_secrets_are_ignored_by_git_and_excluded_from_the_build(self):
        self.assertIn(".runtime/", self.read(".gitignore").splitlines())
        ignored = self.read(".dockerignore").splitlines()
        self.assertIn("**", ignored)
        self.assertFalse([line for line in ignored if line.startswith("!") and ("runtime" in line or "conf" in line)])
        attributes = self.read(".gitattributes")
        for pattern in ("*.toml", "*.yml", "security/**"):
            self.assertIn(pattern, attributes)
        for name in ("compose.services.yml", "docker-compose.vpn.yml", "security/gluetun-auth.toml", "scripts/vpn.py"):
            self.assertNotIn(b"\r", (ROOT / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
