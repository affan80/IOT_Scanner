"""Shared stubs/fixtures for the Project 2 tool-adapter tests.

``make_stub_tool`` writes an executable Python script that mimics the two
nmap invocations the adapter makes (``--version`` health probe and
``-oX <file> <targets>`` execution) and is fully controlled by environment
variables, so tests can simulate installed / unavailable / unhealthy tools,
slow tools, crashes, and hostile output without nmap being installed.

All target addresses use RFC 5737 documentation ranges (192.0.2.0/24,
203.0.113.0/24) — nothing here probes real networks.
"""

from __future__ import annotations

import os
import stat

STUB_SOURCE = (
    "#!/usr/bin/env python3\n"
    '"""Fake tool binary for adapter tests (never touches a network)."""\n'
    "import os\n"
    "import sys\n"
    "import time\n"
    "\n"
    "args = sys.argv[1:]\n"
    "exit_code = int(os.environ.get(\"FAKE_EXIT_CODE\", \"0\"))\n"
    "delay = float(os.environ.get(\"FAKE_DELAY\", \"0\"))\n"
    "delay_targets = [t for t in os.environ.get(\"FAKE_DELAY_TARGETS\", \"\").split(\",\") if t]\n"
    "xml_src = os.environ.get(\"FAKE_NMAP_XML\", \"\")\n"
    "pid_file = os.environ.get(\"FAKE_PIDFILE\", \"\")\n"
    "\n"
    "if pid_file:\n"
    "    with open(pid_file, \"w\") as fh:\n"
    "        fh.write(str(os.getpid()))\n"
    "\n"
    "if \"--version\" in args:\n"
    "    print(os.environ.get(\"FAKE_VERSION\", \"Nmap version 7.97 ( https://nmap.org )\"))\n"
    "    sys.exit(int(os.environ.get(\"FAKE_VERSION_EXIT\", \"0\")))\n"
    "\n"
    "targets_here = [a for a in args if a not in (\"-\",) and not a.startswith(\"-\")]\n"
    "bare_targets = [a.split(\"/\")[0] for a in targets_here]\n"
    "should_delay = bool(delay_targets) and any(t in bare_targets for t in delay_targets)\n"
    "if \"-oX\" in args:\n"
    "    xml_path = args[args.index(\"-oX\") + 1]\n"
    "    if should_delay and delay:\n"
    "        time.sleep(delay)\n"
    "    elif not delay_targets and delay:\n"
    "        time.sleep(delay)\n"
    "    if xml_src:\n"
    "        try:\n"
    "            data = open(xml_src, \"rb\").read()\n"
    "        except OSError:\n"
    "            data = b\"\"\n"
    "        with open(xml_path, \"wb\") as fh:\n"
    "            fh.write(data)\n"
    "    sys.exit(exit_code)\n"
    "\n"
    "sys.exit(exit_code)\n"
)
# A minimal, well-formed nmap XML document with one up host and two ports.
GOOD_XML = (
    "<?xml version='1.0'?>"
    "<nmaprun scanner='nmap' args='nmap -sn 192.0.2.10'>"
    "<host><status state='up'/><address addr='192.0.2.10' addrtype='ipv4'/>"
    "<hostnames><hostname name='lab-device.example'/></hostnames>"
    "<ports><port protocol='tcp' portid='80'><state state='open'/>"
    "<service name='http'/></port>"
    "<port protocol='tcp' portid='443'><state state='open'/>"
    "<service name='https'/></port></ports></host>"
    "<runstats><finished hosts='1' time='1700000000'/></runstats>"
    "</nmaprun>"
).encode()

# Hostile output variants (mirrors tools/conformance.HOSTILE_OUTPUTS).
DOCTYPE_XML = (
    '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "AAAA">]><nmaprun/>'
).encode()
ENTITY_BOMB_XML = (
    '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x0 "AAAAAAAAB">'
    '<!ENTITY x1 "&x0;&x0;&x0;&x0;&x0;&x0;&x0;&x0;">]><nmaprun/>'
).encode()
GARBAGE_XML = b"this is not xml at all"
WRONG_ROOT_XML = b"<wrong-root><host/></wrong-root>"
TRUNCATED_XML = b"<nmaprun><host><address addr='192.0.2.10'"

SCOPE_NETWORKS = ["192.0.2.0/24"]


def make_stub_tool(directory, *, name="fake-nmap", executable=True):
    """Write the stub binary into *directory*; returns its absolute path."""
    path = directory / name
    path.write_text(STUB_SOURCE, encoding="utf-8")
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    else:
        path.chmod(0o644)
    return path


def write_fixture(directory, name, data):
    """Write raw bytes fixture (canned tool output) into *directory*."""
    path = directory / name
    path.write_bytes(data)
    return path


def with_stub_env(monkeypatch, tmp_path, *, xml=None, delay="0", delay_targets=None,
                  exit_code="0", version=None, pidfile=None):
    """Point the stub binary at canned behaviour via environment variables."""
    xml_file = None
    if xml is not None:
        xml_file = write_fixture(tmp_path, "canned.xml", xml)
    monkeypatch.setenv("FAKE_DELAY", delay)
    if delay_targets:
        monkeypatch.setenv("FAKE_DELAY_TARGETS", ",".join(delay_targets))
    else:
        monkeypatch.delenv("FAKE_DELAY_TARGETS", raising=False)
    monkeypatch.setenv("FAKE_EXIT_CODE", exit_code)
    monkeypatch.delenv("FAKE_NMAP_XML", raising=False)
    if xml_file is not None:
        monkeypatch.setenv("FAKE_NMAP_XML", str(xml_file))
    if version is not None:
        monkeypatch.setenv("FAKE_VERSION", version)
    if pidfile is not None:
        monkeypatch.setenv("FAKE_PIDFILE", str(pidfile))
    return xml_file
