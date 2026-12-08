"""RPCMap — anonymous DCE/RPC endpoint-mapper inventory: every registered interface with its TCP ports, named pipes
and HTTP endpoints, identified by name, with the host roles they reveal and the attack surface they expose."""
from __future__ import annotations

import functools
import struct

from . import __version__
from . import _core as core
from . import _epm as epm

ROLE_NAMES = {"dc": "domain controller", "ca": "certificate authority", "dns": "DNS server", "exchange": "Exchange"}


def scan(host: str, args):
    try:
        eps = epm.merge(epm.dump(host, args.port, args.timeout))
    except (OSError, ConnectionError, struct.error, ValueError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    rows, findings = [], []
    roles = sorted({ROLE_NAMES[e.tag] for e in eps if e.tag in ROLE_NAMES})
    for e in sorted(eps, key=lambda e: (e.name or "~", e.uuid)):
        binds = [b for b in e.bindings if args.include_local or not b.startswith(("lrpc/", "netbios/"))]
        if not binds and not args.include_local:
            continue
        rows.append({"host": host, "uuid": e.uuid, "version": e.version, "protocol": e.name, "description": e.description,
                     "tcp": ", ".join(b[4:] for b in binds if b.startswith("tcp/")),
                     "pipes": ", ".join(b[3:] for b in binds if b.startswith("np/")),
                     "http": ", ".join(b[5:] for b in binds if b.startswith("http/")),
                     "other": ", ".join(b for b in binds if not b.startswith(("tcp/", "np/", "http/"))), "tag": e.tag,
                     "roles": ", ".join(roles)})

    def tcp_of(e):
        return [b for b in e.bindings if b.startswith("tcp/")]
    findings.append(core.Finding(host, args.port, "rpc-epm-anonymous", "Endpoint mapper lists %d interfaces anonymously" % len(eps), "info",
                                 "The RPC endpoint mapper on %s answers unauthenticated ept_lookup requests%s." % (
                                     host, " and reveals the host as: " + ", ".join(roles) if roles else ""),
                                 {"interfaces": len(eps), "roles": roles}, "Expected on Windows; restrict TCP 135 to the networks that need it."))
    coerce = [e for e in eps if e.tag == "coercion" and tcp_of(e)]
    if coerce:
        findings.append(core.Finding(host, args.port, "rpc-coercion-over-tcp", "Coercion-capable RPC interfaces registered on TCP", "medium",
                                     "%s registered with TCP endpoints (%s): authentication coercion works over plain TCP RPC even where "
                                     "SMB (445) is filtered." % (", ".join(sorted({e.name for e in coerce})),
                                                                 ", ".join(sorted({b for e in coerce for b in tcp_of(e)}))),
                                     {"interfaces": sorted({e.name for e in coerce})},
                                     "Disable the services that are not needed (Print Spooler, EFS) and add RPC filters for MS-EFSR / MS-DFSNM / MS-RPRN."))
    if any(e.name == "MS-PAR" for e in eps):
        findings.append(core.Finding(host, args.port, "rpc-print-async", "Print Spooler asynchronous interface (MS-PAR) exposed", "medium",
                                     "MS-PAR is the remote interface used by PrintNightmare (CVE-2021-1675 / 34527) and its variants; it is "
                                     "registered on %s, so the spooler accepts remote driver / printer operations." % host,
                                     {"uuid": "76f03f96-cdfd-44fc-a22c-64950a001209"},
                                     "Disable the Print Spooler on servers that do not print (always on DCs); otherwise apply all spooler "
                                     "updates and set RestrictDriverInstallationToAdministrators = 1."))
    if any(e.tag == "ca" for e in eps):
        findings.append(core.Finding(host, args.port, "rpc-ca-interface", "Certificate Services RPC interface (ICertPassage) exposed", "info",
                                     "%s is an AD CS certification authority (MS-ICPR registered). If the CA does not enforce encryption for "
                                     "ICertPassage (IF_ENFORCEENCRYPTICERTREQUEST), NTLM can be relayed to it (ESC11)." % host,
                                     {"roles": roles}, "Run ADCSAudit against the domain; keep IF_ENFORCEENCRYPTICERTREQUEST set on the CA."))
    exec_ifaces = sorted({e.name for e in eps if e.tag == "remote-exec" and tcp_of(e)})
    if exec_ifaces:
        findings.append(core.Finding(host, args.port, "rpc-remote-exec-over-tcp", "Remote execution interfaces reachable over TCP", "low",
                                     "%s answer on TCP: with admin credentials they give remote code execution (scheduled task, service "
                                     "creation, registry) from anywhere that reaches the dynamic RPC ports." % ", ".join(exec_ifaces),
                                     {"interfaces": exec_ifaces}, "Restrict dynamic RPC ports to admin networks with host firewalls."))
    http = sorted({b for e in eps for b in e.bindings if b.startswith("http/")})
    if http:
        findings.append(core.Finding(host, args.port, "rpc-over-http", "RPC over HTTP endpoint mapper exposed", "low",
                                     "ncacn_http endpoints (%s) let RPC traffic through HTTP proxies and port 593." % ", ".join(http),
                                     {"endpoints": http}, "Close port 593 unless RPC over HTTP is required (Exchange Outlook Anywhere)."))
    return rows, findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("msrpc", "epmap"), ports=(135,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("rpcmap", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(scan, args=args), args.concurrency, args.rate, args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if args.notable_only:
        report.results = [r for r in report.results if r["tag"]]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("protocol", "PROTOCOL"), ("description", "INTERFACE"), ("version", "V"), ("tcp", "TCP"), ("pipes", "PIPES"),
           ("http", "HTTP"), ("uuid", "UUID")]


def parser():
    p = core.base_parser("rpcmap", "Anonymous RPC endpoint-mapper inventory: registered interfaces, their TCP ports / pipes / HTTP "
                         "endpoints, host roles and the coercion / remote-execution surface.", __version__,
                         epilog="examples:\n  rpcmap 10.0.0.10\n  rpcmap --from scan.json --notable-only -o rpc.json")
    g = p.add_argument_group("options")
    g.add_argument("--port", type=int, default=135, help="endpoint mapper port (default %(default)s)")
    g.add_argument("--notable-only", action="store_true", help="table shows only interfaces tagged as coercion / remote-exec / role")
    g.add_argument("--include-local", action="store_true", help="also show local-only (ncalrpc) and NetBIOS bindings")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
