# RPCMap

[![CI](https://github.com/BegdeBekir/RPCMap/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/RPCMap/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Dump the RPC endpoint mapper of every host anonymously and name what it finds — Print Spooler, EFSR, DFSNM, Task Scheduler, DRSUAPI, ICertPassage and 40 more — with TCP ports, pipes, host roles and the coercion / remote-execution surface.**

Port 135 answers anonymous `ept_lookup` requests on almost every Windows host, and the answer is a precise list of
what that host runs: whether it is a domain controller (DRSUAPI, BackupKey), a certificate authority
(ICertPassage), a DNS or Exchange server, whether the Print Spooler and its PrintNightmare interface are up, and
which dynamic TCP ports expose task-scheduler, service-control and registry RPC.

RPCMap is a dependency-free `rpcdump` with judgement: it walks the whole endpoint map (with fragment reassembly),
merges the entries per interface, names about 45 well-known interfaces, infers host roles and turns the
security-relevant ones into findings. It only talks to the endpoint mapper — no interface is called.

Step **18** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `rpc-coercion-over-tcp` | medium | MS-RPRN / MS-PAR / MS-EFSR / MS-DFSNM / MS-FSRVP registered on TCP (coercion without SMB) |
| `rpc-print-async` | medium | MS-PAR (PrintNightmare interface) registered |
| `rpc-remote-exec-over-tcp` | low | Task Scheduler / Service Control / Remote Registry on TCP |
| `rpc-over-http` | low | ncacn_http (RPC over HTTP, port 593) endpoints |
| `rpc-ca-interface` | info | AD CS ICertPassage registered: the host is a CA (ESC11 surface) |
| `rpc-epm-anonymous` | info | Endpoint mapper answers anonymously; interface count and inferred roles |

## How it works

DCE/RPC over TCP 135: bind to the endpoint mapper (EPM 3.0), then `ept_lookup` (RPC_C_EP_ALL_ELTS) with the
returned entry handle until the map is exhausted. Each protocol tower is decoded into interface UUID / version and
its bindings (`ncacn_ip_tcp` port, `ncacn_np` pipe, `ncacn_http` port, `ncalrpc` name). Local-only bindings are
hidden unless `--include-local`.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/RPCMap
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/RPCMap/releases/latest) and `pip install` it. Without installing: `python -m rpcmap …` from a checkout.

## Usage

```bash
# one host
rpcmap 10.0.0.10

# all hosts with 135 open, only the interesting interfaces
rpcmap --from scan.json --notable-only -o rpc.json

# CSV inventory
rpcmap 10.0.0.0/24 -o rpc.csv
```

Example output (from the [test lab](#tested-against)):

```text
HOST        PROTOCOL  INTERFACE                        V    TCP    PIPES                                HTTP  UUID
----------  --------  -------------------------------  ---  -----  -----------------------------------  ----  ------------------------------------
10.77.0.10  MS-BKRP   BackupKey (DPAPI)                1.0  49153  \pipe\protected_storage                     3dde7c30-165d-11d1-ab8f-00805f14db40
10.77.0.10  MS-DNSP   DNS Server management            5.0  49153  \pipe\dnsserver                             50abc2a4-574d-40b3-9d66-ee4fd5fba076
10.77.0.10  MS-DRSR   Directory Replication (DRSUAPI)  4.0  49153  \pipe\protected_storage, \pipe\lsass        e3514235-4b06-11d1-ab04-00c04fc2dcd2
10.77.0.10  MS-NRPC   Netlogon                         1.0  49152  \pipe\netlogon                              12345678-1234-abcd-ef00-01234567cffb
10.77.0.10  MS-SAMR   Security Account Manager         1.0  49154  \pipe\samr                                  12345778-1234-abcd-ef00-0123456789ac
10.77.0.10  EPM       Endpoint mapper                  3.0  135    \pipe\epmapper                         593   e1af8308-5d1f-11c9-91a4-08002b14a0fa

SEVERITY  TARGET          FINDING
--------  --------------  -----------------------------------------------
LOW       10.77.0.10:135  RPC over HTTP endpoint mapper exposed
INFO      10.77.0.10:135  Endpoint mapper lists 13 interfaces anonymously
```

### Tool options

| Option | Meaning |
|---|---|
| `--notable-only` | table shows only interfaces tagged as coercion / remote-exec / role |
| `--include-local` | also show ncalrpc and NetBIOS bindings |
| `--port` | endpoint mapper port (default 135) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -p 135,445 -o scan.json
rpcmap --from scan.json --notable-only -o rpc.json
coercionsurface --from scan.json
```

## Safety

Talks only to the endpoint mapper (bind + ept_lookup). No registered interface is bound or called.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab Samba DC, whose endpoint mapper lists 13 interfaces including DRSUAPI, BackupKey, Netlogon, SAMR and DNS management, and the RPC-over-HTTP endpoint on 593.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | **RPCMap** | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis / MongoDB / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |

## License

MIT — see [LICENSE](LICENSE).
