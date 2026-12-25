#!/usr/bin/env python3
"""Mini vulnerability scanner. Scan ONLY systems you own or may test in writing.

  python vulnscan.py 127.0.0.1
  python vulnscan.py 192.168.1.10 -p 1-1024
  python vulnscan.py example.org --authorized
"""
import argparse, http.client, ipaddress, json, re, socket, ssl, sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

COMMON_PORTS = [21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 3306, 3389,
                5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017]

RISKY = {21: ("Medium", "FTP sends passwords in clear text"),
         23: ("High", "Telnet is unencrypted"),
         139: ("Medium", "NetBIOS exposed"), 445: ("High", "SMB exposed"),
         3306: ("Medium", "MySQL reachable"), 3389: ("Medium", "RDP reachable"),
         5432: ("Medium", "PostgreSQL reachable"), 5900: ("High", "VNC reachable"),
         6379: ("High", "Redis reachable; check authentication"),
         9200: ("High", "Elasticsearch reachable; check authentication"),
         27017: ("High", "MongoDB reachable; check authentication")}

# Illustrative minimum versions. Check vendor advisories and update these.
BASELINES = {"OpenSSH": "9.8", "nginx": "1.28", "Apache": "2.4.62",
             "PHP": "8.3", "vsftpd": "3.0.5"}

HEADERS = {"Content-Security-Policy": "Medium", "X-Content-Type-Options": "Low",
           "X-Frame-Options": "Low", "Referrer-Policy": "Low"}

# path -> text that must appear, to avoid false positives from custom 404 pages
PATHS = {"/.git/HEAD": r"^ref: refs/", "/.env": r"(?m)^[A-Z_]+=",
         "/server-status": r"Apache Server Status", "/": r"<title>(Index of|Directory listing for)"}

findings = []

def add(severity, port, issue, fix):
    findings.append(dict(severity=severity, port=port, issue=issue, fix=fix))

def check_port(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout) as s:
            banner = b""
            try:
                banner = s.recv(200)   # SSH, FTP, SMTP speak first
            except OSError:
                pass
            return port, banner.decode(errors="replace").strip()
    except OSError:
        return None

def version_tuple(v):
    return tuple(int(x) for x in v.split("."))

def check_version(port, text):
    for name, minimum in BASELINES.items():
        m = re.search(rf"{name}[_/ ](\d+(?:\.\d+)+)", text, re.I)
        if m and version_tuple(m[1]) < version_tuple(minimum):
            add("High", port, f"{name} {m[1]} is below baseline {minimum}",
                "Upgrade, or confirm your distro has backported the fixes")

def request(host, port, path, tls, timeout):
    if tls:
        ctx = ssl._create_unverified_context()  # certificate is checked separately
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "mini-vulnscan"})
        r = conn.getresponse()
        return r.status, r.headers, r.read(4096).decode(errors="replace")
    finally:
        conn.close()

def check_tls(host, port, timeout):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                expires = ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])
                days = int((expires - datetime.now().timestamp()) // 86400)
                if days < 30:
                    add("Medium", port, f"Certificate expires in {days} days", "Renew it")
    except ssl.SSLCertVerificationError as e:
        add("High", port, f"Invalid certificate: {e.verify_message}", "Install a trusted certificate")
    except OSError as e:
        add("Info", port, f"TLS check failed: {e}", "Check manually")

def check_web(host, port, timeout):
    tls = port in (443, 8443)
    try:
        _, headers, _ = request(host, port, "/", tls, timeout)
    except (OSError, http.client.HTTPException):
        return
    if tls:
        check_tls(host, port, timeout)
        if not headers.get("Strict-Transport-Security"):
            add("Medium", port, "Missing HSTS header", "Add Strict-Transport-Security")
    else:
        add("Medium", port, "Web service answers over plain HTTP", "Redirect to HTTPS")

    software = f"{headers.get('Server', '')} {headers.get('X-Powered-By', '')}".strip()
    if re.search(r"\d+\.\d+", software):
        add("Low", port, f"Version disclosed: {software}", "Hide version headers")
        check_version(port, software)

    for h, sev in HEADERS.items():
        if not headers.get(h):
            add(sev, port, f"Missing {h} header", f"Set {h}")

    for cookie in headers.get_all("Set-Cookie") or []:
        flags = [a.split("=")[0].strip().lower() for a in cookie.split(";")[1:]]
        missing = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() not in flags]
        if missing:
            add("Medium", port, f"Cookie {cookie.split('=')[0]} lacks {', '.join(missing)}",
                "Set the cookie flags")

    for path, proof in PATHS.items():
        try:
            status, _, body = request(host, port, path, tls, timeout)
        except (OSError, http.client.HTTPException):
            continue
        if status == 200 and re.search(proof, body, re.I):
            issue = "Directory listing enabled" if path == "/" else f"Exposed {path}"
            add("Medium" if path == "/" else "High", port, issue, "Block access in server config")

def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        a, _, b = part.partition("-")
        ports.update(range(int(a), int(b or a) + 1))
    return sorted(p for p in ports if 0 < p < 65536)

def main():
    ap = argparse.ArgumentParser(description="Mini vulnerability scanner")
    ap.add_argument("target")
    ap.add_argument("-p", "--ports", help="e.g. 22,80,8000-8100")
    ap.add_argument("-t", "--timeout", type=float, default=1.5)
    ap.add_argument("-o", "--output", default="report")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you have permission to scan a public host")
    args = ap.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except OSError:
        sys.exit("Cannot resolve target")
    if not ipaddress.ip_address(ip).is_private and not args.authorized:
        sys.exit("Public target: add --authorized only if you have permission.")

    ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    with ThreadPoolExecutor(50) as pool:
        opened = [r for r in pool.map(lambda p: check_port(ip, p, args.timeout), ports) if r]

    for port, banner in opened:
        if port in RISKY:
            add(RISKY[port][0], port, RISKY[port][1], "Close, firewall or restrict it")
        check_version(port, banner)
        check_web(args.target, port, args.timeout)

    order = ["High", "Medium", "Low", "Info"]
    findings.sort(key=lambda f: order.index(f["severity"]))
    counts = ", ".join(f"{s}: {sum(f['severity'] == s for f in findings)}" for s in order)

    lines = [f"# Vulnerability report: {args.target} ({ip})",
             f"Date: {datetime.now():%Y-%m-%d %H:%M}", f"Ports checked: {len(ports)}",
             f"Open ports: {', '.join(str(p) for p, _ in opened) or 'none'}",
             f"Summary: {counts}", "",
             "| Severity | Port | Issue | Fix |", "|---|---|---|---|"]
    lines += ["| {severity} | {port} | {issue} | {fix} |".format(
              **{k: str(v).replace("|", "/") for k, v in f.items()}) for f in findings]
    report = "\n".join(lines)
    print(report)
    with open(args.output + ".md", "w", encoding="utf-8") as fh:
        fh.write(report + "\n")
    with open(args.output + ".json", "w", encoding="utf-8") as fh:
        json.dump(dict(target=args.target, open_ports=[p for p, _ in opened],
                       findings=findings), fh, indent=2)

if __name__ == "__main__":
    main()
