Mini Vulnerability Scanner

A beginner project for learning vulnerability assessment. It has two parts:

Part	What it does	Where it runs
vulnscan.py	Scans ports, checks web settings and old versions, saves a report	Your computer
index.html	Checks HTTP response headers that you paste	Your web browser

Warning: Scan only systems you own or have written permission to test.

Use the website (no installation)

Open https://YOUR-USERNAME.github.io/vulnscan/, click Load sample to try it, or paste your own response headers and click Check headers. The website does not scan ports.

Run the scanner

You need: Python 3.8 or newer. No extra libraries.

On this page, click Code > Download ZIP and extract it.
Open the extracted folder in VS Code.
Open a terminal and start a practice server:
python -m http.server 8000 --bind 127.0.0.1
Open a second terminal and scan it:
python vulnscan.py 127.0.0.1 -p 8000
Press Ctrl+C in the first terminal to stop the server.

If python does not work, use py on Windows or python3 on macOS and Linux.

Options
Option	Meaning	Example
-p	Ports to scan	-p 22,80,8000-8100
-t	Timeout in seconds	-t 3
-o	Report file name	-o myreport
--authorized	Confirms you have permission to scan a public host	
Read the report

The scanner prints a table and saves report.md and report.json. Fix High issues first, then Medium, then Low.

Limitations
Results can include false positives. Verify each one.
Version minimums in the code are examples. Check vendor advisories.
It does not test for SQL injection, XSS or login flaws.
A clean report does not mean a system is secure.
