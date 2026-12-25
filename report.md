# Vulnerability report: 127.0.0.1 (127.0.0.1)
Date: 2026-12-25 20:45
Ports checked: 1
Open ports: 8000
Summary: High: 0, Medium: 3, Low: 4, Info: 0

| Severity | Port | Issue | Fix |
|---|---|---|---|
| Medium | 8000 | Web service answers over plain HTTP | Redirect to HTTPS |
| Medium | 8000 | Missing Content-Security-Policy header | Set Content-Security-Policy |
| Medium | 8000 | Directory listing enabled | Block access in server config |
| Low | 8000 | Version disclosed: SimpleHTTP/0.6 Python/3.14.7 | Hide version headers |
| Low | 8000 | Missing X-Content-Type-Options header | Set X-Content-Type-Options |
| Low | 8000 | Missing X-Frame-Options header | Set X-Frame-Options |
| Low | 8000 | Missing Referrer-Policy header | Set Referrer-Policy |
