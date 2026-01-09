# DNS Resolver Simulation (Python)

A simplified DNS resolver that sends DNS queries over UDP, parses responses (IP, CNAME, TTL, response code), and includes an optional in-memory cache. Built with Python and `dnspython`.

## Features
- Manual query creation via `dnspython` (supports A, AAAA, CNAME, MX, TXT, etc.).
- UDP communication to a configurable DNS server (default `8.8.8.8:53`).
- Response parsing: IP addresses, CNAMEs, TTL, response code.
- Optional TTL-based caching to reduce repeated lookups.
- Simple CLI for user-friendly input.

## Requirements
- Python 3.8+
- Dependencies: `dnspython` (see `requirements.txt`)

Install dependencies:
```bash
python -m pip install -r requirements.txt
```

## Usage
Resolve a domain (A record):
```bash
python dns_resolver.py example.com
```

Choose record type and server:
```bash
python dns_resolver.py example.com -t AAAA -s 1.1.1.1
```

Disable cache or adjust TTL:
```bash
python dns_resolver.py example.com --no-cache
python dns_resolver.py example.com --cache-ttl 600
```

Adjust timeout/port:
```bash
python dns_resolver.py example.com --timeout 5 --port 53
```

## Output Example
```
Resolved example.com (A) via 8.8.8.8:53
Response code: NOERROR (0)
Answers:
- A 93.184.216.34 (TTL: 300, Name: example.com.)
```

## How It Works
1. Build DNS query using `dnspython`.
2. Send via UDP to the chosen DNS server.
3. Parse the response (answers, TTL, response code).
4. Cache successful answers in-memory (unless disabled) to avoid repeat lookups.

## Notes
- Requires network access to the DNS server you query.
- Use `--no-cache` if you want every lookup to hit the DNS server.
- You can inspect packets with Wireshark if desired for learning.
