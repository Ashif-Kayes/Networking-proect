#!/usr/bin/env python3
"""
DNS Resolver Simulation using Python and dnspython.

Features:
- Builds DNS queries (A, AAAA, CNAME, etc.)
- Sends queries over UDP (port 53 by default)
- Parses responses: IPs, CNAMEs, TTL, response code
- Optional in-memory caching to avoid repeated lookups
"""

import argparse
import time
from typing import Dict, List, Optional, Tuple

import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rcode

# Root servers (A-M)
ROOT_SERVERS = {
    "a.root-servers.net": "198.41.0.4",
    "b.root-servers.net": "199.9.14.201",
    "c.root-servers.net": "192.33.4.12",
    "d.root-servers.net": "199.7.91.13",
    "e.root-servers.net": "192.203.230.10",
    "f.root-servers.net": "192.5.5.241",
    "g.root-servers.net": "192.112.36.4",
    "h.root-servers.net": "198.97.190.53",
    "i.root-servers.net": "192.36.148.17",
    "j.root-servers.net": "192.58.128.30",
    "k.root-servers.net": "193.0.14.129",
    "l.root-servers.net": "199.7.83.42",
    "m.root-servers.net": "202.12.27.33",
}


class TTLCache:
    """A minimal TTL cache for DNS responses."""

    def __init__(self, ttl: int = 300, max_items: int = 256):
        self.ttl = ttl
        self.max_items = max_items
        self._store: Dict[Tuple[str, str, str, int], Tuple[dict, float]] = {}
        # Simple statistics for visibility in the GUI
        self.hits: int = 0
        self.misses: int = 0
        self.inserts: int = 0
        self.evictions: int = 0
        self.last_cleared: float = time.time()

    def get(self, key: Tuple[str, str, str, int]) -> Optional[dict]:
        entry = self._store.get(key)
        if not entry:
            self.misses += 1
            return None
        value, expires_at = entry
        if time.time() > expires_at:
            self._store.pop(key, None)
            self.misses += 1
            self.evictions += 1
            return None
        self.hits += 1
        return value

    def set(self, key: Tuple[str, str, str, int], value: dict, ttl: Optional[int] = None) -> None:
        if len(self._store) >= self.max_items:
            # Remove the oldest item (simple FIFO) to keep memory bounded
            oldest_key = next(iter(self._store))
            self._store.pop(oldest_key, None)
            self.evictions += 1
        self.inserts += 1
        actual_ttl = ttl if ttl is not None else self.ttl
        self._store[key] = (value, time.time() + actual_ttl)

    def snapshot(self) -> List[dict]:
        """Return a list of non-expired cache entries with remaining TTL.

        Each entry is a dict containing: domain, record_type, server, port,
        and expires_in (seconds).
        """

        now = time.time()
        items: List[dict] = []
        # Use list() so we can safely modify _store while iterating
        for key, (value, expires_at) in list(self._store.items()):
            if expires_at <= now:
                # Drop expired entries lazily
                self._store.pop(key, None)
                continue
            domain, record_type, server, port = key
            items.append(
                {
                    "domain": domain,
                    "record_type": record_type,
                    "server": server,
                    "port": port,
                    "expires_in": int(expires_at - now),
                }
            )
        return items

    def clear(self) -> None:
        """Remove all entries from the cache."""

        self._store.clear()
        self.hits = 0
        self.misses = 0
        self.inserts = 0
        self.evictions = 0
        self.last_cleared = time.time()

    def stats(self) -> dict:
        """Return basic statistics about the cache state.

        The dictionary includes entries, hits, misses, hit_rate, inserts,
        evictions and since (Unix timestamp when stats were last reset).
        """

        total_requests = self.hits + self.misses
        hit_rate = (self.hits / total_requests * 100.0) if total_requests else 0.0
        return {
            "entries": len(self._store),
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": hit_rate,
            "inserts": self.inserts,
            "evictions": self.evictions,
            "since": self.last_cleared,
        }


class DNSResolver:
    def __init__(
        self,
        server: str = "8.8.8.8",
        port: int = 53,
        timeout: float = 3.0,
        enable_cache: bool = True,
        cache_ttl: int = 300,
    ) -> None:
        self.server = server
        self.port = port
        self.timeout = timeout
        self.enable_cache = enable_cache
        self.cache = TTLCache(ttl=cache_ttl)

    def resolve(self, domain: str, record_type: str = "A") -> dict:
        normalized = domain.rstrip(".").lower()
        record_type = record_type.upper()
        cache_key = (normalized, record_type, self.server, self.port)

        if self.enable_cache:
            cached = self.cache.get(cache_key)
            if cached:
                return {**cached, "cached": True}

        start_time = time.perf_counter()
        query = dns.message.make_query(domain, record_type)
        try:
            wire_query = query.to_wire()
            response = dns.query.udp(query, self.server, port=self.port, timeout=self.timeout)
            # dns.python's udp returns a Message, which we can convert back to wire
            wire_response = response.to_wire()
        except dns.exception.Timeout as exc:
            raise RuntimeError(f"DNS query timed out contacting {self.server}:{self.port}") from exc
        except OSError as exc:
            raise RuntimeError(f"Network error contacting {self.server}:{self.port}: {exc}") from exc
        
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        parsed = self._parse_response(domain, record_type, response, wire_query, wire_response)
        parsed["elapsed_ms"] = elapsed_ms
        
        if self.enable_cache and parsed.get("answers"):
            self.cache.set(cache_key, parsed)
        return {**parsed, "cached": False}

    def check_dnssec(self, domain: str) -> dict:
        """Analyze DNSSEC status for a domain."""
        results = {
            "is_protected": False,
            "has_ds": False,
            "has_dnskey": False,
            "authenticated_data": False,
            "details": [],
            "records": [],
            "domain": domain,
            "server": self.server
        }
        
        # 1. Check for DS record (indicates the delegation is signed)
        try:
            ds_query = dns.message.make_query(domain, dns.rdatatype.DS)
            response = dns.query.udp(ds_query, self.server, timeout=self.timeout)
            if response.answer:
                results["has_ds"] = True
                results["details"].append(f"Found DS (Delegation Signer) record for '{domain}'")
                for rrset in response.answer:
                    if rrset.rdtype == dns.rdatatype.DS:
                        for rdata in rrset:
                            results["records"].append({"type": "DS", "data": str(rdata)})
        except Exception as e:
            results["details"].append(f"DS check failed: {e}")

        # 2. Check for DNSKEY (public keys used for signing)
        try:
            key_query = dns.message.make_query(domain, dns.rdatatype.DNSKEY)
            response = dns.query.udp(key_query, self.server, timeout=self.timeout)
            if response.answer:
                results["has_dnskey"] = True
                results["details"].append(f"Found DNSKEY records for '{domain}'")
                for rrset in response.answer:
                    if rrset.rdtype == dns.rdatatype.DNSKEY:
                        for rdata in rrset:
                            results["records"].append({"type": "DNSKEY", "data": str(rdata)})
        except Exception as e:
            results["details"].append(f"DNSKEY check failed: {e}")

        # 3. Check for AD flag and RRSIG signatures
        try:
            # Send query with DO (DNSSEC OK) bit set
            query = dns.message.make_query(domain, dns.rdatatype.A, want_dnssec=True)
            response = dns.query.udp(query, self.server, timeout=self.timeout)
            
            # Authenticated Data flag
            if response.flags & dns.flags.AD:
                results["authenticated_data"] = True
                results["details"].append("Authenticated Data (AD) flag is SET (Resolver verified the chain).")
            
            # Search for RRSIG records in any section
            has_sig = False
            for section in [response.answer, response.authority, response.additional]:
                for rrset in section:
                    if rrset.rdtype == dns.rdatatype.RRSIG:
                        has_sig = True
                        for rdata in rrset:
                            results["records"].append({"type": "RRSIG", "data": str(rdata)})
            
            if has_sig:
                results["details"].append("Found RRSIG digital signatures in the response.")
                
            # Determine overall protection status
            if results["has_dnskey"] or results["has_ds"] or has_sig:
                results["is_protected"] = True
            else:
                results["details"].append("No DNSSEC-related records found. Domain is likely not protected.")

        except Exception as e:
            results["details"].append(f"Signature analysis failed: {e}")

        return results

    def _parse_response(
        self,
        domain: str,
        record_type: str,
        response: dns.message.Message,
        wire_query: Optional[bytes] = None,
        wire_response: Optional[bytes] = None,
    ) -> dict:
        rcode_value = response.rcode()
        rcode_text = dns.rcode.to_text(rcode_value)
        answers = self._parse_section(response.answer)
        authority = self._parse_section(response.authority)
        additional = self._parse_section(response.additional)

        questions: List[dict] = []
        for rrset in response.question:
            questions.append(
                {
                    "name": rrset.name.to_text(),
                    "type": dns.rdatatype.to_text(rrset.rdtype),
                    "class": dns.rdataclass.to_text(rrset.rdclass),
                }
            )

        header = {
            "id": response.id,
            "opcode": dns.opcode.to_text(response.opcode()),
            "flags": {
                "qr": bool(response.flags & dns.flags.QR),
                "aa": bool(response.flags & dns.flags.AA),
                "tc": bool(response.flags & dns.flags.TC),
                "rd": bool(response.flags & dns.flags.RD),
                "ra": bool(response.flags & dns.flags.RA),
                "ad": bool(response.flags & dns.flags.AD),
                "cd": bool(response.flags & dns.flags.CD),
            },
            "counts": {
                "qdcount": len(response.question),
                "ancount": len(response.answer),
                "nscount": len(response.authority),
                "arcount": len(response.additional),
            },
            "rcode": rcode_text,
            "rcode_value": rcode_value,
        }

        # Hex-encoded strings for JSON serializability/readability if needed, 
        # but we keep bytes in 'wire_bytes' key if we want raw access, 
        # or just hex hex strings for simplicity in GUI.
        # Let's simple return the bytes (as objects) and let GUI handle display.
        # But wait, bytes don't serialize well to JSON if we ever wanted to save to file.
        # We can store them as hex strings in the dict.
        return {
            "domain": domain,
            "record_type": record_type,
            "server": self.server,
            "port": self.port,
            "rcode": rcode_text,
            "rcode_value": rcode_value,
            "answers": answers,
            "authority": authority,
            "additional": additional,
            "questions": questions,
            "header": header,
            "wire_query": wire_query.hex() if wire_query else None,
            "wire_response": wire_response.hex() if wire_response else None,
        }

    @staticmethod
    def _rdata_to_text(rdata) -> str:
        # dnspython rdata implements __str__ for most types.
        return str(rdata)

    @staticmethod
    def _parse_section(rrsets) -> List[dict]:
        """Parse a list of rrsets into a simpler list of dictionaries."""

        records: List[dict] = []
        for rrset in rrsets:
            rr_type = dns.rdatatype.to_text(rrset.rdtype)
            ttl = getattr(rrset, "ttl", None)
            for rdata in rrset:
                records.append(
                    {
                        "name": rrset.name.to_text(),
                        "type": rr_type,
                        "ttl": ttl,
                        "data": DNSResolver._rdata_to_text(rdata),
                    }
                )
        return records

    def trace(self, domain: str, record_type: str = "A") -> List[dict]:
        """Perform a full recursive trace from Root servers down to Authoritative.

        Returns a list of steps, where each step explains what happened.
        """
        import random

        # Start at a random root server
        root_name = random.choice(list(ROOT_SERVERS.keys()))
        current_server_ip = ROOT_SERVERS[root_name]
        current_server_name = root_name

        steps = []
        max_steps = 15  # Safety break

        # We need a separate iterative resolver for resolving NS names if glue is missing
        # We can just reuse 'self' but we must be careful not to corrupt state if we were tracking it.
        # But here 'resolve' is stateless (except cache), so it is fine.
        
        # However, for the trace, we want to show the path for the *original* domain.
        # If we have to resolve an NS name, that's a side-quest. We might just report "Resolved NS x to IP y".

        target_domain = domain
        
        for i in range(max_steps):
            step_info = {
                "step": i + 1,
                "server_name": current_server_name,
                "server_ip": current_server_ip,
                "status": "querying",
                "latency_ms": 0,
            }

            # 1. Query current server
            # We use rd=0 (recursion desired = 0) to force iterative response
            # But we can't easily modify 'resolve' to do rd=0 without changing its signature.
            # So we will do a manual query here, similar to resolve but with custom flags.
            
            try:
                t0 = time.time()
                query = dns.message.make_query(target_domain, record_type)
                query.flags &= ~dns.flags.RD  # Clear RD bit
                
                response = dns.query.udp(query, current_server_ip, port=53, timeout=self.timeout)
                duration = (time.time() - t0) * 1000
                step_info["latency_ms"] = round(duration, 1)

                rcode = response.rcode()
                step_info["rcode"] = dns.rcode.to_text(rcode)
                
                # Check for answer
                if response.answer:
                    step_info["status"] = "found_answer"
                    record_count = len(response.answer)
                    step_info["details"] = f"Got answer: {record_count} records"
                    
                    # improved detail: list ALL answers if possible, or up to 3
                    answers_found = []
                    for rrset in response.answer:
                        for rdata in rrset:
                             answers_found.append(str(rdata))
                    
                    if answers_found:
                         joined_ans = ", ".join(answers_found)
                         # Truncate if extremely long
                         if len(joined_ans) > 60:
                             joined_ans = joined_ans[:57] + "..."
                         step_info["details"] += f" ({joined_ans})"

                    steps.append(step_info)
                    break
                
                # Check for referral
                if response.authority:
                    # Look for NS records
                    ns_rrset = None
                    for rr in response.authority:
                        if rr.rdtype == dns.rdatatype.NS:
                            ns_rrset = rr
                            break
                    
                    if ns_rrset:
                        # Pick first NS
                        next_ns_name = str(ns_rrset[0])
                        step_info["status"] = "referral"
                        step_info["details"] = f"Referred to {next_ns_name}"
                        steps.append(step_info)

                        # Resolve IP for this NS
                        # Check additional section for glue
                        next_ip = None
                        for rr in response.additional:
                            if rr.name.to_text().rstrip(".") == next_ns_name.rstrip("."):
                                if rr.rdtype == dns.rdatatype.A:
                                    next_ip = str(rr[0])
                                    break
                        
                        if not next_ip:
                            # No glue, must resolve NS name (side recursion)
                            # We can use our own regular resolve with RD=1 (default helper)
                            # to specific public resolver or just standard resolution to find it.
                            # For simulation, let's use 8.8.8.8 to find the NS IP quickly without tracing it too.
                            try:
                                resolver = DNSResolver(server="8.8.8.8")
                                res = resolver.resolve(next_ns_name, "A")
                                if res.get("answers"):
                                    # Parse data from the simplified dict
                                    # answer data format: "1.2.3.4"
                                    # res['answers'] is list of dicts
                                    next_ip = res["answers"][0]["data"]
                            except Exception:
                                pass
                        
                        if next_ip:
                            current_server_name = next_ns_name
                            current_server_ip = next_ip
                            continue
                        else:
                            step_info["status"] = "error"
                            step_info["details"] = "Could not resolve next Name Server IP"
                            break

                # If we are here, we got no answer and no referral useful? 
                # Maybe CNAME?
                # Check rcode
                if rcode != dns.rcode.NOERROR:
                     step_info["status"] = "error" 
                     step_info["details"] = f"Server returned {dns.rcode.to_text(rcode)}"
                     steps.append(step_info)
                     break
                
                steps.append(step_info)
                # If dead end
                break

            except Exception as e:
                step_info["status"] = "exception"
                step_info["details"] = str(e)
                steps.append(step_info)
                break
                
        return steps



def format_result(result: dict) -> str:
    lines = []
    cached_note = " (from cache)" if result.get("cached") else ""
    lines.append(
        f"Resolved {result['domain']} ({result['record_type']}) via {result['server']}:{result['port']}{cached_note}"
    )
    lines.append(f"Response code: {result['rcode']} ({result['rcode_value']})")

    answers = result.get("answers", [])
    header = result.get("header") or {}

    # Header / flags section
    if header:
        lines.append("")
        lines.append("---- DNS Header ----")
        lines.append(f"ID: {header.get('id')}  OPCODE: {header.get('opcode')}")
        counts = header.get("counts", {})
        lines.append(
            "Counts - QD: {qd}  AN: {an}  NS: {ns}  AR: {ar}".format(
                qd=counts.get("qdcount", 0),
                an=counts.get("ancount", 0),
                ns=counts.get("nscount", 0),
                ar=counts.get("arcount", 0),
            )
        )
        flags = header.get("flags", {})
        flag_line = "Flags - " + ", ".join(f"{name.upper()}={int(bool(val))}" for name, val in flags.items())
        lines.append(flag_line)

    # Question section
    questions = result.get("questions", [])
    if questions:
        lines.append("")
        lines.append("---- Question Section ----")
        for q in questions:
            lines.append(f"- {q['name']}  TYPE: {q['type']}  CLASS: {q['class']}")

    # Answer / authority / additional sections
    if not answers:
        lines.append("")
        lines.append("No answers returned.")
    else:
        lines.append("")
        lines.append("---- Answer Section ----")
        for answer in answers:
            ttl = answer.get("ttl", "-")
            lines.append(f"- {answer['type']} {answer['data']} (TTL: {ttl}, Name: {answer['name']})")

    authority = result.get("authority", [])
    if authority:
        lines.append("")
        lines.append("---- Authority Section ----")
        for rr in authority:
            ttl = rr.get("ttl", "-")
            lines.append(f"- {rr['type']} {rr['data']} (TTL: {ttl}, Name: {rr['name']})")

    additional = result.get("additional", [])
    if additional:
        lines.append("")
        lines.append("---- Additional Section ----")
        for rr in additional:
            ttl = rr.get("ttl", "-")
            lines.append(f"- {rr['type']} {rr['data']} (TTL: {ttl}, Name: {rr['name']})")

    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Simplified DNS Resolver Simulation using Python")
    parser.add_argument("domain", help="Domain name to resolve (e.g., example.com)")
    parser.add_argument(
        "-t",
        "--type",
        default="A",
        help="DNS record type to query (A, AAAA, CNAME, MX, TXT, etc.). Default: A",
    )
    parser.add_argument("-s", "--server", default="8.8.8.8", help="DNS server to query. Default: 8.8.8.8")
    parser.add_argument("-p", "--port", default=53, type=int, help="DNS server port. Default: 53")
    parser.add_argument("--timeout", default=3.0, type=float, help="UDP timeout in seconds. Default: 3.0")
    parser.add_argument("--cache-ttl", default=300, type=int, help="Cache TTL in seconds. Default: 300")
    parser.add_argument("--no-cache", action="store_true", help="Disable caching for this run.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    resolver = DNSResolver(
        server=args.server,
        port=args.port,
        timeout=args.timeout,
        enable_cache=not args.no_cache,
        cache_ttl=args.cache_ttl,
    )

    try:
        result = resolver.resolve(args.domain, args.type)
    except RuntimeError as exc:
        print(f"Error: {exc}")
        return

    print(format_result(result))


if __name__ == "__main__":
    main()
