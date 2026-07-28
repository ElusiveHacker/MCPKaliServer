"""Reconnaissance-phase tools for cloud, API and web targets.

Methodology alignment: passive/active discovery of the attack surface before
touching services in depth - host discovery, DNS, subdomains, OSINT, cloud asset
discovery, HTTP probing, crawling and TLS metadata. One MCP function per tool,
plus a ``recon_sweep`` group function that chains the common ones.
"""

from __future__ import annotations

import asyncio
from typing import Optional

from ._common import q, run_remote


def register(mcp) -> None:
    # --- individual tools -------------------------------------------------- #

    @mcp.tool()
    async def recon_nmap_discovery(target: str, extra_args: str = "-sn -PE -PS80,443") -> dict:
        """Host discovery / ping sweep with nmap.

        Args:
            target: Host, IP, hostname or CIDR range.
            extra_args: nmap flags (default: ICMP + TCP SYN ping, no port scan).
        """
        return await run_remote(f"nmap {extra_args} {q(target)}", target=target, timeout=600)

    @mcp.tool()
    async def recon_dns_records(domain: str, record_type: str = "ANY") -> dict:
        """Resolve DNS records for a domain with dig.

        Args:
            domain: Domain name to query.
            record_type: DNS record type (A, AAAA, MX, NS, TXT, CNAME, SOA, ANY, ...).
        """
        return await run_remote(
            f"dig +nocmd {q(domain)} {q(record_type)} +noall +answer +stats",
            target=domain,
        )

    @mcp.tool()
    async def recon_dns_enum(domain: str, extra_args: str = "") -> dict:
        """Enumerate DNS (zone transfer attempts, brute force, SRV) with dnsrecon.

        Args:
            domain: Target domain.
            extra_args: Extra dnsrecon flags (e.g. '-t axfr' or '-D wordlist -t brt').
        """
        return await run_remote(f"dnsrecon -d {q(domain)} {extra_args}", target=domain, timeout=600)

    @mcp.tool()
    async def recon_subdomains(domain: str, extra_args: str = "-silent") -> dict:
        """Passive subdomain enumeration with subfinder.

        Args:
            domain: Root domain to enumerate.
            extra_args: Extra subfinder flags (default '-silent').
        """
        return await run_remote(f"subfinder -d {q(domain)} {extra_args}", target=domain, timeout=600)

    @mcp.tool()
    async def recon_whois(target: str) -> dict:
        """WHOIS registration lookup for a domain or IP.

        Args:
            target: Domain name or IP address.
        """
        return await run_remote(f"whois {q(target)}", target=target)

    @mcp.tool()
    async def recon_http_probe(
        target: str, extra_args: str = "-title -tech-detect -status-code -server -silent"
    ) -> dict:
        """Probe a host or URL for live HTTP(S) services and fingerprints with httpx.

        Args:
            target: Hostname or URL (with or without scheme).
            extra_args: Extra httpx flags.
        """
        return await run_remote(f"echo {q(target)} | httpx {extra_args}", target=target)

    @mcp.tool()
    async def recon_web_crawl(url: str, extra_args: str = "-silent -jc -d 3") -> dict:
        """Crawl a web/API endpoint to discover URLs and JS-referenced routes with katana.

        Args:
            url: Base URL to crawl.
            extra_args: Extra katana flags (default: JS crawl, depth 3).
        """
        return await run_remote(f"katana -u {q(url)} {extra_args}", target=url, timeout=600)

    @mcp.tool()
    async def recon_wayback_urls(domain: str, extra_args: str = "") -> dict:
        """Fetch historical/known URLs for a domain from public archives with gau.

        Args:
            domain: Domain to pull known URLs for.
            extra_args: Extra gau flags.
        """
        return await run_remote(f"gau {extra_args} {q(domain)}", target=domain, timeout=600)

    @mcp.tool()
    async def recon_osint(domain: str, sources: str = "crtsh,bing,duckduckgo", extra_args: str = "") -> dict:
        """OSINT harvesting (emails, hosts, subdomains) with theHarvester.

        Args:
            domain: Target domain.
            sources: Comma-separated data sources for theHarvester's -b flag.
            extra_args: Extra theHarvester flags.
        """
        return await run_remote(
            f"theHarvester -d {q(domain)} -b {q(sources)} {extra_args}", target=domain, timeout=600
        )

    @mcp.tool()
    async def recon_cloud_assets(keyword: str, extra_args: str = "") -> dict:
        """Discover exposed cloud assets (S3/Azure/GCP buckets, blobs) with cloud_enum.

        Args:
            keyword: Company / project keyword to mutate into candidate bucket names.
            extra_args: Extra cloud_enum flags (e.g. '-m mutations.txt').
        """
        return await run_remote(f"cloud_enum -k {q(keyword)} {extra_args}", timeout=900, enforce_scope=False)

    @mcp.tool()
    async def recon_ssl_info(target: str, port: int = 443) -> dict:
        """Retrieve TLS certificate and protocol/cipher summary with sslscan.

        Args:
            target: Hostname or IP.
            port: TLS port (default 443).
        """
        return await run_remote(f"sslscan {q(target)}:{int(port)}", target=target)

    # --- group / orchestration function ------------------------------------ #

    @mcp.tool()
    async def recon_sweep(target: str, domain: Optional[str] = None) -> dict:
        """Run a standard reconnaissance sweep and return each step's result.

        Chains: host discovery, DNS records, subdomain enumeration (if a domain is
        given), WHOIS and HTTP probing. Use the individual tools for deeper work.

        Args:
            target: Primary host/IP/CIDR to sweep.
            domain: Optional domain for DNS/subdomain/OSINT steps.
        """
        steps: dict = {}
        steps["nmap_discovery"] = await run_remote(
            f"nmap -sn -PE -PS80,443 {q(target)}", target=target, timeout=600
        )
        steps["whois"] = await run_remote(f"whois {q(target)}", target=target)
        steps["http_probe"] = await run_remote(
            f"echo {q(target)} | httpx -title -tech-detect -status-code -server -silent",
            target=target,
        )
        if domain:
            steps["dns_records"] = await run_remote(
                f"dig +nocmd {q(domain)} ANY +noall +answer", target=domain
            )
            steps["subdomains"] = await run_remote(
                f"subfinder -d {q(domain)} -silent", target=domain, timeout=600
            )
        return {"target": target, "domain": domain, "steps": steps}
