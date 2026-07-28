"""Service-enumeration-phase tools for cloud, API and web targets.

Methodology alignment: take the surface found in recon and characterise it -
service/version detection, web tech fingerprinting, content and vhost discovery,
parameter and API-route enumeration, vulnerability template scans, CMS/SMB
enumeration and cloud-configuration auditing (ScoutSuite / Prowler style).
One MCP function per tool, plus an ``enumerate_services`` group function.
"""

from __future__ import annotations

from typing import Optional

from ._common import q, run_remote

DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"


def register(mcp) -> None:
    # --- individual tools -------------------------------------------------- #

    @mcp.tool()
    async def enum_nmap_services(target: str, ports: str = "", extra_args: str = "-sV -sC") -> dict:
        """Service / version detection and default-script scan with nmap.

        Args:
            target: Host or IP.
            ports: Optional port spec (e.g. '80,443' or '1-1000'). Empty = nmap defaults.
            extra_args: nmap flags (default '-sV -sC').
        """
        port_flag = f"-p {q(ports)} " if ports else ""
        return await run_remote(
            f"nmap {extra_args} {port_flag}{q(target)}", target=target, timeout=1200
        )

    @mcp.tool()
    async def enum_web_tech(url: str, extra_args: str = "-a 3") -> dict:
        """Fingerprint web technologies (server, framework, CMS) with whatweb.

        Args:
            url: Target URL.
            extra_args: whatweb flags (default aggression level 3).
        """
        return await run_remote(f"whatweb {extra_args} {q(url)}", target=url)

    @mcp.tool()
    async def enum_web_nikto(url: str, extra_args: str = "") -> dict:
        """Scan a web server for common misconfigurations and known issues with nikto.

        Args:
            url: Target URL (http/https).
            extra_args: Extra nikto flags.
        """
        return await run_remote(f"nikto -h {q(url)} {extra_args}", target=url, timeout=1800)

    @mcp.tool()
    async def enum_dir_bruteforce(
        url: str, wordlist: str = DEFAULT_WORDLIST, extra_args: str = "-t 50"
    ) -> dict:
        """Content / directory discovery with feroxbuster.

        Args:
            url: Base URL.
            wordlist: Path to a wordlist on the Kali host.
            extra_args: Extra feroxbuster flags (default 50 threads).
        """
        return await run_remote(
            f"feroxbuster -u {q(url)} -w {q(wordlist)} {extra_args}", target=url, timeout=1800
        )

    @mcp.tool()
    async def enum_vhosts(
        url: str, domain: str, wordlist: str = DEFAULT_WORDLIST, extra_args: str = "-mc all -ac"
    ) -> dict:
        """Virtual-host discovery via Host-header fuzzing with ffuf.

        Args:
            url: Base URL to send requests to.
            domain: Base domain used in the fuzzed Host header (FUZZ.<domain>).
            wordlist: Wordlist of candidate subdomains/vhosts.
            extra_args: Extra ffuf flags.
        """
        header = f"Host: FUZZ.{domain}"
        return await run_remote(
            f"ffuf -u {q(url)} -H {q(header)} -w {q(wordlist)} {extra_args}",
            target=url,
            timeout=1200,
        )

    @mcp.tool()
    async def enum_parameters(url: str, extra_args: str = "") -> dict:
        """Discover hidden HTTP parameters with arjun.

        Args:
            url: Target URL / endpoint.
            extra_args: Extra arjun flags.
        """
        return await run_remote(f"arjun -u {q(url)} {extra_args}", target=url, timeout=900)

    @mcp.tool()
    async def enum_nuclei(
        target: str, templates: str = "", severity: str = "", extra_args: str = "-silent"
    ) -> dict:
        """Run nuclei detection/vulnerability templates against a target.

        Args:
            target: URL or host.
            templates: Optional template path/tag for -t (e.g. 'http/misconfiguration').
            severity: Optional comma list for -severity (info,low,medium,high,critical).
            extra_args: Extra nuclei flags.
        """
        t_flag = f"-t {q(templates)} " if templates else ""
        s_flag = f"-severity {q(severity)} " if severity else ""
        return await run_remote(
            f"nuclei -u {q(target)} {t_flag}{s_flag}{extra_args}", target=target, timeout=1800
        )

    @mcp.tool()
    async def enum_api_routes(
        url: str, wordlist: str = "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt",
        extra_args: str = "-mc all -ac",
    ) -> dict:
        """Brute-force API endpoints/routes with ffuf.

        Args:
            url: Base API URL; 'FUZZ' is appended as the path if not already present.
            wordlist: API endpoint wordlist on the Kali host.
            extra_args: Extra ffuf flags.
        """
        fuzz_url = url if "FUZZ" in url else url.rstrip("/") + "/FUZZ"
        return await run_remote(
            f"ffuf -u {q(fuzz_url)} -w {q(wordlist)} {extra_args}", target=url, timeout=1200
        )

    @mcp.tool()
    async def enum_smb(target: str, extra_args: str = "-A") -> dict:
        """Enumerate SMB shares, users and OS info with enum4linux-ng.

        Args:
            target: Host or IP.
            extra_args: Extra enum4linux-ng flags (default '-A' = all simple checks).
        """
        return await run_remote(f"enum4linux-ng {extra_args} {q(target)}", target=target, timeout=900)

    @mcp.tool()
    async def enum_cms_wordpress(url: str, extra_args: str = "--enumerate vp,vt,u --random-user-agent") -> dict:
        """Enumerate a WordPress site (plugins, themes, users) with wpscan.

        Args:
            url: WordPress site URL.
            extra_args: Extra wpscan flags. Add '--api-token <TOKEN>' for vuln data.
        """
        return await run_remote(f"wpscan --url {q(url)} {extra_args}", target=url, timeout=1200)

    @mcp.tool()
    async def enum_cloud_config(provider: str, extra_args: str = "") -> dict:
        """Audit a cloud account's configuration with ScoutSuite (multi-cloud).

        Requires cloud credentials to be configured on the Kali host (e.g. an
        exported AWS profile, `az login`, or a GCP service-account key).

        Args:
            provider: Cloud provider: aws | azure | gcp | aliyun | oci.
            extra_args: Extra ScoutSuite flags (e.g. '--profile myprofile').
        """
        return await run_remote(
            f"scout {q(provider)} {extra_args}", timeout=2400, enforce_scope=False
        )

    @mcp.tool()
    async def enum_ssl_ciphers(target: str, port: int = 443) -> dict:
        """Deep TLS configuration test (protocols, ciphers, vulns) with testssl.sh.

        Args:
            target: Hostname or IP.
            port: TLS port (default 443).
        """
        return await run_remote(f"testssl.sh {q(target)}:{int(port)}", target=target, timeout=1200)

    # --- group / orchestration function ------------------------------------ #

    @mcp.tool()
    async def enumerate_services(target: str, url: Optional[str] = None) -> dict:
        """Run a standard service-enumeration pass and return each step's result.

        Chains: nmap service scan, and (if a URL is given) web tech fingerprinting,
        a nuclei template scan and content discovery.

        Args:
            target: Host or IP to enumerate services on.
            url: Optional web/API base URL for the web-focused steps.
        """
        steps: dict = {}
        steps["nmap_services"] = await run_remote(
            f"nmap -sV -sC {q(target)}", target=target, timeout=1200
        )
        if url:
            steps["web_tech"] = await run_remote(f"whatweb -a 3 {q(url)}", target=url)
            steps["nuclei"] = await run_remote(
                f"nuclei -u {q(url)} -severity medium,high,critical -silent",
                target=url,
                timeout=1800,
            )
            steps["dir_bruteforce"] = await run_remote(
                f"feroxbuster -u {q(url)} -w {q(DEFAULT_WORDLIST)} -t 50",
                target=url,
                timeout=1800,
            )
        return {"target": target, "url": url, "steps": steps}
