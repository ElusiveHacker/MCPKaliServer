"""Command-line entry point for the MCP Kali Server.

Usage:
    mcp-kali-server [--config config.yaml] [--transport stdio|streamable-http]

Transport selection:
    * stdio            -> spoken over stdin/stdout (spawned by an MCP client).
    * streamable-http  -> served over HTTP; add TLS/mTLS via the http.* config.
"""

from __future__ import annotations

import argparse
import logging
import ssl
import sys

from .config import Config, load_config
from .server import build_server


def _configure_logging(verbose: bool) -> None:
    # IMPORTANT: log to stderr - stdout is reserved for the stdio MCP protocol.
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )


def _run_http_with_tls(mcp, cfg: Config) -> None:
    """Serve the streamable-http app under uvicorn with TLS / mTLS."""
    import uvicorn

    app = mcp.streamable_http_app()
    ssl_kwargs: dict = {
        "ssl_certfile": cfg.http.tls_cert,
        "ssl_keyfile": cfg.http.tls_key,
    }
    if cfg.http.mtls_enabled:
        ssl_kwargs["ssl_ca_certs"] = cfg.http.tls_client_ca
        ssl_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED
        logging.getLogger(__name__).info("mTLS enabled: client certificates required")

    uvicorn.run(app, host=cfg.http.host, port=cfg.http.port, log_level="info", **ssl_kwargs)


def main() -> None:
    parser = argparse.ArgumentParser(prog="mcp-kali-server", description=__doc__)
    parser.add_argument("--config", "-c", help="Path to YAML config (or set MCP_KALI_CONFIG)")
    parser.add_argument(
        "--transport", "-t",
        choices=["stdio", "streamable-http"],
        help="Override the configured transport.",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Debug logging")
    args = parser.parse_args()

    _configure_logging(args.verbose)

    try:
        cfg = load_config(args.config)
    except Exception as exc:  # noqa: BLE001 - surface config errors clearly
        logging.getLogger(__name__).error("Configuration error: %s", exc)
        sys.exit(2)

    if args.transport:
        cfg.transport = args.transport

    mcp = build_server(cfg)

    log = logging.getLogger(__name__)
    log.info("Starting %s (transport=%s)", cfg.server_name, cfg.transport)

    if cfg.transport == "streamable-http" and cfg.http.tls_enabled:
        _run_http_with_tls(mcp, cfg)
    else:
        if cfg.transport == "streamable-http":
            log.warning("Serving streamable-http WITHOUT TLS on %s:%s", cfg.http.host, cfg.http.port)
        mcp.run(transport=cfg.transport)


if __name__ == "__main__":
    main()
