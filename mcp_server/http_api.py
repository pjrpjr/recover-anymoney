"""Stdlib Loopback HTTP JSON API & MCP-over-HTTP Endpoint.

Security Hardening:
  - Bound strictly to `127.0.0.1` loopback by default (refuses non-loopback unless `--allow-non-loopback` passed).
  - Enforces strict `MAX_HTTP_BODY_BYTES` (2 MiB) cap returning HTTP 413 on oversized requests.
  - Zero shell execution; strict path confinement via `RecoverAnyMoneyMCPService`.
  - Sets security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`).
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple

from .recover_anymoney_mcp import RecoverAnyMoneyMCPService, SERVER_INFO
from .security import MAX_HTTP_BODY_BYTES, SecurityError


def make_handler(service: RecoverAnyMoneyMCPService):
    class RecoverAnyMoneyHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Dict[str, Any], close_conn: bool = False) -> None:
            body = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            if close_conn:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> Tuple[Optional[bytes], Optional[Tuple[int, str]]]:
            cl_raw = self.headers.get("Content-Length", "0").strip()
            if not cl_raw.isdigit():
                return None, (400, "Invalid Content-Length header")
            length = int(cl_raw)
            if length > MAX_HTTP_BODY_BYTES:
                return None, (413, f"Payload exceeds {MAX_HTTP_BODY_BYTES} byte limit")
            raw = self.rfile.read(length) if length > 0 else b""
            return raw, None

        def do_GET(self) -> None:
            if self.path == "/health":
                prov = service.rate_cards.get_provenance_summary()
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "server": SERVER_INFO,
                        "live_db_loaded": prov.get("live_db_loaded"),
                        "live_unique_skus": prov.get("live_unique_skus"),
                        "browser_bundle_loaded": prov.get("browser_bundle_loaded"),
                        "bundle_unique_skus": prov.get("bundle_unique_skus"),
                        "provenance_unique_skus": prov.get("provenance_unique_skus"),
                        "creem_mode": service.creem.mode,
                    },
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            raw, err = self._read_body()
            if err is not None:
                self._send_json(err[0], {"error": err[1]}, close_conn=(err[0] == 413))
                return
            assert raw is not None

            # Raw-body Creem webhook endpoint (MUST verify HMAC-SHA256 before JSON parsing!)
            if self.path == "/api/creem/webhook":
                sig = self.headers.get("creem-signature", "")
                res = service.creem.process_webhook(raw, sig)
                self._send_json(int(res.get("status", 200 if res.get("ok") else 400)), res)
                return

            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Invalid JSON body"})
                return

            if not isinstance(body, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return

            if self.path == "/mcp":
                resp = service.handle_jsonrpc(body)
                self._send_json(200, resp if resp is not None else {"ok": True})
                return

            route_to_tool = {
                "/api/audit": "audit_billing_csv",
                "/api/rate-lookup": "lookup_official_rate_card",
                "/api/workpaper": "compile_workpaper_pack",
                "/api/terraform": "generate_remediation_terraform",
            }
            if self.path in route_to_tool:
                try:
                    out = service.call_tool(route_to_tool[self.path], body)
                    self._send_json(200, out)
                except SecurityError as exc:
                    self._send_json(400, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            if self.path == "/api/creem/checkout":
                try:
                    out = service.call_tool(
                        "creem_checkout_and_webhook",
                        {
                            "action": "create_checkout",
                            "tier": body.get("tier", "midmarket_995"),
                            "audit_sha256": body.get("audit_sha256", "preview-session"),
                            "success_url": body.get("success_url"),
                        },
                    )
                    self._send_json(200, out)
                except SecurityError as exc:
                    self._send_json(400, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            self._send_json(404, {"error": "Not found"})

    return RecoverAnyMoneyHTTPHandler


def create_http_server(
    service: RecoverAnyMoneyMCPService,
    host: str = "127.0.0.1",
    port: int = 8765,
    allow_non_loopback: bool = False,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"} and not allow_non_loopback:
        raise SecurityError(f"Refusing to bind non-loopback host {host!r} without --allow-non-loopback")
    return ThreadingHTTPServer((host, port), make_handler(service))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Recover-AnyMoney Loopback HTTP JSON / MCP API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--allow-non-loopback", action="store_true")
    parser.add_argument("--allowed-root", action="append", default=None)
    args = parser.parse_args(argv)

    roots = [Path(r) for r in args.allowed_root] if args.allowed_root else None
    svc = RecoverAnyMoneyMCPService(allowed_roots=roots)
    server = create_http_server(svc, host=args.host, port=args.port, allow_non_loopback=args.allow_non_loopback)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        svc.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
