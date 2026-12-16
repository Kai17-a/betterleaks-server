"""HTTP API for the PII analyzer, compatible with presidio-analyzer's REST API.

POST /analyze  {"text": str, "language": "ja", "entities": [str]?,
                "score_threshold": float?}
            -> [{"entity_type": str, "start": int, "end": int, "score": float}]
               start and end are code point offsets, end exclusive.
GET  /health   -> {"status": "ok"}
GET  /supportedentities -> [str]

PII_CUSTOM_RECOGNIZERS names a YAML file of extra pattern recognizers (see
.custom), read once at startup; an unreadable or invalid file stops the
service.

Request text is never logged. An analysis that cannot start or end within
PII_ANALYZE_TIMEOUT_SECONDS of the request, or that finds PII_MAX_WAITING
analyses already waiting, gets 503.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .custom import ConfigError, load_custom_recognizers
from .engine import DEFAULT_MAX_WAITING, LANGUAGE, Busy, DeadlineExceeded, PiiAnalyzer, build_analyzer

DEFAULT_ADDR = "0.0.0.0"
DEFAULT_PORT = 3000
# betterleaks-server accepts up to 1 MiB, and JSON escaping can grow control
# characters sixfold.
DEFAULT_MAX_BODY_BYTES = 16 << 20
DEFAULT_SCORE_THRESHOLD = 0.4
# betterleaks-server gives up after 30 s by default (-scan-timeout).
DEFAULT_ANALYZE_TIMEOUT_SECONDS = 30.0

log = logging.getLogger("pii_service")


class BadRequest(Exception):
    pass


def parse_analyze_request(body: bytes, supported: set[str], default_threshold: float):
    try:
        req = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise BadRequest("invalid JSON request body") from None
    if not isinstance(req, dict):
        raise BadRequest("request body must be a JSON object")
    text = req.get("text")
    if not isinstance(text, str):
        raise BadRequest("text must be a string")
    language = req.get("language", LANGUAGE)
    if language != LANGUAGE:
        raise BadRequest(f"language must be {LANGUAGE!r}")
    entities = req.get("entities")
    if entities is not None:
        if not isinstance(entities, list) or not all(isinstance(e, str) for e in entities):
            raise BadRequest("entities must be an array of strings")
        unknown = sorted(set(entities) - supported)
        if unknown:
            raise BadRequest("unsupported entities: " + ", ".join(unknown))
    threshold = req.get("score_threshold", default_threshold)
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
        raise BadRequest("score_threshold must be a number between 0 and 1")
    return text, entities, float(threshold)


def make_handler(analyzer: PiiAnalyzer, max_body_bytes: int, default_threshold: float, timeout: float):
    supported = set(analyzer.supported_entities)

    class Handler(BaseHTTPRequestHandler):
        server_version = "pii-service"
        sys_version = ""

        def do_GET(self):
            if self.path == "/health":
                self._json(HTTPStatus.OK, {"status": "ok"})
            elif self.path == "/supportedentities":
                self._json(HTTPStatus.OK, sorted(supported))
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self):
            if self.path != "/analyze":
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            deadline = time.monotonic() + timeout
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._json(HTTPStatus.LENGTH_REQUIRED, {"error": "Content-Length required"})
                return
            if length < 0 or length > max_body_bytes:
                self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request body too large"})
                self.close_connection = True
                return
            body = self.rfile.read(length)
            try:
                text, entities, threshold = parse_analyze_request(body, supported, default_threshold)
            except BadRequest as e:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(e)})
                return
            try:
                results = analyzer.analyze(text, entities, threshold, deadline=deadline)
            except Busy:
                self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "too many analyses waiting"})
                return
            except DeadlineExceeded:
                self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "analysis timed out"})
                return
            except Exception as e:  # noqa: BLE001 - report, never leak text
                log.error("analysis failed: %s", type(e).__name__)
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "analysis failed"})
                return
            self._json(
                HTTPStatus.OK,
                [
                    {"entity_type": r.entity_type, "start": r.start, "end": r.end, "score": r.score}
                    for r in results
                ],
            )

        def _json(self, status, value):
            data = json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):  # noqa: A002 - stdlib signature
            # Method, path and status only.
            log.info("%s %s", self.address_string(), format % args)

    return Handler


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    addr = os.environ.get("PII_SERVICE_ADDR", DEFAULT_ADDR)
    port = int(os.environ.get("PII_SERVICE_PORT", DEFAULT_PORT))
    max_body = int(os.environ.get("PII_SERVICE_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES))
    threshold = float(os.environ.get("PII_SCORE_THRESHOLD", DEFAULT_SCORE_THRESHOLD))
    timeout = float(os.environ.get("PII_ANALYZE_TIMEOUT_SECONDS", DEFAULT_ANALYZE_TIMEOUT_SECONDS))
    max_waiting = int(os.environ.get("PII_MAX_WAITING", DEFAULT_MAX_WAITING))

    custom_path = os.environ.get("PII_CUSTOM_RECOGNIZERS", "")

    try:
        custom = load_custom_recognizers(custom_path) if custom_path else []
        log.info("loading model")
        analyzer = PiiAnalyzer(build_analyzer(custom), max_waiting=max_waiting)
    except ConfigError as e:
        log.error("custom recognizers: %s", e)
        sys.exit(1)
    if custom:
        log.info(
            "custom recognizers from %s: %s",
            custom_path,
            ", ".join(e for r in custom for e in r.supported_entities),
        )
    # Warm up so the first request does not pay for lazy initialization.
    analyzer.analyze("山田太郎です。")
    httpd = ThreadingHTTPServer((addr, port), make_handler(analyzer, max_body, threshold, timeout))
    log.info("listening on %s:%d", addr, port)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
