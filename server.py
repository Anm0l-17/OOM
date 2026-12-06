"""Run: python3 server.py  ->  http://127.0.0.1:8000"""
import json
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from engine import ThreatAnalyzer
from samples import SAMPLES

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
analyzer = ThreatAnalyzer()
OCR = Path(__file__).parent / "ocr"
PAGE = (Path(__file__).parent / "index.html").read_text()


class Handler(BaseHTTPRequestHandler):
    timeout = 5  # drop stalled clients
    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/api/samples":
            self._send(200, json.dumps(SAMPLES))
        elif self.path == "/api/history":
            self._send(200, json.dumps(analyzer.history[-10:][::-1]))
        else:
            self._send(404, "{}")

    def _ocr(self):
        n = int(self.headers.get("Content-Length", 0))
        if not 0 < n <= 10_000_000:
            return self._send(400, json.dumps({"error": "Image missing or over 10 MB"}))
        data = self.rfile.read(n)
        if not OCR.exists():  # shortcut: compiled on first use, needs macOS + swiftc
            subprocess.run(["swiftc", "-O", str(OCR) + ".swift", "-o", str(OCR)], check=True, timeout=120)
        with tempfile.NamedTemporaryFile(suffix=".img") as f:
            f.write(data); f.flush()
            out = subprocess.run([str(OCR), f.name], capture_output=True, text=True, timeout=30)
        if out.returncode or not out.stdout.strip():
            return self._send(422, json.dumps({"error": "No readable text found in that image"}))
        self._send(200, json.dumps({"text": out.stdout.strip()}))

    def do_POST(self):
        if self.path == "/api/ocr":
            try:
                return self._ocr()
            except ValueError:
                return self._send(400, json.dumps({"error": "Bad request"}))
            except Exception as ex:
                return self._send(500, json.dumps({"error": f"Screenshot reading is unavailable: {ex}"}))
        if self.path != "/api/analyze":
            return self._send(404, "{}")
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            raw = body.get("email", "") if isinstance(body, dict) else ""
            if not isinstance(raw, str) or not raw.strip():
                return self._send(400, json.dumps({"error": "Paste an email first"}))
            self._send(200, json.dumps(analyzer.analyze(raw).to_dict()))
        except (ValueError, UnicodeDecodeError):
            self._send(400, json.dumps({"error": "Bad request"}))
        except Exception as ex:
            self._send(500, json.dumps({"error": f"Could not analyze: {ex}"}))


if __name__ == "__main__":
    print(f"Open http://127.0.0.1:{PORT}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
