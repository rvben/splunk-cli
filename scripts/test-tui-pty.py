#!/usr/bin/env python3
"""Exercise the workspace over a Unix pseudo-terminal and a local HTTP fixture."""
import contextlib
import errno
import fcntl
import http.server
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from urllib.parse import parse_qs, urlparse

binary = Path(sys.argv[1]).resolve()
requests = []
state = {"expired": False, "read": 0, "pause_validation": False}
validation_started = threading.Event()
release_validation = threading.Event()
token = "offline-fixture-token"

class Splunk(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        parsed = urlparse(self.path)
        args = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        requests.append(("POST", parsed.path, args))
        assert self.headers["Authorization"] == f"Bearer {token}"
        self.send_json(201, {"sid": "fixture-job"})
    def do_GET(self):
        parsed = urlparse(self.path)
        args = parse_qs(parsed.query)
        requests.append(("GET", parsed.path, args))
        assert self.headers["Authorization"] == f"Bearer {token}"
        if parsed.path.endswith("/current-context"):
            if state["pause_validation"]:
                state["pause_validation"] = False
                validation_started.set()
                assert release_validation.wait(8), "test did not release the login validation"
            self.send_json(200, {"entry": [{"content": {"username": "fixture-user"}}]})
        elif state["expired"]:
            self.send_json(401, {"messages": [{"text": "Fixture session expired"}]})
        elif parsed.path.endswith("/fixture-job"):
            state["read"] += 1
            job = {"isDone": state["read"] > 1, "dispatchState": "DONE" if state["read"] > 1 else "RUNNING", "doneProgress": 0.5, "resultCount": 48}
            self.send_json(200, {"entry": [{"content": job}]})
        elif parsed.path.endswith("/fixture-job/results"):
            offset = int(args["offset"][0])
            rows = [{"host": f"fixture-row-{i}", "status": 0, "_raw": "fixture message"} for i in range(offset, min(offset + 41, 48))]
            self.send_json(200, {"preview": False, "results": rows})
        else:
            self.send_json(404, {})
    def send_json(self, code, value):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(data))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass

@contextlib.contextmanager
def terminal(args, env, cols=112, rows=30):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    before = termios.tcgetattr(master)

    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    proc = subprocess.Popen([binary, *args], stdin=slave, stdout=slave, stderr=slave, env=env, preexec_fn=attach)
    data = bytearray()
    def await_text(needle, start=0):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if needle in data[start:]:
                return len(data)
            if select.select([master], [], [], .1)[0]:
                try:
                    data.extend(os.read(master, 65536))
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
            elif proc.poll() is not None:
                break
        if needle in data[start:]:
            return len(data)
        raise AssertionError(f"missing {needle!r}, exit={proc.poll()}, screen={bytes(data[-2000:])!r}")
    def send(text):
        os.write(master, text)
    def exit_status(code=0):
        deadline = time.monotonic() + 8
        while proc.poll() is None and time.monotonic() < deadline:
            if select.select([master], [], [], .1)[0]:
                try:
                    data.extend(os.read(master, 65536))
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
        assert proc.poll() == code, (proc.returncode, bytes(data[-1600:]))
        assert termios.tcgetattr(master) == before, "terminal mode was not restored"

    try:
        yield send, await_text, exit_status, data
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(slave)
        os.close(master)
        proc.wait(timeout=8)

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Splunk)
threading.Thread(target=server.serve_forever, daemon=True).start()
try:
    with tempfile.TemporaryDirectory() as directory:
        env = {k: v for k, v in os.environ.items() if not k.startswith("SPLUNK_")}
        env.update(SPLUNK_CONFIG=f"{directory}/config.toml", TERM="xterm-256color")
        url = f"http://127.0.0.1:{server.server_port}"
        args = ["--profile", "test"]
        cancel_args = [
            *args, "--url", url, "auth", "login", "--insecure-storage",
            "--method", "password", "--username", "fixture-user",
        ]
        with terminal(cancel_args, env) as (send, wait, done, _):
            wait(b"Splunk password (hidden)")
            send(b"\x03")
            done(130)
        assert not requests
        with terminal([*args, "init", "--insecure-storage"], env) as (send, wait, done, data):
            wait(b"hostname")
            send(f"{url}\r".encode())
            wait(b"Management API [")
            send(b"\r")
            wait(b"Sign-in method")
            send(b"token\r")
            wait(b"Splunk token (hidden)")
            # Paste immediately after seeing the prompt, with a line-feed terminator.
            send(f"{token}\n".encode())
            wait(b"authenticated")
            done()
            assert token.encode() not in data
        assert len(requests) == 1 and requests[-1][1].endswith("/current-context"), requests
        with terminal([*args, "tui"], env) as (send, wait, done, data):
            wait(b"No search job")
            send(b"/")
            wait(b"next field")
            send(b"index=fixture\r")
            send(b"x")
            wait(b"Run this SPL?")
            assert not any(method == "POST" for method, *_ in requests)
            send(b"\r")
            mark = wait(b"fixture-job")
            sent = [params for method, _, params in requests if method == "POST"]
            assert sent == [{"search": ["search index=fixture"], "earliest_time": ["-24h"], "latest_time": ["now"], "exec_mode": ["normal"], "output_mode": ["json"]}], sent
            assert state["read"] == 0, "job should not be polled"
            send(b"r")
            mark = wait(b"RUNNING", mark)
            send(b"r")
            mark = wait(b"fixture-row-0", mark)
            send(b"n")
            mark = wait("41–48 of 48".encode(), mark)
            assert [args["offset"] for method, path, args in requests if path.endswith("/results")] == [["0"], ["40"]]
            state["expired"] = True
            send(b"r")
            mark = wait(b"Sign in to Splunk", mark)
            # Transfer stdin repeatedly. The prompt must accept input as soon as
            # it appears, even with an extra Enter queued in the workspace.
            for _ in range(30):
                send(b"\r\r")
                mark = wait(b"Sign-in method", mark)
                send(b":q\r")
                mark = wait(b"Login canceled", mark)
            send(b"\r")
            mark = wait(b"Sign-in method", mark)
            send(b"token\r")
            mark = wait(b"Keep using the protected plaintext file", mark)
            send(b"y\r")
            mark = wait(b"Splunk token (hidden)", mark)
            state["expired"] = False
            state["pause_validation"] = True
            send(f"{token}\r".encode())
            try:
                assert validation_started.wait(8)
                send(b"q\r")
            finally:
                release_validation.set()
            mark = wait(b"fixture-row-40", mark)
            assert b"index=fixture" in data[mark-3000:]
            send(b"q")
            done()
            assert token.encode() not in data
        assert sum(method == "POST" for method, *_ in requests) == 1, requests
        with terminal(["tui", "--demo"], env, cols=64, rows=20) as (send, wait, done, _):
            wait(b"demo-1842")
            send(b"\r")
            wait(b"Selected record")
            send(b"\x03")
            done(130)
        print("PTY verified: hidden token entry, terminal restoration, one dispatch, manual refresh, "
              "paging, expired-session recovery and cancellation, compact inspection, Ctrl-C")
finally:
    server.shutdown()
