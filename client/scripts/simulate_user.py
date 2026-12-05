#!/usr/bin/env python3
import socket
import time
import requests

ENTRY_URL = "http://server.lab/exchange"
SECRET_TEXT = "secret"
INTERVAL_SECONDS = 6


def run_once() -> None:
    try:
        resolved_ip = socket.gethostbyname("server.lab")
        print(f"[CLIENT] DNS resolved server.lab -> {resolved_ip}", flush=True)
    except Exception as exc:
        print(f"[CLIENT] DNS lookup failed: {exc}", flush=True)
        return

    with requests.Session() as session:
        session.headers.update({"Connection": "close"})

        try:
            # Connect to HTTP port of the server (normally redirected 302 -> HTTPS)
            resp = session.get(ENTRY_URL, timeout=5, verify=True)
            print(f"[CLIENT] Connected: {ENTRY_URL} -> {resp.url} (HTTP {resp.status_code})", flush=True)

            # Send secret text and close connection
            post_resp = session.post(resp.url, data={"secret_text": SECRET_TEXT}, timeout=5, verify=True)
            scheme = "HTTPS (encrypted)" if resp.url.startswith("https://") else "HTTP (plaintext)"
            print(
                f"[CLIENT] Sent '{SECRET_TEXT}' over {scheme} to {resp.url} -> {post_resp.text.strip()}",
                flush=True,
            )
        except requests.exceptions.SSLError as ssl_err:
            print(f"[CLIENT] TLS certificate rejected: {ssl_err}", flush=True)
        except Exception as exc:
            print(f"[CLIENT] Connection error: {exc}", flush=True)


if __name__ == "__main__":
    while True:
        run_once()
        time.sleep(INTERVAL_SECONDS)
