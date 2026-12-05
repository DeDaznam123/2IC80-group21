import logging
import sys
from flask import Flask, request, jsonify, make_response

app = Flask(__name__)

logging.basicConfig(
    stream=sys.stdout,
    level=logging.INFO,
    format="[WEB-APP] %(asctime)s %(message)s",
)


@app.route("/exchange", methods=["GET", "POST"])
def exchange():
    client_ip = request.headers.get("X-Real-IP", request.remote_addr)
    proto = request.headers.get("X-Forwarded-Proto", request.scheme)

    if request.method == "GET":
        app.logger.info(f"Connection from {client_ip} via {proto.upper()} -> requesting secret text")
        resp = make_response("Please send your secret text\n", 200)
        resp.headers["Connection"] = "close"
        return resp

    secret_text = request.form.get("secret_text", "")
    app.logger.info(f"Received from {client_ip} via {proto.upper()} -> secret_text='{secret_text}'")

    resp = make_response(
        jsonify({"status": "received", "protocol": proto}),
        200,
    )
    resp.headers["Connection"] = "close"
    return resp
