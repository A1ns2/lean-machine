"""Runs in a helper container that shares the network of the app, and asks for pages."""

import hashlib
import http.client
import json
import sys
import time


def ask(port, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request("GET", path, headers={"Host": f"localhost:{port}"})
        response = connection.getresponse()
        body = response.read()
        return {"status": response.status, "type": response.getheader("Content-Type", ""), "body": hashlib.sha256(body).hexdigest()}
    finally:
        connection.close()


def wait_and_ask(port, paths, seconds):
    end = time.monotonic() + seconds
    while True:
        try:
            ask(port, paths[0])
            break
        except (OSError, http.client.HTTPException):
            if time.monotonic() > end:
                return None
            time.sleep(0.3)
    answers = {}
    for path in paths:
        try:
            answers[path] = ask(port, path)
        except (OSError, http.client.HTTPException) as error:
            answers[path] = {"status": 0, "type": type(error).__name__, "body": ""}
    return answers


if __name__ == "__main__":
    options = json.loads(sys.argv[1])
    print(json.dumps(wait_and_ask(options["port"], options["paths"], options["seconds"])))
