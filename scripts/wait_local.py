"""Wait until the local quickstart chain's RPC and friendbot answer (used by `make local-up`)."""

import json
import sys
import time
import urllib.error
import urllib.request

RPC = "http://localhost:8000/rpc"
FRIENDBOT = "http://localhost:8000/friendbot"


def rpc_healthy() -> bool:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getHealth"}).encode()
    req = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
            return json.load(r).get("result", {}).get("status") == "healthy"
    except Exception:
        return False


def friendbot_up() -> bool:
    try:
        with urllib.request.urlopen(FRIENDBOT, timeout=5):  # noqa: S310
            return True
    except urllib.error.HTTPError as exc:
        return exc.code == 400  # answers 400 without ?addr= once it is running
    except Exception:
        return False


for _ in range(120):
    if rpc_healthy() and friendbot_up():
        print("local chain ready")
        sys.exit(0)
    time.sleep(2)
print("local chain not ready after 4 minutes")
sys.exit(1)
