import json
import urllib.error
import urllib.request

API_URL = "http://127.0.0.1:8000/api/v1/ingest"
TOKEN_PATH = "/etc/aegis/agent.token"


def load_token(path: str = TOKEN_PATH) -> str:
    with open(path) as f:
        return f.read().strip()              # strip() removes the trailing newline


def send_event(event: dict, token: str, url: str = API_URL) -> int | None:
    body = json.dumps(event).encode()        # dict → JSON text → bytes (HTTP sends bytes)
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",             # tell the API the body is JSON
            "Authorization": f"Bearer {token}",            # the bearer header, built from token
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status           # 202 on success
    except urllib.error.HTTPError as e:      # the API answered with 4xx/5xx (e.g. 401, 422)
        print(f"API rejected event: {e.code}")
        return e.code
    except urllib.error.URLError as e:       # couldn't reach the API at all (down, wrong port)
        print(f"API unreachable: {e.reason}")
        return None