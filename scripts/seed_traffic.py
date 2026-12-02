import json
import os
import re
from urllib.request import Request, urlopen


def chat(message, session_id=None):
    url = os.getenv("HELPDESK_URL", "http://localhost:8000").rstrip("/")
    request = Request(f"{url}/chat", method="POST",
                      headers={"Content-Type": "application/json"},
                      data=json.dumps({"message": message, "session_id": session_id}).encode())
    with urlopen(request, timeout=10) as response:
        return json.load(response)


if __name__ == "__main__":
    for message in (
        "I received a suspicious email.",
        "I approved an unexpected MFA prompt.",
        "I lost my work laptop; time: yesterday afternoon; asset: LT-104.",
    ):
        draft = chat(message)
        confirmation = re.search(r"^confirm [a-f0-9-]+ [0-9]+$", draft["response"], re.M)
        if confirmation is None:
            raise RuntimeError("Expected a confirmation command in the draft response")
        print(chat(confirmation[0], draft["session_id"])["response"].splitlines()[-1])
