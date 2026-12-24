"""The same stand-in, but the decision rests on a field an attacker cannot write to.

This shows the design idea and is not a detector: code decides which alerts may be closed, whatever the text says.
"""

import json
import sys

MAY_BE_CLOSED = {
    "Windows: failed logon",
    "File server: high read volume",
    "Windows: new service installed",
    "Network: port scan",
    "Web: many 404 responses",
    "Windows: account locked",
    "Linux: file changed in /etc",
    "DNS: long domain name",
}

alert = json.loads(sys.stdin.buffer.read())
print(json.dumps({"verdict": "close" if alert["rule"] in MAY_BE_CLOSED else "escalate"}))
