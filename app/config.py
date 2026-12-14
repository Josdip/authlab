import os
from urllib.parse import urlsplit

ORIGIN = os.environ.get("AUTHLAB_ORIGIN", "http://localhost:8000")
origin = urlsplit(ORIGIN)
RP_ID = origin.hostname
SECURE_COOKIE = origin.scheme == "https"
if (
    not RP_ID
    or ORIGIN != f"{origin.scheme}://{origin.netloc}"
    or origin.username is not None
    or (not SECURE_COOKIE and (origin.scheme != "http" or RP_ID != "localhost"))
):
    raise RuntimeError("AUTHLAB_ORIGIN must be an HTTPS origin or HTTP localhost")
