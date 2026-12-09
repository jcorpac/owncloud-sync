from __future__ import annotations

import urllib.request
from typing import Any

_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def urlopen_local(url_or_req: str | urllib.request.Request, timeout: float = 5) -> Any:
    """Open a loopback HTTP URL while explicitly bypassing any host/env HTTP proxies."""
    return _LOCAL_OPENER.open(url_or_req, timeout=timeout)
