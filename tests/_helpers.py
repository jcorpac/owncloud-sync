from __future__ import annotations

import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent

_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def urlopen_local(url_or_req: str | urllib.request.Request, timeout: float = 5) -> Any:
    """Open a loopback HTTP URL while explicitly bypassing any host/env HTTP proxies."""
    return _LOCAL_OPENER.open(url_or_req, timeout=timeout)


def make_mock_response(
    status_code: int = 207,
    text: str = "",
    *,
    headers: dict[str, str] | None = None,
    chunks: list[bytes] | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = dict(headers or {})
    if status_code >= 400:
        err_resp = requests.Response()
        err_resp.status_code = status_code
        err_resp.reason = "Error"
        resp.raise_for_status.side_effect = requests.HTTPError(
            f"{status_code} Error", response=err_resp
        )
    else:
        resp.raise_for_status.return_value = None
    if chunks is not None:
        resp.iter_content.return_value = iter(chunks)
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


def make_http_error(
    status_code: int,
    reason: str = "Error",
    headers: dict[str, str] | None = None,
    url: str | None = None,
) -> requests.HTTPError:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    if headers:
        resp.headers.update(headers)
    if url:
        resp.url = url
    msg = f"{status_code} {reason}"
    if url:
        msg = f"{msg} for url: {url}"
    return requests.HTTPError(msg, response=resp)


def make_mock_resp(
    status_code: int = 200,
    *,
    headers: dict[str, str] | None = None,
    json_data: dict | None = None,
    text: str = "",
    reason: str = "OK",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.reason = reason
    resp.headers = dict(headers or {})
    resp.text = text
    if json_data is not None:
        resp.json.return_value = json_data
    if status_code >= 400:
        resp.raise_for_status.side_effect = make_http_error(status_code, reason=reason, headers=headers)
    else:
        resp.raise_for_status.return_value = None
    return resp
