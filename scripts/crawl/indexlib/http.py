"""The crawler's only HTTP transport, including pacing and deadline handling."""

import email.utils
import logging
import json
import time
from collections import deque
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

# Maven Central, Google Maven and GitHub raw files are served from CDNs that tolerate a faster per-host pace.
CDN_HOSTS = {"dl.google.com", "maven.google.com", "repo1.maven.org", "repo.maven.apache.org", "raw.githubusercontent.com"}
CDN_INTERVAL = 0.1
USER_AGENT = "blocker-catalog (+https://github.com/lihenggui/blocker-catalog)"


class DeadlineReached(Exception):
    """Work remains on disk and can be resumed by the next invocation."""


class DownloadTooLarge(ValueError):
    def __init__(self, url, limit):
        super().__init__(f"Response exceeds {limit} bytes: {url}")


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes

    def __post_init__(self):
        self.headers = {k.lower(): v for k, v in self.headers.items()}

    def json(self):
        return json.loads(self.body)


def retry_delay(headers, attempt, now):
    """Retry-After may be either seconds or an HTTP date."""
    headers = {k.lower(): v for k, v in headers.items()}
    value = headers.get("retry-after")
    if value is not None:
        try:
            return max(0.0, float(value))
        except ValueError:
            try:
                return max(0.0, email.utils.parsedate_to_datetime(value).timestamp() - now)
            except (TypeError, ValueError, OverflowError):
                pass
    return float(2 ** attempt)


class DisallowedUrlError(ValueError):
    """Raised when a restricted HTTP client is asked to fetch a disallowed URL or redirect."""


class _AllowlistedRedirectHandler(HTTPRedirectHandler):
    def __init__(self, allowed_hosts, max_redirects=5):
        self._allowed_hosts = allowed_hosts
        self._max_redirects = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        _check_allowed_url(target, self._allowed_hosts)
        count = getattr(req, "_redirect_count", 0) + 1
        if count > self._max_redirects:
            raise DisallowedUrlError(f"Too many redirects: {target}")
        next_req = super().redirect_request(req, fp, code, msg, headers, target)
        if next_req is not None:
            next_req._redirect_count = count
        return next_req


def _check_allowed_url(url, allowed_hosts):
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in allowed_hosts:
        raise DisallowedUrlError(f"Disallowed URL for restricted fetch: {url}")


class HttpClient:
    def __init__(self, *, deadline=None, interval=0.5, token=None,
                 clock=time.monotonic, wall=time.time, sleep=time.sleep, transport=None,
                 allowed_hosts=None, total_limit=None):
        self.deadline = deadline
        self.interval = interval
        self.token = token
        self.clock, self.wall, self.sleep = clock, wall, sleep
        self.transport = transport or self._request
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts is not None else None
        self.total_limit = total_limit
        self.total_bytes = 0
        self.last_host = {}
        self.search_times = deque()
        self.budgets = {}

    def check(self):
        if self.deadline is not None and self.clock() >= self.deadline:
            raise DeadlineReached()

    def pause(self, seconds):
        self.check()
        if self.deadline is not None and self.clock() + seconds >= self.deadline:
            raise DeadlineReached()
        if seconds > 0:
            self.sleep(seconds)
        self.check()

    def _pace(self, host, search):
        now = self.clock()
        interval = min(self.interval, CDN_INTERVAL) if host in CDN_HOSTS else self.interval
        self.pause(max(0.0, self.last_host.get(host, -float("inf")) + interval - now))
        resource = "search" if search else "core"
        if host == "api.github.com":
            remaining, reset = self.budgets.get(resource, (1, 0))
            if remaining == 0:
                self.pause(max(0.0, reset - self.wall()) + 1)
        if search:
            now = self.clock()
            while self.search_times and now - self.search_times[0] >= 60:
                self.search_times.popleft()
            if len(self.search_times) >= 10:
                self.pause(max(0.0, self.search_times[0] + 60 - now))
            self.search_times.append(self.clock())
        self.last_host[host] = self.clock()

    def get(self, url, *, headers=None, search=False, limit=16 * 1024 * 1024):
        if self.allowed_hosts is not None:
            _check_allowed_url(url, self.allowed_hosts)
        host = urlsplit(url).hostname
        request_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        request_headers.update(headers or {})
        # Never send a GitHub token to repository hosts or raw.githubusercontent.com.
        if self.token and host == "api.github.com":
            request_headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(5):
            self.check()
            attempt_limit = limit
            if self.total_limit is not None:
                remaining_budget = self.total_limit - self.total_bytes
                if remaining_budget <= 0:
                    raise DownloadTooLarge(url, self.total_limit)
                attempt_limit = min(limit, remaining_budget)
            self._pace(host, search)
            timeout = 30.0
            if self.deadline is not None:
                timeout = min(timeout, max(0.001, self.deadline - self.clock()))
            try:
                response = self.transport(url, request_headers, attempt_limit, timeout)
            except (TimeoutError, URLError) as exc:
                if isinstance(exc, URLError) and not isinstance(exc.reason, TimeoutError):
                    raise
                # A timeout clipped by the stage deadline means the budget ran out, not that the host failed.
                if self.deadline is not None and self.clock() + 1 >= self.deadline:
                    raise DeadlineReached() from exc
                if attempt == 4:
                    raise
                self.pause(retry_delay({}, attempt, self.wall()))
                continue
            if len(response.body) > attempt_limit:
                raise DownloadTooLarge(url, attempt_limit)
            self.total_bytes += len(response.body)
            if self.total_limit is not None and self.total_bytes > self.total_limit:
                raise DownloadTooLarge(url, self.total_limit)
            if host == "api.github.com":
                resource = "search" if search else "core"
                try:
                    self.budgets[resource] = (
                        int(response.headers["x-ratelimit-remaining"]),
                        float(response.headers["x-ratelimit-reset"]),
                    )
                except (KeyError, ValueError):
                    pass
            secondary = response.status == 403 and (
                "retry-after" in response.headers
                or b"rate limit" in response.body.lower()
                or response.headers.get("x-ratelimit-remaining") == "0"
            )
            if response.status == 429 or 500 <= response.status < 600 or secondary:
                if attempt == 4:
                    raise OSError(f"HTTP {response.status}: {url}")
                delay = retry_delay(response.headers, attempt, self.wall())
                if host == "api.github.com" and (response.status == 429 or secondary) and "retry-after" not in response.headers:
                    # GitHub's secondary limits clear after about a minute; short exponential waits just burn retries.
                    delay = max(delay, 60.0 * (attempt + 1))
                if response.headers.get("x-ratelimit-remaining") == "0":
                    delay = max(delay, float(response.headers.get("x-ratelimit-reset", 0)) - self.wall() + 1)
                self.pause(delay)
                continue
            return response
        raise AssertionError("unreachable")

    def _request(self, url, headers, limit, timeout):
        req = Request(url, headers=headers)
        try:
            if self.allowed_hosts is not None:
                opener = build_opener(_AllowlistedRedirectHandler(self.allowed_hosts))
                stream = opener.open(req, timeout=timeout)
            else:
                stream = urlopen(req, timeout=timeout)
        except HTTPError as exc:
            stream = exc
        with stream:
            length = stream.headers.get("Content-Length")
            if length and int(length) > limit:
                raise DownloadTooLarge(url, limit)
            body = bytearray()
            while True:
                self.check()
                chunk = stream.read(min(65536, limit + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > limit:
                    raise DownloadTooLarge(url, limit)
            return Response(stream.code, dict(stream.headers), bytes(body))


def within_share(client, seconds, stage, label):
    """Run stage() with at most `seconds` of the client's budget; False if that share ran out first."""
    original = client.deadline
    share = client.clock() + seconds
    client.deadline = min(original, share) if original is not None else share
    try:
        return stage()
    except DeadlineReached:
        if original is not None and original <= share:
            raise
        logging.getLogger(__name__).info("%s budget reached; continuing other stages with it unfinished", label)
        return False
    finally:
        client.deadline = original
