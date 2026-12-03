"""HTTPS transport: TLS verification on, bank CA bundle, bounded retries.

Rules
- TLS verification is always on. --ca-bundle points at the bank's CA file.
  --insecure exists only as a loud, non-default fallback.
- No retry on 401/403 (avoids account lockout); 4xx never retried.
  Only connection errors, timeouts and 502/503/504 are retried, a few times.
- Redirects to another host are refused, so a session cookie or token is
  never forwarded off the portal.
"""
from __future__ import annotations

import http.cookiejar
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .security import warn_loud

RETRY_STATUS = (502, 503, 504)


class HttpError(Exception):
    def __init__(self, message, status=None):
        Exception.__init__(self, message)
        self.status = status


class AuthError(HttpError):
    """401/403: credentials rejected or session expired. Never retried."""


class Response(object):
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def text(self):
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        t = self.text().lstrip("﻿")
        try:
            return json.loads(t)
        except ValueError:
            hint = " (looks like an HTML/SSO page - session may have expired)" \
                if "<html" in t[:500].lower() else ""
            raise HttpError("response is not JSON%s" % hint, self.status)


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        if (old.scheme, old.hostname, old.port) != (new.scheme, new.hostname, new.port):
            raise HttpError("refused redirect to another host (%s)" % new.hostname, code)
        return urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)


def make_ssl_context(ca_bundle="", insecure=False):
    if insecure:
        warn_loud("--insecure: TLS certificate checks are OFF. Anyone on the "
                  "network path can read your password and session. Use "
                  "--ca-bundle with the bank's CA file instead.")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


class Transport(object):
    """One per portal: owns the cookie jar (the session)."""

    def __init__(self, ca_bundle="", insecure=False, timeout=30, retries=2,
                 backoff=1.5, opener=None, sleep=time.sleep):
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.insecure = insecure
        self._sleep = sleep
        self.jar = http.cookiejar.CookieJar()
        if opener is None:
            ctx = make_ssl_context(ca_bundle, insecure)
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(self.jar),
                urllib.request.HTTPSHandler(context=ctx),
                _SameHostRedirect())
        self.opener = opener

    def request(self, method, url, headers=None, data=None, timeout=None,
                retry=True, stream_to=None, max_bytes=None):
        """Return Response. With stream_to (a binary file), the body is
        written there in chunks (max_bytes enforced) and Response.body is b""."""
        attempts = 1 + (self.retries if retry else 0)
        last = None
        for n in range(attempts):
            if stream_to is not None:            # a retried download starts from zero
                stream_to.seek(0)
                stream_to.truncate()
            req = urllib.request.Request(url, data=data, headers=dict(headers or {}),
                                         method=method)
            try:
                with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                    status = getattr(resp, "status", None) or resp.getcode()
                    if stream_to is not None:
                        total = 0
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if max_bytes and total > max_bytes:
                                raise HttpError("download larger than %d MB limit"
                                                % (max_bytes // (1024 * 1024)), status)
                            stream_to.write(chunk)
                        return Response(status, dict(resp.headers or {}), b"")
                    body = resp.read()
                    return Response(status, dict(resp.headers or {}), body)
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise AuthError("HTTP %d: credentials rejected or session expired"
                                    % e.code, e.code)
                if e.code in RETRY_STATUS and n + 1 < attempts:
                    last = e
                    self._sleep(self.backoff * (n + 1))
                    continue
                raise HttpError("HTTP %d" % e.code, e.code)
            except HttpError:
                raise
            except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
                reason = getattr(e, "reason", e)
                if isinstance(reason, ssl.SSLError):
                    raise HttpError("TLS error: %s (use --ca-bundle with the bank CA file)"
                                    % reason)
                last = e
                if n + 1 < attempts:
                    self._sleep(self.backoff * (n + 1))
                    continue
                raise HttpError("connection failed: %s" % reason)
        raise HttpError("request failed: %s" % last)
