"""Pairs the random values that the clone and the real project hand out.

Both servers answer the same login, but each makes its own session cookie or
token. By comparing the two replies, CloneGate learns "real value A = clone
value B" and swaps A for B in later requests to the clone. This uses only HTTP,
so it does not matter what language or framework the project is built with.
"""
import json
import re
import threading
import zlib
from collections import OrderedDict
from html.parser import HTMLParser
from urllib.parse import quote

# Only random-looking values made of harmless characters may be paired.
# Otherwise an attack string could be swapped for something innocent on its
# way to the clone, and slip past it.
TOKEN = re.compile(r"(?:[A-Za-z0-9._~+-]|%2[BbFf]|%3[AaDd])+={0,2}")
MIN_LEN, MAX_LEN = 16, 4096


def is_token(value):
    return (isinstance(value, str) and MIN_LEN <= len(value) <= MAX_LEN
            and ".." not in value
            # Looks random: has a digit, or mixes upper and lower case.
            and (any(c.isdigit() for c in value)
                 or value.lower() != value != value.upper())
            and TOKEN.fullmatch(value) is not None)


def from_json(value, path=()):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from from_json(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from from_json(v, path + (i,))
    elif is_token(value):
        yield path, value


class FormFields(HTMLParser):
    """Collects hidden inputs and meta tags, where CSRF tokens live."""

    def __init__(self):
        super().__init__()
        self.found, self.counts = [], {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        value = a.get({"input": "value", "meta": "content"}.get(tag, ""))
        if not a.get("name") or value is None:
            return
        key = (tag, a["name"])
        n = self.counts[key] = self.counts.get(key, 0) + 1
        if is_token(value):
            self.found.append((key + (n,), value))


def extract(headers, body, limit):
    """Return {where: token} for one response."""
    found, ctype, encoding = {}, "", ""
    for name, value in headers:
        low = name.lower()
        if low == "set-cookie":
            cookie, _, val = value.split(";")[0].partition("=")
            val = val.strip().strip('"')
            if is_token(val):
                found["cookie", cookie.strip()] = val
        elif "token" in low or low == "authorization":
            val = value.split(" ")[-1]
            if is_token(val):
                found["header", low] = val
        elif low == "content-type":
            ctype = value.lower()
        elif low == "content-encoding":
            encoding = value.lower().strip()
    try:
        if encoding == "gzip":
            body = zlib.decompressobj(31).decompress(body, limit)
        elif encoding not in ("", "identity"):
            return found
        text = body[:limit].decode("utf-8")
        if "json" in ctype:
            found.update((("json",) + p, v) for p, v in from_json(json.loads(text)))
        elif "html" in ctype:
            parser = FormFields()
            parser.feed(text)
            found.update(parser.found)
    except (ValueError, zlib.error, RecursionError):
        pass
    return found


class Pairs:
    def __init__(self, max_pairs=50_000, body_limit=2_000_000):
        self.map, self.lock = OrderedDict(), threading.Lock()
        self.max_pairs, self.body_limit = max_pairs, body_limit

    def learn(self, clone, real):
        """Compare two (status, headers, body) replies to the same request."""
        if clone[0] != real[0] or not 200 <= real[0] < 400:
            return
        clone_found = extract(clone[1], clone[2], self.body_limit)
        real_found = extract(real[1], real[2], self.body_limit)
        with self.lock:
            for where, real_value in real_found.items():
                clone_value = clone_found.get(where)
                if not clone_value or clone_value == real_value:
                    continue
                self._add(real_value, clone_value)
                # Forms send the same value percent-encoded.
                self._add(quote(real_value, safe=""), quote(clone_value, safe=""))
            while len(self.map) > self.max_pairs:
                self.map.popitem(last=False)

    def _add(self, real_value, clone_value):
        self.map[real_value] = clone_value
        self.map.move_to_end(real_value)

    def translate(self, text):
        """Swap known real values for clone values. Returns (text, swaps)."""
        swaps = 0

        def swap(match):
            nonlocal swaps
            value = self.map.get(match.group())
            if value is None:
                return match.group()
            swaps += 1
            return value

        with self.lock:
            return TOKEN.sub(swap, text), swaps
