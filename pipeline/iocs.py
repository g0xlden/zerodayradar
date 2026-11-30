import argparse
import html
import ipaddress
import re
from urllib.parse import unquote, urlsplit

from config import ROOT, Settings

URL = re.compile(r"(?i)(?:\b[a-z][a-z0-9+.-]*://|(?<![:\w])//)[^\s<>\x22\x27\])]+")
DOMAIN = re.compile(
    r"(?<![\w-])(?:[^\W_](?:[\w-]*[^\W_])?(?:\.|\[\.\]))+"
    r"(?:[^\W\d_]{2,}|xn--[\w-]+)(?![\w-])",
    re.I,
)
PROSE_PRODUCT_NAMES = {"ASP.NET", "Node.js", "Vue.js"}
URL_SUFFIX = re.compile(r"[/#?]|:\d")
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w]|\.[0-9])")
IPV6 = re.compile(r"(?i)(?<![\w:])(?=[a-f0-9:.]*:[a-f0-9:.]*:)[a-f0-9:.]+(?![\w:])")


class UnsafeContent(ValueError):
    pass


def validate(text, trusted_hosts):
    def check_ips(value):
        if IPV4.search(value):
            raise UnsafeContent("IPv4 literal")
        for item in IPV6.finditer(value):
            token = item.group().rstrip(".")
            try:
                ipaddress.IPv6Address(token)
            except ValueError:
                continue
            raise UnsafeContent("IPv6 literal")

    def url(match):
        value = match.group().rstrip(".,;!")
        try:
            parts = urlsplit(value)
            if (
                parts.scheme != "https"
                or parts.hostname not in trusted_hosts
                or parts.username is not None
                or parts.password is not None
                or parts.port is not None
            ):
                raise UnsafeContent("unapproved URL")
        except ValueError as exc:
            raise UnsafeContent("unapproved URL") from exc
        tail = parts.path + "?" + parts.query + "#" + parts.fragment
        check_ips(tail)
        if DOMAIN.search(tail):
            raise UnsafeContent("domain inside URL")
        return " "

    text = html.unescape(unquote(text))
    check_ips(text)
    prose = URL.sub(url, text)
    for match in DOMAIN.finditer(prose):
        if (
            match.group() not in PROSE_PRODUCT_NAMES
            or prose[match.start() - 1:match.start()] == "@"
            or URL_SUFFIX.match(prose, match.end())
        ):
            raise UnsafeContent("bare domain")


def main():
    parser = argparse.ArgumentParser(description="Reject public posts with raw IOC-like content.")
    parser.add_argument("--posts", type=type(ROOT), default=ROOT / "src/content/posts")
    args = parser.parse_args()
    posts = list(args.posts.rglob("*.md"))
    failed = False
    for post in sorted(posts):
        try:
            validate(post.read_text(encoding="utf-8"), Settings.load().trusted_hosts)
        except UnsafeContent as exc:
            print(f"{post}: blocked ({exc})")
            failed = True
    if not failed:
        print(f"IOC scan: {len(posts)} Markdown post(s) checked")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
