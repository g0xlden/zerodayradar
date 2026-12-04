import argparse
import html
import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from config import ROOT, Settings

URL = re.compile(r"(?i)(?:\b[a-z][a-z0-9+.-]*://|(?<![:\w])//)[^\s<>\x22\x27\])]+")
DEFANGED_URL = re.compile(r"(?i)\bhxxps?(?:\[:\]|:)//")
DOMAIN = re.compile(
    r"(?<![\w-])(?:[^\W_](?:[\w-]*[^\W_])?(?:\.|\[\.\]|\(\.\)))+"
    r"(?:[^\W\d_]{2,}|xn--[\w-]+)(?![\w-])",
    re.I,
)
PROSE_PRODUCT_NAMES = {"ASP.NET", "Node.js", "Vue.js"}
URL_SUFFIX = re.compile(r"[/#?]|:\d")
THN_ARTICLE = re.compile(r"/\d{4}/\d{2}/[a-z0-9-]+\.html", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w]|\.[0-9])")
IPV6 = re.compile(r"(?i)(?<![\w:])(?=[a-f0-9:.]*:[a-f0-9:.]*:)[a-f0-9:.]+(?![\w:])")
HEX_HASH = re.compile(
    r"\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{56}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})\b",
    re.I,
)
ZERO_WIDTH = re.compile(r"[\u200b-\u200d\ufeff]")
NEWS_COVER_FIELD = re.compile(r"^image: noticias/noticia-[a-f0-9]{24}\.png\n", re.M)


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
        path = parts.path
        if parts.hostname == "thehackernews.com" and THN_ARTICLE.fullmatch(path):
            path = path.removesuffix(".html")
        tail = path + "?" + parts.query + "#" + parts.fragment
        check_ips(tail)
        if DOMAIN.search(tail):
            raise UnsafeContent("domain inside URL")
        return " "

    text = ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))
    for _ in range(3):
        decoded = html.unescape(unquote(text))
        if decoded == text:
            break
        text = decoded
    if DEFANGED_URL.search(text):
        raise UnsafeContent("defanged URL")
    check_ips(text)
    prose = URL.sub(url, text)
    if HEX_HASH.search(prose):
        raise UnsafeContent("raw IOC hash")
    for match in DOMAIN.finditer(prose):
        if (
            match.group() not in PROSE_PRODUCT_NAMES
            or prose[match.start() - 1:match.start()] == "@"
            or URL_SUFFIX.match(prose, match.end())
        ):
            raise UnsafeContent("bare domain")


def validate_post(text, trusted_hosts):
    if text.startswith("---\n"):
        frontmatter, delimiter, body = text[4:].partition("\n---\n")
        if delimiter and re.search(r"^format: noticia$", frontmatter, re.M):
            frontmatter = NEWS_COVER_FIELD.sub("", frontmatter + "\n", count=1)
            text = "---\n" + frontmatter + "---\n" + body
    validate(text, trusted_hosts)


def main():
    parser = argparse.ArgumentParser(description="Reject public posts with raw IOC-like content.")
    parser.add_argument("--posts", type=type(ROOT), default=ROOT / "src/content/posts")
    args = parser.parse_args()
    posts = list(args.posts.rglob("*.md"))
    failed = False
    for post in sorted(posts):
        try:
            validate_post(post.read_text(encoding="utf-8"), Settings.load().trusted_hosts)
        except UnsafeContent as exc:
            print(f"{post}: blocked ({exc})")
            failed = True
    if not failed:
        print(f"IOC scan: {len(posts)} Markdown post(s) checked")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
