import json
import os
import re
from collections import Counter
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen

import yaml

from generator import FORMATS

LATAM = set("AR BO BR CL CO CR CU DO EC SV GF GT HT HN MX NI PA PY PE PR UY VE".split())
NO_DATA = "sin datos"


class GoatCounter:
    def __init__(self, site, token):
        if not re.fullmatch(r"[a-z0-9-]+", site):
            raise ValueError("Invalid GoatCounter site code")
        self.base = f"https://{site}.goatcounter.com/api/v0/stats/"
        self.token = token

    def get(self, endpoint, start, end, **params):
        query = urlencode(
            {"start": f"{start}T00:00:00Z", "end": f"{end}T23:59:59Z", **params},
            doseq=True,
        )
        request = Request(
            f"{self.base}{endpoint}?{query}", headers={"Authorization": f"Bearer {self.token}"}
        )
        with urlopen(request, timeout=10) as reply:
            return json.load(reply)

    def stats(self, endpoint, start, end):
        offset = 0
        while True:
            page = self.get(endpoint, start, end, limit=100, offset=offset)
            batch = page["stats"] or []
            yield from batch
            if not page["more"]:
                break
            if not batch:
                raise ValueError("Invalid GoatCounter page")
            offset += len(batch)

    def metrics(self, start, end, posts):
        post_counts = {}
        by_format = Counter()
        paths = list(posts)
        for offset in range(0, len(paths), 20):
            batch = paths[offset:offset + 20]
            result = self.get("hits", start, end, path_by_name="true", limit=20,
                              include_paths=batch)
            found = {item["path"]: item["count"] for item in result["hits"] or []}
            for path in batch:
                slug, kind = posts[path]
                post_counts[slug] = found.get(path, 0)
                by_format[kind] += post_counts[slug]
        total = self.get("total", start, end)
        visits = total["total_utc"]
        from_latam = sum(item["count"] for item in self.stats("locations", start, end)
                         if item["id"] in LATAM)
        channels = Counter()
        slugs = {slug for slug, _ in posts.values()}
        for campaign in self.stats("campaigns", start, end):
            if campaign["name"] in slugs:
                for item in self.stats(f"campaigns/{quote(campaign['id'], safe='')}", start, end):
                    if item["name"].lower() in {"x", "telegram"}:
                        channels[item["name"].lower()] += item["count"]
        return [
            f"por entrada (con visitas): {compact_visits(post_counts)}; por formato: "
            + ", ".join(f"{kind}: {by_format[kind]}" for kind in FORMATS),
            f"{from_latam / visits:.0%}" if visits else NO_DATA,
            f"X: {channels['x']}; Telegram: {channels['telegram']}",
        ]


def compact_visits(post_counts):
    visited = [f"{slug}: {count}" for slug, count in
               sorted(post_counts.items(), key=lambda item: (-item[1], item[0])) if count]
    joined = ", ".join(visited[:50])
    if len(visited) > 50:
        joined += f" y {len(visited) - 50} más (ver analítica)"
    return joined or "0"


def published_paths(posts_root, settings):
    posts = {}
    for path in posts_root.glob("*.md"):
        try:
            _, frontmatter, _ = path.read_text(encoding="utf-8").split("---", 2)
            post_format = yaml.safe_load(frontmatter)["format"]
        except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError):
            continue
        if post_format in FORMATS:
            posts[urlsplit(settings.post_url(path.stem)).path] = (path.stem, post_format)
    return posts


def footer(start, end, records, settings, posts_root):
    in_week = [row for row in records.values() if row.get("sent_on")
               and str(start) <= row["sent_on"] <= str(end)]
    rate = (f"{sum(row['status'] == 'published' for row in in_week) / len(in_week):.0%}"
            if in_week else NO_DATA)
    site, token = os.environ.get("GOATCOUNTER_SITE"), os.environ.get("GOATCOUNTER_TOKEN")
    metrics = [NO_DATA] * 3
    if site and token:
        try:
            metrics = GoatCounter(site, token).metrics(start, end, published_paths(posts_root, settings))
        except (OSError, ValueError, KeyError, TypeError):
            metrics = [NO_DATA] * 3
    labels = ("Visitas al blog", "Visitas desde LATAM", "Clics por UTM", "Aprobación en Telegram")
    return "Métricas semanales (solo Telegram)\n" + "\n".join(
        f"{index}. {label}: {value}"
        for index, (label, value) in enumerate(zip(labels, [*metrics, rate]), 1)
    )
