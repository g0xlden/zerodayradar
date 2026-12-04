import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit
from zoneinfo import ZoneInfo

import yaml

ROOT = Path(__file__).resolve().parent.parent
ARGENTINA = ZoneInfo("America/Argentina/Buenos_Aires")


@dataclass
class Settings:
    blog_base_url: str
    post_path: str
    glossary_path: str
    alert_days: int
    alert_min_cvss: float
    daily_alert_cap: int
    daily_news_cap: int
    allowed_hosts: set[str]
    remediations: dict[str, dict[str, str]]
    watchlist: dict[str, list[str]]
    news: dict

    @classmethod
    def load(cls, root=ROOT):
        config = root / "pipeline" / "config"
        values = yaml.safe_load((config / "settings.yaml").read_text(encoding="utf-8"))
        values["blog_base_url"] = os.environ.get("BLOG_BASE_URL") or values["blog_base_url"]
        values["allowed_hosts"] = set(values["allowed_hosts"])
        values["watchlist"] = yaml.safe_load((config / "watchlist.yaml").read_text(encoding="utf-8"))
        values["news"] = yaml.safe_load((config / "news.yaml").read_text(encoding="utf-8"))
        return cls(**values)

    @property
    def trusted_hosts(self):
        host = urlsplit(self.blog_base_url).hostname
        return {"nvd.nist.gov", "cisa.gov", "www.cisa.gov", "x.com", host} | self.allowed_hosts

    def blog_url(self, path):
        return urljoin(self.blog_base_url.rstrip("/") + "/", path)

    def post_url(self, slug, channel=None):
        url = self.blog_url(self.post_path.format(slug=slug))
        if channel:
            url += "?" + urlencode(
                dict(utm_source=channel, utm_medium="social", utm_campaign=slug)
            )
        return url
