import csv
import json
import re
from dataclasses import asdict
from datetime import date, datetime, timedelta

from analytics import footer
from config import ARGENTINA
from generator import Draft, candidates, radar_window
from iocs import UnsafeContent
from news_cover import write_cover
from telegram import TelegramError, keyboard

SLUG = re.compile(r"(?:cve-\d{4}-\d{4,}|radar-\d{4}-s\d{2}|noticia-[a-f0-9]{24})")
DELIVERY_COUNTERS = {"alerta": "daily_alert_deliveries", "noticia": "daily_news_deliveries"}


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class Store:
    def __init__(self, root):
        self.root = root
        self.state = root / "pipeline" / "state"
        self.path = self.state / "state.json"
        self.log = root / "pipeline" / "data" / "publications.csv"
        self.posts = root / "src" / "content" / "posts"
        self.data = (json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else
                     dict(offset=0, records={}, outbox=[], deploy_pending=False, counts={}))

    def save(self):
        write_json(self.path, self.data)

    def delivery_counts(self):
        counters = {fmt: self.data.get(key, {}).copy() for fmt, key in DELIVERY_COUNTERS.items()}
        for day, total in self.data.get("daily_deliveries", {}).items():
            counters["alerta"].setdefault(day, max(0, total - counters["noticia"].get(day, 0)))
        return counters

    def draft_path(self, slug):
        if not SLUG.fullmatch(slug):
            raise ValueError("Invalid draft slug")
        return self.state / "drafts" / f"{slug}.json"

    def queue(self, draft, preview, day):
        write_json(self.draft_path(draft.slug), asdict(draft))
        self.data["records"][draft.slug] = dict(format=draft.format, status="pending")
        self.data["outbox"].append(dict(text=preview, draft=draft.slug, draft_day=str(day), kev=draft.kev))

    def approve(self, draft, settings, channel):
        post = self.posts / f"{draft.slug}.md"
        published_at = datetime.now(ARGENTINA)
        publication_day = published_at.date()
        body = draft.markdown(publication_day, settings, published_at=published_at)
        post.parent.mkdir(parents=True, exist_ok=True)
        if post.exists():
            raise UnsafeContent("Publication path already exists")
        if draft.image:
            write_cover(draft, self.root / "public")
        post.write_text(body, encoding="utf-8")
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with self.log.open("a", encoding="utf-8", newline="") as output:
            writer = csv.writer(output, lineterminator="\n")
            if output.tell() == 0:
                writer.writerow(("date", "format", "cves", "vendors", "channel"))
            writer.writerow((publication_day.isoformat(), draft.format, ";".join(draft.cves),
                             ";".join(draft.vendors), channel))
        self.data["deploy_pending"] = True


def delivery_capacity(settings, counters, day_key):
    caps = {"alerta": settings.daily_alert_cap, "noticia": settings.daily_news_cap}
    return {fmt: max(0, cap - counters[fmt].get(day_key, 0)) for fmt, cap in caps.items()}


def draft_batch(store, settings, snapshot, day, dry_run=False, *, cve=None,
                local_day=None, news=None):
    history = store.data["counts"]
    last_week = day - timedelta(days=7)
    baseline = next((history[key] for key in sorted(history, reverse=True)
                     if str(last_week - timedelta(days=6)) <= key <= str(last_week)), {})
    drafts, warnings = candidates(snapshot, settings, day, baseline, cve=cve)
    drafts = [draft for draft in drafts if draft.slug not in store.data["records"]
              and not (store.posts / f"{draft.slug}.md").exists()]
    day_key = str(local_day or day)
    remaining = delivery_capacity(settings, store.delivery_counts(), day_key)
    pending = [(store.data["records"][item["draft"]]["format"], bool(item.get("kev")))
               for item in store.data["outbox"] if "draft" in item
               and store.data["records"][item["draft"]]["status"] == "pending"]
    alert_slots = remaining["alerta"] - sum(fmt == "alerta" for fmt, _ in pending)
    kev_slots = remaining["alerta"] - pending.count(("alerta", True))
    news_slots = remaining["noticia"] - pending.count(("noticia", False))
    if not cve and news and news_slots > 0:
        seen = set(store.data["records"]) | {post.stem for post in store.posts.glob("noticia-*.md")}
        articles, news_warnings = news(settings, day, seen, news_slots)
        drafts.extend(articles)
        warnings.extend(news_warnings)
    combined = snapshot.warnings + warnings
    if combined:
        message = "Avisos de ZeroDayRadar\n\n" + "\n".join(combined)
        if dry_run:
            print(message)
        else:
            store.data["outbox"].append(dict(text=message))
    for draft in drafts:
        if not dry_run and draft.slug in store.data["records"]:
            continue
        if draft.format == "alerta":
            if (kev_slots if draft.kev else alert_slots) <= 0:
                continue
            alert_slots -= 1
            kev_slots -= 1
        elif draft.format == "noticia":
            if news_slots <= 0:
                continue
            news_slots -= 1
        if not SLUG.fullmatch(draft.slug) or len(f"pubx:{draft.slug}".encode()) > 64:
            raise ValueError("Draft ID exceeds Telegram callback limit")
        preview = f"{draft.title}\n\n{draft.summary}"
        if dry_run:
            if draft.format == "radar":
                preview += "\n\n" + footer(*radar_window(day),
                                           store.data["records"], settings, store.posts)
            print(preview, draft.markdown(day, settings), draft.x_text, draft.intent(settings),
                  sep="\n\n")
        else:
            store.queue(draft, preview, day)
    if not dry_run and snapshot.counts:
        history[str(day)] = snapshot.counts
        store.data["counts"] = {key: value for key, value in history.items()
                                if key >= str(day - timedelta(days=14))}


def callback(store, telegram, query, settings):
    message = query.get("message", {})
    if message.get("chat", {}).get("id") != telegram.chat_id:
        return
    action, _, slug = (query.get("data") or "").partition(":")
    if action not in {"pub", "pubx", "dis"} or not SLUG.fullmatch(slug):
        return
    record = store.data["records"].get(slug)
    meta = dict(callback_id=query["id"], message_id=message["message_id"])
    if record is None or record["status"] != "pending":
        store.data["outbox"].append(dict(ack="Este borrador ya no está pendiente.", **meta))
        return
    path = store.draft_path(slug)
    draft = Draft(**json.loads(path.read_text(encoding="utf-8")))
    if draft.slug != slug:
        raise ValueError("Draft ID does not match callback")
    if action == "dis":
        record["status"] = "discarded"
        ack = "Descartado."
        text = f"{draft.title}\n\nDescartado. No se volverá a sugerir."
    else:
        intent = draft.intent(settings) if action == "pubx" else None
        store.approve(draft, settings, "blog+x" if intent else "blog")
        record["status"] = "published"
        ack = "Aprobado."
        text = (f"{draft.title}\n\nAprobado. El despliegue está en curso:\n"
                f"{settings.post_url(slug, 'telegram')}")
        if intent:
            text += f"\n\nAbre este enlace para revisar y publicar en X:\n{intent}"
    path.unlink()
    store.data["outbox"].append(dict(text=text, ack=ack, **meta))


def inbox(store, telegram, settings, day):
    last_update = store.data.get("last_update")
    offset = store.data["offset"]
    if last_update and day - date.fromisoformat(last_update) >= timedelta(days=6):
        # Telegram can choose a new update ID after a week without updates.
        offset = 0
    updates = sorted(telegram.updates(offset), key=lambda item: item["update_id"])
    store.data["offset"] = offset
    for update in updates:
        if update["update_id"] < store.data["offset"]:
            continue
        if "callback_query" in update:
            try:
                callback(store, telegram, update["callback_query"], settings)
            except UnsafeContent:
                query = update["callback_query"]
                store.data["outbox"].append(dict(
                    callback_id=query["id"], ack="Publicación bloqueada.",
                    text="Se bloqueó la publicación por la regla de contenido público seguro.",
                ))
        store.data["offset"] = update["update_id"] + 1
        store.data["last_update"] = str(day)


def flush(store, telegram, settings, day, *, local_day=None):
    if store.data["deploy_pending"]:
        raise ValueError("Dispatch the deployment before flushing the Telegram outbox")
    failed = []
    local_day = local_day or day
    day_key = str(local_day)
    counters = store.delivery_counts()
    remaining = delivery_capacity(settings, counters, day_key)
    deferred = []

    def priority(item):
        if "draft" not in item:
            return 0
        if item.get("kev") and store.data["records"][item["draft"]]["format"] == "alerta":
            return 1
        return {"alerta": 2, "radar": 3, "noticia": 4}[store.data["records"][item["draft"]]["format"]]

    for item in sorted(store.data["outbox"], key=priority):
        try:
            if "callback_id" in item:
                telegram.acknowledge(item["callback_id"], item["ack"])
            if "message_id" in item:
                telegram.remove_buttons(item["message_id"])
            if "draft" in item:
                record = store.data["records"][item["draft"]]
                if record["status"] != "pending":
                    continue
                fmt = record["format"]
                if fmt in remaining and remaining[fmt] == 0:
                    deferred.append(item)
                    continue
                text = item["text"]
                if fmt == "radar":
                    draft_day = date.fromisoformat(item["draft_day"])
                    text += "\n\n" + footer(*radar_window(draft_day),
                                             store.data["records"], settings, store.posts)
                telegram.send(text, reply_markup=keyboard(item["draft"]))
                record["sent_on"] = day.isoformat()
                if fmt in remaining:
                    remaining[fmt] -= 1
                    counters[fmt][day_key] = counters[fmt].get(day_key, 0) + 1
            elif "text" in item:
                telegram.send(item["text"])
        except TelegramError:
            failed.append(item)
    store.data["outbox"] = failed + deferred
    cutoff = str(local_day - timedelta(days=14))
    store.data.pop("daily_deliveries", None)
    for fmt, counter in DELIVERY_COUNTERS.items():
        if counters[fmt] or counter in store.data:
            store.data[counter] = {key: value for key, value in counters[fmt].items() if key >= cutoff}
    store.save()
    return not failed
