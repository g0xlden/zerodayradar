import csv
import json
import re
import sys
from dataclasses import asdict
from datetime import date, timedelta
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from analytics import footer
from generator import CVE_ID, Draft, candidates, radar_window
from iocs import UnsafeContent, validate
from telegram import TelegramError, keyboard

SLUG = re.compile(r"(?:cve-\d{4}-\d{4,}|radar-\d{4}-s\d{2})")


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

    def draft_path(self, slug):
        if not SLUG.fullmatch(slug):
            raise ValueError("Invalid draft slug")
        return self.state / "drafts" / f"{slug}.json"

    def queue(self, draft, preview, day):
        write_json(self.draft_path(draft.slug), asdict(draft))
        self.data["records"][draft.slug] = dict(format=draft.format, status="pending")
        self.data["outbox"].append(dict(text=preview, draft=draft.slug, draft_day=str(day)))

    def approve(self, draft, settings, day, channel):
        post = self.posts / f"{draft.slug}.md"
        body = draft.markdown(day, settings)
        post.parent.mkdir(parents=True, exist_ok=True)
        if post.exists():
            raise UnsafeContent("Publication path already exists")
        post.write_text(body, encoding="utf-8")
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with self.log.open("a", encoding="utf-8", newline="") as output:
            writer = csv.writer(output, lineterminator="\n")
            if output.tell() == 0:
                writer.writerow(("date", "format", "cves", "vendors", "channel"))
            writer.writerow((day.isoformat(), draft.format, ";".join(draft.cves),
                             ";".join(draft.vendors), channel))
        self.data["deploy_pending"] = True
        self.data.setdefault("announcements", []).append(
            dict(slug=draft.slug, title=draft.title, cves=draft.cves)
        )


def draft_batch(store, settings, snapshot, day, dry_run=False, *, cve=None):
    history = store.data["counts"]
    last_week = day - timedelta(days=7)
    baseline = next((history[key] for key in sorted(history, reverse=True)
                     if str(last_week - timedelta(days=6)) <= key <= str(last_week)), {})
    drafts, warnings = candidates(snapshot, settings, day, baseline, cve=cve)
    combined = snapshot.warnings + warnings
    if combined:
        message = "Avisos de ZeroDayRadar\n\n" + "\n".join(combined)
        if dry_run:
            print(message)
        else:
            store.data["outbox"].append(dict(text=message))
    for draft in drafts:
        if draft.slug in store.data["records"] or (store.posts / f"{draft.slug}.md").exists():
            continue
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


def callback(store, telegram, query, settings, day):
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
        store.approve(draft, settings, day, "blog+x" if intent else "blog")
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
    if last_update and day - date.fromisoformat(last_update) >= timedelta(days=6):
        # Telegram can choose a new update ID after a week without updates.
        store.data["offset"] = 0
    for update in sorted(telegram.updates(store.data["offset"]), key=lambda item: item["update_id"]):
        if update["update_id"] < store.data["offset"]:
            continue
        if "callback_query" in update:
            try:
                callback(store, telegram, update["callback_query"], settings, day)
            except UnsafeContent:
                query = update["callback_query"]
                store.data["outbox"].append(dict(
                    callback_id=query["id"], ack="Publicación bloqueada.",
                    text="Se bloqueó la publicación por la regla de contenido público seguro.",
                ))
        store.data["offset"] = update["update_id"] + 1
        store.data["last_update"] = str(day)


def flush(store, telegram, settings, day):
    if store.data["deploy_pending"]:
        raise ValueError("Dispatch the deployment before flushing the Telegram outbox")
    failed = []
    for item in store.data["outbox"]:
        try:
            if "callback_id" in item:
                telegram.acknowledge(item["callback_id"], item["ack"])
            if "message_id" in item:
                telegram.remove_buttons(item["message_id"])
            if "draft" in item:
                record = store.data["records"][item["draft"]]
                text = item["text"]
                if record["format"] == "radar":
                    draft_day = date.fromisoformat(item["draft_day"])
                    text += "\n\n" + footer(*radar_window(draft_day),
                                             store.data["records"], settings, store.posts)
                telegram.send(text, reply_markup=keyboard(item["draft"]))
                record["sent_on"] = day.isoformat()
            elif "text" in item:
                telegram.send(item["text"])
        except TelegramError:
            failed.append(item)
    store.data["outbox"] = failed
    store.save()
    return not failed


def post_is_live(url):
    try:
        with urlopen(Request(url, method="HEAD"), timeout=5) as response:
            return response.status == 200 and response.geturl().rstrip("/") == url.rstrip("/")
    except (OSError, ValueError):
        return False


def announcement_message(item, settings):
    if not SLUG.fullmatch(item["slug"]):
        raise UnsafeContent("Invalid announcement slug")
    title = " ".join(item["title"].split())
    validate(title, set())
    cves = item["cves"]
    if any(not CVE_ID.fullmatch(cve) for cve in cves):
        raise UnsafeContent("Invalid CVE ID")
    url = settings.post_url(item["slug"])
    validate(url, {urlsplit(settings.blog_base_url).hostname})
    cve_line = "CVE: " + ", ".join(cves) + "\n" if cves else ""
    return url, f"{title}\n{cve_line}{url}"


def flush_announcements(store, telegram, settings, channel_id):
    queued = store.data.get("announcements")
    if not queued or store.data["deploy_pending"]:
        return
    pending = []
    if not channel_id:
        print("Public Telegram announcements skipped: TELEGRAM_PUBLIC_CHANNEL_ID is unset.")
    else:
        for item in queued:
            try:
                url, text = announcement_message(item, settings)
            except UnsafeContent:
                print("Public Telegram announcement blocked by content validation.", file=sys.stderr)
                continue
            if not post_is_live(url):
                pending.append(item)
                continue
            try:
                telegram.send_announcement(channel_id, text)
            except TelegramError:
                print("Public Telegram announcement could not be delivered; it remains queued.",
                      file=sys.stderr)
                pending.append(item)
    if pending:
        store.data["announcements"] = pending
    else:
        del store.data["announcements"]
    store.save()
