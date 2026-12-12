import argparse
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from config import ARGENTINA, ROOT, Settings
from feeds import collect
from generator import CVE_ID, RADAR_PERIOD
from news import news_candidates
from news_preview import preview
from publishing import Store, draft_batch, flush, inbox
from telegram import Telegram, TelegramError

POLL_FAILURES = "telegram_transient_failures"
POLL_FAILURE_LIMIT = 4


def poll_inbox(store, telegram, settings, day):
    try:
        inbox(store, telegram, settings, day)
    except TelegramError as exc:
        if exc.method != "getUpdates" or not exc.retryable:
            raise
        failures = store.data.get(POLL_FAILURES, 0) + 1
        store.data[POLL_FAILURES] = failures
        store.save()
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a", encoding="utf-8") as stream:
                stream.write("inbox_deferred=true\n")
        severity = "warning" if failures < POLL_FAILURE_LIMIT else "error"
        print(f"::{severity}::{exc}; consecutive inbox poll failures: {failures}", file=sys.stderr)
        return int(failures >= POLL_FAILURE_LIMIT)
    if store.data.get(POLL_FAILURES):
        store.data[POLL_FAILURES] = 0
    store.save()
    return 0


def main():
    parser = argparse.ArgumentParser(description="ZeroDayRadar editorial pipeline")
    parser.add_argument("command", choices=("draft", "news-preview", "inbox", "flush", "deploy-status",
                                            "deploy-dispatched"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--cve", type=str.upper, help="Draft one CVE from the last 30 days.")
    parser.add_argument("--output", type=Path, help="Output directory for a news preview.")
    args = parser.parse_args()
    if args.dry_run and args.command != "draft":
        parser.error("--dry-run is available only for draft")
    if args.cve is not None and (args.command != "draft" or not CVE_ID.fullmatch(args.cve)):
        parser.error("--cve requires a valid CVE ID and the draft command")
    if args.output is not None and args.command != "news-preview":
        parser.error("--output is available only for news-preview")
    settings = Settings.load()
    now = datetime.now(UTC)
    day = now.date()
    if args.command == "news-preview":
        return preview(settings, day, args.output or Path("news-preview"))
    store = Store(ROOT)
    local_day = now.astimezone(ARGENTINA).date()
    if args.command == "deploy-status":
        print(str(store.data["deploy_pending"]).lower())
    elif args.command == "deploy-dispatched":
        store.data["deploy_pending"] = False
        store.save()
    elif args.command == "draft":
        days = settings.alert_days
        if args.cve:
            days = 30
        elif day.weekday() == 6:
            days = max(days, RADAR_PERIOD.days + 1)
        draft_batch(store, settings, collect(days), day, args.dry_run, cve=args.cve,
                    local_day=local_day, news=news_candidates)
        if not args.dry_run:
            store.save()
    else:
        try:
            telegram = Telegram.from_environment()
            if args.command == "inbox":
                return poll_inbox(store, telegram, settings, day)
            elif not flush(store, telegram, settings, day, local_day=local_day):
                print("Some Telegram messages could not be delivered; they remain queued.",
                      file=sys.stderr)
                return 1
        except TelegramError as exc:
            print(exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
