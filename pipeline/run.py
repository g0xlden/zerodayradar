import argparse
import os
import sys
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from config import ROOT, Settings
from feeds import collect
from generator import CVE_ID, RADAR_PERIOD
from news import news_candidates
from publishing import Store, draft_batch, flush, inbox
from telegram import Telegram, TelegramError


def main():
    parser = argparse.ArgumentParser(description="ZeroDayRadar editorial pipeline")
    parser.add_argument("command", choices=("draft", "inbox", "flush", "deploy-status",
                                            "deploy-dispatched"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--cve", type=str.upper, help="Draft one CVE from the last 30 days.")
    args = parser.parse_args()
    if args.dry_run and args.command != "draft":
        parser.error("--dry-run is available only for draft")
    if args.cve is not None and (args.command != "draft" or not CVE_ID.fullmatch(args.cve)):
        parser.error("--cve requires a valid CVE ID and the draft command")
    store = Store(ROOT)
    settings = Settings.load()
    now = datetime.now(UTC)
    day = now.date()
    zone = ZoneInfo("America/Argentina/Buenos_Aires")
    local = now.astimezone(zone)
    started = os.environ.get("PIPELINE_STARTED_AT")
    local_start = datetime.fromtimestamp(int(started), zone) if started else local
    local_hour = local_start.hour if local_start.date() == local.date() else local.hour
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
                    local_day=local.date(), local_hour=local_hour, news=news_candidates)
        if not args.dry_run:
            store.save()
    else:
        try:
            telegram = Telegram.from_environment()
            if args.command == "inbox":
                inbox(store, telegram, settings, day)
                store.save()
            elif not flush(store, telegram, settings, day, local_day=local.date(), local_hour=local_hour):
                print("Some Telegram messages could not be delivered; they remain queued.",
                      file=sys.stderr)
                return 1
        except TelegramError as exc:
            print(exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
