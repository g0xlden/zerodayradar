import json
import os
from urllib.request import Request, urlopen


class TelegramError(RuntimeError):
    pass


class Telegram:
    def __init__(self, token, chat_id):
        self.base = f"https://api.telegram.org/bot{token}/"
        self.chat_id = int(chat_id)

    @classmethod
    def from_environment(cls):
        if not os.environ.get("TELEGRAM_BOT_TOKEN") or not os.environ.get("TELEGRAM_CHAT_ID"):
            raise TelegramError("Configure TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID")
        try:
            return cls(os.environ["TELEGRAM_BOT_TOKEN"], os.environ["TELEGRAM_CHAT_ID"])
        except ValueError:
            raise TelegramError("TELEGRAM_CHAT_ID must be a numeric ID") from None

    def call(self, method, **params):
        request = Request(self.base + method, data=json.dumps(params).encode(),
                          headers={"Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=15) as response:
                result = json.load(response)
            if result["ok"]:
                return result["result"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        raise TelegramError(f"Telegram request failed: {method}")

    def updates(self, offset):
        return self.call("getUpdates", offset=offset, allowed_updates=["callback_query"])

    def send(self, text, **params):
        return self.call("sendMessage", chat_id=self.chat_id, text=text,
                         link_preview_options={"is_disabled": True}, **params)

    def acknowledge(self, callback_id, text):
        try:
            self.call("answerCallbackQuery", callback_query_id=callback_id, text=text)
        except TelegramError:
            # Telegram may expire callback queries before the scheduled poll.
            pass

    def remove_buttons(self, message_id):
        try:
            self.call("editMessageReplyMarkup", chat_id=self.chat_id, message_id=message_id,
                      reply_markup={"inline_keyboard": []})
        except TelegramError:
            pass


def keyboard(slug):
    return {"inline_keyboard": [[
        {"text": title, "callback_data": f"{action}:{slug}"}
        for title, action in (("Publicar", "pub"), ("Publicar + X", "pubx"), ("Descartar", "dis"))
    ]]}
