import json
import os
import sys
import time
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

SAFE_DESCRIPTIONS = {
    "Bad Request",
    "Unauthorized",
    "Forbidden",
    "Not Found",
    "Internal Server Error",
    "Bad Gateway",
    "Service Unavailable",
    "Gateway Timeout",
    "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running",
    "Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first",
}


class TelegramError(RuntimeError):
    def __init__(self, message, *, method=None, status=None, description=None, retry_after=None,
                 network_error=None):
        self.method = method
        self.status = status
        self.description = description
        self.retry_after = retry_after
        self.category = ("conflict" if status == 409 else
                         "transient" if network_error or status == 429 or
                         (status is not None and 500 <= status < 600) else "permanent")
        if method:
            message = f"{method} HTTP {status}" if status is not None else f"{method} {network_error or message}"
            if description:
                message += f": {description}"
            message += f" [{self.category}]"
        super().__init__(message)

    @property
    def retryable(self):
        return self.category in {"transient", "conflict"}


def response_error(method, result, status=None):
    if not isinstance(result, dict):
        result = {}
    code = result.get("error_code")
    if status is None and type(code) is int and 400 <= code < 600:
        status = code
    parameters = result.get("parameters")
    retry_after = parameters.get("retry_after") if isinstance(parameters, dict) else None
    if type(retry_after) is not int or retry_after < 0:
        retry_after = None
    description = result.get("description")
    if not isinstance(description, str):
        description = None
    elif status == 429 and description == f"Too Many Requests: retry after {retry_after}":
        pass
    elif description not in SAFE_DESCRIPTIONS:
        description = "Telegram response details omitted"
    return TelegramError("invalid Telegram response", method=method, status=status,
                         description=description, retry_after=retry_after)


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
            if isinstance(result, dict) and result.get("ok") is True and "result" in result:
                return result["result"]
        except HTTPError as exc:
            with exc:
                try:
                    result = json.load(exc)
                except (OSError, HTTPException, ValueError, TypeError, AttributeError):
                    result = None
            raise response_error(method, result, exc.code) from None
        except (OSError, HTTPException) as exc:
            reason = exc.reason if isinstance(exc, URLError) and isinstance(exc.reason, OSError) else exc
            raise TelegramError("Telegram request failed", method=method,
                                network_error=type(reason).__name__) from None
        except (ValueError, TypeError):
            raise response_error(method, None) from None
        raise response_error(method, result)

    def updates(self, offset):
        for delay in (2, 5, None):
            try:
                return self.call("getUpdates", offset=offset, allowed_updates=["callback_query"])
            except TelegramError as exc:
                if delay is None or not exc.retryable:
                    raise
                if exc.status == 429 and exc.retry_after is not None:
                    delay = min(exc.retry_after, 30)
                print(f"{exc}; retrying in {delay}s", file=sys.stderr)
                time.sleep(delay)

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
