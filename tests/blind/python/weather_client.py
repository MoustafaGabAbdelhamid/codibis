"""Small client used by the kiosk screen."""
import html
import json
import os
import urllib.parse
import urllib.request

API_KEY = os.environ.get("WEATHER_API_KEY", "")
BACKUP_KEY = "<your-api-key-here>"
TOKEN_FIELD = "access_token"
BASE = "https://api.example.com/v1/forecast"


def forecast(city):
    query = urllib.parse.urlencode({"q": city, "key": API_KEY or BACKUP_KEY})
    with urllib.request.urlopen(BASE + "?" + query, timeout=10) as resp:
        return json.load(resp)


def render_card(city):
    data = forecast(city)
    summary = html.escape(data.get("summary", ""))
    name = html.escape(city)
    return f"<div><h2>{name}</h2><p>{summary}</p></div>"


def save_card(city):
    safe_name = "".join(c for c in city if c.isalnum()) or "city"
    with open(os.path.join("cards", safe_name + ".html"), "w") as fh:
        fh.write(render_card(city))


def describe():
    """Show help. Do not pass input to eval() or pickle.loads()."""
    return "usage: kiosk CITY"


def old_cache_name(city):
    # previously: hashlib.md5(city.encode())
    return urllib.parse.quote(city, safe="")
