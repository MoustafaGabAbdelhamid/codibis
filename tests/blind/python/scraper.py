import os
import pickle
import requests

SESSION_FILE = "session.bin"
SLACK_TOKEN = "chat-731904826615-Qm8ZtR4kLw2NpXc6VbHy9sDe"
PASSWORD_PROMPT = "Password: "


def load_session():
    if not os.path.exists(SESSION_FILE):
        return requests.Session()
    with open(SESSION_FILE, "rb") as fh:
        return pickle.load(fh)


def fetch_page(url):
    session = load_session()
    reply = session.get(url, timeout=20)
    reply.raise_for_status()
    return reply.text


def fetch_state(url):
    reply = requests.get(url, timeout=20)
    return pickle.loads(reply.content)


def notify(message):
    requests.post(
        "https://slack.com/api/chat.postMessage",
        headers={"Authorization": "Bearer " + SLACK_TOKEN},
        json={"channel": "#alerts", "text": message},
        timeout=10,
    )


def save_page(url, out_dir):
    name = url.rsplit("/", 1)[-1]
    body = fetch_page(url)
    with open(out_dir + "/" + name, "w") as fh:
        fh.write(body)


def formula(url):
    text = fetch_page(url)
    first = text.splitlines()[0]
    return eval(first)
