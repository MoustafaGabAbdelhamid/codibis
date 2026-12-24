import smtplib
from email.message import EmailMessage

import requests

TEMPLATE_HOST = "templates.example"


class Mailer:
    def __init__(self, server):
        self.server = server

    def send(self, to, body):
        message = EmailMessage()
        message["To"] = to
        message.set_content(body)
        with smtplib.SMTP(self.server) as smtp:
            smtp.send_message(message)


def template(name):
    return requests.get("https://" + TEMPLATE_HOST + "/" + name).text


def download(url):
    return requests.get(url).content


def fill(text, values):
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def main():
    text = fill(template("welcome.txt"), {"name": "Sam"})
    Mailer("localhost").send("sam@example.org", text)


if __name__ == "__main__":
    main()
