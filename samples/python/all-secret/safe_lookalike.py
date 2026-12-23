"""Names that sound like credentials, values that are not."""

import getpass
import os

PASSWORD_FIELD = "user_password"
TOKEN_URL = "https://login.example.com/oauth/token"
SECRET_NAME = "prod/shop/database"
password_prompt = "Enter your password: "
password_rules = "At least 12 characters, one number and one symbol."
api_key = os.environ.get("API_KEY", "")
password = ""
token = None

EXAMPLE_CONFIG = {
    "password": "<your-password>",
    "api_key": "${API_KEY}",
    "secret": "changeme",
}


def ask():
    return getpass.getpass(password_prompt)
