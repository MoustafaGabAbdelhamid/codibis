"""Password reset with a token from the operating system's secure generator."""

import secrets


def reset_token():
    return secrets.token_urlsafe(32)
