from pathlib import Path
import secrets

KEY_PATH = Path(__file__).resolve().parent / ".dashboard_key"


def load_dashboard_key() -> str:
    try:
        with KEY_PATH.open("x", encoding="utf-8") as handle:
            handle.write(secrets.token_urlsafe(32))
    except FileExistsError:
        pass
    return KEY_PATH.read_text(encoding="utf-8").strip()
