"""REHMAN HOSTING configuration. Railway environment variables take precedence.

Keep any source-configured credentials in a private repository. Prefer service
variables for BOT_TOKEN and FAMGATEWAY_API_KEY.
"""
import math
import os

def _int_env(name, default, *, minimum=1, maximum=None):
    raw = os.getenv(name, str(default)).strip()
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be an integer; received {raw!r}") from exc
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
        raise RuntimeError(f"{name} must be {bound}; received {value}")
    return value

def _float_env(name, default, *, minimum=0.0, maximum=None):
    raw = os.getenv(name, str(default)).strip()
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be a number; received {raw!r}") from exc
    if not math.isfinite(value) or value < minimum or (maximum is not None and value > maximum):
        bound = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
        raise RuntimeError(f"{name} must be {bound}; received {raw!r}")
    return value

# Telegram hosting bot token (required)
BOT_TOKEN = os.getenv("BOT_TOKEN", "8974697032:AAE4YqEtaLqS6olwQcapQbFWSdtGyW3CUuw").strip()

# FamGateway settings
FAMGATEWAY_API_KEY = os.getenv("fam_539993c8b3c8c5ab22453086a2c7a6dcf6d4f565", "").strip()
if FAMGATEWAY_API_KEY.startswith("PASTE_"):
    FAMGATEWAY_API_KEY = ""
FAMGATEWAY_API_URL = os.getenv("FAMGATEWAY_API_URL", "https://famgateway.in/").strip()

# Hosting service settings
WORKER_POOL_SIZE = _int_env("WORKER_POOL_SIZE", 50, minimum=1, maximum=50)
AUTO_RESTART = os.getenv("AUTO_RESTART", "true").strip().lower() in {"1", "true", "yes", "on"}
STORAGE_DIR = os.getenv("STORAGE_DIR", "/app/storage").strip()  # Attach a Railway Volume at this exact path

# Optional payment setting
UPI_ID = os.getenv("UPI_ID", "adithyan0o7@fam").strip()

# SQLite tuning
SQLITE_TIMEOUT = 60
SQLITE_BUSY_TIMEOUT_MS = 60000

# Upload/deployment limits
MAX_ZIP_FILES = _int_env("MAX_ZIP_FILES", 20000, minimum=1, maximum=100000)
MAX_UNPACKED_MB = _int_env("MAX_UNPACKED_MB", 512, minimum=1, maximum=4096)
INSTALL_TIMEOUT = _int_env("INSTALL_TIMEOUT", 1800, minimum=30, maximum=7200)
START_GRACE_SECONDS = _float_env("START_GRACE_SECONDS", 3.0, minimum=0.1, maximum=30.0)


# Automatic dependency discovery / repair controls.
AUTO_DISCOVER_PYTHON_IMPORTS = True
AUTO_DISCOVER_NODE_IMPORTS = True
