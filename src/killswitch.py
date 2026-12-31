"""One kill switch for the API, the SDK and the dashboard. Fails closed."""
import json
import os
from datetime import datetime, timezone

STATE_PATH = "config/state.json"


def is_active() -> bool:
    try:
        with open(STATE_PATH) as f:
            value = json.load(f)["kill_switch_active"]
    except FileNotFoundError:
        return False          # never toggled
    except Exception:
        return True           # unreadable or corrupt: stop traffic
    return value is not False


def set_active(active: bool, by: str = "operator") -> None:
    os.makedirs(os.path.dirname(STATE_PATH) or ".", exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"kill_switch_active": bool(active), "last_toggled_by": by,
                   "last_toggled_at": datetime.now(timezone.utc).isoformat()}, f, indent=2)
    os.replace(tmp, STATE_PATH)
