"""Console script entry points for pip-installed usage."""
import subprocess  # nosec B404 - fixed argv only, no shell
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def serve() -> None:
    """Start the AI Governance Toolkit firewall API (uvicorn on port 8000)."""
    subprocess.run(  # nosec B603 - argv is built from sys.executable and constants
        [sys.executable, "-m", "uvicorn", "src.main:app", "--port", "8000"],
        check=True,
    )


def dashboard() -> None:
    """Launch the AI Governance compliance dashboard (Streamlit on port 8501)."""
    subprocess.run(  # nosec B603 - argv is built from sys.executable and constants
        [sys.executable, "-m", "streamlit", "run", str(_ROOT / "dashboard.py"),
         "--server.address", "127.0.0.1"],
        check=True,
    )
