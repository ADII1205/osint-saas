from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi.templating import Jinja2Templates

from . import __version__
from .config import get_settings
from .utils import humanize, to_iso

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.filters["humanize"] = humanize
templates.env.filters["iso"] = to_iso


def _pretty_json(value) -> str:
    import json

    try:
        return json.dumps(value, indent=2, ensure_ascii=False)[:4000]
    except (TypeError, ValueError):
        return str(value)


templates.env.filters["pretty"] = _pretty_json


def _grade(score) -> str:
    if score is None:
        return "—"
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 65:
        return "D"
    if score <= 85:
        return "E"
    return "F"


templates.env.filters["grade"] = _grade
templates.env.globals["app_name"] = get_settings().app_name
templates.env.globals["version"] = __version__
templates.env.globals["current_year"] = datetime.now().year
