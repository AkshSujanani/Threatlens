"""Print the OpenAPI document. Needs no database and no settings.

uv run python scripts/export_openapi.py > ../shared/openapi.json
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import app

sys.stdout.write(json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n")
