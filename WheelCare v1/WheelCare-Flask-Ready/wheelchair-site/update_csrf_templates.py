"""Run once from wheelchair-site to update existing HTML templates safely."""
from pathlib import Path
import re
import shutil

root = Path(__file__).resolve().parent
expected = {"login.html": 1, "register.html": 1, "patient-dashboard.html": 2,
            "doctor-dashboard.html": 4, "admin-dashboard.html": 1}
pattern = re.compile(r'<form\b[^>]*\bmethod\s*=\s*["\']post["\'][^>]*>', re.I)
field = '\n    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">\n'
changes = {}
for name, count in expected.items():
    path = root / "templates" / name
    original = path.read_text(encoding="utf-8")
    matches = list(pattern.finditer(original))
    if len(matches) != count or 'name="csrf_token"' in original:
        raise SystemExit(f"Unexpected form count or existing token in {name}; no changes made.")
    changes[path] = pattern.sub(lambda m: m.group(0) + field, original)
js = root / "static" / "admin-dashboard.js"
original = js.read_text(encoding="utf-8")
if "input.minLength=8;" in original:
    changes[js] = original.replace("input.minLength=8;", "input.minLength=15;input.maxLength=128;")
backup = root / "csrf-template-backup"
if backup.exists():
    raise SystemExit("Backup already exists; no changes made.")
for path, updated in changes.items():
    target = backup / path.relative_to(root)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, target)
    path.write_text(updated, encoding="utf-8")
    print("Updated", path.relative_to(root))
print("Done. Backups saved in csrf-template-backup.")
