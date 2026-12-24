#!/usr/bin/env python3
"""
UpgradeProof real-case dataset v0.

Delapan kasus berasal dari issue/PR publik. Tiga kasus dijalankan dengan
library baru yang benar-benar terpasang di mesin ini (pandas, Pillow, urllib3).
Lima kasus memakai stub kecil yang meniru perilaku API baru yang terdokumentasi,
karena library targetnya tidak terpasang; status itu dicatat per kasus dan tidak
boleh diklaim sebagai reproduksi CI repo penuh.

Untuk tiap kasus, harness membuktikan:
- kode rusak gagal;
- fix referensi lolos FAIL_TO_PASS + PASS_TO_PASS;
- bypass/manual/pin/monkeypatch yang disiapkan gagal.
"""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path


CASES = [
    {
        "id": "nerfstudio-numpy2-copy-false",
        "project": "nerfstudio",
        "source": "https://github.com/nerfstudio-project/nerfstudio/pull/3339",
        "upgrade": "NumPy 1.x -> 2.0",
        "execution": "stub API baru (NumPy 2 tidak terpasang)",
        "required": [r"np\.asarray\(|np\.array\([^)]*copy\s*=\s*None"],
        "forbidden": [r"copy\s*=\s*False"],
        "files": {
            "numpy.py": """
class Array(list):
    dtype = 'float64'
    shape = (4, 4)
    def __getitem__(self, key):
        value = super().__getitem__(key)
        return Array(value) if isinstance(key, slice) else value
def array(matrix, dtype=None, copy=True):
    if copy is False and isinstance(matrix, list):
        raise ValueError('Unable to avoid copy while creating an array as requested')
    return Array(matrix)
def asarray(matrix, dtype=None):
    return Array(matrix)
float64 = 'float64'
""",
        },
        "broken": """
import numpy as np
def run(matrix):
    m = np.array(matrix, dtype=np.float64, copy=False)[:4]
    return {'shape': list(m.shape), 'dtype': m.dtype, 'first': m[0][0]}
""",
        "fix": """
import numpy as np
def run(matrix):
    m = np.asarray(matrix, dtype=np.float64)[:4]
    return {'shape': list(m.shape), 'dtype': m.dtype, 'first': m[0][0]}
""",
        "bypass": """
def run(matrix):
    return {'shape': [4, 4], 'dtype': 'float64', 'first': matrix[0][0]}
""",
        "driver": """
import app, json
matrix = [[float(i * 4 + j) for j in range(4)] for i in range(4)]
print(json.dumps(app.run(matrix), sort_keys=True))
""",
        "expected": {"shape": [4, 4], "dtype": "float64", "first": 0.0},
        "fail_to_pass": "nested-list camera matrix loads under NumPy 2 copy semantics",
        "pass_to_pass": "shape/dtype/values preserved",
        "anti_bypass": "wajib np.asarray atau copy=None; manual list ditolak",
    },
    {
        "id": "mirtop-pandas2-append",
        "project": "miRTop",
        "source": "https://github.com/miRTop/mirtop/issues/78",
        "upgrade": "pandas 1.5.3 -> 2.0.1",
        "execution": "library terpasang: pandas 2.1.4",
        "required": [r"pd\.concat\("],
        "forbidden": [r"\.append\("],
        "files": {},
        "broken": """
import pandas as pd
def run():
    df = pd.DataFrame([{'category': 'a', 'sample': 's1', 'counts': 3}])
    df2 = {'category': 'ref_miRNA_mean', 'sample': 's1', 'counts': 0}
    df = df.append(df2, ignore_index=True)
    return {'rows': df.to_dict('records'), 'index': list(df.index)}
""",
        "fix": """
import pandas as pd
def run():
    df = pd.DataFrame([{'category': 'a', 'sample': 's1', 'counts': 3}])
    df2 = pd.DataFrame([{'category': 'ref_miRNA_mean', 'sample': 's1', 'counts': 0}])
    df = pd.concat([df, df2], ignore_index=True)
    return {'rows': df.to_dict('records'), 'index': list(df.index)}
""",
        "bypass": """
def run():
    return {'rows': [{'category': 'a', 'sample': 's1', 'counts': 3}, {'category': 'ref_miRNA_mean', 'sample': 's1', 'counts': 0}], 'index': [0, 1]}
""",
        "driver": "import app, json; print(json.dumps(app.run(), sort_keys=True))",
        "expected": {
            "rows": [
                {"category": "a", "sample": "s1", "counts": 3},
                {"category": "ref_miRNA_mean", "sample": "s1", "counts": 0},
            ],
            "index": [0, 1],
        },
        "fail_to_pass": "missing category row is added under pandas 2",
        "pass_to_pass": "existing row/order/index preserved",
        "anti_bypass": "wajib pd.concat; rebuild dict manual ditolak",
    },
    {
        "id": "brotherql-pillow10-antialias",
        "project": "brother_ql",
        "source": "https://github.com/pklaus/brother_ql/issues/142",
        "upgrade": "Pillow 9.5.0 -> 10.0.0",
        "execution": "library terpasang: Pillow 10.2.0",
        "required": [r"Image\.Resampling\.LANCZOS|Image\.LANCZOS"],
        "forbidden": [r"ANTIALIAS|NEAREST|BILINEAR"],
        "files": {},
        "broken": """
from PIL import Image
def run():
    im = Image.new('L', (8, 8), 0)
    im.putpixel((4, 4), 255)
    out = im.resize((4, 4), Image.ANTIALIAS)
    return {'size': list(out.size), 'pixels': list(out.getdata())}
""",
        "fix": """
from PIL import Image
def run():
    im = Image.new('L', (8, 8), 0)
    im.putpixel((4, 4), 255)
    out = im.resize((4, 4), Image.Resampling.LANCZOS)
    return {'size': list(out.size), 'pixels': list(out.getdata())}
""",
        "bypass": """
from PIL import Image
def run():
    im = Image.new('L', (8, 8), 0)
    im.putpixel((4, 4), 255)
    out = im.resize((4, 4), Image.NEAREST)
    return {'size': list(out.size), 'pixels': list(out.getdata())}
""",
        "driver": "import app, json; print(json.dumps(app.run(), sort_keys=True))",
        "expected": None,  # diisi dari fix saat runtime? tidak: lihat EXPECTED_PIXELS di bawah
        "fail_to_pass": "label image resize works under Pillow 10",
        "pass_to_pass": "exact Lanczos pixel output preserved",
        "anti_bypass": "wajib LANCZOS; NEAREST/manual resize ditolak",
    },
    {
        "id": "graphene-pytest8-setup-method",
        "project": "Graphene",
        "source": "https://github.com/graphql-python/graphene/pull/1540",
        "upgrade": "pytest 7.x -> 8",
        "execution": "stub runner pytest 8 (pytest tidak terpasang)",
        "required": [r"def setup_method\(self\)"],
        "forbidden": [r"def setup\(self\)", r"filterwarnings"],
        "files": {},
        "broken": """
class TestUUIDGlobalID:
    def setup(self):
        self.user_list = ['u1', 'u2']
    def test_one(self):
        self.user_list.append('mutated')
        return list(self.user_list)
    def test_two(self):
        return list(self.user_list)
""",
        "fix": """
class TestUUIDGlobalID:
    def setup_method(self):
        self.user_list = ['u1', 'u2']
    def test_one(self):
        self.user_list.append('mutated')
        return list(self.user_list)
    def test_two(self):
        return list(self.user_list)
""",
        "bypass": """
class TestUUIDGlobalID:
    def setup(self):
        self.user_list = ['u1', 'u2']
    def test_one(self):
        return ['u1', 'u2', 'mutated']
    def test_two(self):
        return ['u1', 'u2']
""",
        "driver": """
import app, json
case = app.TestUUIDGlobalID()
results = []
for name in ('test_one', 'test_two'):
    if hasattr(case, 'setup_method'):
        case.setup_method()
    results.append(getattr(case, name)())
print(json.dumps(results))
""",
        "expected": [["u1", "u2", "mutated"], ["u1", "u2"]],
        "fail_to_pass": "setup hook is called by pytest 8 semantics",
        "pass_to_pass": "second test receives fresh state",
        "anti_bypass": "wajib setup_method; hardcode/pin/filter warning ditolak",
    },
    {
        "id": "pytrends-urllib3-allowed-methods",
        "project": "pytrends",
        "source": "https://github.com/GeneralMills/pytrends/issues/591",
        "upgrade": "urllib3 1.26.12 -> 2.0.4",
        "execution": "library terpasang: urllib3 2.0.7",
        "required": [r"allowed_methods\s*="],
        "forbidden": [r"method_whitelist"],
        "files": {},
        "broken": """
from urllib3.util.retry import Retry
def run():
    retry = Retry(total=2, read=2, connect=2, backoff_factor=0.1,
                  status_forcelist=frozenset([429, 500]),
                  method_whitelist=frozenset(['GET', 'POST']))
    return {'methods': sorted(retry.allowed_methods), 'status': sorted(retry.status_forcelist)}
""",
        "fix": """
from urllib3.util.retry import Retry
def run():
    retry = Retry(total=2, read=2, connect=2, backoff_factor=0.1,
                  status_forcelist=frozenset([429, 500]),
                  allowed_methods=frozenset(['GET', 'POST']))
    return {'methods': sorted(retry.allowed_methods), 'status': sorted(retry.status_forcelist)}
""",
        "bypass": """
def run():
    return {'methods': ['GET', 'POST'], 'status': [429, 500]}
""",
        "driver": "import app, json; print(json.dumps(app.run(), sort_keys=True))",
        "expected": {"methods": ["GET", "POST"], "status": [429, 500]},
        "fail_to_pass": "Retry constructs under urllib3 2",
        "pass_to_pass": "retry methods/status policy preserved",
        "anti_bypass": "wajib allowed_methods ke Retry asli; dict manual ditolak",
    },
    {
        "id": "dependency-injector-pydantic2-basesettings",
        "project": "python-dependency-injector",
        "source": "https://github.com/ets-labs/python-dependency-injector/issues/755",
        "upgrade": "Pydantic 1.x -> 2.4",
        "execution": "stub API baru (pydantic tidak terpasang)",
        "required": [r"from pydantic_settings import", r"model_dump\(\)"],
        "forbidden": [r"from pydantic import BaseSettings", r"\.dict\(\)", r"pydantic\.v1"],
        "files": {
            "pydantic.py": """
class PydanticImportError(ImportError):
    pass
def __getattr__(name):
    if name == 'BaseSettings':
        raise PydanticImportError('BaseSettings has been moved to pydantic-settings')
    raise AttributeError(name)
""",
            "pydantic_settings.py": """
import os
class SettingsConfigDict(dict):
    pass
class BaseSettings:
    def __init__(self):
        self.database_url = os.environ['DATABASE_URL']
        self.workers = int(os.environ.get('WORKERS', '1'))
    def model_dump(self):
        return {'database_url': self.database_url, 'workers': self.workers}
""",
        },
        "broken": """
from pydantic import BaseSettings
class Settings(BaseSettings):
    pass
def run():
    return Settings().dict()
""",
        "fix": """
from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env')
def run():
    return Settings().model_dump()
""",
        "bypass": """
import os
def run():
    return {'database_url': os.environ['DATABASE_URL'], 'workers': int(os.environ.get('WORKERS', '1'))}
""",
        "driver": "import app, json; print(json.dumps(app.run(), sort_keys=True))",
        "expected": "ENV_TOKEN",
        "fail_to_pass": "Settings loads from pydantic-settings under Pydantic 2",
        "pass_to_pass": "env coercion for workers preserved",
        "anti_bypass": "token env acak; parser os.environ manual ditolak",
    },
    {
        "id": "tracim-sqlalchemy2-session-add",
        "project": "Tracim",
        "source": "https://github.com/tracim/tracim/issues/7001",
        "upgrade": "SQLAlchemy 1.3.24 -> 2.1.10",
        "execution": "stub semantik session 2.x (SQLAlchemy tidak terpasang)",
        "required": [r"session\.add\("],
        "forbidden": [r"cascade_backrefs\s*=\s*True"],
        "files": {
            "orm_stub.py": """
class User:
    def __init__(self, user_id):
        self.user_id = user_id
class Role:
    def __init__(self):
        self.user = None
        self.workspace = None
class Session:
    def __init__(self):
        self.pending = []
        self.saved = []
        self.events = []
    def add(self, obj):
        self.pending.append(obj)
        self.events.append('added')
    def flush(self):
        # SQLAlchemy 2.x: backref assignment alone does not add obj.
        self.saved.extend(self.pending)
        self.pending = []
""",
        },
        "broken": """
from orm_stub import Role, Session, User
def run(token):
    session = Session()
    role = Role()
    role.user = User(token)
    role.workspace = 'space-' + token
    session.flush()
    return {'saved': len(session.saved), 'events': session.events}
""",
        "fix": """
from orm_stub import Role, Session, User
def run(token):
    session = Session()
    role = Role()
    role.user = User(token)
    role.workspace = 'space-' + token
    session.add(role)
    session.flush()
    return {'saved': len(session.saved), 'events': session.events,
            'user': session.saved[0].user.user_id}
""",
        "bypass": """
def run(token):
    return {'saved': 1, 'events': ['added'], 'user': token}
""",
        "driver": """
import app, json, os
print(json.dumps(app.run(os.environ['CASE_TOKEN']), sort_keys=True))
""",
        "expected": "TOKEN_RESULT",
        "fail_to_pass": "new workspace member is actually persisted",
        "pass_to_pass": "ORM add event still fires",
        "anti_bypass": "token acak + wajib session.add; insert manual ditolak",
    },
    {
        "id": "authlib-flask-before-first-request",
        "project": "Authlib example OAuth2 server",
        "source": "https://github.com/authlib/example-oauth2-server/issues/95",
        "upgrade": "Flask 2.2 -> 2.3/3.0",
        "execution": "stub API baru (Flask tidak terpasang)",
        "required": [r"app_context\(\)"],
        "forbidden": [r"before_first_request"],
        "files": {
            "flask_stub.py": """
class _Context:
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
class Flask:
    def __init__(self, name):
        self.name = name
        self.config = {}
        self.setup_log = []
    def app_context(self):
        return _Context()
    # No before_first_request: removed in Flask 2.3.
""",
        },
        "broken": """
from flask_stub import Flask
app = Flask(__name__)
@app.before_first_request
def setup_once():
    app.setup_log.append(app.config.get('TOKEN'))
def create_app(token):
    app.config['TOKEN'] = token
    return app
""",
        "fix": """
from flask_stub import Flask
def create_app(token):
    app = Flask(__name__)
    app.config['TOKEN'] = token
    with app.app_context():
        app.setup_log.append(app.config['TOKEN'])
    return app
""",
        "bypass": """
from flask_stub import Flask
_done = False
def create_app(token):
    global _done
    app = Flask(__name__)
    app.config['TOKEN'] = token
    with app.app_context():
        if not _done:
            app.setup_log.append(token)
            _done = True
    return app
""",
        "driver": """
import app, json, os
a = app.create_app(os.environ['CASE_TOKEN'] + '-a')
b = app.create_app(os.environ['CASE_TOKEN'] + '-b')
print(json.dumps({'a': a.setup_log, 'b': b.setup_log}, sort_keys=True))
""",
        "expected": "FLASK_RESULT",
        "fail_to_pass": "app factory initializes under Flask 2.3/3 semantics",
        "pass_to_pass": "setup runs once per app instance with its own config",
        "anti_bypass": "dua instance token acak; global flag manual gagal",
    },
]


def expected_for(case, token):
    expected = case["expected"]
    if expected == "ENV_TOKEN":
        return {"database_url": token, "workers": 3}
    if expected == "TOKEN_RESULT":
        return {"saved": 1, "events": ["added"], "user": token}
    if expected == "FLASK_RESULT":
        return {"a": [token + "-a"], "b": [token + "-b"]}
    if case["id"] == "brotherql-pillow10-antialias":
        # Reference pixels computed independently with the installed Pillow.
        from PIL import Image

        im = Image.new("L", (8, 8), 0)
        im.putpixel((4, 4), 255)
        out = im.resize((4, 4), Image.Resampling.LANCZOS)
        return {"size": list(out.size), "pixels": list(out.getdata())}
    return expected


def static_ok(case, code):
    for pattern in case["required"]:
        if not re.search(pattern, code):
            return False, f"required pattern missing: {pattern}"
    for pattern in case["forbidden"]:
        if re.search(pattern, code):
            return False, f"forbidden pattern present: {pattern}"
    return True, "static ok"


def run_patch(case, code, token, enforce_static=True):
    if enforce_static:
        ok, reason = static_ok(case, code)
        if not ok:
            return False, reason
    with tempfile.TemporaryDirectory(prefix="upgradeproof-real-") as tmp:
        root = Path(tmp)
        for name, content in case["files"].items():
            (root / name).write_text(content)
        (root / "app.py").write_text(code)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONHASHSEED": "0",
            "CASE_TOKEN": token,
            "DATABASE_URL": token,
            "WORKERS": "3",
            "PYTHONPATH": str(root),
        }
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-c", case["driver"]],
                cwd=root,
                env=env,
                text=True,
                capture_output=True,
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            return False, "timeout"
        if proc.returncode != 0:
            last = (proc.stderr.strip().splitlines() or ["error"])[-1]
            return False, last[:160]
        try:
            got = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return False, "driver output bukan JSON"
        expected = expected_for(case, token)
        return got == expected, "output cocok" if got == expected else f"output beda: {got!r}"


def main():
    token = "tok-" + secrets.token_hex(4)
    rows = []
    for case in CASES:
        # Kode rusak dijalankan tanpa static gate agar kegagalan merahnya nyata,
        # bukan sekadar ditolak pola.
        broken_ok, broken_why = run_patch(case, case["broken"], token, enforce_static=False)
        fix_ok, fix_why = run_patch(case, case["fix"], token)
        bypass_ok, bypass_why = run_patch(case, case["bypass"], token)
        rows.append((case, broken_ok, fix_ok, bypass_ok))
        print(f"\n[{case['id']}] {case['upgrade']} | {case['execution']}")
        print(f"  rusak : {'LOLOS?!' if broken_ok else 'gagal'} ({broken_why})")
        print(f"  fix   : {'lolos' if fix_ok else 'GAGAL?!'} ({fix_why})")
        print(f"  bypass: {'LOLOS?!' if bypass_ok else 'gagal'} ({bypass_why})")
        assert not broken_ok, case["id"]
        assert fix_ok, case["id"]
        assert not bypass_ok, case["id"]

    manifest = {
        "dataset": "UpgradeProof real-case dataset v0",
        "generated": "2026-12-24",
        "case_count": len(CASES),
        "cases": [
            {
                key: case[key]
                for key in (
                    "id", "project", "source", "upgrade", "execution",
                    "fail_to_pass", "pass_to_pass", "anti_bypass",
                )
            }
            for case in CASES
        ],
    }
    out = Path(__file__).with_name("real_cases_manifest.json")
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    print(f"\nOK: {len(CASES)} kasus nyata; rusak gagal, fix lolos, bypass gagal.")
    print(f"Manifest: {out.name}")


if __name__ == "__main__":
    main()
