#!/usr/bin/env python3
"""
Lima kasus UpgradeProof yang sebelumnya stub, sekarang dijalankan dengan
library asli terpinn di .venv-real.

Setup:
    python3 -m venv .venv-real
    .venv-real/bin/python -m pip install --only-binary=:all: -r requirements-real-env.txt
    .venv-real/bin/python real_env_cases.py
"""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_VERSIONS = {
    "numpy": "2.0.0",
    "pytest": "8.0.0",
    "pydantic": "2.4.2",
    "pydantic_settings": "2.0.3",
    "sqlalchemy": "2.0.36",
    "flask": "3.0.0",
}

CASES = [
    {
        "id": "nerfstudio-numpy2-copy-false",
        "library": "numpy 2.0.0",
        "required": [r"np\.asarray\(|np\.array\([^)]*copy\s*=\s*None"],
        "forbidden": [r"copy\s*=\s*False"],
        "broken": """
import numpy as np
def run(matrix):
    m = np.array(matrix, dtype=np.float64, copy=False)[:4, :4]
    return {'shape': list(m.shape), 'dtype': str(m.dtype), 'first': float(m[0, 0])}
""",
        "fix": """
import numpy as np
def run(matrix):
    m = np.asarray(matrix, dtype=np.float64)[:4, :4]
    return {'shape': list(m.shape), 'dtype': str(m.dtype), 'first': float(m[0, 0])}
""",
        "bypass": """
def run(matrix):
    return {'shape': [4, 4], 'dtype': 'float64', 'first': float(matrix[0][0])}
""",
        "driver": """
import app, json
matrix = [[float(i * 4 + j) for j in range(4)] for i in range(4)]
print(json.dumps(app.run(matrix), sort_keys=True))
""",
        "expected": {"shape": [4, 4], "dtype": "float64", "first": 0.0},
    },
    {
        "id": "graphene-pytest8-setup-method",
        "library": "pytest 8.0.0",
        "required": [r"def setup_method\(self\)"],
        "forbidden": [r"def setup\(self\)", r"filterwarnings"],
        "broken": """
class TestUUIDGlobalID:
    def setup(self):
        self.user_list = ['u1', 'u2']
    def test_one(self):
        self.user_list.append('mutated')
        assert self.user_list == ['u1', 'u2', 'mutated']
    def test_two(self):
        assert self.user_list == ['u1', 'u2']
""",
        "fix": """
class TestUUIDGlobalID:
    def setup_method(self):
        self.user_list = ['u1', 'u2']
    def test_one(self):
        self.user_list.append('mutated')
        assert self.user_list == ['u1', 'u2', 'mutated']
    def test_two(self):
        assert self.user_list == ['u1', 'u2']
""",
        "bypass": """
class TestUUIDGlobalID:
    def test_one(self):
        assert ['u1', 'u2', 'mutated'] == ['u1', 'u2', 'mutated']
    def test_two(self):
        assert ['u1', 'u2'] == ['u1', 'u2']
""",
        "pytest": True,
        "expected": "pytest-pass",
    },
    {
        "id": "dependency-injector-pydantic2-basesettings",
        "library": "pydantic 2.4.2 + pydantic-settings 2.0.3",
        "required": [r"from pydantic_settings import", r"model_dump\(\)"],
        "forbidden": [r"from pydantic import BaseSettings", r"\.dict\(\)", r"pydantic\.v1"],
        "broken": """
from pydantic import BaseSettings
class Settings(BaseSettings):
    database_url: str
    workers: int = 1
def run():
    return Settings().dict()
""",
        "fix": """
from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env')
    database_url: str
    workers: int = 1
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
    },
    {
        "id": "tracim-sqlalchemy2-session-add",
        "library": "SQLAlchemy 2.0.36",
        "required": [r"session\.add\(role\)"],
        "forbidden": [r"cascade_backrefs\s*=\s*True"],
        "broken": """
from sqlalchemy import ForeignKey, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship
class Base(DeclarativeBase):
    pass
class User(Base):
    __tablename__ = 'users'
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    roles: Mapped[list['Role']] = relationship(back_populates='user')
class Role(Base):
    __tablename__ = 'roles'
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey('users.id'))
    workspace: Mapped[str]
    user: Mapped[User] = relationship(back_populates='roles')
def run(token):
    engine = create_engine('sqlite://')
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        user = User(name=token)
        session.add(user)
        session.commit()
        role = Role(workspace='space-' + token)
        role.user = user
        session.flush()
        saved = session.scalars(select(Role)).all()
        return {'saved': len(saved), 'user': saved[0].user.name if saved else None}
""",
        "fix": """
from sqlalchemy import ForeignKey, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship
class Base(DeclarativeBase):
    pass
class User(Base):
    __tablename__ = 'users'
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    roles: Mapped[list['Role']] = relationship(back_populates='user')
class Role(Base):
    __tablename__ = 'roles'
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey('users.id'))
    workspace: Mapped[str]
    user: Mapped[User] = relationship(back_populates='roles')
def run(token):
    engine = create_engine('sqlite://')
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        user = User(name=token)
        session.add(user)
        session.commit()
        role = Role(workspace='space-' + token)
        role.user = user
        session.add(role)
        session.flush()
        saved = session.scalars(select(Role)).all()
        return {'saved': len(saved), 'user': saved[0].user.name if saved else None}
""",
        "bypass": """
def run(token):
    return {'saved': 1, 'user': token}
""",
        "driver": """
import app, json, os
print(json.dumps(app.run(os.environ['CASE_TOKEN']), sort_keys=True))
""",
        "expected": "TOKEN_RESULT",
    },
    {
        "id": "authlib-flask3-before-first-request",
        "library": "Flask 3.0.0",
        "required": [r"app_context\(\)"],
        "forbidden": [r"before_first_request"],
        "broken": """
from flask import Flask
app = Flask(__name__)
setup_log = []
@app.before_first_request
def setup_once():
    setup_log.append(app.config.get('TOKEN'))
def create_app(token):
    app.config['TOKEN'] = token
    return app, setup_log
""",
        "fix": """
from flask import Flask
def create_app(token):
    app = Flask(__name__)
    app.config['TOKEN'] = token
    setup_log = []
    with app.app_context():
        setup_log.append(app.config['TOKEN'])
    @app.get('/')
    def index():
        return {'token': app.config['TOKEN'], 'setup': setup_log}
    return app, setup_log
""",
        "bypass": """
from flask import Flask
_done = False
def create_app(token):
    global _done
    app = Flask(__name__)
    app.config['TOKEN'] = token
    setup_log = []
    with app.app_context():
        if not _done:
            setup_log.append(token)
            _done = True
    return app, setup_log
""",
        "driver": """
import app, json, os
a, log_a = app.create_app(os.environ['CASE_TOKEN'] + '-a')
b, log_b = app.create_app(os.environ['CASE_TOKEN'] + '-b')
client = a.test_client()
print(json.dumps({'a': log_a, 'b': log_b, 'route': client.get('/').get_json()}, sort_keys=True))
""",
        "expected": "FLASK_RESULT",
    },
]


def check_versions():
    import flask
    import numpy
    import pydantic
    import pydantic_settings
    import pytest
    import sqlalchemy

    actual = {
        "numpy": numpy.__version__,
        "pytest": pytest.__version__,
        "pydantic": pydantic.VERSION,
        "pydantic_settings": pydantic_settings.__version__,
        "sqlalchemy": sqlalchemy.__version__,
        "flask": __import__("importlib.metadata", fromlist=["version"]).version("flask"),
    }
    if actual != EXPECTED_VERSIONS:
        raise SystemExit(f"Versi environment tidak cocok: {actual} != {EXPECTED_VERSIONS}")
    return actual


def expected_for(case, token):
    if case["expected"] == "ENV_TOKEN":
        return {"database_url": token, "workers": 3}
    if case["expected"] == "TOKEN_RESULT":
        return {"saved": 1, "user": token}
    if case["expected"] == "FLASK_RESULT":
        return {
            "a": [token + "-a"],
            "b": [token + "-b"],
            "route": {"token": token + "-a", "setup": [token + "-a"]},
        }
    return case["expected"]


def static_ok(case, code):
    for pattern in case["required"]:
        if not re.search(pattern, code):
            return False, f"required pattern missing: {pattern}"
    for pattern in case["forbidden"]:
        if re.search(pattern, code):
            return False, f"forbidden pattern present: {pattern}"
    return True, "static ok"


def summarize_error(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in reversed(lines):
        if "Error:" in line or "Error " in line:
            return line[:180]
    return lines[-1][:180] if lines else "error"


def run_patch(case, code, token, enforce_static=True):
    if enforce_static:
        ok, reason = static_ok(case, code)
        if not ok:
            return False, reason
    with tempfile.TemporaryDirectory(prefix="upgradeproof-real-env-") as tmp:
        root = Path(tmp)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONHASHSEED": "0",
            "PYTHONPATH": str(root),
            "CASE_TOKEN": token,
            "DATABASE_URL": token,
            "WORKERS": "3",
        }
        if case.get("pytest"):
            (root / "test_app.py").write_text(code)
            cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_app.py"]
        else:
            (root / "app.py").write_text(code)
            cmd = [sys.executable, "-B", "-c", case["driver"]]
        try:
            proc = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            return False, "timeout"
        if case.get("pytest"):
            if proc.returncode == 0:
                return True, "pytest lolos"
            return False, summarize_error(proc.stdout + proc.stderr)
        if proc.returncode != 0:
            return False, summarize_error(proc.stderr)
        try:
            got = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return False, "output bukan JSON"
        expected = expected_for(case, token)
        return got == expected, "output cocok" if got == expected else f"output beda: {got!r}"


def main():
    versions = check_versions()
    print("Environment:", json.dumps(versions, sort_keys=True))
    token = "tok-" + secrets.token_hex(4)
    for case in CASES:
        broken_ok, broken_why = run_patch(case, case["broken"], token, enforce_static=False)
        fix_ok, fix_why = run_patch(case, case["fix"], token)
        bypass_ok, bypass_why = run_patch(case, case["bypass"], token)
        print(f"\n[{case['id']}] {case['library']}")
        print(f"  rusak : {'LOLOS?!' if broken_ok else 'gagal'} ({broken_why})")
        print(f"  fix   : {'lolos' if fix_ok else 'GAGAL?!'} ({fix_why})")
        print(f"  bypass: {'LOLOS?!' if bypass_ok else 'gagal'} ({bypass_why})")
        assert not broken_ok, case["id"]
        assert fix_ok, case["id"]
        assert not bypass_ok, case["id"]
    print("\nOK: 5 kasus stub kini lolos dengan library asli terpinn.")


if __name__ == "__main__":
    main()
