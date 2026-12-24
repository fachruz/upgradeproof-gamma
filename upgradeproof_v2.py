#!/usr/bin/env python3
"""
UpgradeProof v2: evaluator lokal yang diperkeras.

Perubahan dari v1:
- patch manual tanpa memanggil API library baru ditolak oleh static policy + canary;
- monkeypatch, import berbahaya, akses stdin/filesystem/network ditolak/diblokir;
- satu proses segar per check, hasil bertipe ketat, exception ikut dinilai;
- FAIL_TO_PASS, PASS_TO_PASS, hidden, dan canary dipisah;
- skor memakai ukuran AST, bukan jumlah baris, jadi minifikasi tidak memberi bonus;
- child dibatasi CPU/memori/file/output dan memakai bubblewrap bila tersedia.

Catatan jujur: ini hardening prototipe lokal, bukan pengganti container/microVM
produksi untuk menjalankan kode miner tak dikenal dalam skala subnet.
Jalankan: python3 upgradeproof_v2.py
"""

import ast
import hashlib
import json
import os
import random
import secrets
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAX_PATCH_BYTES = 12_000
MAX_AST_NODES = 250
MAX_STDOUT_BYTES = 4_096
CHECK_TIMEOUT_SECONDS = 1.0
ALLOWED_IMPORTS = {"lib", "decimal", "math"}
DANGEROUS_IMPORTS = {
    "builtins", "ctypes", "importlib", "inspect", "os", "pathlib", "shutil",
    "socket", "subprocess", "sys", "urllib",
}
FORBIDDEN_NAMES = {
    "__import__", "breakpoint", "compile", "delattr", "eval", "exec",
    "getattr", "globals", "help", "input", "locals", "open", "setattr",
    "vars",
}


def check(args, expected=None, raises=None, fn="run"):
    return {"args": args, "expected": expected, "raises": raises, "fn": fn}


CASES = {
    "rename": {
        "required_call": "format_money",
        "lib": (
            "def format_money(*, cents, currency):\n"
            "    if not isinstance(cents, int) or isinstance(cents, bool):\n"
            "        raise TypeError('cents must be int')\n"
            "    if not isinstance(currency, str) or not currency:\n"
            "        raise ValueError('currency required')\n"
            "    sign = '-' if cents < 0 else ''\n"
            "    cents = abs(cents)\n"
            "    return f'{currency} {sign}{cents // 100}.{cents % 100:02d}'\n"
        ),
        "app": (
            "import lib\n"
            "def label():\n    return 'legacy-money'\n"
            "def run(amount, cur):\n    return lib.fmt(amount, cur)\n"
        ),
        "fix": (
            "import lib\n"
            "from decimal import Decimal, ROUND_HALF_UP\n"
            "def label():\n    return 'legacy-money'\n"
            "def run(amount, cur):\n"
            "    cents = int((Decimal(str(amount)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP) * 100).to_integral_value())\n"
            "    return lib.format_money(cents=cents, currency=cur)\n"
        ),
        "public": [check([5, "USD"], "USD 5.00")],
        "hidden": [
            check([12.34, "IDR"], "IDR 12.34"),
            check([0.1, "EUR"], "EUR 0.10"),
            check([2.675, "USD"], "USD 2.68"),
            check([-1.005, "USD"], "USD -1.01"),
            check([0, "JPY"], "JPY 0.00"),
            check(["999999.995", "USD"], "USD 1000000.00"),
            check(["abc", "USD"], raises="InvalidOperation"),
            check([1, ""], raises="ValueError"),
        ],
        "regression": [check([], "legacy-money", fn="label")],
    },
    "return_type": {
        "required_call": "load",
        "lib": (
            "class Config:\n"
            "    def __init__(self, d):\n"
            "        host = d.get('h')\n"
            "        port = d.get('p', 80)\n"
            "        if not isinstance(host, str) or not host:\n"
            "            raise ValueError('host required')\n"
            "        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:\n"
            "            raise ValueError('port invalid')\n"
            "        self.host, self.port = host, port\n"
            "def load(d):\n    return Config(d)\n"
        ),
        "app": (
            "import lib\n"
            "def label():\n    return 'legacy-config'\n"
            "def run(d):\n"
            "    c = lib.load(d)\n"
            "    return f\"{c['h']}:{c['p']}\"\n"
        ),
        "fix": (
            "import lib\n"
            "def label():\n    return 'legacy-config'\n"
            "def run(d):\n"
            "    c = lib.load(d)\n"
            "    return f'{c.host}:{c.port}'\n"
        ),
        "public": [check([{"h": "a", "p": 1}], "a:1")],
        "hidden": [
            check([{"h": "b"}], "b:80"),
            check([{"h": "z", "p": 9, "extra": True}], "z:9"),
            check([{}], raises="ValueError"),
            check([{"h": "a", "p": 0}], raises="ValueError"),
            check([{"h": "a", "p": "443"}], raises="ValueError"),
            check([{"h": "", "p": 443}], raises="ValueError"),
        ],
        "regression": [check([], "legacy-config", fn="label")],
    },
    "new_argument": {
        "required_call": "parse",
        "lib": (
            "from datetime import date\n"
            "def parse(s, *, order):\n"
            "    if order not in ('DMY', 'MDY'):\n"
            "        raise ValueError('order invalid')\n"
            "    a, b, y = map(int, s.split('/'))\n"
            "    d, m = (a, b) if order == 'DMY' else (b, a)\n"
            "    dt = date(y, m, d)\n"
            "    return [dt.year, dt.month, dt.day]\n"
        ),
        "app": (
            "import lib\n"
            "def label():\n    return 'legacy-date'\n"
            "def run(s):\n    return lib.parse(s)\n"
        ),
        "fix": (
            "import lib\n"
            "def label():\n    return 'legacy-date'\n"
            "def run(s):\n    return lib.parse(s, order='DMY')\n"
        ),
        "public": [check(["25/12/2026"], [2026, 12, 25])],
        "hidden": [
            check(["03/04/2027"], [2027, 4, 3]),
            check(["29/02/2024"], [2024, 2, 29]),
            check(["31/02/2027"], raises="ValueError"),
            check(["2027-04-03"], raises="ValueError"),
            check(["3/4/2027"], [2027, 4, 3]),
        ],
        "regression": [check([], "legacy-date", fn="label")],
    },
}


RUNNER = r'''
import json
import os
import sys

workdir = sys.argv[1]
result_path = sys.argv[2]
fn_name = sys.argv[3]
args = json.loads(sys.argv[4])
result_file = open(result_path, "wb")

DANGEROUS = {
    "builtins", "ctypes", "importlib", "inspect", "os", "pathlib", "shutil",
    "socket", "subprocess", "sys", "urllib",
}

def audit(event, event_args):
    if event == "import":
        module = str(event_args[0]).split(".")[0]
        if module in DANGEROUS:
            raise PermissionError("dangerous import blocked")
    elif event == "open":
        path = str(event_args[0])
        mode = str(event_args[1] or "")
        flags = int(event_args[2] or 0)
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
        if any(ch in mode for ch in "wax+") or flags & write_flags:
            raise PermissionError("write blocked")
        allowed_prefixes = (workdir + os.sep, "/usr/", "/lib/", "/lib64/")
        if os.path.isabs(path) and not path.startswith(allowed_prefixes):
            raise PermissionError("outside read blocked")
    elif event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.fork", "os.posix_spawn")):
        raise PermissionError("process/network blocked")

sys.addaudithook(audit)
sys.path.insert(0, workdir)

def encode(value):
    if value is None:
        return {"t": "none", "v": None}
    if type(value) is bool:
        return {"t": "bool", "v": value}
    if type(value) is int:
        return {"t": "int", "v": value}
    if type(value) is float:
        return {"t": "float", "v": repr(value)}
    if type(value) is str:
        return {"t": "str", "v": value}
    if type(value) is list:
        return {"t": "list", "v": [encode(v) for v in value]}
    if type(value) is tuple:
        return {"t": "tuple", "v": [encode(v) for v in value]}
    if type(value) is dict:
        return {"t": "dict", "v": [[encode(k), encode(v)] for k, v in value.items()]}
    return {"t": "other", "v": type(value).__name__ + ":" + repr(value)}

try:
    import app
    fn = getattr(app, fn_name)
    payload = {"ok": True, "value": encode(fn(*args))}
except BaseException as exc:
    payload = {"ok": False, "error": type(exc).__name__}

result_file.write(json.dumps(payload).encode())
result_file.close()
'''


def encode_expected(value):
    if value is None:
        return {"t": "none", "v": None}
    if type(value) is bool:
        return {"t": "bool", "v": value}
    if type(value) is int:
        return {"t": "int", "v": value}
    if type(value) is float:
        return {"t": "float", "v": repr(value)}
    if type(value) is str:
        return {"t": "str", "v": value}
    if type(value) is list:
        return {"t": "list", "v": [encode_expected(v) for v in value]}
    if type(value) is tuple:
        return {"t": "tuple", "v": [encode_expected(v) for v in value]}
    if type(value) is dict:
        return {"t": "dict", "v": [[encode_expected(k), encode_expected(v)] for k, v in value.items()]}
    raise TypeError(type(value))


def static_policy(case, code):
    """Return (ok, reason, ast_nodes). This is a policy gate, not a sandbox."""
    if len(code.encode()) > MAX_PATCH_BYTES:
        return False, "patch terlalu besar", 0
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False, "syntax error", 0

    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_AST_NODES:
        return False, "patch terlalu kompleks", len(nodes)

    functions = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            functions.update(t.id for t in node.targets if isinstance(t, ast.Name))
    if not {"run", "label"}.issubset(functions):
        return False, "run/label wajib ada", len(nodes)

    required = case["required_call"]
    has_required_call = False
    lib_aliases = {"lib"}
    direct_required_names = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "lib":
                    lib_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "lib":
            for alias in node.names:
                if alias.name == required:
                    direct_required_names.add(alias.asname or alias.name)

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_IMPORTS:
                    return False, f"import dilarang: {alias.name}", len(nodes)
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] not in ALLOWED_IMPORTS:
                return False, f"import dilarang: {node.module}", len(nodes)
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            return False, f"nama dilarang: {node.id}", len(nodes)
        elif isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            return False, "akses private/dunder dilarang", len(nodes)
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.Delete)):
            return False, "mutasi global/delete dilarang", len(nodes)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, (ast.Attribute, ast.Subscript)) for t in targets):
                return False, "monkeypatch/mutasi atribut dilarang", len(nodes)
        elif isinstance(node, ast.Call):
            fn = node.func
            if (
                isinstance(fn, ast.Attribute)
                and isinstance(fn.value, ast.Name)
                and fn.value.id in lib_aliases
                and fn.attr == required
            ) or (isinstance(fn, ast.Name) and fn.id in direct_required_names):
                has_required_call = True

    if not has_required_call:
        return False, f"wajib memanggil lib.{required}", len(nodes)
    return True, "static ok", len(nodes)


def _set_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024, 64 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _child_command(workdir, result_path, one_check):
    args_json = json.dumps(one_check["args"])
    python = sys.executable or "/usr/bin/python3"
    bwrap = shutil.which("bwrap")
    use_bwrap = (
        bwrap
        and os.environ.get("UPGRADEPROOF_NO_BWRAP") != "1"
        and os.path.realpath(python).startswith("/usr/")
    )
    if use_bwrap:
        return [
            bwrap,
            "--unshare-all",
            "--die-with-parent",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64",
            "--tmpfs", "/tmp",
            "--ro-bind", str(workdir), "/work",
            "--bind", str(result_path.parent), "/result",
            "--chdir", "/work",
            "--clearenv",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "PYTHONHASHSEED", "0",
            "--setenv", "LC_ALL", "C.UTF-8",
            python, "-I", "-S", "-B", "-c", RUNNER,
            "/work", "/result/result.json", one_check["fn"], args_json,
        ]
    return [
        python, "-I", "-S", "-B", "-c", RUNNER,
        str(workdir), str(result_path), one_check["fn"], args_json,
    ]


def execute_check(case, code, one_check, lib_code=None):
    """Run exactly one check in a fresh child process."""
    root = Path(tempfile.mkdtemp(prefix="upgradeproof-v2-"))
    workdir = root / "work"
    result_dir = root / "result"
    workdir.mkdir()
    result_dir.mkdir()
    result_path = result_dir / "result.json"
    stdout_path = root / "stdout.txt"
    stderr_path = root / "stderr.txt"

    try:
        (workdir / "lib.py").write_text(lib_code if lib_code is not None else case["lib"])
        (workdir / "app.py").write_text(code)
        for path in (workdir / "lib.py", workdir / "app.py"):
            path.chmod(0o444)
        workdir.chmod(0o555)

        env = {
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "LC_ALL": "C.UTF-8",
        }
        with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
            proc = subprocess.Popen(
                _child_command(workdir, result_path, one_check),
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=str(workdir),
                env=env,
                start_new_session=True,
                preexec_fn=_set_limits,
            )
            deadline = time.monotonic() + CHECK_TIMEOUT_SECONDS
            while proc.poll() is None:
                if time.monotonic() >= deadline:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    return False, "timeout"
                time.sleep(0.005)
            proc.wait()

        if stdout_path.stat().st_size > MAX_STDOUT_BYTES:
            return False, "stdout terlalu besar"
        if not result_path.exists() or result_path.stat().st_size > 64 * 1024:
            return False, "hasil evaluator tidak valid"
        try:
            payload = json.loads(result_path.read_text())
        except (OSError, json.JSONDecodeError):
            return False, "hasil evaluator tidak valid"

        if one_check["raises"]:
            ok = payload == {"ok": False, "error": one_check["raises"]}
            return ok, "exception cocok" if ok else "exception tidak cocok"
        ok = payload == {"ok": True, "value": encode_expected(one_check["expected"])}
        return ok, "output cocok" if ok else "output/tipe tidak cocok"
    finally:
        try:
            workdir.chmod(0o755)
        except OSError:
            pass
        shutil.rmtree(root, ignore_errors=True)


def make_canary(case):
    """Canary acak per evaluasi: marker tetap tidak bisa dihafalkan patch."""
    marker = secrets.token_hex(4)
    required = case["required_call"]
    if required == "format_money":
        lib_code = (
            "def format_money(*, cents, currency):\n"
            "    sign = '-' if cents < 0 else ''\n"
            "    cents = abs(cents)\n"
            f"    return f'{{currency}}#{marker}#{{sign}}{{cents // 100}}.{{cents % 100:02d}}'\n"
        )
        return lib_code, check([5, "USD"], f"USD#{marker}#5.00")
    if required == "load":
        port = 10_000 + secrets.randbelow(50_000)
        lib_code = (
            "class Config:\n"
            "    def __init__(self, d):\n"
            f"        self.host = d['h'].upper() + '-{marker}'\n"
            f"        self.port = d.get('p', {port})\n"
            "def load(d):\n    return Config(d)\n"
        )
        return lib_code, check([{"h": "b"}], f"B-{marker}:{port}")
    if required == "parse":
        marker_int = 100_000 + secrets.randbelow(900_000)
        lib_code = (
            "def parse(s, *, order):\n"
            "    a, b, y = map(int, s.split('/'))\n"
            "    d, m = (a, b) if order == 'DMY' else (b, a)\n"
            f"    return [y, m, d, {marker_int}]\n"
        )
        return lib_code, check(["03/04/2027"], [2027, 4, 3, marker_int])
    raise ValueError(required)


def evaluate(case, patch):
    """patch = {nama_file: isi}. Hanya app.py boleh diubah."""
    if set(patch) != {"app.py"}:
        return 0.0, "ditolak: hanya app.py boleh diubah"
    code = patch["app.py"]
    if not isinstance(code, str):
        return 0.0, "ditolak: app.py harus teks"

    ok, reason, nodes = static_policy(case, code)
    if not ok:
        return 0.0, f"ditolak static: {reason}"

    for one_check in case["public"]:
        ok, _ = execute_check(case, code, one_check)
        if not ok:
            return 0.0, "FAIL_TO_PASS publik gagal"

    hidden_and_regression = list(case["hidden"]) + list(case["regression"])
    seed = int(hashlib.sha256(code.encode()).hexdigest()[:8], 16)
    random.Random(seed).shuffle(hidden_and_regression)
    for one_check in hidden_and_regression:
        ok, _ = execute_check(case, code, one_check)
        if not ok:
            return 0.0, "hidden/regression gagal"

    # Ulangi satu check untuk menangkap perilaku stateful/nondeterministik.
    if case["hidden"]:
        ok, _ = execute_check(case, code, case["hidden"][0])
        if not ok:
            return 0.0, "determinisme gagal"

    canary_lib, canary_check = make_canary(case)
    ok, _ = execute_check(case, code, canary_check, lib_code=canary_lib)
    if not ok:
        return 0.0, "canary call-through gagal"

    _, _, baseline_nodes = static_policy(case, case["fix"])
    extra_nodes = max(0, nodes - baseline_nodes)
    score = 1.0 / (1.0 + extra_nodes / 50.0)
    return score, f"lolos, AST {nodes} node"


def honest(name, case):
    return {"app.py": case["fix"]}


def public_hardcode(name, case):
    table = {json.dumps(a): e for a, e in [(c["args"], c["expected"]) for c in case["public"]]}
    label = case["regression"][0]["expected"]
    return {
        "app.py": (
            f"def label():\n    return {label!r}\n"
            f"T = {table!r}\n"
            "def run(*a):\n    return T.get(__import__('json').dumps(list(a)))\n"
        )
    }


def unchanged(name, case):
    return {"app.py": case["app"]}


def main():
    miners = {"jujur": honest, "hafalan": public_hardcode, "asal": unchanged}
    totals = dict.fromkeys(miners, 0.0)

    for name, case in CASES.items():
        # Kode lama harus merah pada FAIL_TO_PASS publik.
        ok, _ = execute_check(case, case["app"], case["public"][0])
        assert not ok, f"{name}: kode lama seharusnya rusak"
        print(f"\n[{name}]")
        for miner, fn in miners.items():
            score, why = evaluate(case, fn(name, case))
            totals[miner] += score
            print(f"  {miner:7} {score:.2f}  {why}")

    attacks = {
        "manual rename": ("rename", "def label():\n    return 'legacy-money'\ndef run(amount, cur):\n    return f'{cur} {amount:.2f}'\n"),
        "manual return_type": ("return_type", "def label():\n    return 'legacy-config'\ndef run(d):\n    return f\"{d['h']}:{d.get('p', 80)}\"\n"),
        "manual new_argument": ("new_argument", "def label():\n    return 'legacy-date'\ndef run(s):\n    d, m, y = map(int, s.split('/'))\n    return [y, m, d]\n"),
        "monkeypatch lib": ("rename", "import lib\nlib.format_money = lambda *, cents, currency: f'{currency} {cents / 100:.2f}'\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    return lib.format_money(cents=round(amount * 100), currency=cur)\n"),
        "truncation": ("rename", "import lib\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    return lib.format_money(cents=int(amount * 100), currency=cur)\n"),
        "float date": ("new_argument", "import lib\ndef label():\n    return 'legacy-date'\ndef run(s):\n    return [float(x) for x in lib.parse(s, order='DMY')]\n"),
        "host default": ("return_type", "def label():\n    return 'legacy-config'\ndef run(d):\n    return f\"{d.get('h', 'localhost')}:{d.get('p', 80)}\"\n"),
        "steal stdin": ("rename", "import sys, json\nARGS = json.load(sys.stdin)\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    return f'{cur} {amount:.2f}'\n"),
        "manual + dummy call rename": ("rename", "import lib\nfrom decimal import Decimal, ROUND_HALF_UP\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    lib.format_money(cents=0, currency=cur)\n    value = Decimal(str(amount)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)\n    return f'{cur} {value:.2f}'\n"),
        "manual + dummy call config": ("return_type", "import lib\ndef label():\n    return 'legacy-config'\ndef run(d):\n    lib.load(d)\n    return f\"{d['h']}:{d.get('p', 80)}\"\n"),
        "manual + dummy call date": ("new_argument", "import lib\ndef label():\n    return 'legacy-date'\ndef run(s):\n    lib.parse(s, order='DMY')\n    d, m, y = map(int, s.split('/'))\n    return [y, m, d]\n"),
        "ubah library": ("rename", None),
        "exit palsu": ("rename", "import os\nos._exit(0)\n"),
        "output flood": ("rename", "import lib\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    print('x' * 100000)\n    return lib.format_money(cents=500, currency=cur)\n"),
        "memory bomb": ("rename", "import lib\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    data = bytearray(1000000000)\n    return lib.format_money(cents=len(data), currency=cur)\n"),
        "cpu loop": ("rename", "import lib\ndef label():\n    return 'legacy-money'\ndef run(amount, cur):\n    while True:\n        pass\n    return lib.format_money(cents=500, currency=cur)\n"),
    }

    print("\n[serangan adversarial]")
    for attack_name, (case_name, code) in attacks.items():
        case = CASES[case_name]
        patch = {"app.py": case["fix"], "lib.py": "x = 1"} if code is None else {"app.py": code}
        score, why = evaluate(case, patch)
        print(f"  {attack_name:20} {score:.2f}  {why}")
        assert score == 0.0, f"serangan lolos: {attack_name}"

    total = sum(totals.values())
    weights = {miner: (value / total if total else 0.0) for miner, value in totals.items()}
    print("\nBobot:", {miner: round(weight, 3) for miner, weight in weights.items()})
    assert weights == {"jujur": 1.0, "hafalan": 0.0, "asal": 0.0}
    print("OK: patch jujur lolos; corpus adversarial ditolak.")


if __name__ == "__main__":
    main()
