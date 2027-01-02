import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def run(code):
    return subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)


def test_importing_the_package_loads_nothing_but_its_version():
    result = run(
        "import sys, chainthread\n"
        "print(sorted(m for m in sys.modules if m == 'chainthread' or m.startswith('chainthread.')))\n"
        "print(chainthread.__version__)"
    )
    assert result.returncode == 0, result.stderr
    modules, version = result.stdout.splitlines()
    assert modules == "['chainthread', 'chainthread.version']"
    assert version == __import__("chainthread").__version__


def test_the_offline_building_blocks_do_not_pull_in_the_server():
    result = run(
        "import sys\n"
        "import chainthread.attest.dsse, chainthread.attest.chain, chainthread.attest.checkpoint\n"
        "print([m for m in sys.modules if m.startswith('chainthread.server') or m.startswith('chainthread.client') or m in ('fastapi', 'starlette', 'uvicorn', 'httpx')])"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"


def test_the_offline_verifier_does_not_pull_in_the_server_or_the_web_stack():
    result = run(
        "import sys\n"
        "import chainthread.verify\n"
        "print([m for m in sys.modules if m.startswith('chainthread.server') or m in ('fastapi', 'starlette', 'uvicorn', 'httpx', 'sqlite3', 'pydantic')])"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"


def test_asking_for_the_client_loads_the_http_library_but_not_the_server():
    result = run(
        "import sys\n"
        "from chainthread import ChainThread, ChainThreadError\n"
        "print('httpx' in sys.modules, [m for m in sys.modules if m.startswith('chainthread.server') or m in ('fastapi', 'starlette', 'uvicorn', 'sqlite3')])"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "True []"
