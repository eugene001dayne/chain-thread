"""Check the INSTALLED package, the way a user gets it (used by CI).

    python tests/check_installed_package.py base     # plain install, no extras
    python tests/check_installed_package.py server   # with the [server] extra

Run it with the Python of the environment the wheel was installed into. It is
not collected by pytest: it tests the built package, not the source tree.
"""

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def check(condition, message):
    if not condition:
        print(f"FAILED: {message}")
        sys.exit(1)
    print(f"ok: {message}")


def main(mode):
    import chainthread

    location = Path(chainthread.__file__).resolve()
    check(HERE.parent not in location.parents or "site-packages" in location.parts,
          f"the installed package is used, not the source tree ({location})")
    command = shutil.which("chainthread", path=sysconfig.get_path("scripts"))
    check(command is not None, "the chainthread command was installed")

    work = Path(tempfile.mkdtemp())
    env = {**os.environ, "CHAINTHREAD_HOME": str(work / "home")}

    def run(*args):
        return subprocess.run([command, *args], capture_output=True, text=True, encoding="utf-8",
                              cwd=work, env=env, timeout=120)

    check(run("--version").stdout.strip() == f"chainthread {chainthread.__version__}", "--version")
    vectors = json.loads((HERE / "vectors" / "attestation-v1.json").read_text(encoding="utf-8"))
    (work / "chain.json").write_text(json.dumps([r["envelope"] for r in vectors["records"]]), encoding="utf-8")
    (work / "key.json").write_text(json.dumps(vectors["key"]["publicJwk"]), encoding="utf-8")
    result = run("verify", "chain.json", "--key", "key.json")
    check(result.returncode == 0 and json.loads(result.stdout)["ok"], "verify accepts the golden vectors")
    check(importlib.util.find_spec("adapters") is None and importlib.util.find_spec("tests") is None,
          "no stray top-level packages were installed")

    from chainthread import ChainThread

    check(callable(ChainThread), "the client can be imported")

    if mode == "base":
        check(importlib.util.find_spec("fastapi") is None and importlib.util.find_spec("uvicorn") is None,
              "a plain install brings no web server")
        result = run("serve")
        check(result.returncode == 2 and "chainthread[server]" in result.stderr, "serve explains how to get the server")
        return

    created = run("keys", "create")
    check(created.returncode == 0 and "ctk_" in created.stdout, "keys create")
    secret = next(word for word in created.stdout.split() if word.startswith("ctk_"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # Started through python, not the launcher, so that terminate() stops the server itself on Windows.
    server = subprocess.Popen([sys.executable, "-m", "chainthread", "serve", "--port", str(port)], cwd=work, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(120):
            try:
                urllib.request.urlopen(f"{url}/health", timeout=2)
                break
            except OSError:
                time.sleep(0.5)
        with urllib.request.urlopen(f"{url}/health", timeout=10) as response:
            check(json.load(response)["status"] == "ok", "the installed server starts and is healthy")
        request = urllib.request.Request(f"{url}/chains", headers={"Authorization": f"Bearer {secret}"})
        with urllib.request.urlopen(request, timeout=10) as response:
            check(response.status == 200, "it accepts the key")
        with ChainThread(api_key=secret, base_url=url) as client:
            chain = client.create_chain("installed")["chain_id"]
            sent = client.send_envelope(chain, "a", "r", "b", "s", {"n": 1}, "check")
            check(sent["status"] == "delivered", "the installed client hands off an envelope")
            check(client.verify_chain(chain)["ok"] is True, "and the chain verifies")
    finally:
        server.terminate()
        server.wait(timeout=30)


if __name__ == "__main__":
    main(sys.argv[1])
    print("PACKAGE CHECK PASSED")
