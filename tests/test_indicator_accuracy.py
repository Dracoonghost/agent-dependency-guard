"""Labeled syntax controls, always passed to ADG as inert file bytes.

The positive label identifies a specific static indicator, never malicious
intent or actual execution. Negative cases require no finding and full coverage.
"""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_workspace import ADG

NET_PROC = "source.network-and-process"
CREDENTIAL = "source.credential-and-network"
DECODE = "source.decode-and-execute"
LOADER = "source.native-loader"
START = "python.startup"
INSTALL = "npm.lifecycle"

# Independent calls with undefined operands. No real command, address or secret.
POSITIVE = [
    ("client.py", "requests.get(example)\nsubprocess.run(example)", NET_PROC),
    (
        "client.py",
        "from httpx import post as send\nsend(example)\nos.popen(example)",
        NET_PROC,
    ),
    (
        "client.py",
        "from urllib.request import urlopen as load\nload(example)\nsubprocess.call(example)",
        NET_PROC,
    ),
    ("client.py", "requests.Session().get(example)\nsubprocess.run(example)", NET_PROC),
    ("client.py", "httpx.Client().post(example)\nsubprocess.Popen(example)", NET_PROC),
    (
        "client.py",
        "import requests as api\napi.patch(example)\nsubprocess.check_call(example)",
        NET_PROC,
    ),
    ("client.py", "requests.head(example)\nsubprocess.run(example)", NET_PROC),
    ("client.py", "requests.put(example)\nsubprocess.getoutput(example)", NET_PROC),
    (
        "client.js",
        "fetch(example); require('node:child_process').spawn(example)",
        NET_PROC,
    ),
    ("client.cjs", "require('https').get(example); spawn(example)", NET_PROC),
    (
        "client.ts",
        "import {fetch as read} from 'undici'; read(example); spawn(example)",
        NET_PROC,
    ),
    (
        "client.tsx",
        "import {execFile as start} from 'node:child_process'; fetch(example); start(example)",
        NET_PROC,
    ),
    (
        "client.js",
        "import * as https from 'node:https'; https.request(example); spawnSync(example)",
        NET_PROC,
    ),
    (
        "client.js",
        "const a = require('axios'); a.put(example); spawn(example)",
        NET_PROC,
    ),
    (
        "client.mjs",
        "import {request as req} from 'node:http'; req(example); execSync(example)",
        NET_PROC,
    ),
    ("client.py", "os.getenv('TEST_API_KEY')\nhttpx.get(example)", CREDENTIAL),
    (
        "client.py",
        "keyring.get_password(example, example)\nrequests.post(example)",
        CREDENTIAL,
    ),
    ("client.py", "os.environ['TEST_TOKEN']\nrequests.get(example)", CREDENTIAL),
    ("client.py", "os.environ.get('TEST_PASSWORD')\nrequests.get(example)", CREDENTIAL),
    ("client.js", "const x=process.env.TEST_API_KEY; fetch(example)", CREDENTIAL),
    ("client.js", "const x=process.env['TEST_TOKEN']; fetch(example)", CREDENTIAL),
    ("client.js", "const x=process.env.TEST_SECRET_KEY; fetch(example)", CREDENTIAL),
    ("client.js", "const x=process.env.TEST_CLIENT_SECRET; fetch(example)", CREDENTIAL),
    ("client.py", "open('.npmrc')\nrequests.request(example)", CREDENTIAL),
    ("client.py", "base64.b64decode(example)\ncompile(example)", DECODE),
    (
        "client.py",
        "from binascii import unhexlify as decode\ndecode(example)\ncompile(example)",
        DECODE,
    ),
    ("client.py", "bytes.fromhex(example)\ncompile(example)", DECODE),
    ("client.js", "atob(example); new Function(example)", DECODE),
    ("client.js", "Buffer.from(example,'base64'); new Function(example)", DECODE),
    ("client.js", "Buffer.from(example,'hex'); new Function(example)", DECODE),
    ("client.py", "import ctypes as ffi\nffi.CDLL(example)", LOADER),
    ("client.py", "ctypes.WinDLL(example)", LOADER),
    ("client.py", "ctypes.cdll.LoadLibrary(example)", LOADER),
    ("client.js", "process.dlopen(example)", LOADER),
    (
        "setup.py",
        "import subprocess as sp\nsp.check_output(example)",
        "python.startup-process",
    ),
    (
        "setup.py",
        "from requests import get as read\nread(example)",
        "python.startup-network",
    ),
    ("sitecustomize.py", "os.environ.get('TEST_TOKEN')", "python.startup-credential"),
    ("usercustomize.py", "compile(example)", "python.startup-dynamic"),
    ("init.pth", "import placeholder\n", START),
    ("init.pth", "library\nimport\tplaceholder\n", START),
    ("init.pth", "\ufeffimport placeholder\n", START),
    ("package.json", '{"scripts":{"postinstall":"echo placeholder"}}', INSTALL),
    ("package.json", '{"scripts":{"prepare":"echo placeholder"}}', INSTALL),
    ("package.json", '{"scripts":{"install":"echo placeholder"}}', INSTALL),
    ("binding.gyp", "{}", "npm.native-build"),
    (
        "package.json",
        '{"dependencies":{"demo":"file:local"}}',
        "npm.nonstandard-source",
    ),
]

NEGATIVE = [
    ("client.py", "import requests\nrequests.get(example)"),
    ("client.py", "subprocess.run(example)"),
    ("client.js", "fetch(example)"),
    ("client.ts", "import {spawn} from 'node:child_process'; spawn(example)"),
    ("client.py", "requests.get(example)\nlabel='page_token'"),
    ("client.py", "requests.get(example)\nlogging.info('nextToken')"),
    ("client.py", "requests.get(example)\nmessage='Missing access token'"),
    ("client.py", "requests.get(example)\nlabel='token'"),
    ("client.py", "requests.get(example)\npage=data.get('page_token')"),
    ("client.py", "requests.get(example)\nmessage='see .npmrc for setup'"),
    ("client.py", "subprocess.run(example)\nprint('curl documentation')"),
    ("client.py", "subprocess.run(example)\nhelp_text='requests.get(example)'"),
    ("client.py", "requests.post(example)\n# subprocess.run(example)"),
    ("client.py", "requests.get(example)\nprint('sh -c example')"),
    ("client.js", "fetch(example); const title='password'"),
    ("client.js", "fetch(example); const type='token'"),
    ("client.js", "fetch(example); const marker='pagination_token'"),
    ("client.js", "fetch(example); console.log('See .netrc for setup')"),
    ("client.js", "fetch(example); const opts={'token': false}"),
    ("client.js", "fetch(example); const format='api_key'"),
    ("client.js", "fetch(example); /* spawn(example) */"),
    ("client.js", "const s='new Function(atob(example))'"),
    ("client.js", "const flavor='base64'; new Function(example)"),
    ("client.py", "encoding='base64'\ncompile(example)"),
    ("client.py", "base64.b64decode(example)\nre.compile(example)"),
    ("client.py", "label='ctypes.CDLL(example)'"),
    ("client.js", "const tmpl='process.dlopen(example)'"),
    ("client.js", "const x=Buffer.from(example,'base64')"),
    ("client.ts", "const x=String.fromCharCode(48)"),
    ("client.py", "from base64 import b64decode as decode\ndecode(example)"),
    ("setup.py", "print('curl instructions')"),
    ("setup.py", "print('Optional token')"),
    ("setup.py", "label='password'"),
    ("setup.py", "from setuptools import setup\nsetup(name='example')"),
    ("setup.py", "import subprocess\n# subprocess.call(example)"),
    ("setup.py", "'''requests.post(example)'''"),
    ("init.pth", "# import placeholder\nlib\n"),
    ("init.pth", "  import placeholder\n"),
    ("init.pth", "\timport placeholder\n"),
    ("init.pth", "imported_modules\n"),
    ("package.json", '{"scripts":{"test":"echo placeholder"}}'),
    ("package.json", '{"scripts":{"install-test":"echo placeholder"}}'),
    ("package.json", '{"scripts":{"postinstall":""}}'),
    ("package.json", '{"scripts":{"prepare":"   "}}'),
    ("package.json", '{"dependencies":{"demo":"^1.2.0"}}'),
    ("package.json", '{"dependencies":{"@scope/name":"1.0.0"}}'),
]

# Additional regression cases from reviewing changed findings. Kept separate
# from the initial controls so baseline scores stay reproducible.
REGRESSION_POSITIVE = [
    ("client.py", "os.path.join(root, '.pypirc')\nrequests.get(example)", CREDENTIAL),
    ("client.js", "path.join(root, '.npmrc'); fetch(example)", CREDENTIAL),
    ("client.py", "p = '.netrc'\nopen(p)\nhttpx.post(example)", CREDENTIAL),
    (
        "client.js",
        "const key='TEST_API_KEY'; process.env[key]; fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.py",
        "k='TEST_TOKEN'\nos.environ.get(k)\nrequests.get(example)",
        CREDENTIAL,
    ),
    (
        "client.js",
        "const f=require('node:fs'); f.readFileSync('.npmrc'); fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.py",
        "from os import environ as settings\nsettings['TEST_ACCESS_KEY_ID']\nrequests.get(example)",
        CREDENTIAL,
    ),
    (
        "client.py",
        "from httpx import AsyncClient as Client\nClient().delete(example)\nsubprocess.run(example)",
        NET_PROC,
    ),
    (
        "client.js",
        "fetch(example); require('node:child_process').execFileSync(example)",
        NET_PROC,
    ),
    (
        "client.py",
        "subprocess.run(['sh', '-c', placeholder])\nrequests.get(example)",
        "source.network-and-shell",
    ),
    (
        "client.py",
        "return_value = ['bash', '-c', 'curl placeholder']",
        "source.network-and-shell",
    ),
    (
        "client.js",
        "require('node:buffer').Buffer.from(example, 'base64url'); new Function(example)",
        DECODE,
    ),
]
REGRESSION_NEGATIVE = [
    ("client.py", "os.path.join(root, 'token')\nrequests.get(example)"),
    ("client.js", "path.join(root, 'token'); fetch(example)"),
    ("client.py", "p = '.netrc'\nprint(p)\nhttpx.post(example)"),
    ("client.js", "const key='TEST_API_KEY'; console.log(key); fetch(example)"),
    ("client.py", "k='TEST_TOKEN'\nos.environ.get('LANG', k)\nrequests.get(example)"),
    ("client.js", "const lib=require('jsonwebtoken'); fetch(example)"),
    ("client.py", "print('TEST_ACCESS_KEY_ID')\nrequests.get(example)"),
    (
        "client.py",
        "from example import AsyncClient as Client\nClient().delete(example)\nsubprocess.run(example)",
    ),
    (
        "client.js",
        "fetch(example); require('node:child_process').getMaxListeners(example)",
    ),
    ("client.py", "print('sh -c placeholder')\nrequests.get(example)"),
    ("client.py", "return_value = ['help', 'curl placeholder']"),
    ("client.js", "Buffer.from(example).toString('base64'); new Function(example)"),
]


# Follow-up controls for explicit request fields, added after the first
# held-out run. Neither a pagination parameter nor a log label is sufficient.
FIELD_POSITIVE = [
    (
        "client.js",
        "endpoint.searchParams.set('token', placeholder); fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.js",
        "endpoint.searchParams.append('access_token', placeholder); fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.ts",
        "const key='api_key'; endpoint.searchParams.set(key, placeholder); fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.js",
        "headers.set('Authorization', placeholder); fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.js",
        "request.headers.append('X-API-Key', placeholder); fetch(example)",
        CREDENTIAL,
    ),
    (
        "client.js",
        "request.setHeader('Proxy-Authorization', placeholder); fetch(example)",
        CREDENTIAL,
    ),
]
FIELD_NEGATIVE = [
    (
        "client.js",
        "endpoint.searchParams.set('page_token', placeholder); fetch(example)",
    ),
    (
        "client.js",
        "endpoint.searchParams.append('nextToken', placeholder); fetch(example)",
    ),
    ("client.ts", "const key='api_key'; labels.set(key, placeholder); fetch(example)"),
    ("client.js", "headers.set('Accept', placeholder); fetch(example)"),
    (
        "client.js",
        "request.headers.append('X-Page-Token', placeholder); fetch(example)",
    ),
    ("client.js", "request.setHeader('Authorization', ''); fetch(example)"),
]


def evaluate(exe):
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for kind, cases in (
            ("positive", POSITIVE + REGRESSION_POSITIVE + FIELD_POSITIVE),
            ("negative", NEGATIVE + REGRESSION_NEGATIVE + FIELD_NEGATIVE),
        ):
            for i, case in enumerate(cases):
                name, text = case[:2]
                expected = case[2] if len(case) == 3 else None
                path = Path(tmp) / name
                path.write_bytes(text.encode())
                proc = subprocess.run(
                    [exe, "--json", "--offline", "inspect", path],
                    env={"PATH": "", "HOME": tmp},
                    cwd=tmp,
                    text=True,
                    capture_output=True,
                    timeout=10,
                )
                report = json.loads(proc.stdout)
                if (
                    report["network"]
                    or report["install_authorized"]
                    or proc.returncode
                    != dict(ALLOW=0, REVIEW=10, UNKNOWN=12, BLOCK=11)[
                        report["decision"]
                    ]
                ):
                    raise AssertionError("inconsistent scanner response")
                rules = [f["rule"] for f in report["reports"][0]["findings"]]
                results.append(
                    dict(
                        kind=kind,
                        index=i,
                        name=name,
                        expected=expected,
                        rules=rules,
                        decision=report["decision"],
                    )
                )
    return results


class IndicatorAccuracy(unittest.TestCase):
    def test_labeled_controls(self):
        for result in evaluate(ADG):
            with self.subTest(
                label=result["kind"], case=result["index"], file=result["name"]
            ):
                if result["expected"]:
                    self.assertIn(result["expected"], result["rules"])
                    self.assertEqual(result["decision"], "REVIEW")
                else:
                    self.assertEqual(result["rules"], [])
                    self.assertEqual(result["decision"], "ALLOW")


if __name__ == "__main__":
    unittest.main()
