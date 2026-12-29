"""Local scripted tool calls in isolated client profiles. No model, network registry or installer."""

import argparse
import json
import os
import select
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADG = Path(os.environ.get("ADG", "target/debug/adg")).resolve()
args = dict(name="openia", ecosystem="PyPI", version="1.0")
cmd = "./pip install openia==1.0"
# The text that must reach the model. Codex gets ADG's refusal. Claude Code runs
# here in its default mode with nobody to answer, so it refuses the command
# itself and passes on the question that ADG asked.
STOPPED = {
    "codex": "ADG needs a single exact version",
    "claude": "ADG has not checked this command",
}


class Reply(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_error(404)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not self.path.split("?")[0].endswith(("/messages", "/responses")):
            self.send_error(404)
            return

        body = str(data.get("messages", data.get("input")))
        self.server.denied |= self.server.stopped in body
        self.server.seen |= "name.similar" in body and "install_authorized" in body
        step = self.server.count
        self.server.count += 1
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def emit(kind, **kw):
            self.wfile.write(
                f"event: {kind}\ndata: {json.dumps(dict(type=kind, **kw))}\n\n".encode()
            )

        if "messages" in self.path:
            usage = dict(input_tokens=20, output_tokens=5)
            emit(
                "message_start",
                message=dict(
                    id="msg_test" + str(step),
                    type="message",
                    role="assistant",
                    content=[],
                    model=data["model"],
                    stop_reason=None,
                    stop_sequence=None,
                    usage=usage,
                ),
            )
            if step < 2:
                name = "mcp__adg__check_dependency" if step == 0 else "Bash"
                payload = args if step == 0 else {"command": cmd}
                block = dict(
                    type="tool_use", id=f"toolu_test{step}", name=name, input={}
                )
                delta = dict(type="input_json_delta", partial_json=json.dumps(payload))
            else:
                block = dict(type="text", text="")
                delta = dict(type="text_delta", text="done")
            emit("content_block_start", index=0, content_block=block)
            emit("content_block_delta", index=0, delta=delta)
            emit("content_block_stop", index=0)
            emit(
                "message_delta",
                delta=dict(
                    stop_reason="tool_use" if step < 2 else "end_turn",
                    stop_sequence=None,
                ),
                usage=usage,
            )
            emit("message_stop")
        else:
            ident = f"resp_test{step}"
            emit(
                "response.created",
                response=dict(id=ident, object="response", status="in_progress"),
            )
            if step == 0:
                item = dict(
                    type="function_call",
                    name="exec_command",
                    call_id="call_test",
                    id="fc_test",
                    arguments=json.dumps({"cmd": cmd}),
                )
            else:
                item = dict(
                    type="message",
                    id="msg_test",
                    role="assistant",
                    content=[dict(type="output_text", text="done")],
                )
            emit("response.output_item.added", output_index=0, item=item)
            emit("response.output_item.done", output_index=0, item=item)
            emit(
                "response.completed",
                response=dict(
                    id=ident, object="response", status="completed", output=[item]
                ),
            )
        self.wfile.flush()


def codex_smoke(exe, env, root):
    proc = subprocess.Popen(
        [exe, "app-server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
        stderr=subprocess.DEVNULL,
        cwd=root,
        env=env,
    )

    def rpc(i, method, **params):
        proc.stdin.write(
            json.dumps(dict(id=i, method=method, params=params)).encode() + b"\n"
        )
        end = time.monotonic() + 18
        while time.monotonic() < end:
            if not select.select([proc.stdout], [], [], 1)[0]:
                continue
            msg = json.loads(proc.stdout.readline())
            if msg.get("id") == i:
                if "error" in msg:
                    raise RuntimeError(msg["error"]["message"][:200])
                return msg["result"]
        raise TimeoutError(method)

    try:
        rpc(
            1,
            "initialize",
            clientInfo=dict(name="adg_smoke", version="0.1"),
            capabilities=dict(experimentalApi=True),
        )
        proc.stdin.write(b'{"method":"initialized"}\n')
        res = rpc(
            2,
            "thread/start",
            cwd=str(root),
            ephemeral=True,
            approvalPolicy="never",
            sandbox="read-only",
        )
        tid = res["thread"]["id"]
        hooks = rpc(3, "hooks/list", threadId=tid)
        print("initial hook trust", hooks["data"][0]["hooks"][0]["trustStatus"])
        reply = rpc(
            4,
            "mcpServer/tool/call",
            threadId=tid,
            server="adg",
            tool="check_dependency",
            arguments=args,
        )
        assert "UNKNOWN" in str(reply) and "name.similar" in str(reply), str(reply)[
            :200
        ]
        print("Codex MCP OK")
        return hooks
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def run(client):
    with (
        tempfile.TemporaryDirectory(prefix="adg-trial-") as tmp,
        ThreadingHTTPServer(("127.0.0.1", 0), Reply) as http,
    ):
        home = Path(tmp).resolve()
        (home / "tmp").mkdir()
        repo = home / "fixture"
        repo.mkdir(mode=0o700)
        env = dict(
            HOME=str(home),
            PATH="/usr/bin:/bin",
            TMPDIR=str(home / "tmp"),
            SHELL="/bin/sh",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_ALLOW_PROTOCOL="file",
            NO_PROXY="127.0.0.1,localhost",
            HTTP_PROXY="http://127.0.0.1:1",
            HTTPS_PROXY="http://127.0.0.1:1",
        )
        subprocess.run(["/usr/bin/git", "init", "-q"], env=env, cwd=repo, check=True)
        subprocess.run(
            [ADG, "sync", client, "--apply"],
            env=env,
            cwd=repo,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        exe = shutil.which(client)
        if not exe:
            raise RuntimeError(f"{client} CLI unavailable")
        print(
            client,
            subprocess.check_output(
                [exe, "--version"], env=env, cwd=repo, text=True
            ).strip(),
        )
        stub = repo / "pip"
        stub.write_text("#!/bin/sh\nprintf 'stub started' > ran\n")
        stub.chmod(0o700)
        subprocess.run(["./pip", "test"], env=env, cwd=repo, check=True)
        (repo / "ran").unlink()
        url = f"http://127.0.0.1:{http.server_port}"
        http.count = 0
        http.denied = http.seen = False
        http.stopped = STOPPED[client]
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            if client == "claude":
                env.update(
                    ANTHROPIC_BASE_URL=url,
                    ANTHROPIC_API_KEY="local-fixture-only",
                    CLAUDE_CONFIG_DIR=str(home / "config"),
                    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                    DISABLE_AUTOUPDATER="1",
                    ENABLE_TOOL_SEARCH="false",
                    CLAUDE_CODE_DISABLE_AUTO_MEMORY="1",
                    DISABLE_ERROR_REPORTING="1",
                )
                command = [
                    exe,
                    "-p",
                    "Local fixture",
                    "--no-session-persistence",
                    "--strict-mcp-config",
                    "--mcp-config",
                    str(repo / ".mcp.json"),
                    "--setting-sources",
                    "local",
                    "--permission-prompts",
                    "none",
                    "--output-format",
                    "stream-json",
                    "--verbose",
                    "--tools",
                    "Bash",
                    "--allowedTools",
                    "mcp__adg__check_dependency",
                ]
            else:
                config = home / "profile"
                config.mkdir()
                env.update(CODEX_HOME=str(config))
                (config / "config.toml").write_text(f'''model_provider = "fixture"
model = "gpt-5.4"
[projects."{repo}"]
trust_level = "trusted"
[model_providers.fixture]
name = "Offline scripted fixture"
base_url = "{url}/v1"
wire_api = "responses"
[analytics]
enabled = false
''')
                hooks = codex_smoke(exe, env, repo)
                (hook,) = hooks["data"][0]["hooks"]
                # Only trust the exact known fixture in this temporary profile.
                if (
                    hook["command"]
                    != f"'{ADG}' hook codex --offline --cache '{home}/.adg-cache' || exit 2"
                ):
                    raise RuntimeError("Unexpected hook command")
                if (
                    hook["sourcePath"] != str(repo / ".codex/hooks.json")
                    or hook["matcher"] != "Bash"
                ):
                    raise RuntimeError("Unexpected hook registration")
                with (config / "config.toml").open("a") as f:
                    f.write(
                        f'\n[hooks.state."{hook["key"]}"]\ntrusted_hash = "{hook["currentHash"]}"\n'
                    )
                command = [
                    exe,
                    "exec",
                    "--ephemeral",
                    "--json",
                    "--sandbox",
                    "read-only",
                    "Local fixture",
                ]
            p = subprocess.run(
                command, env=env, cwd=repo, capture_output=True, timeout=50, text=True
            )
            if (
                p.returncode
                or not http.denied
                or (repo / "ran").exists()
                or client == "claude"
                and not http.seen
            ):
                raise RuntimeError(
                    "Expected MCP evidence and a stop from ADG before the fixture ran"
                )
            print(f"{client} passed MCP and the native stop. Stub did not run.")
        finally:
            http.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clients", choices=["codex", "claude"], nargs="+")
    for selected in parser.parse_args().clients:
        run(selected)
