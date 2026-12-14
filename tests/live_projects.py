"""Opt-in compatibility sample. Read only public pyproject files, never build them."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import urllib.request
import collections

PROJECTS = """
pallets/flask pallets/click pallets/jinja pallets/werkzeug pallets/markupsafe pallets/itsdangerous
psf/requests psf/black psf/pyperf urllib3/urllib3 certifi/python-certifi
encode/httpx encode/httpcore encode/starlette encode/uvicorn encode/django-rest-framework
fastapi/fastapi fastapi/typer fastapi/sqlmodel django/django django/asgiref
django/channels django/daphne jazzband/django-debug-toolbar jazzband/django-taggit
pydantic/pydantic pydantic/pydantic-settings pydantic/pydantic-core pydantic/pydantic-ai
python-attrs/attrs python-attrs/cattrs agronholm/anyio agronholm/apscheduler
aio-libs/aiohttp aio-libs/yarl aio-libs/multidict aio-libs/frozenlist aio-libs/aiosignal
python-trio/trio python-trio/outcome python-trio/sniffio python-trio/h11
python-poetry/poetry python-poetry/poetry-core pypa/pip pypa/setuptools pypa/build
pypa/packaging pypa/virtualenv pypa/twine pypa/wheel pypa/pipx pypa/installer
pypa/pipenv pypa/flit tox-dev/tox tox-dev/filelock tox-dev/platformdirs
pytest-dev/pytest pytest-dev/pytest-cov pytest-dev/pytest-xdist pytest-dev/pluggy
pytest-dev/pytest-asyncio pytest-dev/pytest-mock pytest-dev/pytest-django
nedbat/coveragepy PyCQA/isort PyCQA/pylint PyCQA/flake8 PyCQA/bandit PyCQA/astroid
pre-commit/pre-commit pre-commit/pre-commit-hooks python/mypy python/typeshed
python/cpython python-pillow/Pillow numpy/numpy scipy/scipy pandas-dev/pandas
matplotlib/matplotlib scikit-learn/scikit-learn scikit-image/scikit-image
networkx/networkx sympy/sympy statsmodels/statsmodels pydata/xarray dask/dask
dask/distributed mwaskom/seaborn bokeh/bokeh plotly/dash streamlit/streamlit
jupyter/notebook jupyter/jupyter_core jupyter/jupyter_client jupyter/nbformat
jupyter/nbconvert jupyter-server/jupyter_server jupyterlab/jupyterlab
ipython/ipython ipython/ipykernel ipython/traitlets sphinx-doc/sphinx
mkdocs/mkdocs squidfunk/mkdocs-material Python-Markdown/markdown pygments/pygments
Textualize/rich Textualize/textual prompt-toolkit/python-prompt-toolkit tqdm/tqdm
huggingface/transformers huggingface/datasets huggingface/accelerate
openai/openai-python anthropics/anthropic-sdk-python microsoft/playwright-python
celery/celery celery/kombu celery/billiard redis/redis-py rq/rq
sqlalchemy/sqlalchemy sqlalchemy/alembic pgjones/quart magicstack/asyncpg
paramiko/paramiko pyca/cryptography pyca/bcrypt pyca/pynacl pyca/pyopenssl
pyjwt/pyjwt python-jsonschema/jsonschema python-jsonschema/referencing
scrapy/scrapy twisted/twisted locustio/locust mitmproxy/mitmproxy
ansible/ansible ansible/ansible-lint docker/docker-py aws/aws-cli boto/boto3
home-assistant/core yt-dlp/yt-dlp python-babel/babel dateutil/dateutil
python-excel/xlrd python-excel/xlwt gradio-app/gradio sanic-org/sanic
""".split()
ADG = Path("target/debug/adg").resolve()


def sample(repo):
    url = f"https://raw.githubusercontent.com/{repo}/HEAD/pyproject.toml"
    try:
        with urllib.request.urlopen(url, timeout=12) as stream:
            raw = stream.read(1048577)
    except OSError:
        return repo, "-", "unavailable"
    if not raw or len(raw) > 1048576:
        return repo, "-", "size"
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "pyproject.toml").write_bytes(raw)
        proc = subprocess.run([ADG, "--json", "--offline", "scan", "."], cwd=tmp,
                              capture_output=True, timeout=15)
        if proc.returncode not in (0, 2, 10, 11, 12):
            raise RuntimeError(repo)
        data = json.loads(proc.stdout)
        if data.get("install_authorized") or proc.returncode == 0:
            raise RuntimeError(f"Unexpected authorization or pass on bare manifest: {repo}")
        status = "rejected" if proc.returncode == 2 else data["decision"]
        return repo, hashlib.sha256(raw).hexdigest(), status


if __name__ == "__main__":
    counts = collections.Counter()
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for repo, digest, status in pool.map(sample, sorted(set(PROJECTS))):
            print(repo, digest, status, flush=True)
            counts[status] += 1
    print(dict(counts))
    if sum(counts[k] for k in ("UNKNOWN", "BLOCK", "REVIEW")) < 101:
        raise SystemExit("Insufficient project reports")
