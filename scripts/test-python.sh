#!/bin/sh
set -eu

python_env_dir="$(mktemp -d "${TMPDIR:-/tmp}/glass-box-python.XXXXXX")"
cleanup() {
  rm -rf "$python_env_dir"
}
trap cleanup EXIT HUP INT TERM

python3 -m venv "$python_env_dir"
"$python_env_dir/bin/python" -m pip install --disable-pip-version-check --quiet -r python/requirements.txt
"$python_env_dir/bin/python" -m unittest discover -s python/tests -v
