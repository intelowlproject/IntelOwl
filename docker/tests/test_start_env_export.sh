#!/usr/bin/env bash
# Regression test for #4259.
#
# `./start test ...` loads docker/.env.start.test with a plain `.`, which sets shell
# variables without exporting them. docker compose interpolates ${REPO_DOWNLOADER_ENABLED}
# from the process environment, so it saw an empty string and repo_downloader.sh ran
# during `./start test build` (the export was lost when #2781 dropped the load_env helper).
#
# The test needs no docker daemon: it puts a fake `docker` on PATH that prints the value
# of REPO_DOWNLOADER_ENABLED as it was passed to compose.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

mkdir -p "$workdir/bin" "$workdir/docker"

cat >"$workdir/bin/docker" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "compose" && "$2" == "version" ]]; then
  echo "Docker Compose version v2.40.3"
  exit 0
fi
printf 'compose saw REPO_DOWNLOADER_ENABLED=%s\n' "${REPO_DOWNLOADER_ENABLED-<unset>}"
EOF
# `start` calls sudo when the current user is not in the docker group
printf '#!/usr/bin/env bash\necho docker\n' >"$workdir/bin/groups"
chmod +x "$workdir/bin/docker" "$workdir/bin/groups"

cp "$repo_root/start" "$workdir/start"
chmod +x "$workdir/start"
cp "$repo_root/docker/.env.start.test.template" "$workdir/docker/.env.start.test"
# `start` also sources docker/.env (git-ignored, not needed for this check)
printf 'REACT_APP_INTELOWL_VERSION="v6.8.0"\n' >"$workdir/docker/.env"

output="$(cd "$workdir" && PATH="$workdir/bin:$PATH" ./start test build 2>&1)"

if [[ "$output" != *"compose saw REPO_DOWNLOADER_ENABLED=false"* ]]; then
  echo "FAIL: ./start test build did not export REPO_DOWNLOADER_ENABLED=false to docker compose" >&2
  echo "$output" >&2
  exit 1
fi

echo "PASS: ./start test build exports REPO_DOWNLOADER_ENABLED=false to docker compose"
