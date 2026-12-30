#!/usr/bin/env bash
set -euo pipefail

# Runs the real CLI against a container where root is reachable only through
# `su` and `sudo`, both asking for a password. See root_integration_test.go.

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
test_dir=$(mktemp -d)
container="sshmgr-root-$RANDOM-$$"
image="sshmgr-root-integration:local"

cleanup() {
	docker rm -f "$container" >/dev/null 2>&1 || true
	case "$test_dir" in
		/tmp/tmp.*) rm -rf -- "$test_dir" ;;
		*) echo "refusing to remove unexpected test dir: $test_dir" >&2 ;;
	esac
}
trap cleanup EXIT

mkdir -p "$test_dir/keys"
ssh-keygen -q -t ed25519 -N '' -f "$test_dir/key"
cp "$test_dir/key.pub" "$test_dir/keys/authorized_keys"
chmod 755 "$test_dir/keys"
chmod 644 "$test_dir/keys/authorized_keys"

docker build -t "$image" "$repo_dir/integration/root" >/dev/null
docker run -d --name "$container" -p 127.0.0.1::22 -v "$test_dir/keys:/keys:ro" "$image" >/dev/null

port=""
for _ in $(seq 1 50); do
	mapping=$(docker port "$container" 22/tcp 2>/dev/null || true)
	port=${mapping##*:}
	if [[ -n "$port" ]] && ssh -F /dev/null -i "$test_dir/key" -p "$port" -o BatchMode=yes \
		-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null pawel@127.0.0.1 true 2>/dev/null; then
		break
	fi
	port=""
	sleep 0.2
done
[[ -n "$port" ]] || { echo "sshd did not become ready" >&2; exit 1; }

cd "$repo_dir"
SSHMGR_IT_PORT="$port" SSHMGR_IT_KEY="$test_dir/key" SSHMGR_IT_CONTAINER="$container" \
	go test -tags integration -count=1 -timeout 100s -run 'TestIntegrationRoot' "$@" .
echo "root escalation integration: PASS"
