#!/bin/sh
set -eu
test -f /.dockerenv
test "$(cat /ap-package-ci-fixture)" = AP-PKG-CI-DISPOSABLE-v1
test "$(id -u)" = 0
test "$(hostname)" = worker01
test ! -S /var/run/docker.sock
export DEBIAN_FRONTEND=noninteractive
set -- /candidate/agent-platform-control_*.deb /candidate/agent-platform-worker_*.deb
test -f "$1" && test -f "$2"
test "$#" -eq 2
control=$1 worker=$2
baseline=/baseline/agent-platform-worker_0.1.0-9~git7b5f0506998341bd3b2bf8524d6240a78033fa23_amd64.deb
rule=/etc/sudoers.d/agent-platform-dev-auth
tool=/usr/lib/agent-platform-worker/dev-auth/dev_auth.py
issuer=/usr/lib/agent-platform-worker/dev-auth/issue-worker01
other_issuer=/usr/lib/agent-platform-worker/dev-auth/issue-worker02
key=/etc/ap-standard-publisher/private/worker01.pem

assert_control_absent() {
    # The Control CLI ran before purge. Dash can retain its path in the hash.
    hash -r
    if command -v agent-platform-control; then exit 1; fi
    test ! -e /usr/bin/agent-platform-control
    test ! -L /usr/bin/agent-platform-control
    if status=$(dpkg-query -W -f='${db:Status-Status}' agent-platform-control 2>/dev/null); then
        test "$status" = not-installed
    else
        test "$?" -eq 1
    fi
}

# APT needs its acquire phase to resolve local archive paths. Dependencies are
# preinstalled and the container runs with --network none.
apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y install "$control"
agent-platform-control --version
test ! -e "$tool"
test ! -e "$rule"
dpkg --purge agent-platform-control

apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y install "$baseline"
assert_control_absent
printf '\n# intentional operator edit\n' >> /etc/agent-platform-worker/package.conf
install -d -o root -g ap-publisher -m 0750 /etc/ap-standard-publisher
install -d -o ap-publisher -g ap-publisher -m 0700 /etc/ap-standard-publisher/private
python3 - "$key" <<'PY'
import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as file:
    file.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
PY
chown ap-publisher:ap-publisher "$key"
test "$(stat -c '%U:%G:%a' /etc/ap-standard-publisher)" = root:ap-publisher:750
runuser -u ap-publisher -- test -x /etc/ap-standard-publisher
runuser -u ap-publisher -- test -r "$key"
install -d /var/lib/ap-standard-publisher
printf 'synthetic retained state\n' > /var/lib/ap-standard-publisher/journal
sha256sum /etc/agent-platform-worker/package.conf "$key" /var/lib/ap-standard-publisher/journal > /tmp/before
apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y install "$worker"
assert_control_absent
test -x "$tool"
test ! -e "$rule"
diagnostic=$(agent-platform-worker dev-auth check --worker worker01)
printf '%s\n' "$diagnostic" | grep -Fx credentials=READY_DISABLED
printf '%s\n' "$diagnostic" | grep -Fx codex=NOT_CHECKED_RUN_AS_AGENTDEV
# A packaged launch under the real agentdev UID with a synthetic vendor shim.
fixture=$(mktemp -d)
chmod 0755 "$fixture"
cat > "$fixture/codex" <<'SH'
#!/bin/sh
test "$(id -un)" = agentdev || exit 91
test "$GIT_CONFIG_COUNT" = 5 || exit 92
test "$*" = "resume --last" || exit 93
exit 37
SH
chmod 0755 "$fixture/codex"
if PATH="$fixture:$PATH" agent-platform-worker dev-auth codex-check; then exit 1; fi
diagnostic=$(runuser -u agentdev -- env PATH="$fixture:$PATH" agent-platform-worker dev-auth codex-check)
printf '%s\n' "$diagnostic" | grep -Fx "entrypoint='$fixture/codex'"
status=0
runuser -u agentdev -- env PATH="$fixture:$PATH" agent-platform-worker dev-auth codex resume --last || status=$?
test "$status" -eq 37
rm -r "$fixture"
if agent-platform-worker dev-auth check --worker worker02; then exit 1; fi
staged=/etc/sudoers.d/.agent-platform-dev-auth.pending
install -m 0440 /dev/null "$staged"
if agent-platform-worker dev-auth provision --worker worker01 --approve; then exit 1; fi
test ! -e "$rule"
test "$(agent-platform-worker dev-auth recover --approve)" = DISABLED
test ! -e "$staged"
ln -s /etc/passwd "$rule"
if agent-platform-worker dev-auth provision --worker worker01 --approve; then exit 1; fi
test -L "$rule"
rm "$rule"
test "$(agent-platform-worker dev-auth provision --worker worker01 --approve)" = ENABLED
sudo -n -l -U agentdev -u ap-publisher -- "$issuer"
if sudo -n -l -U agentdev -u ap-publisher -- "$issuer" unexpected; then exit 1; fi
if sudo -n -l -U agentdev -u ap-publisher -- "$other_issuer"; then exit 1; fi
runuser -u ap-publisher -- python3 -IB - "$tool" "$key" <<'PYFIXTURE'
import runpy
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

auth = runpy.run_path(sys.argv[1])
token = "ci_synthetic_fixture_" + "x" * 24
operations = []

def transport(method, path, secret, body=None):
    operations.append((method, path))
    if method == "POST":
        assert body == {"repository_ids": [1436076348], "permissions": auth["PERMISSIONS"]}
        return {"token": token, "permissions": auth["PERMISSIONS"],
                "expires_at": datetime.fromtimestamp(time.time() + 3500, UTC).isoformat()}
    assert secret == token
    return {"total_count": 1, "repositories": [
        {"id": 1436076348, "full_name": "TechTradeExpress/Agent-Platform"}
    ]}

assert auth["mint"]("worker01", Path(sys.argv[2]).read_bytes(), transport) == token
assert operations == [
    ("POST", "/app/installations/181691110/access_tokens"),
    ("GET", "/installation/repositories?per_page=2"),
]
PYFIXTURE
before=$(stat -c '%i:%Y:%u:%g:%a' "$rule")
test "$(agent-platform-worker dev-auth provision --worker worker01 --approve)" = ENABLED
test "$before" = "$(stat -c '%i:%Y:%u:%g:%a' "$rule")"
apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y --reinstall install "$worker"
test "$before" = "$(stat -c '%i:%Y:%u:%g:%a' "$rule")"
sha256sum --check /tmp/before
agent-platform-worker dev-auth disable --approve
test ! -e "$rule"
if sudo -n -l -U agentdev -u ap-publisher -- "$issuer"; then exit 1; fi
agent-platform-worker dev-auth provision --worker worker01 --approve
apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y --allow-downgrades install "$baseline"
test ! -e "$rule"
test ! -e "$tool"
sha256sum --check /tmp/before

apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y install "$worker"
test ! -e "$rule"
agent-platform-worker dev-auth provision --worker worker01 --approve
dpkg --remove agent-platform-worker
test ! -e "$rule"
test ! -e "$tool"
dpkg --purge agent-platform-worker
test -f "$key"
test -f /var/lib/ap-standard-publisher/journal
apt-get -o Dpkg::Options::=--force-confold --no-install-recommends -y install "$worker"
assert_control_absent
test -x "$tool"
test ! -e "$rule"
dpkg --purge agent-platform-worker
test ! -e "$rule"
test ! -e "$tool"
cd /candidate
sha256sum --strict --check SHA256SUMS > /evidence/dev01-candidate-lifecycle.txt
