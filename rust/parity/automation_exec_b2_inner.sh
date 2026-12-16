#!/bin/bash
# Inside stack-automation-service (see run_automation_exec_b2.sh).
set -u
B=/tmp/b2
mkdir -p $B/stubs/bin $B/stubdir
cp /p/automation_exec_b2_stub.py $B/stubs/stub.py && chmod +x $B/stubs/stub.py
for n in ssh-agent ssh-add ansible-vault ansible-playbook salt-ssh; do ln -sf $B/stubs/stub.py $B/stubs/bin/$n; done
KEY=$(python -c "
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k = Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())).decode())")
export INVENTORY_SERVICE_URL=http://127.0.0.1:18555 IDENTITY_SERVICE_URL=http://127.0.0.1:18555
export SERVICE_JWT_SECRET=b2-parity-secret DB_PASSWORD=x AUTOMATION_SIGNING_KEY=$KEY
export B2_INV=http://127.0.0.1:18555 B2_STUB_DIR=$B/stubdir B2_STUB_LOG=$B/stub.log
# Children get an allowlisted environment (security review H-3). The stubs find their script and log through
# these two, so the harness names them the way an operator would; the secrets above stay out
# (automation_exec_b2_compare.py checks every recorded child, and that a secret named here is still refused).
export AUTOMATION_EXEC_ENV_PASSTHROUGH=B2_STUB_DIR,B2_STUB_LOG,SERVICE_JWT_SECRET,DB_PASSWORD,AUTOMATION_SIGNING_KEY
export REDIS_URL=redis://sr-automation-b2-redis:6379/0
export B2_SCENARIOS=$B/scenarios.json B2_OUT=/cache/b2-out/rs.jsonl
export PATH=$B/stubs/bin:$PATH
python /p/automation_exec_b2_invsrv.py 18555 &
sleep 1
python /p/automation_exec_b2_scenarios.py > $B/scenarios.json
cd /tmp
python /p/automation_exec_b2_pyrun.py $B/scenarios.json /cache/b2-out/py.jsonl 2>&1 | tail -3
"$B2_BIN" --ignored --exact exec::ansible_harness::b2_harness --nocapture 2>&1 | grep -E "^test |panicked|error|result" | head -20
python /p/automation_exec_b2_compare.py $B/scenarios.json /cache/b2-out/py.jsonl /cache/b2-out/rs.jsonl
