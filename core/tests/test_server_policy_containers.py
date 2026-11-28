"""Server policy (3.0 M5) against REAL Linux hosts: the fixed worker script, launched
exactly as automation-service launches it, inside Rocky Linux 9, Debian 12 and
openSUSE Leap containers with sshd and sudo.

Opt-in (needs Docker):  SEYALRUN_POLICY_CONTAINERS=1 pytest core/tests/test_server_policy_containers.py
Images are built on first use as seyalrun-policy-test-<distro>; containers are
removed after each test. Remove the images afterwards with
    docker rmi seyalrun-policy-test-rocky seyalrun-policy-test-debian seyalrun-policy-test-suse
SEYALRUN_POLICY_DISTROS=rocky,debian limits the distributions.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

if os.environ.get("SEYALRUN_POLICY_CONTAINERS") != "1" or not shutil.which("docker"):
    pytest.skip("SEYALRUN_POLICY_CONTAINERS=1 and docker are required (opt-in container test)", allow_module_level=True)

CORE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(CORE))
from libs import serverpolicy as sp  # noqa: E402

EXEC = CORE / "services/automation-service/app/plugins/executors"
WORKER = (EXEC / "server_policy.sh").read_text()
LAUNCHER = (EXEC / "host_op_launcher.sh").read_text().replace("@@WORKER@@", WORKER)

DOCKERFILES = {
    "rocky": "FROM rockylinux:9\nRUN dnf -y install openssh-server sudo passwd shadow-utils libpwquality procps-ng "
             "util-linux gzip findutils && dnf clean all && ssh-keygen -A\n"
             # Like a minimal EL9 host: no diffutils, so no cmp(1) to lean on.
             "RUN (rpm -q diffutils >/dev/null && rpm -e --nodeps diffutils || true) && ! command -v cmp\n",
    "debian": "FROM debian:12\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
              "--no-install-recommends openssh-server sudo passwd libpam-pwquality procps gzip "
              "&& rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && ssh-keygen -A\n",
    "suse": "FROM opensuse/leap:15.6\nRUN zypper -n install openssh-server sudo shadow gzip procps util-linux "
            "&& zypper clean -a && ssh-keygen -A\n",
}
DISTROS = [d for d in os.environ.get("SEYALRUN_POLICY_DISTROS", "rocky,debian,suse").split(",") if d in DOCKERFILES]
LOGIN = "srlogin"       # the account "SeyalRun" logs in with in these hosts
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop"


def sh(*args, check=True, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(list(args), capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise AssertionError(f"{args[:4]} -> {r.returncode}\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return r


def image(distro: str) -> str:
    tag = f"seyalrun-policy-test-{distro}"
    if sh("docker", "image", "inspect", tag, check=False).returncode != 0:
        sh("docker", "build", "-q", "-t", tag, "-", input=DOCKERFILES[distro], timeout=1200)
    return tag


class Host:
    def __init__(self, distro: str):
        self.distro = distro
        self.name = f"seyalrun-policy-{distro}-{uuid.uuid4().hex[:8]}"
        sh("docker", "run", "-d", "--rm", "--name", self.name, image(distro), "sleep", "infinity")
        self.x("mkdir -p /run/sshd && /usr/sbin/sshd")
        self.x(f"useradd -m {LOGIN} && echo '{LOGIN} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/10-{LOGIN} "
               f"&& chmod 0440 /etc/sudoers.d/10-{LOGIN}")

    def x(self, cmd: str, check=True) -> subprocess.CompletedProcess:
        return sh("docker", "exec", self.name, "bash", "-c", cmd, check=check)

    def out(self, cmd: str) -> str:
        return self.x(cmd).stdout

    def _spec(self, content: dict | str) -> str:
        text = content if isinstance(content, str) else sp.render_spec(sp.normalize(content), "test policy v1")
        return base64.b64encode(text.encode()).decode()

    def check(self, content, login=LOGIN, auth="publickey"):
        r = sh("docker", "exec", "-i", self.name, "bash", "-s", "--", "--direct", "policy_check", login, auth,
               self._spec(content), input=WORKER, check=False)
        return r.returncode, sp.parse_report(r.stdout.splitlines()), r.stdout

    def apply(self, content, login=LOGIN, auth="publickey"):
        token = "test-" + uuid.uuid4().hex[:12]
        r = sh("docker", "exec", "-i", self.name, "bash", "-s", "--", token, "0", "policy_apply", login, auth,
               self._spec(content), input=LAUNCHER, check=False)
        try:
            rep = sp.parse_report(r.stdout.splitlines())
        except sp.ReportError:
            rep = None
        return r.returncode, rep, r.stdout

    def snapshot(self, *paths: str) -> str:
        """Content, owner and mode of files, to prove that nothing changed."""
        return self.out("for f in " + " ".join(paths) + "; do echo \"== $f\"; [ -e \"$f\" ] && "
                        "stat -c '%U %G %a %Y' \"$f\" && cat \"$f\"; done; true")

    def close(self):
        sh("docker", "rm", "-f", self.name, check=False)


@pytest.fixture(params=DISTROS)
def host(request):
    h = Host(request.param)
    yield h
    h.close()


def bad(report: dict) -> list[dict]:
    return [i for i in report["items"] if i["status"] in ("drift", "error")]


SYS_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow")

BASE = {
    "users": [{"name": "alice", "shell": "/bin/bash", "groups": ["ops"], "ssh_authorized_keys": [KEY]},
              {"name": "bob", "locked": True}],
    "groups": [{"name": "ops", "gid": 4100, "members": ["alice"]}],
    "sudoers": {"rules": [{"who": "%ops", "runas": "ALL", "nopasswd": False, "commands": ["/usr/bin/systemctl"]}]},
}


def test_manual_sudoers_edit_is_drift_and_fix_reverts_it(host):
    rc, rep, out = host.apply(BASE)
    assert rc == 0, out
    rc, rep, _ = host.check(BASE)
    assert rc == 0 and sp.report_status(rep) == "compliant", bad(rep)
    want = sp.render_sudoers(sp.normalize(BASE)["sudoers"], "test policy v1")
    assert host.out("cat /etc/sudoers.d/90-seyalrun") == want
    assert host.out("stat -c '%a %U %G' /etc/sudoers.d/90-seyalrun").strip() == "440 root root"

    host.x("echo 'alice ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers.d/90-seyalrun")      # someone edits it by hand
    rc, rep, _ = host.check(BASE)
    assert sp.report_status(rep) == "drift"
    [it] = bad(rep)
    assert (it["section"], it["key"]) == ("sudoers", "/etc/sudoers.d/90-seyalrun")
    assert "NOPASSWD: ALL" in it["actual"] and "NOPASSWD: ALL" not in it["expected"]

    rc, rep, out = host.apply(BASE)          # Fix
    assert rc == 0, out
    assert [c["section"] for c in rep["changes"]] == ["sudoers"]
    assert host.out("cat /etc/sudoers.d/90-seyalrun") == want
    assert "NOPASSWD: ALL" in host.out(f"cat {rep['backup']}/etc/sudoers.d/90-seyalrun")     # the edited file was kept
    rc, rep, _ = host.check(BASE)
    assert sp.report_status(rep) == "compliant"


def test_invalid_sudoers_is_refused_by_visudo_and_nothing_changes(host):
    assert host.apply(BASE)[0] == 0
    before = host.snapshot("/etc/sudoers.d/90-seyalrun", *SYS_FILES)
    good = sp.render_spec(sp.normalize({**BASE, "users": [*BASE["users"], {"name": "dave"}]}), "v2")
    broken = base64.b64encode(b"%ops ALL=(ALL) NOPASSWD /usr/bin/true\n").decode()     # no colon after NOPASSWD
    spec = "".join(f"S\t{broken}\n" if ln.startswith("S\t") else ln + "\n" for ln in good.splitlines())
    rc, rep, out = host.apply(spec)
    assert rc == 65, out
    errs = [i for i in rep["items"] if i["status"] == "error"]
    assert errs and errs[0]["section"] == "sudoers" and "visudo" in errs[0]["note"]
    assert rep["changes"] == [] and not rep["backup"]
    assert host.snapshot("/etc/sudoers.d/90-seyalrun", *SYS_FILES) == before      # dave was not created either
    assert host.x("getent passwd dave", check=False).returncode != 0


def test_unlisted_local_accounts_are_untouched(host):
    host.x("groupadd -g 4200 devs && useradd -m -u 4300 -G devs -s /bin/sh carol && usermod -e 1 carol")
    carol = host.out("getent passwd carol; getent shadow carol; id -Gn carol; ls -lA --time-style=+%s /home/carol")
    rc, rep, out = host.apply(BASE)
    assert rc == 0, out
    assert host.out("getent passwd carol; getent shadow carol; id -Gn carol; ls -lA --time-style=+%s /home/carol") == carol
    assert {"name": "carol", "uid": 4300} in rep["unmanaged"]
    names = {u["name"] for u in rep["unmanaged"]}
    assert "alice" not in names and "root" not in names


def test_apply_twice_changes_nothing_the_second_time(host):
    full = {**BASE, "sshd": {"settings": {"PermitRootLogin": "no", "MaxAuthTries": 3, "X11Forwarding": "no"}},
            "password": {"login_defs": {"PASS_MAX_DAYS": 90, "PASS_MIN_DAYS": 1}},
            "files": [{"path": "/etc/myapp.conf", "owner": "root", "group": "root", "mode": "0600"}]}
    host.x("echo x > /etc/myapp.conf && chmod 0644 /etc/myapp.conf")
    rc, rep, out = host.apply(full)
    assert rc == 0, out
    assert rep["changed"] >= 8 and sp.report_status(rep) == "compliant", (rep["changes"], bad(rep))
    files = ("/etc/sudoers.d/90-seyalrun", "/etc/login.defs", "/etc/myapp.conf", *SYS_FILES,
             "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-seyalrun.conf", "/home/alice/.ssh/authorized_keys")
    before = host.snapshot(*files)
    rc, rep, out = host.apply(full)
    assert rc == 0, out
    assert rep["changed"] == 0 and rep["changes"] == [] and not rep["backup"]
    assert host.snapshot(*files) == before
    rc, rep, _ = host.check(full)
    assert sp.report_status(rep) == "compliant", bad(rep)
    # and it is really in effect
    assert host.out("stat -c %a /etc/myapp.conf").strip() == "600"
    assert host.out("awk '$1==\"PASS_MAX_DAYS\"{print $2}' /etc/login.defs").strip() == "90"
    t = host.out("/usr/sbin/sshd -T")
    assert "permitrootlogin no" in t and "maxauthtries 3" in t
    assert host.out("stat -c '%U %a' /home/alice/.ssh/authorized_keys").strip() == "alice 600"
    assert host.out("cat /home/alice/.ssh/authorized_keys").strip() == KEY
    assert host.out("getent shadow bob | cut -d: -f2,8").strip().split(":")[1] == "1"     # locked (expired)
    assert host.out("getent shadow alice | cut -d: -f2").strip()[:1] in ("!", "*")        # password-locked
    assert host.out("id -Gn alice").split()[1:] == ["ops"]


def test_sshd_validation_failure_changes_nothing(host):
    pol = {**BASE, "sshd": {"settings": {"Ciphers": ["no-such-cipher"], "MaxAuthTries": 3}}}   # passes the schema
    before = host.snapshot("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-seyalrun.conf", *SYS_FILES)
    pid = host.out("pgrep -o -x sshd").strip()
    rc, rep, _ = host.check(pol)
    [err] = [i for i in rep["items"] if i["status"] == "error"]
    assert err["section"] == "sshd" and "sshd -t" in err["note"]
    rc, rep, out = host.apply(pol)
    assert rc == 65, out
    assert rep["changes"] == []
    assert host.snapshot("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-seyalrun.conf", *SYS_FILES) == before
    assert host.out("pgrep -o -x sshd").strip() == pid


def test_sshd_drop_in_is_validated_reloaded_not_restarted_and_drift_detected(host):
    pol = {"sshd": {"settings": {"PasswordAuthentication": "no", "MaxAuthTries": 4, "AllowUsers": [LOGIN, "alice"]}}}
    pid = host.out("pgrep -o -x sshd").strip()
    rc, rep, out = host.apply(pol)
    assert rc == 0, out
    assert host.out("pgrep -o -x sshd").strip() == pid       # SIGHUP, same listener
    t = host.out("/usr/sbin/sshd -T")
    assert "passwordauthentication no" in t and "maxauthtries 4" in t
    dropin = host.x("test -d /etc/ssh/sshd_config.d && grep -Eiq '^Include .*sshd_config.d' /etc/ssh/sshd_config",
                    check=False).returncode == 0
    if dropin:
        host.x("sed -i 's/MaxAuthTries 4/MaxAuthTries 10/' /etc/ssh/sshd_config.d/00-seyalrun.conf")
    else:   # no sshd_config.d (openSUSE Leap 15): a managed block at the top of sshd_config
        assert host.out("head -n 1 /etc/ssh/sshd_config").startswith("# BEGIN SeyalRun managed block")
        host.x("sed -i 's/MaxAuthTries 4/MaxAuthTries 10/' /etc/ssh/sshd_config")
    rc, rep, _ = host.check(pol)
    assert sp.report_status(rep) == "drift"
    assert host.apply(pol)[0] == 0
    assert sp.report_status(host.check(pol)[1]) == "compliant"


def test_sshd_without_drop_ins_gets_one_managed_block(host):
    """An sshd_config that does not Include sshd_config.d: a block at the top, kept once."""
    host.x("sed -i -E '/^Include .*sshd_config\\.d/d' /etc/ssh/sshd_config && /usr/sbin/sshd -t")
    host.x("rm -f /etc/ssh/sshd_config.d/00-seyalrun.conf")
    pol = {"sshd": {"settings": {"MaxAuthTries": 4, "X11Forwarding": "no"}}}
    pid = host.out("pgrep -o -x sshd").strip()
    rc, rep, out = host.apply(pol)
    assert rc == 0, out
    cfg = host.out("cat /etc/ssh/sshd_config")
    assert cfg.startswith("# BEGIN SeyalRun managed block") and cfg.count("# BEGIN SeyalRun managed block") == 1
    assert host.x("test -e /etc/ssh/sshd_config.d/00-seyalrun.conf", check=False).returncode != 0
    assert "maxauthtries 4" in host.out("/usr/sbin/sshd -T") and host.out("pgrep -o -x sshd").strip() == pid
    before = host.snapshot("/etc/ssh/sshd_config")
    rc, rep, _ = host.apply(pol)
    assert rc == 0 and rep["changes"] == [] and host.snapshot("/etc/ssh/sshd_config") == before
    host.x("sed -i 's/^MaxAuthTries 4/MaxAuthTries 9/' /etc/ssh/sshd_config")
    assert sp.report_status(host.check(pol)[1]) == "drift"
    assert host.apply(pol)[0] == 0
    cfg = host.out("cat /etc/ssh/sshd_config")
    assert cfg.count("# BEGIN SeyalRun managed block") == 1 and "MaxAuthTries 9" not in cfg
    assert sp.report_status(host.check(pol)[1]) == "compliant"


def test_policy_that_would_lock_out_seyalrun_is_refused(host):
    # Seen without the host: the login account itself, or AllowUsers without it.
    for pol in ({"users": [{"name": LOGIN}]}, {"sshd": {"settings": {"AllowUsers": ["alice"]}}},
                {"sshd": {"settings": {"PubkeyAuthentication": "no"}}}):
        assert sp.lockout_problems(sp.normalize(pol), LOGIN, "publickey")
        before = host.snapshot("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-seyalrun.conf", *SYS_FILES)
        rc, rep, out = host.apply(pol)         # the worker refuses on its own as well
        assert rc == 65, out
        assert any("SeyalRun" in i["note"] for i in rep["items"] if i["status"] == "error"), rep["items"]
        assert host.snapshot("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-seyalrun.conf", *SYS_FILES) == before
    # Only the host knows the login account's groups.
    host.x(f"groupadd robots && usermod -aG robots {LOGIN}")
    pol = {"sshd": {"settings": {"DenyGroups": ["robots"]}}}
    assert not sp.lockout_problems(sp.normalize(pol), LOGIN, "publickey")
    rc, rep, out = host.apply(pol)
    assert rc == 65 and "DenyGroups" in out, out
    assert host.x("test -e /etc/ssh/sshd_config.d/00-seyalrun.conf", check=False).returncode != 0
    # With password login, turning off both ways of typing a password is refused. (With
    # KbdInteractiveAuthentication still on, as openSUSE ships it, the password still works.)
    rc, rep, out = host.apply({"sshd": {"settings": {"PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no"}}},
                              auth="password")
    assert rc == 65 and "PasswordAuthentication no" in out, out


def test_system_accounts_and_protected_paths_are_refused_on_the_host(host):
    host.x("useradd -r -u 900 -s /sbin/nologin svcacct")
    spec = "V\t1\nM\tusers\nU\tsvcacct\t-\t/bin/bash\t-\t0\t-\t-\n"     # bypasses the schema's reserved list
    rc, rep, out = host.apply(spec)
    assert rc == 65 and "system account" in out
    assert host.out("getent passwd svcacct").strip().endswith(":/sbin/nologin")
    for path in ("/etc/sudoers", "/etc/../root/x", "/root/.ssh/authorized_keys", "/etc/ssh/sshd_config"):
        rc, rep, out = host.apply(f"V\t1\nF\t{path}\troot\troot\t0777\n")
        assert rc == 65 and rep is None and "refused" in out, (path, out)
    host.x("ln -s /etc/hostname /etc/hostlink")
    rc, rep, out = host.apply({"files": [{"path": "/etc/hostlink", "mode": "0600"}]})
    assert rc == 65 and "symbolic link" in out
    assert host.out("stat -c %a /etc/hostname").strip() != "600"


ROOT_ONLY = ("/etc/sudoers.d", "/etc/shadow", "/etc/passwd")


def test_a_user_cannot_point_key_management_outside_their_home(host):
    """The managed user owns ~/.ssh. Whatever links they plant there, root writes or reads
    nothing outside the home: key files are handled as the user, never as root."""
    host.x("useradd -m -s /bin/bash alice")
    pol = {"users": [{"name": "alice", "ssh_authorized_keys": [KEY]}]}
    before = host.snapshot(*ROOT_ONLY, "/etc/sudoers.d/authorized_keys")
    # 1. ~/.ssh is a link to /etc/sudoers.d.
    host.x("ln -s /etc/sudoers.d /home/alice/.ssh && chown -h alice:alice /home/alice/.ssh")
    rc, rep, out = host.check(pol)
    assert [i["note"] for i in bad(rep)] == ["/home/alice/.ssh is a symbolic link; refused"]
    rc, rep, out = host.apply(pol)
    assert rc == 65 and rep["changes"] == [], out
    assert host.snapshot(*ROOT_ONLY, "/etc/sudoers.d/authorized_keys") == before
    # 2. authorized_keys is a link to /etc/shadow: refused, and its content never reaches the report.
    host.x("rm /home/alice/.ssh && install -d -o alice -g alice -m 700 /home/alice/.ssh "
           "&& ln -s /etc/shadow /home/alice/.ssh/authorized_keys")
    rc, rep, out = host.check(pol)
    assert "symbolic link; refused" in bad(rep)[0]["note"] and "root:" not in out and "root:" not in str(rep)
    assert host.apply(pol)[0] == 65 and host.snapshot(*ROOT_ONLY, "/etc/sudoers.d/authorized_keys") == before
    # 3. The old fixed temporary name planted as a link: ignored; the keys land in the home.
    host.x("rm /home/alice/.ssh/authorized_keys && su alice -c 'ln -s /etc/sudoers.d/evil "
           "/home/alice/.ssh/.authorized_keys.seyalrun-new && ln -s /etc/sudoers.d/evil2 /home/alice/.ssh/.ak.XXXXXX'")
    rc, rep, out = host.apply(pol)
    assert rc == 0, out
    assert host.out("cat /home/alice/.ssh/authorized_keys").strip() == KEY
    assert host.out("stat -c '%U %a' /home/alice/.ssh/authorized_keys").strip() == "alice 600"
    assert host.x("ls /etc/sudoers.d/evil /etc/sudoers.d/evil2", check=False).returncode != 0
    assert host.snapshot(*ROOT_ONLY, "/etc/sudoers.d/authorized_keys") == before
    # 3b. A hard link to /etc/shadow passes every symlink check: reading it as alice fails, so
    # nothing leaks into the report, and the write replaces the name, never the shadow file.
    host.x("rm /home/alice/.ssh/authorized_keys && ln /etc/shadow /home/alice/.ssh/authorized_keys")
    rc, rep, out = host.check(pol)
    assert sp.report_status(rep) == "drift" and "root:" not in out and "root:" not in str(rep)
    rc, rep, out = host.apply(pol)
    assert rc == 0 and "root:" not in out, out
    assert host.out("cat /home/alice/.ssh/authorized_keys").strip() == KEY
    assert host.snapshot(*ROOT_ONLY, "/etc/sudoers.d/authorized_keys") == before
    # 4. Even with every check bypassed, the write itself runs as alice: root-owned targets are out of reach.
    r = host.x("SR_HOME=/home/alice runuser -u alice -- /bin/sh -c 'echo x > /etc/sudoers.d/x'", check=False)
    assert r.returncode != 0 and host.x("test -e /etc/sudoers.d/x", check=False).returncode != 0


def test_file_permissions_are_refused_under_a_directory_a_user_can_change(host):
    host.x("useradd -m -s /bin/bash appuser && install -d -o appuser -m 755 /srv/app && "
           "install -o appuser -m 644 /dev/null /srv/app/app.conf && install -d -o root -m 755 /srv/safe && "
           "install -o root -m 644 /dev/null /srv/safe/app.conf")
    before = host.snapshot("/srv/app/app.conf", "/etc/shadow")
    pol = {"files": [{"path": "/srv/app/app.conf", "owner": "root", "mode": "0600"}]}
    rc, rep, out = host.check(pol)
    assert "writable by others" in bad(rep)[0]["note"] or "not owned by root" in bad(rep)[0]["note"]
    assert host.apply(pol)[0] == 65 and host.snapshot("/srv/app/app.conf", "/etc/shadow") == before
    ok = {"files": [{"path": "/srv/safe/app.conf", "owner": "root", "mode": "0600"}]}
    assert host.apply(ok)[0] == 0 and host.out("stat -c %a /srv/safe/app.conf").strip() == "600"


def test_password_rules_are_written_once(host):
    pol = {"password": {"login_defs": {"PASS_MAX_DAYS": 60, "PASS_WARN_AGE": 10},
                        "pwquality": {"minlen": 14}, "faillock": {"deny": 5, "unlock_time": 900}}}
    rc, rep, out = host.apply(pol)
    assert rc == 0, out
    assert host.out("grep -c '^PASS_MAX_DAYS' /etc/login.defs").strip() == "1"
    for part, f in (("pwquality", "/etc/security/pwquality.conf"), ("faillock", "/etc/security/faillock.conf")):
        warn = [i for i in rep["items"] if i["key"].startswith(part) and i["status"] == "warn"]
        if not warn or "not enforced" in warn[0]["note"]:
            assert host.x(f"grep -Eq '^(minlen = 14|deny = 5)' {f}", check=False).returncode == 0, (part, rep["items"])
    rc, rep, out = host.apply(pol)
    assert rc == 0 and rep["changed"] == 0
