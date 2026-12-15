"""Foundation - Upon Trigger V3 extracts indicators from the issue, so TIM links them to the issue and case.

The extraction runs as one direct task between product classification and normalization,
and the chain still ends in Done.
"""
import json
import os
import re
from urllib.parse import urlparse

import yaml

PLAYBOOK = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "Packs", "soc-optimization-unified", "Playbooks", "Foundation_-_Upon_Trigger_V3.yml")


def _tasks():
    with open(PLAYBOOK) as fh:
        pb = yaml.safe_load(fh)
    return pb, pb["tasks"]


def _by_script(tasks, script):
    found = [k for k, t in tasks.items() if t["task"].get("script") == script]
    assert len(found) == 1, f"expected one {script} task, found {found}"
    return found[0]


def _next(task):
    return [n for branch in (task.get("nexttasks") or {}).values() for n in branch]


def test_extraction_task_runs_extract_indicators():
    _, tasks = _tasks()
    task = tasks[_by_script(tasks, "Builtin|||extractIndicators")]
    assert task["type"] == "regular"
    assert task["task"]["iscommand"] is True
    assert task["task"]["brand"] == "Builtin"
    assert task.get("continueonerror") is True


# A CrowdStrike endpoint issue as the rule maps it: the device's own id, console
# links and addresses next to the threat's hashes, address, domain and URL.
DEVICE_ID = "87ef612d8acd4f6897cc9eb253469ee4"
CONSOLE_HOST = "falcon.console.example"
CONSOLE_URL = (f"https://{CONSOLE_HOST}/activity-v2/detections/"
               "000000000000000000000000f285a3f2:ind:87ef612d8acd4f6897cc9eb253469ee4")
HOST_IP = "10.20.20.102"
THREAT_SHA256 = "901c049c69b87de2c24637e30a874d4fa53d8ee45c318c49e7bb417d1920977c"
THREAT_MD5 = "5d41402abc4b2a76b9719d911017c592"
EXTERNAL_IP = "203.0.113.47"
THREAT_DOMAIN = "update.brieftragerin.example"
THREAT_URL = f"http://{THREAT_DOMAIN}/NTFVersion.exe"

ISSUE = {
    "agentid": DEVICE_ID,
    "agent_id": DEVICE_ID,
    "_device_id": DEVICE_ID,
    "externallink": CONSOLE_URL,
    "external_pivot_url": CONSOLE_URL,
    "hostip": HOST_IP,
    "localip": HOST_IP,
    "prenatsourceip": HOST_IP,
    "hostname": "hobgoblin",
    "domain": "skt.local",
    "filehash": THREAT_SHA256,
    "processmd5": THREAT_MD5,
    "remoteip": EXTERNAL_IP,
    "dnsqueryname": [THREAT_DOMAIN],
    "socfwemailthreaturl": [THREAT_URL],
}

MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL = re.compile(r"https?://[^\s\"',\]]+")
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)


def _render(value, issue):
    """What the task hands extractIndicators for this issue: each ${issue...} reference resolved."""
    def ref(m):
        path = m.group(1)
        if path == "issue":
            return json.dumps(issue)
        v = issue.get(path[len("issue."):])
        if v is None:
            return ""
        return v if isinstance(v, str) else json.dumps(v)
    return re.sub(r"\$\{(issue(?:\.[A-Za-z0-9_]+)?)\}", ref, value)


def _extraction_text():
    _, tasks = _tasks()
    arg = tasks[_by_script(tasks, "Builtin|||extractIndicators")]["scriptarguments"]["text"]
    assert set(arg) == {"simple"}, f"text should be a plain value, got {arg}"
    return _render(arg["simple"], ISSUE)


def test_device_id_does_not_become_a_file_indicator():
    assert DEVICE_ID not in MD5.findall(_extraction_text())


def test_console_domain_and_url_do_not_become_indicators():
    text = _extraction_text()
    assert CONSOLE_HOST not in [urlparse(u).hostname for u in URL.findall(text)]
    assert CONSOLE_HOST not in DOMAIN.findall(text)


def test_host_address_does_not_become_an_ip_indicator():
    assert HOST_IP not in IPV4.findall(_extraction_text())


def test_threat_hash_address_domain_and_url_are_still_extracted():
    text = _extraction_text()
    assert THREAT_SHA256 in SHA256.findall(text)
    assert THREAT_MD5 in MD5.findall(text)
    assert EXTERNAL_IP in IPV4.findall(text)
    assert THREAT_DOMAIN in DOMAIN.findall(text)
    assert THREAT_URL in URL.findall(text)


def test_extraction_sits_between_classify_and_normalize():
    _, tasks = _tasks()
    extract = _by_script(tasks, "Builtin|||extractIndicators")
    classify = _by_script(tasks, "SOCFWClassifyProduct")
    normalize = _by_script(tasks, "SOCNormalizeFromList")
    assert _next(tasks[classify]) == [extract]
    assert _next(tasks[extract]) == [normalize]


def test_chain_has_no_sub_playbooks_and_ends_in_done():
    pb, tasks = _tasks()
    assert not [k for k, t in tasks.items() if t["type"] == "playbook"]
    titles = [k for k, t in tasks.items() if t["type"] == "title"]
    assert [tasks[k]["task"]["name"] for k in titles] == ["Done"]

    # Walk from start: one straight line that visits every task and stops at Done.
    order, current = [], pb["starttaskid"]
    while current is not None:
        assert current not in order, f"loop at task {current}"
        order.append(current)
        nxt = _next(tasks[current])
        assert len(nxt) <= 1, f"task {current} branches to {nxt}"
        current = nxt[0] if nxt else None
    assert tasks[order[-1]]["task"]["name"] == "Done"
    assert sorted(order) == sorted(tasks)
