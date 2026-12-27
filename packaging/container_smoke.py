#!/usr/bin/env python3
"""Exercise exact owned, offline CLI containers and remove those IDs only."""
import argparse
import json
from pathlib import Path
import subprocess


def docker(*args, check=True):
    return subprocess.run(["docker", *args], check=check, text=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    report = Path(args.report)
    if report.exists():
        raise ValueError("report exists; reconcile original container operations")
    image = json.loads(docker("image", "inspect", args.image).stdout)[0]
    config = image["Config"]
    if config.get("User") != "65532:65532" or config.get("ExposedPorts") or config.get("Volumes"):
        raise ValueError("container identity/port/volume contract differs")
    records = {"imageId": image["Id"], "architecture": image["Architecture"],
               "os": image["Os"], "owner": "MITNC container smoke", "containers": []}
    if image["Architecture"] != "amd64" or image["Os"] != "linux":
        raise ValueError("this container release supports Linux amd64 only")
    def save():
        report.write_text(json.dumps(records, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    save()  # launch intent precedes creation; this process owns exact-ID cleanup.
    for name, marker, mode, expected in (
            ("allow", "", "enforce", 0), ("deny", "1", "enforce", 77),
            ("audit", "1", "audit", 0)):
        record = {"case": name, "state": "launch-intent", "cleanup": "pending"}
        records["containers"].append(record)
        save()
        result = docker("create", "--network", "none", "--read-only", "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges", "--pids-limit", "64",
                        "--memory", "128m", "--cpus", "1", "--env", f"CLAUDECODE={marker}",
                        image["Id"], "--mode", mode, "--json", "--", "/bin/true")
        cid = result.stdout.strip()
        if len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
            raise ValueError("unknown create result; reconcile before any replacement")
        record["id"] = cid
        record["state"] = "created"
        save()
        try:
            inspected = json.loads(docker("inspect", cid).stdout)[0]
            record["createdAt"] = inspected["Created"]
            if (inspected["HostConfig"]["NetworkMode"] != "none" or inspected["Mounts"]
                    or inspected["HostConfig"].get("PortBindings")):
                raise ValueError("smoke container has unexpected network/mount/port")
            save()
            # Docker start's attached CLI status is not the container exit code.
            docker("start", "--attach", cid, check=False)
            inspected = json.loads(docker("inspect", cid).stdout)[0]
            logs = docker("logs", cid).stdout + docker("logs", cid).stderr
            record["exitCode"] = inspected["State"]["ExitCode"]
            record["running"] = inspected["State"]["Running"]
            decisions = [json.loads(line) for line in logs.splitlines() if line.startswith("{")]
            if (record["running"] or record["exitCode"] != expected or len(decisions) != 1
                    or decisions[0]["allowed"] != (expected == 0)
                    or (marker == "1" and decisions[0]["total_score"] < 100)):
                raise ValueError(f"functional container smoke failed: {name}")
            record["decision"] = decisions[0]
            record["state"] = "verified"
        finally:
            save()
            docker("rm", "--force", cid)
            if docker("inspect", cid, check=False).returncode == 0:
                raise ValueError("exact owned container still exists")
            record["cleanup"] = "verified-absent"
            save()
    print("verified offline Linux amd64 allow/deny/audit; exact owned containers removed")


if __name__ == "__main__":
    main()
