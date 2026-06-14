# Sample Output

The exact findings depend on the kernel, container runtime, cluster settings, and which process PID is selected. These examples show the intended shape of the output.

## Privileged or Risky Container

```text
Linux Container Security Verifier
Target PID: 12345

[FAIL] Effective capabilities look close to a full capability set
       CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP, CAP_NET_BIND_SERVICE, CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_CHROOT, CAP_SYS_ADMIN, CAP_MKNOD, CAP_AUDIT_WRITE, CAP_SETFCAP
[FAIL] Effective capabilities include CAP_SYS_ADMIN
       CapEff: 0000003fffffffff
[WARN] NoNewPrivs is disabled
[FAIL] Seccomp is disabled
[FAIL] AppArmor/SELinux label appears unconfined
       unconfined
[INFO] UID map
       0 0 4294967295
[WARN] UID map appears to map container root directly to host root
       This identity mapping is common outside user namespaces and is only a heuristic.
[FAIL] Sensitive path is mounted writable: /
       source=overlay fstype=overlay
[WARN] Mount looks like hostPath or host filesystem exposure: /host
       source=/ fstype=ext4

Summary:
PASS: 0
WARN: 3
FAIL: 5
INFO: 1
```

## Restricted Container

```text
Linux Container Security Verifier
Target PID: 23456

[PASS] Effective capabilities are empty
       CapEff: 0000000000000000
[PASS] NoNewPrivs is enabled
[PASS] Seccomp is enabled in filtering mode
[PASS] AppArmor/SELinux label is confined
       cri-containerd.apparmor.d
[INFO] UID map
       0 0 4294967295
[WARN] UID map appears to map container root directly to host root
       This identity mapping is common outside user namespaces and is only a heuristic.
[PASS] No risky writable sensitive mounts detected

Summary:
PASS: 5
WARN: 1
FAIL: 0
INFO: 1
```

## JSON Output

```json
{
  "pid": 23456,
  "checks": [
    {
      "severity": "PASS",
      "message": "Effective capabilities are empty",
      "detail": "CapEff: 0000000000000000"
    },
    {
      "severity": "PASS",
      "message": "NoNewPrivs is enabled"
    },
    {
      "severity": "PASS",
      "message": "Seccomp is enabled in filtering mode"
    },
    {
      "severity": "PASS",
      "message": "AppArmor/SELinux label is confined",
      "detail": "cri-containerd.apparmor.d"
    },
    {
      "severity": "INFO",
      "message": "UID map",
      "detail": "0 0 4294967295"
    }
  ],
  "summary": {
    "PASS": 4,
    "WARN": 0,
    "FAIL": 0,
    "INFO": 1
  },
  "raw_signals": {
    "status": {
      "CapEff": "0000000000000000",
      "NoNewPrivs": "1",
      "Seccomp": "2",
      "Uid": "1000\t1000\t1000\t1000",
      "Gid": "1000\t1000\t1000\t1000"
    },
    "lsm_label": "cri-containerd.apparmor.d",
    "uid_map": "0 0 4294967295",
    "mounts_seen": 42
  }
}
```
