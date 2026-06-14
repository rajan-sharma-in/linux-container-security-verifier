# Linux Container Security Verifier

Linux Container Security Verifier is a small open-source CLI tool for checking whether Linux-level container security controls are actually active for a running process. It is intentionally compact for learning, demos, and Linux security discussion, including Linux Security Summit CFP demos.

The verifier reads `/proc/<pid>` directly. It does not ask Kubernetes, Docker, containerd, or a policy engine what should have happened. It checks what the Linux kernel exposes for the process that is already running.

## Why Verify Below Kubernetes Policy

Kubernetes security settings, admission policies, Helm values, and CI checks are important, but they are intent. The final enforcement state lives in Linux primitives such as capabilities, seccomp, LSM labels, mount flags, and user namespaces.

Runtime defaults, CRI implementation details, privileged pods, hostPath mounts, init systems, or manual container launches can make the effective Linux state different from the policy a team expected. This tool is a quick way to compare declared hardening with the enforcement signals visible from the kernel.

This is a verifier, not a policy engine. It reports findings from Linux process state and uses conservative heuristics where `/proc` cannot prove the complete runtime context.

## What It Checks

For a target PID, the verifier inspects:

- `/proc/<pid>/status`
  - `CapEff`: effective Linux capabilities, decoded into capability names
  - `NoNewPrivs`: whether privilege-gaining exec transitions are blocked
  - `Seccomp`: whether seccomp filtering is active
  - `NSpid`: PID namespace mapping, when available
  - `Uid` and `Gid`: process credential IDs
- `/proc/<pid>/attr/current`
  - AppArmor or SELinux label, when available
  - labels containing `unconfined` are treated as failures
- `/proc/<pid>/mountinfo`
  - writable sensitive paths such as `/`, `/proc`, `/sys`, `/dev`, `/etc`, `/run`, and `/var/run`
  - host-like mount sources or targets that may indicate hostPath exposure
- `/proc/<pid>/uid_map`
  - likely identity user namespace mappings
  - direct `0 0 ...` mappings are flagged as likely container-root-to-host-root mappings

Findings are classified as `PASS`, `WARN`, `FAIL`, or `INFO`.

## Build

```sh
go build -o verifier ./cmd/verifier
```

You can also run it without building:

```sh
go run ./cmd/verifier --pid <pid>
```

## Run Against Any Linux Process

```sh
sudo ./verifier --pid 1
```

Optional flags:

```sh
sudo ./verifier --pid <pid> --json
sudo ./verifier --pid <pid> --strict
sudo ./verifier --pid <pid> --verbose
```

Exit codes:

- `0`: no `FAIL` findings
- `1`: one or more `FAIL` findings
- `1` with `--strict`: one or more `FAIL` or `WARN` findings
- `2`: tool or runtime error, such as invalid PID or missing `/proc/<pid>`

## Run Against a Kubernetes Container Process

The verifier needs the host PID of the container process. With CRI runtimes, `crictl` is often the fastest path:

```sh
crictl ps
crictl inspect <container-id> | jq '.info.pid'
sudo ./verifier --pid <pid>
```

If your runtime nests the application process below a shim or pause process, inspect the process tree and choose the workload process that you want to verify.

## Run Against a Docker Container

```sh
docker inspect --format '{{.State.Pid}}' <container>
sudo ./verifier --pid <pid>
```

## Example Kubernetes Pods

The repository includes two example pods:

- `examples/pod-privileged.yaml`: intentionally insecure, with privileged mode, host namespaces, unconfined seccomp, and a hostPath mount of `/`
- `examples/pod-restricted.yaml`: safer baseline, with non-root user, dropped capabilities, `allowPrivilegeEscalation: false`, read-only root filesystem, and runtime-default seccomp

Deploy them in a disposable test cluster:

```sh
kubectl apply -f examples/pod-privileged.yaml
kubectl apply -f examples/pod-restricted.yaml
```

Find their container IDs and host PIDs, then run:

```sh
sudo ./verifier --pid <privileged-pid>
sudo ./verifier --pid <restricted-pid>
```

The privileged pod should show more warnings or failures, especially around capabilities, seccomp, namespace exposure, and mounts. The restricted pod should have fewer risky Linux signals, although exact results depend on your kernel, container runtime, and cluster configuration.

Clean up:

```sh
kubectl delete -f examples/pod-privileged.yaml
kubectl delete -f examples/pod-restricted.yaml
```

## Required Permissions

Some `/proc` files may be hidden or restricted by kernel settings, user namespaces, mount namespaces, or LSM policy. Running as root on the node gives the most complete view:

```sh
sudo ./verifier --pid <pid>
```

The tool handles missing files and permission-denied errors gracefully, usually as `INFO` findings unless a required runtime path is missing.

## Limitations

- `/proc` shows kernel state for a process, not the original Kubernetes or runtime configuration.
- Mount and hostPath detection uses heuristics because `mountinfo` does not contain the full Kubernetes volume source object.
- `uid_map` identity mappings are strong signals, but user namespace interpretation should be confirmed with runtime metadata.
- Capability risk depends on workload context. The tool highlights broad and high-risk capabilities; it does not replace a threat model.
- This verifier does not enforce policy, mutate workloads, or prove that a workload is safe.
