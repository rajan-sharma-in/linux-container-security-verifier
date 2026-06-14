# Linux Signals Checked

This verifier reads Linux process state from `/proc/<pid>`. The goal is to inspect enforcement signals directly rather than relying only on orchestrator intent.

## CapEff

`CapEff` in `/proc/<pid>/status` is the effective Linux capability mask for the process. Capabilities split privileged root operations into individual bits such as `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, and `CAP_SYS_ADMIN`.

Containers should usually run with a small capability set or no effective capabilities at all. Broad masks or high-risk capabilities can let a process change networking, inspect other processes, mount filesystems, load kernel modules, or bypass normal file permission boundaries.

The verifier decodes the hex mask into capability names and highlights high-risk capabilities. `CAP_SYS_ADMIN` is especially broad and is often treated as a near-privileged signal.

## NoNewPrivs

`NoNewPrivs` in `/proc/<pid>/status` reports whether the process has the Linux `no_new_privs` bit set.

When enabled, exec transitions cannot grant new privileges through mechanisms such as setuid binaries or file capabilities. Kubernetes sets this when `allowPrivilegeEscalation: false` is effective. If it is disabled, the process may still be safe for other reasons, but an important hardening boundary is absent.

## Seccomp

`Seccomp` in `/proc/<pid>/status` reports the seccomp mode:

- `0`: disabled
- `1`: strict mode
- `2`: filter mode

Container runtimes normally use seccomp filter mode to restrict syscall access. A value of `0` means no seccomp syscall filter is active for the process. That is risky for container hardening because the kernel syscall surface remains much larger.

## LSM Label

`/proc/<pid>/attr/current` exposes the current Linux Security Module label when AppArmor or SELinux is active and visible. Common examples include AppArmor profile names or SELinux process contexts.

An LSM label can provide mandatory access control beyond Unix permissions and capabilities. A label containing `unconfined` usually means the process is not constrained by that LSM profile, so the verifier reports it as a failure.

This file may be missing or unreadable depending on kernel configuration, permissions, and active LSMs. The verifier reports those cases without treating them as runtime panics.

## mountinfo

`/proc/<pid>/mountinfo` describes the mount namespace visible to the process. The verifier checks mount targets, mount options, filesystem types, and sources.

Writable mounts on sensitive paths are important because containers often rely on read-only or masked mounts for isolation. Writable `/proc`, `/sys`, `/dev`, `/etc`, `/run`, `/var/run`, or `/` can expose kernel controls, device nodes, credentials, service sockets, or root filesystem mutation paths.

The verifier also looks for host-like sources and targets, such as `/host`, `/var/lib/kubelet`, container runtime directories, and direct `/` source mappings. This is heuristic because `mountinfo` does not contain the original Kubernetes `hostPath` object.

## uid_map

`/proc/<pid>/uid_map` describes how user IDs inside the process user namespace map to user IDs outside that namespace.

User namespaces can reduce the impact of container root by mapping container UID `0` to a non-root host UID. A mapping beginning with `0 0 ...` suggests container root maps directly to host root, or that the process is in the initial user namespace. That is a useful warning signal for container hardening.

The verifier reports direct root mappings as warnings and includes a limitation note because correct interpretation can require runtime metadata, namespace ownership, and kernel configuration details.
