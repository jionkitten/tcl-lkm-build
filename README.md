# minlkm

Minimal, one-shot credential-escalation LKM experiment for the TCL Smart TV Pro
(`MT9655_4K_CN`, kernel `5.15.167-android14-11-gc902ae99b851-dirty`).

## What this is for

This is approach "2": a much smaller alternative to patching the full
KernelSU LKM. It does not depend on KernelSU's struct layouts or internals.

- `minlkm_init` runs from the init `insmod` context (root, full capabilities)
  and prepares a root cred with `prepare_kernel_cred(NULL)`.
- It registers kprobes on `__arm64_sys_getpgid` and `__arm64_sys_prctl`.
- The kprobe handler only runs for a caller that passes the random magic
  `0x4d4c4b31`; it calls `override_creds()` with the prepared root cred.
- A small user-space helper then returns to user mode with full effective
  capabilities and calls `setresuid(0,0,0)` / `setresgid(0,0,0)` in normal
  syscall context to normalize the credentials.

No `task_struct`, `cred`, `file`, `fs`, `sighand`, or `seccomp` field is
dereferenced by this module. The only layouts the module depends on are
`struct module`, `struct kprobe`, and `struct pt_regs`; their device-BTF-derived
sizes/offsets are checked by `BUILD_BUG_ON()` at compile time, so a mismatch
fails the build instead of risking a bad module load.

## Build inputs

- `minlkm.c`, `Makefile`: module source.
- `device.config.gz`: the TV's `/proc/config.gz`, used to build against the same
  config-dependent `struct module` layout.
- `.github/workflows/build.yml`: builds with the TCL `mt9653ftv` 5.15.167
  kernel source (public) and uploads `minlkm.ko` as an artifact.

## Important

Do not load the resulting module while the TV is in use. After the build, the
module still must be:

1. stripped of any build-generated signature if present,
2. patched to the device's exact vermagic/info and to the current boot's
   absolute symbol addresses,
3. statically checked before any `insmod`.

The module load itself still carries kernel risk until tested on a safe window.
