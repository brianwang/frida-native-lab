# Security policy

## Scope of this repository

`frida-native-lab` is a teaching lab. The only target is `target/build/vault`,
built from `target/vault.c` in this repository. The license secret and the flag
are fake values that exist to be found. Use these techniques only on software
you own or have explicit, written authorization to test.

## Reporting a problem with the lab

If you find a problem in the lab tooling (the runner, the hooks, CI, or the
docs) — for example a hook that unexpectedly affects the host, or a runner code
path that executes untrusted input — open a private security advisory on this
repository (Security → Advisories) instead of a public issue. Include the
command you ran, the observed behavior, and your platform. I will acknowledge
within seven days.

## Out of scope

- Vulnerabilities in Frida itself: report those to
  [frida/frida](https://github.com/frida/frida).
- Anything involving third-party applications, DRM, anti-cheat, or license
  servers. This project does not support those uses.
- Requests to add anti-detection or evasion features. They are out of scope.
