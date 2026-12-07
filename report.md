# frida-native-lab scenario report

- Generated: 2026-12-07T07:34:15+00:00
- Target: `target/build/vault`
- Frida: `17.31.0`
- Python: `3.12.14`
- Result: **5/5 scenarios passed**

| Scenario | Expected | Result |
| --- | --- | --- |
| trace_strcmp | both operands logged; the license secret leaks | PASS |
| license_bypass | check_license forced to true; flag printed | PASS |
| antidebug_bypass | un-hooked run refused; hooked run reaches the license check | PASS |
| dump_flag | decrypt_flag called in-process; plaintext recovered | PASS |
| trial_limit | runs 1-3 allowed, run 4 refused | PASS |

## Details

### 1. trace_strcmp — PASS

**Expected:** both operands logged; the license secret leaks.

**Observed:** 1 strcmp call(s) traced; both operands logged and the compiled-in secret is visible; the target still denied access.

Frida run output:

```text
[trace_strcmp] strcmp @ 0x760e947a2b50
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 1/3
[vault] ACCESS DENIED
FLAB strcmp a="wrong-license" b="s3cr3t-license-2026"
Process terminated

```

### 2. license_bypass — PASS

**Expected:** check_license forced to true; flag printed.

**Observed:** check_license returned false but onLeave forced 1; the target printed ACCESS GRANTED and the flag.

Frida run output:

```text
[bypass_antidebug] check_debugger @ 0x60609b3ca3a7
[bypass_license] check_license @ 0x60609b3ca369
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 1/3
[vault] ACCESS GRANTED
[vault] flag: flag{frida_native_lab_x0r_1s_n0t_crypt0}
FLAB antidebug_patch original=0 forced=0
FLAB license_input "wrong-license"
FLAB license_patch original=0 forced=1
Process terminated

```

### 3. antidebug_bypass — PASS

**Expected:** un-hooked run refused; hooked run reaches the license check.

**Observed:** the un-hooked run under strace was refused by check_debugger; with the hook loaded the target reached the license check (control_refused=True, patched=True, went_past=True).

Un-hooked control (under `strace`):

```text
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: debugger/tracer detected (reason=1); refusing to run.
```

Frida run output:

```text
[bypass_antidebug] check_debugger @ 0x6138b668c3a7
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 1/3
[vault] ACCESS DENIED
FLAB antidebug_patch original=0 forced=0
Process terminated

```

### 4. dump_flag — PASS

**Expected:** decrypt_flag called in-process; plaintext recovered.

**Observed:** decrypt_flag() was called in-process while the target was paused; the XOR blob was decoded to the plaintext flag.

Frida run output:

```text
[dump_flag] decrypt_flag @ 0x559c6d9324d4
FLAB flag flag{frida_native_lab_x0r_1s_n0t_crypt0}
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 1/3
[vault] ACCESS DENIED
Process terminated

```

### 5. trial_limit — PASS

**Expected:** runs 1-3 allowed, run 4 refused.

**Observed:** runs 1-3 were allowed and run 4 was refused by the temp-file counter.

Frida run output:

```text
[bypass_antidebug] check_debugger @ 0x5d2ce0f323a7
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 1/3
[vault] ACCESS DENIED
FLAB antidebug_patch original=0 forced=0
Process terminated

[bypass_antidebug] check_debugger @ 0x5d42f597f3a7
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 2/3
[vault] ACCESS DENIED
FLAB antidebug_patch original=0 forced=0
Process terminated

[bypass_antidebug] check_debugger @ 0x602e3796b3a7
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial 3/3
[vault] ACCESS DENIED
FLAB antidebug_patch original=0 forced=0
Process terminated

[bypass_antidebug] check_debugger @ 0x5d9fd07333a7
Spawned `/home/brian/projects/frida-native-lab/frida-native-lab/target/build/vault wrong-license`. Resuming main thread!
vault 1.0 - intentionally vulnerable lab target
[vault] anti-debug: no tracer detected
[vault] trial limit reached (3/3): refusing to run.
FLAB antidebug_patch original=0 forced=0
Process terminated

```
