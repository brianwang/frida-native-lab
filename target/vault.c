/*
 * vault.c -- deliberately vulnerable target for frida-native-lab.
 *
 * This program is a teaching aid, not a real product. Every weakness below
 * is intentional and is meant to be bypassed with the Frida scripts in
 * ../hooks/.
 *
 * Weaknesses:
 *   1. check_license() compares the user's key with strcmp() against a
 *      plaintext secret. The secret is visible in the binary and every call
 *      is easy to trace or patch.
 *   2. check_debugger() looks for a tracer in /proc/self/status and then
 *      calls ptrace(PTRACE_TRACEME). Both checks are local to this process
 *      and trivial to hook.
 *   3. The flag is stored XOR-obfuscated, so `strings` does not reveal it.
 *      It is still decrypted in-process by decrypt_flag().
 *   4. trial_guard() keeps an invocation counter in a temp file and refuses
 *      to run after TRIAL_LIMIT runs. The state file is user-writable.
 *
 * Build: make  (produces build/vault)
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <unistd.h>

#define TRIAL_LIMIT 3
#define LICENSE_MAX 128
#define STATE_ENV "VAULT_STATE_FILE"

/* Plaintext on purpose: this is the strcmp weakness. */
static const char LICENSE_SECRET[] = "s3cr3t-license-2026";

/* "flag{frida_native_lab_x0r_1s_n0t_crypt0}" XOR "vault-key-2026".
 * Stored as bytes so the plaintext never appears in the binary. */
static const unsigned char FLAG_BLOB[] = {
    0x10, 0x0d, 0x14, 0x0b, 0x0f, 0x4b, 0x19, 0x0c, 0x1d, 0x4c, 0x6d, 0x5e,
    0x53, 0x42, 0x1f, 0x17, 0x10, 0x33, 0x18, 0x4c, 0x09, 0x3a, 0x01, 0x1d,
    0x40, 0x6f, 0x03, 0x45, 0x29, 0x0f, 0x45, 0x18, 0x2b, 0x4e, 0x19, 0x1c,
    0x09, 0x59, 0x02, 0x4d,
};
#define FLAG_LEN (sizeof(FLAG_BLOB))

static const unsigned char FLAG_KEY[] = "vault-key-2026";
#define FLAG_KEY_LEN (sizeof(FLAG_KEY) - 1)

/*
 * Weakness 1: a plain strcmp() against a compiled-in secret.
 * noinline keeps a stable function for Frida to find and hook.
 */
__attribute__((noinline))
int check_license(const char *candidate)
{
    if (candidate == NULL) {
        return 0;
    }
    return strcmp(candidate, LICENSE_SECRET) == 0;
}

/*
 * Weakness 2: cheap anti-debug.
 * Returns 0 when no tracer is seen, 1 when TracerPid is non-zero, and 2 when
 * PTRACE_TRACEME fails because somebody is already tracing us.
 */
__attribute__((noinline))
int check_debugger(void)
{
    char line[256];
    int traced = 0;
    FILE *status = fopen("/proc/self/status", "r");

    if (status != NULL) {
        while (fgets(line, sizeof line, status) != NULL) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                traced = strtol(line + 10, NULL, 10) != 0;
                break;
            }
        }
        fclose(status);
    }

    if (traced) {
        return 1;
    }
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        return 2;
    }
    return 0;
}

/* Weakness 3: the flag is only ever decrypted in memory. */
__attribute__((noinline))
void decrypt_flag(char *out, size_t out_size)
{
    size_t i;
    size_t n;

    if (out == NULL || out_size == 0) {
        return;
    }

    n = FLAG_LEN < out_size ? FLAG_LEN : out_size - 1;
    for (i = 0; i < n; i++) {
        out[i] = (char)(FLAG_BLOB[i] ^ FLAG_KEY[i % FLAG_KEY_LEN]);
    }
    out[n] = '\0';
}

__attribute__((noinline))
void print_flag(void)
{
    char flag[128];

    decrypt_flag(flag, sizeof flag);
    printf("[vault] flag: %s\n", flag);
    memset(flag, 0, sizeof flag);
}

static const char *state_path(char *fallback, size_t fallback_size)
{
    const char *from_env = getenv(STATE_ENV);

    if (from_env != NULL && from_env[0] != '\0') {
        return from_env;
    }
    snprintf(fallback, fallback_size, "/tmp/vault_trial_%ld.dat", (long)getuid());
    return fallback;
}

/*
 * Weakness 4: invocation counter in a user-controlled temp file.
 * Returns 1 when the run is allowed, 0 when the trial budget is exhausted.
 */
__attribute__((noinline))
int trial_guard(void)
{
    char fallback[256];
    const char *path = state_path(fallback, sizeof fallback);
    int count = 0;
    FILE *state;

    state = fopen(path, "r");
    if (state != NULL) {
        if (fscanf(state, "%d", &count) != 1) {
            count = 0;
        }
        fclose(state);
    }

    count += 1;
    state = fopen(path, "w");
    if (state != NULL) {
        fprintf(state, "%d\n", count);
        fclose(state);
    }

    if (count > TRIAL_LIMIT) {
        printf("[vault] trial limit reached (%d/%d): refusing to run.\n",
               TRIAL_LIMIT, TRIAL_LIMIT);
        return 0;
    }

    printf("[vault] trial %d/%d\n", count, TRIAL_LIMIT);
    return 1;
}

int main(int argc, char **argv)
{
    char line[LICENSE_MAX];
    const char *candidate;
    int debug_reason;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("vault 1.0 - intentionally vulnerable lab target\n");

    debug_reason = check_debugger();
    if (debug_reason != 0) {
        fprintf(stderr,
                "[vault] anti-debug: debugger/tracer detected (reason=%d); "
                "refusing to run.\n",
                debug_reason);
        return 2;
    }
    printf("[vault] anti-debug: no tracer detected\n");

    if (!trial_guard()) {
        return 3;
    }

    if (argc > 1) {
        candidate = argv[1];
    } else {
        printf("license key: ");
        if (fgets(line, sizeof line, stdin) == NULL) {
            printf("\n[vault] no license supplied\n");
            return 1;
        }
        line[strcspn(line, "\r\n")] = '\0';
        candidate = line;
    }

    if (check_license(candidate)) {
        printf("[vault] ACCESS GRANTED\n");
        print_flag();
        return 0;
    }

    printf("[vault] ACCESS DENIED\n");
    return 1;
}
