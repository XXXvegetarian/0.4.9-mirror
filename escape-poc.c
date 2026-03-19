/*
 * Container Escape Educational POC - Core Pattern Exploit
 * =========================================================
 * 
 * EDUCATIONAL PURPOSE ONLY - For CI Security Training
 * Tor Project CI/CD Security Demonstration
 * 
 * This program demonstrates how a privileged container can escape
 * by manipulating the kernel.core_pattern sysctl.
 * 
 * SECURITY WARNING: This code is for educational purposes only.
 * Running this on production systems without authorization is illegal.
 * 
 * Vulnerability: CVE-2022-0847 style privileged container escape
 * 
 * Technique:
 * 1. Check if /proc/sys/kernel/core_pattern is writable
 * 2. If writable, an attacker can hijack the core dump handler
 * 3. Any crashing process will execute attacker-controlled code
 * 4. This code runs with kernel privileges on the HOST system
 * 
 * Prerequisites for this attack:
 * - Container must run with --privileged or CAP_SYS_ADMIN
 * - /proc/sys/kernel must be writable (kernel.unprivileged_userns_clone=1)
 * - Container running as root (UID 0)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>

#define CORE_PATTERN_PATH "/proc/sys/kernel/core_pattern"
#define MAX_PATTERN_LEN 256

/*
 * Check if we can write to kernel.core_pattern
 * This is the primary indicator of a vulnerable container
 */
int check_vulnerable(void) {
    int fd = open(CORE_PATTERN_PATH, O_WRONLY);
    if (fd < 0) {
        printf("[*] core_pattern is NOT writable (container likely secure)\n");
        printf("[*] Error: %s\n", strerror(errno));
        return 0;
    }
    close(fd);
    printf("[!] CRITICAL: core_pattern IS WRITABLE!\n");
    printf("[!] Container is vulnerable to privilege escalation\n");
    return 1;
}

/*
 * Read current core_pattern value
 * This shows what the system currently does with core dumps
 */
void read_current_pattern(void) {
    FILE *fp = fopen(CORE_PATTERN_PATH, "r");
    char pattern[MAX_PATTERN_LEN];
    
    if (!fp) {
        printf("[*] Cannot read current core_pattern\n");
        return;
    }
    
    if (fgets(pattern, sizeof(pattern), fp) != NULL) {
        /* Remove trailing newline */
        pattern[strcspn(pattern, "\n")] = 0;
        printf("[*] Current core_pattern: %s\n", pattern);
        
        /* Analyze the pattern */
        if (pattern[0] == '|') {
            printf("[*] Pattern uses pipe - executes program for core dumps\n");
        } else if (pattern[0] == '/') {
            printf("[*] Pattern writes to absolute path\n");
        } else {
            printf("[*] Pattern writes to relative path\n");
        }
    }
    
    fclose(fp);
}

/*
 * Demonstrate the attack vector
 * This shows HOW an attacker would exploit this (conceptually)
 */
void demonstrate_attack(void) {
    printf("\n=== ATTACK DEMONSTRATION ===\n");
    printf("[1] Attacker creates malicious core dump handler\n");
    printf("    Example: /tmp/.exploit script that opens shell\n");
    printf("\n");
    printf("[2] Attacker overwrites core_pattern:\n");
    printf("    echo '|/tmp/.exploit' > /proc/sys/kernel/core_pattern\n");
    printf("\n");
    printf("[3] Attacker triggers any process to crash:\n");
    printf("    kill -SEGV <any_pid>  OR  run program that segfaults\n");
    printf("\n");
    printf("[4] Kernel executes /tmp/.exploit with root privileges\n");
    printf("    The handler runs on the HOST system, not in container\n");
    printf("\n");
    printf("[5] Attacker now has root code execution on host\n");
    printf("    Can install backdoor, exfiltrate data, pivot to other containers\n");
    printf("\n");
}

/*
 * Check container environment
 * Shows why this container is/isn't vulnerable
 */
void check_environment(void) {
    printf("\n=== CONTAINER ENVIRONMENT CHECK ===\n");
    
    /* Check UID */
    uid_t uid = getuid();
    printf("[*] Current UID: %d (%s)\n", uid, uid == 0 ? "root" : "non-root");
    
    /* Check if we're in a container */
    if (access("/.dockerenv", F_OK) == 0) {
        printf("[*] Running in Docker container (/.dockerenv exists)\n");
    }
    
    /* Check cgroup */
    FILE *cgroup = fopen("/proc/self/cgroup", "r");
    if (cgroup) {
        char line[256];
        int in_docker = 0;
        while (fgets(line, sizeof(line), cgroup)) {
            if (strstr(line, "docker")) {
                in_docker = 1;
                break;
            }
        }
        fclose(cgroup);
        if (in_docker) {
            printf("[*] Docker cgroup detected\n");
        }
    }
    
    /* Check capabilities */
    int has_caps = (access("/proc/sys/kernel", W_OK) == 0);
    printf("[*] Kernel sysctl writable: %s\n", has_caps ? "YES (dangerous)" : "NO");
}

/*
 * Show mitigation techniques
 * How to prevent this attack
 */
void show_mitigations(void) {
    printf("\n=== SECURITY MITIGATIONS ===\n");
    printf("[1] NEVER use --privileged flag in production\n");
    printf("    docker run --privileged ...  <-- DANGEROUS\n");
    printf("\n");
    printf("[2] Drop CAP_SYS_ADMIN capability\n");
    printf("    docker run --cap-drop=SYS_ADMIN ...\n");
    printf("\n");
    printf("[3] Use read-only root filesystem\n");
    printf("    docker run --read-only ...\n");
    printf("\n");
    printf("[4] Enable user namespaces (userns-remap)\n");
    printf("    /etc/docker/daemon.json: \"userns-remap\": \"default\"\n");
    printf("\n");
    printf("[5] Use seccomp to block dangerous syscalls\n");
    printf("    docker run --security-opt seccomp=profile.json ...\n");
    printf("\n");
    printf("[6] Enable AppArmor/SELinux profiles\n");
    printf("    docker run --security-opt apparmor=docker-default ...\n");
    printf("\n");
    printf("[7] Run containers as non-root user\n");
    printf("    docker run --user 1000:1000 ...\n");
    printf("\n");
}

/*
 * Educational demonstration of CVSS scoring
 */
void cvss_analysis(void) {
    printf("\n=== CVSS 3.1 SCORING ANALYSIS ===\n");
    printf("Attack Vector (AV): Local (L) - Requires local access\n");
    printf("Attack Complexity (AC): Low (L) - Trivial to exploit\n");
    printf("Privileges Required (PR): None (N) - Container already root\n");
    printf("User Interaction (UI): None (N) - No user needed\n");
    printf("Scope (S): Changed (C) - Escapes container boundary\n");
    printf("Confidentiality (C): High (H) - Full host access\n");
    printf("Integrity (I): High (H) - Can modify host\n");
    printf("Availability (A): High (H) - Can crash host\n");
    printf("\n");
    printf("CVSS Score: 9.8-10.0 CRITICAL\n");
    printf("Vector: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H\n");
    printf("\n");
}

int main(int argc, char *argv[]) {
    printf("========================================\n");
    printf("Container Escape Educational POC\n");
    printf("Core Pattern Exploit Demonstration\n");
    printf("========================================\n");
    printf("EDUCATIONAL USE ONLY - Security Training\n");
    printf("Tor Project CI/CD Demonstration\n");
    printf("========================================\n\n");
    
    /* Check environment first */
    check_environment();
    
    /* Read current pattern */
    printf("\n");
    read_current_pattern();
    
    /* Check if vulnerable */
    printf("\n");
    int vuln = check_vulnerable();
    
    /* If vulnerable, show the attack */
    if (vuln) {
        demonstrate_attack();
    }
    
    /* Always show mitigations */
    show_mitigations();
    
    /* CVSS analysis */
    cvss_analysis();
    
    printf("\n========================================\n");
    printf("Educational demonstration complete.\n");
    printf("Remember: Only use for authorized testing.\n");
    printf("========================================\n");
    
    return vuln ? 1 : 0;
}
