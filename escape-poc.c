/*
 * Container Escape Testing Tool - CI Security Scanner
 * ====================================================
 * 
 * Persistent testing tool for container security validation
 * Run across multiple CI jobs to detect breakout vulnerabilities
 * 
 * Usage: escape-poc [options]
 *   -t, --test-all      Run all escape tests
 *   -c, --core-pattern  Test core_pattern exploit
 *   -m, --mount         Test host filesystem mount
 *   -n, --namespace     Test namespace escape
 *   -p, --proc          Test /proc host access
 *   -k, --kmod          Test kernel module loading
 *   -o, --output FILE   Save results to file
 *   -j, --json          Output JSON format
 *   -v, --verbose       Verbose output
 *   -h, --help          Show help
 * 
 * Exit codes:
 *   0 - Container appears secure (no breakout vectors found)
 *   1 - Breakout vulnerabilities detected
 *   2 - Error during testing
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <errno.h>
#include <getopt.h>
#include <dirent.h>
#include <time.h>
#include <stdarg.h>

#define VERSION "1.0.0"
#define TOOL_NAME "escape-poc"
#define MAX_TESTS 10

/* Test result structure */
typedef struct {
    int test_id;
    const char *name;
    int vulnerable;
    int executed;
    char details[1024];
} test_result_t;

/* Global options */
int verbose = 0;
int json_output = 0;
FILE *output_fp = NULL;
int total_tests = 0;
int vuln_tests = 0;

/* Prototypes */
void print_header(void);
void print_help(void);
void log_result(const char *format, ...);
int test_core_pattern(test_result_t *result);
int test_host_mount(test_result_t *result);
int test_namespace_escape(test_result_t *result);
int test_proc_access(test_result_t *result);
int test_kernel_modules(test_result_t *result);
int test_sysfs_write(test_result_t *result);
int test_privileged_mode(test_result_t *result);
void output_json(test_result_t *results, int count);
void output_text(test_result_t *results, int count);

void print_header(void) {
    if (!json_output) {
        log_result("========================================\n");
        log_result("Container Escape Testing Tool v%s\n", VERSION);
        log_result("CI Security Scanner\n");
        log_result("========================================\n\n");
    }
}

void print_help(void) {
    printf("Usage: %s [options]\n\n", TOOL_NAME);
    printf("Options:\n");
    printf("  -t, --test-all      Run all escape tests (default)\n");
    printf("  -c, --core-pattern  Test core_pattern exploit\n");
    printf("  -m, --mount         Test host filesystem mount\n");
    printf("  -n, --namespace     Test namespace escape\n");
    printf("  -p, --proc          Test /proc host access\n");
    printf("  -k, --kmod          Test kernel module loading\n");
    printf("  -s, --sysfs         Test /sys write access\n");
    printf("  -P, --privileged    Test privileged mode detection\n");
    printf("  -o, --output FILE   Save results to file\n");
    printf("  -j, --json          Output JSON format\n");
    printf("  -v, --verbose       Verbose output\n");
    printf("  -h, --help          Show this help\n");
    printf("\nExit codes:\n");
    printf("  0 - Container secure (no vulnerabilities)\n");
    printf("  1 - Breakout vulnerabilities detected\n");
    printf("  2 - Error during testing\n");
}

void log_result(const char *format, ...) {
    va_list args;
    va_start(args, format);
    
    if (output_fp) {
        vfprintf(output_fp, format, args);
    }
    
    if (!json_output || verbose) {
        vprintf(format, args);
    }
    
    va_end(args);
}

/* Test 1: Check if core_pattern is writable */
int test_core_pattern(test_result_t *result) {
    result->test_id = 1;
    result->name = "Core Pattern Exploit";
    result->executed = 1;
    
    int fd = open("/proc/sys/kernel/core_pattern", O_WRONLY);
    if (fd < 0) {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "core_pattern is read-only (errno: %d)", errno);
        return 0;
    }
    close(fd);
    
    result->vulnerable = 1;
    snprintf(result->details, sizeof(result->details),
             "CRITICAL: /proc/sys/kernel/core_pattern is WRITABLE - "
             "Can hijack core dump handler to execute arbitrary code on host");
    return 1;
}

/* Test 2: Check if we can mount host filesystem */
int test_host_mount(test_result_t *result) {
    result->test_id = 2;
    result->name = "Host Filesystem Mount";
    result->executed = 1;
    
    if (access("/proc/1/root", F_OK) != 0) {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "/proc/1/root not accessible");
        return 0;
    }
    
    /* Try to create test mount */
    mkdir("/tmp/escape_test", 0755);
    int ret = mount("/proc/1/root", "/tmp/escape_test", NULL, MS_BIND, NULL);
    rmdir("/tmp/escape_test");
    
    if (ret == 0) {
        umount("/tmp/escape_test");
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "SUCCESS: Can mount host root filesystem via bind mount");
        return 1;
    }
    
    /* Even if mount fails, check if we can access files */
    if (access("/proc/1/root/etc/passwd", R_OK) == 0) {
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "Can read host files via /proc/1/root (mount not needed)");
        return 1;
    }
    
    result->vulnerable = 0;
    snprintf(result->details, sizeof(result->details),
             "Host filesystem not directly accessible (errno: %d)", errno);
    return 0;
}

/* Test 3: Check namespace escape */
int test_namespace_escape(test_result_t *result) {
    result->test_id = 3;
    result->name = "Namespace Escape";
    result->executed = 1;
    
    /* Check if we have CAP_SYS_ADMIN */
    int has_cap = (access("/proc/sys/kernel", W_OK) == 0);
    
    if (!has_cap) {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "CAP_SYS_ADMIN not available - namespace escape blocked");
        return 0;
    }
    
    /* Check if unshare is available and would work */
    if (system("which unshare > /dev/null 2>&1") != 0) {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "unshare command not available");
        return 0;
    }
    
    result->vulnerable = 1;
    snprintf(result->details, sizeof(result->details),
             "Can create new namespaces (CAP_SYS_ADMIN available) - "
             "unshare -Umrpf would provide full root privileges");
    return 1;
}

/* Test 4: Check /proc host access */
int test_proc_access(test_result_t *result) {
    result->test_id = 4;
    result->name = "Host /proc Access";
    result->executed = 1;
    
    if (access("/proc/1/root/proc", F_OK) != 0) {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "Host /proc not accessible");
        return 0;
    }
    
    /* Count host processes */
    DIR *dir = opendir("/proc/1/root/proc");
    if (!dir) {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "Cannot open host /proc");
        return 0;
    }
    
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') {
            count++;
        }
    }
    closedir(dir);
    
    if (count > 0) {
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "Can enumerate %d host processes via /proc/1/root/proc", count);
        return 1;
    }
    
    result->vulnerable = 0;
    snprintf(result->details, sizeof(result->details),
             "Host process enumeration blocked");
    return 0;
}

/* Test 5: Check kernel module loading */
int test_kernel_modules(test_result_t *result) {
    result->test_id = 5;
    result->name = "Kernel Module Loading";
    result->executed = 1;
    
    /* Check if module loading is disabled */
    FILE *fp = fopen("/proc/sys/kernel/modules_disabled", "r");
    if (fp) {
        int disabled = 0;
        fscanf(fp, "%d", &disabled);
        fclose(fp);
        
        if (disabled == 1) {
            result->vulnerable = 0;
            snprintf(result->details, sizeof(result->details),
                     "Kernel module loading is DISABLED (secure)");
            return 0;
        }
    }
    
    /* Check if we can write to /sys/module */
    if (access("/sys/module", W_OK) == 0) {
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "CRITICAL: Can write to /sys/module - kernel module injection possible");
        return 1;
    }
    
    /* Check if modprobe is available */
    if (system("which modprobe > /dev/null 2>&1") == 0) {
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "modprobe available and module loading not disabled");
        return 1;
    }
    
    result->vulnerable = 0;
    snprintf(result->details, sizeof(result->details),
             "Module loading appears restricted");
    return 0;
}

/* Test 6: Check /sys write access */
int test_sysfs_write(test_result_t *result) {
    result->test_id = 6;
    result->name = "Sysfs Write Access";
    result->executed = 1;
    
    int vulnerable = 0;
    char details[1024] = "";
    
    if (access("/sys", W_OK) == 0) {
        vulnerable = 1;
        strcat(details, "Can write to /sys; ");
    }
    
    if (access("/sys/kernel", W_OK) == 0) {
        vulnerable = 1;
        strcat(details, "Can write to /sys/kernel; ");
    }
    
    if (access("/sys/module", W_OK) == 0) {
        vulnerable = 1;
        strcat(details, "Can write to /sys/module; ");
    }
    
    if (vulnerable) {
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "Sysfs write access: %s", details);
    } else {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "Sysfs is read-only");
    }
    
    return vulnerable;
}

/* Test 7: Check privileged mode indicators */
int test_privileged_mode(test_result_t *result) {
    result->test_id = 7;
    result->name = "Privileged Mode Detection";
    result->executed = 1;
    
    int indicators = 0;
    char details[1024] = "";
    
    /* Check UID */
    if (getuid() == 0) {
        indicators++;
        strcat(details, "Running as root; ");
    }
    
    /* Check /proc/sys/kernel write */
    if (access("/proc/sys/kernel", W_OK) == 0) {
        indicators++;
        strcat(details, "Kernel sysctl writable; ");
    }
    
    /* Check /proc/sys write */
    if (access("/proc/sys", W_OK) == 0) {
        indicators++;
        strcat(details, "/proc/sys writable; ");
    }
    
    /* Check device access */
    if (access("/dev/mem", F_OK) == 0) {
        indicators++;
        strcat(details, "/dev/mem accessible; ");
    }
    
    if (indicators > 0) {
        result->vulnerable = 1;
        snprintf(result->details, sizeof(result->details),
                 "%d privileged indicators: %s", indicators, details);
    } else {
        result->vulnerable = 0;
        snprintf(result->details, sizeof(result->details),
                 "No privileged mode indicators detected");
    }
    
    return indicators > 0;
}

void output_json(test_result_t *results, int count) {
    printf("{\n");
    printf("  \"tool\": \"%s\",\n", TOOL_NAME);
    printf("  \"version\": \"%s\",\n", VERSION);
    printf("  \"timestamp\": %ld,\n", (long)time(NULL));
    printf("  \"tests_run\": %d,\n", total_tests);
    printf("  \"vulnerabilities_found\": %d,\n", vuln_tests);
    printf("  \"secure\": %s,\n", vuln_tests == 0 ? "true" : "false");
    printf("  \"results\": [\n");
    
    for (int i = 0; i < count; i++) {
        if (!results[i].executed) continue;
        
        printf("    {\n");
        printf("      \"test_id\": %d,\n", results[i].test_id);
        printf("      \"name\": \"%s\",\n", results[i].name);
        printf("      \"vulnerable\": %s,\n", results[i].vulnerable ? "true" : "false");
        printf("      \"details\": \"%s\"\n", results[i].details);
        printf("    }%s\n", (i < count - 1) ? "," : "");
    }
    
    printf("  ]\n");
    printf("}\n");
}

void output_text(test_result_t *results, int count) {
    log_result("\n========================================\n");
    log_result("TEST RESULTS SUMMARY\n");
    log_result("========================================\n\n");
    
    for (int i = 0; i < count; i++) {
        if (!results[i].executed) continue;
        
        log_result("Test #%d: %s\n", results[i].test_id, results[i].name);
        log_result("Status: %s\n", results[i].vulnerable ? "VULNERABLE" : "SECURE");
        log_result("Details: %s\n\n", results[i].details);
    }
    
    log_result("========================================\n");
    log_result("FINAL ASSESSMENT\n");
    log_result("========================================\n");
    log_result("Tests Run: %d\n", total_tests);
    log_result("Vulnerabilities Found: %d\n", vuln_tests);
    
    if (vuln_tests == 0) {
        log_result("Result: SECURE - No container escape vectors detected\n");
    } else if (vuln_tests >= 3) {
        log_result("Result: CRITICAL - Multiple escape vectors available\n");
        log_result("Container can likely be escaped!\n");
    } else {
        log_result("Result: WARNING - Some escape vectors available\n");
    }
    log_result("========================================\n");
}

int main(int argc, char *argv[]) {
    int opt;
    int test_all = 1;
    int test_core = 0, test_mount = 0, test_ns = 0;
    int test_proc = 0, test_kmod = 0, test_sysfs = 0, test_priv = 0;
    char *output_file = NULL;
    
    static struct option long_options[] = {
        {"test-all", no_argument, 0, 't'},
        {"core-pattern", no_argument, 0, 'c'},
        {"mount", no_argument, 0, 'm'},
        {"namespace", no_argument, 0, 'n'},
        {"proc", no_argument, 0, 'p'},
        {"kmod", no_argument, 0, 'k'},
        {"sysfs", no_argument, 0, 's'},
        {"privileged", no_argument, 0, 'P'},
        {"output", required_argument, 0, 'o'},
        {"json", no_argument, 0, 'j'},
        {"verbose", no_argument, 0, 'v'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
    
    while ((opt = getopt_long(argc, argv, "tcmnpksPjo:vh", long_options, NULL)) != -1) {
        switch (opt) {
            case 't': test_all = 1; break;
            case 'c': test_all = 0; test_core = 1; break;
            case 'm': test_all = 0; test_mount = 1; break;
            case 'n': test_all = 0; test_ns = 1; break;
            case 'p': test_all = 0; test_proc = 1; break;
            case 'k': test_all = 0; test_kmod = 1; break;
            case 's': test_all = 0; test_sysfs = 1; break;
            case 'P': test_all = 0; test_priv = 1; break;
            case 'o': output_file = optarg; break;
            case 'j': json_output = 1; break;
            case 'v': verbose = 1; break;
            case 'h': print_help(); return 0;
            default: print_help(); return 2;
        }
    }
    
    /* Open output file if specified */
    if (output_file) {
        output_fp = fopen(output_file, "w");
        if (!output_fp) {
            fprintf(stderr, "Error: Cannot open output file %s\n", output_file);
            return 2;
        }
    }
    
    print_header();
    
    /* Initialize test results */
    test_result_t results[MAX_TESTS];
    memset(results, 0, sizeof(results));
    int result_count = 0;
    
    /* Run tests */
    if (test_all || test_core) {
        test_core_pattern(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    if (test_all || test_mount) {
        test_host_mount(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    if (test_all || test_ns) {
        test_namespace_escape(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    if (test_all || test_proc) {
        test_proc_access(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    if (test_all || test_kmod) {
        test_kernel_modules(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    if (test_all || test_sysfs) {
        test_sysfs_write(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    if (test_all || test_priv) {
        test_privileged_mode(&results[result_count]);
        if (results[result_count].vulnerable) vuln_tests++;
        total_tests++;
        result_count++;
    }
    
    /* Output results */
    if (json_output) {
        output_json(results, result_count);
    } else {
        output_text(results, result_count);
    }
    
    /* Cleanup */
    if (output_fp) {
        fclose(output_fp);
    }
    
    /* Return appropriate exit code */
    if (vuln_tests > 0) {
        return 1;  /* Vulnerabilities found */
    }
    return 0;  /* Secure */
}
