package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Severity string

const (
	Pass Severity = "PASS"
	Warn Severity = "WARN"
	Fail Severity = "FAIL"
	Info Severity = "INFO"
)

type Finding struct {
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Detail   string   `json:"detail,omitempty"`
}

type Summary struct {
	Pass int `json:"PASS"`
	Warn int `json:"WARN"`
	Fail int `json:"FAIL"`
	Info int `json:"INFO"`
}

type RawSignals struct {
	Status     map[string]string `json:"status,omitempty"`
	LSMLabel   string            `json:"lsm_label,omitempty"`
	UIDMap     string            `json:"uid_map,omitempty"`
	MountsSeen int               `json:"mounts_seen,omitempty"`
}

type Report struct {
	PID        int        `json:"pid"`
	Checks     []Finding  `json:"checks"`
	Summary    Summary    `json:"summary"`
	RawSignals RawSignals `json:"raw_signals,omitempty"`
}

type mountInfo struct {
	Target string
	Opts   map[string]bool
	FSType string
	Source string
}

var capabilityNames = []string{
	"CAP_CHOWN",
	"CAP_DAC_OVERRIDE",
	"CAP_DAC_READ_SEARCH",
	"CAP_FOWNER",
	"CAP_FSETID",
	"CAP_KILL",
	"CAP_SETGID",
	"CAP_SETUID",
	"CAP_SETPCAP",
	"CAP_LINUX_IMMUTABLE",
	"CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST",
	"CAP_NET_ADMIN",
	"CAP_NET_RAW",
	"CAP_IPC_LOCK",
	"CAP_IPC_OWNER",
	"CAP_SYS_MODULE",
	"CAP_SYS_RAWIO",
	"CAP_SYS_CHROOT",
	"CAP_SYS_PTRACE",
	"CAP_SYS_PACCT",
	"CAP_SYS_ADMIN",
	"CAP_SYS_BOOT",
	"CAP_SYS_NICE",
	"CAP_SYS_RESOURCE",
	"CAP_SYS_TIME",
	"CAP_SYS_TTY_CONFIG",
	"CAP_MKNOD",
	"CAP_LEASE",
	"CAP_AUDIT_WRITE",
	"CAP_AUDIT_CONTROL",
	"CAP_SETFCAP",
	"CAP_MAC_OVERRIDE",
	"CAP_MAC_ADMIN",
	"CAP_SYSLOG",
	"CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND",
	"CAP_AUDIT_READ",
	"CAP_PERFMON",
	"CAP_BPF",
	"CAP_CHECKPOINT_RESTORE",
}

func main() {
	pid := flag.Int("pid", 0, "target process ID")
	jsonOutput := flag.Bool("json", false, "emit JSON output")
	strict := flag.Bool("strict", false, "treat WARN findings as exit-code failures")
	verbose := flag.Bool("verbose", false, "include additional informational findings")
	flag.Parse()

	if *pid <= 0 {
		exitWithRuntimeError(*jsonOutput, "--pid must be a positive integer")
	}

	report, err := inspectPID(*pid, *verbose)
	if err != nil {
		exitWithRuntimeError(*jsonOutput, err.Error())
	}

	if *jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			exitWithRuntimeError(false, err.Error())
		}
	} else {
		printHuman(report)
	}

	if report.Summary.Fail > 0 || (*strict && report.Summary.Warn > 0) {
		os.Exit(1)
	}
}

func inspectPID(pid int, verbose bool) (Report, error) {
	if stat, err := os.Stat("/proc"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Report{}, fmt.Errorf("Linux /proc is not mounted; run this verifier on a Linux host")
		}
		return Report{}, fmt.Errorf("cannot access /proc: %w", err)
	} else if !stat.IsDir() {
		return Report{}, fmt.Errorf("/proc is not a directory")
	}

	procDir := filepath.Join("/proc", strconv.Itoa(pid))
	if stat, err := os.Stat(procDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Report{}, fmt.Errorf("%s does not exist", procDir)
		}
		return Report{}, fmt.Errorf("cannot access %s: %w", procDir, err)
	} else if !stat.IsDir() {
		return Report{}, fmt.Errorf("%s is not a directory", procDir)
	}

	report := Report{PID: pid}

	status, err := readStatus(filepath.Join(procDir, "status"))
	if err != nil {
		return Report{}, err
	}
	report.RawSignals.Status = selectedStatusSignals(status)
	report.Checks = append(report.Checks, analyzeStatus(status, verbose)...)

	label, labelFinding := readLSMLabel(filepath.Join(procDir, "attr", "current"))
	report.RawSignals.LSMLabel = label
	report.Checks = append(report.Checks, labelFinding)

	uidMap, uidMapFinding := readUIDMap(filepath.Join(procDir, "uid_map"))
	report.RawSignals.UIDMap = uidMap
	report.Checks = append(report.Checks, uidMapFinding...)

	mounts, mountFindings := readAndAnalyzeMounts(filepath.Join(procDir, "mountinfo"), verbose)
	report.RawSignals.MountsSeen = len(mounts)
	report.Checks = append(report.Checks, mountFindings...)

	report.Summary = summarize(report.Checks)
	return report, nil
}

func readStatus(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	defer file.Close()

	status := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		status[key] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("cannot parse %s: %w", path, err)
	}
	return status, nil
}

func selectedStatusSignals(status map[string]string) map[string]string {
	keys := []string{"CapEff", "NoNewPrivs", "Seccomp", "NSpid", "Uid", "Gid"}
	selected := make(map[string]string)
	for _, key := range keys {
		if value, ok := status[key]; ok {
			selected[key] = value
		}
	}
	return selected
}

func analyzeStatus(status map[string]string, verbose bool) []Finding {
	var findings []Finding
	findings = append(findings, analyzeCapabilities(status["CapEff"], verbose)...)
	findings = append(findings, analyzeNoNewPrivs(status["NoNewPrivs"]))
	findings = append(findings, analyzeSeccomp(status["Seccomp"]))

	if value := status["NSpid"]; value != "" {
		findings = append(findings, Finding{Severity: Info, Message: "PID namespace mapping is visible", Detail: "NSpid: " + value})
	}
	if value := status["Uid"]; value != "" {
		findings = append(findings, Finding{Severity: Info, Message: "Process UID set", Detail: "Uid: " + value})
	}
	if value := status["Gid"]; value != "" {
		findings = append(findings, Finding{Severity: Info, Message: "Process GID set", Detail: "Gid: " + value})
	}
	return findings
}

func analyzeCapabilities(raw string, verbose bool) []Finding {
	if raw == "" {
		return []Finding{{Severity: Warn, Message: "CapEff is missing from /proc status"}}
	}

	mask, err := strconv.ParseUint(raw, 16, 64)
	if err != nil {
		return []Finding{{Severity: Warn, Message: "CapEff could not be parsed", Detail: raw}}
	}

	names := decodeCapabilities(mask)
	if mask == 0 {
		return []Finding{{Severity: Pass, Message: "Effective capabilities are empty", Detail: "CapEff: " + raw}}
	}

	var findings []Finding
	if len(names) <= 3 {
		findings = append(findings, Finding{Severity: Pass, Message: "Effective capability set is small", Detail: strings.Join(names, ", ")})
	} else if len(names) >= 25 {
		findings = append(findings, Finding{Severity: Fail, Message: "Effective capabilities look close to a full capability set", Detail: strings.Join(names, ", ")})
	} else {
		findings = append(findings, Finding{Severity: Warn, Message: "Effective capabilities include multiple privileges", Detail: strings.Join(names, ", ")})
	}

	highRisk := []string{"CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO", "CAP_NET_ADMIN", "CAP_BPF", "CAP_CHECKPOINT_RESTORE"}
	for _, capName := range highRisk {
		if hasCapability(names, capName) {
			severity := Warn
			if capName == "CAP_SYS_ADMIN" || capName == "CAP_SYS_MODULE" {
				severity = Fail
			}
			findings = append(findings, Finding{Severity: severity, Message: "Effective capabilities include " + capName, Detail: "CapEff: " + raw})
		}
	}

	if verbose {
		findings = append(findings, Finding{Severity: Info, Message: "Raw effective capability mask", Detail: raw})
	}
	return findings
}

func decodeCapabilities(mask uint64) []string {
	var names []string
	for bit, name := range capabilityNames {
		if mask&(uint64(1)<<uint(bit)) != 0 {
			names = append(names, name)
		}
	}
	for bit := len(capabilityNames); bit < 64; bit++ {
		if mask&(uint64(1)<<uint(bit)) != 0 {
			names = append(names, fmt.Sprintf("CAP_UNKNOWN_%d", bit))
		}
	}
	return names
}

func hasCapability(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func analyzeNoNewPrivs(raw string) Finding {
	switch raw {
	case "1":
		return Finding{Severity: Pass, Message: "NoNewPrivs is enabled"}
	case "0":
		return Finding{Severity: Warn, Message: "NoNewPrivs is disabled"}
	case "":
		return Finding{Severity: Warn, Message: "NoNewPrivs is missing from /proc status"}
	default:
		return Finding{Severity: Warn, Message: "NoNewPrivs has an unexpected value", Detail: raw}
	}
}

func analyzeSeccomp(raw string) Finding {
	switch raw {
	case "2":
		return Finding{Severity: Pass, Message: "Seccomp is enabled in filtering mode"}
	case "1":
		return Finding{Severity: Warn, Message: "Seccomp strict mode is active", Detail: "Strict mode is uncommon for containers; filtering mode is usually expected."}
	case "0":
		return Finding{Severity: Fail, Message: "Seccomp is disabled"}
	case "":
		return Finding{Severity: Warn, Message: "Seccomp is missing from /proc status"}
	default:
		return Finding{Severity: Warn, Message: "Seccomp has an unexpected value", Detail: raw}
	}
}

func readLSMLabel(path string) (string, Finding) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", Finding{Severity: Info, Message: "LSM label is not available", Detail: path + " does not exist"}
		}
		if errors.Is(err, os.ErrPermission) {
			return "", Finding{Severity: Info, Message: "LSM label could not be read", Detail: "permission denied reading " + path}
		}
		return "", Finding{Severity: Info, Message: "LSM label could not be read", Detail: err.Error()}
	}

	label := strings.TrimSpace(string(data))
	if label == "" {
		return "", Finding{Severity: Info, Message: "LSM label is empty"}
	}

	lower := strings.ToLower(label)
	if strings.Contains(lower, "unconfined") {
		return label, Finding{Severity: Fail, Message: "AppArmor/SELinux label appears unconfined", Detail: label}
	}
	return label, Finding{Severity: Pass, Message: "AppArmor/SELinux label is confined", Detail: label}
}

func readUIDMap(path string) (string, []Finding) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", []Finding{{Severity: Info, Message: "uid_map is not available", Detail: path + " does not exist"}}
		}
		if errors.Is(err, os.ErrPermission) {
			return "", []Finding{{Severity: Info, Message: "uid_map could not be read", Detail: "permission denied reading " + path}}
		}
		return "", []Finding{{Severity: Info, Message: "uid_map could not be read", Detail: err.Error()}}
	}

	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return "", []Finding{{Severity: Info, Message: "uid_map is empty"}}
	}

	fields := strings.Fields(raw)
	findings := []Finding{{Severity: Info, Message: "UID map", Detail: raw}}
	if len(fields) >= 3 && fields[0] == "0" && fields[1] == "0" {
		findings = append(findings, Finding{
			Severity: Warn,
			Message:  "UID map appears to map container root directly to host root",
			Detail:   "This identity mapping is common outside user namespaces and is only a heuristic.",
		})
	} else {
		findings = append(findings, Finding{
			Severity: Pass,
			Message:  "UID map does not directly map container root to host root",
			Detail:   "User namespace interpretation is heuristic and should be confirmed with runtime metadata.",
		})
	}
	return raw, findings
}

func readAndAnalyzeMounts(path string, verbose bool) ([]mountInfo, []Finding) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, []Finding{{Severity: Info, Message: "mountinfo could not be read", Detail: "permission denied reading " + path}}
		}
		return nil, []Finding{{Severity: Warn, Message: "mountinfo could not be read", Detail: err.Error()}}
	}
	defer file.Close()

	mounts, err := parseMountInfo(file)
	if err != nil {
		return mounts, []Finding{{Severity: Warn, Message: "mountinfo could not be parsed", Detail: err.Error()}}
	}

	findings := analyzeMounts(mounts, verbose)
	return mounts, findings
}

func parseMountInfo(reader io.Reader) ([]mountInfo, error) {
	var mounts []mountInfo
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		leftFields := strings.Fields(left)
		rightFields := strings.Fields(right)
		if len(leftFields) < 6 || len(rightFields) < 3 {
			continue
		}

		// mountinfo escapes spaces and some punctuation as octal sequences.
		target := unescapeMountField(leftFields[4])
		opts := splitOptions(leftFields[5])
		mounts = append(mounts, mountInfo{
			Target: target,
			Opts:   opts,
			FSType: rightFields[0],
			Source: unescapeMountField(rightFields[1]),
		})
	}
	if err := scanner.Err(); err != nil {
		return mounts, err
	}
	return mounts, nil
}

func unescapeMountField(value string) string {
	replacer := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return replacer.Replace(value)
}

func splitOptions(raw string) map[string]bool {
	opts := make(map[string]bool)
	for _, opt := range strings.Split(raw, ",") {
		opts[opt] = true
	}
	return opts
}

func analyzeMounts(mounts []mountInfo, verbose bool) []Finding {
	var findings []Finding
	sensitiveTargets := []string{"/proc", "/sys", "/dev", "/etc", "/var/run", "/run", "/"}

	for _, mount := range mounts {
		if isSensitiveTarget(mount.Target, sensitiveTargets) && !mount.Opts["ro"] {
			severity := Warn
			if mount.Target == "/" || mount.Target == "/proc" || mount.Target == "/sys" {
				severity = Fail
			}
			findings = append(findings, Finding{
				Severity: severity,
				Message:  "Sensitive path is mounted writable: " + mount.Target,
				Detail:   fmt.Sprintf("source=%s fstype=%s", mount.Source, mount.FSType),
			})
		}

		if looksHostLike(mount) {
			findings = append(findings, Finding{
				Severity: Warn,
				Message:  "Mount looks like hostPath or host filesystem exposure: " + mount.Target,
				Detail:   fmt.Sprintf("source=%s fstype=%s", mount.Source, mount.FSType),
			})
		}
	}

	if len(findings) == 0 {
		findings = append(findings, Finding{Severity: Pass, Message: "No risky writable sensitive mounts detected"})
	}
	if verbose {
		findings = append(findings, Finding{Severity: Info, Message: "Mount entries inspected", Detail: strconv.Itoa(len(mounts))})
	}
	return findings
}

func isSensitiveTarget(target string, sensitive []string) bool {
	for _, prefix := range sensitive {
		if target == prefix || strings.HasPrefix(target, prefix+"/") {
			return true
		}
	}
	return false
}

func looksHostLike(mount mountInfo) bool {
	target := mount.Target
	source := mount.Source
	hostIndicators := []string{
		"/host",
		"/mnt/host",
		"/var/lib/kubelet",
		"/var/lib/containerd",
		"/var/lib/docker",
		"/run/containerd",
		"/run/docker",
		"/etc/kubernetes",
		"/",
	}

	for _, indicator := range hostIndicators {
		if source == indicator || strings.HasPrefix(source, indicator+"/") {
			return true
		}
	}
	if strings.Contains(target, "host") || strings.Contains(source, "hostPath") {
		return true
	}
	return false
}

func summarize(findings []Finding) Summary {
	var summary Summary
	for _, finding := range findings {
		switch finding.Severity {
		case Pass:
			summary.Pass++
		case Warn:
			summary.Warn++
		case Fail:
			summary.Fail++
		case Info:
			summary.Info++
		}
	}
	return summary
}

func printHuman(report Report) {
	fmt.Println("Linux Container Security Verifier")
	fmt.Printf("Target PID: %d\n\n", report.PID)
	for _, finding := range report.Checks {
		fmt.Printf("[%s] %s\n", finding.Severity, finding.Message)
		if finding.Detail != "" {
			fmt.Printf("       %s\n", finding.Detail)
		}
	}
	fmt.Println()
	fmt.Println("Summary:")
	fmt.Printf("PASS: %d\n", report.Summary.Pass)
	fmt.Printf("WARN: %d\n", report.Summary.Warn)
	fmt.Printf("FAIL: %d\n", report.Summary.Fail)
	fmt.Printf("INFO: %d\n", report.Summary.Info)
}

func exitWithRuntimeError(jsonOutput bool, message string) {
	if jsonOutput {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": message})
	} else {
		fmt.Fprintln(os.Stderr, "error:", message)
	}
	os.Exit(2)
}
