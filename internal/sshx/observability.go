package sshx

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	storagepolicy "github.com/infraforge/infraforge/internal/observability"
	"golang.org/x/crypto/ssh"
)

const (
	maxStatusOutput   = 512 << 10
	maxServicesOutput = 512 << 10
	maxJournalOutput  = 512 << 10
	maxJournalBytes   = 256 << 10
	maxProcessOutput  = 256 << 10
)

var (
	serviceNamePattern   = regexp.MustCompile(`^[A-Za-z0-9_.@-]+(?:\.service)?$`)
	authorizationPattern = regexp.MustCompile(`(?i)\bAuthorization\s*:\s*[^\r\n,;]+`)
	bearerPattern        = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	secretValuePattern   = regexp.MustCompile(`(?i)\b(password|passwd|token|secret|api[_-]?key|cookie|private[_-]?key|credential)\b\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	environmentPattern   = regexp.MustCompile(`\b([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*)\s*=\s*[^\s,;]+`)
	jwtPattern           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?\b`)
	privateKeyPattern    = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`)
	sshKeyPattern        = regexp.MustCompile(`\bssh-(?:rsa|ed25519|dss)\s+[A-Za-z0-9+/=]{32,}(?:\s+[^\r\n]*)?`)
	httpMetadataPattern  = regexp.MustCompile(`(?i)\b(set-cookie|cookie|user-agent|referer|referrer|origin|remote[_ -]?ip|x-forwarded-for|x-real-ip|host)\b\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	requestObjectPattern = regexp.MustCompile(`(?i)\b(request|response_headers?)\b\s*[:=]\s*\{[^\r\n]*\}`)
	httpRequestLine      = regexp.MustCompile(`(?i)(?:^|\s)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/[0-9.]+`)
	sensitiveJournalUnit = regexp.MustCompile(`(?i)^(ssh|sshd|sudo|su|login|systemd-logind|polkit|gdm|lightdm|user@).*(\.service)?$`)
)

func (m *Manager) CollectStatus(ctx context.Context, server domain.ServerSecret) (domain.ServerStatus, error) {
	started := time.Now()
	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return domain.ServerStatus{}, err
	}
	defer client.Close()
	status, err := collectStatus(ctx, client)
	status.LatencyMS = time.Since(started).Milliseconds()
	return status, err
}

func collectStatus(ctx context.Context, client *ssh.Client) (domain.ServerStatus, error) {
	status := domain.ServerStatus{CollectedAt: time.Now().UTC()}
	var requiredErrors []string
	run := func(executable string, arguments ...string) string {
		output, err := runStructuredClient(ctx, client, executable, arguments, maxStatusOutput)
		if err != nil {
			requiredErrors = append(requiredErrors, err.Error())
			return ""
		}
		return strings.TrimSpace(output)
	}
	runOptional := func(limit int, executable string, arguments ...string) string {
		output, err := runStructuredClient(ctx, client, executable, arguments, limit)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(output)
	}

	status.Hostname = run("/usr/bin/hostname")
	status.Kernel = run("/usr/bin/uname", "-srmo")
	status.Uptime = run("/usr/bin/uptime", "-p")
	status.OS = parseOSRelease(run("/usr/bin/cat", "/etc/os-release"))
	cpuBefore := run("/usr/bin/cat", "/proc/stat")
	status.CPU = parseLSCPU(run("/usr/bin/lscpu", "-J"))
	status.CPU.TemperatureC = parseCPUTemperature(runOptional(4<<10, "/usr/bin/cat", "/sys/class/thermal/thermal_zone0/temp"))
	status.Load = parseLoadAverage(run("/usr/bin/cat", "/proc/loadavg"))
	status.Memory, status.Swap = parseMemInfo(run("/usr/bin/cat", "/proc/meminfo"))
	status.Filesystems = parseDF(run("/usr/bin/df", "-B1", "-P", "-T", "-x", "tmpfs", "-x", "devtmpfs"))
	for i := range status.Filesystems {
		if status.Filesystems[i].Mountpoint == "/" {
			root := status.Filesystems[i]
			status.RootDisk = &root
			break
		}
	}
	status.BlockDevices = parseLSBLK(run("/usr/bin/lsblk", "-J", "-b", "-o",
		"NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,MODEL"))
	traffic := parseNetDev(run("/usr/bin/cat", "/proc/net/dev"))
	status.NetworkInterfaces = parseIPAddresses(run("/usr/bin/ip", "-j", "address", "show"), traffic)
	status.CPU.UsedPercent = parseCPUUsage(cpuBefore, run("/usr/bin/cat", "/proc/stat"))
	processes := parseProcesses(runOptional(maxProcessOutput, "/usr/bin/ps", "-eo", "pid=,user=,comm=,%cpu=,%mem=,rss="))
	status.ProcessCount = len(processes)
	status.TopCPUProcesses = topProcesses(processes, true, 5)
	status.TopMemoryProcesses = topProcesses(processes, false, 5)

	if status.Hostname == "" || status.Kernel == "" {
		return status, fmt.Errorf("collect required server identity: %s", strings.Join(requiredErrors, "; "))
	}
	return status, nil
}

func (m *Manager) ListServices(
	ctx context.Context,
	server domain.ServerSecret,
	nameFilter, stateFilter, categoryFilter string,
) ([]domain.ServiceStatus, error) {
	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	output, err := runStructuredClient(ctx, client, "/usr/bin/systemctl", []string{
		"list-units", "--type=service", "--all", "--no-pager", "--plain", "--output=json",
	}, maxServicesOutput)
	if err != nil {
		return nil, err
	}
	services, err := parseSystemctlServices(output)
	if err != nil {
		return nil, err
	}
	unitFilesOutput, err := runStructuredClient(ctx, client, "/usr/bin/systemctl", []string{
		"list-unit-files", "--type=service", "--no-pager", "--output=json",
	}, maxServicesOutput)
	if err != nil {
		return nil, err
	}
	mergeServiceEnablement(services, parseSystemctlUnitFiles(unitFilesOutput))
	nameFilter = strings.TrimSpace(nameFilter)
	if nameFilter != "" && !serviceNamePattern.MatchString(nameFilter) {
		return nil, errors.New("service filter contains unsupported characters")
	}
	stateFilter = strings.ToLower(strings.TrimSpace(stateFilter))
	if stateFilter != "" && stateFilter != "all" && stateFilter != "active" &&
		stateFilter != "inactive" && stateFilter != "failed" && stateFilter != "enabled" {
		return nil, errors.New("state must be active, inactive, failed, enabled, or all")
	}
	categoryFilter = strings.ToLower(strings.TrimSpace(categoryFilter))
	if categoryFilter != "" && categoryFilter != "all" && categoryFilter != "web" &&
		categoryFilter != "database" && categoryFilter != "docker" &&
		categoryFilter != "system" && categoryFilter != "other" {
		return nil, errors.New("category must be web, database, docker, system, other, or all")
	}
	return filterServices(services, nameFilter, stateFilter, categoryFilter), nil
}

func filterServices(services []domain.ServiceStatus, nameFilter, stateFilter, categoryFilter string) []domain.ServiceStatus {
	filtered := make([]domain.ServiceStatus, 0, len(services))
	for _, item := range services {
		if nameFilter != "" && !strings.Contains(strings.ToLower(item.Name), strings.ToLower(nameFilter)) {
			continue
		}
		if stateFilter != "" && stateFilter != "all" {
			if stateFilter == "enabled" && item.EnabledState != "enabled" {
				continue
			}
			if stateFilter != "enabled" && item.ActiveState != stateFilter {
				continue
			}
		}
		if categoryFilter != "" && categoryFilter != "all" && item.Category != categoryFilter {
			continue
		}
		filtered = append(filtered, item)
		if len(filtered) == 500 {
			break
		}
	}
	return filtered
}

func (m *Manager) ReadJournal(
	ctx context.Context,
	server domain.ServerSecret,
	service string,
	lines, sinceMinutes int,
	includeApplication bool,
	severity string,
	includeDebug bool,
) ([]domain.JournalEntry, error) {
	if lines < 1 || lines > 200 {
		return nil, errors.New("journal lines must be between 1 and 200")
	}
	if sinceMinutes < 1 || sinceMinutes > 1440 {
		return nil, errors.New("journal time range must be between 1 and 1440 minutes")
	}
	severity = strings.ToLower(strings.TrimSpace(severity))
	if severity == "" {
		severity = "info"
	}
	if severity != "info" && severity != "warn" && severity != "error" && severity != "critical" {
		return nil, errors.New("severity must be info, warn, error, or critical")
	}
	service = strings.TrimSpace(service)
	if service != "" {
		if !serviceNamePattern.MatchString(service) {
			return nil, errors.New("service contains unsupported characters")
		}
		if !strings.HasSuffix(service, ".service") {
			service += ".service"
		}
		if sensitiveJournalUnit.MatchString(service) {
			return nil, errors.New("authentication and authorization service logs are not available")
		}
	}

	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	if service != "" {
		serviceOutput, runErr := runStructuredClient(ctx, client, "/usr/bin/systemctl", []string{
			"show", service, "--property=LoadState", "--value", "--no-pager",
		}, 4<<10)
		if runErr != nil || strings.TrimSpace(serviceOutput) != "loaded" {
			return nil, errors.New("requested service is not an approved loaded systemd unit")
		}
	}
	arguments := []string{
		"--no-pager", "--output=json", "--lines=" + strconv.Itoa(lines),
		"--since=-" + strconv.Itoa(sinceMinutes) + " minutes",
	}
	if service != "" {
		arguments = append(arguments, "--unit", service)
	}
	output, err := runStructuredClient(ctx, client, "/usr/bin/journalctl", arguments, maxJournalOutput)
	if err != nil {
		return nil, err
	}
	return parseJournal(output, lines, includeApplication, severity, includeDebug), nil
}

func runStructuredClient(
	ctx context.Context,
	client *ssh.Client,
	executable string,
	arguments []string,
	limit int,
) (string, error) {
	command := shellQuote(executable)
	for _, argument := range arguments {
		if strings.ContainsRune(argument, '\x00') {
			return "", errors.New("structured argument contains NUL")
		}
		command += " " + shellQuote(argument)
	}
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("start SSH session: %w", err)
	}
	defer session.Close()
	stdout := &cappedBuffer{limit: limit}
	stderr := &cappedBuffer{limit: 16 << 10}
	session.Stdout, session.Stderr = stdout, stderr
	if err := session.Start("exec " + command); err != nil {
		return "", fmt.Errorf("start structured command: %w", err)
	}
	wait := make(chan error, 1)
	go func() { wait <- session.Wait() }()
	select {
	case runErr := <-wait:
		if runErr != nil {
			message := strings.TrimSpace(stderr.String())
			if len(message) > 500 {
				message = message[:500]
			}
			return "", fmt.Errorf("structured command failed (%d): %s", exitCode(runErr), message)
		}
	case <-ctx.Done():
		_ = session.Close()
		return "", fmt.Errorf("structured command canceled: %w", ctx.Err())
	}
	if stdout.truncated {
		return "", errors.New("structured command output exceeded its limit")
	}
	return stdout.String(), nil
}

func parseOSRelease(output string) string {
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(line, "=")
		if found && key == "PRETTY_NAME" {
			return strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	return "unknown"
}

func parseLSCPU(output string) domain.CPUStatus {
	var payload struct {
		Entries []struct {
			Field string `json:"field"`
			Data  string `json:"data"`
		} `json:"lscpu"`
	}
	if json.Unmarshal([]byte(output), &payload) != nil {
		return domain.CPUStatus{}
	}
	values := make(map[string]string)
	for _, entry := range payload.Entries {
		values[strings.TrimSuffix(strings.TrimSpace(entry.Field), ":")] = strings.TrimSpace(entry.Data)
	}
	threads, _ := strconv.Atoi(values["CPU(s)"])
	coresPerSocket, _ := strconv.Atoi(values["Core(s) per socket"])
	sockets, _ := strconv.Atoi(values["Socket(s)"])
	cores := coresPerSocket * sockets
	if cores == 0 {
		cores = threads
	}
	return domain.CPUStatus{
		Model: values["Model name"], Vendor: values["Vendor ID"],
		Architecture: values["Architecture"], Cores: cores, Threads: threads,
	}
}

func parseCPUUsage(before, after string) float64 {
	read := func(output string) (total, idle uint64, ok bool) {
		for _, line := range strings.Split(output, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 || fields[0] != "cpu" {
				continue
			}
			var values []uint64
			for _, field := range fields[1:] {
				value, err := strconv.ParseUint(field, 10, 64)
				if err != nil {
					return 0, 0, false
				}
				values = append(values, value)
				total += value
			}
			idle = values[3]
			if len(values) > 4 {
				idle += values[4]
			}
			return total, idle, true
		}
		return 0, 0, false
	}
	beforeTotal, beforeIdle, beforeOK := read(before)
	afterTotal, afterIdle, afterOK := read(after)
	if !beforeOK || !afterOK || afterTotal <= beforeTotal || afterIdle < beforeIdle {
		return 0
	}
	deltaTotal, deltaIdle := afterTotal-beforeTotal, afterIdle-beforeIdle
	if deltaIdle > deltaTotal {
		return 0
	}
	return math.Round((float64(deltaTotal-deltaIdle)/float64(deltaTotal))*1000) / 10
}

func parseCPUTemperature(output string) *float64 {
	value, err := strconv.ParseFloat(strings.TrimSpace(output), 64)
	if err != nil {
		return nil
	}
	if value > 1000 {
		value /= 1000
	}
	if value < -50 || value > 200 {
		return nil
	}
	value = math.Round(value*10) / 10
	return &value
}

func parseProcesses(output string) []domain.ProcessStatus {
	result := make([]domain.ProcessStatus, 0)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 6 {
			continue
		}
		pid, pidErr := strconv.Atoi(fields[0])
		cpu, cpuErr := strconv.ParseFloat(fields[3], 64)
		memory, memoryErr := strconv.ParseFloat(fields[4], 64)
		rssKB, rssErr := strconv.ParseUint(fields[5], 10, 64)
		if pidErr != nil || cpuErr != nil || memoryErr != nil || rssErr != nil {
			continue
		}
		result = append(result, domain.ProcessStatus{
			PID: pid, User: fields[1], Name: fields[2], CPUPercent: cpu,
			MemoryPercent: memory, RSSBytes: rssKB * 1024,
		})
	}
	return result
}

func topProcesses(processes []domain.ProcessStatus, byCPU bool, limit int) []domain.ProcessStatus {
	copyOf := append([]domain.ProcessStatus(nil), processes...)
	sort.SliceStable(copyOf, func(i, j int) bool {
		if byCPU {
			return copyOf[i].CPUPercent > copyOf[j].CPUPercent
		}
		return copyOf[i].MemoryPercent > copyOf[j].MemoryPercent
	})
	if len(copyOf) > limit {
		copyOf = copyOf[:limit]
	}
	return copyOf
}

func parseLoadAverage(output string) domain.LoadAverage {
	fields := strings.Fields(output)
	if len(fields) < 3 {
		return domain.LoadAverage{}
	}
	one, _ := strconv.ParseFloat(fields[0], 64)
	five, _ := strconv.ParseFloat(fields[1], 64)
	fifteen, _ := strconv.ParseFloat(fields[2], 64)
	return domain.LoadAverage{OneMinute: one, FiveMinutes: five, FifteenMinutes: fifteen}
}

func parseMemInfo(output string) (domain.MemoryStatus, domain.MemoryUsage) {
	values := make(map[string]uint64)
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 {
			continue
		}
		number, err := strconv.ParseUint(fields[0], 10, 64)
		if err == nil {
			values[key] = number * 1024
		}
	}
	total, available := values["MemTotal"], values["MemAvailable"]
	used := uint64(0)
	if total > available {
		used = total - available
	}
	swapTotal, swapFree := values["SwapTotal"], values["SwapFree"]
	swapUsed := uint64(0)
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	return domain.MemoryStatus{
			TotalBytes: total, UsedBytes: used, AvailableBytes: available,
			CachedBytes: values["Cached"] + values["SReclaimable"],
			UsedPercent: percent(used, total),
		}, domain.MemoryUsage{
			TotalBytes: swapTotal, UsedBytes: swapUsed, FreeBytes: swapFree,
			UsedPercent: percent(swapUsed, swapTotal),
		}
}

func parseDF(output string) []domain.FilesystemUsage {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	result := make([]domain.FilesystemUsage, 0, len(lines))
	for index, line := range lines {
		if index == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		total, totalErr := strconv.ParseUint(fields[2], 10, 64)
		used, usedErr := strconv.ParseUint(fields[3], 10, 64)
		available, availableErr := strconv.ParseUint(fields[4], 10, 64)
		if totalErr != nil || usedErr != nil || availableErr != nil {
			continue
		}
		result = append(result, domain.FilesystemUsage{
			Filesystem: fields[0], Type: fields[1], TotalBytes: total, UsedBytes: used,
			AvailableBytes: available, UsedPercent: percent(used, total),
			Mountpoint: strings.Join(fields[6:], " "),
		})
	}
	return storagepolicy.FilterRealFilesystems(result)
}

func parseLSBLK(output string) []domain.BlockDevice {
	type rawBlock struct {
		Name        string      `json:"name"`
		Type        string      `json:"type"`
		Size        json.Number `json:"size"`
		FSType      *string     `json:"fstype"`
		Mountpoints []*string   `json:"mountpoints"`
		Model       *string     `json:"model"`
		Children    []rawBlock  `json:"children"`
	}
	var payload struct {
		Devices []rawBlock `json:"blockdevices"`
	}
	decoder := json.NewDecoder(strings.NewReader(output))
	decoder.UseNumber()
	if decoder.Decode(&payload) != nil {
		return nil
	}
	var result []domain.BlockDevice
	var convert func(rawBlock, string)
	convert = func(raw rawBlock, parent string) {
		size, _ := strconv.ParseUint(string(raw.Size), 10, 64)
		item := domain.BlockDevice{Name: raw.Name, Parent: parent, Type: raw.Type, SizeBytes: size}
		if raw.FSType != nil {
			item.Filesystem = *raw.FSType
		}
		if raw.Model != nil {
			item.Model = strings.TrimSpace(*raw.Model)
		}
		for _, mount := range raw.Mountpoints {
			if mount != nil && *mount != "" {
				item.Mountpoints = append(item.Mountpoints, *mount)
			}
		}
		result = append(result, item)
		for _, child := range raw.Children {
			convert(child, raw.Name)
		}
	}
	for _, raw := range payload.Devices {
		convert(raw, "")
	}
	return storagepolicy.FilterRealBlockDevices(result)
}

type trafficCounters struct{ receive, transmit uint64 }

func parseNetDev(output string) map[string]trafficCounters {
	result := make(map[string]trafficCounters)
	for _, line := range strings.Split(output, "\n") {
		name, counters, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		fields := strings.Fields(counters)
		if len(fields) < 9 {
			continue
		}
		receive, receiveErr := strconv.ParseUint(fields[0], 10, 64)
		transmit, transmitErr := strconv.ParseUint(fields[8], 10, 64)
		if receiveErr == nil && transmitErr == nil {
			result[strings.TrimSpace(name)] = trafficCounters{receive: receive, transmit: transmit}
		}
	}
	return result
}

func parseIPAddresses(output string, traffic map[string]trafficCounters) []domain.NetworkInterface {
	var payload []struct {
		Name      string `json:"ifname"`
		State     string `json:"operstate"`
		Address   string `json:"address"`
		Addresses []struct {
			Family    string `json:"family"`
			Local     string `json:"local"`
			PrefixLen int    `json:"prefixlen"`
			Scope     string `json:"scope"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(output), &payload) != nil {
		return nil
	}
	result := make([]domain.NetworkInterface, 0, len(payload))
	for _, raw := range payload {
		item := domain.NetworkInterface{Name: raw.Name, State: strings.ToLower(raw.State), MAC: raw.Address}
		if counters, ok := traffic[raw.Name]; ok {
			item.RXBytes, item.TXBytes = counters.receive, counters.transmit
		}
		for _, address := range raw.Addresses {
			item.Addresses = append(item.Addresses, domain.NetworkAddress{
				Family: address.Family, Address: address.Local,
				PrefixLen: address.PrefixLen, Scope: address.Scope,
			})
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

func parseSystemctlServices(output string) ([]domain.ServiceStatus, error) {
	var payload []struct {
		Unit        string `json:"unit"`
		Description string `json:"description"`
		Load        string `json:"load"`
		Active      string `json:"active"`
		Sub         string `json:"sub"`
	}
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		return nil, fmt.Errorf("parse structured systemd service list: %w", err)
	}
	result := make([]domain.ServiceStatus, 0, len(payload))
	for _, raw := range payload {
		if !strings.HasSuffix(raw.Unit, ".service") {
			continue
		}
		result = append(result, domain.ServiceStatus{
			Name: raw.Unit, Description: raw.Description, LoadState: raw.Load,
			ActiveState: raw.Active, SubState: raw.Sub, Category: serviceCategory(raw.Unit),
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func serviceCategory(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, ".service"))
	for _, prefix := range []string{"nginx", "apache", "httpd", "caddy", "traefik", "haproxy", "certbot"} {
		if strings.HasPrefix(name, prefix) {
			return "web"
		}
	}
	for _, prefix := range []string{"postgres", "mysql", "mariadb", "mongodb", "mongod", "redis", "memcached", "influxdb", "elasticsearch"} {
		if strings.HasPrefix(name, prefix) {
			return "database"
		}
	}
	for _, prefix := range []string{"docker", "containerd", "podman", "cri-o", "kubelet"} {
		if strings.HasPrefix(name, prefix) {
			return "docker"
		}
	}
	for _, prefix := range []string{"systemd", "dbus", "cron", "crond", "rsyslog", "journald", "network", "udev", "ssh", "polkit"} {
		if strings.HasPrefix(name, prefix) {
			return "system"
		}
	}
	return "other"
}

func parseSystemctlUnitFiles(output string) map[string]string {
	var payload []struct {
		UnitFile string `json:"unit_file"`
		State    string `json:"state"`
	}
	if json.Unmarshal([]byte(output), &payload) != nil {
		return nil
	}
	result := make(map[string]string, len(payload))
	for _, item := range payload {
		if strings.HasSuffix(item.UnitFile, ".service") {
			result[item.UnitFile] = strings.ToLower(item.State)
		}
	}
	return result
}

func mergeServiceEnablement(services []domain.ServiceStatus, states map[string]string) {
	for index := range services {
		services[index].EnabledState = states[services[index].Name]
		if services[index].EnabledState == "" {
			services[index].EnabledState = "unknown"
		}
	}
}

func parseJournal(output string, limit int, includeApplication bool, severity string, includeDebug bool) []domain.JournalEntry {
	priorityNames := map[string]string{
		"0": "emergency", "1": "alert", "2": "critical", "3": "error",
		"4": "warning", "5": "notice", "6": "info", "7": "debug",
	}
	result := make([]domain.JournalEntry, 0, limit)
	totalBytes := 0
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 64<<10), 256<<10)
	for scanner.Scan() && len(result) < limit {
		var raw map[string]any
		if json.Unmarshal(scanner.Bytes(), &raw) != nil {
			continue
		}
		unit := firstString(raw["_SYSTEMD_UNIT"], raw["SYSLOG_IDENTIFIER"], raw["_COMM"])
		if sensitiveJournalUnit.MatchString(unit) {
			continue
		}
		priority := firstString(raw["PRIORITY"])
		if !journalPriorityAllowed(priority, severity, includeDebug) {
			continue
		}
		message, accessDump := sanitizeJournalMessage(firstString(raw["MESSAGE"]))
		if accessDump && !includeApplication {
			continue
		}
		if message == "" {
			continue
		}
		if len(message) > 4096 {
			message = message[:4096] + "…"
		}
		if totalBytes+len(message) > maxJournalBytes {
			break
		}
		totalBytes += len(message)
		timestamp := parseJournalTimestamp(firstString(raw["__REALTIME_TIMESTAMP"]))
		if name := priorityNames[priority]; name != "" {
			priority = name
		}
		result = append(result, domain.JournalEntry{
			Timestamp: timestamp, Service: unit, Priority: priority, Message: message,
		})
	}
	return result
}

func journalPriorityAllowed(priority, severity string, includeDebug bool) bool {
	value, err := strconv.Atoi(priority)
	if err != nil || value < 0 || value > 7 {
		return severity == "info"
	}
	if value == 7 {
		return includeDebug && severity == "info"
	}
	maximum := map[string]int{"critical": 2, "error": 3, "warn": 4, "info": 6}[severity]
	return value <= maximum
}

func sanitizePlainTextLog(message string) string {
	message = strings.ToValidUTF8(strings.TrimSpace(message), "�")
	message = authorizationPattern.ReplaceAllString(message, "Authorization: [REDACTED]")
	message = bearerPattern.ReplaceAllString(message, "$1 [REDACTED]")
	message = secretValuePattern.ReplaceAllString(message, "$1=[REDACTED]")
	message = environmentPattern.ReplaceAllString(message, "$1=[REDACTED]")
	message = jwtPattern.ReplaceAllString(message, "[REDACTED]")
	message = privateKeyPattern.ReplaceAllString(message, "PRIVATE_KEY=[REDACTED]")
	message = sshKeyPattern.ReplaceAllString(message, "SSH_KEY=[REDACTED]")
	message = httpMetadataPattern.ReplaceAllString(message, "$1=[REDACTED]")
	message = requestObjectPattern.ReplaceAllString(message, "$1=[REDACTED]")
	return message
}

func redactJournalMessage(message string) string {
	message, _ = sanitizeJournalMessage(message)
	return message
}

func sanitizeJournalMessage(message string) (string, bool) {
	message = strings.TrimSpace(message)
	if message == "" {
		return "", false
	}
	var structured any
	if json.Unmarshal([]byte(message), &structured) == nil {
		sanitized, accessDump := sanitizeJSONLogValue(structured, "")
		encoded, err := json.Marshal(sanitized)
		if err == nil {
			return string(encoded), accessDump
		}
	}
	accessDump := authorizationPattern.MatchString(message) || httpMetadataPattern.MatchString(message) ||
		requestObjectPattern.MatchString(message) || httpRequestLine.MatchString(message)
	return sanitizePlainTextLog(message), accessDump
}

func sanitizeJSONLogValue(value any, parent string) (any, bool) {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		accessDump := false
		for key, child := range typed {
			normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(key))
			if isSensitiveLogKey(normalized, parent) {
				result[key] = "[REDACTED]"
				accessDump = true
				continue
			}
			if normalized == "request" || normalized == "response" || normalized == "http" || normalized == "req" {
				accessDump = true
			}
			sanitized, nestedAccess := sanitizeJSONLogValue(child, normalized)
			result[key] = sanitized
			accessDump = accessDump || nestedAccess
		}
		return result, accessDump
	case []any:
		result := make([]any, 0, len(typed))
		accessDump := false
		for _, child := range typed {
			sanitized, nestedAccess := sanitizeJSONLogValue(child, parent)
			result = append(result, sanitized)
			accessDump = accessDump || nestedAccess
		}
		return result, accessDump
	case string:
		sanitized := sanitizePlainTextLog(typed)
		accessDump := authorizationPattern.MatchString(typed) || httpMetadataPattern.MatchString(typed) ||
			requestObjectPattern.MatchString(typed) || httpRequestLine.MatchString(typed)
		return sanitized, accessDump
	default:
		return value, false
	}
}

func isSensitiveLogKey(key, parent string) bool {
	switch key {
	case "authorization", "cookie", "setcookie", "useragent", "referer", "referrer",
		"origin", "remoteip", "xforwardedfor", "xrealip", "host", "requestheaders", "responseheaders":
		return true
	case "headers":
		return parent == "request" || parent == "response" || parent == "http" || parent == "req"
	}
	return strings.Contains(key, "password") || strings.Contains(key, "passwd") ||
		strings.Contains(key, "token") || strings.Contains(key, "secret") ||
		strings.Contains(key, "apikey") || strings.Contains(key, "privatekey") ||
		strings.Contains(key, "credential")
}

func parseJournalTimestamp(value string) time.Time {
	microseconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(microseconds/1_000_000, (microseconds%1_000_000)*1000).UTC()
}

func firstString(values ...any) string {
	for _, value := range values {
		switch typed := value.(type) {
		case string:
			if typed != "" {
				return typed
			}
		case []any:
			for _, item := range typed {
				if text, ok := item.(string); ok && text != "" {
					return text
				}
			}
		}
	}
	return ""
}

func percent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return math.Round((float64(used)/float64(total))*1000) / 10
}
