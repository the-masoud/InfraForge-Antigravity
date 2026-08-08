package linux

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxNormalizedStringBytes = 4096

func validateTextPayload(payload []byte) error {
	if len(payload) == 0 {
		return errors.New("observation is empty")
	}
	if !utf8.Valid(payload) {
		return errors.New("observation is not valid UTF-8")
	}
	for _, value := range string(payload) {
		if unicode.IsControl(value) && value != '\n' && value != '\r' && value != '\t' {
			return errors.New("observation contains an unsafe control character")
		}
	}
	return nil
}

func parseOSRelease(payload []byte) (map[string]string, error) {
	if err := validateTextPayload(payload); err != nil {
		return nil, err
	}
	entries := make(map[string]string)
	lines := strings.Split(strings.ReplaceAll(string(payload), "\r\n", "\n"), "\n")
	for lineNumber, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, encoded, found := strings.Cut(line, "=")
		if !found || !validOSReleaseKey(key) {
			return nil, fmt.Errorf("os-release line %d is malformed", lineNumber+1)
		}
		if _, duplicate := entries[key]; duplicate {
			return nil, fmt.Errorf("os-release key %q is duplicated", key)
		}
		value, err := parseOSReleaseValue(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("parse os-release key %q: %w", key, err)
		}
		if value != "" {
			if err := validateRemoteValue(value, maxNormalizedStringBytes); err != nil {
				return nil, fmt.Errorf("validate os-release key %q: %w", key, err)
			}
		}
		entries[key] = value
	}
	return entries, nil
}

func validOSReleaseKey(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '_' {
			continue
		}
		return false
	}
	return true
}

func parseOSReleaseValue(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	switch value[0] {
	case '\'':
		if len(value) < 2 || value[len(value)-1] != '\'' || strings.Contains(value[1:len(value)-1], "'") {
			return "", errors.New("single-quoted value is malformed")
		}
		return value[1 : len(value)-1], nil
	case '"':
		if len(value) < 2 || value[len(value)-1] != '"' {
			return "", errors.New("double-quoted value is malformed")
		}
		var builder strings.Builder
		content := value[1 : len(value)-1]
		for index := 0; index < len(content); index++ {
			if content[index] != '\\' {
				if content[index] == '"' {
					return "", errors.New("double-quoted value contains an unescaped quote")
				}
				builder.WriteByte(content[index])
				continue
			}
			if index+1 >= len(content) {
				return "", errors.New("double-quoted value has a trailing escape")
			}
			index++
			next := content[index]
			if next != '"' && next != '\\' && next != '$' && next != '`' {
				builder.WriteByte('\\')
			}
			builder.WriteByte(next)
		}
		return builder.String(), nil
	default:
		var builder strings.Builder
		for index := 0; index < len(value); index++ {
			character := value[index]
			if character == ' ' || character == '\t' || character == '\'' || character == '"' {
				return "", errors.New("unquoted value contains unsupported formatting")
			}
			if character == '\\' {
				if index+1 >= len(value) {
					return "", errors.New("unquoted value has a trailing escape")
				}
				index++
				character = value[index]
			}
			builder.WriteByte(character)
		}
		return builder.String(), nil
	}
}

func parseSingleLine(payload []byte, maximum int) (string, error) {
	if err := validateTextPayload(payload); err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(payload), "\n")
	value = strings.TrimSuffix(value, "\r")
	if strings.ContainsAny(value, "\r\n") {
		return "", errors.New("single-line observation contains an embedded newline")
	}
	value = strings.TrimSpace(value)
	if err := validateRemoteValue(value, maximum); err != nil {
		return "", err
	}
	return value, nil
}

func validateRemoteValue(value string, maximum int) error {
	if value == "" {
		return errors.New("remote value is empty")
	}
	if len(value) > maximum {
		return fmt.Errorf("remote value exceeds %d bytes", maximum)
	}
	if !utf8.ValidString(value) {
		return errors.New("remote value is not valid UTF-8")
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return errors.New("remote value contains an unsafe control character")
		}
	}
	return nil
}

type cpuRange struct {
	first uint64
	last  uint64
}

func parseOnlineLogicalCPUCount(payload []byte) (uint64, error) {
	value, err := parseSingleLine(payload, 4096)
	if err != nil {
		return 0, err
	}
	segments := strings.Split(value, ",")
	ranges := make([]cpuRange, 0, len(segments))
	for _, segment := range segments {
		if segment == "" || strings.TrimSpace(segment) != segment {
			return 0, errors.New("online CPU list contains an empty or padded segment")
		}
		firstText, lastText, ranged := strings.Cut(segment, "-")
		first, err := parseCanonicalUint(firstText)
		if err != nil {
			return 0, errors.New("online CPU list contains an invalid CPU identifier")
		}
		last := first
		if ranged {
			if lastText == "" || strings.Contains(lastText, "-") {
				return 0, errors.New("online CPU list contains a malformed range")
			}
			last, err = parseCanonicalUint(lastText)
			if err != nil || last < first {
				return 0, errors.New("online CPU list contains an invalid or reversed range")
			}
		}
		ranges = append(ranges, cpuRange{first: first, last: last})
	}
	sort.Slice(ranges, func(left, right int) bool {
		if ranges[left].first == ranges[right].first {
			return ranges[left].last < ranges[right].last
		}
		return ranges[left].first < ranges[right].first
	})
	var count uint64
	for index, current := range ranges {
		if index > 0 && current.first <= ranges[index-1].last {
			return 0, errors.New("online CPU list contains overlapping CPU ranges")
		}
		width := current.last - current.first
		if width == math.MaxUint64 || count > math.MaxUint64-(width+1) {
			return 0, errors.New("online CPU count overflows uint64")
		}
		count += width + 1
	}
	if count == 0 {
		return 0, errors.New("online CPU list contains no logical processors")
	}
	return count, nil
}

func parseCanonicalUint(value string) (uint64, error) {
	if value == "" || len(value) > 1 && value[0] == '0' {
		return 0, errors.New("integer is not canonical decimal")
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, errors.New("integer is not canonical decimal")
		}
	}
	return strconv.ParseUint(value, 10, 64)
}

func parseMemTotalBytes(payload []byte) (uint64, error) {
	if err := validateTextPayload(payload); err != nil {
		return 0, err
	}
	var total uint64
	found := false
	lines := strings.Split(strings.ReplaceAll(string(payload), "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "MemTotal") {
			continue
		}
		key, value, hasColon := strings.Cut(line, ":")
		if !hasColon || strings.TrimSpace(key) != "MemTotal" {
			return 0, errors.New("MemTotal line is malformed")
		}
		if found {
			return 0, errors.New("MemTotal is duplicated")
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			return 0, errors.New("MemTotal requires one numeric value using the kB unit")
		}
		kilobytes, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, errors.New("MemTotal numeric value is invalid")
		}
		if kilobytes > math.MaxUint64/1024 {
			return 0, errors.New("MemTotal byte conversion overflows uint64")
		}
		total = kilobytes * 1024
		found = true
	}
	if !found {
		return 0, errors.New("MemTotal is missing")
	}
	return total, nil
}
