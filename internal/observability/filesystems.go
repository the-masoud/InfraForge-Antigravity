package observability

import (
	"strings"

	"github.com/infraforge/infraforge/internal/domain"
)

var virtualFilesystemTypes = map[string]struct{}{
	"autofs": {}, "binfmt_misc": {}, "cgroup": {}, "cgroup2": {}, "configfs": {},
	"debugfs": {}, "devpts": {}, "devtmpfs": {}, "efivarfs": {}, "fusectl": {},
	"hugetlbfs": {}, "mqueue": {}, "nsfs": {}, "overlay": {}, "proc": {},
	"pstore": {}, "ramfs": {}, "securityfs": {}, "squashfs": {}, "sysfs": {},
	"tmpfs": {}, "tracefs": {},
}

// IsRealFilesystem reports whether a filesystem represents persistent storage
// suitable for capacity monitoring. Unknown filesystem types are retained so
// persistent platforms such as ZFS and future Linux filesystems remain visible.
func IsRealFilesystem(item domain.FilesystemUsage) bool {
	device := strings.ToLower(strings.TrimSpace(item.Filesystem))
	filesystemType := strings.ToLower(strings.TrimSpace(item.Type))
	mountpoint := strings.TrimSpace(item.Mountpoint)
	if strings.HasPrefix(device, "/dev/loop") || strings.HasPrefix(device, "loop") {
		return false
	}
	if _, virtual := virtualFilesystemTypes[filesystemType]; virtual {
		return false
	}
	for _, virtualMount := range []string{"/proc", "/sys", "/dev", "/run/user"} {
		if mountpoint == virtualMount || strings.HasPrefix(mountpoint, virtualMount+"/") {
			return false
		}
	}
	return true
}

func FilterRealFilesystems(items []domain.FilesystemUsage) []domain.FilesystemUsage {
	result := make([]domain.FilesystemUsage, 0, len(items))
	for _, item := range items {
		if IsRealFilesystem(item) {
			result = append(result, item)
		}
	}
	return result
}

func IsRealBlockDevice(item domain.BlockDevice) bool {
	name := strings.ToLower(strings.TrimSpace(item.Name))
	parent := strings.ToLower(strings.TrimSpace(item.Parent))
	filesystemType := strings.ToLower(strings.TrimSpace(item.Filesystem))
	deviceType := strings.ToLower(strings.TrimSpace(item.Type))
	return !strings.HasPrefix(name, "loop") && !strings.HasPrefix(parent, "loop") &&
		deviceType != "loop" && filesystemType != "squashfs"
}

func FilterRealBlockDevices(items []domain.BlockDevice) []domain.BlockDevice {
	result := make([]domain.BlockDevice, 0, len(items))
	for _, item := range items {
		if IsRealBlockDevice(item) {
			result = append(result, item)
		}
	}
	return result
}
