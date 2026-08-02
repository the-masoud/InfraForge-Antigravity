package observability

import (
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestFilterRealFilesystems(t *testing.T) {
	input := []domain.FilesystemUsage{
		{Filesystem: "/dev/loop0", Type: "squashfs", Mountpoint: "/snap/core/1"},
		{Filesystem: "/dev/loop3", Type: "squashfs", Mountpoint: "/snap/app/2"},
		{Filesystem: "/dev/sda1", Type: "ext4", Mountpoint: "/boot"},
		{Filesystem: "/dev/mapper/root", Type: "ext4", Mountpoint: "/"},
		{Filesystem: "tank/data", Type: "zfs", Mountpoint: "/data"},
		{Filesystem: "tmpfs", Type: "tmpfs", Mountpoint: "/run"},
		{Filesystem: "proc", Type: "proc", Mountpoint: "/proc"},
	}
	got := FilterRealFilesystems(input)
	if len(got) != 3 || got[0].Filesystem != "/dev/sda1" ||
		got[1].Filesystem != "/dev/mapper/root" || got[2].Type != "zfs" {
		t.Fatalf("real filesystems = %+v", got)
	}
}

func TestFilterRealBlockDevices(t *testing.T) {
	input := []domain.BlockDevice{
		{Name: "loop0", Type: "loop", Filesystem: "squashfs"},
		{Name: "sda", Type: "disk"},
		{Name: "sda1", Parent: "sda", Type: "part", Filesystem: "ext4"},
		{Name: "dm-0", Type: "lvm", Filesystem: "xfs"},
	}
	got := FilterRealBlockDevices(input)
	if len(got) != 3 || got[0].Name != "sda" || got[2].Type != "lvm" {
		t.Fatalf("real block devices = %+v", got)
	}
}
