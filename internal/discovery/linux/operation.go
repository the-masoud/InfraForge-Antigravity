// Package linux implements transport-independent normalization of bounded,
// read-only Linux discovery observations. It contains no transport adapter.
package linux

import (
	"context"
	"errors"
	"io"
)

const MaxOperationOutputBytes int64 = 1024 * 1024

var ErrUnknownOperation = errors.New("unknown Linux discovery operation")

// DiscoveryOperation is a closed set selected only by provider code. It is not
// an executable name, path, command, argument list, or shell fragment.
type DiscoveryOperation uint8

const (
	OperationReadOSRelease DiscoveryOperation = iota + 1
	OperationReadKernelRelease
	OperationReadMachineArchitecture
	OperationReadHostname
	OperationReadOnlineCPUList
	OperationReadMemoryInformation
	OperationReadSystemdServiceUnitFiles
	OperationReadDpkgInstalledPackages
)

func ValidateDiscoveryOperation(operation DiscoveryOperation) error {
	switch operation {
	case OperationReadOSRelease, OperationReadKernelRelease, OperationReadMachineArchitecture,
		OperationReadHostname, OperationReadOnlineCPUList, OperationReadMemoryInformation,
		OperationReadSystemdServiceUnitFiles, OperationReadDpkgInstalledPackages:
		return nil
	default:
		return ErrUnknownOperation
	}
}

func (operation DiscoveryOperation) String() string {
	switch operation {
	case OperationReadOSRelease:
		return "read_os_release"
	case OperationReadKernelRelease:
		return "read_kernel_release"
	case OperationReadMachineArchitecture:
		return "read_machine_architecture"
	case OperationReadHostname:
		return "read_hostname"
	case OperationReadOnlineCPUList:
		return "read_online_cpu_list"
	case OperationReadMemoryInformation:
		return "read_memory_information"
	case OperationReadSystemdServiceUnitFiles:
		return "read_systemd_service_unit_files"
	case OperationReadDpkgInstalledPackages:
		return "read_dpkg_installed_packages"
	default:
		return "unknown"
	}
}

type OperationStatus string

const (
	OperationSucceeded   OperationStatus = "succeeded"
	OperationUnavailable OperationStatus = "unavailable"
	OperationDenied      OperationStatus = "permission_denied"
	OperationMalformed   OperationStatus = "malformed"
	OperationOutputLimit OperationStatus = "output_limit_exceeded"
	OperationTimedOut    OperationStatus = "timed_out"
)

// OperationObservation streams bounded evidence to the provider. Output is
// consumed only for OperationSucceeded and is never interpreted as an error.
type OperationObservation struct {
	Status OperationStatus
	Output io.ReadCloser
}

// OperationExecutor is a transport-independent test seam. A future adapter may
// map only validated operations to fixed read-only Linux observations.
type OperationExecutor interface {
	Observe(context.Context, DiscoveryOperation) (OperationObservation, error)
}
