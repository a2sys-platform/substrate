// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package sizing right-sizes a sandbox to the actor's declared resource limits.
// The actor's limits arrive over the worker RPCs (RunWorkload / RestoreWorkload)
// as a SandboxSize. ateworker-gvisor calls ApplyToOCISpec to write them into the
// sandbox container's OCI spec, which runsc then applies to the host cgroup
// leaf. ateworker-microvm does not call ApplyToOCISpec: it uses SandboxSize only to
// size the VM itself (VCPUs, and MemoryBytes via resolveGuestMemMiB). A
// micro-VM container's own cgroup limit comes instead from that container's
// declared `spec.containers[].resources`, written into its OCI spec by atelet.
package sizing

import (
	"cmp"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"go.ate.dev/substrate/internal/proto/ateworkerpb"
)

const (
	// cpuQuotaPeriodMicros is the cgroup v2 cpu.max period (100ms, the kernel
	// default) against which the CPU quota is expressed.
	cpuQuotaPeriodMicros = 100000
)

// SandboxSize is the sandbox's target size, derived from the actor's declared
// resource limits. A zero field means "unset".
type SandboxSize struct {
	// MilliCPU is the CPU limit in millicores (1000 = one core), or 0 if unset.
	MilliCPU int64
	// MemoryBytes is the memory limit in bytes, or 0 if unset.
	MemoryBytes int64
	// BookedMilliCPU and BookedMemoryBytes are what the actor books on the
	// worker: its request, or its limit where it has no request. 0 if neither
	// is set. Only FromResources sets them.
	BookedMilliCPU    int64
	BookedMemoryBytes int64
}

// FromLimits builds a SandboxSize from an actor's declared limits as carried
// on the worker RPCs. ateworker-microvm calls it. Negative values are clamped
// to zero ("unset").
func FromLimits(l *ateworkerpb.Resources) SandboxSize {
	return SandboxSize{MilliCPU: max(l.GetCpuMillicores(), 0), MemoryBytes: max(l.GetMemoryBytes(), 0)}
}

// FromResources is FromLimits plus what the actor books. ateworker-gvisor
// calls it.
func FromResources(r *ateworkerpb.ResourceRequirements) SandboxSize {
	s := FromLimits(r.GetLimits())
	s.BookedMilliCPU = cmp.Or(max(r.GetRequests().GetCpuMillicores(), 0), s.MilliCPU)
	s.BookedMemoryBytes = cmp.Or(max(r.GetRequests().GetMemoryBytes(), 0), s.MemoryBytes)
	return s
}

// cpuShares converts booked millicores to OCI cpu shares the way the kubelet
// does for a container's CPU request. runsc writes them to the cgroup v2
// cpu.weight, so CPU in contention is split in proportion to what each
// sandbox booked.
// https://github.com/kubernetes/kubernetes/blob/v1.35.0/pkg/kubelet/cm/helpers_linux.go#L90-L106
func cpuShares(milliCPU int64) uint64 {
	const (
		minShares    = 2
		maxShares    = 262144
		sharesPerCPU = 1024
	)
	return uint64(min(max(milliCPU*sharesPerCPU/1000, minShares), maxShares))
}

// VCPUs converts the CPU limit to a whole vCPU count for the micro-VM, rounding
// up so a fractional limit still yields a usable core (minimum 1 when a limit is
// set). Returns 0 when the CPU limit is unset, letting the caller keep its
// default.
func (s SandboxSize) VCPUs() int {
	if s.MilliCPU <= 0 {
		return 0
	}
	v := (s.MilliCPU + 999) / 1000
	if v < 1 {
		v = 1
	}
	return int(v)
}

// ApplyToOCISpec writes the pod's CPU/memory limits, and CPU shares for its
// booked CPU, into the container OCI spec's linux.resources so the sandbox
// cgroup is created with the right values. This is the gVisor sandbox-cgroup
// path: only ateworker-gvisor calls it, so runsc applies the result to the host
// cgroup leaf. Fields that are unset in SandboxSize are left untouched,
// preserving any existing values on the spec.
func (s SandboxSize) ApplyToOCISpec(spec *specs.Spec) {
	if s.MilliCPU <= 0 && s.MemoryBytes <= 0 && s.BookedMilliCPU <= 0 {
		return
	}
	if spec.Linux == nil {
		spec.Linux = &specs.Linux{}
	}
	if spec.Linux.Resources == nil {
		spec.Linux.Resources = &specs.LinuxResources{}
	}
	if s.MilliCPU > 0 {
		if spec.Linux.Resources.CPU == nil {
			spec.Linux.Resources.CPU = &specs.LinuxCPU{}
		}
		period := uint64(cpuQuotaPeriodMicros)
		quota := s.MilliCPU * cpuQuotaPeriodMicros / 1000
		spec.Linux.Resources.CPU.Period = &period
		spec.Linux.Resources.CPU.Quota = &quota
	}
	if s.BookedMilliCPU > 0 {
		if spec.Linux.Resources.CPU == nil {
			spec.Linux.Resources.CPU = &specs.LinuxCPU{}
		}
		shares := cpuShares(s.BookedMilliCPU)
		spec.Linux.Resources.CPU.Shares = &shares
	}
	if s.MemoryBytes > 0 {
		if spec.Linux.Resources.Memory == nil {
			spec.Linux.Resources.Memory = &specs.LinuxMemory{}
		}
		limit := s.MemoryBytes
		spec.Linux.Resources.Memory.Limit = &limit
	}
}
