//go:build linux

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

package main

import (
	"context"
	"io/fs"
	"log/slog"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"go.ate.dev/substrate/internal/ateattr"
	"go.ate.dev/substrate/internal/ateworker/cgroup"
	"go.ate.dev/substrate/internal/nodepath"
)

// The node disk under nodepath.BasePath holds every sandbox's writes, atelet's
// caches, and its snapshots, and no pod's ephemeral-storage counts them. When
// the kubelet's eviction threshold is reached it evicts this worker, and every
// sandbox on the node crashes with it.
const (
	// At or above this share of the node disk in use, the worker kills the
	// running sandbox that has written the most to the node disk, one at a
	// time. It sits below the upstream kubelet default (imagefs.available 15%,
	// so 85% used).
	diskKillPercent   = 80
	diskGuardInterval = time.Second
)

// nodeDiskUsedPercent is the share of the node disk in use, counted as the
// kubelet counts its nodefs signal: 1 - available/capacity.
func nodeDiskUsedPercent() (float64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(nodepath.BasePath, &st); err != nil {
		return 0, err
	}
	if st.Blocks == 0 {
		return 0, nil
	}
	return 100 * (1 - float64(st.Bavail)/float64(st.Blocks)), nil
}

// watchDisk kills sandboxes while the node disk is too full, until ctx is
// done.
func (s *AteWorkerService) watchDisk(ctx context.Context) {
	ticker := time.NewTicker(diskGuardInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.checkDisk(ctx)
		}
	}
}

// checkDisk kills the running sandbox that has written the most to the node
// disk while the disk is at or above diskKillPercent. It waits for the last
// killed sandbox to be torn down, which deletes its writes, before it picks
// another.
func (s *AteWorkerService) checkDisk(ctx context.Context) {
	used, err := s.diskUsed()
	if err != nil {
		slog.WarnContext(ctx, "Cannot read the node disk usage", slog.Any("err", err))
		return
	}
	if used < diskKillPercent {
		return
	}
	candidates, busy := s.diskCandidates()
	if busy {
		return
	}
	var largest *hostedActor
	var largestBytes int64
	for _, c := range candidates {
		if n := writtenBytes(c.upperDirs); largest == nil || n > largestBytes {
			largest, largestBytes = c.hosted, n
		}
	}
	if largest == nil {
		return
	}
	largest.diskKilled.Store(true)
	attrs := append(ateattr.ActorLogAttrs(largest.attribution),
		slog.Float64("nodeDiskUsedPercent", used),
		slog.Int64("writtenBytes", largestBytes))
	slog.LogAttrs(ctx, slog.LevelWarn, "Killing the sandbox that wrote the most to a nearly full node disk", attrs...)
	killCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := cgroup.KillLeafUnder(killCtx, s.cgroupRoot, filepath.Base(s.sandboxLeaf(largest.attribution.UID))); err != nil {
		// lets a later check pick it again
		largest.diskKilled.Store(false)
		attrs = append(attrs, slog.Any("err", err))
		slog.LogAttrs(ctx, slog.LevelError, "Failed to kill a sandbox on a nearly full node disk", attrs...)
	}
}

type diskCandidate struct {
	hosted *hostedActor
	// upperDirs hold the sandbox's rootfs writes, one per container: the
	// overlay upper dir imagecache.SetupBundleRootfs mounts, where runsc's
	// self-backed rootfs filestore lives.
	upperDirs []string
}

// diskCandidates returns the running sandboxes, or busy if one killed for the
// disk is still hosted.
func (s *AteWorkerService) diskCandidates() (_ []diskCandidate, busy bool) {
	s.actorsMu.RLock()
	defer s.actorsMu.RUnlock()
	var out []diskCandidate
	for _, h := range s.actors {
		if h.diskKilled.Load() {
			return nil, true
		}
		if h.stopping.Load() || h.sandbox == nil || h.session == nil {
			continue
		}
		dirs := make([]string, 0, len(h.session.containers))
		for _, name := range h.session.containers {
			dirs = append(dirs, filepath.Join(ociBundlePath(h.session.rcmd.actorDirs, name), "upper"))
		}
		out = append(out, diskCandidate{hosted: h, upperDirs: dirs})
	}
	return out, false
}

// writtenBytes sums the disk blocks the files under dirs take up.
func writtenBytes(dirs []string) int64 {
	var total int64
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				// a file deleted mid-walk is no longer written
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				total += st.Blocks * 512
			}
			return nil
		})
	}
	return total
}
