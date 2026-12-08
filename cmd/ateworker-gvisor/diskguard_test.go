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
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.ate.dev/substrate/internal/proto/ateworkerpb"
	"go.ate.dev/substrate/internal/resources"
)

func diskAt(percent float64) func() (float64, error) {
	return func() (float64, error) { return percent, nil }
}

// diskTestActor hosts a running sandbox that has written size bytes to its
// rootfs, with a cgroup leaf that empties as soon as it is killed.
func diskTestActor(t *testing.T, s *AteWorkerService, uid string, size int) *hostedActor {
	t.Helper()
	actorDirs := &ateworkerpb.ActorDirs{OciBundleDir: t.TempDir()}
	upper := filepath.Join(ociBundlePath(actorDirs, "main"), "upper")
	if err := os.MkdirAll(upper, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(upper, ".gvisor.filestore._sandbox"), bytes.Repeat([]byte{1}, size), 0o600); err != nil {
		t.Fatal(err)
	}
	leaf := s.sandboxLeaf(uid)
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCgroupFiles(t, leaf, map[string]string{"cgroup.kill": "", "cgroup.events": "populated 0\n"})
	h := &hostedActor{
		attribution: resources.ActorAttribution{UID: uid},
		sandbox:     &sandboxProcess{},
		session:     &workloadSession{rcmd: &runsc{actorDirs: actorDirs}, containers: []string{"main"}, actorDirs: actorDirs},
	}
	s.actors[uid] = h
	return h
}

func TestCheckDiskKillsTheLargestWriterOneAtATime(t *testing.T) {
	s := &AteWorkerService{cgroupRoot: t.TempDir(), actors: map[string]*hostedActor{}, diskUsed: diskAt(79.9)}
	small := diskTestActor(t, s, "uid-small", 1<<20)
	large := diskTestActor(t, s, "uid-large", 3<<20)

	s.checkDisk(context.Background())
	if small.diskKilled.Load() || large.diskKilled.Load() {
		t.Fatal("killed a sandbox below the kill mark")
	}

	s.diskUsed = diskAt(diskKillPercent)
	s.checkDisk(context.Background())
	if !large.diskKilled.Load() || readCgroupFile(t, s.sandboxLeaf("uid-large"), "cgroup.kill") != "1" {
		t.Fatal("the sandbox that wrote the most was not killed")
	}
	if small.diskKilled.Load() || readCgroupFile(t, s.sandboxLeaf("uid-small"), "cgroup.kill") != "" {
		t.Fatal("killed a smaller writer along with the largest")
	}

	// still hosted: its teardown, which frees its writes, has not finished
	s.checkDisk(context.Background())
	if small.diskKilled.Load() {
		t.Fatal("killed another sandbox before the first one was torn down")
	}

	delete(s.actors, "uid-large")
	s.checkDisk(context.Background())
	if !small.diskKilled.Load() {
		t.Fatal("the disk stayed full after the teardown, and the next writer was not killed")
	}
}

func TestCheckDiskSkipsSandboxesBeingStopped(t *testing.T) {
	s := &AteWorkerService{cgroupRoot: t.TempDir(), actors: map[string]*hostedActor{}, diskUsed: diskAt(90)}
	stopping := diskTestActor(t, s, "uid-stopping", 3<<20)
	stopping.stopping.Store(true)
	running := diskTestActor(t, s, "uid-running", 1<<20)

	s.checkDisk(context.Background())
	if stopping.diskKilled.Load() {
		t.Error("killed a sandbox ateworker is already stopping")
	}
	if !running.diskKilled.Load() {
		t.Error("the running sandbox was not killed")
	}
}
