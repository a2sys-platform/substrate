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

package s3policy

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"go.ate.dev/substrate/internal/objectstoreplugin/actorscope"
	"go.ate.dev/substrate/internal/resources"
)

func prefix(t *testing.T, uri string) resources.StoragePrefix {
	t.Helper()
	p, err := resources.ParseStoragePrefix(uri)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFromGrants(t *testing.T) {
	got, err := FromGrants([]actorscope.Grant{
		{Prefix: prefix(t, "s3://snaps/root/atespaces/team-a/actors/9f1e"), Access: actorscope.ReadWrite},
		{Prefix: prefix(t, "s3://snaps/root/atespaces/ate-golden/tags/7a3c"), Access: actorscope.ReadOnly},
	})
	if err != nil {
		t.Fatalf("FromGrants: %v", err)
	}
	want := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["s3:AbortMultipartUpload","s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::snaps/root/atespaces/team-a/actors/9f1e/*"},` +
		`{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":"arn:aws:s3:::snaps","Condition":{"StringLike":{"s3:prefix":"root/atespaces/team-a/actors/9f1e/*"}}},` +
		`{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::snaps/root/atespaces/ate-golden/tags/7a3c/*"},` +
		`{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":"arn:aws:s3:::snaps","Condition":{"StringLike":{"s3:prefix":"root/atespaces/ate-golden/tags/7a3c/*"}}}]}`
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("policy (-want +got):\n%s", diff)
	}
}

// allows evaluates doc for one object request. The builder refuses resources
// with wildcards of their own, so path.Match with "/" swapped out reads a
// Resource as IAM does.
func allows(t *testing.T, doc, action, object string) bool {
	t.Helper()
	var p policy
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	flat := func(s string) string { return strings.ReplaceAll(s, "/", "|") }
	return slices.ContainsFunc(p.Statement, func(s statement) bool {
		ok, err := path.Match(flat(s.Resource), flat("arn:aws:s3:::"+object))
		if err != nil {
			t.Fatal(err)
		}
		return ok && slices.Contains(s.Action, action)
	})
}

func TestFromGrants_Scope(t *testing.T) {
	doc, err := FromGrants([]actorscope.Grant{
		{Prefix: prefix(t, "s3://snaps/atespaces/team-a/actors/9f1e"), Access: actorscope.ReadWrite},
		{Prefix: prefix(t, "s3://snaps/atespaces/ate-golden/tags/7a3c"), Access: actorscope.ReadOnly},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, action, object string
		want                 bool
	}{
		{"read own", "s3:GetObject", "snaps/atespaces/team-a/actors/9f1e/snapshots/s1/manifest.json", true},
		{"write own", "s3:PutObject", "snaps/atespaces/team-a/actors/9f1e/snapshots/s1/manifest.json", true},
		{"read the tag", "s3:GetObject", "snaps/atespaces/ate-golden/tags/7a3c/manifest.json", true},
		{"write the tag", "s3:PutObject", "snaps/atespaces/ate-golden/tags/7a3c/manifest.json", false},
		{"delete own", "s3:DeleteObject", "snaps/atespaces/team-a/actors/9f1e/snapshots/s1/manifest.json", false},
		{"read another actor", "s3:GetObject", "snaps/atespaces/team-a/actors/0000/snapshots/s1/manifest.json", false},
		{"read an actor whose UID extends this one", "s3:GetObject", "snaps/atespaces/team-a/actors/9f1e2/snapshots/s1/manifest.json", false},
		{"write another actor", "s3:PutObject", "snaps/atespaces/team-a/actors/0000/snapshots/s1/manifest.json", false},
		{"read the same UID in another atespace", "s3:GetObject", "snaps/atespaces/team-b/actors/9f1e/snapshots/s1/manifest.json", false},
		{"read another tag", "s3:GetObject", "snaps/atespaces/ate-golden/tags/0000/manifest.json", false},
		{"read another bucket", "s3:GetObject", "other/atespaces/team-a/actors/9f1e/snapshots/s1/manifest.json", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := allows(t, doc, tc.action, tc.object); got != tc.want {
				t.Errorf("%s on %s allowed = %v, want %v", tc.action, tc.object, got, tc.want)
			}
		})
	}
}

func TestFromGrants_Refuses(t *testing.T) {
	long := prefix(t, "s3://b/"+strings.Repeat("p", maxPolicy/2)+"/atespaces/a/actors/u")
	for _, tc := range []struct {
		name   string
		grants []actorscope.Grant
	}{
		{"no grants", nil},
		{"zero prefix", []actorscope.Grant{{Access: actorscope.ReadOnly}}},
		{"unknown access", []actorscope.Grant{{Prefix: prefix(t, "s3://b/p")}}},
		{"wildcard", []actorscope.Grant{{Prefix: prefix(t, "s3://b/p*/x"), Access: actorscope.ReadOnly}}},
		{"escaped wildcard", []actorscope.Grant{{Prefix: prefix(t, "s3://b/p%2A/x"), Access: actorscope.ReadOnly}}},
		{"policy variable", []actorscope.Grant{{Prefix: prefix(t, "s3://b/$%7Baws:username%7D/x"), Access: actorscope.ReadOnly}}},
		{"longer than STS accepts", []actorscope.Grant{{Prefix: long, Access: actorscope.ReadWrite}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := FromGrants(tc.grants); err == nil {
				t.Fatalf("FromGrants() = %s, want an error", got)
			}
		})
	}
}
