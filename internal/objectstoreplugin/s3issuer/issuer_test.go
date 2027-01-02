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

package s3issuer

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.ate.dev/substrate/internal/objectstoreplugin/actorscope"
	"go.ate.dev/substrate/internal/objectstoreplugin/credential"
	"go.ate.dev/substrate/internal/objectstoreplugin/s3policy"
	"go.ate.dev/substrate/internal/resources"
)

const (
	actorUID = "9f1e0b2a-9e4f-4c3d-8a6b-5f2e1d0c9b8a"
	tagUID   = "7a3c0b2a-9e4f-4c3d-8a6b-5f2e1d0c9b8a"
	roleARN  = "arn:aws:iam::111122223333:role/snapshot-transfer"
)

// fakeSTS numbers the credentials it returns and records the requests.
type fakeSTS struct {
	expiry time.Time
	err    error
	out    *sts.AssumeRoleOutput
	calls  []*sts.AssumeRoleInput
}

func (f *fakeSTS) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return nil, f.err
	}
	if f.out != nil {
		return f.out, nil
	}
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId:     aws.String(fmt.Sprintf("id-%d", len(f.calls))),
		SecretAccessKey: aws.String("secret"),
		SessionToken:    aws.String("session"),
		Expiration:      aws.Time(f.expiry),
	}}, nil
}

func own(t *testing.T, location string) actorscope.Grant {
	t.Helper()
	return grant(t, resources.ActorSnapshotOwner("team-a", actorUID), location, actorscope.ReadWrite)
}

func source(t *testing.T, uid string) actorscope.Grant {
	t.Helper()
	return grant(t, resources.TagSnapshotOwner("ate-golden", uid), "s3://snaps", actorscope.ReadOnly)
}

func grant(t *testing.T, o resources.SnapshotOwner, location string, access actorscope.Access) actorscope.Grant {
	t.Helper()
	p, err := o.Prefix(location)
	if err != nil {
		t.Fatal(err)
	}
	return actorscope.Grant{Prefix: p, Access: access}
}

func newIssuer(f *fakeSTS, now time.Time) *Issuer {
	i := New(f, roleARN)
	i.now = func() time.Time { return now }
	return i
}

var testNow = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

func TestIssue_AssumesTheRoleScopedToTheGrants(t *testing.T) {
	for _, tc := range []struct {
		name   string
		grants []actorscope.Grant
		want   map[string]string
	}{
		{"own prefix", []actorscope.Grant{own(t, "s3://snaps")},
			map[string]string{"ate-atespace": "team-a", "ate-actor": actorUID}},
		{"own prefix and the source tag", []actorscope.Grant{own(t, "s3://snaps"), source(t, tagUID)},
			map[string]string{"ate-atespace": "team-a", "ate-actor": actorUID, "ate-source-atespace": "ate-golden", "ate-source-tag": tagUID}},
		{"own prefix in two locations", []actorscope.Grant{own(t, "s3://snaps"), own(t, "s3://other/root")},
			map[string]string{"ate-atespace": "team-a", "ate-actor": actorUID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSTS{expiry: testNow.Add(time.Hour)}
			tok, err := newIssuer(f, testNow).Issue(t.Context(), actorUID, tc.grants, false)
			if err != nil {
				t.Fatal(err)
			}
			want := credential.Token{S3: &credential.S3Keys{AccessKeyID: "id-1", SecretAccessKey: "secret", SessionToken: "session"}, Expiry: f.expiry}
			if diff := cmp.Diff(want, tok); diff != "" {
				t.Errorf("token (-want +got):\n%s", diff)
			}
			in := f.calls[0]
			if aws.ToString(in.RoleArn) != roleARN || aws.ToString(in.RoleSessionName) != actorUID || aws.ToInt32(in.DurationSeconds) != 3600 {
				t.Errorf("role = %q, session = %q, duration = %d", aws.ToString(in.RoleArn), aws.ToString(in.RoleSessionName), aws.ToInt32(in.DurationSeconds))
			}
			policy, err := s3policy.FromGrants(tc.grants)
			if err != nil {
				t.Fatal(err)
			}
			if aws.ToString(in.Policy) != policy {
				t.Errorf("policy = %s, want %s", aws.ToString(in.Policy), policy)
			}
			tags := map[string]string{}
			for _, tag := range in.Tags {
				tags[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
			}
			if diff := cmp.Diff(tc.want, tags); diff != "" {
				t.Errorf("session tags (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIssue_Cache(t *testing.T) {
	narrow := []actorscope.Grant{own(t, "s3://snaps")}
	wide := []actorscope.Grant{own(t, "s3://snaps"), source(t, tagUID)}
	for _, tc := range []struct {
		name          string
		first, second []actorscope.Grant
		lifetime      time.Duration
		elapsed       time.Duration
		force         bool
		wantCalls     int
	}{
		{"same grants", narrow, narrow, time.Hour, 0, false, 1},
		{"narrower grants", wide, narrow, time.Hour, 0, false, 1},
		{"wider grants", narrow, wide, time.Hour, 0, false, 2},
		{"forced", narrow, narrow, time.Hour, 0, true, 2},
		{"exactly the least lifetime left", narrow, narrow, time.Hour, time.Hour - credential.MinServeLifetime, false, 1},
		{"less than the least lifetime left", narrow, narrow, time.Hour, time.Hour - credential.MinServeLifetime + time.Second, false, 2},
		{"short credential is not cached", narrow, narrow, credential.MinServeLifetime - time.Second, 0, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSTS{expiry: testNow.Add(tc.lifetime)}
			i := newIssuer(f, testNow)
			if _, err := i.Issue(t.Context(), actorUID, tc.first, false); err != nil {
				t.Fatal(err)
			}
			i.now = func() time.Time { return testNow.Add(tc.elapsed) }
			tok, err := i.Issue(t.Context(), actorUID, tc.second, tc.force)
			if err != nil {
				t.Fatal(err)
			}
			if len(f.calls) != tc.wantCalls {
				t.Errorf("STS calls = %d, want %d", len(f.calls), tc.wantCalls)
			}
			if want := fmt.Sprintf("id-%d", tc.wantCalls); tok.S3.AccessKeyID != want {
				t.Errorf("credential = %s, want %s", tok.S3.AccessKeyID, want)
			}
		})
	}
}

func TestIssue_KeepsActorsApart(t *testing.T) {
	const otherUID = "00000000-9e4f-4c3d-8a6b-5f2e1d0c9b8a"
	f := &fakeSTS{expiry: testNow.Add(time.Hour)}
	i := newIssuer(f, testNow)
	first, err := i.Issue(t.Context(), actorUID, []actorscope.Grant{own(t, "s3://snaps")}, false)
	if err != nil {
		t.Fatal(err)
	}
	other := grant(t, resources.ActorSnapshotOwner("team-a", otherUID), "s3://snaps", actorscope.ReadWrite)
	second, err := i.Issue(t.Context(), otherUID, []actorscope.Grant{other}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || first.S3.AccessKeyID == second.S3.AccessKeyID {
		t.Errorf("two actors share a credential after %d STS calls", len(f.calls))
	}
}

func TestIssue_Errors(t *testing.T) {
	valid := []actorscope.Grant{own(t, "s3://snaps")}
	stray, err := resources.ParseStoragePrefix("s3://snaps/elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		grants []actorscope.Grant
		sts    fakeSTS
		want   codes.Code
	}{
		{name: "no grants", want: codes.Internal},
		{name: "only the source tag", grants: []actorscope.Grant{source(t, tagUID)}, want: codes.Internal},
		{name: "two source tags", grants: []actorscope.Grant{valid[0], source(t, tagUID), source(t, "other")}, want: codes.Internal},
		{name: "not an owner's prefix", grants: []actorscope.Grant{{Prefix: stray, Access: actorscope.ReadWrite}}, want: codes.Internal},
		{name: "packed policy too large", grants: valid, sts: fakeSTS{err: &ststypes.PackedPolicyTooLargeException{}}, want: codes.Internal},
		{name: "malformed policy", grants: valid, sts: fakeSTS{err: &ststypes.MalformedPolicyDocumentException{}}, want: codes.Internal},
		{name: "STS unavailable", grants: valid, sts: fakeSTS{err: errors.New("503")}, want: codes.Unknown},
		{name: "no credentials", grants: valid, sts: fakeSTS{out: &sts.AssumeRoleOutput{}}, want: codes.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newIssuer(&tc.sts, testNow).Issue(t.Context(), actorUID, tc.grants, false)
			if err == nil || status.Code(err) != tc.want {
				t.Errorf("Issue() error = %v, want code %v", err, tc.want)
			}
		})
	}
}

func TestIssue_KeepsTheCallersContextError(t *testing.T) {
	f := &fakeSTS{err: fmt.Errorf("operation error STS: %w", context.Canceled)}
	_, err := newIssuer(f, testNow).Issue(t.Context(), actorUID, []actorscope.Grant{own(t, "s3://snaps")}, false)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Issue() error = %v, want it to wrap context.Canceled", err)
	}
}
