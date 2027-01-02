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

// Package s3issuer issues S3 credentials limited to an actor's grants. It is the
// S3 half of the control plugin's credential exchange: actorscope decides what
// an actor may touch, and this package has STS issue a credential for it.
//
// The pod's own AWS identity assumes the snapshot transfer role once per
// actor, with an inline session policy built from the grants and session tags
// that name the same prefixes. The policy alone bounds the credential. The
// tags let the role's own policy and trust policy bound it a second time.
package s3issuer

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/utils/lru"

	"go.ate.dev/substrate/internal/objectstoreplugin/actorscope"
	"go.ate.dev/substrate/internal/objectstoreplugin/credential"
	"go.ate.dev/substrate/internal/objectstoreplugin/s3policy"
	"go.ate.dev/substrate/internal/resources"
)

// Session tags on every credential. The role's policies refer to these keys.
const (
	tagAtespace = "ate-atespace"
	tagActor    = "ate-actor"
	// The source tags are set only while the actor reads the tag it was created
	// from.
	tagSourceAtespace = "ate-source-atespace"
	tagSourceTag      = "ate-source-tag"
)

const (
	// sessionLifetime is the longest AWS allows when the caller is itself a
	// role, as an EKS Pod Identity or IRSA one is.
	sessionLifetime = time.Hour
	// stsTimeout bounds one issue, retries included.
	stsTimeout = 30 * time.Second
	// cacheSize bounds the per-actor cache. A miss costs an STS call, never
	// correctness.
	cacheSize = 100_000
)

// STS is the call the issuer makes. *sts.Client implements it.
type STS interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, opts ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

// Issuer issues per-actor S3 credentials and caches them by actor UID.
type Issuer struct {
	sts     STS
	roleARN string
	now     func() time.Time
	cache   *lru.Cache
}

// entry is a cached credential with the grants it was issued for.
type entry struct {
	token  credential.Token
	grants []actorscope.Grant
}

// New returns an Issuer that assumes the snapshot transfer role roleARN
// through client.
func New(client STS, roleARN string) *Issuer {
	return &Issuer{sts: client, roleARN: roleARN, now: time.Now, cache: lru.New(cacheSize)}
}

// Issue returns a credential limited to grants for the actor. A cached one is
// returned while it covers the grants and has at least
// credential.MinServeLifetime left, unless force is set. A credential issued
// with less left is returned but not cached.
//
// Grants that no session policy or set of session tags can express fail with
// codes.Internal. Every other failure is an STS or network one and carries no
// code.
func (i *Issuer) Issue(ctx context.Context, actorUID string, grants []actorscope.Grant, force bool) (credential.Token, error) {
	if len(grants) == 0 {
		// Checked before the cache: any cached credential covers an empty set.
		return credential.Token{}, status.Error(codes.Internal, "actor has no storage grants")
	}
	if !force {
		if v, ok := i.cache.Get(actorUID); ok {
			if e := v.(entry); actorscope.Covers(e.grants, grants) && e.token.Expiry.Sub(i.now()) >= credential.MinServeLifetime {
				return e.token, nil
			}
		}
	}
	tok, err := i.assumeRole(ctx, actorUID, grants)
	if err != nil {
		return credential.Token{}, err
	}
	if tok.Expiry.Sub(i.now()) >= credential.MinServeLifetime {
		i.cache.Add(actorUID, entry{token: tok, grants: slices.Clone(grants)})
	}
	return tok, nil
}

func (i *Issuer) assumeRole(ctx context.Context, actorUID string, grants []actorscope.Grant) (credential.Token, error) {
	policy, err := s3policy.FromGrants(grants)
	if err != nil {
		return credential.Token{}, status.Errorf(codes.Internal, "while building the session policy: %v", err)
	}
	tags, err := sessionTags(grants)
	if err != nil {
		return credential.Token{}, status.Errorf(codes.Internal, "while building the session tags: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, stsTimeout)
	defer cancel()
	out, err := i.sts.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn: aws.String(i.roleARN),
		// CloudTrail records the session name with every request the
		// credential makes.
		RoleSessionName: aws.String(actorUID),
		DurationSeconds: aws.Int32(int32(sessionLifetime / time.Second)),
		Policy:          aws.String(policy),
		Tags:            tags,
	})
	if err != nil {
		var tooLarge *ststypes.PackedPolicyTooLargeException
		var malformed *ststypes.MalformedPolicyDocumentException
		if errors.As(err, &tooLarge) || errors.As(err, &malformed) {
			return credential.Token{}, status.Errorf(codes.Internal, "STS refused the session policy: %v", err)
		}
		return credential.Token{}, fmt.Errorf("while assuming the snapshot transfer role: %w", err)
	}
	c := out.Credentials
	if c == nil || aws.ToString(c.AccessKeyId) == "" || aws.ToString(c.SecretAccessKey) == "" || aws.ToString(c.SessionToken) == "" || c.Expiration == nil {
		return credential.Token{}, errors.New("STS returned incomplete credentials")
	}
	return credential.Token{
		S3:     &credential.S3Keys{AccessKeyID: *c.AccessKeyId, SecretAccessKey: *c.SecretAccessKey, SessionToken: *c.SessionToken},
		Expiry: *c.Expiration,
	}, nil
}

// sessionTags names the actor and, if grants include one, the tag it reads. A
// session has one value per key, so it cannot name two owners of a kind. An
// actor borrows at most the one tag it was created from.
func sessionTags(grants []actorscope.Grant) ([]ststypes.Tag, error) {
	values := map[string]string{}
	for _, g := range grants {
		atespaceKey, idKey, kind := tagSourceAtespace, tagSourceTag, "tags"
		if g.Access == actorscope.ReadWrite {
			atespaceKey, idKey, kind = tagAtespace, tagActor, "actors"
		}
		atespace, id, err := owner(g.Prefix, kind)
		if err != nil {
			return nil, err
		}
		for key, value := range map[string]string{atespaceKey: atespace, idKey: id} {
			if have, ok := values[key]; ok && have != value {
				return nil, fmt.Errorf("the grants need two values for %s: %q and %q", key, have, value)
			}
			values[key] = value
		}
	}
	if values[tagActor] == "" {
		return nil, errors.New("the grants name no actor")
	}
	var tags []ststypes.Tag
	for _, key := range []string{tagAtespace, tagActor, tagSourceAtespace, tagSourceTag} {
		if value, ok := values[key]; ok {
			tags = append(tags, ststypes.Tag{Key: aws.String(key), Value: aws.String(value)})
		}
	}
	return tags, nil
}

// owner returns the atespace and UID in an owner's prefix,
// <location>/atespaces/<atespace>/<kind>/<uid>.
func owner(prefix resources.StoragePrefix, kind string) (atespace, uid string, err error) {
	segments := strings.Split(prefix.String(), "/")
	n := len(segments)
	if n < 4 || segments[n-4] != "atespaces" || segments[n-2] != kind || segments[n-3] == "" || segments[n-1] == "" {
		return "", "", fmt.Errorf("prefix %q is not an owner's under %s", prefix, kind)
	}
	return segments[n-3], segments[n-1], nil
}
