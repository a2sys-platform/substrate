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

package egress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/egresspolicy"
	"go.ate.dev/substrate/internal/resources"
)

// DefaultPolicyCacheTTL is how long a fetched policy stays usable, and so how
// stale a decision can be.
const DefaultPolicyCacheTTL = 10 * time.Second

// policyFetchTimeout caps one GetActorEgressPolicy call. It sits under the
// ext_proc message_timeout (5s in both manifests) so a slow control plane is a
// 503 rather than an Envoy timeout.
const policyFetchTimeout = 4 * time.Second

// errNoPolicy reports that the actor has no EgressPolicy. Cached like a
// policy, so a flood of denied requests does not hit ateapi.
var errNoPolicy = errors.New("actor has no egress policy")

// policyCache holds each actor's compiled EgressPolicy for one TTL. Every leg
// reads through it, so the CONNECT warms the entry for the requests inside.
type policyCache struct {
	client ateapi.ControlClient
	// ttl of 0 disables caching: every call fetches.
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[resources.ActorRef]policyEntry
	// cleanupAt is the entry count at which the next store also removes
	// expired entries, so the map does not grow with every actor the gateway
	// ever saw. It doubles after each cleanup.
	cleanupAt int
	// flight collapses concurrent fetches for one actor into a single call.
	flight singleflight.Group
}

// minCleanupSize is the map size below which removing expired entries is not
// worth a walk of the map.
const minCleanupSize = 64

// policyEntry is one cached fetch. A nil policy records that the actor had no
// EgressPolicy when it was fetched.
type policyEntry struct {
	policy  *egresspolicy.Policy
	expires time.Time
	// uid is the fetched policy's, empty for no policy. Versions order only
	// the reads of one policy: a recreated policy starts again at 1.
	uid string
	// version is the newest policy version this fetch is known to be at least
	// as new as: the fetched policy's own, or the version the caller asked
	// for when the fetch came back with less (no policy, or a read that had
	// not caught up). Recording the latter keeps one such answer from being
	// fetched again on every tunnel; it expires with the TTL like any entry.
	version int64
}

func newPolicyCache(client ateapi.ControlClient, ttl time.Duration) *policyCache {
	return &policyCache{
		client:    client,
		ttl:       ttl,
		now:       time.Now,
		entries:   make(map[resources.ActorRef]policyEntry),
		cleanupAt: minCleanupSize,
	}
}

// get returns the actor's compiled policy, fetching when there is no live
// entry, or errNoPolicy. Fetch errors are never cached.
//
// minVersion is the policy version atunnel put on the tunnel's CONNECT, or 0.
// An entry older than it is not live: the policy has changed since, and the
// caller is deciding a tunnel opened after the change.
func (c *policyCache) get(ctx context.Context, ref resources.ActorRef, minVersion int64) (*egresspolicy.Policy, error) {
	if policy, ok := c.cached(ref, minVersion); ok {
		if policy == nil {
			return nil, errNoPolicy
		}
		return policy, nil
	}

	// The fetch outlives the caller: the leader of a flight going away must
	// not fail the callers that joined it.
	// Keyed by version too: a fetch already in flight for an older version may
	// have read before the change this caller knows of.
	ch := c.flight.DoChan(ref.String()+"@"+strconv.FormatInt(minVersion, 10), func() (any, error) {
		// A flight that finished between the miss above and DoChan has
		// already stored a fresh entry.
		if policy, ok := c.cached(ref, minVersion); ok {
			return policy, nil
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), policyFetchTimeout)
		defer cancel()
		return c.fetch(fetchCtx, ref, minVersion)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		policy, _ := res.Val.(*egresspolicy.Policy)
		if policy == nil {
			return nil, errNoPolicy
		}
		return policy, nil
	}
}

// cached returns ref's unexpired entry if it is at least as new as
// minVersion; a nil policy is a cached "no policy".
func (c *policyCache) cached(ref resources.ActorRef, minVersion int64) (*egresspolicy.Policy, bool) {
	if c.ttl <= 0 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[ref]
	if !ok || !c.now().Before(entry.expires) || entry.version < minVersion {
		return nil, false
	}
	return entry.policy, true
}

// fetch loads and compiles one actor's policy and stores the result. A nil
// policy with a nil error is the stored form of "no policy".
func (c *policyCache) fetch(ctx context.Context, ref resources.ActorRef, minVersion int64) (*egresspolicy.Policy, error) {
	resp, err := c.client.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: ref.ToObjectRef(), Name: resources.SingletonName})
	var policy *egresspolicy.Policy
	switch {
	case err == nil:
		var compileErrs []error
		policy, compileErrs = egresspolicy.Compile(resp)
		// ateapi accepted these and this gateway cannot match them. Log once
		// here, not on every request that fails to match.
		for _, cerr := range compileErrs {
			slog.WarnContext(ctx, "egress policy has an entry this gateway cannot enforce; it will not match anything",
				slog.Any("actor", ref), slog.Any("err", cerr))
		}
	case status.Code(err) == codes.NotFound:
		policy = nil
	default:
		return nil, fmt.Errorf("fetching egress policy for %s: %w", ref, err)
	}

	if c.ttl > 0 {
		c.mu.Lock()
		now := c.now()
		entry := policyEntry{
			policy:  policy,
			expires: now.Add(c.ttl),
			uid:     resp.GetMetadata().GetUid(),
			version: max(resp.GetMetadata().GetVersion(), minVersion),
		}
		// A read that began before a policy change can end after the one that
		// saw the change. It must not bring the old version back.
		live, ok := c.entries[ref]
		if !ok || !now.Before(live.expires) || live.uid != entry.uid || live.version <= entry.version {
			c.entries[ref] = entry
		}
		if len(c.entries) >= c.cleanupAt {
			for k, e := range c.entries {
				if !now.Before(e.expires) {
					delete(c.entries, k)
				}
			}
			// Clean up again once the live set has doubled.
			c.cleanupAt = max(minCleanupSize, 2*len(c.entries))
		}
		c.mu.Unlock()
	}
	return policy, nil
}
