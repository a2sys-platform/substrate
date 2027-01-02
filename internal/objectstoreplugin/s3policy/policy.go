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

// Package s3policy turns actor grants into the inline session policy an S3
// credential is issued with. STS intersects it with the role's own policy, so
// the credential cannot reach past the grants.
package s3policy

import (
	"encoding/json"
	"fmt"
	"strings"

	"go.ate.dev/substrate/internal/objectstore"
	"go.ate.dev/substrate/internal/objectstoreplugin/actorscope"
)

// maxPolicy is the most characters STS accepts in an inline session policy, see
// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html.
const maxPolicy = 2048

type policy struct {
	Version   string
	Statement []statement
}

type statement struct {
	Effect    string
	Action    []string
	Resource  string
	Condition map[string]map[string]string `json:",omitempty"`
}

// FromGrants builds the policy document. A read-write grant reads and writes
// the objects under its prefix, and a read-only grant reads them. Neither
// deletes: the node plugin never does. Both list their prefix, since S3
// reports a missing object as 404 only to a caller that may list, and as 403
// otherwise. Each prefix ends in "/", so a match cannot spill into a sibling
// whose name merely starts the same way.
//
// The scheme of a prefix is not checked: an S3 install may name its location
// gs://, as kind does.
func FromGrants(grants []actorscope.Grant) (string, error) {
	if len(grants) == 0 {
		return "", fmt.Errorf("a session policy needs at least one grant")
	}
	p := policy{Version: "2012-10-17"}
	for _, g := range grants {
		bucket, path, err := objectstore.BucketPrefix(g.Prefix)
		if err != nil {
			return "", err
		}
		// IAM would read these as wildcards or policy variables and widen the
		// grant. A location stored before the segment rules may contain them.
		if strings.ContainsAny(bucket+path, "*?$") {
			return "", fmt.Errorf("prefix %q contains a character with a meaning in IAM policies", g.Prefix)
		}
		var actions []string
		switch g.Access {
		case actorscope.ReadOnly:
			actions = []string{"s3:GetObject"}
		case actorscope.ReadWrite:
			actions = []string{"s3:AbortMultipartUpload", "s3:GetObject", "s3:PutObject"}
		default:
			return "", fmt.Errorf("grant on %s has unknown access %v", g.Prefix, g.Access)
		}
		arn := "arn:aws:s3:::" + bucket
		p.Statement = append(p.Statement,
			statement{Effect: "Allow", Action: actions, Resource: arn + "/" + path + "*"},
			statement{Effect: "Allow", Action: []string{"s3:ListBucket"}, Resource: arn,
				Condition: map[string]map[string]string{"StringLike": {"s3:prefix": path + "*"}}},
		)
	}
	doc, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if len(doc) > maxPolicy {
		return "", fmt.Errorf("the session policy has %d characters, and STS accepts %d", len(doc), maxPolicy)
	}
	return string(doc), nil
}
