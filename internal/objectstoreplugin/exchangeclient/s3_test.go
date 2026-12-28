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

package exchangeclient

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	exchangepb "go.ate.dev/substrate/internal/proto/objectstoreexchangepb"
	"go.ate.dev/substrate/pkg/objectstorage"
)

// keysExchange returns S3 credentials named after the JWT.
type keysExchange struct {
	exchangepb.CredentialExchangeClient
	expiry time.Time
}

func (e keysExchange) ExchangeActorJwt(_ context.Context, in *exchangepb.ExchangeActorJwtRequest, _ ...grpc.CallOption) (*exchangepb.ExchangeActorJwtResponse, error) {
	return &exchangepb.ExchangeActorJwtResponse{
		ExpireTime: timestamppb.New(e.expiry),
		S3Credentials: &exchangepb.S3Credentials{
			AccessKeyId: "id-" + in.GetActorJwt(), SecretAccessKey: "secret", SessionToken: "session-" + in.GetActorJwt(),
		},
	}, nil
}

// Each actor's requests are signed with that actor's credentials and never the
// pod's, and the actors' clients share connections.
func TestS3Client_SignsWithTheExchangedCredentials(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwt := strings.TrimPrefix(r.URL.Path, "/bucket/")
		if !strings.Contains(r.Header.Get("Authorization"), "Credential=id-"+jwt+"/") || r.Header.Get("X-Amz-Security-Token") != "session-"+jwt {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "body")
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)

	missing := filepath.Join(t.TempDir(), "missing")
	for name, value := range map[string]string{
		"AWS_CONFIG_FILE": missing, "AWS_SHARED_CREDENTIALS_FILE": missing, "AWS_PROFILE": "", "AWS_DEFAULT_PROFILE": "",
		"AWS_REGION": "us-east-1", "AWS_ENDPOINT_URL": srv.URL, "AWS_S3_USE_PATH_STYLE": "true",
		"AWS_ACCESS_KEY_ID": "pod-id", "AWS_SECRET_ACCESS_KEY": "pod-secret", "AWS_SESSION_TOKEN": "",
	} {
		t.Setenv(name, value)
	}
	build, err := objectstorage.NewS3ClientFactoryFromEnv(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s := newSource(keysExchange{expiry: time.Now().Add(time.Hour)}, s3Client(build))
	for _, jwt := range []string{"actor-a", "actor-b", "actor-a"} {
		client, err := s.Client(t.Context(), jwt, false)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := client.GetObject(t.Context(), "bucket", jwt)
		if err != nil {
			t.Fatalf("GetObject as %s: %v", jwt, err)
		}
		body, err := io.ReadAll(rc)
		if err != nil || string(body) != "body" {
			t.Fatalf("read %q, %v", body, err)
		}
		if err := rc.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := conns.Load(); got != 1 {
		t.Errorf("sequential requests of two actors opened %d connections, want 1", got)
	}
}

func TestS3Client_NeedsTheJWTAndS3Credentials(t *testing.T) {
	build, err := objectstorage.NewS3ClientFactoryFromEnv(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// An exchange that answers with a GCS token.
	s := newSource(&fakeExchange{token: "tok", expiry: time.Now().Add(time.Hour)}, s3Client(build))
	if _, err := s.Client(t.Context(), "", false); status.Code(err) != codes.InvalidArgument {
		t.Errorf("without a JWT: err = %v, want InvalidArgument", err)
	}
	if _, err := s.Client(t.Context(), "jwt", false); status.Code(err) != codes.Internal {
		t.Errorf("without S3 credentials: err = %v, want Internal", err)
	}
}
