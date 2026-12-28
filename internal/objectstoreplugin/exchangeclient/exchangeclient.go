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

// Package exchangeclient is the node plugin's side of the credential
// exchange. For each transfer it trades the actor JWT atelet handed it for a
// storage credential scoped to that actor's snapshot prefixes, caches it and
// the storage client built with it under that JWT, and hands the client to the
// transfer. It is this binary's: a provider's own plugin brings its
// own.
package exchangeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpccredentials "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/utils/lru"

	"go.ate.dev/substrate/internal/credbundle"
	"go.ate.dev/substrate/internal/objectstoreplugin/credential"
	exchangepb "go.ate.dev/substrate/internal/proto/objectstoreexchangepb"
	"go.ate.dev/substrate/pkg/objectstorage"
)

// defaultCacheSize bounds the cache, one entry per JWT atelet holds, which
// is one per actor the node transferred for within a JWT lifetime. Eviction
// only costs the next transfer an exchange and a new client.
const defaultCacheSize = 1_000

// transportPoolSize is how many HTTP/2 transports Source shares across actor
// clients on a node, sized so concurrent ranged restores across several actors
// do not bottleneck on a single transfer's 8-stream width.
const transportPoolSize = 32

// Config is how the exchange is reached.
type Config struct {
	// Address is the exchange's host and port, the ate-api-server Service.
	Address string
	// CAFile verifies the exchange's serving certificate.
	CAFile string
	// ServerName is the DNS name expected on that certificate.
	ServerName string
}

// Source implements objectstoreplugin.Credentials.
type Source struct {
	exchange  exchangepb.CredentialExchangeClient
	conn      io.Closer
	newClient newClientFunc
	now       func() time.Time
	// cache maps an actor JWT to its entry: the token the exchange returned
	// for that JWT and the storage client built with the token. Nothing
	// closes a client that leaves the cache. A transfer still using it
	// finishes on the shared transport pool.
	cache *lru.Cache
}

// entry is a token the exchange returned for one JWT and the storage client
// built with it.
type entry struct {
	token  credential.Token
	client objectstorage.ObjectStorage
}

// New dials the exchange over TLS and builds GCS clients on the tokens it
// returns. Nothing is sent until the first transfer.
func New(cfg Config) (*Source, error) {
	return dial(cfg, newTransportPool(defaultBaseTransport()).newClient)
}

// NewS3 is New for S3. Its clients take their settings from the environment, as
// objectstorage.NewS3ClientFromEnv does, and their credentials only from the
// exchange.
func NewS3(ctx context.Context, cfg Config) (*Source, error) {
	build, err := objectstorage.NewS3ClientFactoryFromEnv(ctx)
	if err != nil {
		return nil, fmt.Errorf("exchangeclient: %w", err)
	}
	return dial(cfg, s3Client(build))
}

// s3Client builds a client that signs with tok's S3 keys alone.
func s3Client(build func(aws.CredentialsProvider) objectstorage.ObjectStorage) newClientFunc {
	return func(_ context.Context, tok credential.Token) (objectstorage.ObjectStorage, error) {
		if tok.S3 == nil {
			return nil, errors.New("the exchange returned no S3 credentials")
		}
		return build(credentials.NewStaticCredentialsProvider(tok.S3.AccessKeyID, tok.S3.SecretAccessKey, tok.S3.SessionToken)), nil
	}
}

// newClientFunc builds the storage client a credential is used through.
type newClientFunc func(ctx context.Context, tok credential.Token) (objectstorage.ObjectStorage, error)

func dial(cfg Config, newClient newClientFunc) (*Source, error) {
	if cfg.Address == "" {
		return nil, errors.New("exchangeclient: Address is required")
	}
	serverName := cfg.ServerName
	if serverName == "" {
		// Name the exchange is verified against when ServerName is unset,
		// as gRPC did from the dial address before verification moved into
		// VerifyConnection. x509 skips the hostname check for an empty name.
		target := cfg.Address[strings.LastIndex(cfg.Address, "/")+1:]
		host, _, err := net.SplitHostPort(target)
		if err != nil || host == "" {
			return nil, fmt.Errorf("exchangeclient: ServerName is required when Address %q has no host", cfg.Address)
		}
		serverName = host
	}
	loadRootCAs := credbundle.PoolLoader(cfg.CAFile)
	if _, err := loadRootCAs(); err != nil {
		return nil, fmt.Errorf("exchangeclient: while loading the exchange CA bundle: %w", err)
	}
	creds := grpccredentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
		// RootCAs is frozen once the config is in use, so the exchange's
		// certificate is verified in VerifyConnection against the reloadable
		// pool: a CA rotation applies on the next handshake, without
		// restarting the plugin.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(cs tls.ConnectionState) error {
			pool, err := loadRootCAs()
			if err != nil {
				return err
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("exchangeclient: the exchange presented no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err = cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: inter,
				DNSName:       serverName,
			})
			return err
		},
	})
	conn, err := grpc.NewClient(cfg.Address, grpc.WithTransportCredentials(creds), grpc.WithStatsHandler(otelgrpc.NewClientHandler()))
	if err != nil {
		return nil, fmt.Errorf("exchangeclient: while creating the exchange client: %w", err)
	}
	s := newSource(exchangepb.NewCredentialExchangeClient(conn), newClient)
	s.conn = conn
	return s, nil
}

func defaultBaseTransport() *http.Transport {
	if t, ok := http.DefaultTransport.(*http.Transport); ok && t != nil {
		return t
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func newSource(exchange exchangepb.CredentialExchangeClient, newClient newClientFunc) *Source {
	return &Source{exchange: exchange, newClient: newClient, now: time.Now, cache: lru.New(defaultCacheSize)}
}

// transportPool spreads GCS requests round-robin across a fixed set of
// HTTP/2 transports shared by every actor client built from a Source.
type transportPool struct {
	transports []*http.Transport
	next       atomic.Uint64
}

func newTransportPool(base *http.Transport) *transportPool {
	transports := make([]*http.Transport, transportPoolSize)
	for i := range transports {
		t := base.Clone()
		// WithHTTPClient skips google.golang.org/api/transport/http's
		// defaultBaseTransport, so apply its idle pool and HTTP/2 ping defaults
		// here.
		t.MaxIdleConnsPerHost = 100
		if t.HTTP2 == nil {
			t.HTTP2 = &http.HTTP2Config{}
		}
		t.HTTP2.SendPingTimeout = 31 * time.Second
		transports[i] = t
	}
	return &transportPool{transports: transports}
}

func (p *transportPool) RoundTrip(req *http.Request) (*http.Response, error) {
	i := (p.next.Add(1) - 1) % uint64(len(p.transports))
	return p.transports[i].RoundTrip(req)
}

// newClient builds a client that authenticates with tok alone over p. It
// outlives the request that built it, so it must not carry that request's
// cancellation.
func (p *transportPool) newClient(ctx context.Context, tok credential.Token) (objectstorage.ObjectStorage, error) {
	bg := context.WithoutCancel(ctx)
	source := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: tok.AccessToken, Expiry: tok.Expiry})
	rt, err := htransport.NewTransport(bg, p, option.WithTokenSource(source))
	if err != nil {
		return nil, err
	}
	// rt already attaches tok. WithoutAuthentication keeps storage.NewClient
	// from probing ambient credentials that WithHTTPClient ignores.
	return objectstorage.NewGCSClient(bg, option.WithoutAuthentication(), option.WithHTTPClient(&http.Client{Transport: rt}))
}

// Close closes the connection to the exchange.
func (s *Source) Close() error {
	if s.conn == nil {
		return nil
	}
	return s.conn.Close()
}

// Client returns a storage client scoped to the actor actorJWT names: the
// cached one for that JWT while its token has at least
// credential.MinServeLifetime left, otherwise one built on a fresh exchange,
// which replaces the cached one. force skips the cache, after storage refused a
// request made with the cached token, and asks the exchange to skip its own.
// A refused or nearly expired entry is dropped before the exchange, so it is
// not served again if the exchange fails or returns a token too short to
// keep. An exchange error reaches the caller unchanged.
func (s *Source) Client(ctx context.Context, actorJWT string, force bool) (objectstorage.ObjectStorage, error) {
	if actorJWT == "" {
		return nil, status.Error(codes.InvalidArgument, "actor_jwt is required")
	}
	if !force {
		if v, ok := s.cache.Get(actorJWT); ok {
			if e := v.(*entry); e.token.Expiry.Sub(s.now()) >= credential.MinServeLifetime {
				return e.client, nil
			}
		}
	}
	s.cache.Remove(actorJWT)
	resp, err := s.exchange.ExchangeActorJwt(ctx, &exchangepb.ExchangeActorJwtRequest{ActorJwt: actorJWT, Force: force})
	if err != nil {
		return nil, err
	}
	tok := credential.Token{AccessToken: resp.GetAccessToken(), Expiry: expiry(resp.GetExpireTime())}
	if keys := resp.GetS3Credentials(); keys != nil {
		tok.S3 = &credential.S3Keys{AccessKeyID: keys.GetAccessKeyId(), SecretAccessKey: keys.GetSecretAccessKey(), SessionToken: keys.GetSessionToken()}
	}
	if tok.AccessToken == "" && tok.S3 == nil {
		return nil, status.Error(codes.Internal, "the exchange returned no credential")
	}
	client, err := s.newClient(ctx, tok)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "while building the actor's storage client: %v", err)
	}
	// A token shorter than the floor serves this transfer and is not kept.
	if tok.Expiry.Sub(s.now()) >= credential.MinServeLifetime {
		s.cache.Add(actorJWT, &entry{token: tok, client: client})
	}
	return client, nil
}

func expiry(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}
