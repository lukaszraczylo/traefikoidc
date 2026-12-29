package traefikoidc

import (
	"context"
	"net/http"
	"time"

	"github.com/stretchr/testify/mock"
)

type TestifyJWKCache struct {
	mock.Mock
}

func (m *TestifyJWKCache) GetJWKS(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKSet, error) {
	args := m.Called(ctx, jwksURL, httpClient)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*JWKSet), args.Error(1)
}

func (m *TestifyJWKCache) Cleanup() {
	m.Called()
}

func (m *TestifyJWKCache) Close() {
	m.Called()
}

type TestifyTokenVerifier struct {
	mock.Mock
}

func (m *TestifyTokenVerifier) VerifyToken(token string) error {
	args := m.Called(token)
	return args.Error(0)
}

type TestifyJWTVerifier struct {
	mock.Mock
}

func (m *TestifyJWTVerifier) VerifyJWTSignatureAndClaims(jwt *JWT, token string) error {
	args := m.Called(jwt, token)
	return args.Error(0)
}

type TestifyTokenExchanger struct {
	mock.Mock
}

func (m *TestifyTokenExchanger) ExchangeCodeForToken(ctx context.Context, grantType, codeOrToken, redirectURL, codeVerifier string) (*TokenResponse, error) {
	args := m.Called(ctx, grantType, codeOrToken, redirectURL, codeVerifier)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*TokenResponse), args.Error(1)
}

func (m *TestifyTokenExchanger) GetNewTokenWithRefreshToken(refreshToken string) (*TokenResponse, error) {
	args := m.Called(refreshToken)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*TokenResponse), args.Error(1)
}

func (m *TestifyTokenExchanger) RevokeTokenWithProvider(token, tokenType string) error {
	args := m.Called(token, tokenType)
	return args.Error(0)
}

type TestifyCacheInterface struct {
	mock.Mock
}

func (m *TestifyCacheInterface) Set(key string, value any, ttl time.Duration) {
	m.Called(key, value, ttl)
}

func (m *TestifyCacheInterface) Get(key string) (any, bool) {
	args := m.Called(key)
	return args.Get(0), args.Bool(1)
}

func (m *TestifyCacheInterface) Delete(key string) {
	m.Called(key)
}

func (m *TestifyCacheInterface) SetMaxSize(size int) {
	m.Called(size)
}

func (m *TestifyCacheInterface) Size() int {
	args := m.Called()
	return args.Int(0)
}

func (m *TestifyCacheInterface) Clear() {
	m.Called()
}

func (m *TestifyCacheInterface) Cleanup() {
	m.Called()
}

func (m *TestifyCacheInterface) Close() {
	m.Called()
}

func (m *TestifyCacheInterface) GetStats() map[string]any {
	args := m.Called()
	if args.Get(0) == nil {
		return nil
	}
	return args.Get(0).(map[string]any)
}

type TestifyHTTPClient struct {
	mock.Mock
}

func (m *TestifyHTTPClient) Do(req *http.Request) (*http.Response, error) {
	args := m.Called(req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*http.Response), args.Error(1)
}

type TestifyRoundTripper struct {
	mock.Mock
}

func (m *TestifyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	args := m.Called(req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*http.Response), args.Error(1)
}
