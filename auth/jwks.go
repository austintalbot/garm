// Copyright 2026 Cloudbase Solutions SRL
//
//    Licensed under the Apache License, Version 2.0 (the "License"); you may
//    not use this file except in compliance with the License. You may obtain
//    a copy of the License at
//
//         http://www.apache.org/licenses/LICENSE-2.0
//
//    Unless required by applicable law or agreed to in writing, software
//    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
//    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
//    License for the specific language governing permissions and limitations
//    under the License.

package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultDiscoveryTTL = 1 * time.Hour
	defaultJWKSTTL      = 1 * time.Hour
	minJWKSRefreshGap   = 30 * time.Second
	maxOIDCResponseSize = 1 << 20 // 1 MiB
)

type oidcDiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	// RSA fields
	N string `json:"n"`
	E string `json:"e"`
	// EC fields
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwkKey) toPublicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, fmt.Errorf("decoding RSA modulus: %w", err)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, fmt.Errorf("decoding RSA exponent: %w", err)
		}
		n := new(big.Int).SetBytes(nBytes)
		e := new(big.Int).SetBytes(eBytes)
		if !e.IsInt64() || e.Int64() <= 0 {
			return nil, fmt.Errorf("invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: n,
			E: int(e.Int64()),
		}, nil

	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported EC curve: %s", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, fmt.Errorf("decoding EC X coordinate: %w", err)
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, fmt.Errorf("decoding EC Y coordinate: %w", err)
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, fmt.Errorf("EC key point is not on curve %s", k.Crv)
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported JWK key type: %s", k.Kty)
	}
}

type jwksCache struct {
	mu           sync.RWMutex
	httpClient   *http.Client
	discoveryURL string
	jwksURL      string

	discoveryDoc   *oidcDiscoveryDocument
	discoveryUntil time.Time

	keys        map[string]crypto.PublicKey
	defaultKey  crypto.PublicKey
	keysUntil   time.Time
	lastRefresh time.Time
}

func newJWKSCache(discoveryURL, jwksURL string, client *http.Client) *jwksCache {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &jwksCache{
		httpClient:   client,
		discoveryURL: strings.TrimRight(discoveryURL, "/"),
		jwksURL:      jwksURL,
		keys:         make(map[string]crypto.PublicKey),
	}
}

func (c *jwksCache) getDiscovery(ctx context.Context) (*oidcDiscoveryDocument, error) {
	c.mu.RLock()
	if c.discoveryDoc != nil && time.Now().Before(c.discoveryUntil) {
		doc := *c.discoveryDoc
		c.mu.RUnlock()
		return &doc, nil
	}
	c.mu.RUnlock()

	if c.discoveryURL == "" {
		return nil, fmt.Errorf("OIDC discovery URL is not configured")
	}

	wellKnownURL := c.discoveryURL
	if !strings.HasSuffix(wellKnownURL, "/.well-known/openid-configuration") {
		wellKnownURL = wellKnownURL + "/.well-known/openid-configuration"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnownURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating discovery request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching OIDC discovery document: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery returned status %d", resp.StatusCode)
	}

	var doc oidcDiscoveryDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseSize)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decoding OIDC discovery document: %w", err)
	}
	if doc.JWKSURI == "" {
		return nil, fmt.Errorf("OIDC discovery document missing jwks_uri")
	}

	c.mu.Lock()
	c.discoveryDoc = &doc
	c.discoveryUntil = time.Now().Add(defaultDiscoveryTTL)
	c.mu.Unlock()

	return &doc, nil
}

func (c *jwksCache) getKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	c.mu.RLock()
	if time.Now().Before(c.keysUntil) {
		if kid != "" {
			if k, ok := c.keys[kid]; ok {
				c.mu.RUnlock()
				return k, nil
			}
		} else if c.defaultKey != nil {
			k := c.defaultKey
			c.mu.RUnlock()
			return k, nil
		}
	}
	canRefresh := time.Since(c.lastRefresh) >= minJWKSRefreshGap || len(c.keys) == 0
	c.mu.RUnlock()

	if !canRefresh {
		return nil, fmt.Errorf("signing key %q not found in JWKS", kid)
	}

	if err := c.refreshJWKS(ctx); err != nil {
		return nil, err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if kid != "" {
		if k, ok := c.keys[kid]; ok {
			return k, nil
		}
		return nil, fmt.Errorf("signing key %q not found in JWKS", kid)
	}
	if c.defaultKey != nil {
		return c.defaultKey, nil
	}
	return nil, fmt.Errorf("no usable signing key found in JWKS")
}

func (c *jwksCache) refreshJWKS(ctx context.Context) error {
	jwksURI := c.jwksURL
	if jwksURI == "" {
		doc, err := c.getDiscovery(ctx)
		if err != nil {
			return err
		}
		jwksURI = doc.JWKSURI
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return fmt.Errorf("creating JWKS request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetching JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	var doc jwksDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseSize)).Decode(&doc); err != nil {
		return fmt.Errorf("decoding JWKS: %w", err)
	}

	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	var defaultKey crypto.PublicKey
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.toPublicKey()
		if err != nil {
			continue
		}
		if k.Kid != "" {
			keys[k.Kid] = pub
		}
		if defaultKey == nil {
			defaultKey = pub
		}
	}
	if len(keys) == 0 && defaultKey == nil {
		return fmt.Errorf("JWKS contained no usable signing keys")
	}

	c.mu.Lock()
	c.keys = keys
	c.defaultKey = defaultKey
	c.keysUntil = time.Now().Add(defaultJWKSTTL)
	c.lastRefresh = time.Now()
	c.mu.Unlock()

	return nil
}

func isAsymmetricSigningMethod(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512":
		return true
	default:
		return false
	}
}
