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

package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	apiClient "github.com/cloudbase/garm/client"
	"github.com/cloudbase/garm/params"
)

const oidcLoginTimeout = 5 * time.Minute

type externalAuthOptions struct {
	useOIDC       bool
	noBrowser     bool
	bearerToken   string
	svidToken     string
	svidTokenFile string
	svidCertPath  string
	svidKeyPath   string
	caCertPath    string
}

func (o externalAuthOptions) isExternal() bool {
	return o.useOIDC || o.bearerToken != "" || o.svidToken != "" || o.svidTokenFile != "" || o.svidCertPath != "" || o.svidKeyPath != ""
}

func authenticateExternal(baseURL string, opts externalAuthOptions) (string, error) {
	if opts.bearerToken != "" {
		return strings.TrimSpace(opts.bearerToken), nil
	}

	if opts.useOIDC {
		return loginWithOIDC(baseURL, opts.noBrowser)
	}

	return loginWithSVID(baseURL, opts)
}

func loginWithOIDC(baseURL string, noBrowser bool) (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("starting local OIDC callback listener: %w", err)
	}
	defer listener.Close()

	callbackURL := fmt.Sprintf("http://%s/callback", listener.Addr().String())
	loginEndpoint, err := url.JoinPath(strings.TrimSuffix(baseURL, "/"), apiClient.DefaultBasePath, "auth", "oidc", "login")
	if err != nil {
		return "", fmt.Errorf("building OIDC login URL: %w", err)
	}
	u, err := url.Parse(loginEndpoint)
	if err != nil {
		return "", fmt.Errorf("parsing OIDC login URL: %w", err)
	}
	q := u.Query()
	q.Set("cli_redirect", callbackURL)
	u.RawQuery = q.Encode()
	fullLoginURL := u.String()

	type callbackResult struct {
		token string
		err   error
	}
	resultCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if errMsg := r.URL.Query().Get("error"); errMsg != "" {
			http.Error(w, "Authentication failed: "+errMsg, http.StatusUnauthorized)
			select {
			case resultCh <- callbackResult{err: fmt.Errorf("OIDC login failed: %s", errMsg)}:
			default:
			}
			return
		}
		tok := strings.TrimSpace(r.URL.Query().Get("token"))
		if tok == "" {
			http.Error(w, "Missing token in OIDC callback", http.StatusBadRequest)
			select {
			case resultCh <- callbackResult{err: fmt.Errorf("missing token in OIDC callback")}:
			default:
			}
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h2>GARM CLI authentication complete</h2><p>You may close this browser window and return to your terminal.</p></body></html>")
		select {
		case resultCh <- callbackResult{token: tok}:
		default:
		}
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(listener)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Printf("Open the following URL in your browser to sign in:\n\n  %s\n\n", fullLoginURL)
	if !noBrowser {
		_ = openBrowser(fullLoginURL)
	}
	fmt.Println("Waiting for authentication callback...")

	select {
	case res := <-resultCh:
		if res.err != nil {
			return "", res.err
		}
		return res.token, nil
	case <-time.After(oidcLoginTimeout):
		return "", fmt.Errorf("timed out waiting for OIDC login callback")
	}
}

func loginWithSVID(baseURL string, opts externalAuthOptions) (string, error) {
	svidToken := strings.TrimSpace(opts.svidToken)
	if opts.svidTokenFile != "" {
		raw, err := os.ReadFile(opts.svidTokenFile)
		if err != nil {
			return "", fmt.Errorf("reading SVID token file: %w", err)
		}
		svidToken = strings.TrimSpace(string(raw))
		if svidToken == "" {
			return "", fmt.Errorf("SVID token file %s is empty", opts.svidTokenFile)
		}
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.svidCertPath != "" || opts.svidKeyPath != "" {
		if opts.svidCertPath == "" || opts.svidKeyPath == "" {
			return "", fmt.Errorf("both --svid-cert and --svid-key must be provided for X.509-SVID authentication")
		}
		cert, err := tls.LoadX509KeyPair(opts.svidCertPath, opts.svidKeyPath)
		if err != nil {
			return "", fmt.Errorf("loading X.509-SVID key pair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if opts.caCertPath != "" {
		caBytes, err := os.ReadFile(opts.caCertPath)
		if err != nil {
			return "", fmt.Errorf("reading CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return "", fmt.Errorf("CA bundle %s does not contain valid PEM certificates", opts.caCertPath)
		}
		tlsCfg.RootCAs = pool
	}

	svidEndpoint, err := url.JoinPath(strings.TrimSuffix(baseURL, "/"), apiClient.DefaultBasePath, "auth", "svid")
	if err != nil {
		return "", fmt.Errorf("building SVID login URL: %w", err)
	}

	var body io.Reader
	if svidToken != "" {
		payload, err := json.Marshal(params.SVIDLoginParams{Token: svidToken})
		if err != nil {
			return "", fmt.Errorf("encoding SVID login request: %w", err)
		}
		body = bytes.NewReader(payload)
	}

	req, err := http.NewRequest(http.MethodPost, svidEndpoint, body)
	if err != nil {
		return "", fmt.Errorf("creating SVID login request: %w", err)
	}
	if svidToken != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("performing SVID login request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("SVID login failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var jwtResp params.JWTResponse
	if err := json.NewDecoder(resp.Body).Decode(&jwtResp); err != nil {
		return "", fmt.Errorf("decoding SVID login response: %w", err)
	}
	if jwtResp.Token == "" {
		return "", fmt.Errorf("server returned an empty token")
	}
	return jwtResp.Token, nil
}

func openBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}
