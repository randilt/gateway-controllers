/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package oauth2generator

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wso2/api-platform/sdk/core/utils"
)

type ctxKey struct{}

// engineCall is one request that reached the engine's client.
type engineCall struct {
	host string
	ctx  context.Context
}

type engineRoundTripper func(*http.Request) (*http.Response, error)

func (f engineRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// installEngineClient stands in for an engine with apply_to_all_policies on: it answers every
// call without the network, and records the calls and the overrides the policy asked for.
func installEngineClient(t *testing.T, status int, body string) (*[]engineCall, *[]utils.HTTPClientOverrides) {
	t.Helper()
	calls, overrides := &[]engineCall{}, &[]utils.HTTPClientOverrides{}
	shared := utils.SharedHTTPClient()
	utils.SetSharedHTTPClient(nil) // so every call, with overrides or none, comes to the factory below
	utils.SetHTTPClientFactory(func(o utils.HTTPClientOverrides) (*http.Client, error) {
		*overrides = append(*overrides, o)
		return &http.Client{Transport: engineRoundTripper(func(r *http.Request) (*http.Response, error) {
			*calls = append(*calls, engineCall{r.URL.Host, r.Context()})
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})}, nil
	})
	t.Cleanup(func() {
		utils.SetHTTPClientFactory(nil)
		utils.SetSharedHTTPClient(shared)
	})
	return calls, overrides
}

func TestEngineClient_TokenRequest(t *testing.T) {
	calls, overrides := installEngineClient(t, http.StatusOK, `{"access_token":"tok","token_type":"Bearer","expires_in":60}`)
	ca := generateTestCACert(t)
	source, err := buildTokenSource(oauth2Params{
		grantType: GrantTypeClientCredentials, tokenEndpoint: "https://idp.invalid/token", clientID: "c", clientSecret: "s",
		tlsCaCert: ca, tlsInsecureSkipVerify: true, proxyURL: "http://proxy.invalid:3128", tokenRequestTimeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), ctxKey{}, "request")
	tok, err := source.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "tok" {
		t.Errorf("access token = %q, want the one the engine's client returned", tok.AccessToken)
	}
	if len(*calls) != 1 || (*calls)[0].host != "idp.invalid" {
		t.Fatalf("calls through the engine's client = %+v, want one to idp.invalid", *calls)
	}
	if (*calls)[0].ctx.Value(ctxKey{}) != "request" {
		t.Error("the call does not carry the request context")
	}
	want := []utils.HTTPClientOverrides{{CACertPEM: []byte(ca), InsecureSkipVerify: true, ProxyURL: "http://proxy.invalid:3128", Timeout: 4 * time.Second}}
	if !reflect.DeepEqual(*overrides, want) {
		t.Errorf("overrides = %+v, want %+v", *overrides, want)
	}
}

// With the engine's client, a redirect from the token endpoint is not followed: a 307 or 308
// would resend the client secret or password in the body to the redirect target.
func TestEngineClient_TokenRequestRefusesRedirects(t *testing.T) {
	calls := 0
	shared := utils.SharedHTTPClient()
	utils.SetSharedHTTPClient(nil)
	utils.SetHTTPClientFactory(func(utils.HTTPClientOverrides) (*http.Client, error) {
		return &http.Client{Transport: engineRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {"https://elsewhere.invalid/token"}}, Body: http.NoBody, Request: r}, nil
		})}, nil
	})
	t.Cleanup(func() {
		utils.SetHTTPClientFactory(nil)
		utils.SetSharedHTTPClient(shared)
	})
	source, err := buildTokenSource(oauth2Params{
		grantType: GrantTypeClientCredentials, tokenEndpoint: "https://idp.invalid/token", clientID: "c", clientSecret: "s",
		clientAuthMethod: ClientAuthMethodPost, tokenRequestTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Token(context.Background()); err == nil {
		t.Error("a redirect was accepted as a token response")
	}
	if calls != 1 {
		t.Errorf("requests sent = %d, want 1", calls)
	}
}
