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

package jwtauth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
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

func jwksJSON(key *rsa.PublicKey) string {
	enc := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"test-kid","use":"sig","alg":"RS256","n":%q,"e":%q}]}`, enc(key.N.Bytes()), enc(big.NewInt(int64(key.E)).Bytes()))
}

func TestEngineClient_FetchJWKS(t *testing.T) {
	privateKey, publicKey := generateTestKeys(t)
	caPEM := certificatePEM(t, publicKey, privateKey)
	for name, tc := range map[string]struct {
		remote map[string]interface{}
		want   utils.HTTPClientOverrides
	}{
		"private CA":  {map[string]interface{}{"certificatePath": writeFile(t, "ca.pem", caPEM)}, utils.HTTPClientOverrides{CACertPEM: []byte(caPEM)}},
		"skip verify": {map[string]interface{}{"skipTlsVerify": true}, utils.HTTPClientOverrides{InsecureSkipVerify: true}},
	} {
		t.Run(name, func(t *testing.T) {
			resetJWTAuthSingletonCache(t)
			calls, overrides := installEngineClient(t, http.StatusOK, jwksJSON(publicKey))
			params := newRemoteParams("https://idp.invalid/jwks.json")
			remote := params["keyManagers"].([]interface{})[0].(map[string]interface{})["jwks"].(map[string]interface{})["remote"].(map[string]interface{})
			for k, v := range tc.remote {
				remote[k] = v
			}
			token := createTestToken(t, privateKey, map[string]interface{}{"sub": "alice", "iss": "https://issuer.example.com"})
			reqCtx, action := executeOnRequestHeaders(t, params, authHeader("Authorization", "Bearer", token))
			assertAuthSuccess(t, reqCtx, action)
			if len(*calls) != 1 || (*calls)[0].host != "idp.invalid" {
				t.Fatalf("calls through the engine's client = %+v, want one to idp.invalid", *calls)
			}
			tc.want.Timeout = 100 * time.Millisecond
			if want := []utils.HTTPClientOverrides{tc.want}; !reflect.DeepEqual(*overrides, want) {
				t.Errorf("overrides = %+v, want %+v", *overrides, want)
			}
		})
	}
}
