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

package opaquetokenauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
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

func TestEngineClient_Introspection(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	certPath := writeCertPEM(t, server.Certificate())
	caPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		extra map[string]interface{}
		want  utils.HTTPClientOverrides
	}{
		"private CA":  {map[string]interface{}{"certificatePath": certPath}, utils.HTTPClientOverrides{Timeout: 2 * time.Second, CACertPEM: caPEM}},
		"skip verify": {map[string]interface{}{"skipTlsVerify": true}, utils.HTTPClientOverrides{Timeout: 2 * time.Second, InsecureSkipVerify: true}},
	} {
		t.Run(name, func(t *testing.T) {
			calls, overrides := installEngineClient(t, http.StatusOK, `{"active":true,"sub":"alice"}`)
			params := baseParams(provider("idp", "https://idp.invalid/introspect", tc.extra))
			params["introspectionTimeout"] = "2s"
			reqCtx := &policy.RequestHeaderContext{SharedContext: &policy.SharedContext{}, Headers: policy.NewHeaders(bearerHeader("tok"))}
			ctx := context.WithValue(context.Background(), ctxKey{}, "request")
			assertSuccess(t, reqCtx, newPolicy().OnRequestHeaders(ctx, reqCtx, params))
			if len(*calls) != 1 || (*calls)[0].host != "idp.invalid" {
				t.Fatalf("calls through the engine's client = %+v, want one to idp.invalid", *calls)
			}
			if (*calls)[0].ctx.Value(ctxKey{}) != "request" {
				t.Error("the call does not carry the request context")
			}
			if want := []utils.HTTPClientOverrides{tc.want}; !reflect.DeepEqual(*overrides, want) {
				t.Errorf("overrides = %+v, want %+v", *overrides, want)
			}
		})
	}
}
