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

package typesafejevmcptoolintentverification

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/wso2/api-platform/sdk/core/utils"
)

// With the engine's client, a redirect from Jev is returned, never followed: following a
// 307 or 308 would resend the request's content to the redirect target.
func TestEngineClient_RefusesRedirects(t *testing.T) {
	calls := 0
	shared := utils.SharedHTTPClient()
	utils.SetSharedHTTPClient(nil)
	utils.SetHTTPClientFactory(func(utils.HTTPClientOverrides) (*http.Client, error) {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {"http://elsewhere.invalid/"}}, Body: http.NoBody, Request: r}, nil
		})}, nil
	})
	t.Cleanup(func() {
		utils.SetHTTPClientFactory(nil)
		utils.SetSharedHTTPClient(shared)
	})

	p := &TypesafeJevMcpToolIntentVerificationPolicy{baseURL: "http://jev.invalid", apiKey: "k", timeout: time.Second}
	status, _, err := p.postSystemOne(context.Background(), time.Second, []byte(`{}`))
	if err != nil || status != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, err = %v, want the 307 returned", status, err)
	}
	if calls != 1 {
		t.Errorf("requests sent = %d, want 1", calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
