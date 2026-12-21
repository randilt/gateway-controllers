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

package awsbedrockguardrail

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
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

const assumeRoleResponse = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIAENGINE</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`

func TestEngineClient_AssumeRole(t *testing.T) {
	calls, _ := installEngineClient(t, http.StatusOK, assumeRoleResponse)
	ctx := context.WithValue(context.Background(), ctxKey{}, "request")
	creds := credentialFields{accessKeyID: "AKIA", secretAccessKey: "s", roleARN: "arn:aws:iam::123456789012:role/r", roleSessionName: "gw", roleRegion: "us-east-1"}
	provider, err := buildAssumeRoleCredentialsProvider(ctx, creds)
	if err != nil {
		t.Fatal(err)
	}
	got, err := provider.Retrieve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessKeyID != "ASIAENGINE" {
		t.Errorf("access key = %q, want the one the engine's client returned", got.AccessKeyID)
	}
	if len(*calls) != 1 || (*calls)[0].host != "sts.us-east-1.amazonaws.com" {
		t.Fatalf("calls through the engine's client = %+v, want one to sts.us-east-1.amazonaws.com", *calls)
	}
}

func TestEngineClient_WebIdentity(t *testing.T) {
	calls, _ := installEngineClient(t, http.StatusOK, strings.ReplaceAll(assumeRoleResponse, "AssumeRole", "AssumeRoleWithWebIdentity"))
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("web-identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/r")
	provider, err := buildWebIdentityCredentialsProvider(credentialFields{roleSessionName: "gw", roleRegion: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Retrieve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0].host != "sts.us-east-1.amazonaws.com" {
		t.Fatalf("calls through the engine's client = %+v, want one to sts.us-east-1.amazonaws.com", *calls)
	}
}

func TestEngineClient_ApplyGuardrail(t *testing.T) {
	calls, _ := installEngineClient(t, http.StatusOK, `{"action":"NONE","outputs":[],"assessments":[]}`)
	ctx := context.WithValue(context.Background(), ctxKey{}, "request")
	client := bedrockruntime.NewFromConfig(aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("AKIA", "s", "")}, withEngineBedrockClient)
	_, err := client.ApplyGuardrail(ctx, &bedrockruntime.ApplyGuardrailInput{
		GuardrailIdentifier: aws.String("g"), GuardrailVersion: aws.String("1"), Source: types.GuardrailContentSourceInput,
		Content: []types.GuardrailContentBlock{&types.GuardrailContentBlockMemberText{Value: types.GuardrailTextBlock{Text: aws.String("hi")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0].host != "bedrock-runtime.us-east-1.amazonaws.com" {
		t.Fatalf("calls through the engine's client = %+v, want one to bedrock-runtime.us-east-1.amazonaws.com", *calls)
	}
	if (*calls)[0].ctx.Value(ctxKey{}) != "request" {
		t.Error("the call does not carry the request context")
	}
}
