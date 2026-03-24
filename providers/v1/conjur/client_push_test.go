/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package conjur

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/external-secrets/external-secrets/providers/v1/conjur/fake"
)

// testPushSecretData implements esv1.PushSecretData for testing.
type testPushSecretData struct {
	secretKey string
	remoteKey string
	property  string
}

func (t *testPushSecretData) GetMetadata() *apiextensionsv1.JSON { return nil }
func (t *testPushSecretData) GetSecretKey() string               { return t.secretKey }
func (t *testPushSecretData) GetRemoteKey() string               { return t.remoteKey }
func (t *testPushSecretData) GetProperty() string                { return t.property }

// testPushSecretRemoteRef implements esv1.PushSecretRemoteRef for testing.
type testPushSecretRemoteRef struct {
	remoteKey string
	property  string
}

func (t *testPushSecretRemoteRef) GetRemoteKey() string { return t.remoteKey }
func (t *testPushSecretRemoteRef) GetProperty() string  { return t.property }

func TestPushSecret(t *testing.T) {
	tests := []struct {
		name      string
		remoteKey string
		secretKey string
		property  string
		secret    *corev1.Secret
		wantErr   bool
		errMsg    string
	}{
		{
			name:      "push to managed variable succeeds",
			remoteKey: "managed_secret",
			secretKey: "password",
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "test-secret"},
				Data:       map[string][]byte{"password": []byte("new_value")},
			},
			wantErr: false,
		},
		{
			name:      "push to nonexistent variable fails",
			remoteKey: "nonexistent",
			secretKey: "password",
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "test-secret"},
				Data:       map[string][]byte{"password": []byte("value")},
			},
			wantErr: true,
			errMsg:  "variable does not exist",
		},
		{
			name:      "push to unmanaged variable fails",
			remoteKey: "unmanaged_secret",
			secretKey: "password",
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "test-secret"},
				Data:       map[string][]byte{"password": []byte("value")},
			},
			wantErr: true,
			errMsg:  "not managed by external-secrets",
		},
		{
			name:      "push with missing secret key fails",
			remoteKey: "managed_secret",
			secretKey: "missing_key",
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "test-secret"},
				Data:       map[string][]byte{"password": []byte("value")},
			},
			wantErr: true,
			errMsg:  "not found in Kubernetes secret",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := &fake.ConjurMockClient{}
			client := &Client{client: mockClient}

			data := &testPushSecretData{
				secretKey: tt.secretKey,
				remoteKey: tt.remoteKey,
				property:  tt.property,
			}

			err := client.PushSecret(context.Background(), tt.secret, data)
			if (err != nil) != tt.wantErr {
				t.Errorf("PushSecret() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !containsString(err.Error(), tt.errMsg) {
					t.Errorf("PushSecret() error = %v, want error containing %q", err, tt.errMsg)
				}
			}
			if !tt.wantErr && mockClient.AddSecretCalledWith != nil {
				if _, ok := mockClient.AddSecretCalledWith[tt.remoteKey]; !ok {
					t.Errorf("PushSecret() expected AddSecret to be called with key %q", tt.remoteKey)
				}
			}
		})
	}
}

func TestDeleteSecret(t *testing.T) {
	tests := []struct {
		name      string
		remoteKey string
		property  string
		wantErr   bool
	}{
		{
			name:      "delete managed variable succeeds (blanks value)",
			remoteKey: "managed_secret",
			wantErr:   false,
		},
		{
			name:      "delete nonexistent variable succeeds (no-op)",
			remoteKey: "nonexistent",
			wantErr:   false,
		},
		{
			name:      "delete unmanaged variable succeeds (no-op)",
			remoteKey: "unmanaged_secret",
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := &fake.ConjurMockClient{}
			client := &Client{client: mockClient}

			ref := &testPushSecretRemoteRef{
				remoteKey: tt.remoteKey,
				property:  tt.property,
			}

			err := client.DeleteSecret(context.Background(), ref)
			if (err != nil) != tt.wantErr {
				t.Errorf("DeleteSecret() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSecretExists(t *testing.T) {
	tests := []struct {
		name      string
		remoteKey string
		property  string
		want      bool
		wantErr   bool
	}{
		{
			name:      "existing variable returns true",
			remoteKey: "managed_secret",
			want:      true,
			wantErr:   false,
		},
		{
			name:      "nonexistent variable returns false",
			remoteKey: "nonexistent",
			want:      false,
			wantErr:   false,
		},
		{
			name:      "existing variable with existing JSON property returns true",
			remoteKey: "json_map",
			property:  "key1",
			want:      true,
			wantErr:   false,
		},
		{
			name:      "existing variable with missing JSON property returns false",
			remoteKey: "json_map",
			property:  "nonexistent_key",
			want:      false,
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := &fake.ConjurMockClient{}
			client := &Client{client: mockClient}

			ref := &testPushSecretRemoteRef{
				remoteKey: tt.remoteKey,
				property:  tt.property,
			}

			got, err := client.SecretExists(context.Background(), ref)
			if (err != nil) != tt.wantErr {
				t.Errorf("SecretExists() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("SecretExists() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	p := &Provider{}
	cap := p.Capabilities()
	if cap != "ReadWrite" {
		t.Errorf("Capabilities() = %v, want ReadWrite", cap)
	}
}

func containsString(s, substr string) bool {
	return len(s) >= len(substr) && searchSubstring(s, substr)
}

func searchSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}