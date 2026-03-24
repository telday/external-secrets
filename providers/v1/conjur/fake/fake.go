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

package fake

import (
	"errors"
	"fmt"
	"math/rand"

	"github.com/cyberark/conjur-api-go/conjurapi"
)

type ConjurMockClient struct {
	AddSecretCalledWith map[string]string
	WhoAmIErr           error
}

func (mc *ConjurMockClient) RetrieveSecret(secret string) (result []byte, err error) {
	if secret == "error" {
		err = errors.New("error")
		return nil, err
	}
	if secret == "json_map" {
		return []byte(`{"key1":"value1","key2":"value2"}`), nil
	}
	if secret == "json_nested" {
		return []byte(`{"key1":"value1","key2":{"key3":"value3","key4":"value4"}}`), nil
	}
	if secret == "nonexistent" {
		return nil, errors.New("404 Not Found")
	}
	if secret == "managed_secret" {
		return []byte("old_value"), nil
	}
	if secret == "unmanaged_secret" {
		return []byte("unmanaged_value"), nil
	}
	return []byte("secret"), nil
}

func (mc *ConjurMockClient) RetrieveSecretWithVersion(secret string, version int) (result []byte, err error) {
	if secret == "error" {
		return nil, errors.New("error")
	}
	if version < 1 {
		return nil, fmt.Errorf("invalid version: %d", version)
	}
	return []byte(fmt.Sprintf("secret_v%d", version)), nil
}

func (mc *ConjurMockClient) AddSecret(variableID string, secretValue string) error {
	if variableID == "error" {
		return errors.New("error writing secret")
	}
	if mc.AddSecretCalledWith == nil {
		mc.AddSecretCalledWith = make(map[string]string)
	}
	mc.AddSecretCalledWith[variableID] = secretValue
	return nil
}

func (mc *ConjurMockClient) WhoAmI() ([]byte, error) {
	if mc.WhoAmIErr != nil {
		return nil, mc.WhoAmIErr
	}
	return []byte(`{"account":"myaccount","username":"host/myhost"}`), nil
}

func (mc *ConjurMockClient) RetrieveBatchSecrets(variableIDs []string) (map[string][]byte, error) {
	secrets := make(map[string][]byte)
	for _, id := range variableIDs {
		if id == "error" {
			return nil, errors.New("error")
		}
		fullID := fmt.Sprintf("conjur:variable:%s", id)
		secrets[fullID] = []byte("secret")
	}
	return secrets, nil
}

func (mc *ConjurMockClient) Resources(filter *conjurapi.ResourceFilter) (resources []map[string]any, err error) {
	policyID := "conjur:policy:root"
	if filter.Search != "" {
		// Targeted search for a specific variable
		if filter.Search == "managed_secret" {
			return []map[string]any{
				{
					"id": "conjur:variable:managed_secret",
					"annotations": []any{
						map[string]any{
							"name":   "managed-by",
							"policy": policyID,
							"value":  "external-secrets",
						},
						map[string]any{
							"name":   "description",
							"policy": policyID,
							"value":  "A managed secret",
						},
					},
				},
			}, nil
		}
		if filter.Search == "unmanaged_secret" {
			return []map[string]any{
				{
					"id": "conjur:variable:unmanaged_secret",
					"annotations": []any{
						map[string]any{
							"name":   "description",
							"policy": policyID,
							"value":  "An unmanaged secret",
						},
					},
				},
			}, nil
		}
		if filter.Search == "annotated_secret" {
			return []map[string]any{
				{
					"id": "conjur:variable:annotated_secret",
					"annotations": []any{
						map[string]any{
							"name":   "environment",
							"policy": policyID,
							"value":  "production",
						},
						map[string]any{
							"name":   "team",
							"policy": policyID,
							"value":  "platform",
						},
					},
				},
			}, nil
		}
		return []map[string]any{}, nil
	}
	if filter.Offset == 0 {
		// First "page" of secrets: 2 static ones and 98 random ones
		secrets := []map[string]any{ //nolint:prealloc // static init + dynamic append
			{
				"id": "conjur:variable:secret1",
				"annotations": []any{
					map[string]any{
						"name":  "conjur/kind",
						"value": "dummy",
					},
				},
			},
			{
				"id":    "conjur:variable:secret2",
				"owner": "conjur:policy:admin1",
				"annotations": []any{
					map[string]any{
						"name":   "Description",
						"policy": policyID,
						"value":  "Lorem ipsum dolor sit amet",
					},
					map[string]any{
						"name":   "conjur/kind",
						"policy": policyID,
						"value":  "password",
					},
				},
				"permissions": map[string]string{
					"policy":    policyID,
					"privilege": "update",
					"role":      "conjur:group:admins",
				},
				"policy": policyID,
			},
		}
		// Add 98 random secrets so we can simulate a full "page" of 100 secrets
		secrets = append(secrets, generateRandomSecrets(98)...)
		return secrets, nil
	} else if filter.Offset == 100 {
		// Second "page" of secrets: 100 random ones
		return generateRandomSecrets(100), nil
	}

	// Add 50 random secrets so we can simulate a partial "page" of 50 secrets
	return generateRandomSecrets(50), nil
}

func generateRandomSecrets(count int) []map[string]any {
	secrets := make([]map[string]any, 0, count)
	for range count {
		//nolint:gosec
		randomNumber := rand.Intn(10000)
		secrets = append(secrets, generateRandomSecret(randomNumber))
	}
	return secrets
}

func generateRandomSecret(num int) map[string]any {
	return map[string]any{
		"id": fmt.Sprintf("conjur:variable:random/var_%d", num),
		"annotations": []map[string]any{
			{
				"name":  "random_number",
				"value": fmt.Sprintf("%d", num),
			},
		},
		"policy": "conjur:policy:random",
	}
}
