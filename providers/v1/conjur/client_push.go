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
	"encoding/json"
	"fmt"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	corev1 "k8s.io/api/core/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/constants"
	"github.com/external-secrets/external-secrets/runtime/metrics"
)

const managedByAnnotation = "managed-by"
const managedByValue = "external-secrets"

// PushSecret writes a single secret into the Conjur provider.
// The variable must already exist in Conjur (declared via policy) and must
// have a "managed-by: external-secrets" annotation.
func (c *Client) PushSecret(ctx context.Context, secret *corev1.Secret, data esv1.PushSecretData) error {
	conjurClient, err := c.GetConjurClient(ctx)
	if err != nil {
		return err
	}

	key := data.GetRemoteKey()

	// Check that the variable exists
	_, err = conjurClient.RetrieveSecret(key)
	if err != nil {
		return fmt.Errorf("cannot push to variable %q: variable does not exist in Conjur (must be created via policy): %w", key, err)
	}

	// Check managed-by annotation
	if err := c.checkManagedByAnnotation(ctx, key); err != nil {
		return err
	}

	// Get the value to push from the Kubernetes secret
	secretValue, err := getSecretValue(secret, data)
	if err != nil {
		return err
	}

	// Handle property-level merge
	if data.GetProperty() != "" {
		secretValue, err = c.mergeProperty(ctx, key, data.GetProperty(), secretValue)
		if err != nil {
			return err
		}
	}

	// Write the secret value
	err = c.withRetry(func() error {
		return conjurClient.AddSecret(key, secretValue)
	})
	metrics.ObserveAPICall(constants.ProviderConjur, constants.CallConjurWriteSecretData, err)
	if err != nil {
		return fmt.Errorf("failed to push secret to %q: %w", key, err)
	}
	return nil
}

// DeleteSecret removes a secret value from the Conjur provider.
// Since Conjur does not support deleting variables via API, this blanks the value.
func (c *Client) DeleteSecret(ctx context.Context, remoteRef esv1.PushSecretRemoteRef) error {
	conjurClient, err := c.GetConjurClient(ctx)
	if err != nil {
		return err
	}

	key := remoteRef.GetRemoteKey()

	// Check that the variable exists
	existingValue, err := conjurClient.RetrieveSecret(key)
	if err != nil {
		// Variable doesn't exist, nothing to delete
		return nil
	}

	// Check managed-by annotation; if not managed, don't touch it
	if err := c.checkManagedByAnnotation(ctx, key); err != nil {
		return nil
	}

	// Handle property-level deletion
	if remoteRef.GetProperty() != "" {
		updatedValue, deleteErr := sjson.Delete(string(existingValue), remoteRef.GetProperty())
		if deleteErr != nil {
			return fmt.Errorf("failed to delete property %q from %q: %w", remoteRef.GetProperty(), key, deleteErr)
		}
		err = conjurClient.AddSecret(key, updatedValue)
		metrics.ObserveAPICall(constants.ProviderConjur, constants.CallConjurWriteSecretData, err)
		return err
	}

	// Blank the entire value
	err = conjurClient.AddSecret(key, "")
	metrics.ObserveAPICall(constants.ProviderConjur, constants.CallConjurWriteSecretData, err)
	return err
}

// SecretExists checks if a secret exists in the Conjur provider.
func (c *Client) SecretExists(ctx context.Context, remoteRef esv1.PushSecretRemoteRef) (bool, error) {
	conjurClient, err := c.GetConjurClient(ctx)
	if err != nil {
		return false, err
	}

	secretValue, err := conjurClient.RetrieveSecret(remoteRef.GetRemoteKey())
	if err != nil {
		// Conjur returns an error if variable doesn't exist
		return false, nil
	}

	if remoteRef.GetProperty() != "" {
		val := gjson.Get(string(secretValue), remoteRef.GetProperty())
		return val.Exists(), nil
	}
	return true, nil
}

// checkManagedByAnnotation verifies that a Conjur variable has the
// "managed-by: external-secrets" annotation.
func (c *Client) checkManagedByAnnotation(ctx context.Context, variableID string) error {
	annotations, err := c.getVariableAnnotations(ctx, variableID)
	if err != nil {
		return fmt.Errorf("failed to check annotations for %q: %w", variableID, err)
	}

	if annotations[managedByAnnotation] != managedByValue {
		return fmt.Errorf(
			"variable %q is not managed by external-secrets: add annotation 'managed-by: external-secrets' to the variable policy",
			variableID,
		)
	}
	return nil
}

// getSecretValue extracts the value to push from the Kubernetes secret.
func getSecretValue(secret *corev1.Secret, data esv1.PushSecretData) (string, error) {
	secretKey := data.GetSecretKey()
	if secretKey == "" {
		// If no specific key is set, marshal the entire secret data
		val, err := json.Marshal(secret.Data)
		if err != nil {
			return "", fmt.Errorf("failed to marshal secret data: %w", err)
		}
		return string(val), nil
	}
	val, ok := secret.Data[secretKey]
	if !ok {
		return "", fmt.Errorf("secret key %q not found in Kubernetes secret", secretKey)
	}
	return string(val), nil
}

// mergeProperty reads the existing JSON value, sets the specified property,
// and returns the merged JSON string.
func (c *Client) mergeProperty(ctx context.Context, key, property, value string) (string, error) {
	conjurClient, err := c.GetConjurClient(ctx)
	if err != nil {
		return "", err
	}

	existingValue, err := conjurClient.RetrieveSecret(key)
	if err != nil {
		// If we can't read the existing value, start with empty JSON object
		existingValue = []byte("{}")
	}

	updatedValue, err := sjson.Set(string(existingValue), property, value)
	if err != nil {
		return "", fmt.Errorf("failed to set property %q: %w", property, err)
	}
	return updatedValue, nil
}