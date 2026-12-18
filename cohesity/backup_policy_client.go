package cohesity

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	modelsV2 "github.com/cohesity/go-sdk/v2/models"
	"github.com/terraform-providers/terraform-provider-cohesity/cohesity/services"
	"github.com/terraform-providers/terraform-provider-cohesity/cohesity/utils"
)

const backupPoliciesPath = "/v2/data-protect/policies"

type backupPolicyClient interface {
	CreateProtectionPolicy(*modelsV2.ProtectionPolicyRequest) (string, error)
	GetProtectionPolicyByID(string) (*modelsV2.ProtectionPolicyResponse, error)
	UpdateProtectionPolicy(string, *modelsV2.ProtectionPolicyRequest) error
	DeleteProtectionPolicy(string) error
}

func newBackupPolicyClient(ctx context.Context, config utils.Config) (backupPolicyClient, error) {
	if config.APIKey == "" {
		return services.NewCohesityClientV2(config)
	}
	c, err := apiKeyClient(config)
	if err != nil {
		return nil, err
	}
	return &apiKeyBackupPolicyClient{ctx: ctx, client: c}, nil
}

type apiKeyBackupPolicyClient struct {
	ctx context.Context
	*client
}

func (c *apiKeyBackupPolicyClient) CreateProtectionPolicy(policy *modelsV2.ProtectionPolicyRequest) (string, error) {
	var response modelsV2.ProtectionPolicyResponse
	if _, err := c.apiKeyRequest(c.ctx, http.MethodPost, backupPoliciesPath, policy, &response); err != nil {
		return "", err
	}
	if response.ID == nil || *response.ID == "" {
		return "", errors.New("Cohesity did not return an ID for the created backup policy")
	}
	return *response.ID, nil
}

func (c *apiKeyBackupPolicyClient) GetProtectionPolicyByID(id string) (*modelsV2.ProtectionPolicyResponse, error) {
	var response modelsV2.ProtectionPolicyResponse
	_, err := c.apiKeyRequest(c.ctx, http.MethodGet, backupPoliciesPath+"/"+url.PathEscape(id), nil, &response)
	return &response, err
}

func (c *apiKeyBackupPolicyClient) UpdateProtectionPolicy(id string, policy *modelsV2.ProtectionPolicyRequest) error {
	_, err := c.apiKeyRequest(c.ctx, http.MethodPut, backupPoliciesPath+"/"+url.PathEscape(id), policy, nil)
	return err
}

func (c *apiKeyBackupPolicyClient) DeleteProtectionPolicy(id string) error {
	status, err := c.apiKeyRequest(c.ctx, http.MethodDelete, backupPoliciesPath+"/"+url.PathEscape(id), nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return err
}
