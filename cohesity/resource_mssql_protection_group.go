package cohesity

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const sqlGroupsPath = "/v2/data-protect/protection-groups"

var sqlGroupID = regexp.MustCompile(`^[a-zA-Z0-9_:-]+$`)

type sqlProtectionGroup struct {
	ID            string `json:"id,omitempty"`
	Name          string `json:"name"`
	Environment   string `json:"environment"`
	PolicyID      string `json:"policyId"`
	StorageDomain int64  `json:"storageDomainId"`
	Paused        bool   `json:"isPaused"`
	LastModified  *int64 `json:"lastModifiedTimestampUsecs,omitempty"`
	MSSQL         struct {
		ProtectionType string `json:"protectionType"`
		Native         struct {
			Objects []sqlProtectionObject `json:"objects"`
		} `json:"nativeProtectionTypeParams"`
	} `json:"mssqlParams"`
}

type sqlProtectionObject struct {
	ID int64 `json:"id"`
}

func resourceMSSQLProtectionGroup() *schema.Resource {
	return &schema.Resource{
		Description:   "Manages native SQL protection for one discovered SQL instance. Deleting the group retains existing snapshots.",
		CreateContext: saveMSSQLGroup,
		ReadContext:   readMSSQLGroup,
		UpdateContext: saveMSSQLGroup,
		DeleteContext: deleteMSSQLGroup,
		Importer:      &schema.ResourceImporter{StateContext: importMSSQLGroup},
		Schema: map[string]*schema.Schema{
			"name":                   {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotWhiteSpace},
			"policy_id":              {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotWhiteSpace},
			"storage_domain_id":      {Type: schema.TypeInt, Required: true, ForceNew: true, ValidateFunc: validation.IntAtLeast(1)},
			"instance_object_id":     {Type: schema.TypeInt, Required: true, ForceNew: true, ValidateFunc: validation.IntAtLeast(1), Description: "Cohesity object ID from the MSSQL instance data source."},
			"source_registration_id": {Type: schema.TypeString, Required: true, ForceNew: true, Description: "Windows cluster registration that must contain the protected SQL instance."},
			"paused":                 {Type: schema.TypeBool, Optional: true, Default: false},
		},
	}
}

func validateSQLGroupTarget(ctx context.Context, c *client, registration string, objectID int64) error {
	id, err := strconv.ParseInt(registration, 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("source_registration_id must be a positive integer")
	}
	nodes, err := fetchSQLSourceTree(ctx, c, registration)
	if err != nil {
		return err
	}
	matches := sqlInstances(nodes, id, func(candidate int64, _ string) bool { return candidate == objectID })
	if len(matches) != 1 {
		return fmt.Errorf("object %d is not a SQL instance under source registration %d", objectID, id)
	}
	return nil
}

func importMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
	registration, rest, ok := strings.Cut(d.Id(), "/")
	object, groupID, hasGroup := strings.Cut(rest, "/")
	expected, err := strconv.ParseInt(object, 10, 64)
	if !ok || !hasGroup || err != nil || expected <= 0 || !sqlGroupID.MatchString(groupID) {
		return nil, fmt.Errorf("import ID must be <source_registration_id>/<instance_object_id>/<protection_group_id>")
	}
	c, err := apiKeyClient(meta)
	if err != nil {
		return nil, err
	}
	group, _, err := fetchMSSQLGroup(ctx, c, groupID)
	if err != nil {
		return nil, err
	}
	if group.MSSQL.Native.Objects[0].ID != expected {
		return nil, fmt.Errorf("protection group %s does not protect the specified object %d", groupID, expected)
	}
	if err := validateSQLGroupTarget(ctx, c, registration, expected); err != nil {
		return nil, err
	}
	if err := d.Set("source_registration_id", registration); err != nil {
		return nil, err
	}
	if err := d.Set("instance_object_id", expected); err != nil {
		return nil, err
	}
	d.SetId(groupID)
	return []*schema.ResourceData{d}, nil
}

func checkSQLGroupTarget(group sqlProtectionGroup, expected int64) error {
	actual := group.MSSQL.Native.Objects[0].ID
	if actual != expected {
		return fmt.Errorf("protection group %s targets object %d instead of recorded object %d; reconcile the group explicitly before retrying", group.ID, actual, expected)
	}
	return nil
}

func fetchMSSQLGroup(ctx context.Context, c *client, id string) (sqlProtectionGroup, int, error) {
	var group sqlProtectionGroup
	if !sqlGroupID.MatchString(id) {
		return group, 0, fmt.Errorf("invalid Cohesity protection group ID")
	}
	status, err := c.apiKeyRequest(ctx, http.MethodGet, sqlGroupsPath+"/"+url.PathEscape(id), nil, &group)
	if err == nil && (group.ID != id || group.Environment != "kSQL" || group.MSSQL.ProtectionType != "kNative" ||
		len(group.MSSQL.Native.Objects) != 1 || group.MSSQL.Native.Objects[0].ID <= 0) {
		err = fmt.Errorf("protection group %s is not a native MSSQL group with one protected object", id)
	}
	return group, status, err
}

func saveMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	var request sqlProtectionGroup
	request.Name = d.Get("name").(string)
	request.PolicyID = d.Get("policy_id").(string)
	request.StorageDomain = int64(d.Get("storage_domain_id").(int))
	request.Paused = d.Get("paused").(bool)
	request.Environment = "kSQL"
	request.MSSQL.ProtectionType = "kNative"
	expected := int64(d.Get("instance_object_id").(int))
	if err := validateSQLGroupTarget(ctx, c, d.Get("source_registration_id").(string), expected); err != nil {
		return diag.FromErr(err)
	}
	request.MSSQL.Native.Objects = []sqlProtectionObject{{ID: expected}}
	method, path := http.MethodPost, sqlGroupsPath
	if d.Id() != "" {
		existing, _, err := fetchMSSQLGroup(ctx, c, d.Id())
		if err != nil {
			return diag.FromErr(err)
		}
		if err := checkSQLGroupTarget(existing, expected); err != nil {
			return diag.FromErr(err)
		}
		request.LastModified = existing.LastModified
		method, path = http.MethodPut, sqlGroupsPath+"/"+url.PathEscape(d.Id())
	}
	var response sqlProtectionGroup
	if _, err := c.apiKeyRequest(ctx, method, path, request, &response); err != nil {
		return diag.FromErr(err)
	}
	if !sqlGroupID.MatchString(response.ID) || (d.Id() != "" && d.Id() != response.ID) {
		return diag.Errorf("Cohesity returned an unexpected protection group ID")
	}
	d.SetId(response.ID)
	return readMSSQLGroup(ctx, d, meta)
}

func readMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	group, status, err := fetchMSSQLGroup(ctx, c, d.Id())
	if status == http.StatusNotFound {
		d.SetId("")
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	if err := checkSQLGroupTarget(group, int64(d.Get("instance_object_id").(int))); err != nil {
		return diag.FromErr(err)
	}
	for name, value := range map[string]interface{}{
		"name": group.Name, "policy_id": group.PolicyID, "storage_domain_id": group.StorageDomain,
		"paused": group.Paused,
	} {
		if err := d.Set(name, value); err != nil {
			return diag.FromErr(err)
		}
	}
	return nil
}

func deleteMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	group, status, err := fetchMSSQLGroup(ctx, c, d.Id())
	if status == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	if err := checkSQLGroupTarget(group, int64(d.Get("instance_object_id").(int))); err != nil {
		return diag.FromErr(err)
	}
	status, err = c.apiKeyRequest(ctx, http.MethodDelete, sqlGroupsPath+"/"+url.PathEscape(d.Id())+"?deleteSnapshots=false", nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return diag.FromErr(err)
}
