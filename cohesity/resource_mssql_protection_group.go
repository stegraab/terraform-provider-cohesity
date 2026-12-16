package cohesity

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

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
		Importer:      &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext},
		Schema: map[string]*schema.Schema{
			"name":               {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotWhiteSpace},
			"policy_id":          {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotWhiteSpace},
			"storage_domain_id":  {Type: schema.TypeInt, Required: true, ForceNew: true, ValidateFunc: validation.IntAtLeast(1)},
			"instance_object_id": {Type: schema.TypeInt, Required: true, ForceNew: true, ValidateFunc: validation.IntAtLeast(1), Description: "Cohesity object ID from the MSSQL instance data source."},
			"paused":             {Type: schema.TypeBool, Optional: true, Default: false},
		},
	}
}

func fetchMSSQLGroup(ctx context.Context, c *client, id string) (sqlProtectionGroup, int, error) {
	var group sqlProtectionGroup
	if !sqlGroupID.MatchString(id) {
		return group, 0, fmt.Errorf("invalid Cohesity protection group ID")
	}
	status, err := c.sqlRequest(ctx, http.MethodGet, sqlGroupsPath+"/"+url.PathEscape(id), nil, &group)
	if err == nil && (group.ID != id || group.Environment != "kSQL" || group.MSSQL.ProtectionType != "kNative" ||
		len(group.MSSQL.Native.Objects) != 1 || group.MSSQL.Native.Objects[0].ID <= 0) {
		err = fmt.Errorf("protection group %s is not a native MSSQL group with one protected object", id)
	}
	return group, status, err
}

func saveMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := mssqlClient(meta)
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
	request.MSSQL.Native.Objects = []sqlProtectionObject{{ID: int64(d.Get("instance_object_id").(int))}}
	method, path := http.MethodPost, sqlGroupsPath
	if d.Id() != "" {
		existing, _, err := fetchMSSQLGroup(ctx, c, d.Id())
		if err != nil {
			return diag.FromErr(err)
		}
		if existing.MSSQL.Native.Objects[0].ID != request.MSSQL.Native.Objects[0].ID {
			return diag.Errorf("protection group instance changed remotely; refusing to overwrite it")
		}
		request.LastModified = existing.LastModified
		method, path = http.MethodPut, sqlGroupsPath+"/"+url.PathEscape(d.Id())
	}
	var response sqlProtectionGroup
	if _, err := c.sqlRequest(ctx, method, path, request, &response); err != nil {
		return diag.FromErr(err)
	}
	if !sqlGroupID.MatchString(response.ID) || (d.Id() != "" && d.Id() != response.ID) {
		return diag.Errorf("Cohesity returned an unexpected protection group ID")
	}
	d.SetId(response.ID)
	return readMSSQLGroup(ctx, d, meta)
}

func readMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := mssqlClient(meta)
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
	for name, value := range map[string]interface{}{
		"name": group.Name, "policy_id": group.PolicyID, "storage_domain_id": group.StorageDomain,
		"instance_object_id": group.MSSQL.Native.Objects[0].ID, "paused": group.Paused,
	} {
		if err := d.Set(name, value); err != nil {
			return diag.FromErr(err)
		}
	}
	return nil
}

func deleteMSSQLGroup(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := mssqlClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	_, status, err := fetchMSSQLGroup(ctx, c, d.Id())
	if status == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	status, err = c.sqlRequest(ctx, http.MethodDelete, sqlGroupsPath+"/"+url.PathEscape(d.Id())+"?deleteSnapshots=false", nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return diag.FromErr(err)
}
