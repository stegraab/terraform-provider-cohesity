package cohesity

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const sourceRegistrationsPath = "/v2/data-protect/sources/registrations"

type sqlRegistration struct {
	ID          int64  `json:"id,omitempty"`
	Environment string `json:"environment"`
	Physical    struct {
		Endpoint     string   `json:"endpoint"`
		HostType     string   `json:"hostType,omitempty"`
		PhysicalType string   `json:"physicalType,omitempty"`
		Applications []string `json:"applications"`
	} `json:"physicalParams"`
}

func resourceMSSQLCluster() *schema.Resource {
	return &schema.Resource{
		Description:   "Registers a Windows failover cluster as an MSSQL source without taking over existing agent registrations.",
		CreateContext: createMSSQLCluster,
		ReadContext:   readMSSQLCluster,
		DeleteContext: deleteMSSQLCluster,
		Importer:      &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext},
		Schema: map[string]*schema.Schema{
			"endpoint": {Type: schema.TypeString, Required: true, ForceNew: true, ValidateFunc: validation.StringIsNotWhiteSpace, Description: "WSFC management DNS name, not a member node or SQL listener."},
		},
	}
}

func createMSSQLCluster(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	var request, response sqlRegistration
	request.Environment = "kPhysical"
	request.Physical.Endpoint = d.Get("endpoint").(string)
	request.Physical.HostType = "kWindows"
	request.Physical.PhysicalType = "kWindowsCluster"
	request.Physical.Applications = []string{"kSQL"}
	if _, err := c.apiKeyRequest(ctx, http.MethodPost, sourceRegistrationsPath, request, &response); err != nil {
		return diag.FromErr(err)
	}
	if response.ID <= 0 {
		return diag.Errorf("Cohesity returned no source registration ID")
	}
	d.SetId(strconv.FormatInt(response.ID, 10))
	return readMSSQLCluster(ctx, d, meta)
}

func fetchMSSQLCluster(ctx context.Context, c *client, id string) (sqlRegistration, int, error) {
	var source sqlRegistration
	if n, err := strconv.ParseInt(id, 10, 64); err != nil || n <= 0 {
		return source, 0, fmt.Errorf("source registration ID must be a positive integer")
	}
	status, err := c.apiKeyRequest(ctx, http.MethodGet, sourceRegistrationsPath+"/"+id, nil, &source)
	if err != nil {
		return source, status, err
	}
	p := source.Physical
	isSQL := false
	for _, app := range p.Applications {
		isSQL = isSQL || app == "kSQL"
	}
	if strconv.FormatInt(source.ID, 10) != id || (source.Environment != "kPhysical" && source.Environment != "kSQL") ||
		p.PhysicalType != "kWindowsCluster" || !isSQL || strings.TrimSpace(p.Endpoint) == "" {
		return source, status, fmt.Errorf("source %s is not a Windows cluster registered for MSSQL", id)
	}
	return source, status, nil
}

func readMSSQLCluster(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	source, status, err := fetchMSSQLCluster(ctx, c, d.Id())
	if status == http.StatusNotFound {
		d.SetId("")
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	return diag.FromErr(d.Set("endpoint", source.Physical.Endpoint))
}

func deleteMSSQLCluster(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	_, status, err := fetchMSSQLCluster(ctx, c, d.Id())
	if status == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	status, err = c.apiKeyRequest(ctx, http.MethodDelete, sourceRegistrationsPath+"/"+d.Id(), nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return diag.FromErr(err)
}
