package cohesity

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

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
		Description:   "Registers a Windows failover cluster or a selected SQL failover cluster instance without taking over existing agent registrations.",
		CreateContext: createMSSQLCluster,
		ReadContext:   readMSSQLCluster,
		DeleteContext: deleteMSSQLCluster,
		Importer:      &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext},
		Schema: map[string]*schema.Schema{
			"endpoint":              {Type: schema.TypeString, Required: true, ForceNew: true, ValidateFunc: validation.StringIsNotWhiteSpace, Description: "WSFC management DNS name, not a member node or SQL listener."},
			"instance_name":         {Type: schema.TypeString, Optional: true, ForceNew: true, ValidateFunc: validation.StringIsNotWhiteSpace, Description: "Exact SQL failover instance name. When set, discover and register only the listener for that instance."},
			"registration_endpoint": {Type: schema.TypeString, Computed: true, Description: "Endpoint of the registered source, which is the selected FCI listener when instance_name is set."},
		},
	}
}

func createMSSQLCluster(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	endpoint := d.Get("endpoint").(string)
	if instance := d.Get("instance_name").(string); instance != "" {
		id, listener, err := registerSQLFCI(ctx, c, endpoint, instance)
		if err != nil {
			return diag.FromErr(err)
		}
		d.SetId(strconv.FormatInt(id, 10))
		if err := d.Set("registration_endpoint", listener); err != nil {
			return diag.FromErr(err)
		}
		return diag.FromErr(waitForSQLFCI(ctx, c, d.Id(), listener, 5*time.Second, 2*time.Minute))
	}
	var request, response sqlRegistration
	request.Environment = "kPhysical"
	request.Physical.Endpoint = endpoint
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

func getSQLRegistration(ctx context.Context, c *client, id string) (sqlRegistration, int, error) {
	var source sqlRegistration
	if n, err := strconv.ParseInt(id, 10, 64); err != nil || n <= 0 {
		return source, 0, fmt.Errorf("source registration ID must be a positive integer")
	}
	status, err := c.apiKeyRequest(ctx, http.MethodGet, sourceRegistrationsPath+"/"+id, nil, &source)
	return source, status, err
}

func (source sqlRegistration) isMSSQLCluster(id string) bool {
	if strconv.FormatInt(source.ID, 10) != id || (source.Environment != "kPhysical" && source.Environment != "kSQL") ||
		source.Physical.PhysicalType != "kWindowsCluster" || strings.TrimSpace(source.Physical.Endpoint) == "" {
		return false
	}
	for _, app := range source.Physical.Applications {
		if app == "kSQL" {
			return true
		}
	}
	return false
}

func fetchMSSQLCluster(ctx context.Context, c *client, id string) (sqlRegistration, int, error) {
	source, status, err := getSQLRegistration(ctx, c, id)
	if err == nil && !source.isMSSQLCluster(id) {
		err = fmt.Errorf("source %s is not a Windows cluster registered for MSSQL", id)
	}
	return source, status, err
}

func waitForSQLFCI(ctx context.Context, c *client, id, listener string, interval, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		source, status, err := getSQLRegistration(ctx, c, id)
		if err == nil {
			if strconv.FormatInt(source.ID, 10) != id ||
				(source.Physical.Endpoint != "" && !strings.EqualFold(source.Physical.Endpoint, listener)) {
				return fmt.Errorf("source %s does not match the requested FCI listener %q", id, listener)
			}
			if source.isMSSQLCluster(id) {
				return nil
			}
		} else if status != http.StatusNotFound {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for Cohesity to classify source %s as a SQL failover cluster: %w", id, ctx.Err())
		case <-time.After(interval):
		}
	}
}

func validateMSSQLRegistration(source sqlRegistration, instance, listener string) error {
	if instance != "" && (listener == "" || !strings.EqualFold(listener, source.Physical.Endpoint)) {
		return fmt.Errorf("source %d does not match the recorded listener for SQL failover instance %q", source.ID, instance)
	}
	return nil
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
	instance := d.Get("instance_name").(string)
	if err := validateMSSQLRegistration(source, instance, d.Get("registration_endpoint").(string)); err != nil {
		return diag.FromErr(err)
	}
	if instance != "" {
		return nil
	}
	if err := d.Set("registration_endpoint", source.Physical.Endpoint); err != nil {
		return diag.FromErr(err)
	}
	return diag.FromErr(d.Set("endpoint", source.Physical.Endpoint))
}

func deleteMSSQLCluster(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	source, status, err := fetchMSSQLCluster(ctx, c, d.Id())
	if status == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return diag.FromErr(err)
	}
	if err := validateMSSQLRegistration(source, d.Get("instance_name").(string), d.Get("registration_endpoint").(string)); err != nil {
		return diag.FromErr(err)
	}
	status, err = c.apiKeyRequest(ctx, http.MethodDelete, sourceRegistrationsPath+"/"+d.Id(), nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return diag.FromErr(err)
}
