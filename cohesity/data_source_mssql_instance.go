package cohesity

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

type sqlSourceNode struct {
	ProtectionSource struct {
		ID  int64 `json:"id"`
		SQL *struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"sqlProtectionSource"`
	} `json:"protectionSource"`
	Nodes            []sqlSourceNode `json:"nodes"`
	ApplicationNodes []sqlSourceNode `json:"applicationNodes"`
}

func findSQLInstance(nodes []sqlSourceNode, registrationID int64, name string) (int64, error) {
	matches := map[int64]struct{}{}
	var visit func([]sqlSourceNode, bool)
	visit = func(branch []sqlSourceNode, inCluster bool) {
		for _, node := range branch {
			source := node.ProtectionSource
			scoped := inCluster || source.ID == registrationID
			if scoped && source.ID > 0 && source.SQL != nil && source.SQL.Type == "kInstance" && strings.EqualFold(source.SQL.Name, name) {
				matches[source.ID] = struct{}{}
			}
			visit(node.Nodes, scoped)
			visit(node.ApplicationNodes, scoped)
		}
	}
	visit(nodes, false)
	if len(matches) != 1 {
		return 0, fmt.Errorf("expected one SQL instance %q under source registration %d, found %d; verify discovery before applying protection", name, registrationID, len(matches))
	}
	for id := range matches {
		return id, nil
	}
	return 0, nil
}

func dataMSSQLInstance() *schema.Resource {
	return &schema.Resource{
		Description: "Finds an exact SQL instance under one Windows cluster source registration. Never selects a host or a database.",
		ReadContext: readMSSQLInstance,
		Schema: map[string]*schema.Schema{
			"source_registration_id": {Type: schema.TypeString, Required: true, Description: "Windows cluster registration ID."},
			"name":                   {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotWhiteSpace, Description: "Discovered SQL instance name."},
			"object_id":              {Type: schema.TypeInt, Computed: true, Description: "Discovered Cohesity SQL instance object ID."},
		},
	}
}

func readMSSQLInstance(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c, err := mssqlClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	raw := d.Get("source_registration_id").(string)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return diag.Errorf("source_registration_id must be a positive integer")
	}
	if _, _, err := fetchMSSQLCluster(ctx, c, raw); err != nil {
		return diag.FromErr(err)
	}
	params := url.Values{"id": {raw}}
	var nodes []sqlSourceNode
	if _, err := c.sqlRequest(ctx, http.MethodGet, "/irisservices/api/v1/public/protectionSources?"+params.Encode(), nil, &nodes); err != nil {
		return diag.FromErr(err)
	}
	instanceID, err := findSQLInstance(nodes, id, d.Get("name").(string))
	if err != nil {
		return diag.FromErr(err)
	}
	d.SetId(strconv.FormatInt(instanceID, 10))
	return diag.FromErr(d.Set("object_id", instanceID))
}
