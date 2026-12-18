package cohesity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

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

func sqlInstances(nodes []sqlSourceNode, registrationID int64, match func(int64, string) bool) map[int64]struct{} {
	matches := map[int64]struct{}{}
	var visit func([]sqlSourceNode, bool)
	visit = func(branch []sqlSourceNode, inCluster bool) {
		for _, node := range branch {
			source := node.ProtectionSource
			scoped := inCluster || source.ID == registrationID
			if scoped && source.ID > 0 && source.SQL != nil && source.SQL.Type == "kInstance" && match(source.ID, source.SQL.Name) {
				matches[source.ID] = struct{}{}
			}
			visit(node.Nodes, scoped)
			visit(node.ApplicationNodes, scoped)
		}
	}
	visit(nodes, false)
	return matches
}

var errSQLInstanceNotDiscovered = errors.New("SQL instance has not been discovered")

func findSQLInstance(nodes []sqlSourceNode, registrationID int64, name string) (int64, error) {
	matches := sqlInstances(nodes, registrationID, func(_ int64, candidate string) bool { return strings.EqualFold(candidate, name) })
	if len(matches) == 0 {
		return 0, fmt.Errorf("%w: %q under source registration %d", errSQLInstanceNotDiscovered, name, registrationID)
	}
	if len(matches) != 1 {
		return 0, fmt.Errorf("expected one SQL instance %q under source registration %d, found %d; verify discovery before applying protection", name, registrationID, len(matches))
	}
	for id := range matches {
		return id, nil
	}
	return 0, nil
}

func fetchSQLSourceTree(ctx context.Context, c *client, id string) ([]sqlSourceNode, error) {
	if _, _, err := fetchMSSQLCluster(ctx, c, id); err != nil {
		return nil, err
	}
	params := url.Values{"id": {id}}
	var nodes []sqlSourceNode
	_, err := c.apiKeyRequest(ctx, http.MethodGet, "/irisservices/api/v1/public/protectionSources?"+params.Encode(), nil, &nodes)
	return nodes, err
}

func discoverSQLInstance(ctx context.Context, c *client, id int64, name string, interval, timeout time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		nodes, err := fetchSQLSourceTree(ctx, c, strconv.FormatInt(id, 10))
		if err != nil {
			return 0, err
		}
		instance, err := findSQLInstance(nodes, id, name)
		if !errors.Is(err, errSQLInstanceNotDiscovered) {
			return instance, err
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("waiting for Cohesity discovery: %w (%w)", err, ctx.Err())
		case <-time.After(interval):
		}
	}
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
	c, err := apiKeyClient(meta)
	if err != nil {
		return diag.FromErr(err)
	}
	raw := d.Get("source_registration_id").(string)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return diag.Errorf("source_registration_id must be a positive integer")
	}
	instanceID, err := discoverSQLInstance(ctx, c, id, d.Get("name").(string), 5*time.Second, 2*time.Minute)
	if err != nil {
		return diag.FromErr(err)
	}
	d.SetId(strconv.FormatInt(instanceID, 10))
	return diag.FromErr(d.Set("object_id", instanceID))
}
