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
	matches := sqlInstances(nodes, registrationID, func(_ int64, candidate string) bool { return strings.EqualFold(sqlInstanceName(candidate), name) })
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
	source, _, err := fetchWindowsSQLRegistration(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if source.Physical.PhysicalType == "kHost" {
		return fetchFCISQLSourceTree(ctx, c, source)
	}
	params := url.Values{"id": {id}}
	var nodes []sqlSourceNode
	_, err = c.apiKeyRequest(ctx, http.MethodGet, "/irisservices/api/v1/public/protectionSources?"+params.Encode(), nil, &nodes)
	return nodes, err
}

func fetchFCISQLSourceTree(ctx context.Context, c *client, source sqlRegistration) ([]sqlSourceNode, error) {
	fcis, err := discoverSQLFCIs(ctx, c, source.Physical.Endpoint)
	if err != nil {
		return nil, err
	}
	var instances []string
	for _, fci := range fcis {
		if strings.EqualFold(fci.endpoint(), source.Physical.Endpoint) {
			instances = append(instances, sqlInstanceName(fci.Name))
		}
	}
	if len(instances) != 1 || strings.TrimSpace(instances[0]) == "" {
		return nil, fmt.Errorf("source %d does not identify exactly one SQL failover listener", source.ID)
	}
	id := strconv.FormatInt(source.ID, 10)
	params := url.Values{"protectionSourceId": {id}, "application": {"kSQL"}}
	var applications []struct {
		Owner struct {
			ID int64 `json:"id"`
		} `json:"registeredProtectionSource"`
		Tree sqlSourceNode `json:"applicationServer"`
	}
	if _, err := c.apiKeyRequest(ctx, http.MethodGet, "/irisservices/api/v1/public/protectionSources/applicationServers?"+params.Encode(), nil, &applications); err != nil {
		return nil, err
	}
	var root sqlSourceNode
	root.ProtectionSource.ID = source.ID
	var visit func(sqlSourceNode)
	visit = func(node sqlSourceNode) {
		p := node.ProtectionSource
		if p.SQL != nil && p.SQL.Type == "kInstance" && strings.EqualFold(sqlInstanceName(p.SQL.Name), instances[0]) {
			// Preserve the selected instance only; its siblings and databases are
			// never valid candidates for this FCI source registration.
			root.Nodes = append(root.Nodes, sqlSourceNode{ProtectionSource: p})
		}
		for _, child := range node.Nodes {
			visit(child)
		}
		for _, child := range node.ApplicationNodes {
			visit(child)
		}
	}
	for _, app := range applications {
		if app.Owner.ID == source.ID {
			visit(app.Tree)
		}
	}
	return []sqlSourceNode{root}, nil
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
