package cohesity

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/terraform-providers/terraform-provider-cohesity/cohesity/utils"
)

const sqlDiscoveryFixture = `[
  {"protectionSource":{"id":100},"applicationNodes":[
    {"protectionSource":{"id":101,"sqlProtectionSource":{"type":"kInstance","name":"HATEST"}},"nodes":[
      {"protectionSource":{"id":103,"sqlProtectionSource":{"type":"kDatabase","name":"HATEST"}}}
    ]},
    {"protectionSource":{"id":102,"sqlProtectionSource":{"type":"kInstance","name":"HATEST2"}}}
  ]},
  {"protectionSource":{"id":200},"nodes":[
    {"protectionSource":{"id":201,"sqlProtectionSource":{"type":"kInstance","name":"HATEST"}}}
  ]}
]`

func TestMSSQLDiscoverySelectsOnlyInstanceUnderCluster(t *testing.T) {
	var nodes []sqlSourceNode
	if err := json.Unmarshal([]byte(sqlDiscoveryFixture), &nodes); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		root int64
		want int64
	}{
		{"hatest", 100, 101}, {"HATEST2", 100, 102}, {"HATEST", 200, 201}, {"HATEST2", 200, 0}, {"HATEST", 999, 0},
	} {
		got, err := findSQLInstance(nodes, tc.root, tc.name)
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("%s under %d: got %d, %v; want %d", tc.name, tc.root, got, err, tc.want)
		}
	}
	duplicate := nodes[0].ApplicationNodes[0]
	duplicate.ProtectionSource.ID = 104
	nodes[0].Nodes = append(nodes[0].Nodes, duplicate)
	if _, err := findSQLInstance(nodes, 100, "HATEST"); err == nil {
		t.Fatal("ambiguous SQL instance must fail closed")
	}
}

func TestMSSQLTerraformLifecycle(t *testing.T) {
	var source sqlRegistration
	var group sqlProtectionGroup
	var deletedGroup, deletedSource bool
	ctx := context.Background()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != "test-key" {
			http.Error(w, "missing auth", http.StatusForbidden)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST " + sourceRegistrationsPath:
			if err := json.NewDecoder(r.Body).Decode(&source); err != nil {
				t.Error(err)
			}
			if source.Environment != "kPhysical" || source.Physical.HostType != "kWindows" || source.Physical.PhysicalType != "kWindowsCluster" ||
				len(source.Physical.Applications) != 1 || source.Physical.Applications[0] != "kSQL" {
				t.Error("unexpected source registration")
			}
			source.ID = 100
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(source)
		case "GET " + sourceRegistrationsPath + "/100":
			if deletedSource {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(source)
		case "GET /irisservices/api/v1/public/protectionSources":
			if r.URL.Query().Get("id") != "100" {
				t.Error("discovery must specify the registration ID")
			}
			fmt.Fprint(w, sqlDiscoveryFixture)
		case "POST " + sqlGroupsPath, "PUT " + sqlGroupsPath + "/test:123":
			if err := json.NewDecoder(r.Body).Decode(&group); err != nil {
				t.Error(err)
			}
			if group.Environment != "kSQL" || group.MSSQL.ProtectionType != "kNative" ||
				len(group.MSSQL.Native.Objects) != 1 || group.MSSQL.Native.Objects[0].ID != 101 {
				t.Error("only the requested SQL instance should be protected")
			}
			if r.Method == http.MethodPut && (group.LastModified == nil || *group.LastModified != 42) {
				t.Error("update must carry the current last-modified timestamp")
			}
			v := int64(42)
			group.LastModified = &v
			group.ID = "test:123"
			_ = json.NewEncoder(w).Encode(group)
		case "GET " + sqlGroupsPath + "/test:123":
			if deletedGroup {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(group)
		case "DELETE " + sqlGroupsPath + "/test:123":
			if r.URL.Query().Get("deleteSnapshots") != "false" {
				t.Error("destroy must retain snapshots")
			}
			deletedGroup = true
			w.WriteHeader(http.StatusNoContent)
		case "DELETE " + sourceRegistrationsPath + "/100":
			deletedSource = true
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected API request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	meta := utils.Config{
		Endpoint: server.URL, APIKey: "test-key",
		CACertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
	}

	sourceResource := resourceMSSQLCluster()
	s := schema.TestResourceDataRaw(t, sourceResource.Schema, map[string]interface{}{"endpoint": "widdbscl01.example.test"})
	if d := createMSSQLCluster(ctx, s, meta); d.HasError() || s.Id() != "100" {
		t.Fatalf("register SQL source got %q, %v", s.Id(), d)
	}
	instance := schema.TestResourceDataRaw(t, dataMSSQLInstance().Schema, map[string]interface{}{"source_registration_id": s.Id(), "name": "HATEST"})
	if d := readMSSQLInstance(ctx, instance, meta); d.HasError() || instance.Id() != "101" {
		t.Fatalf("discover SQL instance got %q, %v", instance.Id(), d)
	}
	res := resourceMSSQLProtectionGroup()
	params := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"name": "dev-hatest", "policy_id": "sql-policy", "storage_domain_id": 5, "instance_object_id": instance.Get("object_id"), "paused": true,
	})
	if d := saveMSSQLGroup(ctx, params, meta); d.HasError() || params.Id() != "test:123" || !group.Paused {
		t.Fatalf("create paused protection group got %q, %v", params.Id(), d)
	}
	if err := params.Set("paused", false); err != nil {
		t.Fatal(err)
	}
	if d := saveMSSQLGroup(ctx, params, meta); d.HasError() || group.Paused {
		t.Fatalf("update protection group: %v", d)
	}
	if d := deleteMSSQLGroup(ctx, params, meta); d.HasError() || !deletedGroup {
		t.Fatalf("delete protection group: %v", d)
	}
	if d := readMSSQLGroup(ctx, params, meta); d.HasError() || params.Id() != "" {
		t.Fatalf("refresh deleted group: %v (id %s)", d, params.Id())
	}
	if d := deleteMSSQLCluster(ctx, s, meta); d.HasError() || !deletedSource {
		t.Fatalf("unregister SQL source: %v", d)
	}
}
