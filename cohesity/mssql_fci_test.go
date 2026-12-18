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

func TestMSSQLFCIRegistersAndSelectsOnlyOneInstance(t *testing.T) {
	const cluster = "widdbscl01.example.test"
	const listener = "widdbstst01.example.test"
	const topology = `{"mssqlConnectionResponseParams":{"fciClusters":[
	  {"name":"WIDDBSTST01\\HATEST","resourceInfo":{"endpoints":[
	    {"preferredAddress":"10.0.0.5"},
	    {"fqdn":"WIDDBSTST01.example.test","preferredAddress":"widdbstst01.example.test","isPreferredEndpoint":true}
	  ]}},
	  {"name":"WIDDBSTST02\\HATEST2","resourceInfo":{"endpoints":[
	    {"preferredAddress":"widdbstst02.example.test","isPreferredEndpoint":true}
	  ]}}
	]}}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != "test-key" {
			http.Error(w, "missing key", http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST " + sqlTestConnectionPath:
			var request struct {
				Environment string `json:"environment"`
				SQL         struct {
					Host string `json:"hostIdentifier"`
				} `json:"mssqlConnectionParams"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Environment != "kSQL" ||
				(request.SQL.Host != cluster && request.SQL.Host != listener) {
				t.Errorf("unexpected FCI discovery request: %+v, %v", request, err)
			}
			fmt.Fprint(w, topology)
		case "POST " + sqlRegisterFCIPath:
			var request struct {
				Endpoint     string `json:"endpoint"`
				Environment  string `json:"environment"`
				HostType     string `json:"hostType"`
				PhysicalType string `json:"physicalType"`
				Force        bool   `json:"forceRegister"`
				Physical     struct {
					Applications []string `json:"applications"`
				} `json:"physicalParams"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Endpoint != listener ||
				request.Environment != "kPhysical" || request.HostType != "kWindows" || request.PhysicalType != "kHost" ||
				request.Force || len(request.Physical.Applications) != 1 || request.Physical.Applications[0] != "kSQL" {
				t.Errorf("expected only the selected FCI listener with SQL enabled: %+v, %v", request, err)
			}
			fmt.Fprint(w, `{"id":3454}`)
		case "GET " + sourceRegistrationsPath + "/3454":
			fmt.Fprintf(w, `{"id":3454,"environment":"kPhysical","physicalParams":{"endpoint":%q,"physicalType":"kHost","hostType":"kWindows","applications":["kSQL"]}}`, listener)
		case "GET /irisservices/api/v1/public/protectionSources/applicationServers":
			if r.URL.Query().Get("protectionSourceId") != "3454" || r.URL.Query().Get("application") != "kSQL" {
				t.Error("SQL discovery must be scoped to the new source")
			}
			fmt.Fprint(w, `[
			  {"registeredProtectionSource":{"id":3454},"applicationServer":{"nodes":[
			    {"protectionSource":{"id":101,"sqlProtectionSource":{"type":"kInstance","name":"H\u0000A\u0000T\u0000E\u0000S\u0000T\u0000"}}},
			    {"protectionSource":{"id":102,"sqlProtectionSource":{"type":"kInstance","name":"HATEST2"}}}
			  ]}},
			  {"registeredProtectionSource":{"id":3453},"applicationServer":{"protectionSource":{"id":201,"sqlProtectionSource":{"type":"kInstance","name":"HATEST"}}}}
			]`)
		case "DELETE " + sourceRegistrationsPath + "/3454":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	meta := utils.Config{Endpoint: server.URL, APIKey: "test-key",
		CACertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}
	ctx := context.Background()
	r := resourceMSSQLCluster()
	source := schema.TestResourceDataRaw(t, r.Schema, map[string]interface{}{"endpoint": cluster, "instance_name": "HATEST"})
	if d := r.CreateContext(ctx, source, meta); d.HasError() || source.Id() != "3454" || source.Get("registration_endpoint") != listener {
		t.Fatalf("create did not record the selected FCI: %s, %v", source.Id(), d)
	}
	c, err := apiKeyClient(meta)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := fetchSQLSourceTree(ctx, c, source.Id())
	if err != nil {
		t.Fatal(err)
	}
	if id, err := findSQLInstance(nodes, 3454, "HATEST"); err != nil || id != 101 {
		t.Fatalf("HATEST ID: %d, %v", id, err)
	}
	for _, id := range []int64{102, 201} {
		if err := validateSQLGroupTarget(ctx, c, source.Id(), id); err == nil {
			t.Fatalf("accepted object %d outside the selected FCI", id)
		}
	}
	if err := validateSQLGroupTarget(ctx, c, source.Id(), 101); err != nil {
		t.Fatal(err)
	}
	if d := r.DeleteContext(ctx, source, meta); d.HasError() {
		t.Fatalf("delete failed: %v", d)
	}
}

func TestMSSQLFCISelectionFailsClosed(t *testing.T) {
	fci := sqlFCI{Name: `SQL1\HATEST`}
	fci.Resource.Endpoints = []sqlFCIEndpoint{{Address: "sql1.example.test"}}
	for _, fcis := range [][]sqlFCI{nil, {{Name: fci.Name}}, {fci, fci}} {
		if endpoint, err := selectSQLFCIEndpoint(fcis, "HATEST"); err == nil || endpoint != "" {
			t.Fatalf("accepted missing or ambiguous endpoint: %q, %v", endpoint, err)
		}
	}
}
