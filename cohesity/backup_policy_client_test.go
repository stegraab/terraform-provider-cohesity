package cohesity

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	modelsV2 "github.com/cohesity/go-sdk/v2/models"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/terraform-providers/terraform-provider-cohesity/cohesity/utils"
)

func TestBackupPolicyAPIKeyLifecycle(t *testing.T) {
	const id = "test:policy:1"
	var mu sync.Mutex
	var policy modelsV2.ProtectionPolicyResponse
	var calls []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("apiKey") != "test-key" || r.Header.Get("Authorization") != "" {
			t.Error("policy request must authenticate with the API key only")
			http.Error(w, "invalid auth", http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST " + backupPoliciesPath, "PUT " + backupPoliciesPath + "/" + id:
			var request modelsV2.ProtectionPolicyRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				http.Error(w, "invalid payload", http.StatusBadRequest)
				return
			}
			if request.BackupPolicy == nil {
				t.Error("missing backup policy")
				http.Error(w, "invalid payload", http.StatusBadRequest)
				return
			}
			logPolicy := request.BackupPolicy.Log
			if logPolicy == nil || logPolicy.Schedule == nil || logPolicy.Schedule.MinuteSchedule == nil ||
				logPolicy.Schedule.MinuteSchedule.Frequency == nil || logPolicy.Retention == nil || logPolicy.Retention.Duration == nil ||
				*logPolicy.Schedule.MinuteSchedule.Frequency != 15 || *logPolicy.Retention.Duration != 14 {
				t.Error("expected 15-minute transaction-log backups retained for 14 days")
			}
			policyID := id
			policy = modelsV2.ProtectionPolicyResponse{ID: &policyID, ProtectionPolicy: request.ProtectionPolicy}
			if r.Method == http.MethodPut {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(policy)
		case "GET " + backupPoliciesPath + "/" + id:
			_ = json.NewEncoder(w).Encode(policy)
		case "DELETE " + backupPoliciesPath + "/" + id:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := utils.Config{
		Endpoint:         server.URL,
		APIKey:           "test-key",
		CACertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
	}
	ctx := context.Background()
	resource := resourceCohesityBackupPolicy()
	data := schema.TestResourceDataRaw(t, resource.Schema, map[string]interface{}{
		"name": "dev-mssql",
		"backup_policy": []interface{}{map[string]interface{}{
			"regular": []interface{}{map[string]interface{}{
				"incremental": []interface{}{map[string]interface{}{
					"unit":         "Days",
					"day_schedule": []interface{}{map[string]interface{}{"frequency": 1}},
				}},
				"retention": []interface{}{map[string]interface{}{"unit": "Days", "duration": 14}},
			}},
			"log": []interface{}{map[string]interface{}{
				"schedule": []interface{}{map[string]interface{}{
					"unit":            "Minutes",
					"minute_schedule": []interface{}{map[string]interface{}{"frequency": 15}},
				}},
				"retention": []interface{}{map[string]interface{}{"unit": "Days", "duration": 14}},
			}},
		}},
	})
	if result := resource.CreateContext(ctx, data, cfg); result.HasError() || data.Id() != id {
		t.Fatalf("create returned ID %q and diagnostics %v", data.Id(), result)
	}
	if got := data.Get("backup_policy.0.log.0.schedule.0.minute_schedule.0.frequency"); got != 15 {
		t.Fatalf("read lost the log schedule: got %v", got)
	}
	if err := data.Set("name", "dev-mssql-updated"); err != nil {
		t.Fatal(err)
	}
	if result := resource.UpdateContext(ctx, data, cfg); result.HasError() || data.Get("name") != "dev-mssql-updated" {
		t.Fatalf("update returned diagnostics %v", result)
	}
	if result := resource.DeleteContext(ctx, data, cfg); result.HasError() {
		t.Fatalf("delete returned diagnostics %v", result)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 5 {
		t.Fatalf("expected create/read/update/read/delete; got %v", calls)
	}
}
