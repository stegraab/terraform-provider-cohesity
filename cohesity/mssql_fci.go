package cohesity

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

const (
	sqlTestConnectionPath = "/v2/data-protect/sources/test-connection"
	sqlRegisterFCIPath    = "/irisservices/api/v1/public/protectionSources/register"
)

type sqlFCIEndpoint struct {
	FQDN      string `json:"fqdn"`
	Address   string `json:"preferredAddress"`
	Preferred bool   `json:"isPreferredEndpoint"`
}

type sqlFCI struct {
	Name     string `json:"name"`
	Resource struct {
		Endpoints []sqlFCIEndpoint `json:"endpoints"`
	} `json:"resourceInfo"`
}

func sqlInstanceName(name string) string {
	name = strings.ReplaceAll(name, "\x00", "")
	if _, instance, ok := strings.Cut(name, `\`); ok {
		return instance
	}
	return name
}

func (f sqlFCI) endpoint() string {
	if len(f.Resource.Endpoints) == 0 {
		return ""
	}
	chosen := f.Resource.Endpoints[0]
	for _, endpoint := range f.Resource.Endpoints {
		if endpoint.Preferred {
			chosen = endpoint
			break
		}
	}
	if chosen.Address != "" {
		return chosen.Address
	}
	return chosen.FQDN
}

func discoverSQLFCIs(ctx context.Context, c *client, endpoint string) ([]sqlFCI, error) {
	request := map[string]interface{}{
		"environment":           "kSQL",
		"mssqlConnectionParams": map[string]string{"hostIdentifier": endpoint},
	}
	var response struct {
		SQL struct {
			FCIs  []sqlFCI `json:"fciClusters"`
			Error *struct {
				Code string `json:"errorCode"`
			} `json:"error"`
		} `json:"mssqlConnectionResponseParams"`
	}
	if _, err := c.apiKeyRequest(ctx, http.MethodPost, sqlTestConnectionPath, request, &response); err != nil {
		return nil, err
	}
	if response.SQL.Error != nil {
		return nil, fmt.Errorf("Cohesity reported an error discovering SQL failover instances at %q", endpoint)
	}
	return response.SQL.FCIs, nil
}

func selectSQLFCIEndpoint(fcis []sqlFCI, instance string) (string, error) {
	var matches []string
	for _, fci := range fcis {
		if strings.EqualFold(sqlInstanceName(fci.Name), instance) {
			matches = append(matches, fci.endpoint())
		}
	}
	if len(matches) != 1 || strings.TrimSpace(matches[0]) == "" {
		return "", fmt.Errorf("expected one SQL failover instance with a listener for %q; found %d matches", instance, len(matches))
	}
	return matches[0], nil
}

func registerSQLFCI(ctx context.Context, c *client, cluster, instance string) (int64, string, error) {
	fcis, err := discoverSQLFCIs(ctx, c, cluster)
	if err != nil {
		return 0, "", err
	}
	listener, err := selectSQLFCIEndpoint(fcis, instance)
	if err != nil {
		return 0, "", err
	}
	if strings.EqualFold(listener, cluster) {
		return 0, "", fmt.Errorf("discovery did not distinguish the listener for %q from the WSFC management endpoint", instance)
	}
	// Follow the DataProtect SQL registration workflow: use the selected FCI's
	// listener and request SQL application registration via the public v1 API.
	request := map[string]interface{}{
		"endpoint":       listener,
		"environment":    "kPhysical",
		"hostType":       "kWindows",
		"physicalType":   "kHost",
		"physicalParams": map[string][]string{"applications": {"kSQL"}},
	}
	var response struct {
		ID int64 `json:"id"`
	}
	if _, err := c.apiKeyRequest(ctx, http.MethodPost, sqlRegisterFCIPath, request, &response); err != nil {
		return 0, "", err
	}
	if response.ID <= 0 {
		return 0, "", fmt.Errorf("Cohesity did not return an ID for FCI listener %q; check existing registrations before retrying", listener)
	}
	return response.ID, listener, nil
}
