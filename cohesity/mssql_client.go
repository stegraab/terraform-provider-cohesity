package cohesity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/terraform-providers/terraform-provider-cohesity/cohesity/utils"
)

func mssqlClient(meta interface{}) (*client, error) {
	cfg := meta.(utils.Config)
	return newClient(cfg.Endpoint, cfg.APIKey, cfg.CACertificatePEM, "")
}

// sqlRequest deliberately omits response bodies from API errors. They can
// contain details about SQL hosts outside the requested protection scope.
func (c *client) sqlRequest(ctx context.Context, method, path string, payload, result interface{}) (int, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("apiKey", c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("Cohesity %s %s returned HTTP %d", method, req.URL.Path, resp.StatusCode)
	}
	if result != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(result); err != nil {
			return resp.StatusCode, fmt.Errorf("decode Cohesity %s response: %w", req.URL.Path, err)
		}
	}
	return resp.StatusCode, nil
}
