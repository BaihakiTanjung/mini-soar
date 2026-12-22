// Package actions is the playbook ACTIONS registry (app/actions/*.py).
// Params are the rendered step params; every action returns a result map. A
// result carrying an "error" key marks the step failed (engine sets the case to
// "failed") — same contract the Python engine had.
package actions

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Action is one playbook action.
type Action func(params map[string]any) (map[string]any, error)

// New builds the registry. Empty keys disable the corresponding enrichment
// lookup, exactly like the Python settings did.
func New(vtKey, abuseKey string) map[string]Action {
	return map[string]Action{
		"enrich_ip": func(p map[string]any) (map[string]any, error) {
			return enrichIP(str(p, "ip"), vtKey, abuseKey)
		},
		"block_ip": func(p map[string]any) (map[string]any, error) {
			return map[string]any{"blocked": true, "ip": str(p, "ip"), "note": "simulated"}, nil
		},
		"disable_user": func(p map[string]any) (map[string]any, error) {
			return map[string]any{"disabled": true, "user": str(p, "user"), "note": "simulated"}, nil
		},
		"close_case": func(p map[string]any) (map[string]any, error) {
			return map[string]any{"closed": true, "reason": str(p, "reason")}, nil
		},
	}
}

// str pulls a param as a string; missing params render as "" (Python's render
// substituted "" for unresolvable refs and **_ swallowed the rest).
func str(p map[string]any, key string) string {
	v, ok := p[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

var client = &http.Client{Timeout: 10 * time.Second}

func enrichIP(ip, vtKey, abuseKey string) (map[string]any, error) {
	if ip == "" {
		return map[string]any{"malicious": false, "error": "no ip"}, nil
	}
	vtScore, abuseScore := 0, 0
	details := map[string]any{}
	if vtKey != "" {
		var body struct {
			Data struct {
				Attributes struct {
					LastAnalysisStats map[string]float64 `json:"last_analysis_stats"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := getJSON("https://www.virustotal.com/api/v3/ip_addresses/"+url.PathEscape(ip),
			map[string]string{"x-apikey": vtKey}, &body); err != nil {
			details["vt_error"] = err.Error()
		} else {
			vtScore = int(body.Data.Attributes.LastAnalysisStats["malicious"])
			details["vt_malicious"] = vtScore
		}
	}
	if abuseKey != "" {
		var body struct {
			Data struct {
				AbuseConfidenceScore int `json:"abuseConfidenceScore"`
			} `json:"data"`
		}
		if err := getJSON("https://api.abuseipdb.com/api/v2/check?ipAddress="+url.QueryEscape(ip)+"&maxAgeInDays=90",
			map[string]string{"Key": abuseKey, "Accept": "application/json"}, &body); err != nil {
			details["abuse_error"] = err.Error()
		} else {
			abuseScore = body.Data.AbuseConfidenceScore
			details["abuse_score"] = abuseScore
		}
	}
	return map[string]any{
		"malicious":   vtScore >= 2 || abuseScore >= 50,
		"vt_score":    vtScore,
		"abuse_score": abuseScore,
		"details":     details,
	}, nil
}

func getJSON(u string, headers map[string]string, out any) error {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
