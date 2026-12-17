// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"encoding/json"
	"errors"
	"net/url"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

type explanation struct {
	policy.ExplainJSON
	Recorded *eventJSON `json:"recorded,omitempty"`
}

func chartRequest(q url.Values, eco core.Ecosystem) (string, error) {
	if q.Has("digest") || q.Has("coverage_digest") || q.Has("coverage_key") || q.Has("coverage") {
		return "", errors.New("coverage comes from a recorded request")
	}
	if !q.Has("request_id") {
		return "", nil
	}
	if eco != core.Helm || len(q["version"]) != 1 || len(q["request_id"]) != 1 || q.Get("request_id") == "" ||
		len(q["repository"]) > 1 || len(q["package"]) > 1 || len(q["account"]) > 1 {
		return "", errors.New("request_id requires one Helm chart, version and request")
	}
	return q.Get("request_id"), nil
}

type chartRequestID string

func (id *chartRequestID) UnmarshalJSON(b []byte) error {
	if *id != "" || json.Unmarshal(b, (*string)(id)) != nil || *id == "" {
		return errors.New("request_id requires one nonempty chart request ID")
	}
	return nil
}
