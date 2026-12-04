package oauth

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestGrantStatus(t *testing.T) {
	var fixture struct {
		At    int64
		Cases []struct {
			Name  string
			Grant struct {
				HasAccessToken       bool   `json:"has_access_token"`
				AccessTokenExpiresAt *int64 `json:"access_token_expires_at"`
				HasRefreshToken      bool   `json:"has_refresh_token"`
				AuthorizationInvalid bool   `json:"authorization_invalid"`
			}
			Status     GrantStatus
			Authorized bool
		}
	}
	data, err := os.ReadFile("testdata/grant_status.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			grant := GrantMetadata{
				HasAccessToken:       tc.Grant.HasAccessToken,
				HasRefreshToken:      tc.Grant.HasRefreshToken,
				AuthorizationInvalid: tc.Grant.AuthorizationInvalid,
			}
			if expiry := tc.Grant.AccessTokenExpiresAt; expiry != nil {
				grant.AccessTokenExpiresAt = time.Unix(*expiry, 0)
			}
			got := grant.StatusAt(time.Unix(fixture.At, 0))
			if got != tc.Status || got.Authorized() != tc.Authorized {
				t.Errorf("got %s (authorized=%t), want %s (authorized=%t)", got, got.Authorized(), tc.Status, tc.Authorized)
			}
		})
	}
}
