package oauth

import "time"

// GrantMetadata contains the facts needed to decide whether an OAuth grant
// can satisfy a request. A zero AccessTokenExpiresAt means expiry is unknown.
type GrantMetadata struct {
	HasAccessToken       bool
	AccessTokenExpiresAt time.Time
	HasRefreshToken      bool
	AuthorizationInvalid bool
}

// GrantStatus describes how a caller can obtain an access token.
type GrantStatus string

const (
	GrantUsable             GrantStatus = "usable"
	GrantRefreshable        GrantStatus = "refreshable"
	GrantNeedsAuthorization GrantStatus = "needs_authorization"
)

// StatusAt checks whether the access token is usable at the supplied time.
// Callers that refresh early can pass the end of their expiry buffer.
func (g GrantMetadata) StatusAt(at time.Time) GrantStatus {
	switch {
	case g.AuthorizationInvalid:
		return GrantNeedsAuthorization
	case g.HasAccessToken && (g.AccessTokenExpiresAt.IsZero() || g.AccessTokenExpiresAt.After(at)):
		return GrantUsable
	case g.HasRefreshToken:
		return GrantRefreshable
	default:
		return GrantNeedsAuthorization
	}
}

// Authorized reports whether the stored grant allows use or a refresh attempt
// without prompting the user. The provider can still reject the refresh.
func (s GrantStatus) Authorized() bool {
	return s == GrantUsable || s == GrantRefreshable
}
