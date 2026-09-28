package token

import (
	"encoding/json"

	"github.com/golang-jwt/jwt/v5"
)

// SEClaims represents Security Event Token claims
type SEClaims struct {
	Issuer    string                 `json:"iss,omitempty"`
	Audience  jwt.ClaimStrings       `json:"aud,omitempty"`
	IssuedAt  *jwt.NumericDate       `json:"iat,omitempty"`
	Subject   string                 `json:"sub,omitempty"`
	SubID     map[string]interface{} `json:"sub_id,omitempty"`
	JWTID     string                 `json:"jti,omitempty"`
	Events    map[string]interface{} `json:"events"`
	Txn       string                 `json:"txn,omitempty"`
	ExtraData map[string]interface{} `json:"-"`
}

// GetExpirationTime implements jwt.Claims
func (c *SEClaims) GetExpirationTime() (*jwt.NumericDate, error) {
	return nil, nil
}

// GetIssuedAt implements jwt.Claims
func (c *SEClaims) GetIssuedAt() (*jwt.NumericDate, error) {
	return c.IssuedAt, nil
}

// GetNotBefore implements jwt.Claims
func (c *SEClaims) GetNotBefore() (*jwt.NumericDate, error) {
	return nil, nil
}

// GetIssuer implements jwt.Claims
func (c *SEClaims) GetIssuer() (string, error) {
	return c.Issuer, nil
}

// GetSubject implements jwt.Claims
func (c *SEClaims) GetSubject() (string, error) {
	return c.Subject, nil
}

// GetSubID returns the subject ID as a map
func (c *SEClaims) GetSubID() (map[string]interface{}, error) {
	return c.SubID, nil
}

// GetAudience implements jwt.Claims
func (c *SEClaims) GetAudience() (jwt.ClaimStrings, error) {
	return c.Audience, nil
}

// MarshalJSON custom marshaler to include extra fields
func (c *SEClaims) MarshalJSON() ([]byte, error) {
	type Alias SEClaims
	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(c),
	}

	data, err := json.Marshal(aux)
	if err != nil {
		return nil, err
	}

	if c.ExtraData == nil {
		return data, nil
	}

	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}

	for k, v := range c.ExtraData {
		result[k] = v
	}

	return json.Marshal(result)
}

// UnmarshalJSON custom unmarshaler to capture extra fields
func (c *SEClaims) UnmarshalJSON(data []byte) error {
	type Alias SEClaims
	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(c),
	}

	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}

	var rawMap map[string]interface{}
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return err
	}

	// Remove known fields
	delete(rawMap, "iss")
	delete(rawMap, "aud")
	delete(rawMap, "iat")
	delete(rawMap, "sub")
	delete(rawMap, "sub_id")
	delete(rawMap, "jti")
	delete(rawMap, "events")
	delete(rawMap, "txn")

	if len(rawMap) > 0 {
		c.ExtraData = rawMap
	}

	return nil
}
