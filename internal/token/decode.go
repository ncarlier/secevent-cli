package token

import (
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// Decode decodes a JWT token without verification
func Decode(tokenString string) (map[string]interface{}, error) {
	token, _, err := jwt.NewParser().ParseUnverified(tokenString, &SEClaims{})
	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	claims, ok := token.Claims.(*SEClaims)
	if !ok {
		return nil, errors.New("invalid claims type")
	}

	// Convert to map for display
	result := make(map[string]interface{})
	if claims.Issuer != "" {
		result["iss"] = claims.Issuer
	}
	if len(claims.Audience) > 0 {
		result["aud"] = claims.Audience
	}
	if claims.IssuedAt != nil {
		result["iat"] = claims.IssuedAt.Unix()
	}
	if claims.Subject != "" {
		result["sub"] = claims.Subject
	}
	if len(claims.SubID) > 0 {
		result["sub_id"] = claims.SubID
	}
	if claims.JWTID != "" {
		result["jti"] = claims.JWTID
	}
	if claims.Txn != "" {
		result["txn"] = claims.Txn
	}
	if claims.Events != nil {
		result["events"] = claims.Events
	}
	for k, v := range claims.ExtraData {
		result[k] = v
	}

	return result, nil
}
