package token

import (
	"errors"
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

// ValidateOptions configures token validation.
type ValidateOptions struct {
	ExpectedIssuer   string
	ExpectedAudience string
}

// Validate validates a JWT token with the given public key file path (Legacy wrapper)
func Validate(tokenString, publicKeyPath string, opts ValidateOptions) error {
	keyData, err := os.ReadFile(publicKeyPath) // #nosec G304
	if err != nil {
		return fmt.Errorf("failed to read public key: %w", err)
	}

	publicKey, err := ParsePublicKey(keyData)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %w", err)
	}

	return ValidateWithKey(tokenString, publicKey, opts)
}

// ValidateWithKey validates a JWT token with a pre-parsed public key
func ValidateWithKey(tokenString string, publicKey interface{}, opts ValidateOptions) error {
	token, err := jwt.ParseWithClaims(tokenString, &SEClaims{}, func(token *jwt.Token) (interface{}, error) {
		return publicKey, nil
	})

	if err != nil {
		return fmt.Errorf("failed to validate token: %w", err)
	}

	if !token.Valid {
		return errors.New("token is invalid")
	}

	claims, ok := token.Claims.(*SEClaims)
	if !ok {
		return errors.New("invalid claims type")
	}

	// Validate required fields per RFC 8417
	if claims.Issuer == "" {
		return errors.New("token missing required 'iss' claim")
	}
	if len(claims.Audience) == 0 {
		return errors.New("token missing required 'aud' claim")
	}
	if claims.IssuedAt == nil {
		return errors.New("token missing required 'iat' claim")
	}
	if claims.JWTID == "" {
		return errors.New("token missing required 'jti' claim")
	}
	if len(claims.Events) == 0 {
		return errors.New("token missing required 'events' claim")
	}

	// Validate expected issuer
	if opts.ExpectedIssuer != "" && claims.Issuer != opts.ExpectedIssuer {
		return fmt.Errorf("issuer mismatch: expected %s, got %s", opts.ExpectedIssuer, claims.Issuer)
	}

	// Validate expected audience
	if opts.ExpectedAudience != "" {
		found := false
		for _, aud := range claims.Audience {
			if aud == opts.ExpectedAudience {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("audience mismatch: expected %s", opts.ExpectedAudience)
		}
	}

	return nil
}
