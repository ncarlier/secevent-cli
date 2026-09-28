package token

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// EncodeOptions configures token encoding.
type EncodeOptions struct {
	Algorithm string
	KeyID     string
	Issuer    string
	Audience  string
	Subject   string
	Txn       string
}

// Encode creates and signs a new JWT token (Legacy wrapper)
func Encode(payloadPath, privateKeyPath string, opts *EncodeOptions) (string, error) {
	var payloadData []byte
	var err error

	if payloadPath == "-" || payloadPath == "" {
		payloadData, err = os.ReadFile("/dev/stdin")
	} else {
		payloadData, err = os.ReadFile(payloadPath) // #nosec G304
	}
	if err != nil {
		return "", fmt.Errorf("failed to read payload: %w", err)
	}

	var events map[string]interface{}
	if err := json.Unmarshal(payloadData, &events); err != nil {
		return "", fmt.Errorf("failed to parse payload JSON: %w", err)
	}

	keyData, err := os.ReadFile(privateKeyPath) // #nosec G304
	if err != nil {
		return "", fmt.Errorf("failed to read private key: %w", err)
	}

	privateKey, err := ParsePrivateKey(keyData)
	if err != nil {
		return "", fmt.Errorf("failed to parse private key: %w", err)
	}

	return EncodeWithKey(events, privateKey, opts)
}

// EncodeWithKey creates and signs a new JWT token using a pre-parsed private key
func EncodeWithKey(events map[string]interface{}, privateKey interface{}, opts *EncodeOptions) (string, error) {
	// Check if the payload already has standard JWT fields or if it's just events
	claims := &SEClaims{
		Events: make(map[string]interface{}),
	}

	// If the payload has an "events" field, it's a complete payload
	if eventsField, ok := events["events"]; ok {
		claims.Events = eventsField.(map[string]interface{})

		// Extract other fields
		if iss, ok := events["iss"].(string); ok {
			claims.Issuer = iss
		}
		if aud, ok := events["aud"]; ok {
			switch v := aud.(type) {
			case string:
				claims.Audience = jwt.ClaimStrings{v}
			case []interface{}:
				for _, a := range v {
					if s, ok := a.(string); ok {
						claims.Audience = append(claims.Audience, s)
					}
				}
			}
		}
		if iat, ok := events["iat"].(float64); ok {
			claims.IssuedAt = jwt.NewNumericDate(time.Unix(int64(iat), 0))
		}
		if sub, ok := events["sub"].(string); ok {
			claims.Subject = sub
		}
		if jti, ok := events["jti"].(string); ok {
			claims.JWTID = jti
		}
		if subID, ok := events["sub_id"].(map[string]interface{}); ok {
			claims.SubID = subID
		}
		if txn, ok := events["txn"].(string); ok {
			claims.Txn = txn
		}
	} else {
		// The payload is just the events
		claims.Events = events
	}

	// Override with CLI parameters if provided
	if opts.Issuer != "" {
		claims.Issuer = opts.Issuer
	}
	if opts.Audience != "" {
		claims.Audience = jwt.ClaimStrings{opts.Audience}
	}
	if opts.Subject != "" {
		claims.Subject = opts.Subject
	}
	if opts.Txn != "" {
		claims.Txn = opts.Txn
	}

	// Set default values if not provided
	if claims.IssuedAt == nil {
		claims.IssuedAt = jwt.NewNumericDate(time.Now())
	}
	if claims.JWTID == "" {
		claims.JWTID = fmt.Sprintf("%d", time.Now().UnixNano())
	}

	return SignToken(claims, privateKey, opts.Algorithm, opts.KeyID)
}

// SignToken signs a given SEClaims with a pre-parsed private key
func SignToken(claims *SEClaims, privateKey interface{}, algorithm, keyID string) (string, error) {
	var method jwt.SigningMethod
	switch algorithm {
	case "RS256":
		method = jwt.SigningMethodRS256
	case "RS384":
		method = jwt.SigningMethodRS384
	case "RS512":
		method = jwt.SigningMethodRS512
	case "ES256":
		method = jwt.SigningMethodES256
	case "ES384":
		method = jwt.SigningMethodES384
	case "ES512":
		method = jwt.SigningMethodES512
	default:
		return "", fmt.Errorf("unsupported algorithm: %s", algorithm)
	}

	header := map[string]any{
		"typ": "secevent+jwt",
		"alg": method.Alg(),
	}

	if keyID != "" {
		header["kid"] = keyID
	}

	token := &jwt.Token{
		Header: header,
		Claims: claims,
		Method: method,
	}

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}

	return tokenString, nil
}
