# secevent CLI

A POSIX-compliant command-line interface for managing Security Event Tokens (SET) as defined in RFC 8417.

## Overview

`secevent` provides tools to encode, decode, and validate JWT-encoded Security Event Tokens. It supports signing tokens with private keys and verifying token signatures, making it suitable for implementing event-driven security architectures.

## Features

- **Decode SET**: Parse and display JWT-encoded Security Event Tokens
- **Validate SET**: Verify token signatures and validate token structure
- **Encode and sign SET**: Create new Security Event Tokens from JSON event payloads
- **Convert JSONL to SET stream**: Convert a stream of resources (like SCIM provisions) into a stream of signed SETs

## Installation

```sh
# Clone the repository
git clone <repository-url>
cd secevent

# Build
make

# See other available commands
make help
```

## Usage

### Decode a Security Event Token

Decode and display the contents of a JWT-encoded SET:

```sh
secevent decode <token>
# Or from STDIN
echo "<token>" | secevent decode
```

Example:
```sh
secevent decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

### Validate a Security Event Token

Verify the signature and validate the structure of a SET:

```sh
secevent validate --key <public-key-file> <token>
```

Options:
- `--key`, `-k`: Path to public key file (PEM format)
- `--issuer`, `-i`: Expected issuer (optional)
- `--audience`, `-a`: Expected audience (optional)

Example:
```sh
secevent validate -k public-key.pem -i https://issuer.example.com eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
# Or from STDIN
echo "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." | secevent validate -k public-key.pem -i https://issuer.example.com
```

### Encode a Security Event Token

Create a new SET from a JSON event payload:

```sh
secevent encode --payload <event.json> --key <private-key-file>
```

Options:
- `--payload`, `-p`: Path to JSON file containing the event payload (can also read from STDIN)
- `--key`, `-k`: Path to private key file
- `--key-format`: Format of the key file (`pem` or `p12`, default: `pem`)
- `--key-password`: Password for decrypting the key (if required)
- `--key-alias`: Alias of the private key to use (required if p12 contains multiple keys)
- `--algorithm`, `-alg`: Signing algorithm (RS256, RS384, RS512, ES256, ES384, ES512)
- `--issuer`, `-i`: Token issuer
- `--audience`, `-a`: Token audience
- `--subject`, `-s`: Token subject
- `--txn`, `-t`: Token transaction ID

Example:
```sh
secevent encode -p event.json -k private-key.pem -alg RS256 -i https://issuer.example.com
# Or from STDIN
cat event.json | secevent encode -k private-key.pem -alg RS256 -i https://issuer.example.com
# Using a single-key PKCS#12 keystore
secevent encode -p event.json -k cert.p12 --key-format p12 --key-password secret -i https://issuer.example.com
# Using a multi-key PKCS#12 keystore with a specific alias
secevent encode -p event.json -k cert.p12 --key-format p12 --key-password secret --key-alias mykey -i https://issuer.example.com
```

### Event Payload Format

Security Event Tokens must contain an `events` claim with at least one event. Example event payload:

```json
{
  "iss": "https://issuer.example.com",
  "aud": "https://audience.example.com",
  "iat": 1508184845,
  "jti": "756E69717565206964656E746966696572",
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled": {
      "subject": {
        "subject_type": "email",
        "email": "user@example.com"
      },
      "reason": "Account compromised"
    }
  }
}
```

## Key Management

### Generate Keys

Generate RSA key pair:

```sh
openssl genrsa -out private-key.pem 2048
openssl rsa -in private-key.pem -pubout -out public-key.pem
```

## Security Event Token Specification

Security Event Tokens follow RFC 8417 and must include:

- **iss** (Issuer): Identifies the entity that issued the SET
- **aud** (Audience): Identifies the intended recipient(s)
- **iat** (Issued At): Timestamp when the SET was issued
- **jti** (JWT ID): Unique identifier for the SET
- **events**: Object containing one or more security events

## Exit Codes

- `0`: Success
- `1`: General error
- `2`: Invalid arguments
- `3`: Invalid token format
- `4`: Signature verification failed
- `5`: Token validation failed
- `6`: File not found
- `7`: Key format error

## Examples

### Complete Workflow

1. Create an event payload:
```sh
cat > event.json << EOF
{
  "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked": {
    "subject": {
      "subject_type": "iss-sub",
      "iss": "https://issuer.example.com",
      "sub": "user123"
    }
  }
}
EOF
```

2. Encode and sign the token:
```sh
secevent encode -p event.json -k private-key.pem -alg RS256 > token.jwt
```

3. Decode the token:
```sh
cat token.jwt | secevent decode
```

4. Validate the token:
```sh
cat token.jwt | secevent validate -k public-key.pem
```

## References

- [RFC 8417: Security Event Token (SET)](https://tools.ietf.org/html/rfc8417)
- [RFC 7519: JSON Web Token (JWT)](https://tools.ietf.org/html/rfc7519)
- [RFC 7515: JSON Web Signature (JWS)](https://tools.ietf.org/html/rfc7515)
- [OpenID RISC Profile](https://openid.net/specs/openid-risc-profile-specification-1_0.html)

## License

MIT License

