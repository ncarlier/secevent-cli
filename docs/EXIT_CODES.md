# Exit Codes Reference

The secevent CLI uses the following exit codes as specified in the README:

| Exit Code | Constant | Description |
|-----------|----------|-------------|
| 0 | ExitSuccess | Command completed successfully |
| 1 | ExitGeneralError | General/unspecified error occurred |
| 2 | ExitInvalidArgs | Invalid command line arguments provided |
| 3 | ExitInvalidToken | Token format is invalid or malformed |
| 4 | ExitSignatureFailed | Token signature verification failed |
| 5 | ExitValidationFailed | Token validation failed (missing required claims, etc.) |
| 6 | ExitFileNotFound | Specified file (key or payload) not found |
| 7 | ExitKeyFormatError | Private or public key format is invalid |

## Usage Examples

### Success Case
```bash
./secevent decode <valid-token>
echo $?  # Returns 0
```

### Invalid Token Format
```bash
./secevent decode "invalid.token"
echo $?  # Returns 3
```

### File Not Found
```bash
./secevent validate -k nonexistent.pem <token>
echo $?  # Returns 6
```

### Signature Verification Failed
```bash
./secevent validate -k wrong-public-key.pem <token>
echo $?  # Returns 4
```

### Validation Failed
```bash
# Token missing required claims
./secevent validate -k public-key.pem <token-without-required-claims>
echo $?  # Returns 5
```

## Shell Scripting

These exit codes make secevent CLI suitable for use in shell scripts:

```bash
#!/bin/bash

if ./secevent validate -k public-key.pem "$TOKEN"; then
    echo "Token is valid, proceeding..."
else
    case $? in
        3) echo "ERROR: Invalid token format" ;;
        4) echo "ERROR: Signature verification failed" ;;
        5) echo "ERROR: Token validation failed" ;;
        6) echo "ERROR: Key file not found" ;;
        *) echo "ERROR: Unknown error" ;;
    esac
    exit 1
fi
```
