# `plan.json` Schema Reference

> **Generated directly from `rail schema` (`./bin/rail schema`) — never hand-edited.**
> This file is the authoritative reference for the strict `plan.json` contract
> (schema draft 2020-12, `additionalProperties: false`). For the full contract
> rationale and SQLite state schema, see `docs/plan.md` Section 5.

## Canonical JSON Schema

```json
{
  "$id": "https://rail.local/schemas/plan.v1.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "description": "Strict coarse-grained execution contract for rail.",
  "properties": {
    "base_commit": {
      "description": "Full 40-character lowercase Git commit SHA.",
      "pattern": "^[0-9a-f]{40}$",
      "type": "string"
    },
    "context": {
      "items": {
        "additionalProperties": false,
        "properties": {
          "source": {
            "minLength": 1,
            "type": "string"
          },
          "statement": {
            "minLength": 1,
            "type": "string"
          }
        },
        "required": [
          "statement",
          "source"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "goal": {
      "minLength": 1,
      "type": "string"
    },
    "request_id": {
      "maxLength": 128,
      "minLength": 1,
      "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
      "type": "string"
    },
    "schema_version": {
      "const": 1,
      "description": "Must be 1.",
      "type": "integer"
    },
    "steps": {
      "items": {
        "additionalProperties": false,
        "properties": {
          "env": {
            "additionalProperties": {
              "type": "string"
            },
            "propertyNames": {
              "pattern": "^[A-Za-z_][A-Za-z0-9_]*$"
            },
            "type": "object"
          },
          "id": {
            "maxLength": 64,
            "minLength": 1,
            "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
            "type": "string"
          },
          "interfaces": {
            "items": {
              "minLength": 1,
              "type": "string"
            },
            "type": "array"
          },
          "invariants": {
            "items": {
              "minLength": 1,
              "type": "string"
            },
            "type": "array"
          },
          "objective": {
            "minLength": 1,
            "type": "string"
          },
          "oracle_tests": {
            "items": {
              "additionalProperties": false,
              "properties": {
                "content": {
                  "minLength": 1,
                  "type": "string"
                },
                "path": {
                  "minLength": 1,
                  "type": "string"
                }
              },
              "required": [
                "path",
                "content"
              ],
              "type": "object"
            },
            "type": "array"
          },
          "protected_globs": {
            "items": {
              "minLength": 1,
              "type": "string"
            },
            "type": "array",
            "uniqueItems": true
          },
          "regression_cmd": {
            "items": {
              "minLength": 1,
              "type": "string"
            },
            "minItems": 1,
            "type": "array"
          },
          "verify_cmd": {
            "items": {
              "minLength": 1,
              "type": "string"
            },
            "minItems": 1,
            "type": "array"
          },
          "writable_globs": {
            "items": {
              "minLength": 1,
              "type": "string"
            },
            "minItems": 1,
            "type": "array",
            "uniqueItems": true
          }
        },
        "required": [
          "id",
          "objective",
          "interfaces",
          "invariants",
          "writable_globs",
          "verify_cmd"
        ],
        "type": "object"
      },
      "minItems": 1,
      "type": "array"
    }
  },
  "required": [
    "schema_version",
    "request_id",
    "base_commit",
    "goal",
    "steps"
  ],
  "title": "rail plan.json v1",
  "type": "object"
}
```

## Minimal Valid Example `plan.json`

This example matches `docs/plan.md` Section 5 (with a concrete 40-character
lowercase Git commit SHA) and is verified to pass `plan.ParseAndValidate`.

```json
{
  "schema_version": 1,
  "request_id": "req_20261230_auth_01",
  "base_commit": "0123456789abcdef0123456789abcdef01234567",
  "goal": "Add JWT bearer middleware with 30s clock-skew tolerance.",
  "context": [
    { "statement": "HTTP router mounts middleware in internal/http/server.go:42", "source": "internal/http/server.go:42" }
  ],
  "steps": [
    {
      "id": "jwt-middleware",
      "objective": "Implement Bearer JWT verification middleware with 30s clock-skew tolerance and wire it to /api/v1 routes.",
      "interfaces": [
        "func NewAuthMiddleware(pubKey ed25519.PublicKey, skew time.Duration) func(http.Handler) http.Handler"
      ],
      "invariants": [
        "Reject alg=none and missing Authorization header with HTTP 401 JSON error.",
        "Tokens expired within <= 30s skew succeed; > 30s fail."
      ],
      "writable_globs": ["internal/auth/**", "internal/http/server.go"],
      "protected_globs": ["**/*_test.go"],
      "verify_cmd": ["go", "test", "-count=1", "./internal/auth/...", "./internal/http/..."],
      "regression_cmd": ["go", "test", "-count=1", "./..."],
      "env": {
        "GOPROXY": "off",
        "GOCACHE": "$RAIL_CACHE/gocache"
      },
      "oracle_tests": [
        { "path": "internal/auth/skew_oracle_test.go", "content": "package auth\n\nfunc TestSkewOracle() {}\n" }
      ]
    }
  ]
}
```
