package assignment

// Port of cloud/apps/relay/src/assignment/assignment-lease.ts.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// AssignmentLeaseAudience is the lease audience.
	AssignmentLeaseAudience = "orca-relay-cell"
	maxLeaseLength          = 4 * 1024
)

// AssignmentLeaseKeyID names the signing key.
func AssignmentLeaseKeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return "k1-" + hex.EncodeToString(sum[:])[:8]
}

// AssignmentLeaseClass classifies an echoed lease.
type AssignmentLeaseClass string

const (
	AssignmentLeaseValid        AssignmentLeaseClass = "valid"
	AssignmentLeaseAbsent       AssignmentLeaseClass = "absent"
	AssignmentLeaseExpired      AssignmentLeaseClass = "expired"
	AssignmentLeaseBadSignature AssignmentLeaseClass = "bad-signature"
	AssignmentLeaseWrongHost    AssignmentLeaseClass = "wrong-host"
	AssignmentLeaseWrongCell    AssignmentLeaseClass = "wrong-cell"
	AssignmentLeaseEpochBehind  AssignmentLeaseClass = "epoch-behind"
	AssignmentLeaseEpochAhead   AssignmentLeaseClass = "epoch-ahead"
)

// AssignmentLeaseInput is classifyAssignmentLease's input.
type AssignmentLeaseInput struct {
	Lease       *string
	Key         []byte
	CellID      string
	UserID      string
	RelayHostID string
	HelloEpoch  int64
}

// ClassifyAssignmentLease classifies the lease a host echoed. Never returns an
// error: every failure is a class.
func ClassifyAssignmentLease(input AssignmentLeaseInput) AssignmentLeaseClass {
	if input.Lease == nil || *input.Lease == "" {
		return AssignmentLeaseAbsent
	}
	if len(*input.Lease) > maxLeaseLength {
		return AssignmentLeaseBadSignature
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}), jwt.WithAudience(AssignmentLeaseAudience))
	claims := jwt.MapClaims{}
	token, err := parser.ParseWithClaims(*input.Lease, claims, func(token *jwt.Token) (any, error) {
		if kid, present := token.Header["kid"]; present {
			kidText, ok := kid.(string)
			if !ok || kidText != AssignmentLeaseKeyID(input.Key) {
				return nil, errors.New("bad_signature")
			}
		}
		return input.Key, nil
	})
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return AssignmentLeaseExpired
		}
		return AssignmentLeaseBadSignature
	}
	if token == nil || !token.Valid {
		return AssignmentLeaseBadSignature
	}
	purpose, ok := claimString(claims, "purpose")
	if !ok || purpose != "cell-assignment" {
		return AssignmentLeaseBadSignature
	}
	sub, ok := claimString(claims, "sub")
	if !ok {
		return AssignmentLeaseBadSignature
	}
	cellID, ok := claimString(claims, "cellId")
	if !ok {
		return AssignmentLeaseBadSignature
	}
	relayHostID, ok := claimString(claims, "relayHostId")
	if !ok {
		return AssignmentLeaseBadSignature
	}
	epoch, ok := claimInteger(claims, "assignmentEpoch")
	if !ok {
		return AssignmentLeaseBadSignature
	}
	if sub != input.UserID || relayHostID != input.RelayHostID {
		return AssignmentLeaseWrongHost
	}
	if cellID != input.CellID {
		return AssignmentLeaseWrongCell
	}
	if epoch < input.HelloEpoch {
		return AssignmentLeaseEpochBehind
	}
	if epoch > input.HelloEpoch {
		return AssignmentLeaseEpochAhead
	}
	return AssignmentLeaseValid
}

func claimString(claims jwt.MapClaims, key string) (string, bool) {
	value, present := claims[key]
	if !present {
		return "", false
	}
	text, ok := value.(string)
	return text, ok
}

func claimInteger(claims jwt.MapClaims, key string) (int64, bool) {
	value, present := claims[key]
	if !present {
		return 0, false
	}
	return integerValue(value)
}

var _ = fmt.Sprintf
