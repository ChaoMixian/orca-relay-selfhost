package edgeapp

// Port of cloud/apps/relay-edge/src/admin-jti.ts.

import "encoding/json"

const (
	ADMIN_JTI_KEY      = "adminJtis"
	ADMIN_JTI_SLACK_MS = 60_000
	ADMIN_JTI_MAX      = 512
)

// SeenJtis maps a token id to the millisecond until which it is remembered.
type SeenJtis map[string]int64

// JtiAdmission is the result of admitting one token id.
type JtiAdmission struct {
	Outcome string
	Seen    SeenJtis
}

func admitJti(stored SeenJtis, guard *AdminReplayGuard, now int64) JtiAdmission {
	seen := SeenJtis{}
	for jti, until := range stored {
		if until > now {
			seen[jti] = until
		}
	}
	if _, exists := seen[guard.Jti]; exists {
		return JtiAdmission{Outcome: "replay", Seen: seen}
	}
	if len(seen) >= ADMIN_JTI_MAX {
		return JtiAdmission{Outcome: "jti_full", Seen: seen}
	}
	seen[guard.Jti] = guard.ExpiresAt + ADMIN_JTI_SLACK_MS
	return JtiAdmission{Outcome: "fresh", Seen: seen}
}

func decodeSeenJtis(raw string) SeenJtis {
	if raw == "" {
		return nil
	}
	var seen SeenJtis
	if err := json.Unmarshal([]byte(raw), &seen); err != nil {
		return nil
	}
	return seen
}
