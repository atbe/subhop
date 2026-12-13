package claude

import (
	"strings"

	"github.com/atbe/subhop/internal/store"
)

// OutgoingClass classifies the live credentials found before switching away.
type OutgoingClass string

const (
	ClassAbsent        OutgoingClass = "absent"
	ClassWiped         OutgoingClass = "wiped"
	ClassCorrupt       OutgoingClass = "corrupt"
	ClassOwnBytes      OutgoingClass = "own-bytes"
	ClassOwnFamily     OutgoingClass = "own-family"
	ClassOwnRotated    OutgoingClass = "own-rotated"
	ClassStaleAncestor OutgoingClass = "stale-ancestor"
	ClassForeign       OutgoingClass = "foreign"
	ClassUnverified    OutgoingClass = "unverified"
)

// ProfileProof binds a pre-lock /api/oauth/profile identity lookup to the exact
// SHA-256 hash of the live credential bytes inspected before acquiring locks.
type ProfileProof struct {
	RawCredHash      string
	AccountUUID      string
	OrganizationUUID string
	Email            string
}

// OutgoingClassification describes how live credentials relate to the outgoing slot.
type OutgoingClassification struct {
	Class          OutgoingClass
	MatchedOtherID string
	Reason         string
}

// SafeToCapture reports whether live credentials are proven to belong to the
// outgoing slot and safe to persist back into that slot's vault snapshot.
func (c OutgoingClassification) SafeToCapture() bool {
	return c.Class == ClassOwnBytes || c.Class == ClassOwnFamily || c.Class == ClassOwnRotated
}

// ClassifyOutgoing determines whether the live credentials read inside the Claude
// lock triad belong to outgoing, are wiped, or are foreign/unverified.
//
// Security invariant: preLockProof is honored ONLY when its RawCredHash matches
// live.RawCredHash byte-for-byte. If live credentials changed between pre-lock
// lookup and lock acquisition, preLockProof is discarded and classification relies
// solely on embedded claudeAiOauth identity or refresh-token lineage.
func ClassifyOutgoing(
	live *LiveCredentials,
	outgoing *store.AccountRecord,
	outgoingSnap *Snapshot,
	allAccounts []store.AccountRecord,
	preLockProof *ProfileProof,
) OutgoingClassification {
	if live == nil || !live.Found {
		return OutgoingClassification{Class: ClassAbsent, Reason: "no live credentials present"}
	}
	if live.Corrupt {
		return OutgoingClassification{Class: ClassCorrupt, Reason: "live credentials file is corrupt"}
	}
	if live.IsWiped() {
		return OutgoingClassification{Class: ClassWiped, Reason: "live credentials have empty accessToken and refreshToken"}
	}

	// Validate pre-lock profile proof against exact live bytes read inside the lock.
	var validProof *ProfileProof
	if preLockProof != nil && preLockProof.RawCredHash != "" && preLockProof.RawCredHash == live.RawCredHash {
		validProof = preLockProof
	}

	// Check if live credentials match a DIFFERENT known account first.
	if outgoing != nil {
		if otherID := matchDifferentAccount(live, outgoing.ID, allAccounts, validProof); otherID != "" {
			return OutgoingClassification{
				Class:          ClassForeign,
				MatchedOtherID: otherID,
				Reason:         "live credentials belong to another registered account",
			}
		}
	}

	if outgoing == nil {
		if otherID := matchDifferentAccount(live, "", allAccounts, validProof); otherID != "" {
			return OutgoingClassification{
				Class:          ClassForeign,
				MatchedOtherID: otherID,
				Reason:         "live credentials match an existing registered account",
			}
		}
		return OutgoingClassification{Class: ClassUnverified, Reason: "no outgoing account record"}
	}

	// 1. Exact current token or API-key fingerprint match.
	if live.Fingerprint != "" && outgoing.Fingerprint != "" && live.Fingerprint == outgoing.Fingerprint {
		return OutgoingClassification{Class: ClassOwnBytes, Reason: "exact credential fingerprint match"}
	}

	// API-key credentials never rotate in place and never match OAuth slots.
	outgoingIsAPIKey := strings.EqualFold(outgoing.AuthMethod, AuthMethodAPIKey) || (outgoingSnap != nil && outgoingSnap.IsAPIKeyMode())
	if live.IsAPIKeyMode() || outgoingIsAPIKey {
		return OutgoingClassification{Class: ClassForeign, Reason: "live credential differs from outgoing API-key or auth mode"}
	}

	// 2. Reject known spent/ancestor refresh-token hashes BEFORE identity checks
	// so a stale live token carrying the same accountUuid can never regress a
	// newer successor already persisted in the vault.
	if outgoingSnap != nil && live.Fingerprint != "" && outgoingSnap.IsSpentAncestor(live.Fingerprint) {
		return OutgoingClassification{
			Class:  ClassStaleAncestor,
			Reason: "live credential matches a known spent ancestor token; refusing to overwrite newer vault successor",
		}
	}

	// 3. Embedded claudeAiOauth identity proof (accountUuid / organizationUuid).
	embSub := strings.TrimSpace(live.OAuth.AccountUUID)
	embOrg := strings.TrimSpace(live.OAuth.OrganizationUUID)
	if embSub != "" {
		if outgoing.Subject != "" && embSub != outgoing.Subject {
			return OutgoingClassification{Class: ClassForeign, Reason: "embedded accountUuid differs from outgoing slot"}
		}
		if outgoing.OrgID != "" && embOrg != "" && embOrg != outgoing.OrgID {
			return OutgoingClassification{Class: ClassForeign, Reason: "embedded organizationUuid differs from outgoing slot"}
		}
		if outgoing.Subject != "" && embSub == outgoing.Subject {
			return OutgoingClassification{Class: ClassOwnFamily, Reason: "embedded accountUuid matches outgoing slot"}
		}
	}

	// 4. Fingerprint-bound pre-lock /api/oauth/profile proof.
	if validProof != nil {
		if validProof.AccountUUID != "" && outgoing.Subject != "" {
			if validProof.AccountUUID == outgoing.Subject {
				if outgoing.OrgID == "" || validProof.OrganizationUUID == "" || validProof.OrganizationUUID == outgoing.OrgID {
					return OutgoingClassification{Class: ClassOwnRotated, Reason: "fingerprint-bound profile proof matches outgoing accountUuid"}
				}
				return OutgoingClassification{Class: ClassForeign, Reason: "profile proof organizationUuid differs from outgoing slot"}
			}
			return OutgoingClassification{Class: ClassForeign, Reason: "profile proof accountUuid differs from outgoing slot"}
		}
		if validProof.Email != "" && outgoing.Email != "" {
			if strings.EqualFold(validProof.Email, outgoing.Email) {
				return OutgoingClassification{Class: ClassOwnRotated, Reason: "fingerprint-bound profile proof matches outgoing email"}
			}
			return OutgoingClassification{Class: ClassForeign, Reason: "profile proof email differs from outgoing slot"}
		}
	}

	// 5. Fallback: if embedded email exists directly inside claudeAiOauth (not just .claude.json),
	// check for mismatch so foreign creds are caught explicitly.
	if embEmail := strings.TrimSpace(live.OAuth.EmailAddress); embEmail != "" && outgoing.Email != "" {
		if strings.EqualFold(embEmail, outgoing.Email) {
			return OutgoingClassification{Class: ClassOwnFamily, Reason: "embedded email matches outgoing slot"}
		}
		return OutgoingClassification{Class: ClassForeign, Reason: "embedded email differs from outgoing slot"}
	}

	return OutgoingClassification{Class: ClassUnverified, Reason: "cannot prove live credential ownership for outgoing slot"}
}

func matchDifferentAccount(live *LiveCredentials, excludeID string, accounts []store.AccountRecord, proof *ProfileProof) string {
	embSub := ""
	embOrg := ""
	if !live.IsAPIKeyMode() {
		embSub = strings.TrimSpace(live.OAuth.AccountUUID)
		embOrg = strings.TrimSpace(live.OAuth.OrganizationUUID)
	}
	for _, a := range accounts {
		if a.ID == excludeID {
			continue
		}
		if live.Fingerprint != "" && a.Fingerprint != "" && live.Fingerprint == a.Fingerprint {
			return a.ID
		}
		if live.IsAPIKeyMode() || strings.EqualFold(a.AuthMethod, AuthMethodAPIKey) {
			continue
		}
		if embSub != "" && a.Subject != "" && embSub == a.Subject {
			if a.OrgID == "" || embOrg == "" || a.OrgID == embOrg {
				return a.ID
			}
		}
		if proof != nil && proof.AccountUUID != "" && a.Subject != "" && proof.AccountUUID == a.Subject {
			if a.OrgID == "" || proof.OrganizationUUID == "" || a.OrgID == proof.OrganizationUUID {
				return a.ID
			}
		}
	}
	return ""
}
