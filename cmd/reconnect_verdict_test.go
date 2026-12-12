// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package cmd

// The unit tests of the reconnect verdict gate (the C wave 21, the canon
// app/ssh3_client.c): a re-dial after a lost session rides into the same
// session or closes the connection — the fresh answer
// (x-ssh3-session-attached: 0) opens only with --reconnect-new-session,
// the absent field of the foreign and the previous-release servers keeps
// the previous shape.

import (
	"testing"

	ssh3 "github.com/francoismichel/ssh3"
)

func TestReconnectVerdictGate(t *testing.T) {
	if reconnectVerdictOpens(ssh3.SessionAttachNo, false) {
		t.Fatalf("the fresh re-dial without --reconnect-new-session must refuse")
	}
	if !reconnectVerdictOpens(ssh3.SessionAttachNo, true) {
		t.Fatalf("--reconnect-new-session must allow the fresh session")
	}
	if !reconnectVerdictOpens(ssh3.SessionAttachYes, false) {
		t.Fatalf("the attached re-dial must ride")
	}
	if !reconnectVerdictOpens(ssh3.SessionAttachUnknown, false) {
		t.Fatalf("the absent field (the foreign and the previous-release servers) must keep the previous shape")
	}
}

func TestReconnectSessionGoneLine(t *testing.T) {
	if reconnectSessionGoneLine == "" {
		t.Fatalf("the verdict error line must be non-empty")
	}
}
