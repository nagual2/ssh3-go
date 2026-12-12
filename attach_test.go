// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package ssh3

// The unit tests of the re-dial attach verdict (the C wave 21, the canon
// app/ssh3_client.c s3_cli_attach_state and app/ssh3_server.c): the
// tri-state carried on the conversation, the wire value parser and the
// header decision of the token-carrying 200.

import "testing"

func TestSessionAttachedDefaultsToUnknown(t *testing.T) {
	c := &Conversation{}
	if c.SessionAttached() != SessionAttachUnknown {
		t.Fatalf("a conversation without the field must ride unknown, got %d", c.SessionAttached())
	}
}

func TestParseSessionAttached(t *testing.T) {
	if got := parseSessionAttached("1"); got != SessionAttachYes {
		t.Fatalf("\"1\" must ride the attached verdict, got %d", got)
	}
	if got := parseSessionAttached("0"); got != SessionAttachNo {
		t.Fatalf("\"0\" must ride the fresh-session verdict, got %d", got)
	}
	// the C parser: any value but the one-byte '1' reads as the fresh verdict
	if got := parseSessionAttached("garbage"); got != SessionAttachNo {
		t.Fatalf("a foreign value must read as the fresh verdict, got %d", got)
	}
}

func TestSessionAttachHeaderDecision(t *testing.T) {
	// no hook installed: the answer keeps the old wire shape
	if _, ok := SessionAttachHeader(nil, "user", "token"); ok {
		t.Fatalf("a server without the hook must not carry the field")
	}
	// a tokenless dial (the foreign and the previous-release clients):
	// the old wire shape rides
	hook := func(username, token string) bool { return token == "parked" }
	if _, ok := SessionAttachHeader(hook, "user", ""); ok {
		t.Fatalf("a tokenless dial must not carry the field")
	}
	// the parked session of the token was found: the attached verdict
	if v, ok := SessionAttachHeader(hook, "user", "parked"); !ok || v != "1" {
		t.Fatalf("the attached verdict must ride \"1\" (ok=%t, v=%q)", ok, v)
	}
	// no parked session under the token: the fresh-session verdict
	if v, ok := SessionAttachHeader(hook, "user", "fresh"); !ok || v != "0" {
		t.Fatalf("the fresh verdict must ride \"0\" (ok=%t, v=%q)", ok, v)
	}
}
