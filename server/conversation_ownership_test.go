package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

// TestConversationOwnershipHandlers drives the chat-thread HTTP handlers with an
// authenticated actor: the list and token summaries are owner scoped, every
// route resolving a conversation by id refuses foreign threads (403), the
// batch delete gate refuses mixed batches, creation stamps the caller as owner
// and the side-question parent check applies the same rule.
func TestConversationOwnershipHandlers(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.CreateAgent("mainagent", "Main", "ownership test")

	var convIDs []int64
	t.Cleanup(func() {
		for _, id := range convIDs {
			_ = pg.DeleteConversation(id)
		}
	})
	newConv := func(owner string) *pgdb.Conversation {
		t.Helper()
		c, err := pg.CreateConversation("mainagent", "own-conv", nil, owner)
		if err != nil {
			t.Fatalf("CreateConversation: %v", err)
		}
		convIDs = append(convIDs, c.ID)
		return c
	}
	aliceConv := newConv("alice")
	bobConv := newConv("bob")
	legacyConv := newConv("")

	asAlice := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "alice", pgdb.RoleOperator)
	}
	asAdmin := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "root", pgdb.RoleAdmin)
	}

	// List scoping.
	type convListResp struct {
		Conversations []struct {
			ID            int64  `json:"id"`
			OwnerUsername string `json:"owner_username"`
		} `json:"conversations"`
	}
	var listResp convListResp
	seenIDs := func(resp convListResp) map[int64]bool {
		out := map[int64]bool{}
		for _, c := range resp.Conversations {
			out[c.ID] = true
		}
		return out
	}
	rec := httptest.NewRecorder()
	s.pgListConversations(rec, asAlice(http.MethodGet, "/api/conversations", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice list: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	aliceList := seenIDs(listResp)
	if !aliceList[aliceConv.ID] || aliceList[bobConv.ID] || aliceList[legacyConv.ID] {
		t.Fatalf("alice conversation list = %v", aliceList)
	}
	rec = httptest.NewRecorder()
	s.pgListConversations(rec, asAdmin(http.MethodGet, "/api/conversations", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin list: status=%d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	adminList := seenIDs(listResp)
	if !adminList[aliceConv.ID] || !adminList[bobConv.ID] || !adminList[legacyConv.ID] {
		t.Fatalf("admin conversation list = %v", adminList)
	}

	// Creation stamps the caller as owner.
	rec = httptest.NewRecorder()
	s.pgCreateConversation(rec, asAlice(http.MethodPost, "/api/conversations", `{"agent_key":"mainagent"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice create: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID            int64  `json:"id"`
		OwnerUsername string `json:"owner_username"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.OwnerUsername != "alice" {
		t.Fatalf("created conversation owner = %q, want alice", created.OwnerUsername)
	}
	convIDs = append(convIDs, created.ID)

	// Every id-resolved route refuses foreign conversations.
	denied := []struct {
		name   string
		call   func(http.ResponseWriter, *http.Request)
		id     int64
		method string
		target string
		body   string
	}{
		{"rename", s.pgRenameConversation, bobConv.ID, http.MethodPatch, "/api/conversations/" + itoa(bobConv.ID), `{"title":"x"}`},
		{"profile", s.pgUpdateConversation, bobConv.ID, http.MethodPatch, "/api/conversations/" + itoa(bobConv.ID) + "/profile", `{"llm_profile_id":null}`},
		{"messages", s.pgConversationMessages, bobConv.ID, http.MethodGet, "/api/conversations/" + itoa(bobConv.ID) + "/messages", ""},
		{"msg detail", s.pgConversationMsgDetail, bobConv.ID, http.MethodGet, "/api/conversations/" + itoa(bobConv.ID) + "/messages/1", ""},
		{"stop", s.pgStopConversation, bobConv.ID, http.MethodPost, "/api/conversations/" + itoa(bobConv.ID) + "/stop", ""},
		{"send", s.pgSendConversationMessage, bobConv.ID, http.MethodPost, "/api/conversations/" + itoa(bobConv.ID) + "/messages", `{"message":"hi"}`},
		{"delete", s.pgDeleteConversation, bobConv.ID, http.MethodDelete, "/api/conversations/" + itoa(bobConv.ID), ""},
	}
	for _, tc := range denied {
		rec = httptest.NewRecorder()
		tc.call(rec, findingsTestPathID(asAlice(tc.method, tc.target, tc.body), tc.id))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s foreign: status=%d want 403 body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
	if c, err := pg.GetConversation(bobConv.ID); err != nil || c == nil {
		t.Fatalf("foreign delete removed the conversation: %+v,%v", c, err)
	}
	rec = httptest.NewRecorder()
	s.pgConversationMessages(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/conversations/"+itoa(aliceConv.ID)+"/messages", ""), aliceConv.ID))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice messages own: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Batch delete: a foreign id refuses the whole batch.
	rec = httptest.NewRecorder()
	s.pgDeleteConversationsBatch(rec, asAlice(http.MethodPost, "/api/conversations/delete/batch",
		`{"ids":[`+itoa(aliceConv.ID)+`,`+itoa(bobConv.ID)+`]}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mixed batch: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.pgDeleteConversationsBatch(rec, asAlice(http.MethodPost, "/api/conversations/delete/batch",
		`{"ids":[`+itoa(aliceConv.ID)+`]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("own batch: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if c, err := pg.GetConversation(aliceConv.ID); err != nil || c != nil {
		t.Fatalf("own batch left the conversation: %+v,%v", c, err)
	}

	// Token summaries are owner scoped.
	bobTokens, legacyTokens := 5, 9
	if _, err := pg.AppendConvActivity(bobConv.ID, pgdb.Activity{Worker: "mainagent", Kind: "result", Summary: "done", InputTokens: &bobTokens}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.AppendConvActivity(legacyConv.ID, pgdb.Activity{Worker: "mainagent", Kind: "result", Summary: "done", InputTokens: &legacyTokens}); err != nil {
		t.Fatal(err)
	}
	type tokenRow struct {
		ConversationID int64 `json:"conversation_id"`
		InputTokens    int   `json:"input_tokens"`
	}
	var aliceTokens, adminTokens []tokenRow
	rec = httptest.NewRecorder()
	s.conversationTokens(rec, asAlice(http.MethodGet, "/api/tokens/conversations", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice tokens: status=%d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &aliceTokens); err != nil {
		t.Fatal(err)
	}
	sawBob, sawLegacy := false, false
	for _, row := range aliceTokens {
		sawBob = sawBob || row.ConversationID == bobConv.ID
		sawLegacy = sawLegacy || row.ConversationID == legacyConv.ID
	}
	// aliceConv was deleted by the batch above; only bob/legacy must be absent.
	if sawBob || sawLegacy {
		t.Fatalf("alice token summaries leaked: bob=%v legacy=%v", sawBob, sawLegacy)
	}
	rec = httptest.NewRecorder()
	s.conversationTokens(rec, asAdmin(http.MethodGet, "/api/tokens/conversations", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin tokens: status=%d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &adminTokens); err != nil {
		t.Fatal(err)
	}
	sawBob, sawLegacy = false, false
	for _, row := range adminTokens {
		sawBob = sawBob || row.ConversationID == bobConv.ID
		sawLegacy = sawLegacy || row.ConversationID == legacyConv.ID
	}
	if !sawBob || !sawLegacy {
		t.Fatalf("admin token summaries: bob=%v legacy=%v", sawBob, sawLegacy)
	}

	// Side-question parent check applies the same ownership rule.
	s.side = &sideQuestionState{}
	rec = httptest.NewRecorder()
	if _, ok := s.sideParent(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/conversations/"+itoa(bobConv.ID)+"/side-questions", ""), bobConv.ID), "conversation"); ok {
		t.Fatalf("sideParent foreign conversation allowed: status=%d", rec.Code)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sideParent foreign conversation: status=%d want 403", rec.Code)
	}
}
