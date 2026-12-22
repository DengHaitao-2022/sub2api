package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/audit"
	"github.com/Wei-Shaw/sub2api/internal/config"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const validSystemOneHandlerBody = `{"model":"jev-latest","state":"sample","questions":{"q":{"type":"noul","instructions":"Evaluate"}}}`

func newSystemOneHandlerContext(body string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/systemone", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	return c, recorder
}

func TestSystemOneRequiresAuthentication(t *testing.T) {
	c, recorder := newSystemOneHandlerContext(validSystemOneHandlerBody)
	(&GatewayHandler{}).SystemOne(c)
	require.Equal(t, http.StatusUnauthorized, recorder.Code)
	require.Contains(t, recorder.Body.String(), "authentication_error")
}

func TestSystemOneRejectsNonTypeSafeGroupBeforeScheduling(t *testing.T) {
	c, recorder := newSystemOneHandlerContext(validSystemOneHandlerBody)
	groupID := int64(3)
	c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 4, UserID: 5, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: service.PlatformOpenAI}})
	c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 5, Concurrency: 1})

	(&GatewayHandler{cfg: &config.Config{Gateway: config.GatewayConfig{MaxBodySize: 1 << 20}}}).SystemOne(c)
	require.Equal(t, http.StatusNotFound, recorder.Code)
	require.Contains(t, recorder.Body.String(), systemOneGroupUnavailableMessage)
}

func TestSystemOneGroupAllowed(t *testing.T) {
	newKey := func(platform string) *service.APIKey {
		groupID := int64(9)
		return &service.APIKey{ID: 4, UserID: 5, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: platform}}
	}
	newContext := func(t *testing.T, resolvedPlatform string) *gin.Context {
		t.Helper()
		c, _ := newSystemOneHandlerContext(validSystemOneHandlerBody)
		if resolvedPlatform != "" {
			c.Request = c.Request.WithContext(service.WithResolvedTargetPlatform(c.Request.Context(), resolvedPlatform))
		}
		return c
	}

	for _, tc := range []struct {
		name             string
		groupPlatform    string
		resolvedPlatform string
		want             bool
	}{
		{name: "typesafe group", groupPlatform: service.PlatformTypeSafe, want: true},
		{name: "ollama cloud group", groupPlatform: service.PlatformOllamaCloud, want: true},
		{name: "openai group", groupPlatform: service.PlatformOpenAI, want: false},
		{name: "composite resolved typesafe", groupPlatform: service.PlatformComposite, resolvedPlatform: service.PlatformTypeSafe, want: true},
		{name: "composite resolved ollama cloud", groupPlatform: service.PlatformComposite, resolvedPlatform: service.PlatformOllamaCloud, want: true},
		{name: "composite resolved openai", groupPlatform: service.PlatformComposite, resolvedPlatform: service.PlatformOpenAI, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newContext(t, tc.resolvedPlatform)
			require.Equal(t, tc.want, systemOneGroupAllowed(c, newKey(tc.groupPlatform), "clef-2"))
		})
	}
}

func newTypeSafeGroupContext(t *testing.T, path, body, groupPlatform string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	c, recorder := newSystemOneHandlerContext(body)
	c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	groupID := int64(9)
	c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 4, UserID: 5, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: groupPlatform}})
	c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 5, Concurrency: 1})
	return c, recorder
}

func TestRejectSystemOneOnlyPlatform(t *testing.T) {
	write := func(c *gin.Context, status int, errType, message string) {
		c.JSON(status, gin.H{"type": errType, "message": message})
	}

	c, recorder := newTypeSafeGroupContext(t, "/v1/messages", `{}`, service.PlatformTypeSafe)
	require.True(t, rejectSystemOneOnlyPlatform(c, mustAPIKey(t, c), write))
	require.Equal(t, http.StatusNotFound, recorder.Code)
	require.Contains(t, recorder.Body.String(), systemOneOnlyPlatformMessage)

	c, _ = newTypeSafeGroupContext(t, "/v1/messages", `{}`, service.PlatformComposite)
	require.False(t, rejectSystemOneOnlyPlatform(c, mustAPIKey(t, c), write))
	c.Request = c.Request.WithContext(service.WithResolvedTargetPlatform(c.Request.Context(), service.PlatformTypeSafe))
	require.True(t, rejectSystemOneOnlyPlatform(c, mustAPIKey(t, c), write))

	c, _ = newTypeSafeGroupContext(t, "/v1/messages", `{}`, service.PlatformAnthropic)
	require.False(t, rejectSystemOneOnlyPlatform(c, mustAPIKey(t, c), write))

	c, _ = newTypeSafeGroupContext(t, "/antigravity/v1/messages", `{}`, service.PlatformTypeSafe)
	c.Set(string(middleware2.ContextKeyForcePlatform), service.PlatformAntigravity)
	require.False(t, rejectSystemOneOnlyPlatform(c, mustAPIKey(t, c), write))
}

func mustAPIKey(t *testing.T, c *gin.Context) *service.APIKey {
	t.Helper()
	apiKey, ok := middleware2.GetAPIKeyFromContext(c)
	require.True(t, ok)
	return apiKey
}

func TestTypeSafeGroupsRejectNonSystemOneProtocolsBeforeScheduling(t *testing.T) {
	h := &GatewayHandler{
		cfg:            &config.Config{Gateway: config.GatewayConfig{MaxBodySize: 1 << 20}},
		gatewayService: &service.GatewayService{},
	}
	for _, tc := range []struct {
		name    string
		path    string
		body    string
		handler func(*gin.Context)
	}{
		{"messages", "/v1/messages", `{"model":"jev-latest","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`, h.Messages},
		{"count_tokens", "/v1/messages/count_tokens", `{"model":"jev-latest","messages":[{"role":"user","content":"hi"}]}`, h.CountTokens},
		{"chat_completions", "/v1/chat/completions", `{"model":"jev-latest","messages":[{"role":"user","content":"hi"}]}`, h.ChatCompletions},
		{"responses", "/v1/responses", `{"model":"jev-latest","input":"hi"}`, h.Responses},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, recorder := newTypeSafeGroupContext(t, tc.path, tc.body, service.PlatformTypeSafe)
			tc.handler(c)
			require.Equal(t, http.StatusNotFound, recorder.Code, recorder.Body.String())
			require.Contains(t, recorder.Body.String(), systemOneOnlyPlatformMessage)
		})
	}
}

func TestSystemOneGatewayAuditCapturesConsumedInputBeforeRejection(t *testing.T) {
	dir := t.TempDir()
	cfg := config.GatewayAuditConfig{
		Enabled: true, InputCaptureMode: "full", OutputCaptureMode: "preview",
		FileEnabled: true, FilePath: filepath.Join(dir, "audit.jsonl"), SampleRate: 1,
		IncludePaths:      []string{EndpointSystemOne},
		MaxInputBodyBytes: 4096, MaxOutputBodyBytes: 4096, MaxStringValueBytes: 1024,
		MaxArrayItems: 10, MaxObjectDepth: 10,
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		template, _ := newTypeSafeGroupContext(t, EndpointSystemOne, validSystemOneHandlerBody, service.PlatformOpenAI)
		key, _ := middleware2.GetAPIKeyFromContext(template)
		subject, _ := middleware2.GetAuthSubjectFromContext(template)
		c.Set(string(middleware2.ContextKeyAPIKey), key)
		c.Set(string(middleware2.ContextKeyUser), subject)
		c.Next()
	})
	router.Use(audit.GatewayAuditMiddleware(cfg))
	h := &GatewayHandler{cfg: &config.Config{Gateway: config.GatewayConfig{MaxBodySize: 1 << 20}}}
	router.POST(EndpointSystemOne, h.SystemOne)
	request := httptest.NewRequest(http.MethodPost, EndpointSystemOne, strings.NewReader(validSystemOneHandlerBody))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusNotFound, recorder.Code, recorder.Body.String())
	require.Contains(t, recorder.Body.String(), systemOneGroupUnavailableMessage)
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	data, err := os.ReadFile(files[0])
	require.NoError(t, err)
	var event audit.Event
	require.NoError(t, json.Unmarshal(data, &event))
	require.Equal(t, EndpointSystemOne, event.Path)
	require.Equal(t, "jev-latest", event.Model)
	require.Equal(t, http.StatusNotFound, event.StatusCode)
	require.NotNil(t, event.Input)
	require.Equal(t, int64(len(validSystemOneHandlerBody)), event.Input.SizeBytes)
	body, err := json.Marshal(event.Input.Body)
	require.NoError(t, err)
	require.JSONEq(t, validSystemOneHandlerBody, string(body))
}
