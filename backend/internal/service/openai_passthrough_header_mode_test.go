package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
)

func TestOpenAIPassthroughBlockedRequestHeader(t *testing.T) {
	blocked := []string{
		"connection", "transfer-encoding", "keep-alive", "proxy-connection",
		"upgrade", "te", "trailer",
		"authorization", "x-api-key", "x-goog-api-key", "cookie", "proxy-authorization",
		"accept-encoding", "host", "content-length",
		"x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-host", "x-forwarded-proto",
	}
	for _, k := range blocked {
		if !isOpenAIPassthroughBlockedRequestHeader(k) {
			t.Errorf("%q 应被黑名单拦截", k)
		}
	}

	// Codex 直连会带、但旧白名单会丢弃的头，denylist 模式下必须放行。
	allowed := []string{
		"session-id", "thread-id", "x-client-request-id",
		"x-codex-window-id", "x-codex-turn-metadata", "x-codex-beta-features",
		"x-codex-installation-id", "x-codex-turn-state",
		"x-openai-internal-codex-responses-lite",
		"user-agent", "originator", "accept", "content-type", "conversation_id",
	}
	for _, k := range allowed {
		if isOpenAIPassthroughBlockedRequestHeader(k) {
			t.Errorf("%q 应在 denylist 模式下放行", k)
		}
	}
}

func TestOpenAIPassthroughConnectionHeaders(t *testing.T) {
	h := http.Header{
		"Connection": {"keep-alive, X-Hop-Secret", " X-Codex-Turn-Metadata , "},
		"connection": {"X-Other-Hop"},
	}
	blocked := openAIPassthroughConnectionHeaders(h)
	for _, name := range []string{"keep-alive", "x-hop-secret", "x-codex-turn-metadata", "x-other-hop"} {
		if !blocked[name] {
			t.Errorf("Connection token %q was not excluded", name)
		}
	}
	if blocked["x-client-request-id"] || blocked[""] {
		t.Fatal("Connection token filtering must not exclude unrelated or empty names")
	}
	if len(openAIPassthroughConnectionHeaders(nil)) != 0 {
		t.Fatal("nil headers must produce no connection exclusions")
	}
}

func TestOpenAIPassthroughBuildersStripConnectionHeaders(t *testing.T) {
	for _, mode := range []string{"allowlist", "denylist"} {
		for _, images := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/responses", true: "/images"}[images], func(t *testing.T) {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
				c.Request.Header.Set("Connection", "X-Hop-Secret, X-Codex-Turn-Metadata")
				c.Request.Header.Set("X-Hop-Secret", "never-forward")
				c.Request.Header.Set("X-Codex-Turn-Metadata", "never-forward")
				c.Request.Header.Set("X-Client-Request-Id", "keep-me")
				c.Request.Header.Set("Authorization", "Bearer inbound-secret")
				s := &OpenAIGatewayService{cfg: &config.Config{Gateway: config.GatewayConfig{OpenAIPassthroughHeaderMode: mode}}}
				account := &Account{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
				var req *http.Request
				var err error
				if images {
					req, err = s.buildOpenAIImagesRequest(context.Background(), c, account, []byte(`{"model":"gpt-image-1"}`), "application/json", "upstream-secret", openAIImagesGenerationsEndpoint)
				} else {
					req, err = s.buildUpstreamRequestOpenAIPassthrough(context.Background(), c, account, []byte(`{"model":"gpt-5.4","input":"hi"}`), "upstream-secret")
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"Connection", "X-Hop-Secret", "X-Codex-Turn-Metadata"} {
					if req.Header.Get(name) != "" {
						t.Errorf("%s must not reach upstream", name)
					}
				}
				if req.Header.Get("Authorization") != "Bearer upstream-secret" {
					t.Fatal("upstream authentication must be preserved without inbound credentials")
				}
				if mode == "denylist" && req.Header.Get("X-Client-Request-Id") != "keep-me" {
					t.Fatal("unrelated client headers must survive denylist forwarding")
				}
			})
		}
	}
}

func TestOpenAIPassthroughDenylistModeDefault(t *testing.T) {
	var nilService *OpenAIGatewayService
	if nilService.isOpenAIPassthroughDenylistMode(context.Background()) {
		t.Fatal("nil service 不应报告 denylist 模式")
	}
}
