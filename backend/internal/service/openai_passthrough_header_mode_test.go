package service

import (
	"context"
	"testing"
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

func TestOpenAIPassthroughDenylistModeDefault(t *testing.T) {
	var nilService *OpenAIGatewayService
	if nilService.isOpenAIPassthroughDenylistMode(context.Background()) {
		t.Fatal("nil service 不应报告 denylist 模式")
	}
}
