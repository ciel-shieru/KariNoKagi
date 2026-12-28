package notifier

import "testing"

func TestValidateResumeGatewayURL_NoDowngrade(t *testing.T) {
	t.Parallel()

	if got := validateResumeGatewayURL("wss://gateway.discord.gg/?v=10&encoding=json", "wss://gateway-us-east1-b.discord.gg"); got != "wss://gateway-us-east1-b.discord.gg" {
		t.Fatalf("expected valid wss resume URL, got %q", got)
	}
	if got := validateResumeGatewayURL("wss://gateway.discord.gg/?v=10&encoding=json", "ws://evil.example.com/gateway"); got != "" {
		t.Fatalf("SECURITY VIOLATION: allowed cleartext ws:// downgrade from wss://: %q", got)
	}
	if got := validateResumeGatewayURL("ws://127.0.0.1:9999/gateway", "ws://127.0.0.1:9999/gateway"); got != "ws://127.0.0.1:9999/gateway" {
		t.Fatalf("expected local test ws:// resume URL to be permitted when initial was ws://, got %q", got)
	}
	if got := validateResumeGatewayURL("wss://gateway.discord.gg", "https://not-websocket.example.com"); got != "" {
		t.Fatalf("expected non-ws scheme rejected, got %q", got)
	}
}
