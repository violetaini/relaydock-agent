package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/xrpc"
	xrouter "github.com/xtls/xray-core/app/router"
	routercommand "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type recordingRoutingClient struct {
	routercommand.RoutingServiceClient
	request *routercommand.AddRuleRequest
	err     error
}

func (c *recordingRoutingClient) AddRule(_ context.Context, request *routercommand.AddRuleRequest, _ ...grpc.CallOption) (*routercommand.AddRuleResponse, error) {
	c.request = request
	if c.err != nil {
		return nil, c.err
	}
	return &routercommand.AddRuleResponse{}, nil
}

func TestApplyRoutingRulesHotReplacesRuntimeRules(t *testing.T) {
	client := &recordingRoutingClient{}
	routing := map[string]interface{}{
		"domainStrategy": "AsIs",
		"rules": []interface{}{
			map[string]interface{}{
				"type":        "field",
				"domain":      []interface{}{"example.com"},
				"outboundTag": "direct",
			},
		},
	}

	if err := applyRoutingRulesHot(context.Background(), client, routing); err != nil {
		t.Fatalf("apply hot routing: %v", err)
	}
	if client.request == nil || client.request.Config == nil {
		t.Fatal("RoutingService.AddRule did not receive a built router config")
	}
	if client.request.ShouldAppend {
		t.Fatal("hot routing must replace the active rule set, not append to it")
	}
}

func TestApplyRoutingRulesHotReturnsRuntimeError(t *testing.T) {
	client := &recordingRoutingClient{err: errors.New("routing service unavailable")}
	err := applyRoutingRulesHot(context.Background(), client, map[string]interface{}{"rules": []interface{}{}})
	if err == nil {
		t.Fatal("expected RoutingService error")
	}
}

func useStoppedXrayConfig(t *testing.T, config map[string]interface{}) (*ManageHandler, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	originalPaths := constants.DefaultXrayConfigPaths
	constants.DefaultXrayConfigPaths = []string{path}
	t.Cleanup(func() { constants.DefaultXrayConfigPaths = originalPaths })
	handler := NewManageHandler("test-token", "command", "false")
	handler.SetXrayMode("embedded")
	handler.xrayStatusResolver = func() *ServiceStatus {
		return &ServiceStatus{Installed: true, Running: false}
	}
	return handler, path
}

func TestSetHotPersistsStoppedXrayWithoutStartingIt(t *testing.T) {
	handler, configPath := useStoppedXrayConfig(t, map[string]interface{}{
		"inbounds": []interface{}{},
		"routing":  map[string]interface{}{"rules": []interface{}{}},
	})
	invalid := httptest.NewRecorder()
	handler.manageRouting(invalid, httptest.NewRequest(http.MethodPost, "/api/child/routing",
		strings.NewReader(`{"action":"set_hot","routing":{"rules":[{"type":"field","outboundTag":"IPv4"}]}}`)))
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "routing rule #1 is missing match conditions") {
		t.Fatalf("outbound-only rule returned %d: %s", invalid.Code, invalid.Body.String())
	}
	original, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(original), "IPv4") {
		t.Fatalf("invalid rule was persisted: %s", original)
	}
	body := `{"action":"set_hot","routing":{"rules":[{"type":"field","domain":["example.com"],"outboundTag":"direct"}]}}`
	request := httptest.NewRequest(http.MethodPost, "/api/child/routing", strings.NewReader(body))
	response := httptest.NewRecorder()

	handler.manageRouting(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"runtime_applied":false`) {
		t.Fatalf("expected deferred runtime response, got %s", response.Body.String())
	}
	if handler.embeddedXray != nil {
		t.Fatal("stopped Xray was started by a hot routing update")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "example.com") {
		t.Fatalf("routing was not persisted: %s", data)
	}
}

func TestApplyRoutingRulesHotRejectsEmptyMatchBeforeRuntimeUpdate(t *testing.T) {
	client := &recordingRoutingClient{}
	rule := map[string]interface{}{"type": "field", "outboundTag": "IPv4"}
	routing := map[string]interface{}{"rules": []interface{}{rule}}
	if err := applyRoutingRulesHot(context.Background(), client, routing); !errors.Is(err, errRoutingNoMatch) || client.request != nil {
		t.Fatalf("invalid rule touched runtime or returned wrong error: %v", err)
	}
	rule["network"] = "tcp,udp"
	if err := applyRoutingRulesHot(context.Background(), client, routing); err != nil || client.request == nil {
		t.Fatalf("TCP and UDP fallback did not reach runtime: %v", err)
	}
}

func TestBatchRoutingPersistsStoppedXrayWithoutRestart(t *testing.T) {
	handler, _ := useStoppedXrayConfig(t, map[string]interface{}{
		"inbounds": []interface{}{},
		"routing": map[string]interface{}{
			"rules": []interface{}{map[string]interface{}{
				"type":        "field",
				"marktag":     "managed-route",
				"user":        []interface{}{"admin"},
				"outboundTag": "proxy-out",
			}},
		},
	})
	body := `{"routing_user_additions":[{"marktag":"managed-route","user_email":"alice"}]}`
	request := httptest.NewRequest(http.MethodPost, "/api/child/batch-apply", strings.NewReader(body))
	request.Header.Set(constants.HeaderUserAgent, constants.AgentUserAgent)
	request.Header.Set(constants.HeaderAuthorization, constants.BearerPrefix+"test-token")
	response := httptest.NewRecorder()

	handler.HandleBatchApply(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "runtime apply deferred") {
		t.Fatalf("expected deferred runtime response, got %s", response.Body.String())
	}
	if handler.embeddedXray != nil {
		t.Fatal("stopped Xray was started by a batch routing update")
	}
}

func TestEnsureAPIRoutingServiceAndUnavailableError(t *testing.T) {
	if !isRoutingServiceUnavailableError(status.Error(codes.Unimplemented, "unknown service xray.app.router.command.RoutingService")) {
		t.Fatal("expected gRPC Unimplemented error to be treated as unavailable RoutingService")
	}
	if !isRoutingServiceUnavailableError(errors.New("replace runtime routing rules: rpc error: code = Unimplemented desc = unknown service xray.app.router.command.RoutingService")) {
		t.Fatal("expected wrapped string Unimplemented error to be treated as unavailable RoutingService")
	}
	if isRoutingServiceUnavailableError(errors.New("invalid matcher")) {
		t.Fatal("unexpected match for unrelated error")
	}

	cfg := map[string]interface{}{
		"api": map[string]interface{}{
			"tag":      "api",
			"services": []interface{}{"HandlerService", "LoggerService", "StatsService"},
		},
	}
	if !ensureAPIRoutingService(cfg) {
		t.Fatal("expected ensureAPIRoutingService to add missing RoutingService")
	}
	if ensureAPIRoutingService(cfg) {
		t.Fatal("expected ensureAPIRoutingService to be idempotent when already present")
	}
	services := cfg["api"].(map[string]interface{})["services"].([]interface{})
	if len(services) != 4 || services[3] != "RoutingService" {
		t.Fatalf("unexpected api.services: %#v", services)
	}
}

type agentRecordingRoutingServer struct {
	routercommand.UnimplementedRoutingServiceServer
	requests []*routercommand.AddRuleRequest
}

func (s *agentRecordingRoutingServer) AddRule(_ context.Context, request *routercommand.AddRuleRequest) (*routercommand.AddRuleResponse, error) {
	s.requests = append(s.requests, request)
	return &routercommand.AddRuleResponse{}, nil
}

func makeAgentSyntheticDomains(prefix string, count int) []*geodata.DomainRule {
	out := make([]*geodata.DomainRule, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, &geodata.DomainRule{
			Value: &geodata.DomainRule_Custom{
				Custom: &geodata.Domain{
					Type:  geodata.Domain_Domain,
					Value: fmt.Sprintf("%s-%06d.example.com", prefix, i),
				},
			},
		})
	}
	return out
}

func TestAgentApplyBuiltRoutingConfigHotChunksOver4MiBServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Default grpc.NewServer() uses the same 4 MiB MaxRecvMsgSize as Xray's commander.
	grpcServer := grpc.NewServer()
	srv := &agentRecordingRoutingServer{}
	routercommand.RegisterRoutingServiceServer(grpcServer, srv)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = listener.Close()
	})

	clients, err := xrpc.New(context.Background(), "127.0.0.1", uint16(listener.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatalf("dial grpc test server: %v", err)
	}
	t.Cleanup(func() { _ = clients.Connection.Close() })

	built := &xrouter.Config{
		DomainStrategy: xrouter.Config_IpIfNonMatch,
		Rule: []*xrouter.RoutingRule{
			{TargetTag: &xrouter.RoutingRule_Tag{Tag: "direct"}, Domain: makeAgentSyntheticDomains("multi-a", 75000)},
			{TargetTag: &xrouter.RoutingRule_Tag{Tag: "direct"}, Domain: makeAgentSyntheticDomains("multi-b", 75000)},
			{TargetTag: &xrouter.RoutingRule_Tag{Tag: "proxy"}, Domain: makeAgentSyntheticDomains("single-big", 140000)},
		},
	}
	if size := proto.Size(built); size <= 7*1024*1024 {
		t.Fatalf("expected > 7 MiB routing payload, got %d", size)
	}

	if err := applyBuiltRoutingConfigHot(context.Background(), clients.Routing, built, defaultXrayRoutingAddRuleMaxBytes); err != nil {
		t.Fatalf("hot apply over default 4 MiB gRPC server failed: %v", err)
	}
	if len(srv.requests) < 3 {
		t.Fatalf("expected chunked AddRule calls, got %d", len(srv.requests))
	}
	totalDomains := 0
	for i, req := range srv.requests {
		if i == 0 && req.ShouldAppend {
			t.Fatal("batch 0 must replace runtime rules")
		}
		if i > 0 && !req.ShouldAppend {
			t.Fatalf("batch %d must append", i)
		}
		if proto.Size(req) > defaultXrayRoutingAddRuleMaxBytes {
			t.Fatalf("batch %d exceeded max size: %d", i, proto.Size(req))
		}
		inst, err := req.Config.GetInstance()
		if err != nil {
			t.Fatalf("unmarshal batch %d: %v", i, err)
		}
		for _, r := range inst.(*xrouter.Config).Rule {
			totalDomains += len(r.Domain)
		}
	}
	if totalDomains != 290000 {
		t.Fatalf("expected 290000 domains across batches, got %d", totalDomains)
	}
}

