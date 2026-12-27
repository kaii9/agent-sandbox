package telemetry

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

func TestTraceParentPropagationKeepsTraceID(t *testing.T) {
	provider := sdktrace.NewTracerProvider()
	defer provider.Shutdown(context.Background())
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	defer otel.SetTracerProvider(prev)

	ctx, parent := Start(context.Background(), "session.create")
	raw := TraceParent(ctx)
	if raw == "" {
		t.Fatal("empty traceparent")
	}
	childCtx, child := Start(Extract(context.Background(), raw), "node.allocate")
	defer child.End()
	defer parent.End()

	origSC := trace.SpanContextFromContext(ctx)
	nextSC := trace.SpanContextFromContext(childCtx)
	if nextSC.TraceID() != origSC.TraceID() || nextSC.SpanID() == origSC.SpanID() {
		t.Fatalf("broken trace parentage: %v -> %v", origSC, nextSC)
	}
}

func TestInitExportsOTLPWithInstanceIdentity(t *testing.T) {
	for _, configured := range []string{"cp-node-a", ""} {
		t.Run("instance="+configured, func(t *testing.T) {
			requests := make(chan *collector.ExportTraceServiceRequest, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/traces" {
					http.Error(w, "unexpected path", http.StatusNotFound)
					return
				}
				data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				req := new(collector.ExportTraceServiceRequest)
				if err != nil || proto.Unmarshal(data, req) != nil {
					http.Error(w, "invalid OTLP", http.StatusBadRequest)
					return
				}
				requests <- req
				w.Header().Set("Content-Type", "application/x-protobuf")
			}))
			defer server.Close()

			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
			t.Setenv("SANDBOX_INSTANCE_ID", configured)
			prev := otel.GetTracerProvider()
			defer otel.SetTracerProvider(prev)

			shutdown, err := Init("agent-sandbox-control-plane")
			if err != nil {
				t.Fatal(err)
			}
			_, span := Start(context.Background(), "export-check")
			span.End()
			shutdown()

			select {
			case req := <-requests:
				if len(req.ResourceSpans) != 1 {
					t.Fatalf("resource span count = %d", len(req.ResourceSpans))
				}
				rs := req.ResourceSpans[0]
				attrs := map[string]string{}
				for _, a := range rs.Resource.Attributes {
					attrs[a.Key] = a.Value.GetStringValue()
				}
				want := configured
				if want == "" {
					want, err = os.Hostname()
					if err != nil {
						t.Fatal(err)
					}
				}
				if attrs["service.name"] != "agent-sandbox-control-plane" || attrs["service.instance.id"] != want {
					t.Fatalf("exported resource = %v, want instance=%s", attrs, want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for OTLP export")
			}
		})
	}
}

type traceInspectServer struct {
	sandboxv1.UnimplementedSandboxNodeServiceServer
	observedTraceIDs chan trace.TraceID
	observedSessions chan string
}

func (s *traceInspectServer) DestroySandbox(ctx context.Context, _ *sandboxv1.DestroyRequest) (*sandboxv1.DestroyResponse, error) {
	s.observedTraceIDs <- trace.SpanContextFromContext(ctx).TraceID()
	s.observedSessions <- SessionID(ctx)
	return &sandboxv1.DestroyResponse{Destroyed: true}, nil
}

func (s *traceInspectServer) Heartbeat(stream grpc.BidiStreamingServer[sandboxv1.NodeHeartbeat, sandboxv1.NodeDirective]) error {
	s.observedTraceIDs <- trace.SpanContextFromContext(stream.Context()).TraceID()
	s.observedSessions <- SessionID(stream.Context())
	if _, err := stream.Recv(); err != nil {
		return err
	}
	return stream.Send(&sandboxv1.NodeDirective{DirectiveId: "ok"})
}

func TestGRPCUnaryAndStreamTracePropagation(t *testing.T) {
	provider := sdktrace.NewTracerProvider()
	defer provider.Shutdown(context.Background())
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	defer otel.SetTracerProvider(prev)

	srvImpl := &traceInspectServer{
		observedTraceIDs: make(chan trace.TraceID, 4),
		observedSessions: make(chan string, 4),
	}
	server := grpc.NewServer(
		grpc.UnaryInterceptor(ServerUnary),
		grpc.StreamInterceptor(ServerStream),
	)
	sandboxv1.RegisterSandboxNodeServiceServer(server, srvImpl)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { server.Stop(); _ = ln.Close() })

	conn, err := grpc.NewClient(
		ln.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(ClientUnary),
		grpc.WithStreamInterceptor(ClientStream),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := sandboxv1.NewSandboxNodeServiceClient(conn)

	// Unary propagation
	ctx, rootSpan := Start(WithSessionID(context.Background(), "sess-42"), "root")
	defer rootSpan.End()
	rootTraceID := trace.SpanContextFromContext(ctx).TraceID()

	if _, err := client.DestroySandbox(ctx, &sandboxv1.DestroyRequest{SessionId: "sess-42"}); err != nil {
		t.Fatal(err)
	}
	if got := <-srvImpl.observedTraceIDs; got != rootTraceID {
		t.Fatalf("unary trace ID = %s, want %s", got, rootTraceID)
	}
	if got := <-srvImpl.observedSessions; got != "sess-42" {
		t.Fatalf("unary session ID = %q, want sess-42", got)
	}

	// Stream propagation
	stream, err := client.Heartbeat(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&sandboxv1.NodeHeartbeat{NodeId: "node-a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	_ = stream.CloseSend()
	if got := <-srvImpl.observedTraceIDs; got != rootTraceID {
		t.Fatalf("stream trace ID = %s, want %s", got, rootTraceID)
	}
	if got := <-srvImpl.observedSessions; got != "sess-42" {
		t.Fatalf("stream session ID = %q, want sess-42", got)
	}
}
