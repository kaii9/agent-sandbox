package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const tracerName = "agent-sandbox"

var propagator = propagation.TraceContext{}

// Init installs an OpenTelemetry TracerProvider with W3C TraceContext propagation
// and optional OTLP/HTTP export when OTEL_EXPORTER_OTLP_ENDPOINT is configured.
func Init(service string) (func(), error) {
	instance := os.Getenv("SANDBOX_INSTANCE_ID")
	if instance == "" {
		var err error
		instance, err = os.Hostname()
		if err != nil {
			return nil, err
		}
	}
	options := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(resource.NewSchemaless(
			attribute.String("service.name", service),
			attribute.String("service.instance.id", instance),
		)),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())),
	}
	if endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); endpoint != "" {
		exporter, err := otlptracehttp.New(context.Background(), otlptracehttp.WithEndpointURL(endpoint))
		if err != nil {
			return nil, err
		}
		options = append(options, sdktrace.WithBatcher(exporter))
	}
	provider := sdktrace.NewTracerProvider(options...)
	otel.SetTracerProvider(provider)
	otel.SetTextMapPropagator(propagator)
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := provider.Shutdown(ctx); err != nil {
			slog.Warn("trace flush failed", "error", err)
		}
	}, nil
}

// TraceParent serializes the W3C traceparent header from ctx.
func TraceParent(ctx context.Context) string {
	carrier := propagation.MapCarrier{}
	propagator.Inject(ctx, carrier)
	return carrier["traceparent"]
}

// Extract attaches a serialized W3C traceparent onto ctx.
func Extract(ctx context.Context, parent string) context.Context {
	return propagator.Extract(ctx, propagation.MapCarrier{"traceparent": parent})
}

// Start begins a new span on the global agent-sandbox tracer.
func Start(ctx context.Context, name string, options ...trace.SpanStartOption) (context.Context, trace.Span) {
	return otel.Tracer(tracerName).Start(ctx, name, options...)
}

// HTTP extracts incoming W3C trace context and wraps HTTP requests in a server span.
func HTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := propagator.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx, span := Start(ctx, "HTTP "+r.Method, trace.WithSpanKind(trace.SpanKindServer))
		defer span.End()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ClientUnary propagates trace context and sandbox metadata on unary gRPC calls.
func ClientUnary(ctx context.Context, method string, req, reply any, conn *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	ctx, span := Start(ctx, method, trace.WithSpanKind(trace.SpanKindClient))
	defer span.End()
	ctx = injectOutgoingMetadata(ctx)
	err := invoke(ctx, method, req, reply, conn, opts...)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "RPC failed")
	}
	return err
}

// ServerUnary extracts incoming trace context and sandbox metadata for unary gRPC handlers.
func ServerUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	ctx = extractIncomingMetadata(ctx)
	ctx, span := Start(ctx, info.FullMethod, trace.WithSpanKind(trace.SpanKindServer))
	defer span.End()
	annotateSpanFromIncoming(ctx, span)
	result, err := next(ctx, req)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "RPC failed")
	}
	return result, err
}

// ClientStream propagates trace context and sandbox metadata on streaming gRPC calls.
func ClientStream(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	ctx, span := Start(ctx, method, trace.WithSpanKind(trace.SpanKindClient))
	ctx = injectOutgoingMetadata(ctx)
	stream, err := streamer(ctx, desc, cc, method, opts...)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "RPC stream open failed")
		span.End()
		return nil, err
	}
	return &tracedClientStream{ClientStream: stream, span: span}, nil
}

type tracedClientStream struct {
	grpc.ClientStream
	span trace.Span
}

func (s *tracedClientStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	if err != nil {
		s.span.End()
	}
	return err
}

// ServerStream extracts incoming trace context for streaming gRPC handlers.
func ServerStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx := extractIncomingMetadata(ss.Context())
	ctx, span := Start(ctx, info.FullMethod, trace.WithSpanKind(trace.SpanKindServer))
	defer span.End()
	annotateSpanFromIncoming(ctx, span)
	wrapped := &tracedServerStream{ServerStream: ss, ctx: ctx}
	err := handler(srv, wrapped)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "RPC stream failed")
	}
	return err
}

type tracedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *tracedServerStream) Context() context.Context {
	return s.ctx
}

func injectOutgoingMetadata(ctx context.Context) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx)
	md = md.Copy()
	carrier := propagation.MapCarrier{}
	propagator.Inject(ctx, carrier)
	for k, v := range carrier {
		md.Set(k, v)
	}
	if id := SessionID(ctx); id != "" {
		md.Set("session-id", id)
	}
	if id := ExecID(ctx); id != "" {
		md.Set("exec-id", id)
	}
	return metadata.NewOutgoingContext(ctx, md)
}

func extractIncomingMetadata(ctx context.Context) context.Context {
	md, _ := metadata.FromIncomingContext(ctx)
	if parent := md.Get("traceparent"); len(parent) > 0 {
		ctx = Extract(ctx, parent[0])
	}
	if sid := md.Get("session-id"); len(sid) > 0 {
		ctx = WithSessionID(ctx, sid[0])
	}
	if eid := md.Get("exec-id"); len(eid) > 0 {
		ctx = WithExecID(ctx, eid[0])
	}
	return ctx
}

func annotateSpanFromIncoming(ctx context.Context, span trace.Span) {
	if sid := SessionID(ctx); sid != "" {
		span.SetAttributes(attribute.String("sandbox.session_id", sid))
	}
	if eid := ExecID(ctx); eid != "" {
		span.SetAttributes(attribute.String("sandbox.exec_id", eid))
	}
}

type sessionKey struct{}
type execKey struct{}

func WithSessionID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, sessionKey{}, id)
}

func SessionID(ctx context.Context) string {
	id, _ := ctx.Value(sessionKey{}).(string)
	return id
}

func WithExecID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, execKey{}, id)
}

func ExecID(ctx context.Context) string {
	id, _ := ctx.Value(execKey{}).(string)
	return id
}
