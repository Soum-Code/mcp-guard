"""OpenTelemetry tracing. Traces help operators; the PostgreSQL chain is the audit record."""

import os

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

propagator = TraceContextTextMapPropagator()


def tracer_provider() -> TracerProvider:
    """Export over OTLP when OTEL_EXPORTER_OTLP_ENDPOINT is set, otherwise as one JSON line per span on stdout."""
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        exporter = OTLPSpanExporter()
    else:
        exporter = ConsoleSpanExporter(formatter=lambda span: span.to_json(indent=None) + "\n")
    # ALWAYS_ON, because by default a client could switch its own traces off with a traceparent header.
    provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.create({"service.name": "mcp-guard"}))
    provider.add_span_processor(BatchSpanProcessor(exporter))
    return provider
