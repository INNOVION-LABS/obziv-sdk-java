<p align="center">
  <a href="https://obziv.com">
    <img src="https://raw.githubusercontent.com/INNOVION-LABS/obziv-sdk-java/main/.github/assets/banner.svg" alt="Obziv Java SDK" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-java/releases"><img src="https://img.shields.io/github/v/release/INNOVION-LABS/obziv-sdk-java?style=flat-square&color=D8CBB3&labelColor=1E1E1C" alt="Release" /></a>
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-java/actions/workflows/publish.yml"><img src="https://img.shields.io/github/actions/workflow/status/INNOVION-LABS/obziv-sdk-java/publish.yml?style=flat-square&label=CI&labelColor=1E1E1C" alt="CI" /></a>
  <a href="https://docs.obziv.com/sdks/java"><img src="https://img.shields.io/badge/docs-docs.obziv.com-D8CBB3?style=flat-square&labelColor=1E1E1C" alt="Docs" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-48C78E?style=flat-square&labelColor=1E1E1C" alt="MIT License" /></a>
</p>

Official zero-dependency Java 17+ SDK for [Obziv](https://obziv.com): Spring Boot, Jakarta Servlet, Quarkus, Micronaut, and standard library HTTP tracing, JDBC / database spans, outbound HTTP calls, background workers, metrics, logs, and exact caller `file_path:line_number` attribution.

## Features

- **Distributed Tracing & W3C `traceparent`**: Automatic end-to-end trace propagation across HTTP servers, outbound requests, and background workers.
- **Exact Source Attribution**: Captures caller `file_path:line_number` and local source context (`+/-5` lines) on database, HTTP, and error spans so issues jump straight to the offending line.
- **Automatic PII & Secret Redaction**: Strips passwords, API keys, bearer tokens, cookies, and sensitive query parameters before leaving your service.
- **Non-Blocking Async Batching**: Bounded in-memory queue with background flushing and graceful shutdown so telemetry never slows down user requests.
- **Zero-Config Production Defaults**: Defaults to `https://ingest.obziv.com` and reads `OBZIV_API_KEY`, `OBZIV_SERVICE_NAME`, and `OBZIV_ENVIRONMENT` from environment variables.

## Prerequisites: Get Your API Key

Before installing, you need an Obziv project API key (`OBZIV_API_KEY`):

1. Create a free account at [obziv.com/register](https://obziv.com/register) (or sign in at [obziv.com/login](https://obziv.com/login)).
2. Create a project inside your workspace.
3. Open **Project -> API Keys & Ingestion** and generate an API key (`obz_live_...`).
4. Set `OBZIV_API_KEY` in your environment before starting your app.

## Installation

Download the `v0.1.1` release or build directly from source (zero third-party runtime dependencies):

```bash
git clone --branch v0.1.1 https://github.com/INNOVION-LABS/obziv-sdk-java.git
cd obziv-sdk-java
mvn package
```

Maven coordinates (once published to Maven Central):

```xml
<dependency>
  <groupId>com.obziv</groupId>
  <artifactId>obziv-sdk-java</artifactId>
  <version>0.1.1</version>
</dependency>
```

## Quickstart

```java
import com.obziv.ObzivClient;
import java.util.Map;

ObzivClient obziv = ObzivClient.init(
    System.getenv("OBZIV_API_KEY"),
    System.getenv("OBZIV_INGEST_URL"),
    "orders-java",
    "production"
);

// Trace a database query with automatic caller stack attribution
Order order = obziv.traceDb("postgresql", "SELECT * FROM orders WHERE id = ?", () ->
    orderRepository.findById(orderId)
);

// Trace an outbound HTTP request
String receipt = obziv.traceExternal("POST", "https://api.stripe.com/v1/charges", () ->
    paymentGateway.charge(order)
);

// Background job & custom metrics
obziv.observeJob("ReconcileLedgerJob", Map.of("queue", "finance"), () -> {
    ledgerService.reconcile();
    return null;
});
obziv.recordMetric("orders.total_usd", 49.0, "usd", "counter");
```

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OBZIV_API_KEY` | Yes | - | Project API key (`obz_live_...`) from your Obziv dashboard |
| `OBZIV_SERVICE_NAME` | No | App default | Logical service name displayed in Obziv |
| `OBZIV_ENVIRONMENT` | No | `production` | Environment name (`production`, `staging`, `development`) |
| `OBZIV_INGEST_URL` | No | `https://ingest.obziv.com` | Collector endpoint URL |

## Documentation & Support

- Full SDK reference: [docs.obziv.com/sdks/java](https://docs.obziv.com/sdks/java)
- Issues & feature requests: [GitHub Issues](https://github.com/INNOVION-LABS/obziv-sdk-java/issues)
- Security disclosures: `security@obziv.com`

## License

MIT License. See [LICENSE](LICENSE) for details.
