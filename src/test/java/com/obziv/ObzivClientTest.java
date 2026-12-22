package com.obziv;

import java.util.*;

public final class ObzivClientTest {
    public static void main(String[] args) {
        List<String[]> sent = new ArrayList<>();
        ObzivClient client = new ObzivClient("obz_test_java", "https://ingest.obziv.com", "java-orders", "production", false);
        client.setTestTransport((path, body) -> sent.add(new String[]{path, body}));

        // 1. /health ignored
        client.traceHttpRequest("GET", "/health", Map.of(), "127.0.0.1", () -> 200);
        client.flushSync();
        if (!sent.isEmpty()) throw new AssertionError("Expected /health to be ignored");

        // 2. HTTP + nested DB + payload & query redaction + public IP preference
        int status = client.traceHttpRequest(
            "POST",
            "/api/orders?page=1&token=leak_me",
            Map.of(
                "X-Real-IP", "10.0.0.5",
                "X-Forwarded-For", "10.0.0.2, 159.195.42.80",
                "User-Agent", "java-test-agent"
            ),
            "127.0.0.1",
            "{\"sku\":\"OBZ-JV\",\"password\":\"secret_pw\",\"api_key\":\"sk_java_999\"}",
            () -> "{\"ok\":true,\"token\":\"resp_secret_123\"}",
            () -> {
                client.traceDb("sqlite", "SELECT * FROM java_orders", () -> 1);
                return 201;
            }
        );
        if (status != 201) throw new AssertionError("Expected 201");
        client.flushSync();
        if (sent.size() != 1) throw new AssertionError("Expected 1 trace batch");
        String ingestPath = sent.get(0)[0];
        String ingestBody = sent.get(0)[1];
        if (!"/api/v1/telemetry/ingest".equals(ingestPath)) throw new AssertionError("Wrong ingest path: " + ingestPath);
        if (!ingestBody.contains("159.195.42.80")) throw new AssertionError("Expected public client IP");
        if (ingestBody.contains("secret_pw") || ingestBody.contains("sk_java_999") || ingestBody.contains("resp_secret_123") || ingestBody.contains("leak_me")) {
            throw new AssertionError("Secret leaked in telemetry payload: " + ingestBody);
        }

        // 3. Worker job + external + metrics/logs endpoints
        client.observeJob("CRON sync_java_orders", Map.of("cycle", 1), () ->
            client.traceExternal("GET", "https://httpbin.org/get?api_key=leak_ext", () -> 200)
        );
        client.flushSync();
        client.recordMetric("java.orders.count", 5, "orders", "gauge");
        client.recordLog("INFO", "Java SDK test log");

        if (sent.size() != 4) throw new AssertionError("Expected 4 requests, got " + sent.size());
        if (sent.get(1)[1].contains("leak_ext")) throw new AssertionError("External URL query secret leaked");
        if (!"/api/v1/telemetry/metrics".equals(sent.get(2)[0])) throw new AssertionError("Wrong metrics path: " + sent.get(2)[0]);
        if (!"/api/v1/telemetry/logs".equals(sent.get(3)[0])) throw new AssertionError("Wrong logs path: " + sent.get(3)[0]);

        System.out.println("Java SDK tests passed (3 test groups, 0 failures)");
    }
}
