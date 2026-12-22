package com.obziv;

import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-dependency Java 11+ SDK for Obziv observability (Spring Boot, Jakarta Servlet, Quarkus, Micronaut, stdlib HttpServer).
 */
public final class ObzivClient implements AutoCloseable {
    public static final String VERSION = "0.1.0";
    public static final String DEFAULT_INGEST_URL = "https://ingest.obziv.com";

    private static final Set<String> DEFAULT_IGNORE_PATHS = Set.of(
        "/health", "/health/", "/healthz", "/healthz/",
        "/ready", "/ready/", "/livez", "/livez/",
        "/metrics", "/metrics/", "/actuator/health"
    );

    private static final List<String> SENSITIVE_KEYS = List.of(
        "authorization", "api_key", "apikey", "token", "secret", "password", "passwd", "pwd",
        "x-api-key", "cookie", "set-cookie", "credit_card", "card_number", "cvv", "ssn",
        "private_key", "jwt", "session", "bearer", "pin"
    );

    private static final int MAX_PAYLOAD_CHARS = 2000;
    private static final int MAX_BUFFERED_SPANS = 5000;
    private static final int BATCH_FLUSH_THRESHOLD = 50;

    private static final Pattern SENSITIVE_JSON_RE = Pattern.compile(
        "(\"[^\"]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[^\"]*\"\\s*:\\s*)(\"[^\"\\\\]*(?:\\\\.[^\"\\\\]*)*\"|[^,}\\]\\s]+)",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SENSITIVE_KV_RE = Pattern.compile(
        "\\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[a-z0-9_.-]*\\s*[:=]\\s*)([^\\s&;,\"']+)",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SENSITIVE_BEARER_RE = Pattern.compile(
        "\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern JSON_ERR_RE = Pattern.compile(
        "\"(?:error|message|detail)\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\""
    );
    private static final Pattern IPV4_LITERAL = Pattern.compile("^(?:\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern IPV6_LITERAL = Pattern.compile("^[0-9a-fA-F:]+$");

    public static boolean isSensitiveKey(String key) {
        if (key == null) return false;
        String kl = key.toLowerCase(Locale.ROOT);
        for (String sk : SENSITIVE_KEYS) {
            if (kl.contains(sk)) return true;
        }
        return false;
    }

    public static String redactText(String text) {
        if (text == null) return "";
        String out = SENSITIVE_JSON_RE.matcher(text).replaceAll("$1\"***REDACTED***\"");
        out = SENSITIVE_KV_RE.matcher(out).replaceAll("$1***REDACTED***");
        out = SENSITIVE_BEARER_RE.matcher(out).replaceAll("Bearer ***REDACTED***");
        return out;
    }

    public static String sanitizeQueryString(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) return "";
        StringBuilder sb = new StringBuilder();
        String[] parts = rawQuery.split("&");
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) continue;
            if (sb.length() > 0) sb.append("&");
            int eq = part.indexOf('=');
            if (eq < 0) {
                sb.append(part);
            } else {
                String rawKey = part.substring(0, eq);
                String decodedKey;
                try {
                    decodedKey = URLDecoder.decode(rawKey, StandardCharsets.UTF_8);
                } catch (Exception e) {
                    decodedKey = rawKey;
                }
                if (isSensitiveKey(decodedKey)) {
                    sb.append(rawKey).append("=").append(URLEncoder.encode("***REDACTED***", StandardCharsets.UTF_8));
                } else {
                    sb.append(part);
                }
            }
        }
        return sb.toString();
    }

    public static String sanitizeUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) return "";
        try {
            URI u = URI.create(rawUrl.trim());
            if (u.getScheme() == null || u.getHost() == null) {
                return redactText(rawUrl);
            }
            StringBuilder sb = new StringBuilder();
            sb.append(u.getScheme()).append("://").append(u.getHost());
            if (u.getPort() > 0) sb.append(":").append(u.getPort());
            sb.append(u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath());
            if (u.getRawQuery() != null && !u.getRawQuery().isEmpty()) {
                sb.append("?").append(sanitizeQueryString(u.getRawQuery()));
            }
            return sb.toString();
        } catch (Exception e) {
            return redactText(rawUrl);
        }
    }

    private static String extractJsonError(Object raw) {
        if (raw == null) return null;
        if (raw instanceof Map<?, ?> map) {
            for (String k : List.of("error", "message", "detail")) {
                Object v = map.get(k);
                if (v != null && !String.valueOf(v).isBlank()) {
                    String s = String.valueOf(v).trim();
                    return s.length() > 400 ? s.substring(0, 400) : s;
                }
            }
            return null;
        }
        if (raw instanceof String s) {
            Matcher m = JSON_ERR_RE.matcher(s);
            if (m.find()) {
                String msg = m.group(1).replace("\\\"", "\"").trim();
                return msg.length() > 400 ? msg.substring(0, 400) : msg;
            }
        }
        return null;
    }

    public static Object sanitizePayload(Object value) {
        return sanitizePayload(value, 0);
    }

    private static Object sanitizePayload(Object value, int depth) {
        if (value == null) return null;
        if (depth > 8) return "[MaxDepth]";
        if (value instanceof String s) {
            String trimmed = s.trim();
            if (trimmed.isEmpty()) return null;
            String safe = redactText(trimmed);
            return safe.length() > MAX_PAYLOAD_CHARS ? safe.substring(0, MAX_PAYLOAD_CHARS) + "...(truncated)" : safe;
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> cleaned = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String k = String.valueOf(e.getKey());
                cleaned.put(k, isSensitiveKey(k) ? "***REDACTED***" : sanitizePayload(e.getValue(), depth + 1));
            }
            return cleaned;
        }
        if (value instanceof Collection<?> col) {
            List<Object> out = new ArrayList<>();
            int count = 0;
            for (Object item : col) {
                if (count++ >= 20) break;
                out.add(sanitizePayload(item, depth + 1));
            }
            return out;
        }
        return value;
    }

    private static volatile ObzivClient instance;
    private static final ThreadLocal<String> activeTraceId = new ThreadLocal<>();
    private static final ThreadLocal<String> activeSpanId = new ThreadLocal<>();

    private final String apiKey;
    private final String ingestUrl;
    private final String serviceName;
    private final String environment;
    private final HttpClient http;
    private final Map<String, ConcurrentLinkedQueue<Map<String, Object>>> buffer = new ConcurrentHashMap<>();
    private final AtomicInteger bufferedCount = new AtomicInteger(0);
    private final AtomicLong lastIngestErrorMs = new AtomicLong(0);
    private final ScheduledExecutorService flusher;
    private BiConsumer<String, String> testTransport;

    public ObzivClient(String apiKey, String ingestUrl, String serviceName, String environment) {
        this(apiKey, ingestUrl, serviceName, environment, true);
    }

    public ObzivClient(String apiKey, String ingestUrl, String serviceName, String environment, boolean backgroundFlush) {
        this.apiKey = nonBlank(apiKey, System.getenv("OBZIV_API_KEY"), "");
        String url = nonBlank(ingestUrl, System.getenv("OBZIV_INGEST_URL"), DEFAULT_INGEST_URL);
        this.ingestUrl = url.replaceAll("/+$", "");
        this.serviceName = nonBlank(serviceName, System.getenv("OBZIV_SERVICE_NAME"), "java-service");
        this.environment = nonBlank(environment, System.getenv("OBZIV_ENVIRONMENT"), "production");
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        if (backgroundFlush && !this.apiKey.isEmpty()) {
            this.flusher = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "obziv-flusher");
                t.setDaemon(true);
                return t;
            });
            this.flusher.scheduleWithFixedDelay(this::flush, 1500, 1500, TimeUnit.MILLISECONDS);
        } else {
            this.flusher = null;
        }
    }

    public static ObzivClient init(String apiKey, String ingestUrl, String serviceName, String environment) {
        ObzivClient client = new ObzivClient(apiKey, ingestUrl, serviceName, environment, true);
        instance = client;
        Runtime.getRuntime().addShutdownHook(new Thread(client::flushSync));
        return client;
    }

    public static ObzivClient getInstance() {
        return instance;
    }

    public void setTestTransport(BiConsumer<String, String> transport) {
        this.testTransport = transport;
    }

    public static String getActiveTraceId() {
        return activeTraceId.get();
    }

    public static String getActiveSpanId() {
        return activeSpanId.get();
    }

    public void recordSpan(Map<String, Object> span) {
        if (apiKey.isEmpty()) return;
        if (bufferedCount.get() >= MAX_BUFFERED_SPANS) return;
        String tid = String.valueOf(span.getOrDefault("trace_id",
            activeTraceId.get() != null ? activeTraceId.get() : "trc_java_" + randomHex(8)));
        span.put("trace_id", tid);
        buffer.computeIfAbsent(tid, k -> new ConcurrentLinkedQueue<>()).add(span);
        if (bufferedCount.incrementAndGet() >= BATCH_FLUSH_THRESHOLD) {
            flush();
        }
    }

    private static void attachCallerLocation(Map<String, Object> span, StackTraceElement caller) {
        if (caller == null || span.containsKey("file_path")) return;
        String file = caller.getFileName();
        if (file != null && !file.isEmpty()) {
            String cls = caller.getClassName();
            int lastDot = cls.lastIndexOf('.');
            String path = lastDot > 0 ? cls.substring(0, lastDot).replace('.', '/') + "/" + file : file;
            span.put("file_path", path);
        }
        if (caller.getLineNumber() > 0) {
            span.put("line_number", caller.getLineNumber());
        }
        if (caller.getMethodName() != null) {
            span.put("function_name", caller.getClassName() + "." + caller.getMethodName());
        }
    }

    private static StackTraceElement captureCallerFrame() {
        for (StackTraceElement el : Thread.currentThread().getStackTrace()) {
            String cls = el.getClassName();
            if (cls.startsWith("java.") || cls.startsWith("jdk.") || cls.startsWith("sun.") || cls.startsWith("com.obziv.")) {
                continue;
            }
            return el;
        }
        return null;
    }

    public <T> T traceSpan(String name, String kind, Map<String, Object> attributes, Supplier<T> action) {
        String prevTrace = activeTraceId.get();
        String prevSpan = activeSpanId.get();
        String traceId = prevTrace != null ? prevTrace : "trc_java_" + randomHex(8);
        String spanId = "spn_" + randomHex(6);
        StackTraceElement caller = captureCallerFrame();
        activeTraceId.set(traceId);
        activeSpanId.set(spanId);

        Instant start = Instant.now();
        long startNs = System.nanoTime();
        Throwable err = null;
        try {
            return action.get();
        } catch (Throwable t) {
            err = t;
            throw t;
        } finally {
            double durMs = Math.round(((System.nanoTime() - startNs) / 1_000_000.0) * 100.0) / 100.0;
            Map<String, Object> span = new LinkedHashMap<>();
            span.put("trace_id", traceId);
            span.put("span_id", spanId);
            if (prevSpan != null) span.put("parent_span_id", prevSpan);
            span.put("name", name);
            span.put("kind", kind != null ? kind : "internal");
            span.put("start_time", start.toString());
            span.put("end_time", Instant.now().toString());
            span.put("duration_ms", durMs);
            span.put("status_code", err != null ? "ERROR" : "OK");
            if (err != null) {
                span.put("error_message", err.getClass().getSimpleName() + ": " + err.getMessage());
                attachStackLocation(span, err);
            }
            attachCallerLocation(span, caller);
            span.put("attributes", attributes != null ? new LinkedHashMap<>(attributes) : new LinkedHashMap<>());
            recordSpan(span);
            restoreContext(prevTrace, prevSpan);
        }
    }

    public <T> T observeJob(String name, Map<String, Object> attributes, Supplier<T> action) {
        String spanName = (name != null && (name.startsWith("JOB ") || name.startsWith("CRON ")))
            ? name : ("JOB " + (name == null ? "worker" : name));
        String prevTrace = activeTraceId.get();
        String prevSpan = activeSpanId.get();
        String traceId = "trc_job_" + randomHex(8);
        String spanId = "spn_job_" + randomHex(6);
        StackTraceElement caller = captureCallerFrame();
        activeTraceId.set(traceId);
        activeSpanId.set(spanId);

        Instant start = Instant.now();
        long startNs = System.nanoTime();
        Throwable err = null;
        try {
            return action.get();
        } catch (Throwable t) {
            err = t;
            throw t;
        } finally {
            double durMs = Math.round(((System.nanoTime() - startNs) / 1_000_000.0) * 100.0) / 100.0;
            Map<String, Object> attrs = new LinkedHashMap<>();
            attrs.put("process.component", "worker");
            if (attributes != null) attrs.putAll(attributes);
            Map<String, Object> span = new LinkedHashMap<>();
            span.put("trace_id", traceId);
            span.put("span_id", spanId);
            span.put("name", spanName);
            span.put("kind", "worker");
            span.put("start_time", start.toString());
            span.put("end_time", Instant.now().toString());
            span.put("duration_ms", durMs);
            span.put("status_code", err != null ? "ERROR" : "OK");
            if (err != null) {
                span.put("error_message", err.getClass().getSimpleName() + ": " + err.getMessage());
                attachStackLocation(span, err);
            }
            attachCallerLocation(span, caller);
            span.put("attributes", attrs);
            recordSpan(span);
            restoreContext(prevTrace, prevSpan);
        }
    }

    public <T> T traceExternal(String method, String url, Supplier<T> action) {
        String cleanUrl = sanitizeUrl(url);
        String host = "";
        String path = "/";
        try {
            URI u = URI.create(cleanUrl);
            host = u.getHost() != null ? u.getHost() : "";
            path = u.getPath() != null && !u.getPath().isEmpty() ? u.getPath() : "/";
        } catch (Exception ignored) {
        }
        String upper = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
        String name = host.isEmpty() ? (upper + " " + path) : (upper + " " + host + path);
        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("http.method", upper);
        attrs.put("http.url", cleanUrl);
        attrs.put("http.host", host);
        attrs.put("http.path", path);
        attrs.put("process.component", "external");
        return traceSpan(name, "external", attrs, action);
    }

    public void captureException(Throwable err, Map<String, Object> attributes) {
        if (err == null) return;
        String now = Instant.now().toString();
        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("error.type", err.getClass().getName());
        if (attributes != null) attrs.putAll(attributes);
        Map<String, Object> span = new LinkedHashMap<>();
        span.put("trace_id", activeTraceId.get() != null ? activeTraceId.get() : "trc_err_" + randomHex(8));
        span.put("span_id", "spn_err_" + randomHex(6));
        if (activeSpanId.get() != null) span.put("parent_span_id", activeSpanId.get());
        span.put("name", "exception: " + err.getClass().getSimpleName());
        span.put("kind", "internal");
        span.put("start_time", now);
        span.put("end_time", now);
        span.put("duration_ms", 0.0);
        span.put("status_code", "ERROR");
        span.put("error_message", err.getClass().getSimpleName() + ": " + err.getMessage());
        attachStackLocation(span, err);
        span.put("attributes", attrs);
        recordSpan(span);
    }

    public <T> T traceDb(String dbSystem, String sql, Supplier<T> action) {
        Instant start = Instant.now();
        long startNs = System.nanoTime();
        StackTraceElement caller = captureCallerFrame();
        Throwable err = null;
        try {
            return action.get();
        } catch (Throwable t) {
            err = t;
            throw t;
        } finally {
            double durMs = Math.round(((System.nanoTime() - startNs) / 1_000_000.0) * 100.0) / 100.0;
            String trimmed = sql == null ? "" : sql.trim();
            String op = trimmed.isEmpty() ? "QUERY" : trimmed.split("\\s+")[0].toUpperCase(Locale.ROOT);
            Map<String, Object> span = new LinkedHashMap<>();
            span.put("trace_id", activeTraceId.get() != null ? activeTraceId.get() : "trc_java_" + randomHex(8));
            span.put("span_id", "spn_db_" + randomHex(6));
            if (activeSpanId.get() != null) span.put("parent_span_id", activeSpanId.get());
            span.put("name", op);
            span.put("kind", "db");
            span.put("start_time", start.toString());
            span.put("end_time", Instant.now().toString());
            span.put("duration_ms", durMs);
            span.put("status_code", err != null ? "ERROR" : "OK");
            if (err != null) {
                span.put("error_message", err.getClass().getSimpleName() + ": " + err.getMessage());
                attachStackLocation(span, err);
            }
            attachCallerLocation(span, caller);
            Map<String, Object> attrs = new LinkedHashMap<>();
            attrs.put("db.system", dbSystem);
            attrs.put("db.operation", op);
            attrs.put("db.statement", trimmed.length() > 500 ? trimmed.substring(0, 500) : trimmed);
            attrs.put("process.component", "db");
            span.put("attributes", attrs);
            recordSpan(span);
        }
    }

    public int traceHttpRequest(
        String method,
        String path,
        Map<String, String> headers,
        String remoteAddr,
        Supplier<Integer> handler
    ) {
        return traceHttpRequest(method, path, headers, remoteAddr, null, null, handler);
    }

    public int traceHttpRequest(
        String method,
        String path,
        Map<String, String> headers,
        String remoteAddr,
        Object requestPayload,
        Supplier<Object> responsePayloadSupplier,
        Supplier<Integer> handler
    ) {
        String rawPath = path == null ? "/" : path;
        String[] split = rawPath.split("\\?", 2);
        String pathOnly = split[0];
        String rawQuery = split.length > 1 ? split[1] : "";
        if (pathOnly.startsWith("/static/") || DEFAULT_IGNORE_PATHS.contains(pathOnly)) {
            return handler.get();
        }
        Map<String, String> lower = new HashMap<>();
        if (headers != null) {
            headers.forEach((k, v) -> {
                if (k != null && v != null) lower.put(k.toLowerCase(Locale.ROOT), v);
            });
        }
        String traceId = nonBlank(lower.get("x-trace-id"), lower.get("x-request-id"), "trc_java_" + randomHex(8));
        String spanId = "spn_root_" + randomHex(6);
        String prevTrace = activeTraceId.get();
        String prevSpan = activeSpanId.get();
        activeTraceId.set(traceId);
        activeSpanId.set(spanId);

        Instant start = Instant.now();
        long startNs = System.nanoTime();
        int status = 500;
        Throwable err = null;
        try {
            status = handler.get();
            return status;
        } catch (Throwable t) {
            err = t;
            throw t;
        } finally {
            double durMs = Math.round(((System.nanoTime() - startNs) / 1_000_000.0) * 100.0) / 100.0;
            Object rawResp = null;
            if (responsePayloadSupplier != null) {
                try {
                    rawResp = responsePayloadSupplier.get();
                } catch (Exception ignored) {
                }
            }
            Map<String, Object> span = new LinkedHashMap<>();
            span.put("trace_id", traceId);
            span.put("span_id", spanId);
            span.put("name", method.toUpperCase(Locale.ROOT) + " " + pathOnly);
            span.put("kind", "http");
            span.put("start_time", start.toString());
            span.put("end_time", Instant.now().toString());
            span.put("duration_ms", durMs);
            span.put("status_code", (err != null || status >= 500) ? "ERROR" : "OK");
            if (err != null) {
                span.put("error_message", err.getClass().getSimpleName() + ": " + err.getMessage());
                attachStackLocation(span, err);
            } else if (status >= 500) {
                String extracted = extractJsonError(rawResp);
                span.put("error_message", extracted != null ? extracted : ("HTTP " + status + " on " + method.toUpperCase(Locale.ROOT) + " " + pathOnly));
            }
            Map<String, Object> attrs = new LinkedHashMap<>();
            attrs.put("http.method", method.toUpperCase(Locale.ROOT));
            attrs.put("http.path", pathOnly);
            attrs.put("http.route", pathOnly);
            attrs.put("http.status_code", status);
            attrs.put("http.client_ip", extractClientIp(lower, remoteAddr));
            if (lower.get("user-agent") != null) attrs.put("http.user_agent", lower.get("user-agent"));
            if (lower.get("referer") != null) attrs.put("http.referer", sanitizeUrl(lower.get("referer")));
            String safeQuery = sanitizeQueryString(rawQuery);
            if (!safeQuery.isEmpty()) attrs.put("http.query_string", safeQuery);
            attrs.put("process.component", "api");
            span.put("attributes", attrs);

            Object safeIn = sanitizePayload(requestPayload);
            if (safeIn != null) span.put("input_payload", safeIn);
            Object safeOut = sanitizePayload(rawResp);
            if (safeOut != null) span.put("output_payload", safeOut);

            recordSpan(span);
            restoreContext(prevTrace, prevSpan);
        }
    }

    public void recordMetric(String name, double value, String unit, String type) {
        recordMetric(name, value, unit, type, null);
    }

    public void recordMetric(String name, double value, String unit, String type, Map<String, Object> attributes) {
        if (apiKey.isEmpty()) return;
        Map<String, Object> metric = new LinkedHashMap<>();
        metric.put("name", name);
        metric.put("value", value);
        metric.put("unit", unit != null ? unit : "");
        metric.put("type", type != null ? type : "gauge");
        metric.put("timestamp", Instant.now().toString());
        metric.put("attributes", attributes != null ? attributes : Map.of());
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service_name", serviceName);
        payload.put("environment", environment);
        payload.put("metrics", List.of(metric));
        postJson("/api/v1/telemetry/metrics", toJson(payload), false);
    }

    public void recordLog(String level, String message) {
        recordLog(level, message, null);
    }

    public void recordLog(String level, String message, Map<String, Object> attributes) {
        if (apiKey.isEmpty()) return;
        Map<String, Object> log = new LinkedHashMap<>();
        log.put("level", level != null ? level.toUpperCase(Locale.ROOT) : "INFO");
        log.put("message", message != null ? message : "");
        log.put("timestamp", Instant.now().toString());
        if (activeTraceId.get() != null) log.put("trace_id", activeTraceId.get());
        if (activeSpanId.get() != null) log.put("span_id", activeSpanId.get());
        log.put("attributes", attributes != null ? attributes : Map.of());
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service_name", serviceName);
        payload.put("environment", environment);
        payload.put("logs", List.of(log));
        postJson("/api/v1/telemetry/logs", toJson(payload), false);
    }

    public void flush() {
        flushInternal(false);
    }

    public void flushSync() {
        flushInternal(true);
    }

    private void flushInternal(boolean sync) {
        List<String> keys = new ArrayList<>(buffer.keySet());
        for (String tid : keys) {
            ConcurrentLinkedQueue<Map<String, Object>> queue = buffer.remove(tid);
            if (queue == null) continue;
            List<Map<String, Object>> spans = new ArrayList<>();
            Map<String, Object> item;
            while ((item = queue.poll()) != null) {
                spans.add(item);
            }
            if (spans.isEmpty()) continue;
            bufferedCount.addAndGet(-spans.size());
            if (bufferedCount.get() < 0) bufferedCount.set(0);
            Map<String, Object> root = spans.get(0);
            for (Map<String, Object> s : spans) {
                if (!s.containsKey("parent_span_id")) {
                    root = s;
                    break;
                }
            }
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("trace_id", tid);
            payload.put("name", root.getOrDefault("name", "java.trace"));
            payload.put("service_name", serviceName);
            payload.put("environment", environment);
            payload.put("spans", spans);
            postJson("/api/v1/telemetry/ingest", toJson(payload), sync);
        }
    }

    @Override
    public void close() {
        if (flusher != null) {
            flusher.shutdown();
        }
        flushSync();
    }

    private void postJson(String path, String body, boolean sync) {
        if (testTransport != null) {
            testTransport.accept(path, body);
            return;
        }
        try {
            HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(ingestUrl + path))
                .timeout(Duration.ofSeconds(4))
                .header("Content-Type", "application/json")
                .header("X-API-Key", apiKey)
                .header("User-Agent", "obziv-sdk-java/" + VERSION)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
            if (sync) {
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                logIfRejected(resp);
            } else {
                http.sendAsync(req, HttpResponse.BodyHandlers.ofString()).thenAccept(this::logIfRejected);
            }
        } catch (Exception ignored) {
        }
    }

    private void logIfRejected(HttpResponse<String> resp) {
        if (resp != null && resp.statusCode() >= 400) {
            long now = System.currentTimeMillis();
            long prev = lastIngestErrorMs.get();
            if (now - prev >= 60_000L && lastIngestErrorMs.compareAndSet(prev, now)) {
                String msg = resp.body() != null ? resp.body().trim() : "";
                String extracted = extractJsonError(msg);
                String detail = extracted != null ? extracted : msg;
                if (detail.length() > 320) detail = detail.substring(0, 320);
                System.err.println("[Obziv] Telemetry rejected (HTTP " + resp.statusCode() + "): "
                    + (detail.isEmpty() ? "HTTP " + resp.statusCode() : detail));
            }
        }
    }

    private static void attachStackLocation(Map<String, Object> span, Throwable err) {
        StackTraceElement[] st = err.getStackTrace();
        if (st != null && st.length > 0) {
            if (st[0].getFileName() != null) span.put("file_path", st[0].getFileName());
            if (st[0].getLineNumber() > 0) span.put("line_number", st[0].getLineNumber());
        }
    }

    private static void restoreContext(String prevTrace, String prevSpan) {
        if (prevTrace != null) activeTraceId.set(prevTrace); else activeTraceId.remove();
        if (prevSpan != null) activeSpanId.set(prevSpan); else activeSpanId.remove();
    }

    public static String extractClientIp(Map<String, String> lowerHeaders, String remoteAddr) {
        List<String> candidates = new ArrayList<>();
        for (String h : List.of("cf-connecting-ip", "true-client-ip")) {
            String v = lowerHeaders.get(h);
            if (v != null && !v.isBlank()) candidates.add(v.trim());
        }
        String xff = lowerHeaders.get("x-forwarded-for");
        if (xff != null && !xff.isBlank()) {
            for (String p : xff.split(",")) {
                if (!p.isBlank()) candidates.add(p.trim());
            }
        }
        String real = lowerHeaders.get("x-real-ip");
        if (real != null && !real.isBlank()) candidates.add(real.trim());
        if (remoteAddr != null && !remoteAddr.isBlank()) candidates.add(remoteAddr.trim());
        for (String ip : candidates) {
            if (!isPrivateIp(ip)) return ip;
        }
        return candidates.isEmpty() ? "" : candidates.get(0);
    }

    private static boolean isPrivateIp(String ip) {
        if (ip == null) return true;
        String clean = ip.trim();
        if (!IPV4_LITERAL.matcher(clean).matches() && !(clean.contains(":") && IPV6_LITERAL.matcher(clean).matches())) {
            return true;
        }
        try {
            InetAddress addr = InetAddress.getByName(clean);
            return addr.isLoopbackAddress() || addr.isSiteLocalAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress();
        } catch (Exception e) {
            return true;
        }
    }

    private static String nonBlank(String a, String b, String fallback) {
        if (a != null && !a.isBlank()) return a.trim();
        if (b != null && !b.isBlank()) return b.trim();
        return fallback;
    }

    private static String randomHex(int bytes) {
        return UUID.randomUUID().toString().replace("-", "").substring(0, Math.min(bytes * 2, 32));
    }

    public static String toJson(Object val) {
        if (val == null) return "null";
        if (val instanceof Number || val instanceof Boolean) return val.toString();
        if (val instanceof String s) {
            StringBuilder sb = new StringBuilder("\"");
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '\\' -> sb.append("\\\\");
                    case '"' -> sb.append("\\\"");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    case '\b' -> sb.append("\\b");
                    case '\f' -> sb.append("\\f");
                    default -> {
                        if (c < 0x20) {
                            sb.append(String.format("\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                    }
                }
            }
            return sb.append("\"").toString();
        }
        if (val instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) sb.append(",");
                first = false;
                sb.append(toJson(String.valueOf(e.getKey()))).append(":").append(toJson(e.getValue()));
            }
            return sb.append("}").toString();
        }
        if (val instanceof Collection<?> col) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (Object item : col) {
                if (!first) sb.append(",");
                first = false;
                sb.append(toJson(item));
            }
            return sb.append("]").toString();
        }
        return toJson(val.toString());
    }
}
