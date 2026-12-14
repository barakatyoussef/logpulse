package ma.emsi.logpulse.model;

import java.time.LocalDateTime;

public class LogEntry {

    private final int id;
    private final int serverId;
    private final String ip;
    private final String endpoint;
    private final int statusCode;
    private final long responseTimeMs;
    private final LocalDateTime loggedAt;

    // Constructeur privé : obligé de passer par le Builder
    private LogEntry(Builder builder) {
        this.id = builder.id;
        this.serverId = builder.serverId;
        this.ip = builder.ip;
        this.endpoint = builder.endpoint;
        this.statusCode = builder.statusCode;
        this.responseTimeMs = builder.responseTimeMs;
        this.loggedAt = builder.loggedAt != null ? builder.loggedAt : LocalDateTime.now();
    }

    public static Builder builder() {
        return new Builder();
    }

    // Getters
    public int getId() { return id; }
    public int getServerId() { return serverId; }
    public String getIp() { return ip; }
    public String getEndpoint() { return endpoint; }
    public int getStatusCode() { return statusCode; }
    public long getResponseTimeMs() { return responseTimeMs; }
    public LocalDateTime getLoggedAt() { return loggedAt; }

    @Override
    public String toString() {
        return String.format("[%s] %s -> %s (HTTP %d | %dms)",
                loggedAt, ip, endpoint, statusCode, responseTimeMs);
    }

    // ========================================================
    // CONCEPT JAVA AVANCÉ : Static Nested Class (Builder Pattern)
    // ========================================================
    public static class Builder {
        private int id;
        private int serverId;
        private String ip;
        private String endpoint;
        private int statusCode;
        private long responseTimeMs;
        private LocalDateTime loggedAt;

        public Builder id(int id) {
            this.id = id;
            return this;
        }

        public Builder serverId(int serverId) {
            this.serverId = serverId;
            return this;
        }

        public Builder ip(String ip) {
            this.ip = ip;
            return this;
        }

        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }

        public Builder statusCode(int statusCode) {
            this.statusCode = statusCode;
            return this;
        }

        public Builder responseTimeMs(long responseTimeMs) {
            this.responseTimeMs = responseTimeMs;
            return this;
        }

        public Builder loggedAt(LocalDateTime loggedAt) {
            this.loggedAt = loggedAt;
            return this;
        }

        public LogEntry build() {
            return new LogEntry(this);
        }
    }
}