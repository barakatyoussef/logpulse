package ma.emsi.logpulse.model;

import java.time.LocalDateTime;

public class Server {

    private int id;
    private String serverName;
    private String ipAddress;
    private String environment;
    private LocalDateTime createdAt;

    // Constructeur complet (utilisé lors de la lecture depuis MySQL)
    public Server(int id, String serverName, String ipAddress, String environment, LocalDateTime createdAt) {
        this.id = id;
        this.serverName = serverName;
        this.ipAddress = ipAddress;
        this.environment = environment;
        this.createdAt = createdAt;
    }

    // Constructeur pratique pour l'insertion
    public Server(String serverName, String ipAddress, String environment) {
        this(0, serverName, ipAddress, environment, LocalDateTime.now());
    }

    public int getId() {
        return id;
    }

    public void setId(int id) {
        this.id = id;
    }

    public String getServerName() {
        return serverName;
    }

    public void setServerName(String serverName) {
        this.serverName = serverName;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    @Override
    public String toString() {
        return String.format("[%d] %s (%s) - Env: %s", id, serverName, ipAddress, environment);
    }
}