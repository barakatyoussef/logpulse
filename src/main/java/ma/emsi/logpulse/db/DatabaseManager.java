package ma.emsi.logpulse.db;

import ma.emsi.logpulse.model.LogEntry;
import ma.emsi.logpulse.model.Server;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class DatabaseManager {

    private static final String URL = "jdbc:mysql://localhost:3306/logpulse_db?useSSL=false&serverTimezone=UTC";
    private static final String USER = "root";
    private static final String PASSWORD = ""; // Vide par défaut sur WampServer

    private Connection connection;

    public DatabaseManager() throws SQLException {
        this.connection = DriverManager.getConnection(URL, USER, PASSWORD);
        System.out.println("Connexion JDBC établie avec succès à logpulse_db.");
    }

    // 1. Récupérer l'ID d'un serveur par son nom (ou le créer s'il n'existe pas)
    public int getOrCreateServer(String serverName, String ipAddress, String env) throws SQLException {
        String selectSql = "SELECT id FROM servers WHERE server_name = ?";
        try (PreparedStatement ps = connection.prepareStatement(selectSql)) {
            ps.setString(1, serverName);
            ResultSet rs = ps.executeQuery();
            if (rs.next()) {
                return rs.getInt("id");
            }
        }

        String insertSql = "INSERT INTO servers (server_name, ip_address, environment) VALUES (?, ?, ?)";
        try (PreparedStatement ps = connection.prepareStatement(insertSql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, serverName);
            ps.setString(2, ipAddress);
            ps.setString(3, env);
            ps.executeUpdate();
            ResultSet keys = ps.getGeneratedKeys();
            if (keys.next()) {
                return keys.getInt(1);
            }
        }
        throw new SQLException("Impossible de créer ou récupérer le serveur : " + serverName);
    }

    // 2. Lister tous les serveurs disponibles
    public List<Server> getAllServers() throws SQLException {
        List<Server> servers = new ArrayList<>();
        String sql = "SELECT * FROM servers";
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            while (rs.next()) {
                servers.add(new Server(
                        rs.getInt("id"),
                        rs.getString("server_name"),
                        rs.getString("ip_address"),
                        rs.getString("environment"),
                        rs.getTimestamp("created_at").toLocalDateTime()
                ));
            }
        }
        return servers;
    }

    // 3. Insertion massive des logs via JDBC Batch Processing
    public void insertLogsBatch(List<LogEntry> logs) throws SQLException {
        String sql = "INSERT INTO server_logs (server_id, ip_address, endpoint, status_code, response_time_ms) VALUES (?, ?, ?, ?, ?)";
        connection.setAutoCommit(false);

        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            for (LogEntry log : logs) {
                ps.setInt(1, log.getServerId());
                ps.setString(2, log.getIp());
                ps.setString(3, log.getEndpoint());
                ps.setInt(4, log.getStatusCode());
                ps.setLong(5, log.getResponseTimeMs());
                ps.addBatch();
            }
            ps.executeBatch();
            connection.commit();
            System.out.println(logs.size() + " logs insérés en base de données (Batch Insert).");
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    // 4. Charger les logs d'un serveur depuis MySQL en utilisant LogEntry.Builder
    public List<LogEntry> loadLogsByServer(int serverId) throws SQLException {
        List<LogEntry> logs = new ArrayList<>();
        String sql = "SELECT * FROM server_logs WHERE server_id = ?";

        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setInt(1, serverId);
            ResultSet rs = ps.executeQuery();
            while (rs.next()) {
                LogEntry entry = LogEntry.builder()
                        .id(rs.getInt("id"))
                        .serverId(rs.getInt("server_id"))
                        .ip(rs.getString("ip_address"))
                        .endpoint(rs.getString("endpoint"))
                        .statusCode(rs.getInt("status_code"))
                        .responseTimeMs(rs.getLong("response_time_ms"))
                        .loggedAt(rs.getTimestamp("logged_at").toLocalDateTime())
                        .build();
                logs.add(entry);
            }
        }
        return logs;
    }

    // 5. Enregistrer une alerte de sécurité liée à un log et une règle (FK)
    public void saveSecurityAlert(int logId, String ruleCode, String message) throws SQLException {
        String findRuleSql = "SELECT id FROM security_rules WHERE rule_code = ?";
        int ruleId = -1;

        try (PreparedStatement psRule = connection.prepareStatement(findRuleSql)) {
            psRule.setString(1, ruleCode);
            ResultSet rs = psRule.executeQuery();
            if (rs.next()) {
                ruleId = rs.getInt("id");
            }
        }

        if (ruleId == -1) return;

        String insertAlertSql = "INSERT INTO security_alerts (log_id, rule_id, alert_message) VALUES (?, ?, ?)";
        try (PreparedStatement psAlert = connection.prepareStatement(insertAlertSql)) {
            psAlert.setInt(1, logId);
            psAlert.setInt(2, ruleId);
            psAlert.setString(3, message);
            psAlert.executeUpdate();
        }
    }

    // 6. Enregistrer le rapport final d'audit
    public void saveAuditReport(int serverId, int totalLogs, int alertsCount, double avgResponseTime) throws SQLException {
        String sql = "INSERT INTO audit_reports (server_id, total_logs_analyzed, total_alerts_count, avg_response_time_ms) VALUES (?, ?, ?, ?)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setInt(1, serverId);
            ps.setInt(2, totalLogs);
            ps.setInt(3, alertsCount);
            ps.setDouble(4, avgResponseTime);
            ps.executeUpdate();
            System.out.println("Rapport d'audit sauvegardé dans la table audit_reports (server_id=" + serverId + ").");
        }
    }

    // 7. Nettoyer les tables et réinitialiser les IDs avant une nouvelle simulation de 1000 logs
    public void resetLogsAndAlerts() throws SQLException {
        try (Statement stmt = connection.createStatement()) {
            stmt.executeUpdate("DELETE FROM security_alerts");
            stmt.executeUpdate("DELETE FROM audit_reports");
            stmt.executeUpdate("DELETE FROM server_logs");
            stmt.executeUpdate("ALTER TABLE security_alerts AUTO_INCREMENT = 1");
            stmt.executeUpdate("ALTER TABLE audit_reports AUTO_INCREMENT = 1");
            stmt.executeUpdate("ALTER TABLE server_logs AUTO_INCREMENT = 1");
            System.out.println("Base nettoyée : prête pour une nouvelle simulation de 1 000 logs.");
        }
    }

    public void close() throws SQLException {
        if (connection != null && !connection.isClosed()) {
            connection.close();
        }
    }
}