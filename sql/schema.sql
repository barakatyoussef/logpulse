-- ========================================================
-- BASE DE DONNEES : logpulse_db
-- ========================================================
CREATE DATABASE IF NOT EXISTS logpulse_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE logpulse_db;

-- 1. Table des Serveurs Surveillés
CREATE TABLE IF NOT EXISTS servers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    server_name VARCHAR(100) NOT NULL UNIQUE,
    ip_address VARCHAR(45) NOT NULL,
    environment VARCHAR(20) DEFAULT 'PRODUCTION',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

-- 2. Table des Logs Reçus (FK -> servers)
CREATE TABLE IF NOT EXISTS server_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    server_id INT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    endpoint VARCHAR(255) NOT NULL,
    status_code INT NOT NULL,
    response_time_ms BIGINT NOT NULL,
    logged_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_logs_server FOREIGN KEY (server_id)
        REFERENCES servers(id) ON DELETE CASCADE
    );

-- 3. Table des Règles de Sécurité Configurables
CREATE TABLE IF NOT EXISTS security_rules (
    id INT AUTO_INCREMENT PRIMARY KEY,
    rule_code VARCHAR(50) NOT NULL UNIQUE,
    rule_name VARCHAR(150) NOT NULL,
    threshold_value INT DEFAULT 1,
    severity VARCHAR(20) DEFAULT 'HIGH',
    is_active BOOLEAN DEFAULT TRUE
    );

-- 4. Table des Alertes Détectées (Jonction Logs <-> Rules)
CREATE TABLE IF NOT EXISTS security_alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL,
    rule_id INT NOT NULL,
    alert_message VARCHAR(255) NOT NULL,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alerts_log FOREIGN KEY (log_id)
        REFERENCES server_logs(id) ON DELETE CASCADE,
    CONSTRAINT fk_alerts_rule FOREIGN KEY (rule_id)
        REFERENCES security_rules(id) ON DELETE CASCADE
    );

-- 5. Table des Rapports d'Audit & Métriques (FK -> servers)
CREATE TABLE IF NOT EXISTS audit_reports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    server_id INT NOT NULL,
    total_logs_analyzed INT NOT NULL,
    total_alerts_count INT NOT NULL,
    avg_response_time_ms DOUBLE NOT NULL,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_reports_server FOREIGN KEY (server_id)
        REFERENCES servers(id) ON DELETE CASCADE
    );

-- ========================================================
-- DONNEES DE SEED (INITIALISATION PAR DEFAUT)
-- ========================================================

-- Insertion des 3 serveurs de test
INSERT INTO servers (server_name, ip_address, environment) VALUES
('Auth-Service', '192.168.1.100', 'PRODUCTION'),
('Payment-API', '192.168.1.101', 'PRODUCTION'),
('Web-Gateway', '192.168.1.102', 'STAGING')
ON DUPLICATE KEY UPDATE server_name=server_name;

-- Insertion des règles de détection par défaut
INSERT INTO security_rules (rule_code, rule_name, threshold_value, severity, is_active) VALUES
('BRUTE_FORCE', 'Multiple failed login attempts on /login', 5, 'CRITICAL', TRUE),
('ADMIN_PROBE', 'Unauthorized access attempt to administrative paths', 1, 'HIGH', TRUE),
('SLOW_RESPONSE', 'Server response time exceeding performance threshold', 1500, 'MEDIUM', TRUE)
ON DUPLICATE KEY UPDATE rule_code=rule_code;