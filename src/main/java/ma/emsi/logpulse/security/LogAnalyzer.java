package ma.emsi.logpulse.security;

import ma.emsi.logpulse.model.LogEntry;

import java.util.Collection;
import java.util.Collections;
import java.util.DoubleSummaryStatistics;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * Analyse les journaux HTTP et produit des statistiques et alertes de sécurité.
 */
public final class LogAnalyzer {

    /**
     * Analyse une copie immuable des journaux fournis.
     */
    public AnalysisResult analyze(List<LogEntry> logs) {
        List<LogEntry> immutableLogs = List.copyOf(Objects.requireNonNull(logs, "logs"));

        Map<String, Long> countsByCategory = immutableLogs.stream()
                .collect(Collectors.groupingBy(
                        LogAnalyzer::categoryOf,
                        TreeMap::new,
                        Collectors.counting()));

        DoubleSummaryStatistics responseTimeStats = immutableLogs.stream()
                .mapToDouble(LogEntry::getResponseTimeMs)
                .summaryStatistics();

        SecurityAuditor auditor = new SecurityAuditor();
        List<LogEntry> suspiciousEvents = auditor.findSuspiciousEvents(immutableLogs);
        List<LogEntry> anomalies = auditor.findLatencyAnomalies(immutableLogs, responseTimeStats);
        List<String> alerts = auditor.createAlerts(immutableLogs, suspiciousEvents, anomalies);

        return new AnalysisResult(
                immutableLogs,
                countsByCategory,
                responseTimeStats,
                suspiciousEvents,
                anomalies,
                alerts);
    }

    /**
     * Filtre toute collection selon une règle, pour permettre sa réutilisation
     * avec différents types d'événements.
     */
    public <T> List<T> filterByRule(
            Collection<T> events,
            SecurityRule<? super T> rule) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(rule, "rule");
        return events.stream().filter(rule::isSuspicious).toList();
    }

    /**
     * Affiche un rapport complet. L'appelant synchronise l'affichage lorsqu'il
     * est exécuté depuis plusieurs threads.
     */
    public void printReport(String title, AnalysisResult result) {
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(result, "result");

        DoubleSummaryStatistics stats = result.responseTimeStats();
        System.out.println();
        System.out.println("=== " + title + " ===");
        System.out.println("Journaux analysés (" + result.analyzedLogs().size() + ") :");
        result.analyzedLogs().forEach(log -> System.out.println("  " + log));

        System.out.println("Événements par catégorie :");
        result.countsByCategory().forEach(
                (category, count) -> System.out.printf("  %-20s %d%n", category, count));

        System.out.println("Statistiques des temps de réponse :");
        System.out.printf("  Nombre : %d%n", stats.getCount());
        System.out.printf("  Moyenne : %.2f ms%n", stats.getAverage());
        System.out.printf("  Minimum : %s%n", formatStatistic(stats.getMin(), stats.getCount()));
        System.out.printf("  Maximum : %s%n", formatStatistic(stats.getMax(), stats.getCount()));
        System.out.printf("  Somme : %.0f ms%n", stats.getSum());

        System.out.println("Événements suspects (" + result.suspiciousEvents().size() + ") :");
        if (result.suspiciousEvents().isEmpty()) {
            System.out.println("  Aucun événement suspect détecté.");
        } else {
            result.suspiciousEvents().forEach(log -> System.out.println("  " + log));
        }

        System.out.println("Anomalies de latence (" + result.anomalies().size() + ") :");
        if (result.anomalies().isEmpty()) {
            System.out.println("  Aucune anomalie de latence détectée.");
        } else {
            result.anomalies().forEach(log -> System.out.println("  " + log));
        }

        System.out.println("Alertes de sécurité :");
        if (result.alerts().isEmpty()) {
            System.out.println("  Aucune alerte.");
        } else {
            result.alerts().forEach(alert -> System.out.println("  - " + alert));
        }
    }

    private static String categoryOf(LogEntry log) {
        int status = log.getStatusCode();
        if (status >= 200 && status < 300) {
            return "2xx - Succès";
        }
        if (status >= 300 && status < 400) {
            return "3xx - Redirection";
        }
        if (status >= 400 && status < 500) {
            return "4xx - Erreur client";
        }
        if (status >= 500 && status < 600) {
            return "5xx - Erreur serveur";
        }
        return "Autre";
    }

    private static String formatStatistic(double value, long count) {
        return count == 0 ? "N/A" : String.format("%.0f ms", value);
    }

    private static DoubleSummaryStatistics copyStatistics(DoubleSummaryStatistics stats) {
        return new DoubleSummaryStatistics(
                stats.getCount(),
                stats.getMin(),
                stats.getMax(),
                stats.getSum());
    }

    /**
     * Audit interne des événements suspects, anomalies et alertes associées.
     */
    public final class SecurityAuditor {
        private static final long SLOW_REQUEST_THRESHOLD_MS = 2_000;
        private static final long LATENCY_ANOMALY_FLOOR_MS = 1_500;
        private static final long REPEATED_AUTH_FAILURE_THRESHOLD = 3;

        private final List<SecurityRule<LogEntry>> suspiciousRules = List.of(
                log -> log.getStatusCode() == 401 || log.getStatusCode() == 403,
                log -> log.getStatusCode() >= 500,
                log -> log.getResponseTimeMs() >= SLOW_REQUEST_THRESHOLD_MS);

        private SecurityAuditor() {
        }

        private List<LogEntry> findSuspiciousEvents(List<LogEntry> logs) {
            return filterByRule(logs, log ->
                    suspiciousRules.stream().anyMatch(rule -> rule.isSuspicious(log)));
        }

        private List<LogEntry> findLatencyAnomalies(
                List<LogEntry> logs,
                DoubleSummaryStatistics stats) {
            double threshold = Math.max(
                    LATENCY_ANOMALY_FLOOR_MS,
                    stats.getAverage() * 2.0);
            return filterByRule(logs, log -> log.getResponseTimeMs() > threshold);
        }

        private List<String> createAlerts(
                List<LogEntry> logs,
                List<LogEntry> suspiciousEvents,
                List<LogEntry> anomalies) {
            List<String> alerts = new java.util.ArrayList<>();

            Map<String, Long> authenticationFailures = logs.stream()
                    .filter(log -> log.getStatusCode() == 401 || log.getStatusCode() == 403)
                    .collect(Collectors.groupingBy(LogEntry::getIp, Collectors.counting()));

            authenticationFailures.forEach((ip, count) -> {
                if (count >= REPEATED_AUTH_FAILURE_THRESHOLD) {
                    alerts.add("Activité d'authentification répétée depuis " + ip
                            + " : " + count + " réponses 401/403.");
                }
            });

            long serverErrors = suspiciousEvents.stream()
                    .filter(log -> log.getStatusCode() >= 500)
                    .count();
            if (serverErrors > 0) {
                alerts.add(serverErrors + " erreur(s) HTTP 5xx détectée(s).");
            }
            if (!anomalies.isEmpty()) {
                alerts.add(anomalies.size() + " latence(s) anormale(s) détectée(s).");
            }
            if (alerts.isEmpty() && !suspiciousEvents.isEmpty()) {
                alerts.add(suspiciousEvents.size() + " événement(s) suspect(s) à vérifier.");
            }
            return List.copyOf(alerts);
        }
    }

    /**
     * Résultat autonome d'une analyse, adapté au partage entre threads.
     */
    public record AnalysisResult(
            List<LogEntry> analyzedLogs,
            Map<String, Long> countsByCategory,
            DoubleSummaryStatistics responseTimeStats,
            List<LogEntry> suspiciousEvents,
            List<LogEntry> anomalies,
            List<String> alerts) {

        public AnalysisResult {
            analyzedLogs = List.copyOf(analyzedLogs);
            countsByCategory = Collections.unmodifiableMap(new TreeMap<>(countsByCategory));
            responseTimeStats = copyStatistics(responseTimeStats);
            suspiciousEvents = List.copyOf(suspiciousEvents);
            anomalies = List.copyOf(anomalies);
            alerts = List.copyOf(alerts);
        }

        @Override
        public DoubleSummaryStatistics responseTimeStats() {
            return copyStatistics(responseTimeStats);
        }
    }
}
