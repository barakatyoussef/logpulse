package ma.emsi.logpulse.io;

import ma.emsi.logpulse.model.LogEntry;

import java.awt.Desktop;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class LogFileManager {

    private static final List<String> ENDPOINTS = List.of(
            "/home", "/products", "/api/users", "/api/orders", "/checkout", "/api/search", "/login", "/admin"
    );

    // 1. Génération de fichier log 100% dynamique à chaque exécution
    public static void generateServerLog(String serverName, String outputFilePath, int lineCount) {
        ThreadLocalRandom rng = ThreadLocalRandom.current();

        int attackRatePercent = rng.nextInt(9, 24);
        List<String> runAttackerIps = List.of(
                "45.33." + rng.nextInt(10, 250) + "." + rng.nextInt(2, 254),
                "185.220." + rng.nextInt(10, 250) + "." + rng.nextInt(2, 254),
                "192.168.1." + rng.nextInt(90, 120)
        );
        List<String> runClientIps = List.of(
                "10.0." + rng.nextInt(1, 50) + "." + rng.nextInt(2, 254),
                "172.16." + rng.nextInt(1, 30) + "." + rng.nextInt(2, 254),
                "192.168." + rng.nextInt(2, 20) + "." + rng.nextInt(2, 80),
                "10.1." + rng.nextInt(1, 50) + "." + rng.nextInt(2, 254),
                "192.168." + rng.nextInt(21, 40) + "." + rng.nextInt(2, 80)
        );

        Supplier<String> lineSupplier = () -> {
            boolean isAttack = rng.nextInt(100) < attackRatePercent;
            if (isAttack) {
                String attackerIp = runAttackerIps.get(rng.nextInt(runAttackerIps.size()));
                String endpoint = rng.nextBoolean() ? "/login" : "/admin";
                int status = endpoint.equals("/login") ? 401 : 403;
                long latency = rng.nextLong(35, 140);
                return String.format("%s;%s;%d;%d", attackerIp, endpoint, status, latency);
            }
            String ip = runClientIps.get(rng.nextInt(runClientIps.size()));
            String endpoint = ENDPOINTS.get(rng.nextInt(ENDPOINTS.size() - 2));
            int chance = rng.nextInt(25);
            int status = (chance == 0) ? 500 : (chance < 4 ? 404 : 200);
            long latency = (status == 500)
                    ? rng.nextLong(1700, 3400)
                    : (rng.nextInt(18) == 0 ? rng.nextLong(1550, 2300) : rng.nextLong(60, 420));
            return String.format("%s;%s;%d;%d", ip, endpoint, status, latency);
        };

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputFilePath))) {
            for (int i = 0; i < lineCount; i++) {
                writer.write(lineSupplier.get());
                writer.newLine();
            }
            System.out.println("[" + Thread.currentThread().getName() + "] Log généré : " + serverName
                    + " -> " + outputFilePath + " (" + lineCount + " lignes, taux attaque ~" + attackRatePercent + "%)");
        } catch (IOException e) {
            System.err.println("Erreur d'écriture : " + e.getMessage());
        }
    }

    // 2. Lecture NIO Stream (Files.lines) -> LogEntry.Builder
    public static List<LogEntry> loadLogsFromFile(String filePath, int serverId) throws IOException {
        try (Stream<String> lines = Files.lines(Path.of(filePath))) {
            return lines
                    .filter(line -> !line.isBlank())
                    .map(line -> line.split(";"))
                    .filter(parts -> parts.length == 4)
                    .map(parts -> LogEntry.builder()
                            .serverId(serverId)
                            .ip(parts[0].trim())
                            .endpoint(parts[1].trim())
                            .statusCode(Integer.parseInt(parts[2].trim()))
                            .responseTimeMs(Long.parseLong(parts[3].trim()))
                            .build())
                    .collect(Collectors.toList());
        }
    }

    // 3. I/O Binaire : sauvegarde et lecture d'un snapshot sérialisé
    public static <T extends Serializable> void saveSnapshot(T data, String filePath) throws IOException {
        try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(filePath))) {
            oos.writeObject(data);
        }
    }

    @SuppressWarnings("unchecked")
    public static <T extends Serializable> T readSnapshot(String filePath) throws IOException, ClassNotFoundException {
        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(filePath))) {
            return (T) ois.readObject();
        }
    }

    // 4. Export Dashboard HTML (Cartes harmonisées + Charts unifiés sans changement de couleur au hover + Custom Select)
    public static void exportHtmlDashboard(String serverName,
                                           int totalLogs,
                                           double avgLatency,
                                           Map<Integer, Long> statusCounts,
                                           Map<String, Long> topIps,
                                           List<LogEntry> suspiciousLogs,
                                           String outputHtmlPath) throws IOException {

        String statusLabels = statusCounts.keySet().stream()
                .map(s -> "\"HTTP " + s + "\"")
                .collect(Collectors.joining(","));
        String statusValues = statusCounts.values().stream()
                .map(String::valueOf)
                .collect(Collectors.joining(","));
        String ipLabels = topIps.keySet().stream()
                .map(ip -> "\"" + ip + "\"")
                .collect(Collectors.joining(","));
        String ipValues = topIps.values().stream()
                .map(String::valueOf)
                .collect(Collectors.joining(","));

        double threatRate = totalLogs == 0 ? 0.0 : (suspiciousLogs.size() * 100.0) / totalLogs;
        String generatedAt = LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss"));

        String alertsRows = suspiciousLogs.stream()
                .map(log -> {
                    String badge;
                    if (log.getStatusCode() == 401) {
                        badge = "<span class='inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded-full bg-[#EF8354]/15 text-[#C85A28] border border-[#EF8354]/40'><span class='w-1.5 h-1.5 rounded-full bg-[#EF8354]'></span>CRITICAL · BRUTE FORCE</span>";
                    } else if (log.getStatusCode() == 403) {
                        badge = "<span class='inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded-full bg-[#8B7AA8]/15 text-[#352A40] border border-[#8B7AA8]/40'><span class='w-1.5 h-1.5 rounded-full bg-[#8B7AA8]'></span>HIGH · ADMIN PROBE</span>";
                    } else {
                        badge = "<span class='inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded-full bg-[#D7E4DC]/65 text-[#2B3D36] border border-[#A5C0B4]'><span class='w-1.5 h-1.5 rounded-full bg-[#52796F]'></span>MEDIUM · LATENCY / 5XX</span>";
                    }
                    return String.format(Locale.US,
                            "<tr class='alert-row border-b border-[#352A40]/8 hover:bg-[#D7E4DC]/25 transition-colors duration-150'>" +
                                    "<td class='py-3.5 px-5 font-mono text-sm font-semibold text-[#352A40]'>%s</td>" +
                                    "<td class='py-3.5 px-5 font-mono text-sm text-[#6B5E7A]'>%s</td>" +
                                    "<td class='py-3.5 px-5'>%s</td>" +
                                    "<td class='py-3.5 px-5 font-mono text-sm font-bold text-[#352A40]'>%d</td>" +
                                    "<td class='py-3.5 px-5 font-mono text-sm text-[#6B5E7A]'>%d ms</td>" +
                                    "</tr>",
                            log.getIp(), log.getEndpoint(), badge, log.getStatusCode(), log.getResponseTimeMs());
                })
                .collect(Collectors.joining("\n"));

        String htmlTemplate = """
                <!DOCTYPE html>
                <html lang="fr">
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <title>LogPulse Analytics — %s</title>
                    <script src="https://cdn.tailwindcss.com"></script>
                    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
                    <link rel="preconnect" href="https://fonts.googleapis.com">
                    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
                    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap" rel="stylesheet">
                    <style>
                        body {
                            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
                            background-color: #F7F5F2;
                            color: #352A40;
                        }
                        .font-mono {
                            font-family: 'JetBrains Mono', monospace;
                        }
                        @keyframes pulseBar1 {
                            0%%, 100%% { transform: scaleY(0.55); }
                            50%% { transform: scaleY(1); }
                        }
                        @keyframes pulseBar2 {
                            0%%, 100%% { transform: scaleY(1); }
                            50%% { transform: scaleY(0.45); }
                        }
                        @keyframes pulseBar3 {
                            0%%, 100%% { transform: scaleY(0.65); }
                            40%% { transform: scaleY(1); }
                        }
                        @keyframes drawSignal {
                            0%% { stroke-dashoffset: 64; }
                            50%% { stroke-dashoffset: 0; }
                            100%% { stroke-dashoffset: -64; }
                        }
                        @keyframes radarPing {
                            0%% { transform: scale(0.85); opacity: 0.9; }
                            70%% { transform: scale(1.9); opacity: 0; }
                            100%% { transform: scale(1.9); opacity: 0; }
                        }
                        @keyframes fadeUp {
                            from { opacity: 0; transform: translateY(12px); }
                            to { opacity: 1; transform: translateY(0); }
                        }
                        .bar-1 { transform-origin: bottom; animation: pulseBar1 1.8s ease-in-out infinite; }
                        .bar-2 { transform-origin: bottom; animation: pulseBar2 1.5s ease-in-out infinite; }
                        .bar-3 { transform-origin: bottom; animation: pulseBar3 2.1s ease-in-out infinite; }
                        .signal-wave {
                            stroke-dasharray: 64;
                            animation: drawSignal 2.6s linear infinite;
                        }
                        .radar-ring {
                            transform-origin: center;
                            animation: radarPing 2s cubic-bezier(0, 0, 0.2, 1) infinite;
                        }
                        .animate-card {
                            opacity: 0;
                            animation: fadeUp 0.5s ease-out forwards;
                        }
                        .delay-1 { animation-delay: 0.05s; }
                        .delay-2 { animation-delay: 0.12s; }
                        .delay-3 { animation-delay: 0.19s; }
                        .delay-4 { animation-delay: 0.26s; }
                        .delay-5 { animation-delay: 0.33s; }
                    </style>
                </head>
                <body class="min-h-screen antialiased selection:bg-[#EF8354]/20 selection:text-[#352A40]">
                    <!-- Header avec Logo Animé -->
                    <header class="bg-[#F7F5F2]/90 backdrop-blur-md border-b border-[#352A40]/12 sticky top-0 z-20">
                        <div class="max-w-7xl mx-auto px-6 py-4 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
                            <div class="flex items-center gap-4">
                                <div class="w-12 h-12 rounded-2xl bg-[#352A40] flex items-center justify-center shadow-md shadow-[#352A40]/15 relative overflow-hidden">
                                    <svg width="34" height="34" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg">
                                        <rect class="bar-1" x="6" y="16" width="3.5" height="13" rx="1.75" fill="#D7E4DC"/>
                                        <rect class="bar-2" x="12" y="11" width="3.5" height="18" rx="1.75" fill="#8B7AA8"/>
                                        <rect class="bar-3" x="18" y="14" width="3.5" height="15" rx="1.75" fill="#EF8354"/>
                                        <path class="signal-wave" d="M5 12.5H11L14.5 7.5L18.5 18L22 11H28" stroke="#F7F5F2" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
                                        <circle class="radar-ring" cx="28" cy="11" r="3.5" stroke="#EF8354" stroke-width="1.5"/>
                                        <circle cx="28" cy="11" r="2.5" fill="#EF8354"/>
                                    </svg>
                                </div>
                                <div>
                                    <div class="flex items-center gap-2.5">
                                        <h1 class="text-2xl font-extrabold tracking-tight text-[#352A40]">LogPulse</h1>
                                        <span class="text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-[#D7E4DC] text-[#352A40]">Security & Telemetry</span>
                                    </div>
                                    <p class="text-xs text-[#6B5E7A] mt-0.5">Périmètre audité : <span class="font-semibold text-[#352A40]">%s</span></p>
                                </div>
                            </div>

                            <div class="flex items-center gap-3">
                                <div class="bg-[#352A40] text-[#F7F5F2] px-4 py-2 rounded-xl flex items-center gap-3 shadow-sm">
                                    <span class="relative flex h-2.5 w-2.5">
                                        <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#EF8354] opacity-75"></span>
                                        <span class="relative inline-flex rounded-full h-2.5 w-2.5 bg-[#EF8354]"></span>
                                    </span>
                                    <div class="text-xs">
                                        <span class="text-[#D7E4DC] block text-[10px] uppercase tracking-wider">Dernier Audit MySQL</span>
                                        <span class="font-mono font-semibold">%s</span>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </header>

                    <main class="max-w-7xl mx-auto px-6 py-8">
                        <!-- En-tête de section -->
                        <div class="mb-7 flex flex-col sm:flex-row sm:items-end sm:justify-between gap-2 animate-card">
                            <div>
                                <p class="text-xs font-semibold uppercase tracking-wider text-[#8B7AA8]">Observabilité & Sécurité Réseau</p>
                                <h2 class="text-2xl sm:text-3xl font-bold tracking-tight text-[#352A40] mt-0.5">Tableau de Bord Analytique</h2>
                            </div>
                            <span class="text-xs font-medium px-3.5 py-1.5 rounded-xl bg-white border border-[#352A40]/12 text-[#6B5E7A]">
                                Architecture Java SE 21 · NIO Streams · JDBC Batch
                            </span>
                        </div>

                        <!-- 4 Cartes KPI Harmonisées -->
                        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 mb-8">
                            <!-- KPI 1 -->
                            <div class="animate-card delay-1 bg-white p-6 rounded-2xl border border-[#352A40]/12 shadow-sm hover:shadow-md hover:-translate-y-0.5 transition-all flex flex-col justify-between">
                                <div class="flex items-start justify-between gap-3">
                                    <div>
                                        <p class="text-xs font-semibold uppercase tracking-wider text-[#6B5E7A]">Logs Analysés</p>
                                        <p class="text-3xl font-extrabold text-[#352A40] mt-2 tracking-tight">%,d</p>
                                    </div>
                                    <div class="w-10 h-10 rounded-xl bg-[#352A40] text-[#F7F5F2] flex items-center justify-center shrink-0">
                                        <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4"/>
                                        </svg>
                                    </div>
                                </div>
                                <div class="mt-5 pt-3 border-t border-[#352A40]/8 flex items-center justify-between text-xs">
                                    <span class="text-[#6B5E7A]">Table <code class="font-mono text-[#352A40] font-semibold">server_logs</code></span>
                                    <span class="w-2 h-2 rounded-full bg-[#352A40]"></span>
                                </div>
                            </div>

                            <!-- KPI 2 -->
                            <div class="animate-card delay-2 bg-white p-6 rounded-2xl border border-[#352A40]/12 shadow-sm hover:shadow-md hover:-translate-y-0.5 transition-all flex flex-col justify-between">
                                <div class="flex items-start justify-between gap-3">
                                    <div>
                                        <p class="text-xs font-semibold uppercase tracking-wider text-[#6B5E7A]">Latence Moyenne</p>
                                        <p class="text-3xl font-extrabold text-[#352A40] mt-2 tracking-tight">%.2f <span class="text-sm font-semibold text-[#6B9080]">ms</span></p>
                                    </div>
                                    <div class="w-10 h-10 rounded-xl bg-[#D7E4DC] text-[#2B3D36] flex items-center justify-center shrink-0">
                                        <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z"/>
                                        </svg>
                                    </div>
                                </div>
                                <div class="mt-5 pt-3 border-t border-[#352A40]/8 flex items-center justify-between text-xs">
                                    <span class="text-[#6B5E7A]">Réponse moyenne cluster</span>
                                    <span class="w-2 h-2 rounded-full bg-[#6B9080]"></span>
                                </div>
                            </div>

                            <!-- KPI 3 -->
                            <div class="animate-card delay-3 bg-white p-6 rounded-2xl border border-[#352A40]/12 shadow-sm hover:shadow-md hover:-translate-y-0.5 transition-all flex flex-col justify-between">
                                <div class="flex items-start justify-between gap-3">
                                    <div>
                                        <p class="text-xs font-semibold uppercase tracking-wider text-[#6B5E7A]">Événements Suspects</p>
                                        <p class="text-3xl font-extrabold text-[#EF8354] mt-2 tracking-tight">%,d</p>
                                    </div>
                                    <div class="w-10 h-10 rounded-xl bg-[#EF8354]/15 text-[#C85A28] flex items-center justify-center shrink-0">
                                        <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                                        </svg>
                                    </div>
                                </div>
                                <div class="mt-5 pt-3 border-t border-[#352A40]/8 flex items-center justify-between text-xs">
                                    <span class="text-[#6B5E7A]">Audit <code class="font-mono text-[#352A40] font-semibold">SecurityAuditor</code></span>
                                    <span class="w-2 h-2 rounded-full bg-[#EF8354]"></span>
                                </div>
                            </div>

                            <!-- KPI 4 -->
                            <div class="animate-card delay-4 bg-white p-6 rounded-2xl border border-[#352A40]/12 shadow-sm hover:shadow-md hover:-translate-y-0.5 transition-all flex flex-col justify-between">
                                <div class="flex items-start justify-between gap-3">
                                    <div>
                                        <p class="text-xs font-semibold uppercase tracking-wider text-[#6B5E7A]">Indice d'Anomalie</p>
                                        <p class="text-3xl font-extrabold text-[#8B7AA8] mt-2 tracking-tight">%.1f%%</p>
                                    </div>
                                    <div class="w-10 h-10 rounded-xl bg-[#8B7AA8]/18 text-[#352A40] flex items-center justify-center shrink-0">
                                        <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z"/>
                                        </svg>
                                    </div>
                                </div>
                                <div class="mt-5 pt-3 border-t border-[#352A40]/8 flex items-center justify-between text-xs">
                                    <span class="text-[#6B5E7A]">Part du trafic suspect</span>
                                    <span class="w-2 h-2 rounded-full bg-[#8B7AA8]"></span>
                                </div>
                            </div>
                        </div>

                        <!-- Graphiques (Même palette exacte + couleur identique au hover) -->
                        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8 animate-card delay-4">
                            <div class="bg-white p-6 rounded-2xl border border-[#352A40]/12 shadow-sm">
                                <div class="flex items-center justify-between mb-4">
                                    <div>
                                        <h3 class="text-lg font-bold text-[#352A40]">Distribution des Codes HTTP</h3>
                                        <p class="text-xs text-[#6B5E7A]">Répartition succès (2xx) vs incidents (4xx / 5xx)</p>
                                    </div>
                                    <span class="w-3 h-3 rounded-full bg-[#8B7AA8]"></span>
                                </div>
                                <div class="h-72 relative">
                                    <canvas id="statusChart"></canvas>
                                </div>
                            </div>

                            <div class="bg-white p-6 rounded-2xl border border-[#352A40]/12 shadow-sm">
                                <div class="flex items-center justify-between mb-4">
                                    <div>
                                        <h3 class="text-lg font-bold text-[#352A40]">Top 5 Sources Réseau (IP)</h3>
                                        <p class="text-xs text-[#6B5E7A]">Volume de requêtes par adresse IP détectée</p>
                                    </div>
                                    <span class="w-3 h-3 rounded-full bg-[#EF8354]"></span>
                                </div>
                                <div class="h-72 relative">
                                    <canvas id="ipChart"></canvas>
                                </div>
                            </div>
                        </div>

                        <!-- Tableau complet avec Pagination + Custom Select Dropdown + Filtre -->
                        <div class="bg-white rounded-2xl border border-[#352A40]/12 shadow-sm overflow-visible animate-card delay-5">
                            <div class="p-6 border-b border-[#352A40]/10 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 bg-[#F7F5F2]/50 rounded-t-2xl">
                                <div>
                                    <h3 class="text-lg font-bold text-[#352A40]">Journal Complet des Événements à Surveiller</h3>
                                    <p class="text-xs text-[#6B5E7A] mt-0.5">Totalité des <span class="font-semibold text-[#352A40]">%,d</span> alertes enregistrées dans <code class="bg-[#D7E4DC]/60 text-[#352A40] px-1.5 py-0.5 rounded">security_alerts</code></p>
                                </div>

                                <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                                    <!-- Custom Styled Dropdown -->
                                    <div id="customSelectWrapper" class="relative">
                                        <button id="customSelectBtn" type="button"
                                                class="w-full sm:w-44 px-3.5 py-2 text-xs font-semibold text-[#352A40] bg-white border border-[#352A40]/20 rounded-xl hover:border-[#352A40]/40 focus:outline-none focus:ring-2 focus:ring-[#8B7AA8]/25 flex items-center justify-between gap-2 transition">
                                            <span id="customSelectLabel">15 par page</span>
                                            <svg id="customSelectChevron" class="w-4 h-4 text-[#6B5E7A] transition-transform duration-200" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                                <path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7"/>
                                            </svg>
                                        </button>

                                        <div id="customSelectMenu"
                                             class="hidden absolute right-0 mt-1.5 w-full sm:w-44 bg-white border border-[#352A40]/15 rounded-xl shadow-lg shadow-[#352A40]/10 py-1.5 z-30">
                                            <button type="button" data-value="15"
                                                    class="select-option w-full px-3.5 py-2 text-left text-xs font-semibold text-[#352A40] bg-[#D7E4DC]/45 flex items-center justify-between transition">
                                                <span>15 par page</span>
                                                <svg class="check-icon w-3.5 h-3.5 text-[#352A40]" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                                    <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
                                                </svg>
                                            </button>
                                            <button type="button" data-value="30"
                                                    class="select-option w-full px-3.5 py-2 text-left text-xs font-medium text-[#6B5E7A] hover:bg-[#F7F5F2] hover:text-[#352A40] flex items-center justify-between transition">
                                                <span>30 par page</span>
                                                <svg class="check-icon hidden w-3.5 h-3.5 text-[#352A40]" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                                    <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
                                                </svg>
                                            </button>
                                            <button type="button" data-value="50"
                                                    class="select-option w-full px-3.5 py-2 text-left text-xs font-medium text-[#6B5E7A] hover:bg-[#F7F5F2] hover:text-[#352A40] flex items-center justify-between transition">
                                                <span>50 par page</span>
                                                <svg class="check-icon hidden w-3.5 h-3.5 text-[#352A40]" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                                    <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
                                                </svg>
                                            </button>
                                        </div>
                                    </div>

                                    <!-- Barre de recherche -->
                                    <div class="relative">
                                        <svg class="w-4 h-4 text-[#6B5E7A] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" d="M21 21l-4.35-4.35M17 11a6 6 0 11-12 0 6 6 0 0112 0z"/>
                                        </svg>
                                        <input id="searchInput" type="text" placeholder="Rechercher IP, /login, 401, 500..."
                                               class="pl-9 pr-4 py-2 text-xs font-medium bg-white border border-[#352A40]/20 rounded-xl focus:outline-none focus:border-[#352A40] focus:ring-2 focus:ring-[#8B7AA8]/25 w-full sm:w-72 transition">
                                    </div>
                                </div>
                            </div>

                            <div class="overflow-x-auto">
                                <table id="alertsTable" class="w-full text-left border-collapse">
                                    <thead class="bg-[#352A40] text-[#F7F5F2] text-xs uppercase tracking-wider">
                                        <tr>
                                            <th class="py-3.5 px-5">Adresse IP</th>
                                            <th class="py-3.5 px-5">Endpoint</th>
                                            <th class="py-3.5 px-5">Classification</th>
                                            <th class="py-3.5 px-5">Code HTTP</th>
                                            <th class="py-3.5 px-5">Latence</th>
                                        </tr>
                                    </thead>
                                    <tbody class="divide-y divide-[#352A40]/8">
                                        %s
                                    </tbody>
                                </table>
                            </div>

                            <!-- Barre de Pagination -->
                            <div class="px-6 py-4 bg-[#F7F5F2]/60 border-t border-[#352A40]/10 rounded-b-2xl flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                                <p id="paginationInfo" class="text-xs font-medium text-[#6B5E7A]"></p>
                                <div id="paginationControls" class="flex items-center gap-1.5 flex-wrap"></div>
                            </div>
                        </div>
                    </main>

                    <script>
                        const sharedPalette = ['#352A40', '#EF8354', '#8B7AA8', '#6B9080', '#D7E4DC'];

                        new Chart(document.getElementById('statusChart'), {
                            type: 'doughnut',
                            data: {
                                labels: [%s],
                                datasets: [{
                                    data: [%s],
                                    backgroundColor: sharedPalette,
                                    hoverBackgroundColor: sharedPalette,
                                    borderWidth: 3,
                                    borderColor: '#FFFFFF',
                                    hoverBorderColor: '#FFFFFF'
                                }]
                            },
                            options: {
                                responsive: true,
                                maintainAspectRatio: false,
                                cutout: '64%%',
                                animation: { animateScale: true, duration: 850 },
                                plugins: {
                                    legend: {
                                        position: 'right',
                                        labels: {
                                            color: '#352A40',
                                            font: { family: 'Inter', size: 12, weight: '600' },
                                            padding: 16
                                        }
                                    }
                                }
                            }
                        });

                        new Chart(document.getElementById('ipChart'), {
                            type: 'bar',
                            data: {
                                labels: [%s],
                                datasets: [{
                                    label: 'Requêtes',
                                    data: [%s],
                                    backgroundColor: sharedPalette,
                                    hoverBackgroundColor: sharedPalette,
                                    borderRadius: 8,
                                    borderSkipped: false
                                }]
                            },
                            options: {
                                responsive: true,
                                maintainAspectRatio: false,
                                animation: { duration: 850 },
                                plugins: { legend: { display: false } },
                                scales: {
                                    x: {
                                        grid: { display: false },
                                        ticks: { color: '#352A40', font: { family: 'JetBrains Mono', size: 11 } }
                                    },
                                    y: {
                                        beginAtZero: true,
                                        grid: { color: 'rgba(53, 42, 64, 0.06)' },
                                        ticks: { color: '#6B5E7A' }
                                    }
                                }
                            }
                        });

                        // Custom Select Box Logic
                        const selectWrapper = document.getElementById('customSelectWrapper');
                        const selectBtn = document.getElementById('customSelectBtn');
                        const selectMenu = document.getElementById('customSelectMenu');
                        const selectLabel = document.getElementById('customSelectLabel');
                        const selectChevron = document.getElementById('customSelectChevron');
                        const optionButtons = Array.from(document.querySelectorAll('.select-option'));

                        let currentPage = 1;
                        let pageSize = 15;

                        selectBtn.addEventListener('click', () => {
                            const isOpen = !selectMenu.classList.contains('hidden');
                            selectMenu.classList.toggle('hidden', isOpen);
                            selectChevron.classList.toggle('rotate-180', !isOpen);
                        });

                        document.addEventListener('click', (e) => {
                            if (!selectWrapper.contains(e.target)) {
                                selectMenu.classList.add('hidden');
                                selectChevron.classList.remove('rotate-180');
                            }
                        });

                        optionButtons.forEach(btn => {
                            btn.addEventListener('click', () => {
                                pageSize = parseInt(btn.dataset.value, 10);
                                selectLabel.textContent = btn.querySelector('span').textContent;

                                optionButtons.forEach(o => {
                                    o.classList.remove('bg-[#D7E4DC]/45', 'font-semibold', 'text-[#352A40]');
                                    o.classList.add('font-medium', 'text-[#6B5E7A]');
                                    o.querySelector('.check-icon').classList.add('hidden');
                                });
                                btn.classList.add('bg-[#D7E4DC]/45', 'font-semibold', 'text-[#352A40]');
                                btn.classList.remove('font-medium', 'text-[#6B5E7A]');
                                btn.querySelector('.check-icon').classList.remove('hidden');

                                selectMenu.classList.add('hidden');
                                selectChevron.classList.remove('rotate-180');
                                currentPage = 1;
                                renderTable();
                            });
                        });

                        // Pagination + Recherche Live
                        const allRows = Array.from(document.querySelectorAll('#alertsTable tbody tr.alert-row'));
                        const searchInput = document.getElementById('searchInput');
                        const paginationInfo = document.getElementById('paginationInfo');
                        const paginationControls = document.getElementById('paginationControls');
                        let filteredRows = [...allRows];

                        function renderTable() {
                            const totalItems = filteredRows.length;
                            const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
                            if (currentPage > totalPages) currentPage = totalPages;

                            const startIdx = (currentPage - 1) * pageSize;
                            const endIdx = Math.min(startIdx + pageSize, totalItems);

                            allRows.forEach(row => row.style.display = 'none');
                            filteredRows.slice(startIdx, endIdx).forEach(row => row.style.display = '');

                            paginationInfo.textContent = totalItems === 0
                                ? 'Aucun événement correspondant.'
                                : `Affichage de ${startIdx + 1} à ${endIdx} sur ${totalItems} événements`;

                            renderControls(totalPages);
                        }

                        function createPageBtn(label, page, disabled, active) {
                            const btn = document.createElement('button');
                            btn.textContent = label;
                            btn.disabled = disabled;
                            btn.className = active
                                ? 'px-3 py-1.5 text-xs font-bold rounded-lg bg-[#352A40] text-white shadow-sm'
                                : 'px-3 py-1.5 text-xs font-semibold rounded-lg bg-white border border-[#352A40]/15 text-[#352A40] hover:bg-[#D7E4DC]/50 disabled:opacity-40 disabled:pointer-events-none transition';
                            if (!disabled && !active) {
                                btn.addEventListener('click', () => {
                                    currentPage = page;
                                    renderTable();
                                });
                            }
                            return btn;
                        }

                        function renderControls(totalPages) {
                            paginationControls.innerHTML = '';
                            paginationControls.appendChild(createPageBtn('← Précédent', currentPage - 1, currentPage === 1, false));

                            const maxVisible = 5;
                            let startPage = Math.max(1, currentPage - Math.floor(maxVisible / 2));
                            let endPage = Math.min(totalPages, startPage + maxVisible - 1);
                            if (endPage - startPage + 1 < maxVisible) {
                                startPage = Math.max(1, endPage - maxVisible + 1);
                            }

                            for (let p = startPage; p <= endPage; p++) {
                                paginationControls.appendChild(createPageBtn(String(p), p, false, p === currentPage));
                            }

                            paginationControls.appendChild(createPageBtn('Suivant →', currentPage + 1, currentPage === totalPages, false));
                        }

                        searchInput.addEventListener('input', () => {
                            const q = searchInput.value.toLowerCase().trim();
                            filteredRows = allRows.filter(row => row.textContent.toLowerCase().includes(q));
                            currentPage = 1;
                            renderTable();
                        });

                        renderTable();
                    </script>
                </body>
                </html>
                """;

        String html = String.format(
                Locale.US,
                htmlTemplate,
                serverName, serverName, generatedAt,
                totalLogs, avgLatency, suspiciousLogs.size(), threatRate,
                suspiciousLogs.size(),
                alertsRows,
                statusLabels, statusValues,
                ipLabels, ipValues
        );

        Files.writeString(Path.of(outputHtmlPath), html);
        if (Desktop.isDesktopSupported()) {
            Desktop.getDesktop().browse(new File(outputHtmlPath).toURI());
        }
    }

    // Génération parallèle avec volume personnalisé par serveur
    public static void generateLogsParallel(Map<String, String> serverFiles, Map<String, Integer> lineCounts) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, serverFiles.size()));
        try {
            serverFiles.forEach((serverName, filePath) -> {
                int count = lineCounts.getOrDefault(serverName, 300);
                pool.submit(() -> generateServerLog(serverName, filePath, count));
            });
        } finally {
            pool.shutdown();
            pool.awaitTermination(30, TimeUnit.SECONDS);
        }
    }

    public static void generateLogsParallel(Map<String, String> serverFiles, int lineCount) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, serverFiles.size()));
        try {
            serverFiles.forEach((serverName, filePath) ->
                    pool.submit(() -> generateServerLog(serverName, filePath, lineCount)));
        } finally {
            pool.shutdown();
            pool.awaitTermination(30, TimeUnit.SECONDS);
        }
    }
}