package ma.emsi.logpulse.ui;

import javafx.animation.Animation;
import javafx.animation.FadeTransition;
import javafx.animation.Interpolator;
import javafx.animation.ParallelTransition;
import javafx.animation.RotateTransition;
import javafx.animation.ScaleTransition;
import javafx.application.Application;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Group;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Line;
import javafx.scene.shape.Polygon;
import javafx.scene.shape.Rectangle;
import javafx.scene.shape.SVGPath;
import javafx.scene.shape.StrokeLineCap;
import javafx.stage.Stage;
import javafx.util.Duration;
import ma.emsi.logpulse.db.DatabaseManager;
import ma.emsi.logpulse.io.LogFileManager;
import ma.emsi.logpulse.model.LogEntry;
import ma.emsi.logpulse.security.LogAnalyzer;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Interface graphique JavaFX native pour le moteur d'audit LogPulse.
 */
public class LogPulseFxApp extends Application {

    private static final String[] PALETTE = {"#352A40", "#EF8354", "#8B7AA8", "#6B9080", "#A3B8AE"};

    private Label totalLogsValue;
    private Label avgLatencyValue;
    private Label suspiciousCountValue;
    private Label anomalyRatioValue;
    private Label lastAuditLabel;
    private Label tableSubtitleLabel;
    private Button simulateBtn;
    private RotateTransition hourglassRotation;

    private PieChart statusPieChart;
    private BarChart<String, Number> ipBarChart;

    private final ObservableList<LogEntry> masterAlerts = FXCollections.observableArrayList();
    private FilteredList<LogEntry> filteredAlerts;
    private TableView<LogEntry> alertsTable;

    private Label paginationInfoLabel;
    private HBox paginationButtonsBox;
    private int currentPage = 1;
    private int rowsPerPage = 15;

    private record AuditDashboardPayload(
            int totalLogs,
            double avgLatency,
            int suspiciousCount,
            double anomalyRatio,
            Map<Integer, Long> statusCounts,
            Map<String, Long> topIps,
            List<LogEntry> suspiciousEvents,
            String timestamp
    ) {}

    @Override
    public void start(Stage primaryStage) {
        BorderPane root = new BorderPane();

        // 1. Header supérieur avec Logo Animé + Bouton Simulation Live
        root.setTop(buildHeader());

        // 2. Contenu principal scrollable
        VBox content = new VBox(20);
        content.setPadding(new Insets(22, 26, 28, 26));
        content.getChildren().addAll(
                buildSectionTitle(),
                buildKpiRow(),
                buildChartsRow(),
                buildAlertsTableSection()
        );

        ScrollPane scrollPane = new ScrollPane(content);
        scrollPane.setFitToWidth(true);
        scrollPane.setStyle("-fx-background-color: transparent; -fx-background: #F7F5F2;");
        root.setCenter(scrollPane);

        Scene scene = new Scene(root, 1180, 680);
        var cssUrl = getClass().getResource("/style.css");
        if (cssUrl != null) {
            scene.getStylesheets().add(cssUrl.toExternalForm());
        }

        primaryStage.setTitle("LogPulse — Observabilité & Sécurité Réseau (JavaFX)");
        primaryStage.setScene(scene);
        primaryStage.setResizable(true);
        primaryStage.setMaximized(true);
        primaryStage.show();

        // Lancement automatique de la première simulation 1 000 logs
        runSimulationAsync();
    }

    private HBox buildHeader() {
        HBox header = new HBox(16);
        header.getStyleClass().add("top-header");
        header.setAlignment(Pos.CENTER_LEFT);

        StackPane logoBox = createAnimatedLogo();

        VBox titleBox = new VBox(2);
        HBox titleLine = new HBox(10);
        titleLine.setAlignment(Pos.CENTER_LEFT);
        Label title = new Label("LogPulse");
        title.getStyleClass().add("app-title");
        Label badge = new Label("SECURITY & TELEMETRY · JAVAFX");
        badge.getStyleClass().add("badge-pill");
        titleLine.getChildren().addAll(title, badge);

        Label subtitle = new Label("Périmètre audité : Cluster Global (Auth-Service + Payment-API + Web-Gateway)");
        subtitle.setStyle("-fx-font-size: 12px; -fx-text-fill: #6B5E7A;");
        titleBox.getChildren().addAll(titleLine, subtitle);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        lastAuditLabel = new Label("Dernier Audit MySQL : En attente...");
        lastAuditLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: bold; -fx-text-fill: #352A40; -fx-background-color: #F7F5F2; -fx-padding: 8 14 8 14; -fx-background-radius: 10;");

        simulateBtn = new Button();
        simulateBtn.getStyleClass().add("primary-btn");
        simulateBtn.setGraphicTextGap(8);
        setButtonIdleState();
        simulateBtn.setOnAction(e -> runSimulationAsync());

        header.getChildren().addAll(logoBox, titleBox, spacer, lastAuditLabel, simulateBtn);
        return header;
    }

    private void setButtonIdleState() {
        if (hourglassRotation != null) {
            hourglassRotation.stop();
        }
        simulateBtn.setDisable(false);
        simulateBtn.setText("Nouvelle Simulation (1 000 logs)");
        simulateBtn.setGraphic(createRefreshIcon());
    }

    private void setButtonLoadingState() {
        simulateBtn.setDisable(true);
        simulateBtn.setText("Simulation en cours...");
        simulateBtn.setGraphic(createAnimatedHourglassIcon());
    }

    private Node createRefreshIcon() {
        SVGPath path = new SVGPath();
        path.setContent("M17.65 6.35A7.958 7.958 0 0 0 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08A5.99 5.99 0 0 1 12 18c-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z");
        path.setFill(Color.web("#F7F5F2"));

        Group scaled = new Group(path);
        scaled.setScaleX(0.68);
        scaled.setScaleY(0.68);

        StackPane wrapper = new StackPane(scaled);
        wrapper.setMinSize(16, 16);
        wrapper.setPrefSize(16, 16);
        wrapper.setMaxSize(16, 16);
        return wrapper;
    }

    private Node createAnimatedHourglassIcon() {
        Pane glassPane = new Pane();
        glassPane.setMinSize(14, 16);
        glassPane.setPrefSize(14, 16);
        glassPane.setMaxSize(14, 16);

        Line topCap = new Line(1.5, 1.5, 12.5, 1.5);
        topCap.setStroke(Color.web("#F7F5F2"));
        topCap.setStrokeWidth(1.8);
        topCap.setStrokeLineCap(StrokeLineCap.ROUND);

        Line bottomCap = new Line(1.5, 14.5, 12.5, 14.5);
        bottomCap.setStroke(Color.web("#F7F5F2"));
        bottomCap.setStrokeWidth(1.8);
        bottomCap.setStrokeLineCap(StrokeLineCap.ROUND);

        Polygon upperBulb = new Polygon(2.5, 2.0, 11.5, 2.0, 7.0, 8.0);
        upperBulb.setFill(Color.TRANSPARENT);
        upperBulb.setStroke(Color.web("#F7F5F2"));
        upperBulb.setStrokeWidth(1.35);

        Polygon lowerBulb = new Polygon(7.0, 8.0, 11.5, 14.0, 2.5, 14.0);
        lowerBulb.setFill(Color.TRANSPARENT);
        lowerBulb.setStroke(Color.web("#F7F5F2"));
        lowerBulb.setStrokeWidth(1.35);

        Polygon upperSand = new Polygon(4.4, 4.4, 9.6, 4.4, 7.0, 7.5);
        upperSand.setFill(Color.web("#EF8354", 0.85));

        Polygon lowerSand = new Polygon(3.8, 13.4, 10.2, 13.4, 7.0, 10.0);
        lowerSand.setFill(Color.web("#EF8354"));

        glassPane.getChildren().addAll(upperSand, lowerSand, upperBulb, lowerBulb, topCap, bottomCap);

        StackPane holder = new StackPane(glassPane);
        holder.setMinSize(18, 18);
        holder.setPrefSize(18, 18);
        holder.setMaxSize(18, 18);

        hourglassRotation = new RotateTransition(Duration.millis(950), glassPane);
        hourglassRotation.setFromAngle(0);
        hourglassRotation.setToAngle(180);
        hourglassRotation.setInterpolator(Interpolator.EASE_BOTH);
        hourglassRotation.setCycleCount(Animation.INDEFINITE);
        hourglassRotation.play();

        return holder;
    }

    private StackPane createAnimatedLogo() {
        StackPane box = new StackPane();
        box.setMinSize(44, 44);
        box.setMaxSize(44, 44);
        box.setStyle("-fx-background-color: #352A40; -fx-background-radius: 12;");

        HBox bars = new HBox(4);
        bars.setAlignment(Pos.BOTTOM_CENTER);
        bars.setPadding(new Insets(10));

        Rectangle b1 = new Rectangle(4, 14, Color.web("#D7E4DC"));
        Rectangle b2 = new Rectangle(4, 22, Color.web("#8B7AA8"));
        Rectangle b3 = new Rectangle(4, 18, Color.web("#EF8354"));
        b1.setArcWidth(3); b1.setArcHeight(3);
        b2.setArcWidth(3); b2.setArcHeight(3);
        b3.setArcWidth(3); b3.setArcHeight(3);

        animateBar(b1, 700, 0.55);
        animateBar(b2, 550, 0.45);
        animateBar(b3, 850, 0.60);

        bars.getChildren().addAll(b1, b2, b3);

        Circle liveDot = new Circle(3.5, Color.web("#EF8354"));
        StackPane.setAlignment(liveDot, Pos.TOP_RIGHT);
        StackPane.setMargin(liveDot, new Insets(7, 7, 0, 0));

        ScaleTransition pulseScale = new ScaleTransition(Duration.millis(900), liveDot);
        pulseScale.setFromX(0.8); pulseScale.setFromY(0.8);
        pulseScale.setToX(1.35); pulseScale.setToY(1.35);
        pulseScale.setAutoReverse(true);
        pulseScale.setCycleCount(Animation.INDEFINITE);

        FadeTransition pulseFade = new FadeTransition(Duration.millis(900), liveDot);
        pulseFade.setFromValue(1.0); pulseFade.setToValue(0.45);
        pulseFade.setAutoReverse(true);
        pulseFade.setCycleCount(Animation.INDEFINITE);

        new ParallelTransition(pulseScale, pulseFade).play();

        box.getChildren().addAll(bars, liveDot);
        return box;
    }

    private void animateBar(Rectangle bar, double millis, double minScaleY) {
        ScaleTransition st = new ScaleTransition(Duration.millis(millis), bar);
        st.setFromY(minScaleY);
        st.setToY(1.0);
        st.setAutoReverse(true);
        st.setCycleCount(Animation.INDEFINITE);
        st.play();
    }

    private HBox buildSectionTitle() {
        HBox row = new HBox();
        row.setAlignment(Pos.CENTER_LEFT);

        VBox left = new VBox(2);
        Label kicker = new Label("OBSERVABILITÉ & SÉCURITÉ RÉSEAU");
        kicker.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #8B7AA8;");
        Label heading = new Label("Tableau de Bord Analytique");
        heading.setStyle("-fx-font-size: 24px; -fx-font-weight: bold; -fx-text-fill: #352A40;");
        left.getChildren().addAll(kicker, heading);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Label techPill = new Label("Java SE 21 · JavaFX · NIO Streams · JDBC Batch");
        techPill.setStyle("-fx-background-color: #FFFFFF; -fx-border-color: rgba(53, 42, 64, 0.14); -fx-border-radius: 10; -fx-background-radius: 10; -fx-padding: 7 14 7 14; -fx-font-size: 11px; -fx-text-fill: #6B5E7A; -fx-font-weight: bold;");

        row.getChildren().addAll(left, spacer, techPill);
        return row;
    }

    private HBox buildKpiRow() {
        HBox row = new HBox(16);

        totalLogsValue = new Label("0");
        totalLogsValue.getStyleClass().add("kpi-value");

        avgLatencyValue = new Label("0.00 ms");
        avgLatencyValue.getStyleClass().add("kpi-value");

        suspiciousCountValue = new Label("0");
        suspiciousCountValue.getStyleClass().add("kpi-value-orange");

        anomalyRatioValue = new Label("0.0%");
        anomalyRatioValue.getStyleClass().add("kpi-value-mauve");

        VBox c1 = createKpiCard("LOGS ANALYSÉS", totalLogsValue, "Persistés dans server_logs", "#352A40");
        VBox c2 = createKpiCard("LATENCE MOYENNE", avgLatencyValue, "Temps de réponse moyen cluster", "#6B9080");
        VBox c3 = createKpiCard("ÉVÉNEMENTS SUSPECTS", suspiciousCountValue, "Audit SecurityAuditor", "#EF8354");
        VBox c4 = createKpiCard("INDICE D'ANOMALIE", anomalyRatioValue, "Part du trafic à surveiller", "#8B7AA8");

        HBox.setHgrow(c1, Priority.ALWAYS);
        HBox.setHgrow(c2, Priority.ALWAYS);
        HBox.setHgrow(c3, Priority.ALWAYS);
        HBox.setHgrow(c4, Priority.ALWAYS);

        row.getChildren().addAll(c1, c2, c3, c4);
        return row;
    }

    private VBox createKpiCard(String titleText, Label valueLabel, String subText, String accentHex) {
        VBox card = new VBox(10);
        card.getStyleClass().add("card");
        card.setMaxWidth(Double.MAX_VALUE);

        HBox top = new HBox();
        top.setAlignment(Pos.CENTER_LEFT);
        Label title = new Label(titleText);
        title.getStyleClass().add("kpi-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Circle dot = new Circle(5, Color.web(accentHex));
        top.getChildren().addAll(title, spacer, dot);

        Separator sep = new Separator();
        sep.setOpacity(0.45);

        Label sub = new Label(subText);
        sub.getStyleClass().add("kpi-sub");

        card.getChildren().addAll(top, valueLabel, sep, sub);
        return card;
    }

    private HBox buildChartsRow() {
        HBox row = new HBox(18);

        VBox pieCard = new VBox(8);
        pieCard.getStyleClass().add("card");
        Label pieTitle = new Label("Distribution des Codes HTTP");
        pieTitle.getStyleClass().add("section-title");
        Label pieSub = new Label("Répartition succès (2xx) vs incidents (4xx / 5xx)");
        pieSub.getStyleClass().add("kpi-sub");

        statusPieChart = new PieChart();
        statusPieChart.setLegendVisible(true);
        statusPieChart.setLabelsVisible(true);
        statusPieChart.setPrefHeight(290);
        pieCard.getChildren().addAll(pieTitle, pieSub, statusPieChart);

        VBox barCard = new VBox(8);
        barCard.getStyleClass().add("card");
        Label barTitle = new Label("Top 5 Sources Réseau (IP)");
        barTitle.getStyleClass().add("section-title");
        Label barSub = new Label("Volume de requêtes par adresse IP détectée");
        barSub.getStyleClass().add("kpi-sub");

        CategoryAxis xAxis = new CategoryAxis();
        NumberAxis yAxis = new NumberAxis();
        ipBarChart = new BarChart<>(xAxis, yAxis);
        ipBarChart.setLegendVisible(false);
        ipBarChart.setAnimated(false);
        ipBarChart.setPrefHeight(290);
        barCard.getChildren().addAll(barTitle, barSub, ipBarChart);

        HBox.setHgrow(pieCard, Priority.ALWAYS);
        HBox.setHgrow(barCard, Priority.ALWAYS);
        pieCard.setPrefWidth(600);
        barCard.setPrefWidth(600);

        row.getChildren().addAll(pieCard, barCard);
        return row;
    }

    private VBox buildAlertsTableSection() {
        VBox container = new VBox(14);
        container.getStyleClass().add("card");

        // Barre du haut : Titre + Sélecteur de taille + Recherche live
        HBox toolbar = new HBox(12);
        toolbar.setAlignment(Pos.CENTER_LEFT);

        VBox titles = new VBox(2);
        Label title = new Label("Journal Complet des Événements à Surveiller");
        title.getStyleClass().add("section-title");
        tableSubtitleLabel = new Label("Totalité des alertes enregistrées dans security_alerts");
        tableSubtitleLabel.getStyleClass().add("kpi-sub");
        titles.getChildren().addAll(title, tableSubtitleLabel);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        ComboBox<String> pageSizeBox = new ComboBox<>(FXCollections.observableArrayList(
                "15 par page", "30 par page", "50 par page"
        ));
        pageSizeBox.setValue("15 par page");
        pageSizeBox.setOnAction(e -> {
            String val = pageSizeBox.getValue();
            rowsPerPage = Integer.parseInt(val.split(" ")[0]);
            currentPage = 1;
            updateTablePage();
        });

        TextField searchField = new TextField();
        searchField.setPromptText("Rechercher IP, /login, 401, 500...");
        searchField.getStyleClass().add("search-field");
        searchField.setPrefWidth(260);

        toolbar.getChildren().addAll(titles, spacer, pageSizeBox, searchField);

        // TableView avec hauteur explicite (ne s'écrase jamais dans un ScrollPane)
        alertsTable = new TableView<>();
        alertsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_ALL_COLUMNS);
        alertsTable.setMinHeight(580);
        alertsTable.setPrefHeight(580);
        alertsTable.setPlaceholder(new Label("Aucun événement suspect à afficher."));

        TableColumn<LogEntry, Integer> idCol = new TableColumn<>("ID LOG");
        idCol.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getId()));
        idCol.setMaxWidth(90);

        TableColumn<LogEntry, String> ipCol = new TableColumn<>("ADRESSE IP");
        ipCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getIp()));

        TableColumn<LogEntry, String> endpointCol = new TableColumn<>("ENDPOINT");
        endpointCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEndpoint()));

        TableColumn<LogEntry, Integer> classCol = new TableColumn<>("CLASSIFICATION");
        classCol.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getStatusCode()));
        classCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Integer status, boolean empty) {
                super.updateItem(status, empty);
                if (empty || status == null) {
                    setGraphic(null);
                    return;
                }
                Label badge = new Label();
                if (status == 401) {
                    badge.setText("● CRITICAL · BRUTE FORCE");
                    badge.setStyle("-fx-background-color: rgba(239, 131, 84, 0.16); -fx-text-fill: #C85A28; -fx-font-weight: bold; -fx-font-size: 11px; -fx-padding: 3 10 3 10; -fx-background-radius: 12;");
                } else if (status == 403) {
                    badge.setText("● HIGH · ADMIN PROBE");
                    badge.setStyle("-fx-background-color: rgba(139, 122, 168, 0.18); -fx-text-fill: #352A40; -fx-font-weight: bold; -fx-font-size: 11px; -fx-padding: 3 10 3 10; -fx-background-radius: 12;");
                } else {
                    badge.setText("● MEDIUM · LATENCY / 5XX");
                    badge.setStyle("-fx-background-color: rgba(215, 228, 220, 0.75); -fx-text-fill: #2B3D36; -fx-font-weight: bold; -fx-font-size: 11px; -fx-padding: 3 10 3 10; -fx-background-radius: 12;");
                }
                setGraphic(badge);
            }
        });

        TableColumn<LogEntry, Integer> statusCol = new TableColumn<>("CODE HTTP");
        statusCol.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getStatusCode()));
        statusCol.setMaxWidth(110);

        TableColumn<LogEntry, String> latencyCol = new TableColumn<>("LATENCE");
        latencyCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getResponseTimeMs() + " ms"));
        latencyCol.setMaxWidth(120);

        alertsTable.getColumns().addAll(idCol, ipCol, endpointCol, classCol, statusCol, latencyCol);

        filteredAlerts = new FilteredList<>(masterAlerts, p -> true);
        searchField.textProperty().addListener((obs, oldVal, newVal) -> {
            String q = (newVal == null) ? "" : newVal.toLowerCase().trim();
            filteredAlerts.setPredicate(log -> q.isEmpty()
                    || log.getIp().toLowerCase().contains(q)
                    || log.getEndpoint().toLowerCase().contains(q)
                    || String.valueOf(log.getStatusCode()).contains(q)
                    || String.valueOf(log.getResponseTimeMs()).contains(q));
            currentPage = 1;
            updateTablePage();
        });

        // Barre de pagination custom propre et fluide
        HBox paginationBar = new HBox(12);
        paginationBar.setAlignment(Pos.CENTER_LEFT);
        paginationBar.setPadding(new Insets(10, 14, 10, 14));
        paginationBar.setStyle("-fx-background-color: #F7F5F2; -fx-background-radius: 10;");

        paginationInfoLabel = new Label("Chargement...");
        paginationInfoLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: bold; -fx-text-fill: #6B5E7A;");

        Region pgSpacer = new Region();
        HBox.setHgrow(pgSpacer, Priority.ALWAYS);

        paginationButtonsBox = new HBox(6);
        paginationButtonsBox.setAlignment(Pos.CENTER_RIGHT);

        paginationBar.getChildren().addAll(paginationInfoLabel, pgSpacer, paginationButtonsBox);

        container.getChildren().addAll(toolbar, alertsTable, paginationBar);
        return container;
    }

    private void updateTablePage() {
        int totalItems = filteredAlerts.size();
        int totalPages = Math.max(1, (int) Math.ceil((double) totalItems / rowsPerPage));
        if (currentPage > totalPages) {
            currentPage = totalPages;
        }
        if (currentPage < 1) {
            currentPage = 1;
        }

        if (totalItems == 0) {
            alertsTable.setItems(FXCollections.observableArrayList());
            paginationInfoLabel.setText("Aucun événement correspondant.");
        } else {
            int fromIndex = (currentPage - 1) * rowsPerPage;
            int toIndex = Math.min(fromIndex + rowsPerPage, totalItems);
            alertsTable.setItems(FXCollections.observableArrayList(filteredAlerts.subList(fromIndex, toIndex)));
            paginationInfoLabel.setText(String.format(
                    "Affichage de %d à %d sur %d événements (Page %d / %d)",
                    fromIndex + 1, toIndex, totalItems, currentPage, totalPages
            ));
        }

        renderPaginationControls(totalPages);
    }

    private void renderPaginationControls(int totalPages) {
        paginationButtonsBox.getChildren().clear();

        Button prevBtn = createPageButton("← Précédent", currentPage > 1, false);
        prevBtn.setOnAction(e -> {
            if (currentPage > 1) {
                currentPage--;
                updateTablePage();
            }
        });
        paginationButtonsBox.getChildren().add(prevBtn);

        int maxVisible = 7;
        int startPage = Math.max(1, currentPage - maxVisible / 2);
        int endPage = Math.min(totalPages, startPage + maxVisible - 1);
        if (endPage - startPage + 1 < maxVisible) {
            startPage = Math.max(1, endPage - maxVisible + 1);
        }

        for (int p = startPage; p <= endPage; p++) {
            final int targetPage = p;
            boolean isActive = (p == currentPage);
            Button pageBtn = createPageButton(String.valueOf(p), true, isActive);
            if (!isActive) {
                pageBtn.setOnAction(e -> {
                    currentPage = targetPage;
                    updateTablePage();
                });
            }
            paginationButtonsBox.getChildren().add(pageBtn);
        }

        Button nextBtn = createPageButton("Suivant →", currentPage < totalPages, false);
        nextBtn.setOnAction(e -> {
            if (currentPage < totalPages) {
                currentPage++;
                updateTablePage();
            }
        });
        paginationButtonsBox.getChildren().add(nextBtn);
    }

    private Button createPageButton(String text, boolean enabled, boolean active) {
        Button btn = new Button(text);
        btn.setDisable(!enabled);
        if (active) {
            btn.setStyle("-fx-background-color: #352A40; -fx-text-fill: #FFFFFF; -fx-font-size: 12px; -fx-font-weight: bold; -fx-padding: 6 12 6 12; -fx-background-radius: 8; -fx-cursor: hand;");
        } else {
            btn.setStyle("-fx-background-color: #FFFFFF; -fx-border-color: rgba(53, 42, 64, 0.2); -fx-border-radius: 8; -fx-background-radius: 8; -fx-text-fill: #352A40; -fx-font-size: 12px; -fx-font-weight: bold; -fx-padding: 6 12 6 12; -fx-cursor: hand;");
        }
        return btn;
    }

    private void runSimulationAsync() {
        setButtonLoadingState();

        Task<AuditDashboardPayload> task = new Task<>() {
            @Override
            protected AuditDashboardPayload call() throws Exception {
                Map<String, String> serverFiles = Map.of(
                        "Auth-Service", "auth-service.log",
                        "Payment-API", "payment-api.log",
                        "Web-Gateway", "web-gateway.log"
                );
                Map<String, Integer> lineCounts = Map.of(
                        "Auth-Service", 400,
                        "Payment-API", 350,
                        "Web-Gateway", 250
                );

                // 1. Génération parallèle des 1 000 logs
                LogFileManager.generateLogsParallel(serverFiles, lineCounts);

                DatabaseManager db = new DatabaseManager();
                try {
                    db.resetLogsAndAlerts();

                    // 2. Ingestion NIO + Batch Insert MySQL
                    int authId = db.getOrCreateServer("Auth-Service", "192.168.1.100", "PRODUCTION");
                    int payId = db.getOrCreateServer("Payment-API", "192.168.1.101", "PRODUCTION");
                    int gwId = db.getOrCreateServer("Web-Gateway", "192.168.1.102", "STAGING");

                    db.insertLogsBatch(LogFileManager.loadLogsFromFile("auth-service.log", authId));
                    db.insertLogsBatch(LogFileManager.loadLogsFromFile("payment-api.log", payId));
                    db.insertLogsBatch(LogFileManager.loadLogsFromFile("web-gateway.log", gwId));

                    List<LogEntry> authLogs = db.loadLogsByServer(authId);
                    List<LogEntry> payLogs = db.loadLogsByServer(payId);
                    List<LogEntry> gwLogs = db.loadLogsByServer(gwId);

                    List<LogEntry> allLogs = new ArrayList<>();
                    allLogs.addAll(authLogs);
                    allLogs.addAll(payLogs);
                    allLogs.addAll(gwLogs);

                    // 3. Analyse globale + Threads
                    LogAnalyzer analyzer = new LogAnalyzer();
                    LogAnalyzer.AnalysisResult fullAudit = analyzer.analyze(allLogs);
                    analyzer.printReport("Audit global (JavaFX + MySQL)", fullAudit);

                    List<LogEntry> errorLogs = allLogs.stream()
                            .filter(l -> l.getStatusCode() >= 400)
                            .toList();

                    Thread t1 = new Thread(() -> analyzer.analyze(authLogs), "fx-analyse-auth");
                    Thread t2 = new Thread(() -> analyzer.analyze(payLogs), "fx-analyse-payment");
                    Thread t3 = new Thread(() -> analyzer.analyze(errorLogs), "fx-analyse-errors");
                    t1.start(); t2.start(); t3.start();
                    t1.join(); t2.join(); t3.join();

                    // 4. Persistance des alertes & rapports
                    for (LogEntry suspect : fullAudit.suspiciousEvents()) {
                        String ruleCode = switch (suspect.getStatusCode()) {
                            case 401 -> "BRUTE_FORCE";
                            case 403 -> "ADMIN_PROBE";
                            default -> "SLOW_RESPONSE";
                        };
                        String msg = String.format("IP %s -> %s (HTTP %d | %dms)",
                                suspect.getIp(), suspect.getEndpoint(), suspect.getStatusCode(), suspect.getResponseTimeMs());
                        db.saveSecurityAlert(suspect.getId(), ruleCode, msg);
                    }

                    saveServerReport(db, analyzer, authId, authLogs);
                    saveServerReport(db, analyzer, payId, payLogs);
                    saveServerReport(db, analyzer, gwId, gwLogs);

                    // 5. Snapshot binaire
                    String snap = String.format("Audit LogPulse FX | Total=%d | Suspects=%d",
                            allLogs.size(), fullAudit.suspiciousEvents().size());
                    LogFileManager.saveSnapshot(snap, "audit-snapshot.dat");

                    Map<Integer, Long> statusCounts = allLogs.stream()
                            .collect(Collectors.groupingBy(LogEntry::getStatusCode, TreeMap::new, Collectors.counting()));

                    Map<String, Long> topIps = allLogs.stream()
                            .collect(Collectors.groupingBy(LogEntry::getIp, Collectors.counting()))
                            .entrySet().stream()
                            .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                            .limit(5)
                            .collect(Collectors.toMap(
                                    Map.Entry::getKey,
                                    Map.Entry::getValue,
                                    (a, b) -> a,
                                    LinkedHashMap::new
                            ));

                    double avgLat = fullAudit.responseTimeStats().getAverage();
                    double ratio = allLogs.isEmpty() ? 0.0 : (fullAudit.suspiciousEvents().size() * 100.0) / allLogs.size();
                    String now = LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss"));

                    return new AuditDashboardPayload(
                            allLogs.size(),
                            avgLat,
                            fullAudit.suspiciousEvents().size(),
                            ratio,
                            statusCounts,
                            topIps,
                            fullAudit.suspiciousEvents(),
                            now
                    );
                } finally {
                    db.close();
                }
            }
        };

        task.setOnSucceeded(e -> {
            AuditDashboardPayload data = task.getValue();
            updateUi(data);
            setButtonIdleState();
        });

        task.setOnFailed(e -> {
            Throwable ex = task.getException();
            ex.printStackTrace();
            setButtonIdleState();
            simulateBtn.setText("Réessayer (Erreur MySQL)");
            new Alert(Alert.AlertType.ERROR, "Erreur lors de l'audit : " + ex.getMessage()).showAndWait();
        });

        Thread worker = new Thread(task, "logpulse-fx-worker");
        worker.setDaemon(true);
        worker.start();
    }

    private void updateUi(AuditDashboardPayload data) {
        totalLogsValue.setText(String.format(Locale.US, "%,d", data.totalLogs()));
        avgLatencyValue.setText(String.format(Locale.US, "%.2f ms", data.avgLatency()));
        suspiciousCountValue.setText(String.format(Locale.US, "%,d", data.suspiciousCount()));
        anomalyRatioValue.setText(String.format(Locale.US, "%.1f%%", data.anomalyRatio()));
        lastAuditLabel.setText("Dernier Audit MySQL : " + data.timestamp());
        tableSubtitleLabel.setText("Totalité des " + data.suspiciousCount() + " alertes enregistrées dans security_alerts");

        // PieChart
        ObservableList<PieChart.Data> pieData = FXCollections.observableArrayList();
        data.statusCounts().forEach((code, count) ->
                pieData.add(new PieChart.Data("HTTP " + code + " (" + count + ")", count)));
        statusPieChart.setData(pieData);

        // BarChart
        XYChart.Series<String, Number> series = new XYChart.Series<>();
        int idx = 0;
        for (Map.Entry<String, Long> entry : data.topIps().entrySet()) {
            XYChart.Data<String, Number> bar = new XYChart.Data<>(entry.getKey(), entry.getValue());
            String colorHex = PALETTE[idx % PALETTE.length];
            bar.nodeProperty().addListener((obs, oldNode, newNode) -> {
                if (newNode != null) {
                    newNode.setStyle("-fx-bar-fill: " + colorHex + "; -fx-background-radius: 6 6 0 0;");
                }
            });
            series.getData().add(bar);
            idx++;
        }
        ipBarChart.getData().setAll(series);

        // TableView + Pagination
        masterAlerts.setAll(data.suspiciousEvents());
        currentPage = 1;
        updateTablePage();
    }

    private static void saveServerReport(DatabaseManager db, LogAnalyzer analyzer, int serverId, List<LogEntry> logs) throws Exception {
        LogAnalyzer.AnalysisResult res = analyzer.analyze(logs);
        db.saveAuditReport(serverId, logs.size(), res.suspiciousEvents().size(), res.responseTimeStats().getAverage());
    }
}