package ma.emsi.logpulse.security;

import javafx.application.Application;
import ma.emsi.logpulse.ui.LogPulseFxApp;

import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Point d'entrée principal lançant l'interface graphique JavaFX LogPulse.
 */
public final class MainApp {

    private static final Logger JAVAFX_APP_LOGGER = Logger.getLogger("com.sun.javafx.application");

    private MainApp() {
    }

    public static void main(String[] args) {
        JAVAFX_APP_LOGGER.setLevel(Level.SEVERE);
        Application.launch(LogPulseFxApp.class, args);
    }
}