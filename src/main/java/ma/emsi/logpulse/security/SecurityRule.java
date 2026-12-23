package ma.emsi.logpulse.security;

/**
 * Règle fonctionnelle permettant de déterminer si un événement est suspect.
 *
 * @param <T> type d'événement auquel la règle s'applique
 */
@FunctionalInterface
public interface SecurityRule<T> {

    boolean isSuspicious(T event);
}
